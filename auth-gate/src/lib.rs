pub mod config;
pub mod crypto;
pub mod db;
pub mod mfa;
pub mod proxy;
pub mod ui;

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{ConnectInfo, DefaultBodyLimit, Query, Request, State},
    http::{Extensions, HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use config::{
    GateConfig, PLAIN_COOKIE_NAME, PLAIN_MFA_COOKIE_NAME, SECURE_COOKIE_NAME,
    SECURE_MFA_COOKIE_NAME, normalize_optional_email, rate_limit_key, resolve_duration_secs,
    validate_next_path,
};
use crypto::{
    Argon2Gate, SessionPayload, generate_jti, generate_random_token_hex, issue_session_token,
    now_unix_secs, sha256_hex, verify_session_token,
};
use db::StateDb;
use mfa::{
    base64url_encode, build_otpauth_uri_with_issuer, build_webauthn_core, decrypt_totp_secret,
    encrypt_totp_secret, extract_aaguid, extract_transports_json, generate_qr_svg,
    generate_recovery_codes, generate_totp_secret_base32, hash_recovery_code, is_valid_base64url,
    passkey_user_id_b64url, sanitize_passkey_name, start_discoverable_auth_options,
    start_mfa_passkey_auth_options, start_passkey_registration_options, svg_to_data_uri,
    verify_totp_step,
};
use proxy::{ProxyClient, build_proxy_client, proxy_to_upstream};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use ui::{FAVICON_SVG, LOGIN_CSS, LOGIN_JS, SECURITY_JS, THEME_JS, UiAssets, WEBAUTHN_JS};
use uuid::Uuid;
use webauthn_rs_core::proto::{
    AuthenticationState, Credential, CredentialID, PublicKeyCredential,
    RegisterPublicKeyCredential, RegistrationState,
};

const MAX_LOGIN_BODY_BYTES: usize = 16 * 1024;
const MAX_SMALL_JSON_BYTES: usize = 4 * 1024;
const MAX_WEBAUTHN_ASSERTION_BYTES: usize = 32 * 1024;
const MAX_WEBAUTHN_ATTESTATION_BYTES: usize = 64 * 1024;
const PENDING_MFA_TTL_SECS: i64 = 600;
const MAX_MFA_ATTEMPTS: i64 = 5;
const WEBAUTHN_CHALLENGE_TTL_SECS: i64 = 300;
const NO_STORE_HEADER: &str = "no-store, no-cache, must-revalidate, private";

pub struct AppState {
    pub config: GateConfig,
    pub db: StateDb,
    pub argon2: Argon2Gate,
    pub proxy_client: ProxyClient,
    pub ui: UiAssets,
}

impl AppState {
    pub fn from_config(config: GateConfig) -> rusqlite::Result<Self> {
        let db = StateDb::open_with_email(
            &config.state_db_path,
            config.rate_limit_max,
            config.rate_limit_window_secs,
            config.user_email.as_deref(),
        )?;
        let argon2 = Argon2Gate::new(config.argon2_max_concurrency, config.argon2_max_waiters);
        let proxy_client = build_proxy_client();
        let ui = UiAssets::build();
        Ok(Self {
            config,
            db,
            argon2,
            proxy_client,
            ui,
        })
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let login_route = get(handle_login_page)
        .post(handle_login_submit)
        .layer(DefaultBodyLimit::max(MAX_LOGIN_BODY_BYTES));
    let logout_route = get(handle_logout_page)
        .post(handle_logout_submit)
        .layer(DefaultBodyLimit::max(MAX_SMALL_JSON_BYTES));

    Router::new()
        .route("/auth/login", login_route)
        .route("/auth/logout", logout_route)
        .route(
            "/auth/mfa",
            post(handle_mfa_submit).layer(DefaultBodyLimit::max(MAX_SMALL_JSON_BYTES)),
        )
        .route(
            "/auth/mfa/cancel",
            post(handle_mfa_cancel).layer(DefaultBodyLimit::max(MAX_SMALL_JSON_BYTES)),
        )
        .route(
            "/auth/mfa/passkey/options",
            post(handle_mfa_passkey_options).layer(DefaultBodyLimit::max(MAX_SMALL_JSON_BYTES)),
        )
        .route(
            "/auth/mfa/passkey/verify",
            post(handle_mfa_passkey_verify)
                .layer(DefaultBodyLimit::max(MAX_WEBAUTHN_ASSERTION_BYTES)),
        )
        .route(
            "/auth/passkey/login/options",
            post(handle_passkey_login_options).layer(DefaultBodyLimit::max(MAX_SMALL_JSON_BYTES)),
        )
        .route(
            "/auth/passkey/login/verify",
            post(handle_passkey_login_verify)
                .layer(DefaultBodyLimit::max(MAX_WEBAUTHN_ASSERTION_BYTES)),
        )
        .route("/auth/security", get(handle_security_page))
        .route("/auth/security/state", get(handle_security_state))
        .route(
            "/auth/security/email",
            post(handle_security_email).layer(DefaultBodyLimit::max(MAX_SMALL_JSON_BYTES)),
        )
        .route(
            "/auth/security/totp/start",
            post(handle_security_totp_start).layer(DefaultBodyLimit::max(MAX_SMALL_JSON_BYTES)),
        )
        .route(
            "/auth/security/totp/confirm",
            post(handle_security_totp_confirm).layer(DefaultBodyLimit::max(MAX_SMALL_JSON_BYTES)),
        )
        .route(
            "/auth/security/totp/disable",
            post(handle_security_totp_disable).layer(DefaultBodyLimit::max(MAX_SMALL_JSON_BYTES)),
        )
        .route(
            "/auth/security/passkeys/register/options",
            post(handle_security_passkey_register_options)
                .layer(DefaultBodyLimit::max(MAX_SMALL_JSON_BYTES)),
        )
        .route(
            "/auth/security/passkeys/register/verify",
            post(handle_security_passkey_register_verify)
                .layer(DefaultBodyLimit::max(MAX_WEBAUTHN_ATTESTATION_BYTES)),
        )
        .route(
            "/auth/security/passkeys/rename",
            post(handle_security_passkey_rename).layer(DefaultBodyLimit::max(MAX_SMALL_JSON_BYTES)),
        )
        .route(
            "/auth/security/passkeys/delete",
            post(handle_security_passkey_delete).layer(DefaultBodyLimit::max(MAX_SMALL_JSON_BYTES)),
        )
        .route("/auth/assets/login.css", get(handle_login_css))
        .route("/auth/assets/theme.js", get(handle_theme_js))
        .route("/auth/assets/webauthn.js", get(handle_webauthn_js))
        .route("/auth/assets/login.js", get(handle_login_js))
        .route("/auth/assets/security.js", get(handle_security_js))
        .route("/auth/assets/favicon.svg", get(handle_favicon_svg))
        .fallback(handle_proxy_or_gate)
        .layer(DefaultBodyLimit::disable())
        .with_state(state)
}

fn add_no_store_headers(headers: &mut HeaderMap) {
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(NO_STORE_HEADER),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::HeaderName::from_static("x-robots-tag"),
        HeaderValue::from_static("noindex, nofollow"),
    );
}

fn build_set_cookie_header(name: &str, token: &str, max_age: i64, secure: bool) -> HeaderValue {
    let secure_attr = if secure { "; Secure" } else { "" };
    let val = if max_age <= 0 {
        format!(
            "{name}=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly{secure_attr}; SameSite=Lax"
        )
    } else {
        format!("{name}={token}; Path=/; Max-Age={max_age}; HttpOnly{secure_attr}; SameSite=Lax")
    };
    HeaderValue::from_str(&val).expect("valid Set-Cookie header")
}

fn append_clear_mfa_cookies(headers: &mut HeaderMap, secure: bool) {
    if secure {
        headers.append(
            header::SET_COOKIE,
            build_set_cookie_header(SECURE_MFA_COOKIE_NAME, "", 0, true),
        );
    }
    headers.append(
        header::SET_COOKIE,
        build_set_cookie_header(PLAIN_MFA_COOKIE_NAME, "", 0, false),
    );
}

fn json_response(status: StatusCode, payload: serde_json::Value) -> Response {
    let body = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
    let mut res = (status, body).into_response();
    add_no_store_headers(res.headers_mut());
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    res.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    res
}

fn redirect_response(status: StatusCode, location: &str) -> Response {
    let Ok(loc) = HeaderValue::from_str(location) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut res = status.into_response();
    add_no_store_headers(res.headers_mut());
    res.headers_mut().insert(header::LOCATION, loc);
    res
}

fn static_asset_response(body: &'static str, content_type: &'static str) -> Response {
    let mut res = (StatusCode::OK, body).into_response();
    res.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    res.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    res.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    res
}

fn wants_json(headers: &HeaderMap) -> bool {
    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let xrw = headers
        .get("x-requested-with")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    accept.contains("application/json")
        || content_type.contains("application/json")
        || xrw == "fetch"
        || xrw == "xmlhttprequest"
}

fn wants_html(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase().contains("text/html"))
        .unwrap_or(false)
}

fn extract_peer_ip(req: &Request) -> IpAddr {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

fn peer_ip_from_extensions(extensions: &Extensions) -> IpAddr {
    extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

fn verify_request_session(
    state: &AppState,
    headers: &HeaderMap,
    now: i64,
) -> Result<Option<SessionPayload>, StatusCode> {
    let Some(token) = state.config.extract_session_cookie(headers) else {
        return Ok(None);
    };
    let expected_user = state.config.username.as_deref().unwrap_or("");
    let Some(payload) =
        verify_session_token(&token, expected_user, &state.config.session_secret, now)
    else {
        return Ok(None);
    };
    let revoked = state
        .db
        .is_session_revoked(&payload.jti)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if revoked {
        return Ok(None);
    }
    Ok(Some(payload))
}

fn active_account_label(state: &AppState, email: Option<&str>) -> String {
    if let Some(ref u) = state.config.username {
        if let Some(e) = email.filter(|v| !v.is_empty()) {
            return format!("{u} ({e})");
        }
        return u.clone();
    }
    if let Some(e) = email.filter(|v| !v.is_empty()) {
        return e.to_string();
    }
    "Workspace User".to_string()
}

fn issue_full_session_response(
    state: &AppState,
    headers: &HeaderMap,
    ttl_secs: i64,
    next_path: &str,
    as_json: bool,
    clear_mfa: bool,
) -> Response {
    let now = now_unix_secs();
    let jti = generate_jti();
    let exp = now.saturating_add(ttl_secs);
    let user_claim = state.config.username.as_deref().unwrap_or("");

    let Some(token) = issue_session_token(user_claim, &jti, &state.config.session_secret, now, exp)
    else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    let secure = state.config.is_https(headers);
    let cookie_name = state.config.active_cookie_name(headers);

    let mut res = if as_json {
        json_response(
            StatusCode::OK,
            json!({ "ok": true, "mfa_required": false, "redirect": next_path }),
        )
    } else {
        redirect_response(StatusCode::SEE_OTHER, next_path)
    };
    res.headers_mut().append(
        header::SET_COOKIE,
        build_set_cookie_header(cookie_name, &token, ttl_secs, secure),
    );
    if clear_mfa {
        append_clear_mfa_cookies(res.headers_mut(), secure);
    }
    res
}

fn render_login_page_response(
    state: &AppState,
    status: StatusCode,
    next_path: &str,
    alert_type: Option<&str>,
    alert_message: Option<&str>,
    initial_mfa: bool,
    mfa_passkey_count: i64,
) -> Response {
    let profile_email = state.db.get_profile().ok().and_then(|p| p.email);
    let show_identifier = state.config.username.is_some() || profile_email.is_some();

    let html = state.ui.render_login_html(
        &state.config.auth_title,
        &state.config.auth_subtitle,
        show_identifier,
        state.config.default_duration_secs,
        next_path,
        alert_type,
        alert_message,
        initial_mfa,
        mfa_passkey_count,
    );
    let mut res = (status, html).into_response();
    add_no_store_headers(res.headers_mut());
    state.ui.apply_page_security_headers(res.headers_mut());
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    res
}

// =========================================================================
// STATIC ASSETS (/auth/assets/*)
// =========================================================================

async fn handle_login_css() -> Response {
    static_asset_response(LOGIN_CSS, "text/css; charset=utf-8")
}

async fn handle_theme_js() -> Response {
    static_asset_response(THEME_JS, "application/javascript; charset=utf-8")
}

async fn handle_webauthn_js() -> Response {
    static_asset_response(WEBAUTHN_JS, "application/javascript; charset=utf-8")
}

async fn handle_login_js() -> Response {
    static_asset_response(LOGIN_JS, "application/javascript; charset=utf-8")
}

async fn handle_security_js() -> Response {
    static_asset_response(SECURITY_JS, "application/javascript; charset=utf-8")
}

async fn handle_favicon_svg() -> Response {
    static_asset_response(FAVICON_SVG, "image/svg+xml; charset=utf-8")
}

// =========================================================================
// LOGIN & OPTIONAL 2FA MFA FLOW
// =========================================================================

async fn handle_login_page(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let next_path = validate_next_path(params.get("next").map(String::as_str));
    let now = now_unix_secs();

    match verify_request_session(&state, &headers, now) {
        Ok(Some(_)) => return redirect_response(StatusCode::FOUND, &next_path),
        Ok(None) => {}
        Err(code) => return code.into_response(),
    }

    let mut initial_mfa = false;
    let mut mfa_passkey_count = 0i64;
    if params.get("mfa").map(String::as_str) == Some("1")
        && let Some(raw_token) = state.config.extract_mfa_cookie(&headers)
        && let Ok(Some(_)) = state.db.get_pending_mfa(&sha256_hex(&raw_token), now)
    {
        initial_mfa = true;
        mfa_passkey_count = state.db.count_passkeys().unwrap_or(0);
    }

    let (alert_type, alert_message) = if params.get("logged_out").map(String::as_str) == Some("1") {
        (Some("success"), Some("Signed out successfully."))
    } else if let Some(err) = params.get("error").map(String::as_str) {
        let msg = match err {
            "ratelimit" => {
                "Too many failed attempts. Please wait a few minutes before trying again."
            }
            "csrf" => "Request rejected for security reasons. Reload the page and try again.",
            "mfa_locked" => "Too many failed verification attempts. Please sign in again.",
            _ => "Invalid credentials. Check your details and try again.",
        };
        (Some("error"), Some(msg))
    } else {
        (None, None)
    };

    render_login_page_response(
        &state,
        StatusCode::OK,
        &next_path,
        alert_type,
        alert_message,
        initial_mfa,
        mfa_passkey_count,
    )
}

#[derive(Debug, Deserialize)]
struct LoginInput {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    next: Option<String>,
    #[serde(default)]
    duration: Option<String>,
}

fn parse_login_body(headers: &HeaderMap, body: &Bytes) -> LoginInput {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    if ct.contains("application/json") {
        return serde_json::from_slice::<LoginInput>(body).unwrap_or(LoginInput {
            username: String::new(),
            password: String::new(),
            next: None,
            duration: None,
        });
    }

    let mut username = String::new();
    let mut password = String::new();
    let mut next: Option<String> = None;
    let mut duration: Option<String> = None;
    for (k, v) in url::form_urlencoded::parse(body) {
        match k.as_ref() {
            "username" => username = v.into_owned(),
            "password" => password = v.into_owned(),
            "next" => next = Some(v.into_owned()),
            "duration" => duration = Some(v.into_owned()),
            _ => {}
        }
    }
    LoginInput {
        username,
        password,
        next,
        duration,
    }
}

async fn handle_login_submit(
    State(state): State<Arc<AppState>>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let input = parse_login_body(&headers, &body);
    let next_path = validate_next_path(input.next.as_deref());

    if !state.config.check_csrf(&headers) {
        let msg = "Request rejected for security reasons. Reload the page and try again.";
        if wants_json(&headers) || !wants_html(&headers) {
            return json_response(StatusCode::FORBIDDEN, json!({ "ok": false, "error": msg }));
        }
        return render_login_page_response(
            &state,
            StatusCode::FORBIDDEN,
            &next_path,
            Some("error"),
            Some(msg),
            false,
            0,
        );
    }

    let peer_ip = peer_ip_from_extensions(&extensions);
    let client_ip = state.config.extract_client_ip(&headers, peer_ip);
    let ip_key = rate_limit_key(client_ip);
    let now = now_unix_secs();

    match state.db.check_rate_limit(&ip_key, now) {
        Ok(Some(retry_after)) => {
            let msg = "Too many failed attempts. Please wait a few minutes before trying again.";
            let mut res = if wants_json(&headers) || !wants_html(&headers) {
                json_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    json!({ "ok": false, "error": msg, "retry_after": retry_after }),
                )
            } else {
                render_login_page_response(
                    &state,
                    StatusCode::TOO_MANY_REQUESTS,
                    &next_path,
                    Some("error"),
                    Some(msg),
                    false,
                    0,
                )
            };
            if let Ok(ra) = HeaderValue::from_str(&retry_after.to_string()) {
                res.headers_mut().insert(header::RETRY_AFTER, ra);
            }
            return res;
        }
        Ok(None) => {}
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }

    let profile = match state.db.get_profile() {
        Ok(p) => p,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };

    let verified = match state
        .argon2
        .verify_credentials(
            state.config.username.clone(),
            profile.email.clone(),
            state.config.password_hash.clone(),
            input.username,
            input.password,
        )
        .await
    {
        Ok(ok) => ok,
        Err(_) => {
            let mut res = json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({ "ok": false, "error": "Authentication service is busy. Please try again in a few seconds." }),
            );
            res.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("2"));
            return res;
        }
    };

    if !verified {
        let _ = state.db.record_failed_attempt(&ip_key, now);
        let msg = if state.config.username.is_some() || profile.email.is_some() {
            "Invalid username, email, or password. Check your credentials and try again."
        } else {
            "Invalid password. Check your credentials and try again."
        };
        if wants_json(&headers) || !wants_html(&headers) {
            return json_response(
                StatusCode::UNAUTHORIZED,
                json!({ "ok": false, "error": msg }),
            );
        }
        return render_login_page_response(
            &state,
            StatusCode::UNAUTHORIZED,
            &next_path,
            Some("error"),
            Some(msg),
            false,
            0,
        );
    }

    let _ = state.db.clear_rate_limit(&ip_key);
    let ttl_secs = resolve_duration_secs(
        input.duration.as_deref(),
        state.config.default_duration_secs,
    );

    // 100% optional 2FA: if totp_enabled is false, issue full session immediately
    if !profile.totp_enabled {
        return issue_full_session_response(
            &state,
            &headers,
            ttl_secs,
            &next_path,
            wants_json(&headers),
            true,
        );
    }

    let raw_mfa_token = generate_random_token_hex();
    let token_hash = sha256_hex(&raw_mfa_token);
    let mfa_exp = now.saturating_add(PENDING_MFA_TTL_SECS);
    if state
        .db
        .create_pending_mfa(&token_hash, ttl_secs, &next_path, now, mfa_exp)
        .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    let passkey_count = state.db.count_passkeys().unwrap_or(0);
    let secure = state.config.is_https(&headers);
    let mfa_cookie_name = state.config.active_mfa_cookie_name(&headers);
    let mfa_redirect = if next_path == "/" {
        "/auth/login?mfa=1".to_string()
    } else {
        let encoded: String = url::form_urlencoded::byte_serialize(next_path.as_bytes()).collect();
        format!("/auth/login?mfa=1&next={encoded}")
    };

    let mut res = if wants_json(&headers) {
        json_response(
            StatusCode::OK,
            json!({
                "ok": true,
                "mfa_required": true,
                "passkey_count": passkey_count,
                "redirect": mfa_redirect
            }),
        )
    } else {
        redirect_response(StatusCode::SEE_OTHER, &mfa_redirect)
    };
    res.headers_mut().append(
        header::SET_COOKIE,
        build_set_cookie_header(
            mfa_cookie_name,
            &raw_mfa_token,
            PENDING_MFA_TTL_SECS,
            secure,
        ),
    );
    res
}

#[derive(Debug, Deserialize)]
struct MfaCodeInput {
    #[serde(default)]
    code: String,
}

fn parse_mfa_body(headers: &HeaderMap, body: &Bytes) -> MfaCodeInput {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    if ct.contains("application/json") {
        return serde_json::from_slice::<MfaCodeInput>(body).unwrap_or(MfaCodeInput {
            code: String::new(),
        });
    }

    let mut code = String::new();
    for (k, v) in url::form_urlencoded::parse(body) {
        if k.as_ref() == "code" {
            code = v.into_owned();
        }
    }
    MfaCodeInput { code }
}

async fn handle_mfa_submit(
    State(state): State<Arc<AppState>>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.config.check_csrf(&headers) {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({ "ok": false, "error": "Request rejected for security reasons." }),
        );
    }

    let peer_ip = peer_ip_from_extensions(&extensions);
    let client_ip = state.config.extract_client_ip(&headers, peer_ip);
    let ip_key = rate_limit_key(client_ip);
    let now = now_unix_secs();

    match state.db.check_rate_limit(&ip_key, now) {
        Ok(Some(retry_after)) => {
            let mut res = json_response(
                StatusCode::TOO_MANY_REQUESTS,
                json!({
                    "ok": false,
                    "error": "Too many failed attempts. Please wait a few minutes before trying again.",
                    "retry_after": retry_after
                }),
            );
            if let Ok(ra) = HeaderValue::from_str(&retry_after.to_string()) {
                res.headers_mut().insert(header::RETRY_AFTER, ra);
            }
            return res;
        }
        Ok(None) => {}
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }

    let Some(raw_token) = state.config.extract_mfa_cookie(&headers) else {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "ok": false, "error": "Two-factor session expired. Please sign in again.", "locked_out": true }),
        );
    };
    let token_hash = sha256_hex(&raw_token);
    let pending = match state.db.get_pending_mfa(&token_hash, now) {
        Ok(Some(rec)) => rec,
        Ok(None) => {
            let secure = state.config.is_https(&headers);
            let mut res = json_response(
                StatusCode::UNAUTHORIZED,
                json!({ "ok": false, "error": "Two-factor session expired. Please sign in again.", "locked_out": true }),
            );
            append_clear_mfa_cookies(res.headers_mut(), secure);
            return res;
        }
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };

    let input = parse_mfa_body(&headers, &body);
    let code = input.code.trim();
    if code.is_empty() || code.len() > 64 {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Verification code is required." }),
        );
    }

    let profile = match state.db.get_profile() {
        Ok(p) => p,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };

    let mut accepted = false;
    if profile.totp_enabled
        && let Some(ref secret_enc) = profile.totp_secret_enc
        && let Ok(secret_b32) = decrypt_totp_secret(secret_enc, &state.config.session_secret)
        && let Some(matched_step) = verify_totp_step(&secret_b32, code, profile.totp_last_step, now)
    {
        accepted = state.db.claim_totp_step(matched_step).unwrap_or(false);
    }

    if !accepted {
        let rc_hash = hash_recovery_code(code, &state.config.session_secret);
        accepted = state
            .db
            .consume_recovery_code(&rc_hash, now)
            .unwrap_or(false);
    }

    if !accepted {
        let _ = state.db.record_failed_attempt(&ip_key, now);
        let attempts = state
            .db
            .increment_pending_mfa_failures(&pending.token_hash)
            .unwrap_or(pending.failed_attempts + 1);
        if attempts >= MAX_MFA_ATTEMPTS {
            let _ = state.db.delete_pending_mfa(&pending.token_hash);
            let secure = state.config.is_https(&headers);
            let mut res = if wants_json(&headers) || !wants_html(&headers) {
                json_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    json!({
                        "ok": false,
                        "locked_out": true,
                        "error": "Too many failed verification attempts. Please sign in again."
                    }),
                )
            } else {
                redirect_response(StatusCode::SEE_OTHER, "/auth/login?error=mfa_locked")
            };
            append_clear_mfa_cookies(res.headers_mut(), secure);
            return res;
        }

        let remaining = (MAX_MFA_ATTEMPTS - attempts).max(0);
        if wants_json(&headers) || !wants_html(&headers) {
            return json_response(
                StatusCode::UNAUTHORIZED,
                json!({
                    "ok": false,
                    "error": "Invalid verification code.",
                    "attempts_remaining": remaining
                }),
            );
        }
        let passkey_count = state.db.count_passkeys().unwrap_or(0);
        return render_login_page_response(
            &state,
            StatusCode::UNAUTHORIZED,
            &pending.next_path,
            Some("error"),
            Some("Invalid verification code."),
            true,
            passkey_count,
        );
    }

    let _ = state.db.clear_rate_limit(&ip_key);
    let _ = state.db.delete_pending_mfa(&pending.token_hash);
    issue_full_session_response(
        &state,
        &headers,
        pending.requested_ttl_secs,
        &pending.next_path,
        wants_json(&headers),
        true,
    )
}

async fn handle_mfa_cancel(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !state.config.check_csrf(&headers) {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({ "ok": false, "error": "Request rejected for security reasons." }),
        );
    }
    if let Some(raw_token) = state.config.extract_mfa_cookie(&headers) {
        let _ = state.db.delete_pending_mfa(&sha256_hex(&raw_token));
    }
    let secure = state.config.is_https(&headers);
    let mut res = json_response(StatusCode::OK, json!({ "ok": true }));
    append_clear_mfa_cookies(res.headers_mut(), secure);
    res
}

async fn handle_mfa_passkey_options(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !state.config.check_csrf(&headers) {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({ "ok": false, "error": "Request rejected for security reasons." }),
        );
    }
    let now = now_unix_secs();
    let Some(raw_token) = state.config.extract_mfa_cookie(&headers) else {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "ok": false, "error": "Two-factor session expired. Please sign in again." }),
        );
    };
    if !matches!(
        state.db.get_pending_mfa(&sha256_hex(&raw_token), now),
        Ok(Some(_))
    ) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "ok": false, "error": "Two-factor session expired. Please sign in again." }),
        );
    }

    let (core, rp_id) = match build_webauthn_core(&state.config, &headers) {
        Ok(v) => v,
        Err(msg) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "ok": false, "error": msg }),
            );
        }
    };

    let creds: Vec<Credential> = state
        .db
        .list_passkey_credentials_json()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|raw| serde_json::from_str::<Credential>(&raw).ok())
        .collect();
    if creds.is_empty() {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "No passkeys registered for this account." }),
        );
    }

    let (rcr, auth_state) = match start_mfa_passkey_auth_options(&core, creds) {
        Ok(v) => v,
        Err(msg) => {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "ok": false, "error": msg }),
            );
        }
    };

    let challenge_id = Uuid::new_v4().to_string();
    let Ok(state_json) = serde_json::to_string(&auth_state) else {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Failed to store challenge." }),
        );
    };
    if state
        .db
        .store_challenge(
            &challenge_id,
            "mfa",
            &state_json,
            None,
            None,
            now,
            now.saturating_add(WEBAUTHN_CHALLENGE_TTL_SECS),
        )
        .is_err()
    {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Failed to store challenge." }),
        );
    }

    let mut options = serde_json::to_value(&rcr.public_key).unwrap_or_default();
    if let Some(obj) = options.as_object_mut() {
        obj.insert("rpId".to_string(), json!(&rp_id));
    }

    json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "options": options,
            "challenge_id": challenge_id,
            "rpId": rp_id
        }),
    )
}

#[derive(Debug, Deserialize)]
struct PasskeyMfaVerifyPayload {
    challenge_id: String,
    credential: serde_json::Value,
}

async fn handle_mfa_passkey_verify(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.config.check_csrf(&headers) {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({ "ok": false, "error": "Request rejected for security reasons." }),
        );
    }

    let now = now_unix_secs();
    let Some(raw_token) = state.config.extract_mfa_cookie(&headers) else {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "ok": false, "error": "Two-factor session expired. Please sign in again." }),
        );
    };
    let token_hash = sha256_hex(&raw_token);
    let Ok(Some(pending)) = state.db.get_pending_mfa(&token_hash, now) else {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "ok": false, "error": "Two-factor session expired. Please sign in again." }),
        );
    };

    let Ok(payload) = serde_json::from_slice::<PasskeyMfaVerifyPayload>(&body) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Invalid passkey verification payload." }),
        );
    };

    let Ok(Some(stored_challenge)) =
        state
            .db
            .take_challenge(payload.challenge_id.trim(), "mfa", now)
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Passkey challenge expired or invalid." }),
        );
    };

    let Ok(auth_state) = serde_json::from_str::<AuthenticationState>(&stored_challenge.state_json)
    else {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Corrupted passkey challenge state." }),
        );
    };

    let Ok(pkc) = serde_json::from_value::<PublicKeyCredential>(payload.credential) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Invalid passkey assertion payload." }),
        );
    };

    let cred_id_b64 = base64url_encode(pkc.raw_id.as_ref());
    let Ok(Some(stored_pk)) = state.db.get_passkey(&cred_id_b64) else {
        return json_response(
            StatusCode::NOT_FOUND,
            json!({ "ok": false, "error": "Unknown passkey credential." }),
        );
    };

    let Ok(mut cred) = serde_json::from_str::<Credential>(&stored_pk.credential_json) else {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Stored passkey record unreadable." }),
        );
    };

    let (core, _) = match build_webauthn_core(&state.config, &headers) {
        Ok(v) => v,
        Err(msg) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "ok": false, "error": msg }),
            );
        }
    };

    let auth_result = match core.authenticate_single_credential(&pkc, &auth_state, &cred) {
        Ok(r) => r,
        Err(_) => {
            return json_response(
                StatusCode::UNAUTHORIZED,
                json!({ "ok": false, "error": "Passkey verification failed." }),
            );
        }
    };

    if auth_result.needs_update() {
        cred.counter = auth_result.counter();
        cred.backup_state = auth_result.backup_state();
        cred.backup_eligible = auth_result.backup_eligible();
    }
    if let Ok(updated_json) = serde_json::to_string(&cred) {
        let _ = state
            .db
            .update_passkey_usage(&stored_pk.id, &updated_json, now);
    }

    let _ = state.db.delete_pending_mfa(&pending.token_hash);
    issue_full_session_response(
        &state,
        &headers,
        pending.requested_ttl_secs,
        &pending.next_path,
        true,
        true,
    )
}

// =========================================================================
// DISCOVERABLE PASSKEY PRIMARY LOGIN
// =========================================================================

#[derive(Debug, Default, Deserialize)]
struct PasskeyLoginOptionsPayload {
    #[serde(default)]
    duration: Option<String>,
    #[serde(default)]
    next: Option<String>,
}

async fn handle_passkey_login_options(
    State(state): State<Arc<AppState>>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.config.check_csrf(&headers) {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({ "ok": false, "error": "Request rejected for security reasons." }),
        );
    }

    let peer_ip = peer_ip_from_extensions(&extensions);
    let client_ip = state.config.extract_client_ip(&headers, peer_ip);
    let ip_key = rate_limit_key(client_ip);
    let now = now_unix_secs();

    match state.db.check_rate_limit(&ip_key, now) {
        Ok(Some(retry_after)) => {
            let mut res = json_response(
                StatusCode::TOO_MANY_REQUESTS,
                json!({
                    "ok": false,
                    "error": "Too many failed attempts. Please wait a few minutes before trying again.",
                    "retry_after": retry_after
                }),
            );
            if let Ok(ra) = HeaderValue::from_str(&retry_after.to_string()) {
                res.headers_mut().insert(header::RETRY_AFTER, ra);
            }
            return res;
        }
        Ok(None) => {}
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }

    let req_payload = if body.is_empty() {
        PasskeyLoginOptionsPayload::default()
    } else {
        serde_json::from_slice::<PasskeyLoginOptionsPayload>(&body).unwrap_or_default()
    };

    let (core, rp_id) = match build_webauthn_core(&state.config, &headers) {
        Ok(v) => v,
        Err(msg) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "ok": false, "error": msg }),
            );
        }
    };

    let (rcr, auth_state) = match start_discoverable_auth_options(&core) {
        Ok(v) => v,
        Err(msg) => {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "ok": false, "error": msg }),
            );
        }
    };

    let challenge_id = Uuid::new_v4().to_string();
    let Ok(state_json) = serde_json::to_string(&auth_state) else {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Failed to store challenge." }),
        );
    };
    let safe_next = validate_next_path(req_payload.next.as_deref());
    if state
        .db
        .store_challenge(
            &challenge_id,
            "login",
            &state_json,
            req_payload.duration.as_deref(),
            Some(&safe_next),
            now,
            now.saturating_add(WEBAUTHN_CHALLENGE_TTL_SECS),
        )
        .is_err()
    {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Failed to store challenge." }),
        );
    }

    let mut options = serde_json::to_value(&rcr.public_key).unwrap_or_default();
    if let Some(obj) = options.as_object_mut() {
        obj.entry("allowCredentials").or_insert_with(|| json!([]));
        obj.insert("rpId".to_string(), json!(&rp_id));
    }

    json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "options": options,
            "challenge_id": challenge_id,
            "rpId": rp_id
        }),
    )
}

#[derive(Debug, Deserialize)]
struct PasskeyLoginVerifyPayload {
    challenge_id: String,
    credential: serde_json::Value,
    #[serde(default)]
    duration: Option<String>,
    #[serde(default)]
    next: Option<String>,
}

async fn handle_passkey_login_verify(
    State(state): State<Arc<AppState>>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.config.check_csrf(&headers) {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({ "ok": false, "error": "Request rejected for security reasons." }),
        );
    }

    let peer_ip = peer_ip_from_extensions(&extensions);
    let client_ip = state.config.extract_client_ip(&headers, peer_ip);
    let ip_key = rate_limit_key(client_ip);
    let now = now_unix_secs();

    match state.db.check_rate_limit(&ip_key, now) {
        Ok(Some(retry_after)) => {
            let mut res = json_response(
                StatusCode::TOO_MANY_REQUESTS,
                json!({
                    "ok": false,
                    "error": "Too many failed attempts. Please wait a few minutes before trying again.",
                    "retry_after": retry_after
                }),
            );
            if let Ok(ra) = HeaderValue::from_str(&retry_after.to_string()) {
                res.headers_mut().insert(header::RETRY_AFTER, ra);
            }
            return res;
        }
        Ok(None) => {}
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }

    let Ok(payload) = serde_json::from_slice::<PasskeyLoginVerifyPayload>(&body) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Invalid passkey login payload." }),
        );
    };

    let Ok(Some(stored_challenge)) =
        state
            .db
            .take_challenge(payload.challenge_id.trim(), "login", now)
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Passkey challenge expired or invalid." }),
        );
    };

    let Ok(auth_state) = serde_json::from_str::<AuthenticationState>(&stored_challenge.state_json)
    else {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Corrupted passkey challenge state." }),
        );
    };

    let Ok(pkc) = serde_json::from_value::<PublicKeyCredential>(payload.credential) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Invalid passkey assertion payload." }),
        );
    };

    let cred_id_b64 = base64url_encode(pkc.raw_id.as_ref());
    // Explicit HTTP 404 on unknown credential so the client triggers WebAuthn Signal API cleanup
    let Ok(Some(stored_pk)) = state.db.get_passkey(&cred_id_b64) else {
        let _ = state.db.record_failed_attempt(&ip_key, now);
        return json_response(
            StatusCode::NOT_FOUND,
            json!({ "ok": false, "error": "Unknown passkey credential." }),
        );
    };

    let Ok(mut cred) = serde_json::from_str::<Credential>(&stored_pk.credential_json) else {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Stored passkey record unreadable." }),
        );
    };

    let (core, _) = match build_webauthn_core(&state.config, &headers) {
        Ok(v) => v,
        Err(msg) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "ok": false, "error": msg }),
            );
        }
    };

    let auth_result = match core.authenticate_single_credential(&pkc, &auth_state, &cred) {
        Ok(r) => r,
        Err(_) => {
            let _ = state.db.record_failed_attempt(&ip_key, now);
            return json_response(
                StatusCode::UNAUTHORIZED,
                json!({ "ok": false, "error": "Passkey verification failed." }),
            );
        }
    };

    if auth_result.needs_update() {
        cred.counter = auth_result.counter();
        cred.backup_state = auth_result.backup_state();
        cred.backup_eligible = auth_result.backup_eligible();
    }
    if let Ok(updated_json) = serde_json::to_string(&cred) {
        let _ = state
            .db
            .update_passkey_usage(&stored_pk.id, &updated_json, now);
    }

    let _ = state.db.clear_rate_limit(&ip_key);
    let chosen_duration = payload
        .duration
        .as_deref()
        .or(stored_challenge.duration.as_deref());
    let ttl_secs = resolve_duration_secs(chosen_duration, state.config.default_duration_secs);
    let next_path = validate_next_path(
        payload
            .next
            .as_deref()
            .or(stored_challenge.next_path.as_deref()),
    );

    issue_full_session_response(&state, &headers, ttl_secs, &next_path, true, true)
}

// =========================================================================
// LOGOUT
// =========================================================================

async fn handle_logout_page(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let now = now_unix_secs();
    match verify_request_session(&state, &headers, now) {
        Ok(Some(_)) => {
            let html = state.ui.render_logout_html(&state.config.auth_title);
            let mut res = (StatusCode::OK, html).into_response();
            add_no_store_headers(res.headers_mut());
            state.ui.apply_page_security_headers(res.headers_mut());
            res.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            res
        }
        Ok(None) => redirect_response(StatusCode::FOUND, "/auth/login"),
        Err(code) => code.into_response(),
    }
}

async fn handle_logout_submit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    _body: Bytes,
) -> Response {
    if !state.config.check_csrf(&headers) {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({ "ok": false, "error": "Request rejected for security reasons." }),
        );
    }

    let now = now_unix_secs();
    let expected_user = state.config.username.as_deref().unwrap_or("");

    if let Some(token) = state.config.extract_session_cookie(&headers)
        && let Some(payload) =
            verify_session_token(&token, expected_user, &state.config.session_secret, now)
        && state
            .db
            .revoke_session(&payload.jti, payload.exp, now)
            .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    if let Some(raw_mfa) = state.config.extract_mfa_cookie(&headers) {
        let _ = state.db.delete_pending_mfa(&sha256_hex(&raw_mfa));
    }

    let secure = state.config.is_https(&headers);
    let redirect_target = "/auth/login?logged_out=1";
    let mut res = if wants_json(&headers) {
        json_response(
            StatusCode::OK,
            json!({ "ok": true, "redirect": redirect_target }),
        )
    } else {
        redirect_response(StatusCode::SEE_OTHER, redirect_target)
    };

    if secure {
        res.headers_mut().append(
            header::SET_COOKIE,
            build_set_cookie_header(SECURE_COOKIE_NAME, "", 0, true),
        );
    }
    res.headers_mut().append(
        header::SET_COOKIE,
        build_set_cookie_header(PLAIN_COOKIE_NAME, "", 0, false),
    );
    append_clear_mfa_cookies(res.headers_mut(), secure);
    res
}

// =========================================================================
// AUTHENTICATED SELF-SERVICE SECURITY (/auth/security & /auth/security/*)
// =========================================================================

fn require_authenticated_json(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<SessionPayload, Response> {
    let now = now_unix_secs();
    match verify_request_session(state, headers, now) {
        Ok(Some(payload)) => Ok(payload),
        Ok(None) => Err(json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "ok": false, "error": "Authentication required." }),
        )),
        Err(code) => Err(code.into_response()),
    }
}

async fn handle_security_page(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let now = now_unix_secs();
    match verify_request_session(&state, &headers, now) {
        Ok(Some(_)) => {
            let email = state.db.get_profile().ok().and_then(|p| p.email);
            let label = active_account_label(&state, email.as_deref());
            let html = state
                .ui
                .render_security_html(&state.config.auth_title, &label);
            let mut res = (StatusCode::OK, html).into_response();
            add_no_store_headers(res.headers_mut());
            state.ui.apply_page_security_headers(res.headers_mut());
            res.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            res
        }
        Ok(None) => redirect_response(StatusCode::FOUND, "/auth/login?next=%2Fauth%2Fsecurity"),
        Err(code) => code.into_response(),
    }
}

async fn handle_security_state(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(res) = require_authenticated_json(&state, &headers) {
        return res;
    }

    let profile = match state.db.get_profile() {
        Ok(p) => p,
        Err(_) => {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "ok": false, "error": "Failed to load security profile." }),
            );
        }
    };
    let user_uuid = match state.db.ensure_passkey_uuid() {
        Ok(u) => u,
        Err(_) => {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "ok": false, "error": "Failed to resolve passkey identity." }),
            );
        }
    };
    let passkeys = state.db.list_passkeys().unwrap_or_default();
    let recovery_remaining = state.db.count_remaining_recovery_codes().unwrap_or(0);
    let rp_id = build_webauthn_core(&state.config, &headers)
        .map(|(_, id)| id)
        .ok();

    json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "username": state.config.username,
            "email": profile.email,
            "totp_enabled": profile.totp_enabled,
            "recovery_codes_remaining": recovery_remaining,
            "passkeys": passkeys,
            "rpId": rp_id,
            "passkeyUserId": passkey_user_id_b64url(&user_uuid)
        }),
    )
}

#[derive(Debug, Deserialize)]
struct UpdateEmailPayload {
    #[serde(default)]
    email: String,
}

async fn handle_security_email(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.config.check_csrf(&headers) {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({ "ok": false, "error": "Request rejected for security reasons." }),
        );
    }
    if let Err(res) = require_authenticated_json(&state, &headers) {
        return res;
    }

    let Ok(payload) = serde_json::from_slice::<UpdateEmailPayload>(&body) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Invalid JSON payload." }),
        );
    };

    let trimmed = payload.email.trim();
    let next_email = if trimmed.is_empty() {
        None
    } else {
        match normalize_optional_email(trimmed) {
            Some(valid) => Some(valid),
            None => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "ok": false, "error": "Enter a valid email address." }),
                );
            }
        }
    };

    if state.db.update_email(next_email.as_deref()).is_err() {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Failed to update email alias." }),
        );
    }

    let rp_id = build_webauthn_core(&state.config, &headers)
        .map(|(_, id)| id)
        .ok();
    let user_uuid = state
        .db
        .ensure_passkey_uuid()
        .unwrap_or_else(|_| Uuid::nil());
    let display_name = state
        .config
        .username
        .clone()
        .or_else(|| next_email.clone())
        .unwrap_or_else(|| "Stirling-PDF".to_string());
    let account_name = next_email
        .clone()
        .or_else(|| state.config.username.clone())
        .unwrap_or_else(|| "stirling-pdf".to_string());

    json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "email": next_email,
            "rpId": rp_id,
            "passkeyUserId": passkey_user_id_b64url(&user_uuid),
            "accountName": account_name,
            "displayName": display_name
        }),
    )
}

async fn handle_security_totp_start(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !state.config.check_csrf(&headers) {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({ "ok": false, "error": "Request rejected for security reasons." }),
        );
    }
    if let Err(res) = require_authenticated_json(&state, &headers) {
        return res;
    }

    let profile = match state.db.get_profile() {
        Ok(p) => p,
        Err(_) => {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "ok": false, "error": "Failed to load profile." }),
            );
        }
    };

    let secret = generate_totp_secret_base32();
    let Ok(encrypted) = encrypt_totp_secret(&secret, &state.config.session_secret) else {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Failed to initialize 2FA setup." }),
        );
    };

    if state.db.set_totp_pending_secret(&encrypted).is_err() {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Failed to save pending 2FA secret." }),
        );
    }

    let account_label = profile
        .email
        .as_deref()
        .filter(|e| !e.is_empty())
        .or(state.config.username.as_deref())
        .unwrap_or("stirling-pdf");
    let otpauth_uri =
        build_otpauth_uri_with_issuer(&state.config.auth_title, account_label, &secret);
    let Ok(qr_svg) = generate_qr_svg(&otpauth_uri) else {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Failed to render QR code." }),
        );
    };
    let qr_data_uri = svg_to_data_uri(&qr_svg);

    json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "secret": secret,
            "otpauth_uri": otpauth_uri,
            "qr_data_uri": qr_data_uri
        }),
    )
}

#[derive(Debug, Deserialize)]
struct TotpConfirmPayload {
    #[serde(default)]
    code: String,
}

async fn handle_security_totp_confirm(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.config.check_csrf(&headers) {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({ "ok": false, "error": "Request rejected for security reasons." }),
        );
    }
    if let Err(res) = require_authenticated_json(&state, &headers) {
        return res;
    }

    let Ok(payload) = serde_json::from_slice::<TotpConfirmPayload>(&body) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Invalid JSON payload." }),
        );
    };

    let Ok(profile) = state.db.get_profile() else {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Failed to load profile." }),
        );
    };
    let Some(pending_enc) = profile.totp_pending_secret_enc else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Start 2FA setup first before confirming." }),
        );
    };
    let Ok(secret_b32) = decrypt_totp_secret(&pending_enc, &state.config.session_secret) else {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Could not read pending 2FA secret." }),
        );
    };

    let now = now_unix_secs();
    let Some(matched_step) = verify_totp_step(&secret_b32, &payload.code, None, now) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Invalid 6-digit verification code." }),
        );
    };

    let recovery_codes = generate_recovery_codes();
    let hashes: Vec<String> = recovery_codes
        .iter()
        .map(|c| hash_recovery_code(c, &state.config.session_secret))
        .collect();

    if state
        .db
        .activate_totp(&pending_enc, matched_step, &hashes)
        .is_err()
    {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Failed to enable 2FA." }),
        );
    }

    json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "enabled": true,
            "recovery_codes": recovery_codes
        }),
    )
}

#[derive(Debug, Deserialize)]
struct TotpDisablePayload {
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

async fn handle_security_totp_disable(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.config.check_csrf(&headers) {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({ "ok": false, "error": "Request rejected for security reasons." }),
        );
    }
    if let Err(res) = require_authenticated_json(&state, &headers) {
        return res;
    }

    let Ok(payload) = serde_json::from_slice::<TotpDisablePayload>(&body) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Invalid JSON payload." }),
        );
    };

    let Ok(profile) = state.db.get_profile() else {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Failed to load profile." }),
        );
    };

    if !profile.totp_enabled {
        return json_response(StatusCode::OK, json!({ "ok": true, "enabled": false }));
    }

    let mut authorized = false;
    if let Some(pw) = payload.password.as_deref().filter(|s| !s.is_empty()) {
        authorized = state
            .argon2
            .verify_password_only(state.config.password_hash.clone(), pw.to_string())
            .await
            .unwrap_or(false);
    }

    if !authorized
        && let (Some(code), Some(secret_enc)) = (
            payload.code.as_deref().filter(|s| !s.trim().is_empty()),
            profile.totp_secret_enc.as_deref(),
        )
        && let Ok(secret_b32) = decrypt_totp_secret(secret_enc, &state.config.session_secret)
    {
        let now = now_unix_secs();
        if verify_totp_step(&secret_b32, code, profile.totp_last_step, now).is_some() {
            authorized = true;
        }
    }

    if !authorized {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({
                "ok": false,
                "error": "Current password or valid 6-digit TOTP code is required to disable 2FA."
            }),
        );
    }

    if state.db.disable_totp().is_err() {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Failed to disable 2FA." }),
        );
    }

    json_response(StatusCode::OK, json!({ "ok": true, "enabled": false }))
}

async fn handle_security_passkey_register_options(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !state.config.check_csrf(&headers) {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({ "ok": false, "error": "Request rejected for security reasons." }),
        );
    }
    if let Err(res) = require_authenticated_json(&state, &headers) {
        return res;
    }

    let (core, rp_id) = match build_webauthn_core(&state.config, &headers) {
        Ok(v) => v,
        Err(msg) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "ok": false, "error": msg }),
            );
        }
    };

    let Ok(user_uuid) = state.db.ensure_passkey_uuid() else {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Failed to initialize passkey identity." }),
        );
    };
    let profile = state.db.get_profile().ok();
    let exclude_ids: Vec<CredentialID> = state
        .db
        .list_passkey_credentials_json()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|raw| serde_json::from_str::<Credential>(&raw).ok())
        .map(|c| c.cred_id)
        .collect();

    let email = profile.as_ref().and_then(|p| p.email.as_deref());
    let user_name = email
        .filter(|e| !e.is_empty())
        .or(state.config.username.as_deref())
        .unwrap_or("stirling-pdf");
    let display_name = state
        .config
        .username
        .as_deref()
        .or(email)
        .unwrap_or("Stirling-PDF");

    let (ccr, reg_state) = match start_passkey_registration_options(
        &core,
        user_uuid,
        user_name,
        display_name,
        exclude_ids,
    ) {
        Ok(v) => v,
        Err(msg) => {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "ok": false, "error": msg }),
            );
        }
    };

    let now = now_unix_secs();
    let challenge_id = Uuid::new_v4().to_string();
    let Ok(state_json) = serde_json::to_string(&reg_state) else {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Failed to store registration challenge." }),
        );
    };
    if state
        .db
        .store_challenge(
            &challenge_id,
            "register",
            &state_json,
            None,
            None,
            now,
            now.saturating_add(WEBAUTHN_CHALLENGE_TTL_SECS),
        )
        .is_err()
    {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Failed to store registration challenge." }),
        );
    }

    let mut options = serde_json::to_value(&ccr.public_key).unwrap_or_default();
    if let Some(sel) = options
        .get_mut("authenticatorSelection")
        .and_then(|v| v.as_object_mut())
    {
        sel.entry("residentKey")
            .or_insert_with(|| json!("required"));
    }

    json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "options": options,
            "challenge_id": challenge_id,
            "rpId": rp_id,
            "passkeyUserId": passkey_user_id_b64url(&user_uuid)
        }),
    )
}

#[derive(Debug, Deserialize)]
struct PasskeyRegisterVerifyPayload {
    challenge_id: String,
    credential: serde_json::Value,
    #[serde(default)]
    name: Option<String>,
}

async fn handle_security_passkey_register_verify(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.config.check_csrf(&headers) {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({ "ok": false, "error": "Request rejected for security reasons." }),
        );
    }
    if let Err(res) = require_authenticated_json(&state, &headers) {
        return res;
    }

    let Ok(payload) = serde_json::from_slice::<PasskeyRegisterVerifyPayload>(&body) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Invalid passkey registration payload." }),
        );
    };

    let now = now_unix_secs();
    let Ok(Some(stored_challenge)) =
        state
            .db
            .take_challenge(payload.challenge_id.trim(), "register", now)
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Registration challenge expired or invalid." }),
        );
    };

    let Ok(reg_state) = serde_json::from_str::<RegistrationState>(&stored_challenge.state_json)
    else {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Corrupted registration state." }),
        );
    };

    let Ok(reg_cred) = serde_json::from_value::<RegisterPublicKeyCredential>(payload.credential)
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Invalid passkey attestation payload." }),
        );
    };

    let (core, rp_id) = match build_webauthn_core(&state.config, &headers) {
        Ok(v) => v,
        Err(msg) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "ok": false, "error": msg }),
            );
        }
    };

    let credential = match core.register_credential(&reg_cred, &reg_state, None) {
        Ok(c) => c,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "ok": false, "error": "Passkey registration verification failed." }),
            );
        }
    };

    let cred_id_b64 = base64url_encode(credential.cred_id.as_ref());
    let Ok(cred_json) = serde_json::to_string(&credential) else {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Failed to serialize passkey." }),
        );
    };

    let name = sanitize_passkey_name(payload.name.as_deref());
    let aaguid = extract_aaguid(&credential, &reg_cred);
    let transports_json = extract_transports_json(&credential);
    let transports: Vec<String> = serde_json::from_str(&transports_json).unwrap_or_default();

    match state.db.insert_passkey(
        &cred_id_b64,
        &cred_json,
        &name,
        &aaguid,
        &transports_json,
        now,
    ) {
        Ok(true) => {}
        Ok(false) => {
            return json_response(
                StatusCode::CONFLICT,
                json!({ "ok": false, "error": "This passkey is already registered." }),
            );
        }
        Err(_) => {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "ok": false, "error": "Failed to save passkey." }),
            );
        }
    }

    let passkeys = state.db.list_passkeys().unwrap_or_default();
    let user_uuid = state
        .db
        .ensure_passkey_uuid()
        .unwrap_or_else(|_| Uuid::nil());

    json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "passkey": {
                "id": cred_id_b64,
                "name": name,
                "aaguid": aaguid,
                "transports": transports,
                "created_at": now,
                "last_used_at": null
            },
            "passkeys": passkeys,
            "rpId": rp_id,
            "passkeyUserId": passkey_user_id_b64url(&user_uuid)
        }),
    )
}

#[derive(Debug, Deserialize)]
struct PasskeyRenamePayload {
    id: String,
    name: String,
}

async fn handle_security_passkey_rename(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.config.check_csrf(&headers) {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({ "ok": false, "error": "Request rejected for security reasons." }),
        );
    }
    if let Err(res) = require_authenticated_json(&state, &headers) {
        return res;
    }

    let Ok(payload) = serde_json::from_slice::<PasskeyRenamePayload>(&body) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Invalid JSON payload." }),
        );
    };
    let cred_id = payload.id.trim();
    if !is_valid_base64url(cred_id) {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Invalid passkey ID." }),
        );
    }
    let clean_name = sanitize_passkey_name(Some(&payload.name));

    match state.db.rename_passkey(cred_id, &clean_name) {
        Ok(true) => {
            let passkeys = state.db.list_passkeys().unwrap_or_default();
            json_response(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "id": cred_id,
                    "name": clean_name,
                    "passkeys": passkeys
                }),
            )
        }
        Ok(false) => json_response(
            StatusCode::NOT_FOUND,
            json!({ "ok": false, "error": "Passkey not found." }),
        ),
        Err(_) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Failed to rename passkey." }),
        ),
    }
}

#[derive(Debug, Deserialize)]
struct PasskeyDeletePayload {
    id: String,
}

async fn handle_security_passkey_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.config.check_csrf(&headers) {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({ "ok": false, "error": "Request rejected for security reasons." }),
        );
    }
    if let Err(res) = require_authenticated_json(&state, &headers) {
        return res;
    }

    let Ok(payload) = serde_json::from_slice::<PasskeyDeletePayload>(&body) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Invalid JSON payload." }),
        );
    };
    let cred_id = payload.id.trim();
    if !is_valid_base64url(cred_id) {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "Invalid passkey ID." }),
        );
    }

    match state.db.delete_passkey(cred_id) {
        Ok(true) => {
            let passkeys = state.db.list_passkeys().unwrap_or_default();
            let rp_id = build_webauthn_core(&state.config, &headers)
                .map(|(_, id)| id)
                .ok();
            let user_uuid = state
                .db
                .ensure_passkey_uuid()
                .unwrap_or_else(|_| Uuid::nil());
            json_response(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "passkeys": passkeys,
                    "rpId": rp_id,
                    "passkeyUserId": passkey_user_id_b64url(&user_uuid)
                }),
            )
        }
        Ok(false) => json_response(
            StatusCode::NOT_FOUND,
            json!({ "ok": false, "error": "Passkey not found." }),
        ),
        Err(_) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "Failed to delete passkey." }),
        ),
    }
}

// =========================================================================
// REVERSE PROXY & GATE FALLBACK
// =========================================================================

fn is_healthcheck_request(method: &Method, path: &str) -> bool {
    (method == Method::GET || method == Method::HEAD) && path == "/api/v1/info/status"
}

fn should_redirect_to_login(method: &Method, path: &str, headers: &HeaderMap) -> bool {
    if *method != Method::GET && *method != Method::HEAD {
        return false;
    }

    let lower_path = path.to_ascii_lowercase();
    if lower_path == "/api"
        || lower_path.starts_with("/api/")
        || lower_path.starts_with("/v1/")
        || lower_path.starts_with("/ws")
        || lower_path.starts_with("/websocket")
    {
        return false;
    }

    let upgrade = headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if upgrade.contains("websocket") {
        return false;
    }

    let xrw = headers
        .get("x-requested-with")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if xrw == "xmlhttprequest" || xrw == "fetch" {
        return false;
    }

    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    if accept.contains("text/html") {
        return true;
    }
    if accept.contains("application/json") {
        return false;
    }

    path == "/"
}

async fn handle_proxy_or_gate(State(state): State<Arc<AppState>>, req: Request<Body>) -> Response {
    let peer_ip = extract_peer_ip(&req);
    let path = req.uri().path();

    if is_healthcheck_request(req.method(), path) {
        return proxy_to_upstream(&state.proxy_client, &state.config, req, peer_ip).await;
    }

    let now = now_unix_secs();
    match verify_request_session(&state, req.headers(), now) {
        Ok(Some(_)) => proxy_to_upstream(&state.proxy_client, &state.config, req, peer_ip).await,
        Ok(None) => {
            if should_redirect_to_login(req.method(), path, req.headers()) {
                let raw_target = req
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.as_str())
                    .unwrap_or("/");
                let safe_next = validate_next_path(Some(raw_target));
                let location = if safe_next == "/" {
                    "/auth/login".to_string()
                } else {
                    let encoded: String =
                        url::form_urlencoded::byte_serialize(safe_next.as_bytes()).collect();
                    format!("/auth/login?next={encoded}")
                };
                redirect_response(StatusCode::FOUND, &location)
            } else {
                json_response(
                    StatusCode::UNAUTHORIZED,
                    json!({ "ok": false, "error": "Authentication required" }),
                )
            }
        }
        Err(code) => code.into_response(),
    }
}
