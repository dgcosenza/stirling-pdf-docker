pub mod config;
pub mod crypto;
pub mod db;
pub mod proxy;
pub mod ui;

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{ConnectInfo, DefaultBodyLimit, Query, Request, State},
    http::{Extensions, HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use config::{
    GateConfig, PLAIN_COOKIE_NAME, SECURE_COOKIE_NAME, rate_limit_key, resolve_duration_secs,
    validate_next_path,
};
use crypto::{
    Argon2Gate, SessionPayload, generate_jti, issue_session_token, now_unix_secs,
    verify_session_token,
};
use db::StateDb;
use proxy::{ProxyClient, build_proxy_client, proxy_to_upstream};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use ui::{FAVICON_SVG, LOGIN_JS, UiAssets};

const MAX_LOGIN_BODY_BYTES: usize = 16 * 1024;
const MAX_LOGOUT_BODY_BYTES: usize = 4 * 1024;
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
        let db = StateDb::open(
            &config.state_db_path,
            config.rate_limit_max,
            config.rate_limit_window_secs,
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
        .layer(DefaultBodyLimit::max(MAX_LOGOUT_BODY_BYTES));

    Router::new()
        .route("/auth/login", login_route)
        .route("/auth/logout", logout_route)
        .route("/auth/assets/login.js", get(handle_login_js))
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

fn render_login_page_response(
    state: &AppState,
    status: StatusCode,
    next_path: &str,
    alert_type: Option<&str>,
    alert_message: Option<&str>,
) -> Response {
    let html = state.ui.render_login_html(
        state.config.username.is_some(),
        state.config.default_duration_secs,
        next_path,
        alert_type,
        alert_message,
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

async fn handle_login_js() -> Response {
    let mut res = (StatusCode::OK, LOGIN_JS).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/javascript; charset=utf-8"),
    );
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

async fn handle_favicon_svg() -> Response {
    let mut res = (StatusCode::OK, FAVICON_SVG).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("image/svg+xml; charset=utf-8"),
    );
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

    let (alert_type, alert_message) = if params.get("logged_out").map(String::as_str) == Some("1") {
        (Some("success"), Some("Signed out successfully."))
    } else if let Some(err) = params.get("error").map(String::as_str) {
        let msg = match err {
            "ratelimit" => {
                "Too many failed attempts. Please wait a few minutes before trying again."
            }
            "csrf" => "Request rejected for security reasons. Reload the page and try again.",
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
        );
    }

    let peer_ip = extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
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

    let verified = match state
        .argon2
        .verify_credentials(
            state.config.username.clone(),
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
        let msg = if state.config.username.is_some() {
            "Invalid username or password. Check your credentials and try again."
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
        );
    }

    let _ = state.db.clear_rate_limit(&ip_key);
    let jti = generate_jti();
    let ttl_secs = resolve_duration_secs(
        input.duration.as_deref(),
        state.config.default_duration_secs,
    );
    let exp = now.saturating_add(ttl_secs);
    let user_claim = state.config.username.as_deref().unwrap_or("");

    let Some(token) = issue_session_token(user_claim, &jti, &state.config.session_secret, now, exp)
    else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    let secure = state.config.is_https(&headers);
    let cookie_name = state.config.active_cookie_name(&headers);

    let mut res = if wants_json(&headers) {
        json_response(StatusCode::OK, json!({ "ok": true, "redirect": next_path }))
    } else {
        redirect_response(StatusCode::SEE_OTHER, &next_path)
    };
    res.headers_mut().append(
        header::SET_COOKIE,
        build_set_cookie_header(cookie_name, &token, ttl_secs, secure),
    );
    res
}

async fn handle_logout_page(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let now = now_unix_secs();
    match verify_request_session(&state, &headers, now) {
        Ok(Some(_)) => {
            let html = state.ui.render_logout_html();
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

    // Revoke any valid session cookie presented on either cookie name so revocation is thorough.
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
    res
}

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

    // Plain root requests (e.g., Accept: */* or absent on `/`) redirect cleanly to `/auth/login`.
    path == "/"
}

async fn handle_proxy_or_gate(State(state): State<Arc<AppState>>, req: Request<Body>) -> Response {
    let peer_ip = extract_peer_ip(&req);
    let path = req.uri().path();

    // Unauthenticated healthcheck exemption for Docker HEALTHCHECK and status probes.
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
