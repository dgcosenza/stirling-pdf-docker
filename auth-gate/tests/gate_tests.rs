use axum::{
    Router,
    body::Body,
    extract::ConnectInfo,
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header},
    routing::{any, get},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use stirling_auth_gate::config::{
    DEFAULT_AUTH_SUBTITLE, DEFAULT_AUTH_TITLE, DEFAULT_WEBAUTHN_RP_NAME, GateConfig,
    MAX_AUTH_TITLE_CHARS, PLAIN_COOKIE_NAME, SECURE_COOKIE_NAME, SECURE_MFA_COOKIE_NAME,
    normalize_optional_email, rate_limit_key, resolve_duration_secs, sanitize_branding_text,
    validate_next_path,
};
use stirling_auth_gate::crypto::{
    Argon2Gate, DUMMY_ARGON2ID_HASH, DURATION_1D_SECS, DURATION_7D_SECS, DURATION_14D_SECS,
    DURATION_30D_SECS, VerifyBusyError, generate_jti, generate_session_secret,
    hash_password_argon2id, issue_session_token, now_unix_secs, validate_argon2id_phc,
    verify_argon2id_sync, verify_session_token,
};
use stirling_auth_gate::mfa::{
    TOTP_PERIOD_SECS, compute_totp_code_for_step, decode_base32_secret, is_valid_base64url,
};
use stirling_auth_gate::proxy::strip_gate_cookies;
use stirling_auth_gate::{AppState, build_router};
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

fn temp_db_path(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "stirling-auth-gate-test-{tag}-{}-{nanos}.sqlite",
        std::process::id()
    ))
}

fn cleanup_db(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

async fn start_mock_upstream() -> SocketAddr {
    let app = Router::new()
        .route(
            "/api/v1/info/status",
            get(|| async { (StatusCode::OK, r#"{"status":"UP","version":"3.6.3"}"#) }),
        )
        .route(
            "/echo-cookies",
            get(|headers: HeaderMap| async move {
                let cookies = headers
                    .get_all(header::COOKIE)
                    .iter()
                    .filter_map(|v| v.to_str().ok())
                    .collect::<Vec<_>>()
                    .join("; ");
                (StatusCode::OK, cookies)
            }),
        )
        .route(
            "/echo-upload",
            any(|body: axum::body::Bytes| async move {
                (StatusCode::OK, format!("bytes={}", body.len()))
            }),
        )
        .fallback(|| async { (StatusCode::OK, "<html><body>Stirling-PDF UI</body></html>") })
        .layer(axum::extract::DefaultBodyLimit::disable());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

fn make_test_config(
    upstream: SocketAddr,
    db_path: PathBuf,
    username: Option<&str>,
    user_email: Option<&str>,
    password_hash: String,
    session_secret: String,
    trust_proxy: bool,
) -> GateConfig {
    GateConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        upstream_url: Url::parse(&format!("http://{upstream}")).unwrap(),
        username: username.map(ToOwned::to_owned),
        user_email: user_email.map(ToOwned::to_owned),
        password_hash,
        session_secret,
        state_db_path: db_path,
        trust_proxy,
        force_secure_cookie: false,
        default_duration_secs: DURATION_7D_SECS,
        argon2_max_concurrency: 2,
        argon2_max_waiters: 16,
        rate_limit_max: 10,
        rate_limit_window_secs: 300,
        webauthn_rp_id: None,
        webauthn_origin: None,
        webauthn_rp_name: DEFAULT_WEBAUTHN_RP_NAME.to_string(),
        auth_title: DEFAULT_AUTH_TITLE.to_string(),
        auth_subtitle: DEFAULT_AUTH_SUBTITLE.to_string(),
    }
}

fn with_peer(mut req: Request<Body>, ip: IpAddr) -> Request<Body> {
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(ip, 45678)));
    req
}

async fn read_body_string(res: axum::response::Response) -> String {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn extract_cookie_pair(res: &axum::response::Response, name: &str) -> Option<String> {
    for hv in res.headers().get_all(header::SET_COOKIE) {
        let raw = hv.to_str().ok()?;
        let first = raw.split(';').next()?.trim();
        if first.starts_with(&format!("{name}=")) {
            return Some(first.to_string());
        }
    }
    None
}

fn assert_no_forbidden_typography(label: &str, content: &str) {
    let three_dots = ".".repeat(3);
    assert!(
        !content.contains('\u{2014}'),
        "{label} must not contain em dashes"
    );
    assert!(
        !content.contains(concat!("&", "mdash;")),
        "{label} must not contain HTML em dash entity"
    );
    assert!(
        !content.contains(concat!("&#", "8212;")),
        "{label} must not contain numeric em dash entity"
    );
    assert!(
        !content.contains('\u{2026}'),
        "{label} must not contain unicode ellipses"
    );
    assert!(
        !content.contains(concat!("&", "hellip;")),
        "{label} must not contain HTML ellipsis entity"
    );
    assert!(
        !content.contains(concat!("&#", "8230;")),
        "{label} must not contain numeric ellipsis entity"
    );
    assert!(
        !content.contains(&three_dots),
        "{label} must not contain ASCII ellipses"
    );
}

#[test]
fn argon2id_params_dummy_and_bounds() {
    assert!(validate_argon2id_phc(DUMMY_ARGON2ID_HASH).is_ok());
    assert!(!verify_argon2id_sync("wrong-password", DUMMY_ARGON2ID_HASH));

    let test_pw = "test-pass-alpha";
    let hashed = hash_password_argon2id(test_pw).unwrap();
    assert!(hashed.starts_with("$argon2id$v=19$m=65536,t=4,p=1$"));
    assert!(validate_argon2id_phc(&hashed).is_ok());
    assert!(verify_argon2id_sync(test_pw, &hashed));
    assert!(!verify_argon2id_sync("wrong-password", &hashed));

    assert!(validate_argon2id_phc("$argon2i$v=19$m=65536,t=4,p=1$MFlkcGlvU0pjV0J3eXN5dQ$bIFGMmN6jlkN7ZF28fSKOneawxt0WF0j8ypaFrlbflQ").is_err());
    assert!(validate_argon2id_phc("$argon2id$v=19$m=1024,t=4,p=1$MFlkcGlvU0pjV0J3eXN5dQ$bIFGMmN6jlkN7ZF28fSKOneawxt0WF0j8ypaFrlbflQ").is_err());
    assert!(validate_argon2id_phc("$argon2id$v=19$m=999999,t=4,p=1$MFlkcGlvU0pjV0J3eXN5dQ$bIFGMmN6jlkN7ZF28fSKOneawxt0WF0j8ypaFrlbflQ").is_err());
}

#[test]
fn durations_email_rate_limit_keys_and_next_sanitization() {
    assert_eq!(
        resolve_duration_secs(Some("1d"), DURATION_7D_SECS),
        DURATION_1D_SECS
    );
    assert_eq!(
        resolve_duration_secs(Some("7d"), DURATION_7D_SECS),
        DURATION_7D_SECS
    );
    assert_eq!(
        resolve_duration_secs(Some("14d"), DURATION_7D_SECS),
        DURATION_14D_SECS
    );
    assert_eq!(
        resolve_duration_secs(Some("30d"), DURATION_7D_SECS),
        DURATION_30D_SECS
    );
    assert_eq!(
        resolve_duration_secs(Some("999d"), DURATION_7D_SECS),
        DURATION_7D_SECS
    );
    assert_eq!(
        resolve_duration_secs(None, DURATION_7D_SECS),
        DURATION_7D_SECS
    );

    assert_eq!(
        normalize_optional_email("  Admin@Example.TEST "),
        Some("admin@example.test".to_string())
    );
    assert_eq!(normalize_optional_email("invalid-email"), None);
    assert_eq!(normalize_optional_email("bad@domain"), None);
    assert_eq!(normalize_optional_email("bad@sub..example.test"), None);

    assert_eq!(
        rate_limit_key(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))),
        "198.51.100.42"
    );
    assert_eq!(
        rate_limit_key(IpAddr::V6(
            "2001:db8:abcd:1234:5678:9abc:def0:1"
                .parse::<Ipv6Addr>()
                .unwrap()
        )),
        "2001:db8:abcd:1234::/64"
    );
    assert_eq!(
        rate_limit_key(IpAddr::V6(
            "::ffff:203.0.113.7".parse::<Ipv6Addr>().unwrap()
        )),
        "203.0.113.7"
    );

    assert_eq!(
        validate_next_path(Some("/merge-pdfs?lang=en")),
        "/merge-pdfs?lang=en"
    );
    assert_eq!(validate_next_path(Some("/auth/security")), "/auth/security");
    assert_eq!(validate_next_path(Some("//evil.example/pwn")), "/");
    assert_eq!(validate_next_path(Some("https://evil.example/pwn")), "/");
    assert_eq!(validate_next_path(Some("/auth/login")), "/");
    assert_eq!(validate_next_path(Some("/auth/logout")), "/");
    assert_eq!(validate_next_path(Some("/\\evil.example")), "/");
}

#[test]
fn token_crypto_and_cookie_stripping() {
    let secret = generate_session_secret();
    let jti = generate_jti();
    let now = now_unix_secs();
    let token = issue_session_token("admin", &jti, &secret, now, now + DURATION_7D_SECS).unwrap();
    let payload = verify_session_token(&token, "admin", &secret, now).unwrap();
    assert_eq!(payload.u, "admin");
    assert_eq!(payload.jti, jti);

    assert!(verify_session_token(&token, "other", &secret, now).is_none());
    assert!(verify_session_token(&token, "admin", &secret, now + DURATION_7D_SECS + 1).is_none());

    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        HeaderValue::from_static(
            "theme=dark; __Host-stirling_session=secret1; stirling_session=secret2; __Host-stirling_mfa=mfa1; stirling_mfa=mfa2; lang=en-GB",
        ),
    );
    strip_gate_cookies(&mut headers);
    assert_eq!(
        headers.get(header::COOKIE).unwrap().to_str().unwrap(),
        "theme=dark; lang=en-GB"
    );
}

#[tokio::test]
async fn argon2_bounded_waiter_queue_rejects_overflow() {
    let gate = Arc::new(Argon2Gate::new(1, 1));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let g = Arc::clone(&gate);
        handles.push(tokio::spawn(async move {
            g.verify_credentials(
                Some("admin".to_string()),
                None,
                DUMMY_ARGON2ID_HASH.to_string(),
                "wrong".to_string(),
                "wrong".to_string(),
            )
            .await
        }));
    }
    let mut busy_count = 0usize;
    for h in handles {
        if matches!(h.await.unwrap(), Err(VerifyBusyError::Busy)) {
            busy_count += 1;
        }
    }
    assert!(
        busy_count >= 1,
        "expected at least one caller rejected with Busy"
    );
}

#[tokio::test]
async fn full_auth_proxy_csrf_revocation_email_and_restart_persistence() {
    let upstream = start_mock_upstream().await;
    let db_path = temp_db_path("e2e");
    let secret = generate_session_secret();
    let test_pw = "test-pass-bravo";
    let hash = hash_password_argon2id(test_pw).unwrap();
    let cfg = make_test_config(
        upstream,
        db_path.clone(),
        Some("operator"),
        Some("operator@example.test"),
        hash.clone(),
        secret.clone(),
        true,
    );
    let state = Arc::new(AppState::from_config(cfg).unwrap());
    let app = build_router(Arc::clone(&state));
    let client_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));

    // 1. Healthcheck exempt unauthenticated
    let res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .uri("/api/v1/info/status")
                .header(header::HOST, "pdf.example.test")
                .body(Body::empty())
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let status_body = read_body_string(res).await;
    assert!(status_body.contains(r#""status":"UP""#));

    // 2. Unauth GET / -> 302 /auth/login (0 B body)
    let res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .uri("/")
                .header(header::HOST, "pdf.example.test")
                .body(Body::empty())
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FOUND);
    assert_eq!(res.headers().get(header::LOCATION).unwrap(), "/auth/login");
    assert_eq!(read_body_string(res).await.len(), 0);

    // 3. Unauth API -> 401
    let res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .uri("/api/v1/general/merge-pdfs")
                .header(header::HOST, "pdf.example.test")
                .body(Body::empty())
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 4. Login page HTML & strict CSP (zero inline scripts/styles) + zero em dash / zero ellipsis
    let res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .uri("/auth/login")
                .header(header::HOST, "pdf.example.test")
                .body(Body::empty())
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers().get("x-robots-tag").unwrap(),
        "noindex, nofollow"
    );
    assert!(
        res.headers()
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("no-store")
    );
    let csp = res
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("style-src 'self'"));
    assert!(csp.contains("style-src-attr 'none'"));
    assert!(csp.contains("script-src 'self'"));
    assert!(csp.contains("script-src-attr 'none'"));
    assert!(!csp.contains("unsafe-inline"));
    let login_html = read_body_string(res).await;
    assert!(login_html.contains("<main"));
    assert!(login_html.contains("<h1"));
    assert!(login_html.contains("id=\"username\""));
    assert!(login_html.contains("autocomplete=\"username webauthn\""));
    assert!(login_html.contains("value=\"7d\" selected"));
    assert!(login_html.contains("Sign in with Passkey"));
    assert!(!login_html.contains("<style"));
    assert_no_forbidden_typography("login.html", &login_html);

    // 4b. Static assets serve cleanly with zero em dashes / zero ellipses
    for asset in [
        "/auth/assets/login.css",
        "/auth/assets/theme.js",
        "/auth/assets/webauthn.js",
        "/auth/assets/login.js",
        "/auth/assets/security.js",
        "/auth/assets/favicon.svg",
    ] {
        let asset_res = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .uri(asset)
                    .header(header::HOST, "pdf.example.test")
                    .body(Body::empty())
                    .unwrap(),
                client_ip,
            ))
            .await
            .unwrap();
        assert_eq!(asset_res.status(), StatusCode::OK, "asset {asset}");
        let body = read_body_string(asset_res).await;
        assert!(!body.is_empty(), "asset {asset} non-empty");
        assert_no_forbidden_typography(asset, &body);
    }

    // 5. CSRF cross-site POST rejected 403
    let res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::HOST, "pdf.example.test")
                .header("sec-fetch-site", "cross-site")
                .header(header::ORIGIN, "https://evil.example")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("username=operator&password={test_pw}")))
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // 6. Wrong username -> 401
    let res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::HOST, "pdf.example.test")
                .header(header::ORIGIN, "https://pdf.example.test")
                .header(header::ACCEPT, "application/json")
                .header("x-forwarded-proto", "https")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("username=wronguser&password={test_pw}")))
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 7. Valid Argon2id login via EMAIL alias (case-insensitive) over HTTPS -> 200 + 7d default cookie
    let res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::HOST, "pdf.example.test")
                .header(header::ORIGIN, "https://pdf.example.test")
                .header(header::ACCEPT, "application/json")
                .header("x-forwarded-proto", "https")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "username=OPERATOR%40EXAMPLE.TEST&password={test_pw}"
                )))
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let set_cookie_raw = res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie_raw.contains("__Host-stirling_session="));
    assert!(set_cookie_raw.contains("Max-Age=604800"));
    assert!(set_cookie_raw.contains("HttpOnly"));
    assert!(set_cookie_raw.contains("Secure"));
    assert!(set_cookie_raw.contains("SameSite=Lax"));
    let cookie_pair = extract_cookie_pair(&res, SECURE_COOKIE_NAME).unwrap();

    // 8. Authenticated request proxies to upstream & strips gate cookie while keeping app cookies
    let res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .uri("/echo-cookies")
                .header(header::HOST, "pdf.example.test")
                .header("x-forwarded-proto", "https")
                .header(
                    header::COOKIE,
                    format!("app_pref=1; {cookie_pair}; locale=en-GB"),
                )
                .body(Body::empty())
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let echoed = read_body_string(res).await;
    assert_eq!(echoed, "app_pref=1; locale=en-GB");

    // 9. Streaming upload (> 3 MiB, larger than Axum's default 2 MiB limit) succeeds cleanly
    let payload = vec![b'P'; 3 * 1024 * 1024];
    let res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/echo-upload")
                .header(header::HOST, "pdf.example.test")
                .header("x-forwarded-proto", "https")
                .header(header::COOKIE, cookie_pair.clone())
                .body(Body::from(payload))
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(read_body_string(res).await, "bytes=3145728");

    // 10. Logout page renders cleanly with zero forbidden typography
    let logout_page = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .uri("/auth/logout")
                .header(header::HOST, "pdf.example.test")
                .header("x-forwarded-proto", "https")
                .header(header::COOKIE, cookie_pair.clone())
                .body(Body::empty())
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(logout_page.status(), StatusCode::OK);
    let logout_html = read_body_string(logout_page).await;
    assert!(logout_html.contains("/auth/security"));
    assert_no_forbidden_typography("logout.html", &logout_html);

    // 11. Logout revokes jti in SQLite WAL
    let res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/logout")
                .header(header::HOST, "pdf.example.test")
                .header(header::ORIGIN, "https://pdf.example.test")
                .header("x-forwarded-proto", "https")
                .header(header::COOKIE, cookie_pair.clone())
                .body(Body::empty())
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        res.headers().get(header::LOCATION).unwrap(),
        "/auth/login?logged_out=1"
    );

    // 12. Simulate container restart (fresh AppState reopening the same SQLite WAL DB)
    drop(app);
    drop(state);
    let restarted_cfg = make_test_config(
        upstream,
        db_path.clone(),
        Some("operator"),
        Some("operator@example.test"),
        hash,
        secret,
        true,
    );
    let restarted_state = Arc::new(AppState::from_config(restarted_cfg).unwrap());
    let restarted_app = build_router(restarted_state);

    let res = restarted_app
        .oneshot(with_peer(
            Request::builder()
                .uri("/api/v1/general/merge-pdfs")
                .header(header::HOST, "pdf.example.test")
                .header("x-forwarded-proto", "https")
                .header(header::COOKIE, cookie_pair)
                .body(Body::empty())
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    cleanup_db(&db_path);
}

#[tokio::test]
async fn optional_totp_2fa_recovery_lockout_and_disable_lifecycle() {
    let upstream = start_mock_upstream().await;
    let db_path = temp_db_path("totp");
    let secret = generate_session_secret();
    let test_pw = "test-pass-totp-2026";
    let hash = hash_password_argon2id(test_pw).unwrap();
    let cfg = make_test_config(
        upstream,
        db_path.clone(),
        Some("operator"),
        None,
        hash,
        secret,
        true,
    );
    let state = Arc::new(AppState::from_config(cfg).unwrap());
    let app = build_router(state);
    let client_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));

    // Unauthenticated GET /auth/security -> 302 to login with next=/auth/security
    let unauth_sec = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .uri("/auth/security")
                .header(header::HOST, "pdf.example.test")
                .header("x-forwarded-proto", "https")
                .body(Body::empty())
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(unauth_sec.status(), StatusCode::FOUND);
    assert_eq!(
        unauth_sec.headers().get(header::LOCATION).unwrap(),
        "/auth/login?next=%2Fauth%2Fsecurity"
    );

    // Sign in with password (2FA disabled by default -> immediate full session)
    let login_res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::HOST, "pdf.example.test")
                .header(header::ORIGIN, "https://pdf.example.test")
                .header(header::ACCEPT, "application/json")
                .header("x-forwarded-proto", "https")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "username=operator&password={test_pw}&duration=1d"
                )))
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(login_res.status(), StatusCode::OK);
    let session_cookie = extract_cookie_pair(&login_res, SECURE_COOKIE_NAME).unwrap();

    // Authenticated GET /auth/security renders HTML with strict CSP and zero forbidden typography
    let sec_page = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .uri("/auth/security")
                .header(header::HOST, "pdf.example.test")
                .header("x-forwarded-proto", "https")
                .header(header::COOKIE, session_cookie.clone())
                .body(Body::empty())
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(sec_page.status(), StatusCode::OK);
    let sec_html = read_body_string(sec_page).await;
    assert!(sec_html.contains("Stirling-PDF Account Security"));
    assert_no_forbidden_typography("security.html", &sec_html);

    // Update email alias via /auth/security/email
    let email_res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/security/email")
                .header(header::HOST, "pdf.example.test")
                .header(header::ORIGIN, "https://pdf.example.test")
                .header("x-forwarded-proto", "https")
                .header(header::COOKIE, session_cookie.clone())
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "email": "Alias@Example.Test" }).to_string(),
                ))
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(email_res.status(), StatusCode::OK);
    let email_json: Value = serde_json::from_str(&read_body_string(email_res).await).unwrap();
    assert_eq!(email_json["email"], "alias@example.test");

    // Start 2FA TOTP setup
    let start_res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/security/totp/start")
                .header(header::HOST, "pdf.example.test")
                .header(header::ORIGIN, "https://pdf.example.test")
                .header("x-forwarded-proto", "https")
                .header(header::COOKIE, session_cookie.clone())
                .body(Body::empty())
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(start_res.status(), StatusCode::OK);
    let start_json: Value = serde_json::from_str(&read_body_string(start_res).await).unwrap();
    let totp_secret = start_json["secret"].as_str().unwrap().to_string();
    assert!(
        start_json["qr_data_uri"]
            .as_str()
            .unwrap()
            .starts_with("data:image/svg+xml;base64,")
    );

    // Confirm with valid 6-digit code
    let now = now_unix_secs();
    let current_step = now.div_euclid(TOTP_PERIOD_SECS);
    let secret_bytes = decode_base32_secret(&totp_secret).unwrap();
    let valid_code = compute_totp_code_for_step(&secret_bytes, current_step).unwrap();

    let confirm_res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/security/totp/confirm")
                .header(header::HOST, "pdf.example.test")
                .header(header::ORIGIN, "https://pdf.example.test")
                .header("x-forwarded-proto", "https")
                .header(header::COOKIE, session_cookie.clone())
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": valid_code }).to_string()))
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(confirm_res.status(), StatusCode::OK);
    let confirm_json: Value = serde_json::from_str(&read_body_string(confirm_res).await).unwrap();
    assert_eq!(confirm_json["enabled"], true);
    let recovery_codes: Vec<String> = confirm_json["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(recovery_codes.len(), 8);

    // Login via new email alias with duration=30d -> transitions to MFA pending step
    let mfa_login = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::HOST, "pdf.example.test")
                .header(header::ORIGIN, "https://pdf.example.test")
                .header(header::ACCEPT, "application/json")
                .header("x-forwarded-proto", "https")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "username=alias%40example.test&password={test_pw}&duration=30d"
                )))
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(mfa_login.status(), StatusCode::OK);
    assert!(extract_cookie_pair(&mfa_login, SECURE_COOKIE_NAME).is_none());
    let mfa_cookie = extract_cookie_pair(&mfa_login, SECURE_MFA_COOKIE_NAME).unwrap();
    let mfa_login_json: Value = serde_json::from_str(&read_body_string(mfa_login).await).unwrap();
    assert_eq!(mfa_login_json["mfa_required"], true);

    // GET /auth/login?mfa=1 with pending cookie opens MFA panel directly
    let mfa_page = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .uri("/auth/login?mfa=1")
                .header(header::HOST, "pdf.example.test")
                .header("x-forwarded-proto", "https")
                .header(header::COOKIE, mfa_cookie.clone())
                .body(Body::empty())
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(mfa_page.status(), StatusCode::OK);
    let mfa_html = read_body_string(mfa_page).await;
    assert!(mfa_html.contains("data-initial-mfa=\"1\""));

    // Replay of same TOTP code from confirm step MUST be rejected
    let replay_res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/mfa")
                .header(header::HOST, "pdf.example.test")
                .header(header::ORIGIN, "https://pdf.example.test")
                .header(header::ACCEPT, "application/json")
                .header("x-forwarded-proto", "https")
                .header(header::COOKIE, mfa_cookie.clone())
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": valid_code }).to_string()))
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(replay_res.status(), StatusCode::UNAUTHORIZED);

    // Complete MFA using first single-use recovery code -> issues 30d full session cookie!
    let rc_res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/mfa")
                .header(header::HOST, "pdf.example.test")
                .header(header::ORIGIN, "https://pdf.example.test")
                .header(header::ACCEPT, "application/json")
                .header("x-forwarded-proto", "https")
                .header(header::COOKIE, mfa_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": recovery_codes[0] }).to_string()))
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(rc_res.status(), StatusCode::OK);
    let sc_30d = rc_res
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|s| s.starts_with("__Host-stirling_session="))
        .unwrap()
        .to_string();
    assert!(sc_30d.contains("Max-Age=2592000"));
    let new_session_cookie = extract_cookie_pair(&rc_res, SECURE_COOKIE_NAME).unwrap();

    // Start another MFA session and fail 5 times -> lockout 429
    let mfa_login2 = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::HOST, "pdf.example.test")
                .header(header::ORIGIN, "https://pdf.example.test")
                .header(header::ACCEPT, "application/json")
                .header("x-forwarded-proto", "https")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("username=operator&password={test_pw}")))
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    let mfa_cookie2 = extract_cookie_pair(&mfa_login2, SECURE_MFA_COOKIE_NAME).unwrap();

    // Also prove reused recovery code fails!
    for attempt in 1..=5 {
        let bad_code = if attempt == 1 {
            recovery_codes[0].as_str()
        } else {
            "000000"
        };
        let fail_res = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/mfa")
                    .header(header::HOST, "pdf.example.test")
                    .header(header::ORIGIN, "https://pdf.example.test")
                    .header(header::ACCEPT, "application/json")
                    .header("x-forwarded-proto", "https")
                    .header(header::COOKIE, mfa_cookie2.clone())
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "code": bad_code }).to_string()))
                    .unwrap(),
                client_ip,
            ))
            .await
            .unwrap();
        if attempt < 5 {
            assert_eq!(fail_res.status(), StatusCode::UNAUTHORIZED);
        } else {
            assert_eq!(fail_res.status(), StatusCode::TOO_MANY_REQUESTS);
            let body: Value = serde_json::from_str(&read_body_string(fail_res).await).unwrap();
            assert_eq!(body["locked_out"], true);
        }
    }

    // Disable 2FA using current password
    let disable_res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/security/totp/disable")
                .header(header::HOST, "pdf.example.test")
                .header(header::ORIGIN, "https://pdf.example.test")
                .header("x-forwarded-proto", "https")
                .header(header::COOKIE, new_session_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "password": test_pw }).to_string()))
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(disable_res.status(), StatusCode::OK);
    let disable_json: Value = serde_json::from_str(&read_body_string(disable_res).await).unwrap();
    assert_eq!(disable_json["enabled"], false);

    cleanup_db(&db_path);
}

#[tokio::test]
async fn webauthn_passkey_options_404_signal_and_crud_endpoints() {
    let upstream = start_mock_upstream().await;
    let db_path = temp_db_path("passkeys");
    let secret = generate_session_secret();
    let test_pw = "test-pass-webauthn-2026";
    let hash = hash_password_argon2id(test_pw).unwrap();
    let cfg = make_test_config(
        upstream,
        db_path.clone(),
        Some("operator"),
        Some("operator@example.test"),
        hash,
        secret,
        true,
    );
    let state = Arc::new(AppState::from_config(cfg).unwrap());
    let app = build_router(Arc::clone(&state));
    let client_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 30));

    // 1. Discoverable passkey login options derive RP ID dynamically from X-Forwarded-Host
    let opt_res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/passkey/login/options")
                .header(header::HOST, "pdf.example.test")
                .header("x-forwarded-host", "pdf.example.test")
                .header("x-forwarded-proto", "https")
                .header(header::ORIGIN, "https://pdf.example.test")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "duration": "14d", "next": "/" }).to_string(),
                ))
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(opt_res.status(), StatusCode::OK);
    let opt_json: Value = serde_json::from_str(&read_body_string(opt_res).await).unwrap();
    assert_eq!(opt_json["rpId"], "pdf.example.test");
    assert_eq!(opt_json["options"]["rpId"], "pdf.example.test");
    assert_eq!(opt_json["options"]["userVerification"], "preferred");
    assert_eq!(opt_json["options"]["allowCredentials"], json!([]));
    let challenge_id = opt_json["challenge_id"].as_str().unwrap().to_string();

    // 2. Verify with unknown credential ID returns explicit HTTP 404 (for WebAuthn Signal API)
    let fake_assertion = json!({
        "challenge_id": challenge_id,
        "credential": {
            "id": "dW5rbm93bi1jcmVkLTE",
            "rawId": "dW5rbm93bi1jcmVkLTE",
            "type": "public-key",
            "response": {
                "authenticatorData": "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MFAAAAAA",
                "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiYWJjZCIsIm9yaWdpbiI6Imh0dHBzOi8vcGRmLmV4YW1wbGUudGVzdCJ9",
                "signature": "MEUCIQDK"
            }
        }
    });
    let verify_404 = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/passkey/login/verify")
                .header(header::HOST, "pdf.example.test")
                .header("x-forwarded-host", "pdf.example.test")
                .header("x-forwarded-proto", "https")
                .header(header::ORIGIN, "https://pdf.example.test")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(fake_assertion.to_string()))
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(verify_404.status(), StatusCode::NOT_FOUND);

    // 3. Sign in to test authenticated registration options, security state, rename, and delete
    let login_res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::HOST, "pdf.example.test")
                .header(header::ORIGIN, "https://pdf.example.test")
                .header(header::ACCEPT, "application/json")
                .header("x-forwarded-proto", "https")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("username=operator&password={test_pw}")))
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    let session_cookie = extract_cookie_pair(&login_res, SECURE_COOKIE_NAME).unwrap();

    // 4. GET /auth/security/state returns valid server rpId & Base64URL passkeyUserId
    let state_res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .uri("/auth/security/state")
                .header(header::HOST, "pdf.example.test")
                .header("x-forwarded-proto", "https")
                .header(header::COOKIE, session_cookie.clone())
                .body(Body::empty())
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(state_res.status(), StatusCode::OK);
    let state_json: Value = serde_json::from_str(&read_body_string(state_res).await).unwrap();
    assert_eq!(state_json["rpId"], "pdf.example.test");
    assert!(is_valid_base64url(
        state_json["passkeyUserId"].as_str().unwrap()
    ));

    // 5. POST /auth/security/passkeys/register/options enforces preferred UV + residentKey required
    let reg_opt_res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/security/passkeys/register/options")
                .header(header::HOST, "pdf.example.test")
                .header("x-forwarded-proto", "https")
                .header(header::ORIGIN, "https://pdf.example.test")
                .header(header::COOKIE, session_cookie.clone())
                .body(Body::empty())
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(reg_opt_res.status(), StatusCode::OK);
    let reg_opt_json: Value = serde_json::from_str(&read_body_string(reg_opt_res).await).unwrap();
    assert_eq!(reg_opt_json["rpId"], "pdf.example.test");
    assert_eq!(reg_opt_json["options"]["rp"]["id"], "pdf.example.test");
    assert_eq!(
        reg_opt_json["options"]["authenticatorSelection"]["userVerification"],
        "preferred"
    );
    assert_eq!(
        reg_opt_json["options"]["authenticatorSelection"]["residentKey"],
        "required"
    );

    // 6. Seed a Base64URL passkey row to test rename & delete endpoints cleanly
    let seeded_id = "dGVzdC1jcmVkLTE";
    assert!(
        state
            .db
            .insert_passkey(
                seeded_id,
                "{}",
                "Initial Key",
                "00000000-0000-0000-0000-000000000000",
                "[\"internal\"]",
                now_unix_secs(),
            )
            .unwrap()
    );

    let rename_res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/security/passkeys/rename")
                .header(header::HOST, "pdf.example.test")
                .header("x-forwarded-proto", "https")
                .header(header::ORIGIN, "https://pdf.example.test")
                .header(header::COOKIE, session_cookie.clone())
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "id": seeded_id, "name": "Workstation Key" }).to_string(),
                ))
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(rename_res.status(), StatusCode::OK);
    let rename_json: Value = serde_json::from_str(&read_body_string(rename_res).await).unwrap();
    assert_eq!(rename_json["name"], "Workstation Key");
    assert_eq!(rename_json["passkeys"][0]["name"], "Workstation Key");

    let delete_res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/security/passkeys/delete")
                .header(header::HOST, "pdf.example.test")
                .header("x-forwarded-proto", "https")
                .header(header::ORIGIN, "https://pdf.example.test")
                .header(header::COOKIE, session_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "id": seeded_id }).to_string()))
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(delete_res.status(), StatusCode::OK);
    let delete_json: Value = serde_json::from_str(&read_body_string(delete_res).await).unwrap();
    assert_eq!(delete_json["passkeys"], json!([]));
    assert_eq!(delete_json["rpId"], "pdf.example.test");

    cleanup_db(&db_path);
}

#[tokio::test]
async fn password_only_mode_and_plain_http_cookie() {
    let upstream = start_mock_upstream().await;
    let db_path = temp_db_path("pwonly");
    let secret = generate_session_secret();
    let test_pw = "test-pass-charlie";
    let hash = hash_password_argon2id(test_pw).unwrap();
    let cfg = make_test_config(upstream, db_path.clone(), None, None, hash, secret, false);
    let state = Arc::new(AppState::from_config(cfg).unwrap());
    let app = build_router(state);
    let client_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

    let login_page = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .uri("/auth/login")
                .header(header::HOST, "127.0.0.1:8080")
                .body(Body::empty())
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(login_page.status(), StatusCode::OK);
    let html = read_body_string(login_page).await;
    assert!(
        !html.contains("id=\"username\""),
        "username field must be omitted when USERNAME and email are unset"
    );

    let login_res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::HOST, "127.0.0.1:8080")
                .header(header::ORIGIN, "http://127.0.0.1:8080")
                .header(header::ACCEPT, "application/json")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("password={test_pw}&duration=7d")))
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(login_res.status(), StatusCode::OK);
    let raw_sc = login_res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(raw_sc.starts_with("stirling_session="));
    assert!(raw_sc.contains("Max-Age=604800"));
    assert!(!raw_sc.contains("Secure"));
    let pair = extract_cookie_pair(&login_res, PLAIN_COOKIE_NAME).unwrap();

    let authed = app
        .oneshot(with_peer(
            Request::builder()
                .uri("/")
                .header(header::HOST, "127.0.0.1:8080")
                .header(header::COOKIE, pair)
                .body(Body::empty())
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(authed.status(), StatusCode::OK);
    assert!(read_body_string(authed).await.contains("Stirling-PDF UI"));

    cleanup_db(&db_path);
}

#[tokio::test]
async fn rate_limiting_enforced_and_ignores_spoofed_headers_when_trust_proxy_false() {
    let upstream = start_mock_upstream().await;
    let db_path = temp_db_path("ratelimit");
    let secret = generate_session_secret();
    let test_pw = "test-pass-delta";
    let hash = hash_password_argon2id(test_pw).unwrap();
    let mut cfg = make_test_config(
        upstream,
        db_path.clone(),
        Some("u"),
        None,
        hash,
        secret,
        false,
    );
    cfg.rate_limit_max = 2;
    let state = Arc::new(AppState::from_config(cfg).unwrap());
    let app = build_router(state);
    let peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55));

    for spoof in ["198.51.100.1", "198.51.100.2"] {
        let res = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method(Method::POST)
                    .uri("/auth/login")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::ORIGIN, "http://127.0.0.1:8080")
                    .header("x-forwarded-for", spoof)
                    .header("cf-connecting-ip", spoof)
                    .header(header::ACCEPT, "application/json")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("username=u&password=wrong"))
                    .unwrap(),
                peer,
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    let res = app
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::HOST, "127.0.0.1:8080")
                .header(header::ORIGIN, "http://127.0.0.1:8080")
                .header("x-forwarded-for", "198.51.100.3")
                .header(header::ACCEPT, "application/json")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("username=u&password={test_pw}")))
                .unwrap(),
            peer,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(res.headers().contains_key(header::RETRY_AFTER));

    cleanup_db(&db_path);
}

#[tokio::test]
async fn custom_auth_title_and_subtitle_render_escaped_without_xss() {
    let long_input = format!("  {}\n\t{}  ", "A".repeat(60), "B".repeat(40));
    let sanitized = sanitize_branding_text(&long_input, MAX_AUTH_TITLE_CHARS).unwrap();
    assert_eq!(sanitized.chars().count(), MAX_AUTH_TITLE_CHARS);
    assert!(!sanitized.contains('\n'));
    assert!(!sanitized.contains('\t'));
    assert_eq!(sanitize_branding_text("  \r\n\t ", 80), None);

    let upstream = start_mock_upstream().await;
    let db_path = temp_db_path("branding");
    let secret = generate_session_secret();
    let test_pw = "test-pass-brand-2026";
    let hash = hash_password_argon2id(test_pw).unwrap();
    let mut cfg = make_test_config(
        upstream,
        db_path.clone(),
        Some("operator"),
        None,
        hash,
        secret,
        true,
    );
    cfg.auth_title = sanitize_branding_text(
        "Acme <script>alert(1)</script> & \"Docs\"",
        MAX_AUTH_TITLE_CHARS,
    )
    .unwrap();
    cfg.auth_subtitle = sanitize_branding_text("Private <b>PDF</b> Workspace", 120).unwrap();

    let state = Arc::new(AppState::from_config(cfg).unwrap());
    let app = build_router(state);
    let client_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44));

    // Check /auth/login renders escaped AUTH_TITLE & AUTH_SUBTITLE with zero raw HTML injection
    let login_res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .uri("/auth/login")
                .header(header::HOST, "pdf.example.test")
                .body(Body::empty())
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(login_res.status(), StatusCode::OK);
    let login_html = read_body_string(login_res).await;
    let expected_escaped_title =
        "Acme &lt;script&gt;alert(1)&lt;/script&gt; &amp; &quot;Docs&quot;";
    assert!(login_html.contains(&format!(
        "<title>Sign in - {expected_escaped_title}</title>"
    )));
    assert!(login_html.contains(&format!(
        "<h1 class=\"mc-title\">{expected_escaped_title}</h1>"
    )));
    assert!(login_html.contains("Private &lt;b&gt;PDF&lt;/b&gt; Workspace"));
    assert!(!login_html.contains("<script>alert(1)</script>"));
    assert_no_forbidden_typography("custom login.html", &login_html);

    // Sign in and check /auth/security & /auth/logout render escaped AUTH_TITLE too
    let auth_res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(header::HOST, "pdf.example.test")
                .header(header::ORIGIN, "https://pdf.example.test")
                .header(header::ACCEPT, "application/json")
                .header("x-forwarded-proto", "https")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("username=operator&password={test_pw}")))
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(auth_res.status(), StatusCode::OK);
    let session_cookie = extract_cookie_pair(&auth_res, SECURE_COOKIE_NAME).unwrap();

    let sec_res = app
        .clone()
        .oneshot(with_peer(
            Request::builder()
                .uri("/auth/security")
                .header(header::HOST, "pdf.example.test")
                .header("x-forwarded-proto", "https")
                .header(header::COOKIE, session_cookie.clone())
                .body(Body::empty())
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(sec_res.status(), StatusCode::OK);
    let sec_html = read_body_string(sec_res).await;
    assert!(sec_html.contains(&format!(
        "<title>Account Security - {expected_escaped_title}</title>"
    )));
    assert!(sec_html.contains(&format!(
        "<h1 class=\"mc-sec-title\">{expected_escaped_title} Account Security</h1>"
    )));
    assert!(!sec_html.contains("<script>alert(1)</script>"));
    assert_no_forbidden_typography("custom security.html", &sec_html);

    let logout_res = app
        .oneshot(with_peer(
            Request::builder()
                .uri("/auth/logout")
                .header(header::HOST, "pdf.example.test")
                .header("x-forwarded-proto", "https")
                .header(header::COOKIE, session_cookie)
                .body(Body::empty())
                .unwrap(),
            client_ip,
        ))
        .await
        .unwrap();
    assert_eq!(logout_res.status(), StatusCode::OK);
    let logout_html = read_body_string(logout_res).await;
    assert!(logout_html.contains(&format!(
        "<title>Sign out - {expected_escaped_title}</title>"
    )));
    assert!(!logout_html.contains("<script>alert(1)</script>"));
    assert_no_forbidden_typography("custom logout.html", &logout_html);

    cleanup_db(&db_path);
}
