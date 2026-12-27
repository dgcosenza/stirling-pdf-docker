use axum::{
    Router,
    body::Body,
    extract::ConnectInfo,
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header},
    routing::{any, get},
};
use http_body_util::BodyExt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use stirling_auth_gate::config::{
    GateConfig, PLAIN_COOKIE_NAME, SECURE_COOKIE_NAME, rate_limit_key, resolve_duration_secs,
    validate_next_path,
};
use stirling_auth_gate::crypto::{
    Argon2Gate, DUMMY_ARGON2ID_HASH, DURATION_1D_SECS, DURATION_7D_SECS, DURATION_14D_SECS,
    DURATION_30D_SECS, VerifyBusyError, generate_jti, generate_session_secret,
    hash_password_argon2id, issue_session_token, now_unix_secs, validate_argon2id_phc,
    verify_argon2id_sync, verify_session_token,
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
    password_hash: String,
    session_secret: String,
    trust_proxy: bool,
) -> GateConfig {
    GateConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        upstream_url: Url::parse(&format!("http://{upstream}")).unwrap(),
        username: username.map(ToOwned::to_owned),
        password_hash,
        session_secret,
        state_db_path: db_path,
        trust_proxy,
        force_secure_cookie: false,
        default_duration_secs: DURATION_14D_SECS,
        argon2_max_concurrency: 2,
        argon2_max_waiters: 16,
        rate_limit_max: 10,
        rate_limit_window_secs: 300,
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

    // Reject weak or non-argon2id hashes
    assert!(validate_argon2id_phc("$argon2i$v=19$m=65536,t=4,p=1$MFlkcGlvU0pjV0J3eXN5dQ$bIFGMmN6jlkN7ZF28fSKOneawxt0WF0j8ypaFrlbflQ").is_err());
    assert!(validate_argon2id_phc("$argon2id$v=19$m=1024,t=4,p=1$MFlkcGlvU0pjV0J3eXN5dQ$bIFGMmN6jlkN7ZF28fSKOneawxt0WF0j8ypaFrlbflQ").is_err());
    assert!(validate_argon2id_phc("$argon2id$v=19$m=999999,t=4,p=1$MFlkcGlvU0pjV0J3eXN5dQ$bIFGMmN6jlkN7ZF28fSKOneawxt0WF0j8ypaFrlbflQ").is_err());
}

#[test]
fn durations_rate_limit_keys_and_next_sanitization() {
    assert_eq!(
        resolve_duration_secs(Some("1d"), DURATION_14D_SECS),
        DURATION_1D_SECS
    );
    assert_eq!(
        resolve_duration_secs(Some("7d"), DURATION_14D_SECS),
        DURATION_7D_SECS
    );
    assert_eq!(
        resolve_duration_secs(Some("14d"), DURATION_14D_SECS),
        DURATION_14D_SECS
    );
    assert_eq!(
        resolve_duration_secs(Some("30d"), DURATION_14D_SECS),
        DURATION_30D_SECS
    );
    assert_eq!(
        resolve_duration_secs(Some("999d"), DURATION_14D_SECS),
        DURATION_14D_SECS
    );
    assert_eq!(
        resolve_duration_secs(None, DURATION_14D_SECS),
        DURATION_14D_SECS
    );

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
    let token = issue_session_token("admin", &jti, &secret, now, now + DURATION_14D_SECS).unwrap();
    let payload = verify_session_token(&token, "admin", &secret, now).unwrap();
    assert_eq!(payload.u, "admin");
    assert_eq!(payload.jti, jti);

    assert!(verify_session_token(&token, "other", &secret, now).is_none());
    assert!(verify_session_token(&token, "admin", &secret, now + DURATION_14D_SECS + 1).is_none());

    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        HeaderValue::from_static(
            "theme=dark; __Host-stirling_session=secret1; stirling_session=secret2; lang=en-GB",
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
    // 1 concurrent + 1 waiter = max 2 in flight; third caller immediately gets Busy (503).
    let gate = Arc::new(Argon2Gate::new(1, 1));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let g = Arc::clone(&gate);
        handles.push(tokio::spawn(async move {
            g.verify_credentials(
                Some("admin".to_string()),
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
async fn full_auth_proxy_csrf_revocation_and_restart_persistence() {
    let upstream = start_mock_upstream().await;
    let db_path = temp_db_path("e2e");
    let secret = generate_session_secret();
    let test_pw = "test-pass-bravo";
    let hash = hash_password_argon2id(test_pw).unwrap();
    let cfg = make_test_config(
        upstream,
        db_path.clone(),
        Some("operator"),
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

    // 4. Login page HTML & strict security headers + zero em dash / zero ellipsis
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
    assert!(csp.contains("style-src 'sha256-"));
    assert!(!csp.contains("unsafe-inline"));
    let login_html = read_body_string(res).await;
    assert!(login_html.contains("<main"));
    assert!(login_html.contains("<h1"));
    assert!(login_html.contains("id=\"username\""));
    assert!(login_html.contains("value=\"14d\" selected"));
    assert!(!login_html.contains('\u{2014}'), "no em dashes allowed");
    assert!(
        !login_html.contains('\u{2026}'),
        "no unicode ellipses allowed"
    );
    assert!(!login_html.contains("..."), "no ascii ellipses allowed");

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

    // 7. Valid Argon2id login over HTTPS -> 200 + __Host-stirling_session with Max-Age=1209600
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
                    "username=operator&password={test_pw}&duration=14d"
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
    assert!(set_cookie_raw.contains("Max-Age=1209600"));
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

    // 10. Logout revokes jti in SQLite WAL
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

    // 11. Simulate container restart (fresh AppState reopening the same SQLite WAL DB)
    drop(app);
    drop(state);
    let restarted_cfg = make_test_config(
        upstream,
        db_path.clone(),
        Some("operator"),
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
async fn password_only_mode_and_plain_http_cookie() {
    let upstream = start_mock_upstream().await;
    let db_path = temp_db_path("pwonly");
    let secret = generate_session_secret();
    let test_pw = "test-pass-charlie";
    let hash = hash_password_argon2id(test_pw).unwrap();
    let cfg = make_test_config(upstream, db_path.clone(), None, hash, secret, false);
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
        "username field must be omitted when USERNAME is unset"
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
    let mut cfg = make_test_config(upstream, db_path.clone(), Some("u"), hash, secret, false);
    cfg.rate_limit_max = 2;
    let state = Arc::new(AppState::from_config(cfg).unwrap());
    let app = build_router(state);
    let peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55));

    // Attempt 1 & 2 with different spoofed X-Forwarded-For values must still map to peer IP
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

    // Attempt 3 must be rate limited (429 + Retry-After)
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
