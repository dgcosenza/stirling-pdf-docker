use crate::crypto::{
    DURATION_1D_SECS, DURATION_7D_SECS, DURATION_14D_SECS, DURATION_30D_SECS,
    generate_session_secret, hash_password_argon2id, validate_argon2id_phc,
};
use axum::http::{HeaderMap, header};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use url::Url;
use zeroize::Zeroize;

pub const SECURE_COOKIE_NAME: &str = "__Host-stirling_session";
pub const PLAIN_COOKIE_NAME: &str = "stirling_session";
pub const SECURE_MFA_COOKIE_NAME: &str = "__Host-stirling_mfa";
pub const PLAIN_MFA_COOKIE_NAME: &str = "stirling_mfa";

pub const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:8080";
pub const DEFAULT_UPSTREAM_URL: &str = "http://127.0.0.1:8081";
pub const DEFAULT_CONFIGS_DIR: &str = "/configs";
pub const DEFAULT_FALLBACK_DB: &str = "/tmp/stirling-auth-state.sqlite";
pub const DEFAULT_WEBAUTHN_RP_NAME: &str = "Stirling-PDF";
pub const DEFAULT_AUTH_TITLE: &str = "Stirling-PDF";
pub const DEFAULT_AUTH_SUBTITLE: &str = "Self-Hosted PDF Toolkit";
pub const MAX_AUTH_TITLE_CHARS: usize = 80;
pub const MAX_AUTH_SUBTITLE_CHARS: usize = 120;
pub const DEFAULT_ARGON2_MAX_CONCURRENCY: usize = 2;
pub const DEFAULT_ARGON2_MAX_WAITERS: usize = 16;
pub const DEFAULT_RATE_LIMIT_MAX: i64 = 10;
pub const DEFAULT_RATE_LIMIT_WINDOW_SECS: i64 = 300;

#[derive(Debug, Clone)]
pub struct GateConfig {
    pub listen_addr: SocketAddr,
    pub upstream_url: Url,
    pub username: Option<String>,
    pub user_email: Option<String>,
    pub password_hash: String,
    pub session_secret: String,
    pub state_db_path: PathBuf,
    pub trust_proxy: bool,
    pub force_secure_cookie: bool,
    pub default_duration_secs: i64,
    pub argon2_max_concurrency: usize,
    pub argon2_max_waiters: usize,
    pub rate_limit_max: i64,
    pub rate_limit_window_secs: i64,
    pub webauthn_rp_id: Option<String>,
    pub webauthn_origin: Option<String>,
    pub webauthn_rp_name: String,
    pub auth_title: String,
    pub auth_subtitle: String,
}

pub fn parse_env_bool(raw: &str) -> bool {
    matches!(raw.trim().to_ascii_lowercase().as_str(), "true" | "1")
}

pub fn parse_allowed_duration(raw: &str) -> Option<i64> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1d" => Some(DURATION_1D_SECS),
        "7d" => Some(DURATION_7D_SECS),
        "14d" => Some(DURATION_14D_SECS),
        "30d" => Some(DURATION_30D_SECS),
        _ => None,
    }
}

pub fn resolve_duration_secs(raw: Option<&str>, default_secs: i64) -> i64 {
    let safe_default = match default_secs {
        DURATION_1D_SECS | DURATION_7D_SECS | DURATION_14D_SECS | DURATION_30D_SECS => default_secs,
        _ => DURATION_7D_SECS,
    };
    raw.and_then(parse_allowed_duration).unwrap_or(safe_default)
}

pub fn normalize_optional_email(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 254 || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return None;
    }
    let (local, domain) = trimmed.split_once('@')?;
    if local.is_empty()
        || local.len() > 64
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return None;
    }
    Some(trimmed)
}

pub fn sanitize_branding_text(raw: &str, max_chars: usize) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(max_chars)
        .collect();
    let final_trimmed = cleaned.trim().to_string();
    if final_trimmed.is_empty() {
        None
    } else {
        Some(final_trimmed)
    }
}

pub fn normalize_rp_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed.contains('/')
        || trimmed.contains(':')
        || trimmed.contains('@')
        || trimmed.contains('\\')
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return None;
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(trimmed)
}

fn env_non_empty(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn read_secret_file(path: &str, trim_all: bool) -> Result<String, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read secret file '{path}': {e}"))?;
    let cleaned = if trim_all {
        raw.trim().to_string()
    } else {
        raw.trim_end_matches(&['\r', '\n'][..]).to_string()
    };
    if cleaned.is_empty() {
        return Err(format!("secret file '{path}' is empty"));
    }
    Ok(cleaned)
}

fn read_env_or_file(
    file_var: &str,
    val_var: &str,
    trim_all: bool,
) -> Result<Option<String>, String> {
    if let Some(path) = env_non_empty(file_var) {
        return read_secret_file(&path, trim_all).map(Some);
    }
    if let Ok(raw) = env::var(val_var) {
        let cleaned = if trim_all {
            raw.trim().to_string()
        } else {
            raw.trim_end_matches(&['\r', '\n'][..]).to_string()
        };
        if !cleaned.is_empty() {
            return Ok(Some(cleaned));
        }
    }
    Ok(None)
}

fn is_dir_writable(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let probe = dir.join(format!(".stirling-auth-probe-{}", std::process::id()));
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&probe)
    {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn resolve_state_db_path() -> PathBuf {
    if let Some(explicit) = env_non_empty("AUTH_STATE_DB") {
        return PathBuf::from(explicit);
    }
    let configs = Path::new(DEFAULT_CONFIGS_DIR);
    if is_dir_writable(configs) {
        return configs.join("auth-state.sqlite");
    }
    let tmp_default = PathBuf::from(DEFAULT_FALLBACK_DB);
    if let Some(parent) = tmp_default.parent()
        && is_dir_writable(parent)
    {
        return tmp_default;
    }
    if let Some(tmpdir) = env_non_empty("TMPDIR") {
        return PathBuf::from(tmpdir).join("stirling-auth-state.sqlite");
    }
    tmp_default
}

fn load_or_create_persisted_secret(path: &Path) -> Result<String, String> {
    if path.is_file() {
        let existing = read_secret_file(&path.display().to_string(), true)?;
        if existing.len() >= 32 {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
            return Ok(existing);
        }
    }
    let secret = generate_session_secret();
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| {
            format!(
                "failed to persist session secret at {}: {e}",
                path.display()
            )
        })?;
    file.write_all(secret.as_bytes())
        .and_then(|_| file.write_all(b"\n"))
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("failed to write session secret at {}: {e}", path.display()))?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    Ok(secret)
}

fn resolve_session_secret() -> Result<String, String> {
    if let Some(secret) = read_env_or_file("SESSION_SECRET_FILE", "SESSION_SECRET", true)? {
        if secret.len() < 32 {
            return Err("SESSION_SECRET must be at least 32 characters long".to_string());
        }
        return Ok(secret);
    }

    let configs = Path::new(DEFAULT_CONFIGS_DIR);
    if is_dir_writable(configs) {
        let secret_path = configs.join(".auth-session-secret");
        return load_or_create_persisted_secret(&secret_path);
    }

    eprintln!(
        "stirling-auth-gate: /configs is not writable and SESSION_SECRET is unset; using ephemeral in-memory session secret"
    );
    Ok(generate_session_secret())
}

fn resolve_password_hash() -> Result<String, String> {
    // Priority 1: PASSWORD_HASH_FILE / PASSWORD_HASH (zero plaintext password)
    if let Some(hash) = read_env_or_file("PASSWORD_HASH_FILE", "PASSWORD_HASH", true)? {
        validate_argon2id_phc(&hash)?;
        return Ok(hash);
    }

    // Priority 2: backwards-compatible PASSWORD_FILE / PASSWORD (hashed once in memory, plaintext zeroized)
    if let Some(mut plaintext) = read_env_or_file("PASSWORD_FILE", "PASSWORD", false)? {
        eprintln!(
            "stirling-auth-gate: hashing startup password with RFC 9106 Argon2id (for zero-plaintext deployments, prefer PASSWORD_HASH_FILE)"
        );
        let hashed = hash_password_argon2id(&plaintext);
        plaintext.zeroize();
        return hashed;
    }

    Err(
        "REQUIRE_LOGIN is enabled but no credentials are configured: set PASSWORD_HASH_FILE, PASSWORD_HASH, PASSWORD_FILE, or PASSWORD"
            .to_string(),
    )
}

fn resolve_optional_email() -> Result<Option<String>, String> {
    let raw = match read_env_or_file("AUTH_USER_EMAIL_FILE", "AUTH_USER_EMAIL", true)? {
        Some(v) => Some(v),
        None => read_env_or_file("STIRLING_AUTH_EMAIL_FILE", "STIRLING_AUTH_EMAIL", true)?,
    };
    match raw {
        Some(val) => match normalize_optional_email(&val) {
            Some(norm) => Ok(Some(norm)),
            None => Err(format!(
                "invalid email configured in AUTH_USER_EMAIL / STIRLING_AUTH_EMAIL: '{val}'"
            )),
        },
        None => Ok(None),
    }
}

fn resolve_webauthn_rp_id() -> Result<Option<String>, String> {
    let raw = env_non_empty("AUTH_WEBAUTHN_RP_ID").or_else(|| env_non_empty("STIRLING_AUTH_RP_ID"));
    match raw {
        Some(val) => match normalize_rp_id(&val) {
            Some(norm) => Ok(Some(norm)),
            None => Err(format!(
                "invalid AUTH_WEBAUTHN_RP_ID / STIRLING_AUTH_RP_ID '{val}'"
            )),
        },
        None => Ok(None),
    }
}

fn resolve_webauthn_origin() -> Result<Option<String>, String> {
    let raw =
        env_non_empty("AUTH_WEBAUTHN_ORIGIN").or_else(|| env_non_empty("STIRLING_AUTH_ORIGIN"));
    match raw {
        Some(val) => {
            let parsed = Url::parse(&val)
                .map_err(|e| format!("invalid AUTH_WEBAUTHN_ORIGIN '{val}': {e}"))?;
            let scheme = parsed.scheme();
            if (scheme != "https" && scheme != "http") || parsed.host_str().is_none() {
                return Err("AUTH_WEBAUTHN_ORIGIN must be an http:// or https:// URL".to_string());
            }
            Ok(Some(parsed.origin().ascii_serialization()))
        }
        None => Ok(None),
    }
}

impl GateConfig {
    pub fn from_env() -> Result<Self, String> {
        let listen_raw = env_non_empty("LISTEN_ADDR").unwrap_or_else(|| {
            if let Some(port) = env_non_empty("SERVER_PORT") {
                format!("0.0.0.0:{port}")
            } else {
                DEFAULT_LISTEN_ADDR.to_string()
            }
        });
        let listen_addr: SocketAddr = listen_raw
            .parse()
            .map_err(|e| format!("invalid LISTEN_ADDR '{listen_raw}': {e}"))?;

        let upstream_raw =
            env_non_empty("UPSTREAM_URL").unwrap_or_else(|| DEFAULT_UPSTREAM_URL.to_string());
        let upstream_url = Url::parse(&upstream_raw)
            .map_err(|e| format!("invalid UPSTREAM_URL '{upstream_raw}': {e}"))?;
        if upstream_url.scheme() != "http" || upstream_url.host_str().is_none() {
            return Err("UPSTREAM_URL must be a valid http:// URL with host".to_string());
        }

        let username = read_env_or_file("USERNAME_FILE", "USERNAME", true)?;
        if let Some(ref u) = username
            && u.len() > 128
        {
            return Err("USERNAME must not exceed 128 bytes".to_string());
        }

        let user_email = resolve_optional_email()?;
        let password_hash = resolve_password_hash()?;
        let session_secret = resolve_session_secret()?;
        let state_db_path = resolve_state_db_path();

        let trust_proxy = env_non_empty("TRUST_PROXY").is_some_and(|v| parse_env_bool(&v));
        let force_secure_cookie =
            env_non_empty("AUTH_FORCE_SECURE_COOKIE").is_some_and(|v| parse_env_bool(&v));

        let default_duration_secs = env_non_empty("AUTH_DEFAULT_DURATION")
            .and_then(|v| parse_allowed_duration(&v))
            .unwrap_or(DURATION_7D_SECS);

        let argon2_max_concurrency = env_non_empty("ARGON2_MAX_CONCURRENCY")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(DEFAULT_ARGON2_MAX_CONCURRENCY)
            .clamp(1, 8);

        let argon2_max_waiters = env_non_empty("ARGON2_MAX_WAITERS")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(DEFAULT_ARGON2_MAX_WAITERS)
            .clamp(1, 128);

        let rate_limit_max = env_non_empty("AUTH_RATE_LIMIT_MAX")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(DEFAULT_RATE_LIMIT_MAX)
            .clamp(1, 100);

        let rate_limit_window_secs = env_non_empty("AUTH_RATE_LIMIT_WINDOW_SECS")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(DEFAULT_RATE_LIMIT_WINDOW_SECS)
            .clamp(10, 86_400);

        let auth_title = env_non_empty("AUTH_TITLE")
            .and_then(|v| sanitize_branding_text(&v, MAX_AUTH_TITLE_CHARS))
            .unwrap_or_else(|| DEFAULT_AUTH_TITLE.to_string());
        let auth_subtitle = env_non_empty("AUTH_SUBTITLE")
            .and_then(|v| sanitize_branding_text(&v, MAX_AUTH_SUBTITLE_CHARS))
            .unwrap_or_else(|| DEFAULT_AUTH_SUBTITLE.to_string());

        let webauthn_rp_id = resolve_webauthn_rp_id()?;
        let webauthn_origin = resolve_webauthn_origin()?;
        let webauthn_rp_name = env_non_empty("AUTH_WEBAUTHN_RP_NAME")
            .and_then(|v| sanitize_branding_text(&v, 64))
            .unwrap_or_else(|| {
                sanitize_branding_text(&auth_title, 64)
                    .unwrap_or_else(|| DEFAULT_WEBAUTHN_RP_NAME.to_string())
            });

        Ok(Self {
            listen_addr,
            upstream_url,
            username,
            user_email,
            password_hash,
            session_secret,
            state_db_path,
            trust_proxy,
            force_secure_cookie,
            default_duration_secs,
            argon2_max_concurrency,
            argon2_max_waiters,
            rate_limit_max,
            rate_limit_window_secs,
            webauthn_rp_id,
            webauthn_origin,
            webauthn_rp_name,
            auth_title,
            auth_subtitle,
        })
    }

    pub fn is_https(&self, headers: &HeaderMap) -> bool {
        if self.force_secure_cookie {
            return true;
        }
        if !self.trust_proxy {
            return false;
        }
        headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|raw| raw.split(',').next())
            .map(|proto| proto.trim().eq_ignore_ascii_case("https"))
            .unwrap_or(false)
    }

    pub fn active_cookie_name(&self, headers: &HeaderMap) -> &'static str {
        if self.is_https(headers) {
            SECURE_COOKIE_NAME
        } else {
            PLAIN_COOKIE_NAME
        }
    }

    pub fn active_mfa_cookie_name(&self, headers: &HeaderMap) -> &'static str {
        if self.is_https(headers) {
            SECURE_MFA_COOKIE_NAME
        } else {
            PLAIN_MFA_COOKIE_NAME
        }
    }

    /// Extracts the active session cookie value. Rejects duplicate cookie names to prevent
    /// cookie-tossing / smuggling attacks.
    pub fn extract_session_cookie(&self, headers: &HeaderMap) -> Option<String> {
        extract_cookie_by_name(headers, self.active_cookie_name(headers))
    }

    /// Extracts the active pending-MFA cookie value. Rejects duplicate cookie names.
    pub fn extract_mfa_cookie(&self, headers: &HeaderMap) -> Option<String> {
        extract_cookie_by_name(headers, self.active_mfa_cookie_name(headers))
    }

    /// Resolves client IP, honoring `CF-Connecting-IP` / `X-Forwarded-For` / `X-Real-IP`
    /// ONLY when `TRUST_PROXY=true|1`.
    pub fn extract_client_ip(&self, headers: &HeaderMap, peer_ip: IpAddr) -> IpAddr {
        if !self.trust_proxy {
            return peer_ip;
        }
        if let Some(cf) = headers
            .get("cf-connecting-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .and_then(|s| s.parse::<IpAddr>().ok())
        {
            return cf;
        }
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            for candidate in xff.split(',') {
                if let Ok(ip) = candidate.trim().parse::<IpAddr>() {
                    return ip;
                }
            }
        }
        if let Some(xri) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .and_then(|s| s.parse::<IpAddr>().ok())
        {
            return xri;
        }
        peer_ip
    }

    /// Resolves the sanitized request host (`X-Forwarded-Host` when `TRUST_PROXY=true`, else `Host`).
    pub fn resolve_request_host(&self, headers: &HeaderMap) -> Option<String> {
        if self.trust_proxy
            && let Some(raw) = headers
                .get("x-forwarded-host")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split(',').next())
                .and_then(normalize_host_header)
        {
            return Some(raw);
        }
        headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .and_then(normalize_host_header)
    }

    /// Strict CSRF validation for state-changing `/auth/*` POST endpoints.
    /// 1. Rejects any `Sec-Fetch-Site` other than `same-origin`.
    /// 2. Validates every present `Origin` and `Referer` against the request host
    ///    (`Host`, plus `X-Forwarded-Host` only when `TRUST_PROXY=true`).
    /// 3. Requires at least one of `Origin` or `Referer` to be present.
    pub fn check_csrf(&self, headers: &HeaderMap) -> bool {
        if let Some(sfs) = headers
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .map(|s| {
                s.split(',')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
            })
            .filter(|s| !s.is_empty())
            && sfs != "same-origin"
        {
            return false;
        }

        let allowed_hosts = self.allowed_request_hosts(headers);
        if allowed_hosts.is_empty() {
            return false;
        }

        let origin = headers
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let referer = headers
            .get(header::REFERER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if origin.is_none() && referer.is_none() {
            return false;
        }

        if let Some(orig) = origin {
            let Some(orig_host) = extract_normalized_url_host(orig) else {
                return false;
            };
            if !allowed_hosts.iter().any(|h| h == &orig_host) {
                return false;
            }
        }

        if let Some(ref_val) = referer {
            let Some(ref_host) = extract_normalized_url_host(ref_val) else {
                return false;
            };
            if !allowed_hosts.iter().any(|h| h == &ref_host) {
                return false;
            }
        }

        true
    }

    fn allowed_request_hosts(&self, headers: &HeaderMap) -> Vec<String> {
        let mut hosts = Vec::new();
        if let Some(raw) = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .and_then(normalize_host_header)
        {
            hosts.push(raw);
        }
        if self.trust_proxy
            && let Some(raw) = headers
                .get("x-forwarded-host")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split(',').next())
                .and_then(normalize_host_header)
            && !hosts.contains(&raw)
        {
            hosts.push(raw);
        }
        hosts
    }
}

fn extract_cookie_by_name(headers: &HeaderMap, target: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for hv in headers.get_all(header::COOKIE) {
        let Ok(raw) = hv.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            let Some((name, val)) = trimmed.split_once('=') else {
                continue;
            };
            if name.trim() == target {
                if found.is_some() {
                    return None;
                }
                let v = val.trim();
                if v.is_empty() {
                    return None;
                }
                found = Some(v.to_string());
            }
        }
    }
    found
}

pub fn normalize_host_header(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed.contains('/')
        || trimmed.contains('@')
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return None;
    }
    let normalized = trimmed
        .strip_suffix(":443")
        .or_else(|| trimmed.strip_suffix(":80"))
        .unwrap_or(&trimmed);
    Some(normalized.to_string())
}

fn extract_normalized_url_host(raw: &str) -> Option<String> {
    if raw.eq_ignore_ascii_case("null") {
        return None;
    }
    let parsed = Url::parse(raw).ok()?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    let authority = match (scheme, parsed.port()) {
        ("https", Some(443)) | ("http", Some(80)) | (_, None) => host,
        (_, Some(p)) => format!("{host}:{p}"),
    };
    Some(authority)
}

/// Computes the rate-limit key for a client IP: exact IPv4 address (unwrapping IPv4-mapped IPv6)
/// or IPv6 `/64` prefix so rotating interface identifiers cannot bypass throttling.
pub fn rate_limit_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.to_string();
            }
            let masked = u128::from(v6) & (!0u128 << 64);
            format!("{}/64", Ipv6Addr::from(masked))
        }
    }
}

/// Strictly validates the optional `next` redirect parameter to prevent open redirects and loops.
/// Permits `/auth/security` so signed-out visitors can land back on security settings after sign-in.
pub fn validate_next_path(raw: Option<&str>) -> String {
    let Some(val) = raw else {
        return "/".to_string();
    };
    let trimmed = val.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || !trimmed.starts_with('/')
        || trimmed.starts_with("//")
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return "/".to_string();
    }
    let Ok(parsed) = Url::parse(&format!("http://localhost{trimmed}")) else {
        return "/".to_string();
    };
    if parsed.host_str() != Some("localhost")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
    {
        return "/".to_string();
    }
    let path = parsed.path();
    let lower = path.to_ascii_lowercase();
    if lower == "/auth/security" {
        return "/auth/security".to_string();
    }
    if lower == "/auth/login" || lower == "/auth/logout" || lower.starts_with("/auth/") {
        return "/".to_string();
    }
    match parsed.query() {
        Some(q) if !q.is_empty() => format!("{path}?{q}"),
        _ => path.to_string(),
    }
}
