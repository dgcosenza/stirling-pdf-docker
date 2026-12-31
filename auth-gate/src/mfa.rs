use crate::config::{GateConfig, normalize_rp_id};
use crate::crypto::constant_time_eq_str;
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use axum::http::HeaderMap;
use base64::{
    Engine as _, engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD,
};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use qrcode::{QrCode, render::svg};
use rand::RngCore;
use rand::rngs::OsRng;
use sha1::Sha1;
use sha2::Sha256;
use std::net::IpAddr;
use std::time::Duration;
use url::Url;
use uuid::Uuid;
use webauthn_rs_core::WebauthnCore;
use webauthn_rs_core::proto::{
    AttestationConveyancePreference, AttestationMetadata, AuthenticationState, COSEAlgorithm,
    CreationChallengeResponse, Credential, CredentialID, RegisterPublicKeyCredential,
    RegistrationState, RequestChallengeResponse, UserVerificationPolicy,
};

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;

pub const TOTP_PERIOD_SECS: i64 = 30;
pub const TOTP_ISSUER: &str = "Stirling-PDF";
pub const RECOVERY_CODE_COUNT: usize = 8;
pub const ZERO_AAGUID: &str = "00000000-0000-0000-0000-000000000000";

const RECOVERY_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

fn derive_totp_aes_key(session_secret: &str) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(session_secret.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(b"stirling-auth-gate-totp-aes256gcm-v1");
    let digest = mac.finalize().into_bytes();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest[..32]);
    key
}

pub fn encrypt_totp_secret(plaintext_base32: &str, session_secret: &str) -> Result<String, String> {
    let key = derive_totp_aes_key(session_secret);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "cipher init error".to_string())?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext_base32.as_bytes())
        .map_err(|_| "encryption failed".to_string())?;
    Ok(format!(
        "v1:{}:{}",
        hex::encode(nonce_bytes),
        hex::encode(ciphertext)
    ))
}

pub fn decrypt_totp_secret(encoded: &str, session_secret: &str) -> Result<String, String> {
    let mut parts = encoded.split(':');
    let version = parts.next().ok_or_else(|| "invalid format".to_string())?;
    if version != "v1" {
        return Err("unsupported encryption version".to_string());
    }
    let nonce_hex = parts.next().ok_or_else(|| "missing nonce".to_string())?;
    let ct_hex = parts
        .next()
        .ok_or_else(|| "missing ciphertext".to_string())?;
    if parts.next().is_some() {
        return Err("unexpected trailing data".to_string());
    }
    let nonce_bytes = hex::decode(nonce_hex).map_err(|_| "invalid nonce".to_string())?;
    if nonce_bytes.len() != 12 {
        return Err("invalid nonce length".to_string());
    }
    let ciphertext = hex::decode(ct_hex).map_err(|_| "invalid ciphertext".to_string())?;
    let key = derive_totp_aes_key(session_secret);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "cipher init error".to_string())?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_slice())
        .map_err(|_| "decryption failed".to_string())?;
    String::from_utf8(plaintext).map_err(|_| "invalid utf8 secret".to_string())
}

pub fn generate_totp_secret_base32() -> String {
    let mut bytes = [0u8; 20];
    OsRng.fill_bytes(&mut bytes);
    BASE32_NOPAD.encode(&bytes)
}

pub fn decode_base32_secret(secret_base32: &str) -> Result<Vec<u8>, String> {
    let clean: String = secret_base32
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=' && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    BASE32_NOPAD
        .decode(clean.as_bytes())
        .map_err(|_| "invalid base32 secret".to_string())
}

pub fn compute_totp_code_for_step(secret_bytes: &[u8], step: i64) -> Option<String> {
    if step < 0 || secret_bytes.is_empty() {
        return None;
    }
    let counter = (step as u64).to_be_bytes();
    let mut mac = <HmacSha1 as Mac>::new_from_slice(secret_bytes).ok()?;
    mac.update(&counter);
    let hash = mac.finalize().into_bytes();
    let offset = (hash[19] & 0x0f) as usize;
    let binary = ((u32::from(hash[offset]) & 0x7f) << 24)
        | (u32::from(hash[offset + 1]) << 16)
        | (u32::from(hash[offset + 2]) << 8)
        | u32::from(hash[offset + 3]);
    let otp = binary % 1_000_000;
    Some(format!("{otp:06}"))
}

/// Verifies a 6-digit RFC 6238 SHA-1 TOTP code within a +/- 1 time step window (30s period).
/// Rejects any matched step `<= last_step` to prevent single-step code replay.
pub fn verify_totp_step(
    secret_base32: &str,
    raw_code: &str,
    last_step: Option<i64>,
    now_unix_secs: i64,
) -> Option<i64> {
    let digits: String = raw_code
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if digits.len() != 6 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secret_bytes = decode_base32_secret(secret_base32).ok()?;
    let current_step = now_unix_secs.div_euclid(TOTP_PERIOD_SECS);
    for delta in [-1i64, 0, 1] {
        let candidate_step = current_step + delta;
        if let Some(prev) = last_step
            && candidate_step <= prev
        {
            continue;
        }
        if let Some(expected) = compute_totp_code_for_step(&secret_bytes, candidate_step)
            && constant_time_eq_str(&digits, &expected)
        {
            return Some(candidate_step);
        }
    }
    None
}

fn percent_encode_uri_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

pub fn build_otpauth_uri(account_label: &str, secret_base32: &str) -> String {
    build_otpauth_uri_with_issuer(TOTP_ISSUER, account_label, secret_base32)
}

pub fn build_otpauth_uri_with_issuer(
    issuer: &str,
    account_label: &str,
    secret_base32: &str,
) -> String {
    let clean_issuer = issuer.trim();
    let effective_issuer = if clean_issuer.is_empty() {
        TOTP_ISSUER
    } else {
        clean_issuer
    };
    let issuer_enc = percent_encode_uri_component(effective_issuer);
    let account_enc = percent_encode_uri_component(account_label);
    format!(
        "otpauth://totp/{issuer_enc}:{account_enc}?secret={secret_base32}&issuer={issuer_enc}&algorithm=SHA1&digits=6&period={TOTP_PERIOD_SECS}"
    )
}

pub fn generate_qr_svg(content: &str) -> Result<String, String> {
    let code = QrCode::new(content.as_bytes()).map_err(|_| "failed to encode QR".to_string())?;
    let image = code
        .render::<svg::Color>()
        .min_dimensions(200, 200)
        .dark_color(svg::Color("#0f172a"))
        .light_color(svg::Color("#ffffff"))
        .quiet_zone(true)
        .build();
    Ok(image)
}

pub fn svg_to_data_uri(svg_markup: &str) -> String {
    let encoded = STANDARD.encode(svg_markup.as_bytes());
    format!("data:image/svg+xml;base64,{encoded}")
}

pub fn generate_recovery_codes() -> Vec<String> {
    let mut codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    let mut buf = [0u8; 8];
    for _ in 0..RECOVERY_CODE_COUNT {
        OsRng.fill_bytes(&mut buf);
        let mut s = String::with_capacity(9);
        for (i, b) in buf.iter().enumerate() {
            if i == 4 {
                s.push('-');
            }
            let idx = (*b as usize) % RECOVERY_ALPHABET.len();
            s.push(RECOVERY_ALPHABET[idx] as char);
        }
        codes.push(s);
    }
    codes
}

pub fn normalize_recovery_code(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

pub fn hash_recovery_code(raw: &str, session_secret: &str) -> String {
    let normalized = normalize_recovery_code(raw);
    let mut mac = <HmacSha256 as Mac>::new_from_slice(session_secret.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(b"stirling-auth-gate-recovery-v1:");
    mac.update(normalized.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

pub fn base64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn is_valid_base64url(value: &str) -> bool {
    !value.is_empty()
        && value.len() % 4 != 1
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn passkey_user_id_b64url(uuid: &Uuid) -> String {
    base64url_encode(uuid.as_bytes())
}

pub fn sanitize_passkey_name(raw: Option<&str>) -> String {
    let cleaned: String = raw
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "Passkey".to_string()
    } else {
        trimmed.chars().take(80).collect()
    }
}

fn split_hostname_from_authority(authority: &str) -> &str {
    if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    }
}

/// Builds a `WebauthnCore` dynamically derived from `AUTH_WEBAUTHN_RP_ID` / `STIRLING_AUTH_RP_ID`
/// (when explicitly set) or the sanitized request host (`X-Forwarded-Host` when `TRUST_PROXY=true`,
/// otherwise `Host`), with zero hardcoded private hostnames.
pub fn build_webauthn_core(
    config: &GateConfig,
    headers: &HeaderMap,
) -> Result<(WebauthnCore, String), String> {
    let is_https = config.is_https(headers);
    let req_host = config.resolve_request_host(headers).unwrap_or_default();
    let req_hostname = split_hostname_from_authority(&req_host).to_ascii_lowercase();
    let is_local_dev = req_hostname == "localhost";

    let rp_id = if is_local_dev {
        "localhost".to_string()
    } else if let Some(ref configured) = config.webauthn_rp_id {
        configured.clone()
    } else if let Some(derived) = normalize_rp_id(&req_hostname) {
        derived
    } else {
        return Err(
            "Passkeys require HTTPS on a valid domain name or http://localhost for local development"
                .to_string(),
        );
    };

    if rp_id.parse::<IpAddr>().is_ok() {
        return Err("WebAuthn RP ID cannot be a raw IP address".to_string());
    }

    let mut allowed_origins: Vec<Url> = Vec::new();
    if let Some(ref configured_origin) = config.webauthn_origin
        && let Ok(url) = Url::parse(configured_origin)
    {
        allowed_origins.push(url);
    }

    let req_matches_rp = !req_hostname.is_empty()
        && (req_hostname == rp_id || req_hostname.ends_with(&format!(".{rp_id}")));
    if req_matches_rp && !req_host.is_empty() {
        let scheme = if is_https {
            "https"
        } else if is_local_dev {
            "http"
        } else {
            "https"
        };
        if let Ok(url) = Url::parse(&format!("{scheme}://{req_host}"))
            && !allowed_origins.contains(&url)
        {
            allowed_origins.push(url);
        }
    }

    if allowed_origins.is_empty() {
        let fallback_scheme = if is_local_dev && !is_https {
            "http"
        } else {
            "https"
        };
        let fallback_url = Url::parse(&format!("{fallback_scheme}://{rp_id}"))
            .map_err(|_| "failed to construct WebAuthn origin".to_string())?;
        allowed_origins.push(fallback_url);
    }

    let core = WebauthnCore::new_unsafe_experts_only(
        &config.webauthn_rp_name,
        &rp_id,
        allowed_origins,
        Duration::from_secs(60),
        Some(false),
        Some(is_local_dev),
    );
    Ok((core, rp_id))
}

pub fn start_passkey_registration_options(
    core: &WebauthnCore,
    user_uuid: Uuid,
    user_name: &str,
    user_display_name: &str,
    exclude_ids: Vec<CredentialID>,
) -> Result<(CreationChallengeResponse, RegistrationState), String> {
    let builder = core
        .new_challenge_register_builder(user_uuid.as_bytes(), user_name, user_display_name)
        .map_err(|e| format!("registration builder failed: {e}"))?
        .attestation(AttestationConveyancePreference::None)
        .credential_algorithms(COSEAlgorithm::secure_algs())
        .require_resident_key(true)
        .authenticator_attachment(None)
        .user_verification_policy(UserVerificationPolicy::Preferred)
        .reject_synchronised_authenticators(false)
        .exclude_credentials(if exclude_ids.is_empty() {
            None
        } else {
            Some(exclude_ids)
        });

    core.generate_challenge_register(builder)
        .map_err(|e| format!("failed to generate passkey registration challenge: {e}"))
}

pub fn start_discoverable_auth_options(
    core: &WebauthnCore,
) -> Result<(RequestChallengeResponse, AuthenticationState), String> {
    let builder = core
        .new_challenge_authenticate_builder(Vec::new(), Some(UserVerificationPolicy::Preferred))
        .map_err(|e| format!("authentication builder failed: {e}"))?
        .allow_backup_eligible_upgrade(true);

    core.generate_challenge_authenticate(builder)
        .map_err(|e| format!("failed to generate passkey login challenge: {e}"))
}

pub fn start_mfa_passkey_auth_options(
    core: &WebauthnCore,
    creds: Vec<Credential>,
) -> Result<(RequestChallengeResponse, AuthenticationState), String> {
    let builder = core
        .new_challenge_authenticate_builder(creds, Some(UserVerificationPolicy::Preferred))
        .map_err(|e| format!("MFA passkey builder failed: {e}"))?
        .allow_backup_eligible_upgrade(true);

    core.generate_challenge_authenticate(builder)
        .map_err(|e| format!("failed to generate MFA passkey challenge: {e}"))
}

pub fn extract_aaguid(cred: &Credential, _reg: &RegisterPublicKeyCredential) -> String {
    match &cred.attestation.metadata {
        AttestationMetadata::Packed { aaguid } | AttestationMetadata::Tpm { aaguid, .. } => {
            aaguid.to_string()
        }
        _ => ZERO_AAGUID.to_string(),
    }
}

pub fn extract_transports_json(cred: &Credential) -> String {
    let transports: Vec<String> = cred
        .transports
        .as_ref()
        .map(|list| {
            list.iter()
                .filter_map(|t| serde_json::to_value(t).ok())
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    serde_json::to_string(&transports).unwrap_or_else(|_| "[]".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DEFAULT_AUTH_SUBTITLE, DEFAULT_AUTH_TITLE, DEFAULT_WEBAUTHN_RP_NAME};
    use crate::crypto::{DUMMY_ARGON2ID_HASH, DURATION_7D_SECS, generate_session_secret};
    use axum::http::{HeaderValue, header};
    use std::net::SocketAddr;
    use std::path::PathBuf;

    fn sample_cfg(trust_proxy: bool, rp_id: Option<&str>) -> GateConfig {
        GateConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 8080)),
            upstream_url: Url::parse("http://127.0.0.1:8081").unwrap(),
            username: Some("operator".to_string()),
            user_email: Some("operator@example.test".to_string()),
            password_hash: DUMMY_ARGON2ID_HASH.to_string(),
            session_secret: generate_session_secret(),
            state_db_path: PathBuf::from(":memory:"),
            trust_proxy,
            force_secure_cookie: false,
            default_duration_secs: DURATION_7D_SECS,
            argon2_max_concurrency: 2,
            argon2_max_waiters: 16,
            rate_limit_max: 10,
            rate_limit_window_secs: 300,
            webauthn_rp_id: rp_id.map(ToOwned::to_owned),
            webauthn_origin: None,
            webauthn_rp_name: DEFAULT_WEBAUTHN_RP_NAME.to_string(),
            auth_title: DEFAULT_AUTH_TITLE.to_string(),
            auth_subtitle: DEFAULT_AUTH_SUBTITLE.to_string(),
        }
    }

    #[test]
    fn totp_secret_aes_gcm_roundtrip_and_tamper_rejection() {
        let secret = generate_totp_secret_base32();
        let primary = generate_session_secret();
        let alternate = generate_session_secret();
        let enc = encrypt_totp_secret(&secret, &primary).expect("encrypt");
        assert!(enc.starts_with("v1:"));
        assert!(!enc.contains(&secret));
        let dec = decrypt_totp_secret(&enc, &primary).expect("decrypt");
        assert_eq!(dec, secret);

        assert!(decrypt_totp_secret(&enc, &alternate).is_err());

        let mut tampered = enc.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'a' { 'b' } else { 'a' });
        assert!(decrypt_totp_secret(&tampered, &primary).is_err());
    }

    #[test]
    fn rfc6238_sha1_totp_matches_standard_vector_and_blocks_replay() {
        let rfc_secret_b32 = BASE32_NOPAD.encode(b"12345678901234567890");
        assert_eq!(
            verify_totp_step(&rfc_secret_b32, "287082", None, 59),
            Some(1)
        );
        assert_eq!(
            verify_totp_step(&rfc_secret_b32, "287082", None, 60),
            Some(1)
        );
        assert_eq!(verify_totp_step(&rfc_secret_b32, "287082", None, 120), None);
        assert_eq!(
            verify_totp_step(&rfc_secret_b32, "287082", Some(1), 59),
            None
        );
        assert_eq!(
            verify_totp_step(&rfc_secret_b32, "287 082", None, 59),
            Some(1)
        );
        assert_eq!(verify_totp_step(&rfc_secret_b32, "28708a", None, 59), None);
        assert_eq!(verify_totp_step(&rfc_secret_b32, "12345", None, 59), None);
    }

    #[test]
    fn qr_svg_and_recovery_codes_generate_cleanly() {
        let secret = generate_totp_secret_base32();
        let uri = build_otpauth_uri("operator@example.test", &secret);
        assert!(uri.starts_with("otpauth://totp/Stirling-PDF:"));
        assert!(uri.contains(&format!("secret={secret}")));
        let svg = generate_qr_svg(&uri).expect("qr svg");
        assert!(svg.contains("<svg"));
        assert!(svg.contains("</svg>"));
        let data_uri = svg_to_data_uri(&svg);
        assert!(data_uri.starts_with("data:image/svg+xml;base64,"));

        let codes = generate_recovery_codes();
        assert_eq!(codes.len(), 8);
        for c in &codes {
            assert_eq!(c.len(), 9);
            assert_eq!(c.as_bytes()[4], b'-');
            let h1 = hash_recovery_code(c, "secret-key");
            let h2 = hash_recovery_code(&c.to_lowercase().replace('-', " "), "secret-key");
            assert_eq!(h1, h2);
        }
    }

    #[test]
    fn webauthn_derives_dynamic_rpid_and_preferred_uv() {
        let cfg = sample_cfg(true, None);
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            "x-forwarded-host",
            HeaderValue::from_static("pdf.example.test"),
        );
        hdrs.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        let (core, rp_id) = build_webauthn_core(&cfg, &hdrs).expect("webauthn core");
        assert_eq!(rp_id, "pdf.example.test");

        let user_uuid = Uuid::new_v4();
        let (ccr, reg_state) = start_passkey_registration_options(
            &core,
            user_uuid,
            "operator@example.test",
            "operator",
            vec![],
        )
        .expect("start reg");
        let reg_val = serde_json::to_value(&ccr).expect("serialize ccr");
        assert_eq!(reg_val["publicKey"]["rp"]["id"], "pdf.example.test");
        assert_eq!(
            reg_val["publicKey"]["authenticatorSelection"]["userVerification"],
            "preferred"
        );
        assert_eq!(
            reg_val["publicKey"]["authenticatorSelection"]["requireResidentKey"],
            true
        );
        assert!(serde_json::to_string(&reg_state).is_ok());

        let (rcr, auth_state) = start_discoverable_auth_options(&core).expect("start auth");
        let auth_val = serde_json::to_value(&rcr).expect("serialize rcr");
        assert_eq!(auth_val["publicKey"]["rpId"], "pdf.example.test");
        assert_eq!(auth_val["publicKey"]["userVerification"], "preferred");
        assert!(serde_json::to_string(&auth_state).is_ok());

        // Localhost dev fallback
        let mut local_hdrs = HeaderMap::new();
        local_hdrs.insert(header::HOST, HeaderValue::from_static("localhost:8080"));
        let (_, local_rp) = build_webauthn_core(&cfg, &local_hdrs).expect("local core");
        assert_eq!(local_rp, "localhost");

        let b64_uid = passkey_user_id_b64url(&user_uuid);
        assert!(is_valid_base64url(&b64_uid));
    }
}
