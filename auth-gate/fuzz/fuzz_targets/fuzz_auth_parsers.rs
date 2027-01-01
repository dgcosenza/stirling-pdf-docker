#![no_main]

use libfuzzer_sys::fuzz_target;
use stirling_auth_gate::config::{normalize_optional_email, validate_next_path};
use stirling_auth_gate::mfa::{is_valid_base64url, sanitize_passkey_name};

fuzz_target!(|data: &[u8]| {
    if let Ok(input) = std::str::from_utf8(data) {
        let next = validate_next_path(input);
        assert!(next.starts_with('/'));
        assert!(!next.starts_with("//"));
        let _ = normalize_optional_email(Some(input));
        let _ = is_valid_base64url(input);
        let sanitized = sanitize_passkey_name(input);
        assert!(sanitized.chars().count() <= 64);
    }
});
