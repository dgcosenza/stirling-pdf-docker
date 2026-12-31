use crate::crypto::{DURATION_1D_SECS, DURATION_7D_SECS, DURATION_14D_SECS, DURATION_30D_SECS};
use axum::http::{HeaderMap, HeaderValue, header};
use sha2::{Digest, Sha256};

const LOGIN_HTML_TEMPLATE: &str = include_str!("../assets/login.html");
const LOGOUT_HTML_TEMPLATE: &str = include_str!("../assets/logout.html");
const SECURITY_HTML_TEMPLATE: &str = include_str!("../assets/security.html");
pub const LOGIN_CSS: &str = include_str!("../assets/login.css");
pub const THEME_JS: &str = include_str!("../assets/theme.js");
pub const WEBAUTHN_JS: &str = include_str!("../assets/webauthn.js");
pub const LOGIN_JS: &str = include_str!("../assets/login.js");
pub const SECURITY_JS: &str = include_str!("../assets/security.js");
pub const FAVICON_SVG: &str = include_str!("../assets/favicon.svg");

const STRICT_PAGE_CSP: &str = "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; img-src 'self' data:; style-src 'self'; style-src-attr 'none'; script-src 'self'; script-src-attr 'none'; font-src 'self'; connect-src 'self'; frame-src 'none'";

const USERNAME_FIELD_HTML: &str = r#"<div class="mc-field">
              <label class="mc-label" for="username">Username or Email</label>
              <div class="mc-input-wrap">
                <span class="mc-input-icon" aria-hidden="true">
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/>
                    <circle cx="12" cy="7" r="4"/>
                  </svg>
                </span>
                <input
                  id="username"
                  name="username"
                  type="text"
                  class="mc-input"
                  autocomplete="username webauthn"
                  autocapitalize="none"
                  autocorrect="off"
                  spellcheck="false"
                  enterkeyhint="next"
                  aria-describedby="mc-login-heading"
                  maxlength="254"
                  required
                  autofocus
                  placeholder="Enter username or email"
                >
              </div>
            </div>"#;

#[derive(Debug, Clone)]
pub struct UiAssets {
    pub asset_ver: String,
    pub page_csp: HeaderValue,
}

impl UiAssets {
    pub fn build() -> Self {
        let mut hasher = Sha256::new();
        for blob in [
            LOGIN_CSS,
            THEME_JS,
            WEBAUTHN_JS,
            LOGIN_JS,
            SECURITY_JS,
            FAVICON_SVG,
        ] {
            hasher.update(blob.as_bytes());
        }
        let digest = hex::encode(hasher.finalize());
        let asset_ver = digest[..10].to_string();
        Self {
            asset_ver,
            page_csp: HeaderValue::from_static(STRICT_PAGE_CSP),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn render_login_html(
        &self,
        auth_title: &str,
        auth_subtitle: &str,
        identifier_required: bool,
        default_duration_secs: i64,
        next_path: &str,
        alert_type: Option<&str>,
        alert_message: Option<&str>,
        initial_mfa: bool,
        mfa_passkey_count: i64,
    ) -> String {
        let card_subtitle = if identifier_required {
            "Sign in with your username, email, or passkey to continue."
        } else {
            "Enter your workspace password or use a registered passkey to continue."
        };
        let username_block = if identifier_required {
            USERNAME_FIELD_HTML
        } else {
            ""
        };
        let pw_autofocus = if identifier_required {
            ""
        } else {
            " autofocus"
        };
        let banner = match (alert_type, alert_message) {
            (Some(kind), Some(text)) => {
                let (cls, role) = if kind == "success" {
                    ("mc-alert mc-alert-success", "status")
                } else {
                    ("mc-alert mc-alert-error", "alert")
                };
                format!(
                    "<div id=\"login-alert\" class=\"{cls}\" role=\"{role}\" aria-live=\"assertive\"><span class=\"alert-text\">{}</span></div>",
                    html_escape(text)
                )
            }
            _ => "<div id=\"login-alert\" class=\"mc-alert\" role=\"alert\" aria-live=\"assertive\" hidden><span class=\"alert-text\"></span></div>".to_string(),
        };

        let duration_options = build_duration_options(default_duration_secs);
        let initial_mfa_attr = if initial_mfa { "1" } else { "0" };
        let credentials_hidden = if initial_mfa { " hidden" } else { "" };
        let mfa_hidden = if initial_mfa { "" } else { " hidden" };
        let escaped_title = html_escape(auth_title);
        let escaped_subtitle = html_escape(auth_subtitle);

        LOGIN_HTML_TEMPLATE
            .replace("<!--ASSET_VER-->", &self.asset_ver)
            .replace("<!--AUTH_TITLE-->", &escaped_title)
            .replace("<!--AUTH_SUBTITLE-->", &escaped_subtitle)
            .replace("<!--SUBTITLE_TEXT-->", card_subtitle)
            .replace("<!--ALERT_BANNER-->", &banner)
            .replace("<!--NEXT_VALUE-->", &html_escape(next_path))
            .replace("<!--USERNAME_FIELD-->", username_block)
            .replace("<!--PASSWORD_AUTOFOCUS-->", pw_autofocus)
            .replace("<!--DURATION_OPTIONS-->", &duration_options)
            .replace("<!--INITIAL_MFA-->", initial_mfa_attr)
            .replace("<!--MFA_PASSKEY_COUNT-->", &mfa_passkey_count.to_string())
            .replace("<!--CREDENTIALS_HIDDEN-->", credentials_hidden)
            .replace("<!--MFA_HIDDEN-->", mfa_hidden)
    }

    pub fn render_logout_html(&self, auth_title: &str) -> String {
        LOGOUT_HTML_TEMPLATE
            .replace("<!--ASSET_VER-->", &self.asset_ver)
            .replace("<!--AUTH_TITLE-->", &html_escape(auth_title))
    }

    pub fn render_security_html(&self, auth_title: &str, account_label: &str) -> String {
        SECURITY_HTML_TEMPLATE
            .replace("<!--ASSET_VER-->", &self.asset_ver)
            .replace("<!--AUTH_TITLE-->", &html_escape(auth_title))
            .replace("<!--ACCOUNT_LABEL-->", &html_escape(account_label))
    }

    pub fn apply_page_security_headers(&self, headers: &mut HeaderMap) {
        headers.insert(header::CONTENT_SECURITY_POLICY, self.page_csp.clone());
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
        headers.insert(
            header::HeaderName::from_static("cross-origin-opener-policy"),
            HeaderValue::from_static("same-origin"),
        );
        headers.insert(
            header::HeaderName::from_static("permissions-policy"),
            HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
        );
    }
}

fn build_duration_options(default_secs: i64) -> String {
    let options = [
        ("1d", "1 day", DURATION_1D_SECS),
        ("7d", "7 days", DURATION_7D_SECS),
        ("14d", "14 days", DURATION_14D_SECS),
        ("30d", "30 days", DURATION_30D_SECS),
    ];
    let mut out = String::new();
    for (val, label, secs) in options {
        if secs == default_secs {
            out.push_str(&format!(
                "<option value=\"{val}\" selected>{label}</option>"
            ));
        } else {
            out.push_str(&format!("<option value=\"{val}\">{label}</option>"));
        }
    }
    out
}

pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}
