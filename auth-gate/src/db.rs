use crate::crypto::constant_time_eq_str;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Serialize;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct AuthProfile {
    pub email: Option<String>,
    pub passkey_user_id: String,
    pub totp_secret_enc: Option<String>,
    pub totp_pending_secret_enc: Option<String>,
    pub totp_enabled: bool,
    pub totp_last_step: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct PendingMfaRecord {
    pub token_hash: String,
    pub requested_ttl_secs: i64,
    pub next_path: String,
    pub failed_attempts: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PasskeySummary {
    pub id: String,
    pub name: String,
    pub aaguid: String,
    pub transports: Vec<String>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct StoredPasskey {
    pub id: String,
    pub credential_json: String,
    pub name: String,
    pub aaguid: String,
    pub transports: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct StoredChallenge {
    pub state_json: String,
    pub duration: Option<String>,
    pub next_path: Option<String>,
}

#[derive(Debug)]
pub struct StateDb {
    conn: Mutex<Connection>,
    rate_limit_max: i64,
    rate_limit_window_secs: i64,
}

impl StateDb {
    pub fn open(
        path: &Path,
        rate_limit_max: i64,
        rate_limit_window_secs: i64,
    ) -> rusqlite::Result<Self> {
        Self::open_with_email(path, rate_limit_max, rate_limit_window_secs, None)
    }

    pub fn open_with_email(
        path: &Path,
        rate_limit_max: i64,
        rate_limit_window_secs: i64,
        initial_email: Option<&str>,
    ) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            let _ = fs::create_dir_all(parent);
        }

        let conn = Connection::open(path)?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        conn.busy_timeout(Duration::from_millis(3000))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;

             CREATE TABLE IF NOT EXISTS rate_limits (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ip TEXT NOT NULL,
                 ts INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_rate_limits_ip_ts ON rate_limits (ip, ts);

             CREATE TABLE IF NOT EXISTS revoked_sessions (
                 jti TEXT PRIMARY KEY,
                 exp INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_revoked_sessions_exp ON revoked_sessions (exp);

             CREATE TABLE IF NOT EXISTS auth_profile (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 email TEXT,
                 passkey_user_id TEXT NOT NULL,
                 totp_secret_enc TEXT,
                 totp_pending_secret_enc TEXT,
                 totp_enabled INTEGER NOT NULL DEFAULT 0,
                 totp_last_step INTEGER
             );

             CREATE TABLE IF NOT EXISTS recovery_codes (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 code_hash TEXT NOT NULL,
                 used_at INTEGER
             );

             CREATE TABLE IF NOT EXISTS pending_mfa (
                 token_hash TEXT PRIMARY KEY,
                 requested_ttl_secs INTEGER NOT NULL,
                 next_path TEXT NOT NULL,
                 failed_attempts INTEGER NOT NULL DEFAULT 0,
                 expires_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_pending_mfa_expires_at ON pending_mfa (expires_at);

             CREATE TABLE IF NOT EXISTS webauthn_credentials (
                 id TEXT PRIMARY KEY,
                 credential_json TEXT NOT NULL,
                 name TEXT NOT NULL,
                 aaguid TEXT NOT NULL,
                 transports TEXT NOT NULL DEFAULT '[]',
                 created_at INTEGER NOT NULL,
                 last_used_at INTEGER
             );

             CREATE TABLE IF NOT EXISTS webauthn_challenges (
                 id TEXT PRIMARY KEY,
                 kind TEXT NOT NULL,
                 state_json TEXT NOT NULL,
                 duration TEXT,
                 next_path TEXT,
                 expires_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires_at ON webauthn_challenges (expires_at);",
        )?;

        let default_uuid = Uuid::new_v4().to_string();
        conn.execute(
            "INSERT OR IGNORE INTO auth_profile (id, email, passkey_user_id, totp_enabled) VALUES (1, ?1, ?2, 0)",
            params![initial_email, default_uuid],
        )?;

        for suffix in ["", "-wal", "-shm"] {
            let p = PathBuf::from(format!("{}{suffix}", path.display()));
            if p.exists() {
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
            }
        }

        Ok(Self {
            conn: Mutex::new(conn),
            rate_limit_max,
            rate_limit_window_secs,
        })
    }

    pub fn is_session_revoked(&self, jti: &str) -> rusqlite::Result<bool> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM revoked_sessions WHERE jti = ?1 LIMIT 1",
                params![jti],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn revoke_session(&self, jti: &str, exp: i64, now: i64) -> rusqlite::Result<()> {
        let mut conn = self.conn.lock().expect("state db mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM revoked_sessions WHERE exp <= ?1", params![now])?;
        tx.execute(
            "INSERT OR REPLACE INTO revoked_sessions (jti, exp) VALUES (?1, ?2)",
            params![jti, exp],
        )?;
        tx.commit()
    }

    /// Returns `Some(retry_after_secs)` when `ip_key` has reached `rate_limit_max` failed attempts
    /// inside `rate_limit_window_secs`.
    pub fn check_rate_limit(&self, ip_key: &str, now: i64) -> rusqlite::Result<Option<i64>> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        let cutoff = now.saturating_sub(self.rate_limit_window_secs);
        let (count, oldest): (i64, Option<i64>) = conn.query_row(
            "SELECT COUNT(*), MIN(ts) FROM rate_limits WHERE ip = ?1 AND ts > ?2",
            params![ip_key, cutoff],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if count >= self.rate_limit_max {
            let oldest_ts = oldest.unwrap_or(now);
            let retry_after = (oldest_ts + self.rate_limit_window_secs - now)
                .clamp(1, self.rate_limit_window_secs);
            return Ok(Some(retry_after));
        }
        Ok(None)
    }

    pub fn record_failed_attempt(&self, ip_key: &str, now: i64) -> rusqlite::Result<()> {
        let mut conn = self.conn.lock().expect("state db mutex poisoned");
        let cutoff = now.saturating_sub(self.rate_limit_window_secs);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM rate_limits WHERE ts <= ?1", params![cutoff])?;
        tx.execute(
            "INSERT INTO rate_limits (ip, ts) VALUES (?1, ?2)",
            params![ip_key, now],
        )?;
        tx.commit()
    }

    pub fn clear_rate_limit(&self, ip_key: &str) -> rusqlite::Result<()> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.execute("DELETE FROM rate_limits WHERE ip = ?1", params![ip_key])?;
        Ok(())
    }

    // =========================================================================
    // AUTH PROFILE & OPTIONAL 2FA TOTP
    // =========================================================================

    pub fn get_profile(&self) -> rusqlite::Result<AuthProfile> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.query_row(
            "SELECT email, passkey_user_id, totp_secret_enc, totp_pending_secret_enc, totp_enabled, totp_last_step FROM auth_profile WHERE id = 1",
            [],
            |row| {
                let enabled: i64 = row.get(4)?;
                Ok(AuthProfile {
                    email: row.get(0)?,
                    passkey_user_id: row.get(1)?,
                    totp_secret_enc: row.get(2)?,
                    totp_pending_secret_enc: row.get(3)?,
                    totp_enabled: enabled != 0,
                    totp_last_step: row.get(5)?,
                })
            },
        )
    }

    pub fn ensure_passkey_uuid(&self) -> rusqlite::Result<Uuid> {
        let profile = self.get_profile()?;
        if let Ok(parsed) = Uuid::parse_str(profile.passkey_user_id.trim()) {
            return Ok(parsed);
        }
        let generated = Uuid::new_v4();
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.execute(
            "UPDATE auth_profile SET passkey_user_id = ?1 WHERE id = 1",
            params![generated.to_string()],
        )?;
        Ok(generated)
    }

    pub fn update_email(&self, email: Option<&str>) -> rusqlite::Result<()> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.execute(
            "UPDATE auth_profile SET email = ?1 WHERE id = 1",
            params![email],
        )?;
        Ok(())
    }

    pub fn set_totp_pending_secret(&self, secret_enc: &str) -> rusqlite::Result<()> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.execute(
            "UPDATE auth_profile SET totp_pending_secret_enc = ?1 WHERE id = 1",
            params![secret_enc],
        )?;
        Ok(())
    }

    pub fn activate_totp(
        &self,
        secret_enc: &str,
        matched_step: i64,
        recovery_hashes: &[String],
    ) -> rusqlite::Result<()> {
        let mut conn = self.conn.lock().expect("state db mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM recovery_codes", [])?;
        for hash in recovery_hashes {
            tx.execute(
                "INSERT INTO recovery_codes (code_hash, used_at) VALUES (?1, NULL)",
                params![hash],
            )?;
        }
        tx.execute(
            "UPDATE auth_profile SET totp_secret_enc = ?1, totp_pending_secret_enc = NULL, totp_enabled = 1, totp_last_step = ?2 WHERE id = 1",
            params![secret_enc, matched_step],
        )?;
        tx.commit()
    }

    pub fn claim_totp_step(&self, matched_step: i64) -> rusqlite::Result<bool> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        let affected = conn.execute(
            "UPDATE auth_profile SET totp_last_step = ?1 WHERE id = 1 AND (totp_last_step IS NULL OR totp_last_step < ?1)",
            params![matched_step],
        )?;
        Ok(affected > 0)
    }

    pub fn disable_totp(&self) -> rusqlite::Result<()> {
        let mut conn = self.conn.lock().expect("state db mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE auth_profile SET totp_secret_enc = NULL, totp_pending_secret_enc = NULL, totp_enabled = 0, totp_last_step = NULL WHERE id = 1",
            [],
        )?;
        tx.execute("DELETE FROM recovery_codes", [])?;
        tx.execute("DELETE FROM pending_mfa", [])?;
        tx.commit()
    }

    pub fn count_remaining_recovery_codes(&self) -> rusqlite::Result<i64> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.query_row(
            "SELECT COUNT(*) FROM recovery_codes WHERE used_at IS NULL",
            [],
            |row| row.get(0),
        )
    }

    pub fn consume_recovery_code(&self, expected_hash: &str, now: i64) -> rusqlite::Result<bool> {
        let mut conn = self.conn.lock().expect("state db mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let candidates: Vec<(i64, String)> = {
            let mut stmt =
                tx.prepare("SELECT id, code_hash FROM recovery_codes WHERE used_at IS NULL")?;
            let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
            let mut items = Vec::new();
            for row in rows {
                items.push(row?);
            }
            items
        };

        let matched_id = candidates
            .into_iter()
            .find(|(_, stored)| constant_time_eq_str(stored, expected_hash))
            .map(|(id, _)| id);

        let Some(id) = matched_id else {
            tx.commit()?;
            return Ok(false);
        };

        let affected = tx.execute(
            "UPDATE recovery_codes SET used_at = ?1 WHERE id = ?2 AND used_at IS NULL",
            params![now, id],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    // =========================================================================
    // PENDING MFA SESSIONS
    // =========================================================================

    pub fn create_pending_mfa(
        &self,
        token_hash: &str,
        requested_ttl_secs: i64,
        next_path: &str,
        now: i64,
        expires_at: i64,
    ) -> rusqlite::Result<()> {
        let mut conn = self.conn.lock().expect("state db mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM pending_mfa WHERE expires_at <= ?1",
            params![now],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO pending_mfa (token_hash, requested_ttl_secs, next_path, failed_attempts, expires_at) VALUES (?1, ?2, ?3, 0, ?4)",
            params![token_hash, requested_ttl_secs, next_path, expires_at],
        )?;
        tx.commit()
    }

    pub fn get_pending_mfa(
        &self,
        token_hash: &str,
        now: i64,
    ) -> rusqlite::Result<Option<PendingMfaRecord>> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.query_row(
            "SELECT token_hash, requested_ttl_secs, next_path, failed_attempts, expires_at FROM pending_mfa WHERE token_hash = ?1 AND expires_at > ?2",
            params![token_hash, now],
            |row| {
                Ok(PendingMfaRecord {
                    token_hash: row.get(0)?,
                    requested_ttl_secs: row.get(1)?,
                    next_path: row.get(2)?,
                    failed_attempts: row.get(3)?,
                    expires_at: row.get(4)?,
                })
            },
        )
        .optional()
    }

    pub fn increment_pending_mfa_failures(&self, token_hash: &str) -> rusqlite::Result<i64> {
        let mut conn = self.conn.lock().expect("state db mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE pending_mfa SET failed_attempts = failed_attempts + 1 WHERE token_hash = ?1",
            params![token_hash],
        )?;
        let count: Option<i64> = tx
            .query_row(
                "SELECT failed_attempts FROM pending_mfa WHERE token_hash = ?1",
                params![token_hash],
                |row| row.get(0),
            )
            .optional()?;
        tx.commit()?;
        Ok(count.unwrap_or(0))
    }

    pub fn delete_pending_mfa(&self, token_hash: &str) -> rusqlite::Result<()> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.execute(
            "DELETE FROM pending_mfa WHERE token_hash = ?1",
            params![token_hash],
        )?;
        Ok(())
    }

    // =========================================================================
    // WEBAUTHN PASSKEYS & CHALLENGES
    // =========================================================================

    pub fn list_passkeys(&self) -> rusqlite::Result<Vec<PasskeySummary>> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, name, aaguid, transports, created_at, last_used_at FROM webauthn_credentials ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let transports_raw: String = row.get(3)?;
            let transports: Vec<String> = serde_json::from_str(&transports_raw).unwrap_or_default();
            Ok(PasskeySummary {
                id: row.get(0)?,
                name: row.get(1)?,
                aaguid: row.get(2)?,
                transports,
                created_at: row.get(4)?,
                last_used_at: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn count_passkeys(&self) -> rusqlite::Result<i64> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.query_row("SELECT COUNT(*) FROM webauthn_credentials", [], |row| {
            row.get(0)
        })
    }

    pub fn get_passkey(&self, id: &str) -> rusqlite::Result<Option<StoredPasskey>> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.query_row(
            "SELECT id, credential_json, name, aaguid, transports, created_at, last_used_at FROM webauthn_credentials WHERE id = ?1",
            params![id],
            |row| {
                Ok(StoredPasskey {
                    id: row.get(0)?,
                    credential_json: row.get(1)?,
                    name: row.get(2)?,
                    aaguid: row.get(3)?,
                    transports: row.get(4)?,
                    created_at: row.get(5)?,
                    last_used_at: row.get(6)?,
                })
            },
        )
        .optional()
    }

    pub fn list_passkey_credentials_json(&self) -> rusqlite::Result<Vec<String>> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        let mut stmt = conn.prepare("SELECT credential_json FROM webauthn_credentials")?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn insert_passkey(
        &self,
        id: &str,
        credential_json: &str,
        name: &str,
        aaguid: &str,
        transports_json: &str,
        created_at: i64,
    ) -> rusqlite::Result<bool> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        let affected = conn.execute(
            "INSERT OR IGNORE INTO webauthn_credentials (id, credential_json, name, aaguid, transports, created_at, last_used_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
            params![id, credential_json, name, aaguid, transports_json, created_at],
        )?;
        Ok(affected > 0)
    }

    pub fn update_passkey_usage(
        &self,
        id: &str,
        credential_json: &str,
        last_used_at: i64,
    ) -> rusqlite::Result<()> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.execute(
            "UPDATE webauthn_credentials SET credential_json = ?1, last_used_at = ?2 WHERE id = ?3",
            params![credential_json, last_used_at, id],
        )?;
        Ok(())
    }

    pub fn rename_passkey(&self, id: &str, name: &str) -> rusqlite::Result<bool> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        let affected = conn.execute(
            "UPDATE webauthn_credentials SET name = ?1 WHERE id = ?2",
            params![name, id],
        )?;
        Ok(affected > 0)
    }

    pub fn delete_passkey(&self, id: &str) -> rusqlite::Result<bool> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        let affected = conn.execute(
            "DELETE FROM webauthn_credentials WHERE id = ?1",
            params![id],
        )?;
        Ok(affected > 0)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn store_challenge(
        &self,
        id: &str,
        kind: &str,
        state_json: &str,
        duration: Option<&str>,
        next_path: Option<&str>,
        now: i64,
        expires_at: i64,
    ) -> rusqlite::Result<()> {
        let mut conn = self.conn.lock().expect("state db mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM webauthn_challenges WHERE expires_at <= ?1",
            params![now],
        )?;
        tx.execute(
            "INSERT INTO webauthn_challenges (id, kind, state_json, duration, next_path, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id, kind, state_json, duration, next_path, expires_at],
        )?;
        tx.commit()
    }

    pub fn take_challenge(
        &self,
        id: &str,
        kind: &str,
        now: i64,
    ) -> rusqlite::Result<Option<StoredChallenge>> {
        let mut conn = self.conn.lock().expect("state db mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM webauthn_challenges WHERE expires_at <= ?1",
            params![now],
        )?;
        let row = tx
            .query_row(
                "SELECT state_json, duration, next_path FROM webauthn_challenges WHERE id = ?1 AND kind = ?2 AND expires_at > ?3",
                params![id, kind, now],
                |r| {
                    Ok(StoredChallenge {
                        state_json: r.get(0)?,
                        duration: r.get(1)?,
                        next_path: r.get(2)?,
                    })
                },
            )
            .optional()?;
        if row.is_some() {
            tx.execute("DELETE FROM webauthn_challenges WHERE id = ?1", params![id])?;
        }
        tx.commit()?;
        Ok(row)
    }
}
