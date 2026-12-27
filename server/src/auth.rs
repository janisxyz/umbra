//! Authentication primitives: verifier hashing, sessions, CSRF,
//! enumeration-resistant fake salts, input validation, rate limiting.
//!
//! Zero-knowledge shape (see CONTRACT.md): the browser derives an
//! `authVerifier` from the password with PBKDF2 and sends only that.
//! The server stores an Argon2id hash of the verifier, so a database
//! leak yields an offline-guessing oracle equivalent to a password
//! hash — but never the master key or file keys. The password itself
//! never reaches the server.
//!
//! Argon2id hashing/verification is deliberately CPU-expensive
//! (~tens of ms). Async handlers should call [`hash_verifier`] and
//! [`verify_verifier`] via `tokio::task::spawn_blocking` so the runtime
//! threads stay free.

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use base64::engine::general_purpose::{
    STANDARD as BASE64, STANDARD_NO_PAD as BASE64_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD,
};
use base64::Engine;
use hmac::{Hmac, Mac};
use rand::Rng;
use rusqlite::OptionalExtension;
use serde::Serialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::db::{new_id, now_unix, rfc3339, Db};
use crate::error::{ApiError, ApiResult};

/// Session cookie name (HttpOnly).
pub const SESSION_COOKIE: &str = "umbra_session";
/// CSRF cookie name (readable by JS; echoed back in [`CSRF_HEADER`]).
pub const CSRF_COOKIE: &str = "umbra_csrf";
/// Header that must equal the [`CSRF_COOKIE`] value on mutations.
pub const CSRF_HEADER: &str = "x-umbra-csrf";
/// Session lifetime: 30 days from creation (absolute, not sliding).
pub const SESSION_TTL_SECS: i64 = 30 * 24 * 60 * 60;
/// Cap on live sessions per user. Login is rate-limited per IP, but a
/// distributed attacker holding the password could otherwise grow the
/// sessions table without bound; past the cap the oldest sessions are
/// evicted (50 devices is far beyond legitimate use).
pub const MAX_SESSIONS_PER_USER: i64 = 50;

// ---------------------------------------------------------------------------
// Verifier hashing (Argon2id)
// ---------------------------------------------------------------------------

/// Hash a client-supplied auth verifier with Argon2id (crate defaults:
/// m = 19 MiB, t = 2, p = 1 — the OWASP-recommended profile) and a fresh
/// random salt. Returns the PHC string to store in `users.verifier_hash`.
pub fn hash_verifier(verifier: &str) -> ApiResult<String> {
    validate_verifier_shape(verifier)?;
    // 128-bit random salt, generated with the same CSPRNG as session
    // tokens (avoids pulling password-hash's rand_core/getrandom chain).
    let salt_bytes: [u8; 16] = rand::rng().random();
    let salt = SaltString::encode_b64(&salt_bytes)
        .map_err(|e| ApiError::internal(anyhow::anyhow!("argon2 salt encoding failed: {e}")))?;
    Argon2::default()
        .hash_password(verifier.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|e| ApiError::internal(anyhow::anyhow!("argon2 hashing failed: {e}")))
}

/// Argon2 parameter floor/cap for stored verifier hashes. Verification
/// normally takes its parameters from the PHC string, so a downgraded
/// (or absurdly expensive) stored hash — DB tampering, a bad migration,
/// a future parameter change gone wrong — would silently weaken or
/// DoS every login. Hashes outside this window fail closed instead:
/// the floor is exactly what [`hash_verifier`] produces today
/// (m = 19 MiB, t = 2, p = 1, v = 0x13, 32-byte output, 16-byte salt),
/// the cap leaves room for a future parameter bump.
fn stored_hash_params_ok(parsed: &PasswordHash<'_>) -> bool {
    if parsed.algorithm.as_str() != "argon2id" || parsed.version != Some(19) {
        return false;
    }
    let (Some(m), Some(t), Some(p)) = (
        parsed.params.get_decimal("m"),
        parsed.params.get_decimal("t"),
        parsed.params.get_decimal("p"),
    ) else {
        return false;
    };
    if !(19 * 1024..=1024 * 1024).contains(&m)
        || !(2..=10).contains(&t)
        || !(1..=16).contains(&p)
    {
        return false;
    }
    // 16-byte salt encodes to 22 base64 chars; 32-byte output exactly.
    let salt_ok = parsed
        .salt
        .map(|salt| (22..=64).contains(&salt.len()))
        .unwrap_or(false);
    let hash_ok = parsed.hash.map(|hash| hash.len() == 32).unwrap_or(false);
    salt_ok && hash_ok
}

fn dummy_hash() -> &'static str {
    static DUMMY_HASH: OnceLock<String> = OnceLock::new();
    DUMMY_HASH.get_or_init(|| {
        // Fixed dummy input; the hash is generated once per process with
        // the same parameters as real verifier hashes.
        hash_verifier("umbra-dummy-verifier-for-timing-equalization")
            .expect("argon2 hashing of dummy verifier")
    })
}

/// Burn one full Argon2 verification so failure paths that cannot run
/// the real check (malformed input, malformed/downgraded stored hash)
/// cost the same as a genuine wrong-verifier attempt and do not become
/// a timing oracle for account/hash state.
fn burn_dummy_work() {
    if let Ok(parsed) = PasswordHash::new(dummy_hash()) {
        let _ = Argon2::default().verify_password(
            b"umbra-dummy-verifier-for-timing-equalization",
            &parsed,
        );
    }
}

/// Verify a verifier against a stored Argon2id PHC hash. Returns `false`
/// for wrong verifiers and for malformed or parameter-downgraded stored
/// hashes alike; the comparison inside Argon2 verification is
/// constant-time, and every failure path costs one Argon2 run.
pub fn verify_verifier(verifier: &str, stored_hash: &str) -> bool {
    if validate_verifier_shape(verifier).is_err() {
        burn_dummy_work();
        return false;
    }
    let Ok(parsed) = PasswordHash::new(stored_hash) else {
        burn_dummy_work();
        return false;
    };
    if !stored_hash_params_ok(&parsed) {
        burn_dummy_work();
        return false;
    }
    Argon2::default()
        .verify_password(verifier.as_bytes(), &parsed)
        .is_ok()
}

/// Perform a throwaway Argon2 verification so that login attempts for
/// unknown usernames cost the same time as real ones. Always returns
/// `false`, and always does the full Argon2 work — even for a
/// malformed-shape verifier, which must not short-circuit into a fast
/// response distinguishable from a real attempt. Call this on the
/// unknown-user branch of login.
pub fn verify_verifier_dummy(verifier: &str) -> bool {
    let input = if validate_verifier_shape(verifier).is_ok() {
        verifier
    } else {
        "umbra-dummy-verifier-for-timing-equalization"
    };
    if let Ok(parsed) = PasswordHash::new(dummy_hash()) {
        let _ = Argon2::default().verify_password(input.as_bytes(), &parsed);
    }
    false
}

fn validate_verifier_shape(verifier: &str) -> ApiResult<()> {
    // The client sends a 256-bit verifier (base64 ≈ 44 chars). Accept a
    // generous window for encoding flexibility, reject abuse-sized input
    // before it reaches Argon2.
    if verifier.len() < 16 || verifier.len() > 512 {
        return Err(ApiError::bad_request("verifier has invalid length"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------

/// Generate a fresh 256-bit random token, base64url without padding
/// (43 chars). Used for session and CSRF tokens.
pub fn generate_token() -> String {
    let bytes: [u8; 32] = rand::rng().random();
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Generate a session token. Only its SHA-256 hash is stored server-side
/// (see [`hash_session_token`]); the raw token goes in the cookie.
pub fn generate_session_token() -> String {
    generate_token()
}

/// Generate a CSRF token for the double-submit cookie/header check.
pub fn generate_csrf_token() -> String {
    generate_token()
}

/// SHA-256 hex digest of a session token — the form stored in
/// `sessions.token_hash`, so a DB leak does not yield usable sessions.
pub fn hash_session_token(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Constant-time string equality (for CSRF token comparison). Both
/// sides are hashed first so the comparison is always over 32 bytes:
/// neither length nor content leaks through timing, even if one side
/// is an attacker-chosen value of arbitrary length.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let digest_a = Sha256::digest(a.as_bytes());
    let digest_b = Sha256::digest(b.as_bytes());
    digest_a.ct_eq(&digest_b).unwrap_u8() == 1
}

// ---------------------------------------------------------------------------
// Fake salts (username-enumeration resistance)
// ---------------------------------------------------------------------------

/// The salt pair returned by `POST /api/auth/login/start`. The same
/// shape is returned for real and unknown users.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Salts {
    pub auth_salt: String,
    pub master_salt: String,
}

/// Derive deterministic fake salts for an unknown username from the
/// server secret (HMAC-SHA256, domain-separated per salt purpose).
/// Deterministic so repeated probes of the same name return identical
/// salts — exactly like a real account — while revealing nothing and
/// requiring no storage. Salts are 16 bytes, base64, matching the
/// client-generated real salts.
pub fn fake_salts(server_secret: &[u8; 32], username: &str) -> Salts {
    Salts {
        auth_salt: fake_salt(server_secret, b"umbra/fake-auth-salt/v1", username),
        master_salt: fake_salt(server_secret, b"umbra/fake-master-salt/v1", username),
    }
}

fn fake_salt(server_secret: &[u8; 32], domain: &[u8], username: &str) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(server_secret).expect("HMAC accepts any key length");
    mac.update(domain);
    mac.update(&[0]);
    // Usernames are unique case-insensitively, so normalize before
    // deriving or "Alice"/"alice" probes would return different salts.
    mac.update(username.to_ascii_lowercase().as_bytes());
    let tag = mac.finalize().into_bytes();
    BASE64.encode(&tag[..16])
}

// ---------------------------------------------------------------------------
// Input validation
// ---------------------------------------------------------------------------

/// Validate a username per contract: 3–32 chars of `[a-zA-Z0-9_.-]`.
pub fn validate_username(username: &str) -> ApiResult<()> {
    let len = username.chars().count();
    if !(3..=32).contains(&len)
        || !username
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(ApiError::bad_request(
            "username must be 3-32 characters of letters, digits, '_', '.', '-'",
        ));
    }
    Ok(())
}

/// Decode a base64 field (standard or URL-safe, padded or not) and check
/// the decoded length is within `min_len..=max_len`. Returns the decoded
/// bytes; callers that store the original string still get validation
/// that it is well-formed base64 of a sane size. `field` names the JSON
/// field for the error message.
pub fn validate_b64(field: &str, value: &str, min_len: usize, max_len: usize) -> ApiResult<Vec<u8>> {
    // Reject absurd inputs before decoding (base64 expands ~4/3).
    if value.len() > max_len.saturating_mul(2).saturating_add(64) {
        return Err(ApiError::bad_request(format!("{field} is too large")));
    }
    let decoded = BASE64
        .decode(value)
        .or_else(|_| BASE64_NO_PAD.decode(value))
        .or_else(|_| URL_SAFE.decode(value))
        .or_else(|_| URL_SAFE_NO_PAD.decode(value))
        .map_err(|_| ApiError::bad_request(format!("{field} is not valid base64")))?;
    if decoded.len() < min_len || decoded.len() > max_len {
        return Err(ApiError::bad_request(format!(
            "{field} must decode to {min_len}-{max_len} bytes"
        )));
    }
    Ok(decoded)
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

/// A newly created session. `token` and `csrf_token` are the raw values
/// for the `Set-Cookie` headers; only the token hash is persisted.
#[derive(Debug, Clone)]
pub struct CreatedSession {
    pub session_id: String,
    pub token: String,
    pub csrf_token: String,
    /// Unix seconds.
    pub expires_at: i64,
}

/// The authenticated identity behind a session cookie.
#[derive(Debug, Clone)]
pub struct AuthSession {
    pub session_id: String,
    pub user_id: String,
    pub username: String,
    pub quota_bytes: i64,
    pub totp_enabled: bool,
    /// Unix seconds (account creation).
    pub user_created_at: i64,
    /// Unix seconds (session expiry).
    pub expires_at: i64,
}

/// Create and persist a session for `user_id`.
pub fn create_session(
    db: &Db,
    user_id: &str,
    user_agent: Option<&str>,
    ip: Option<&str>,
) -> ApiResult<CreatedSession> {
    let session_id = new_id();
    let token = generate_session_token();
    let csrf_token = generate_csrf_token();
    let now = now_unix();
    let expires_at = now + SESSION_TTL_SECS;
    // Cap stored user-agent length; it is display-only in the session list.
    let user_agent = user_agent.map(|ua| ua.chars().take(256).collect::<String>());
    db.with_conn(|conn| {
        // Prune this user's expired sessions, then evict the oldest
        // live ones beyond the per-user cap (see MAX_SESSIONS_PER_USER).
        conn.execute(
            "DELETE FROM sessions WHERE user_id = ?1 AND expires_at <= ?2",
            rusqlite::params![user_id, now],
        )?;
        conn.execute(
            // rowid breaks same-second ties by insertion order; the
            // random UUID id would evict arbitrary sessions.
            "DELETE FROM sessions WHERE user_id = ?1 AND id NOT IN (
                 SELECT id FROM sessions WHERE user_id = ?1
                 ORDER BY created_at DESC, rowid DESC LIMIT ?2
             )",
            rusqlite::params![user_id, MAX_SESSIONS_PER_USER - 1],
        )?;
        conn.execute(
            "INSERT INTO sessions (id, user_id, token_hash, user_agent, ip,
                                   created_at, last_seen_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7)",
            rusqlite::params![
                session_id,
                user_id,
                hash_session_token(&token),
                user_agent,
                ip,
                now,
                expires_at
            ],
        )?;
        Ok::<_, ApiError>(())
    })?;
    Ok(CreatedSession {
        session_id,
        token,
        csrf_token,
        expires_at,
    })
}

/// Resolve a raw session token (from the cookie) to its identity.
/// Missing, unknown, and expired tokens all yield
/// [`ApiError::Unauthorized`] indistinguishably; expired rows are
/// deleted opportunistically. `last_seen_at` is refreshed at most
/// hourly to avoid a write per request.
pub fn authenticate(db: &Db, token: &str) -> ApiResult<AuthSession> {
    if token.is_empty() || token.len() > 128 {
        return Err(ApiError::Unauthorized);
    }
    let token_hash = hash_session_token(token);
    let now = now_unix();
    db.with_conn(|conn| {
        let row = conn
            .query_row(
                "SELECT s.id, s.user_id, s.expires_at, s.last_seen_at,
                        u.username, u.quota_bytes, u.totp_enabled, u.created_at
                 FROM sessions s JOIN users u ON u.id = s.user_id
                 WHERE s.token_hash = ?1",
                [&token_hash],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, i64>(7)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            session_id,
            user_id,
            expires_at,
            last_seen_at,
            username,
            quota_bytes,
            totp_enabled,
            user_created_at,
        )) = row
        else {
            return Err(ApiError::Unauthorized);
        };
        if expires_at <= now {
            conn.execute("DELETE FROM sessions WHERE id = ?1", [&session_id])?;
            return Err(ApiError::Unauthorized);
        }
        if now - last_seen_at >= 3600 {
            conn.execute(
                "UPDATE sessions SET last_seen_at = ?1 WHERE id = ?2",
                rusqlite::params![now, session_id],
            )?;
        }
        Ok(AuthSession {
            session_id,
            user_id,
            username,
            quota_bytes,
            totp_enabled: totp_enabled != 0,
            user_created_at,
            expires_at,
        })
    })
}


/// Authenticated caller, extracted from the `umbra_session` cookie.
///
/// Handlers take `user: AuthUser` and scope every query by
/// `user.user_id`; ownership failures are 404s (see `error` module).
/// Missing, unknown and expired session cookies are all an
/// indistinguishable 401.
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub user_id: String,
    pub username: String,
    pub session_id: String,
}

impl axum::extract::FromRequestParts<crate::AppState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &crate::AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = parts
            .headers
            .get(axum::http::header::COOKIE)
            .and_then(|value| value.to_str().ok())
            .and_then(|header| parse_cookie(header, SESSION_COOKIE))
            .ok_or(ApiError::Unauthorized)?;
        let session = authenticate(&state.db, &token)?;
        Ok(AuthUser {
            user_id: session.user_id,
            username: session.username,
            session_id: session.session_id,
        })
    }
}

/// One entry of `GET /api/me/sessions`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionInfo {
    pub id: String,
    pub user_agent: Option<String>,
    pub ip: Option<String>,
    /// RFC 3339 UTC.
    pub created_at: String,
    /// RFC 3339 UTC.
    pub last_seen_at: String,
    /// RFC 3339 UTC.
    pub expires_at: String,
    /// True for the session making the current request.
    pub current: bool,
}

/// List a user's live sessions, newest first.
pub fn list_sessions(
    db: &Db,
    user_id: &str,
    current_session_id: Option<&str>,
) -> ApiResult<Vec<SessionInfo>> {
    let now = now_unix();
    db.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT id, user_agent, ip, created_at, last_seen_at, expires_at
             FROM sessions WHERE user_id = ?1 AND expires_at > ?2
             ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(rusqlite::params![user_id, now], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
            ))
        })?;
        let mut sessions = Vec::new();
        for row in rows {
            let (id, user_agent, ip, created_at, last_seen_at, expires_at) = row?;
            sessions.push(SessionInfo {
                current: current_session_id == Some(id.as_str()),
                id,
                user_agent,
                ip,
                created_at: rfc3339(created_at),
                last_seen_at: rfc3339(last_seen_at),
                expires_at: rfc3339(expires_at),
            });
        }
        Ok(sessions)
    })
}

/// Revoke one of a user's sessions. Returns `false` if no such session
/// exists for that user (handler maps that to 404).
pub fn revoke_session(db: &Db, user_id: &str, session_id: &str) -> ApiResult<bool> {
    db.with_conn(|conn| {
        let changed = conn.execute(
            "DELETE FROM sessions WHERE id = ?1 AND user_id = ?2",
            rusqlite::params![session_id, user_id],
        )?;
        Ok(changed > 0)
    })
}

/// Revoke all of a user's sessions except `keep_session_id` (used after
/// password change). Returns how many were revoked.
pub fn revoke_other_sessions(db: &Db, user_id: &str, keep_session_id: &str) -> ApiResult<u64> {
    db.with_conn(|conn| {
        let changed = conn.execute(
            "DELETE FROM sessions WHERE user_id = ?1 AND id != ?2",
            rusqlite::params![user_id, keep_session_id],
        )?;
        Ok(changed as u64)
    })
}

/// Rotate a session: atomically delete `old_session_id` (which must
/// belong to `user_id`) and issue a fresh session token + CSRF token.
/// Call this after every credential-grade change — password change,
/// TOTP enable/disable — so a token issued before the change (possibly
/// fixated or stolen) does not survive it. With `revoke_others`, every
/// other session of the user dies too. Returns `None` (and creates
/// nothing) if the old session is not the user's.
///
/// Coordinator wiring: the password-change and TOTP handlers must call
/// this and attach the returned tokens as fresh `Set-Cookie` headers;
/// today they keep the pre-change session alive.
pub fn rotate_session(
    db: &Db,
    user_id: &str,
    old_session_id: &str,
    revoke_others: bool,
    user_agent: Option<&str>,
    ip: Option<&str>,
) -> ApiResult<Option<CreatedSession>> {
    let session = CreatedSession {
        session_id: new_id(),
        token: generate_session_token(),
        csrf_token: generate_csrf_token(),
        expires_at: now_unix() + SESSION_TTL_SECS,
    };
    let now = now_unix();
    let user_agent = user_agent.map(|ua| ua.chars().take(256).collect::<String>());
    let rotated = db.with_tx(|tx| -> ApiResult<bool> {
        let deleted = tx.execute(
            "DELETE FROM sessions WHERE id = ?1 AND user_id = ?2",
            rusqlite::params![old_session_id, user_id],
        )?;
        if deleted == 0 {
            return Ok(false);
        }
        if revoke_others {
            tx.execute(
                "DELETE FROM sessions WHERE user_id = ?1",
                rusqlite::params![user_id],
            )?;
        }
        tx.execute(
            "INSERT INTO sessions (id, user_id, token_hash, user_agent, ip,
                                   created_at, last_seen_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7)",
            rusqlite::params![
                session.session_id,
                user_id,
                hash_session_token(&session.token),
                user_agent,
                ip,
                now,
                session.expires_at
            ],
        )?;
        Ok(true)
    })?;
    Ok(rotated.then_some(session))
}

/// Delete the session behind a raw token (logout). Idempotent: unknown
/// tokens are not an error.
pub fn delete_session_by_token(db: &Db, token: &str) -> ApiResult<()> {
    db.with_conn(|conn| {
        conn.execute(
            "DELETE FROM sessions WHERE token_hash = ?1",
            [hash_session_token(token)],
        )?;
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// Cookies & CSRF
// ---------------------------------------------------------------------------

/// `Set-Cookie` value for the session cookie (HttpOnly, SameSite=Lax).
pub fn session_cookie(token: &str, secure: bool) -> String {
    format!(
        "{SESSION_COOKIE}={token}; Path=/; Max-Age={SESSION_TTL_SECS}; HttpOnly; SameSite=Lax{}",
        secure_attr(secure)
    )
}

/// `Set-Cookie` value for the CSRF cookie. Deliberately *not* HttpOnly:
/// the SPA reads it and echoes it in the `x-umbra-csrf` header.
pub fn csrf_cookie(token: &str, secure: bool) -> String {
    format!(
        "{CSRF_COOKIE}={token}; Path=/; Max-Age={SESSION_TTL_SECS}; SameSite=Lax{}",
        secure_attr(secure)
    )
}

/// `Set-Cookie` values that clear both cookies (logout). Attributes must
/// match the originals for browsers to honor the deletion.
pub fn clear_cookies(secure: bool) -> [String; 2] {
    [
        format!(
            "{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax{}",
            secure_attr(secure)
        ),
        format!(
            "{CSRF_COOKIE}=; Path=/; Max-Age=0; SameSite=Lax{}",
            secure_attr(secure)
        ),
    ]
}

fn secure_attr(secure: bool) -> &'static str {
    if secure {
        "; Secure"
    } else {
        ""
    }
}

/// Extract one cookie value from a `Cookie` request header.
///
/// Duplicate cookies with the same name but *different* values fail
/// closed (`None`): that is the signature of cookie tossing from a
/// sibling subdomain (which can set `Domain=` cookies for the parent),
/// and picking the first match would let the tossed value win
/// depending on browser ordering. Identical duplicates are harmless
/// and accepted.
pub fn parse_cookie(cookie_header: &str, name: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for part in cookie_header.split(';') {
        let part = part.trim();
        if let Some((key, value)) = part.split_once('=') {
            if key.trim() == name {
                let value = value.trim().trim_matches('"');
                if value.is_empty() {
                    continue;
                }
                match &found {
                    None => found = Some(value.to_string()),
                    Some(previous) if previous == value => {}
                    Some(_) => return None,
                }
            }
        }
    }
    found
}

/// Double-submit CSRF check for mutating requests: the `x-umbra-csrf`
/// header must equal the `umbra_csrf` cookie (constant-time). Both
/// missing and mismatched values yield 403.
pub fn check_csrf(cookie_header: Option<&str>, csrf_header: Option<&str>) -> ApiResult<()> {
    let cookie_value = cookie_header.and_then(|h| parse_cookie(h, CSRF_COOKIE));
    match (cookie_value, csrf_header) {
        (Some(cookie), Some(header)) if constant_time_eq(&cookie, header.trim()) => Ok(()),
        _ => Err(ApiError::forbidden("csrf check failed")),
    }
}

// ---------------------------------------------------------------------------
// Rate limiting
// ---------------------------------------------------------------------------

/// Sliding-window rate limiter keyed by an arbitrary string (client IP
/// in practice). Thread-safe; share one instance per limit class in app
/// state. Windows are in-memory only — correct for the single-binary
/// deployment, and limits reset on restart.
/// Hard cap on distinct keys tracked at once. A spray of source IPs
/// (trivial with IPv6 rotation) must not grow the map without bound;
/// past the cap, new keys are rejected until entries expire. 100k
/// distinct IPs per window is far beyond a self-hosted deployment.
const MAX_RATE_LIMIT_KEYS: usize = 100_000;

pub struct RateLimiter {
    limit: u32,
    window: Duration,
    /// Keyed by SHA-256 of the caller's key, so stored keys are
    /// fixed-size regardless of what callers pass.
    hits: Mutex<HashMap<String, VecDeque<Instant>>>,
    last_cleanup: Mutex<Option<Instant>>,
}

impl std::fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimiter")
            .field("limit", &self.limit)
            .field("window", &self.window)
            .finish_non_exhaustive()
    }
}

impl RateLimiter {
    /// Allow `limit` requests per `window` per key.
    pub fn new(limit: u32, window: Duration) -> Self {
        RateLimiter {
            limit,
            window,
            hits: Mutex::new(HashMap::new()),
            last_cleanup: Mutex::new(None),
        }
    }

    /// Contract limit for auth endpoints: 10/minute/IP.
    pub fn auth() -> Self {
        Self::new(10, Duration::from_secs(60))
    }

    /// Contract limit for public share endpoints: 60/minute/IP.
    pub fn public_share() -> Self {
        Self::new(60, Duration::from_secs(60))
    }

    /// Record an attempt for `key` and decide whether it may proceed.
    /// Rejected attempts are *not* recorded, so a client that backs off
    /// recovers as soon as its oldest hit leaves the window.
    pub fn check(&self, key: &str) -> ApiResult<()> {
        let now = Instant::now();
        let key = hash_session_token(key);
        let mut hits = self.hits.lock().expect("rate limiter mutex poisoned");
        // Opportunistic cleanup so a spray of distinct IPs cannot grow
        // the map without bound — but at most once per window, or the
        // cleanup scan itself becomes a CPU-amplification vector once
        // the map is large (every check rescanning every key).
        if hits.len() > 10_000 {
            let mut last_cleanup = self
                .last_cleanup
                .lock()
                .expect("rate limiter mutex poisoned");
            let due = last_cleanup
                .map(|last| now.duration_since(last) >= self.window)
                .unwrap_or(true);
            if due {
                *last_cleanup = Some(now);
                let window = self.window;
                hits.retain(|_, queue| {
                    while let Some(&front) = queue.front() {
                        if now.duration_since(front) >= window {
                            queue.pop_front();
                        } else {
                            break;
                        }
                    }
                    !queue.is_empty()
                });
            }
        }
        if !hits.contains_key(&key) && hits.len() >= MAX_RATE_LIMIT_KEYS {
            return Err(ApiError::TooManyRequests);
        }
        let queue = hits.entry(key).or_default();
        while let Some(&front) = queue.front() {
            if now.duration_since(front) >= self.window {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= self.limit as usize {
            return Err(ApiError::TooManyRequests);
        }
        queue.push_back(now);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifier_hash_round_trip() {
        let verifier = "dGVzdC12ZXJpZmllci0yNTYtYml0LXZhbHVlLWZvci10ZXN0cw==";
        let hash = hash_verifier(verifier).unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_verifier(verifier, &hash));
        assert!(!verify_verifier(
            "d3JvbmctdmVyaWZpZXItMjU2LWJpdC12YWx1ZS1mb3ItdGVzdA==",
            &hash
        ));
        assert!(!verify_verifier(verifier, "not-a-phc-hash"));
        assert!(!verify_verifier_dummy(verifier));
        assert!(hash_verifier("short").is_err());
    }

    #[test]
    fn fake_salts_are_deterministic_distinct_and_case_insensitive() {
        let secret = [7u8; 32];
        let a = fake_salts(&secret, "Alice");
        let b = fake_salts(&secret, "alice");
        assert_eq!(a.auth_salt, b.auth_salt);
        assert_eq!(a.master_salt, b.master_salt);
        assert_ne!(a.auth_salt, a.master_salt);
        // 16-byte salts, base64 — same shape as client-generated ones.
        assert_eq!(BASE64.decode(&a.auth_salt).unwrap().len(), 16);
        let other = fake_salts(&[8u8; 32], "alice");
        assert_ne!(a.auth_salt, other.auth_salt);
    }

    #[test]
    fn username_validation_matches_contract() {
        for ok in ["alice", "A.b-c_d9", "abc", &"x".repeat(32)] {
            assert!(validate_username(ok).is_ok(), "{ok}");
        }
        for bad in ["ab", &"x".repeat(33), "has space", "a/b", "üsername", ""] {
            assert!(validate_username(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn validate_b64_accepts_encodings_and_bounds() {
        assert_eq!(validate_b64("f", "aGVsbG8=", 1, 16).unwrap(), b"hello");
        assert_eq!(validate_b64("f", "aGVsbG8", 1, 16).unwrap(), b"hello");
        assert!(validate_b64("f", "!!!", 1, 16).is_err());
        assert!(validate_b64("f", "aGVsbG8=", 6, 16).is_err());
        assert!(validate_b64("f", "aGVsbG8=", 1, 4).is_err());
    }

    #[test]
    fn session_lifecycle() {
        let db = Db::open_in_memory().unwrap();
        db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO users (id, username, auth_salt, master_salt, verifier_hash,
                                    quota_bytes, created_at, updated_at)
                 VALUES ('u1', 'alice', 'a', 'm', 'h', 100, 1, 1)",
                [],
            )?;
            Ok::<_, ApiError>(())
        })
        .unwrap();

        let created = create_session(&db, "u1", Some("test-agent"), Some("127.0.0.1")).unwrap();
        assert_eq!(created.token.len(), 43);
        let auth = authenticate(&db, &created.token).unwrap();
        assert_eq!(auth.username, "alice");
        assert_eq!(auth.session_id, created.session_id);
        assert!(authenticate(&db, "bogus-token").is_err());
        assert!(authenticate(&db, "").is_err());

        let sessions = list_sessions(&db, "u1", Some(&created.session_id)).unwrap();
        assert_eq!(sessions.len(), 1);
        assert!(sessions[0].current);

        // The stored form is the hash, never the raw token.
        let stored: String = db
            .with_conn(|conn| {
                conn.query_row("SELECT token_hash FROM sessions", [], |r| r.get(0))
            })
            .unwrap();
        assert_eq!(stored, hash_session_token(&created.token));
        assert_ne!(stored, created.token);

        assert!(revoke_session(&db, "u1", &created.session_id).unwrap());
        assert!(!revoke_session(&db, "u1", &created.session_id).unwrap());
        assert!(authenticate(&db, &created.token).is_err());
    }

    #[test]
    fn cookies_and_csrf() {
        let session = session_cookie("tok", true);
        assert!(session.contains("umbra_session=tok"));
        assert!(session.contains("HttpOnly"));
        assert!(session.contains("SameSite=Lax"));
        assert!(session.contains("Secure"));
        assert!(!session_cookie("tok", false).contains("Secure"));
        assert!(!csrf_cookie("tok", true).contains("HttpOnly"));

        let header = "other=1; umbra_session=abc; umbra_csrf=xyz";
        assert_eq!(parse_cookie(header, SESSION_COOKIE).as_deref(), Some("abc"));
        assert_eq!(parse_cookie(header, "missing"), None);
        assert!(check_csrf(Some(header), Some("xyz")).is_ok());
        assert!(check_csrf(Some(header), Some("nope")).is_err());
        assert!(check_csrf(Some(header), None).is_err());
        assert!(check_csrf(None, Some("xyz")).is_err());

        // Cookie tossing: duplicate name with different values fails
        // closed; identical duplicates are fine.
        assert_eq!(
            parse_cookie("umbra_session=abc; umbra_session=evil", SESSION_COOKIE),
            None
        );
        assert_eq!(
            parse_cookie("umbra_session=abc; umbra_session=abc", SESSION_COOKIE).as_deref(),
            Some("abc")
        );
        assert!(check_csrf(
            Some("umbra_csrf=xyz; umbra_csrf=evil"),
            Some("evil")
        )
        .is_err());
        // Constant-time equality is length-agnostic.
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abcd"));
        assert!(!constant_time_eq("", "a"));
    }

    #[test]
    fn verifier_rejects_downgraded_argon2_params() {
        // A hash genuinely computed with weak parameters must not
        // verify, even with the correct verifier.
        let verifier = "dGVzdC12ZXJpZmllci0yNTYtYml0LXZhbHVlLWZvci10ZXN0cw==";
        let salt_bytes: [u8; 16] = rand::rng().random();
        let salt = SaltString::encode_b64(&salt_bytes).unwrap();
        let weak = Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            argon2::Params::new(8, 1, 1, Some(32)).unwrap(),
        );
        let weak_hash = weak
            .hash_password(verifier.as_bytes(), &salt)
            .unwrap()
            .to_string();
        assert!(!verify_verifier(verifier, &weak_hash));
        // Short output (truncated hash) is likewise rejected.
        let short = Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            argon2::Params::new(19 * 1024, 2, 1, Some(16)).unwrap(),
        );
        let short_hash = short
            .hash_password(verifier.as_bytes(), &salt)
            .unwrap()
            .to_string();
        assert!(!verify_verifier(verifier, &short_hash));
        // Malformed-shape dummy verify still returns false (and does
        // the full Argon2 work internally).
        assert!(!verify_verifier_dummy("x"));
        assert!(!verify_verifier_dummy(&"x".repeat(10_000)));
    }

    #[test]
    fn session_cap_evicts_oldest_and_rotation_kills_old_token() {
        let db = Db::open_in_memory().unwrap();
        db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO users (id, username, auth_salt, master_salt, verifier_hash,
                                    quota_bytes, created_at, updated_at)
                 VALUES ('u1', 'alice', 'a', 'm', 'h', 100, 1, 1),
                        ('u2', 'bob', 'a', 'm', 'h', 100, 1, 1)",
                [],
            )?;
            Ok::<_, ApiError>(())
        })
        .unwrap();

        let first = create_session(&db, "u1", None, None).unwrap();
        let mut last = first.clone();
        for _ in 0..MAX_SESSIONS_PER_USER {
            last = create_session(&db, "u1", None, None).unwrap();
        }
        assert_eq!(
            list_sessions(&db, "u1", None).unwrap().len(),
            MAX_SESSIONS_PER_USER as usize
        );
        assert!(authenticate(&db, &first.token).is_err());
        assert!(authenticate(&db, &last.token).is_ok());

        // Rotation: old token dies, new token works, others revoked.
        let other = create_session(&db, "u1", None, None).unwrap();
        let rotated = rotate_session(&db, "u1", &last.session_id, true, None, None)
            .unwrap()
            .expect("rotation of own session");
        assert!(authenticate(&db, &last.token).is_err());
        assert!(authenticate(&db, &other.token).is_err());
        assert_eq!(
            authenticate(&db, &rotated.token).unwrap().session_id,
            rotated.session_id
        );
        assert_ne!(rotated.csrf_token, last.csrf_token);
        // Foreign / unknown session ids rotate nothing.
        assert!(rotate_session(&db, "u2", &rotated.session_id, true, None, None)
            .unwrap()
            .is_none());
        assert!(authenticate(&db, &rotated.token).is_ok());
    }

    #[test]
    fn rate_limiter_sliding_window() {
        let limiter = RateLimiter::new(2, Duration::from_millis(80));
        assert!(limiter.check("1.2.3.4").is_ok());
        assert!(limiter.check("1.2.3.4").is_ok());
        let err = limiter.check("1.2.3.4").unwrap_err();
        assert_eq!(err.code(), "rate_limited");
        // A different key has its own budget.
        assert!(limiter.check("5.6.7.8").is_ok());
        std::thread::sleep(Duration::from_millis(90));
        assert!(limiter.check("1.2.3.4").is_ok());
    }
}
