//! HTTP routing, middleware, and the auth / account / recovery handlers.
//!
//! Node/upload handlers live in [`crate::files`], shares in
//! [`crate::shares`]; this module owns everything else and assembles the
//! full router (API + static SPA) with the contract middleware stack:
//! security headers/CSP, double-submit CSRF on mutations (except
//! `/api/auth/*`, which is pre-session, and public share GETs), public
//! share rate limiting, and cache policy.
//!
//! Client IP comes from `ConnectInfo` only. `X-Forwarded-For` is never
//! trusted: without a known proxy in front, that header is
//! attacker-controlled and would void every IP rate limit. The same
//! applies to `X-Forwarded-Proto` / `Forwarded`: they are consulted
//! only when the operator has declared a TLS-terminating proxy
//! (`UMBRA_BEHIND_TLS_PROXY=1`, see `config`), and then only to refuse
//! plaintext in production — never to grant anything.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read as _;
use std::net::SocketAddr;
use std::path::{Path as FsPath, PathBuf};

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Extension, FromRequest, Path, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256, Sha384};
use tower_http::services::ServeDir;

use crate::audit::{actions, audit_tx, audit_with_ip, list_audit};
use crate::auth::{
    check_csrf, clear_cookies, create_session, csrf_cookie, delete_session_by_token, fake_salts,
    generate_csrf_token, generate_session_token, generate_token, hash_session_token,
    hash_verifier, list_sessions, parse_cookie, revoke_session, rotate_session, session_cookie,
    validate_b64,
    validate_username, verify_verifier, verify_verifier_dummy, AuthUser, CreatedSession,
    CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE, SESSION_TTL_SECS,
};
use crate::db::{
    claim_totp_counter, new_id, now_unix, rfc3339, used_bytes, user_by_id, user_by_username, User,
};
use crate::error::{ApiError, ApiResult};
use crate::files::NodeOut;
use crate::totp;
use crate::AppState;

/// Default JSON body cap for the routes in this module. The chunk PUT
/// route in `files` carries its own, larger limit.
const MAX_JSON_BODY_BYTES: usize = 1024 * 1024;
/// Reset tokens live 15 minutes and are single-use.
const RESET_TOKEN_TTL_SECS: i64 = 15 * 60;

/// Strict CSP. Notes on the non-obvious directives:
///
/// * `style-src 'self'` with `style-src-attr 'unsafe-inline'`: the SPA
///   uses React `style={{...}}` props pervasively (verified across
///   `web/src`), which render as inline `style` attributes. Scoping the
///   exception to attributes keeps `<style>` elements and external
///   stylesheets same-origin-only, instead of the previous blanket
///   `style-src 'unsafe-inline'`. Removing even this requires a web
///   refactor of every inline style (slice B territory).
/// * `script-src 'self'` + `script-src-attr 'none'`: no inline scripts
///   or event-handler attributes; `theme-init.js` is an external file.
/// * `worker-src 'none'`: the SPA creates no Workers/service workers
///   (verified); blob workers are not needed. Revisit if that changes.
/// * `img-src`/`media-src` allow `blob:`/`data:` for decrypted previews;
///   downloads use same-origin blob anchors, which COEP `require-corp`
///   (below) does not block: blob URLs minted by this origin are
///   same-origin, and CSP already forbids every cross-origin subresource,
///   so `require-corp` + CORP `same-origin` costs nothing here.
const CSP: &str = "default-src 'self'; script-src 'self'; script-src-attr 'none'; \
    style-src 'self'; style-src-elem 'self'; style-src-attr 'unsafe-inline'; \
    img-src 'self' data: blob:; connect-src 'self'; font-src 'self'; \
    object-src 'none'; base-uri 'none'; frame-ancestors 'none'; \
    form-action 'self'; worker-src 'none'; frame-src 'none'; \
    media-src 'self' blob:; manifest-src 'self'";
/// Production CSP: additionally upgrade any stray subresource URL to
/// HTTPS. Only emitted when TLS is declared (production + proxy flag);
/// over plaintext local HTTP it would break the dev server.
const CSP_PRODUCTION: &str = "default-src 'self'; script-src 'self'; script-src-attr 'none'; \
    style-src 'self'; style-src-elem 'self'; style-src-attr 'unsafe-inline'; \
    img-src 'self' data: blob:; connect-src 'self'; font-src 'self'; \
    object-src 'none'; base-uri 'none'; frame-ancestors 'none'; \
    form-action 'self'; worker-src 'none'; frame-src 'none'; \
    media-src 'self' blob:; manifest-src 'self'; upgrade-insecure-requests";
/// Deny every powerful feature the app does not use. Clipboard write and
/// fullscreen are deliberately left at their same-origin defaults (copy
/// buttons / media preview); everything else is off.
const PERMISSIONS_POLICY: &str = "accelerometer=(), autoplay=(), bluetooth=(), \
    browsing-topics=(), camera=(), display-capture=(), encrypted-media=(), \
    geolocation=(), gyroscope=(), hid=(), idle-detection=(), magnetometer=(), \
    microphone=(), midi=(), payment=(), picture-in-picture=(), \
    screen-wake-lock=(), serial=(), usb=(), xr-spatial-tracking=()";

/// Client IP as seen by the TCP peer (`ConnectInfo`), inserted by the
/// middleware. `"unknown"` when the router is driven without a socket
/// (tests), so rate limiting still buckets consistently.
#[derive(Debug, Clone)]
pub struct ClientIp(pub String);

fn client_ip(ext: &Option<Extension<ClientIp>>) -> String {
    ext.as_ref()
        .map(|Extension(ip)| ip.0.clone())
        .unwrap_or_else(|| "unknown".to_string())
}

fn user_agent(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|ua| ua.chars().take(256).collect())
}

// ---------------------------------------------------------------------------
// JSON extractor that speaks the contract error shape
// ---------------------------------------------------------------------------

/// `Json<T>` with rejections mapped to `{error, message}` instead of
/// Axum's plain-text defaults. Oversized bodies stay 413.
pub struct ApiJson<T>(pub T);

impl<T, S> FromRequest<S> for ApiJson<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(ApiJson(value)),
            Err(rejection) => Err(if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
                ApiError::payload_too_large("request body too large")
            } else {
                ApiError::bad_request("invalid JSON body")
            }),
        }
    }
}

/// Distinguish "field omitted" (`None`) from "field present as null"
/// (`Some(None)`) — password change uses null to clear recovery data.
fn double_option<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

// ---------------------------------------------------------------------------
// Shared response / validation helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserOut {
    pub username: String,
    pub quota_bytes: i64,
    pub used_bytes: i64,
    pub totp_enabled: bool,
    pub created_at: String,
}

fn user_out(conn: &Connection, user: &User) -> ApiResult<UserOut> {
    Ok(UserOut {
        username: user.username.clone(),
        quota_bytes: user.quota_bytes,
        used_bytes: used_bytes(conn, &user.id)?,
        totp_enabled: user.totp_enabled,
        created_at: rfc3339(user.created_at),
    })
}

fn me_out(state: &AppState, user_id: &str) -> ApiResult<UserOut> {
    state.db.with_conn(|conn| {
        let user = user_by_id(conn, user_id)?.ok_or(ApiError::Unauthorized)?;
        user_out(conn, &user)
    })
}

/// Attach fresh session + CSRF cookies to a response.
fn with_session_cookies(mut response: Response, session: &CreatedSession, secure: bool) -> Response {
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(&session_cookie(&session.token, secure)) {
        headers.append(header::SET_COOKIE, value);
    }
    if let Ok(value) = HeaderValue::from_str(&csrf_cookie(&session.csrf_token, secure)) {
        headers.append(header::SET_COOKIE, value);
    }
    response
}

fn with_cleared_cookies(mut response: Response, secure: bool) -> Response {
    for cookie in clear_cookies(secure) {
        if let Ok(value) = HeaderValue::from_str(&cookie) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    response
}

/// Salts are exactly 16 bytes; the verifier exactly 32 (contract).
/// Auth and master salts must differ — if they were equal, the verifier
/// the client sends could coincide with master-key material.
fn validate_salts(auth_salt: &str, master_salt: &str) -> ApiResult<()> {
    let auth = validate_b64("authSalt", auth_salt, 16, 16)?;
    let master = validate_b64("masterSalt", master_salt, 16, 16)?;
    if auth == master {
        return Err(ApiError::bad_request(
            "authSalt and masterSalt must be different",
        ));
    }
    Ok(())
}

fn validate_verifier_field(field: &str, verifier: &str) -> ApiResult<()> {
    validate_b64(field, verifier, 32, 32).map(|_| ())
}

/// Argon2 is CPU-expensive by design; never run it on a runtime thread.
async fn hash_verifier_async(verifier: String) -> ApiResult<String> {
    tokio::task::spawn_blocking(move || hash_verifier(&verifier))
        .await
        .map_err(|e| ApiError::internal(anyhow::anyhow!("hashing task failed: {e}")))?
}

async fn verify_verifier_async(verifier: String, stored_hash: String) -> bool {
    tokio::task::spawn_blocking(move || verify_verifier(&verifier, &stored_hash))
        .await
        .unwrap_or(false)
}

/// Timing-equalizing dummy verify for unknown users / missing recovery.
async fn verify_dummy_async(verifier: String) {
    let _ = tokio::task::spawn_blocking(move || verify_verifier_dummy(&verifier)).await;
}

// ---------------------------------------------------------------------------
// TOTP requirement + replay resistance
// ---------------------------------------------------------------------------

/// Per-account TOTP attempt budget, in addition to per-IP limits and the
/// per-endpoint per-user limits: guessing codes against one account is
/// capped no matter how many IPs the guesses come from. (Tradeoff: an
/// attacker who knows a username can burn the budget and briefly lock
/// the owner out of TOTP-gated actions; the 60 s window bounds that.)
fn check_totp_rate(state: &AppState, user_id: &str) -> ApiResult<()> {
    state.auth_limiter.check(&format!("totp-account:{user_id}"))
}

/// Resolve a presented TOTP code to its time-step counter. A missing or
/// empty code is `TotpRequired`, a wrong/malformed one (or an enabled
/// factor with no stored secret) is `TotpInvalid`. Does NOT claim the
/// counter — see [`claim_totp`]; splitting the two lets handlers finish
/// other validation before burning the code.
fn totp_counter(account: &User, code: Option<&str>) -> ApiResult<u64> {
    let code = code.map(str::trim).filter(|c| !c.is_empty());
    let Some(code) = code else {
        return Err(ApiError::TotpRequired);
    };
    account
        .totp_secret
        .as_deref()
        .and_then(|secret| totp::verify_counter(secret, code, now_unix()))
        .ok_or(ApiError::TotpInvalid)
}

/// Burn `counter` for this account: rejects replays via both the
/// in-memory guard (keyed per user+secret, so a re-setup with a fresh
/// secret is not blocked by the old factor's counters) and the persisted
/// `users.totp_last_counter` CAS, which survives restarts.
fn claim_totp(state: &AppState, account: &User, counter: u64) -> ApiResult<()> {
    let secret = account.totp_secret.as_deref().unwrap_or_default();
    let guard_key = format!("{}:{}", account.id, hash_session_token(secret));
    if !state.totp_replay.check_and_record(&guard_key, counter) {
        return Err(ApiError::TotpInvalid);
    }
    let claimed = state
        .db
        .with_conn(|conn| claim_totp_counter(conn, &account.id, counter))?;
    if !claimed {
        return Err(ApiError::TotpInvalid);
    }
    Ok(())
}

/// Rate-limit, verify, and claim a required TOTP code in one step.
fn require_totp(state: &AppState, account: &User, code: Option<&str>) -> ApiResult<()> {
    if code.map(str::trim).is_some_and(|c| !c.is_empty()) {
        check_totp_rate(state, &account.id)?;
    }
    let counter = totp_counter(account, code)?;
    claim_totp(state, account, counter)
}

/// Rotate the caller's session after a credential-grade change (password
/// change, TOTP enable/disable): the old token dies, every other session
/// is revoked, and fresh session+CSRF cookies ride the response. If the
/// session vanished concurrently the change already committed, so the
/// honest answer is 401 — log in again with the new credentials.
fn rotated_response(
    state: &AppState,
    user: &AuthUser,
    headers: &HeaderMap,
    ip: &str,
) -> ApiResult<Response> {
    let ua = user_agent(headers);
    let session = rotate_session(
        &state.db,
        &user.user_id,
        &user.session_id,
        true,
        ua.as_deref(),
        Some(ip),
    )?
    .ok_or(ApiError::Unauthorized)?;
    Ok(with_session_cookies(
        StatusCode::NO_CONTENT.into_response(),
        &session,
        state.config.cookie_secure,
    ))
}

// ---------------------------------------------------------------------------
// Recovery bundle (wrap + salt + verifier) update resolution
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum FieldAction {
    Keep,
    Clear,
    Set(String),
}

#[derive(Debug, Clone)]
struct RecoveryActions {
    wrap: FieldAction,
    salt: FieldAction,
    verifier_hash: FieldAction,
}

impl RecoveryActions {
    /// Resolve the final stored triple given the current one.
    fn apply(
        &self,
        current: (Option<String>, Option<String>, Option<String>),
    ) -> (Option<String>, Option<String>, Option<String>) {
        fn one(action: &FieldAction, current: Option<String>) -> Option<String> {
            match action {
                FieldAction::Keep => current,
                FieldAction::Clear => None,
                FieldAction::Set(value) => Some(value.clone()),
            }
        }
        (
            one(&self.wrap, current.0),
            one(&self.salt, current.1),
            one(&self.verifier_hash, current.2),
        )
    }
}

/// Turn the three optional recovery fields of a request into store
/// actions, validating shapes and consistency:
///
/// * wrap is a base64 AES-KW blob; salt is 16 bytes and must differ from
///   the auth/master salts; verifier is 32 bytes (only its Argon2id hash
///   is stored).
/// * salt and verifier move as a pair; a new pair requires a new wrap.
/// * a new wrap alone keeps the existing salt/verifier (same recovery
///   key, re-wrapped new master key — password change).
/// * explicit `null` wrap clears the whole bundle.
/// * omitted fields keep (password change) or clear (register/reset,
///   where any previous wrap is useless), per `omitted_clears`.
#[allow(clippy::too_many_arguments)]
async fn resolve_recovery(
    wrap: Option<Option<String>>,
    salt: Option<Option<String>>,
    verifier: Option<Option<String>>,
    auth_salt: &str,
    master_salt: &str,
    omitted_clears: bool,
) -> ApiResult<RecoveryActions> {
    let omitted = || {
        if omitted_clears {
            FieldAction::Clear
        } else {
            FieldAction::Keep
        }
    };
    // Explicit null wrap clears everything; a new salt/verifier without
    // a new wrap would strand the bundle.
    if matches!(wrap, Some(None)) {
        if matches!(salt, Some(Some(_))) || matches!(verifier, Some(Some(_))) {
            return Err(ApiError::bad_request(
                "recoverySalt/recoveryVerifier require a recoveryWrap",
            ));
        }
        return Ok(RecoveryActions {
            wrap: FieldAction::Clear,
            salt: FieldAction::Clear,
            verifier_hash: FieldAction::Clear,
        });
    }
    let salt_set = matches!(salt, Some(Some(_)));
    let verifier_set = matches!(verifier, Some(Some(_)));
    if salt_set != verifier_set {
        return Err(ApiError::bad_request(
            "recoverySalt and recoveryVerifier must be provided together",
        ));
    }
    if salt_set && !matches!(wrap, Some(Some(_))) {
        return Err(ApiError::bad_request(
            "recoverySalt/recoveryVerifier require a recoveryWrap",
        ));
    }
    let wrap_action = match wrap {
        Some(Some(value)) => {
            validate_b64("recoveryWrap", &value, 40, 40)?; // AES-KW of a 256-bit master key: exactly 40
            FieldAction::Set(value)
        }
        Some(None) => unreachable!("handled above"),
        None => omitted(),
    };
    let (salt_action, hash_action) = if salt_set {
        let salt_value = match salt {
            Some(Some(value)) => value,
            _ => unreachable!(),
        };
        let verifier_value = match verifier {
            Some(Some(value)) => value,
            _ => unreachable!(),
        };
        let salt_bytes = validate_b64("recoverySalt", &salt_value, 16, 16)?;
        if salt_bytes == validate_b64("authSalt", auth_salt, 16, 16)?
            || salt_bytes == validate_b64("masterSalt", master_salt, 16, 16)?
        {
            return Err(ApiError::bad_request(
                "recoverySalt must differ from authSalt and masterSalt",
            ));
        }
        validate_verifier_field("recoveryVerifier", &verifier_value)?;
        let hash = hash_verifier_async(verifier_value).await?;
        (FieldAction::Set(salt_value), FieldAction::Set(hash))
    } else if matches!(salt, Some(None)) || matches!(verifier, Some(None)) {
        // Explicit null on either half clears the pair (and the wrap is
        // then useless for recovery login, but may still be stored for
        // a client that only uses the wrap; clear it too for honesty
        // unless a fresh wrap was just supplied).
        if matches!(wrap_action, FieldAction::Set(_)) {
            (FieldAction::Clear, FieldAction::Clear)
        } else {
            return Ok(RecoveryActions {
                wrap: FieldAction::Clear,
                salt: FieldAction::Clear,
                verifier_hash: FieldAction::Clear,
            });
        }
    } else {
        (omitted(), omitted())
    };
    Ok(RecoveryActions {
        wrap: wrap_action,
        salt: salt_action,
        verifier_hash: hash_action,
    })
}

fn current_recovery(
    conn: &Connection,
    user_id: &str,
) -> ApiResult<(Option<String>, Option<String>, Option<String>)> {
    let row = conn
        .query_row(
            "SELECT recovery_wrap, recovery_salt, recovery_verifier_hash \
             FROM users WHERE id = ?1",
            params![user_id],
            |row| {
                Ok((
                    row.get::<_, Option<String>>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            },
        )
        .optional()?;
    row.ok_or(ApiError::Unauthorized)
}

// ---------------------------------------------------------------------------
// Rewrapped node set (password change / recovery reset)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RewrappedNode {
    node_id: String,
    wrapped_key: Option<String>,
    meta_iv: String,
    meta_ct: String,
}

/// Validate shapes and reject duplicate node ids before touching the DB.
fn validate_rewrapped(rewrapped: &[RewrappedNode]) -> ApiResult<Vec<String>> {
    let mut seen = HashSet::with_capacity(rewrapped.len());
    let mut ids = Vec::with_capacity(rewrapped.len());
    for node in rewrapped {
        let id = uuid::Uuid::parse_str(node.node_id.trim())
            .map(|u| u.to_string())
            .map_err(|_| ApiError::bad_request("rewrapped nodeId must be a UUID"))?;
        if !seen.insert(id.clone()) {
            return Err(ApiError::bad_request("rewrapped contains duplicate nodeId"));
        }
        validate_b64("metaIv", &node.meta_iv, 12, 12)?;
        validate_b64("metaCt", &node.meta_ct, 16, 48 * 1024)?;
        if let Some(wrapped) = &node.wrapped_key {
            validate_b64("wrappedKey", wrapped, 40, 40)?; // AES-KW of a 256-bit file key: exactly 40
        }
        ids.push(id);
    }
    Ok(ids)
}

/// Inside a transaction: require `rewrapped` to be *exactly* the user's
/// node set (files and folders — a missing node would stay encrypted
/// under the old master key, a foreign node is an IDOR attempt), then
/// apply the new wrapped keys / metadata. Any mismatch is a 409 and the
/// whole transaction rolls back.
fn apply_rewrapped(
    tx: &Transaction<'_>,
    user_id: &str,
    rewrapped: &[RewrappedNode],
    ids: &[String],
) -> ApiResult<()> {
    let mut stmt = tx.prepare("SELECT id, kind FROM nodes WHERE user_id = ?1")?;
    let rows = stmt.query_map(params![user_id], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut owned: HashMap<String, String> = HashMap::new();
    for row in rows {
        let (id, kind) = row?;
        owned.insert(id, kind);
    }
    drop(stmt);
    if owned.len() != ids.len() || ids.iter().any(|id| !owned.contains_key(id)) {
        return Err(ApiError::conflict(
            "rewrapped node set does not match the account's nodes; reload and retry",
        ));
    }
    let now = now_unix();
    for (node, id) in rewrapped.iter().zip(ids) {
        let kind = &owned[id];
        match (kind.as_str(), &node.wrapped_key) {
            ("file", Some(_)) | ("folder", None) => {}
            ("file", None) => {
                return Err(ApiError::bad_request(
                    "rewrapped file node is missing wrappedKey",
                ))
            }
            _ => {
                return Err(ApiError::bad_request(
                    "rewrapped folder node must have a null wrappedKey",
                ))
            }
        }
        let changed = tx.execute(
            "UPDATE nodes SET wrapped_key = ?1, meta_iv = ?2, meta_ct = ?3, \
                    updated_at = ?4 WHERE id = ?5 AND user_id = ?6",
            params![node.wrapped_key, node.meta_iv, node.meta_ct, now, id, user_id],
        )?;
        if changed != 1 {
            return Err(ApiError::conflict(
                "rewrapped node set does not match the account's nodes; reload and retry",
            ));
        }
    }
    Ok(())
}

/// Insert a session row inside an existing transaction (register and
/// recovery reset create the account state and the session atomically).
fn insert_session_tx(
    tx: &Transaction<'_>,
    user_id: &str,
    user_agent: Option<&str>,
    ip: Option<&str>,
) -> ApiResult<CreatedSession> {
    let session = CreatedSession {
        session_id: new_id(),
        token: generate_session_token(),
        csrf_token: generate_csrf_token(),
        expires_at: now_unix() + SESSION_TTL_SECS,
    };
    let now = now_unix();
    tx.execute(
        "INSERT INTO sessions (id, user_id, token_hash, user_agent, ip, \
                               created_at, last_seen_at, expires_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7)",
        params![
            session.session_id,
            user_id,
            hash_session_token(&session.token),
            user_agent,
            ip,
            now,
            session.expires_at
        ],
    )?;
    Ok(session)
}

fn audit_ignored(
    state: &AppState,
    user_id: Option<&str>,
    action: &str,
    detail: Option<&str>,
    ip: Option<&str>,
) {
    if let Err(err) = audit_with_ip(&state.db, user_id, action, detail, ip) {
        tracing::warn!(action, error = %err, "failed to write audit entry");
    }
}

// ---------------------------------------------------------------------------
// Auth handlers
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegisterRequest {
    username: String,
    auth_salt: String,
    master_salt: String,
    verifier: String,
    #[serde(default, deserialize_with = "double_option")]
    recovery_wrap: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    recovery_salt: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    recovery_verifier: Option<Option<String>>,
}

#[derive(Debug, Serialize)]
struct UserResponse {
    user: UserOut,
}

/// `POST /api/auth/register` -> 201 `{user}` + session/CSRF cookies.
async fn register(
    State(state): State<AppState>,
    ip: Option<Extension<ClientIp>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<RegisterRequest>,
) -> ApiResult<Response> {
    let ip = client_ip(&ip);
    state.auth_limiter.check(&format!("{ip}:register"))?;
    if !state.config.allow_register {
        return Err(ApiError::RegistrationDisabled);
    }
    validate_username(&req.username)?;
    validate_salts(&req.auth_salt, &req.master_salt)?;
    validate_verifier_field("verifier", &req.verifier)?;
    let recovery = resolve_recovery(
        req.recovery_wrap,
        req.recovery_salt,
        req.recovery_verifier,
        &req.auth_salt,
        &req.master_salt,
        true,
    )
    .await?;
    let (recovery_wrap, recovery_salt, recovery_hash) =
        recovery.apply((None, None, None));
    let verifier_hash = hash_verifier_async(req.verifier).await?;

    let user_id = new_id();
    let now = now_unix();
    let quota = i64::try_from(state.config.quota_bytes).unwrap_or(i64::MAX);
    let ua = user_agent(&headers);
    let session = state.db.with_tx(|tx| {
        // Case-insensitive uniqueness is also enforced by the schema;
        // the explicit check gives the contract 409 with a clear message.
        if user_by_username(tx, &req.username)?.is_some() {
            return Err(ApiError::conflict("username already taken"));
        }
        tx.execute(
            "INSERT INTO users (id, username, auth_salt, master_salt, verifier_hash, \
                                recovery_wrap, recovery_salt, recovery_verifier_hash, \
                                quota_bytes, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
            params![
                user_id,
                req.username,
                req.auth_salt,
                req.master_salt,
                verifier_hash,
                recovery_wrap,
                recovery_salt,
                recovery_hash,
                quota,
                now
            ],
        )?;
        let session = insert_session_tx(tx, &user_id, ua.as_deref(), Some(&ip))?;
        audit_tx(tx, Some(&user_id), actions::REGISTER, None, Some(&ip))?;
        Ok(session)
    })?;
    let user = me_out(&state, &user_id)?;
    let response = (StatusCode::CREATED, Json(UserResponse { user })).into_response();
    Ok(with_session_cookies(
        response,
        &session,
        state.config.cookie_secure,
    ))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoginStartRequest {
    username: String,
}

/// `POST /api/auth/login/start` -> `{authSalt, masterSalt}`. Unknown
/// usernames get deterministic fake salts of identical shape, so the
/// endpoint cannot be used to enumerate accounts.
async fn login_start(
    State(state): State<AppState>,
    ip: Option<Extension<ClientIp>>,
    ApiJson(req): ApiJson<LoginStartRequest>,
) -> ApiResult<Json<crate::auth::Salts>> {
    // Rate limited per IP like every other auth endpoint: unauthenticated
    // salt fetches must not be an unmetered oracle / amplification path.
    state
        .auth_limiter
        .check(&format!("{}:login-start", client_ip(&ip)))?;
    let username = req.username.trim();
    // Even malformed usernames get fake salts rather than an error that
    // distinguishes them; cap length so HMAC input stays sane.
    if username.len() > 128 {
        return Err(ApiError::bad_request("username is too long"));
    }
    let user = state
        .db
        .with_conn(|conn| user_by_username(conn, username))?;
    Ok(Json(match user {
        Some(user) => crate::auth::Salts {
            auth_salt: user.auth_salt,
            master_salt: user.master_salt,
        },
        None => fake_salts(state.db.server_secret(), username),
    }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoginRequest {
    username: String,
    verifier: String,
    #[serde(default)]
    totp: Option<String>,
    #[serde(default)]
    totp_code: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

/// `POST /api/auth/login` -> `{user}` + session/CSRF cookies.
/// Rate limited to 10/minute/IP. Unknown users cost a dummy Argon2
/// verify and get the same 401 as a wrong verifier; the TOTP gate is
/// only revealed after the verifier checks out.
async fn login(
    State(state): State<AppState>,
    ip: Option<Extension<ClientIp>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<LoginRequest>,
) -> ApiResult<Response> {
    let ip = client_ip(&ip);
    state.auth_limiter.check(&ip)?;
    let username = req.username.trim().to_string();
    // Per-account budget in addition to per-IP, keyed on the submitted
    // username (known or not, so the limit itself is not an enumeration
    // oracle): credential stuffing one account from many IPs is capped.
    state.auth_limiter.check(&format!(
        "login-account:{}",
        username.to_ascii_lowercase()
    ))?;
    let verifier_ok_shape = validate_b64("verifier", &req.verifier, 32, 32).is_ok()
        && username.len() <= 128;
    let user = if verifier_ok_shape {
        state
            .db
            .with_conn(|conn| user_by_username(conn, &username))?
    } else {
        None
    };
    let Some(user) = user else {
        verify_dummy_async(req.verifier).await;
        return Err(ApiError::Unauthorized);
    };
    if !verify_verifier_async(req.verifier, user.verifier_hash.clone()).await {
        audit_ignored(
            &state,
            Some(&user.id),
            actions::LOGIN_FAILED,
            None,
            Some(&ip),
        );
        return Err(ApiError::Unauthorized);
    }
    if user.totp_enabled {
        let code = req
            .totp
            .as_deref()
            .or(req.totp_code.as_deref())
            .or(req.code.as_deref());
        if let Err(err) = require_totp(&state, &user, code) {
            if matches!(err, ApiError::TotpInvalid) {
                audit_ignored(
                    &state,
                    Some(&user.id),
                    actions::LOGIN_FAILED,
                    Some("totp"),
                    Some(&ip),
                );
            }
            return Err(err);
        }
    }
    let ua = user_agent(&headers);
    let session = create_session(&state.db, &user.id, ua.as_deref(), Some(&ip))?;
    audit_ignored(&state, Some(&user.id), actions::LOGIN, None, Some(&ip));
    let user = me_out(&state, &user.id)?;
    let response = Json(UserResponse { user }).into_response();
    Ok(with_session_cookies(
        response,
        &session,
        state.config.cookie_secure,
    ))
}

/// `POST /api/auth/logout` -> 204, cookies cleared. Idempotent: logging
/// out without a session is not an error.
async fn logout(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    if let Some(token) = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|h| parse_cookie(h, SESSION_COOKIE))
    {
        if let Ok(session) = crate::auth::authenticate(&state.db, &token) {
            audit_ignored(&state, Some(&session.user_id), actions::LOGOUT, None, None);
        }
        delete_session_by_token(&state.db, &token)?;
    }
    Ok(with_cleared_cookies(
        StatusCode::NO_CONTENT.into_response(),
        state.config.cookie_secure,
    ))
}

// ---------------------------------------------------------------------------
// Account (`/api/me*`) handlers
// ---------------------------------------------------------------------------

/// `GET /api/me` -> `{username, quotaBytes, usedBytes, totpEnabled, createdAt}`.
async fn me(State(state): State<AppState>, user: AuthUser) -> ApiResult<Json<UserOut>> {
    Ok(Json(me_out(&state, &user.user_id)?))
}

/// `GET /api/me/sessions` -> the caller's live sessions, current marked.
async fn sessions(
    State(state): State<AppState>,
    user: AuthUser,
) -> ApiResult<Json<Vec<crate::auth::SessionInfo>>> {
    Ok(Json(list_sessions(
        &state.db,
        &user.user_id,
        Some(&user.session_id),
    )?))
}

/// `DELETE /api/me/sessions/{id}` -> 204. Foreign/missing/malformed ids
/// are an indistinguishable 404. Deleting the current session also
/// clears the cookies.
async fn delete_session(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let id = uuid::Uuid::parse_str(id.trim())
        .map(|u| u.to_string())
        .map_err(|_| ApiError::NotFound)?;
    if !revoke_session(&state.db, &user.user_id, &id)? {
        return Err(ApiError::NotFound);
    }
    audit_ignored(
        &state,
        Some(&user.user_id),
        actions::SESSION_REVOKED,
        Some(&id),
        None,
    );
    let response = StatusCode::NO_CONTENT.into_response();
    if id == user.session_id {
        Ok(with_cleared_cookies(response, state.config.cookie_secure))
    } else {
        Ok(response)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PasswordChangeRequest {
    current_verifier: String,
    new_auth_salt: String,
    new_master_salt: String,
    new_verifier: String,
    rewrapped: Vec<RewrappedNode>,
    #[serde(default, deserialize_with = "double_option")]
    recovery_wrap: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    recovery_salt: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    recovery_verifier: Option<Option<String>>,
    #[serde(default)]
    totp: Option<String>,
    #[serde(default)]
    totp_code: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

/// `POST /api/me/password`: verify the current verifier, then atomically
/// install new salts/verifier, the exact rewrapped node set, and any
/// recovery-bundle update; rotate the caller's session and revoke every
/// other session. When TOTP is enabled a valid, unreplayed code is
/// REQUIRED (a stolen session + password must not downgrade the second
/// factor by omission). A node-set mismatch (concurrent upload, stale
/// client) is a 409 with no writes.
async fn change_password(
    State(state): State<AppState>,
    user: AuthUser,
    ip: Option<Extension<ClientIp>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<PasswordChangeRequest>,
) -> ApiResult<Response> {
    let ip = client_ip(&ip);
    state
        .auth_limiter
        .check(&format!("{}:password", user.user_id))?;
    validate_salts(&req.new_auth_salt, &req.new_master_salt)?;
    validate_verifier_field("currentVerifier", &req.current_verifier)?;
    validate_verifier_field("newVerifier", &req.new_verifier)?;
    if req.current_verifier == req.new_verifier {
        return Err(ApiError::bad_request(
            "new password must differ from the current password",
        ));
    }
    let ids = validate_rewrapped(&req.rewrapped)?;
    let account = state
        .db
        .with_conn(|conn| user_by_id(conn, &user.user_id))?
        .ok_or(ApiError::Unauthorized)?;
    if req.new_auth_salt == account.auth_salt || req.new_master_salt == account.master_salt {
        return Err(ApiError::bad_request(
            "new salts must differ from the current salts",
        ));
    }
    if !verify_verifier_async(req.current_verifier, account.verifier_hash.clone()).await {
        return Err(ApiError::Unauthorized);
    }
    // TOTP is mandatory when enabled; verify now, claim (burn) only
    // after the remaining validation so a malformed request does not
    // waste the user's code.
    let totp_claim = if account.totp_enabled {
        let code = req
            .totp
            .as_deref()
            .or(req.totp_code.as_deref())
            .or(req.code.as_deref());
        if code.map(str::trim).is_some_and(|c| !c.is_empty()) {
            check_totp_rate(&state, &account.id)?;
        }
        Some(totp_counter(&account, code)?)
    } else {
        None
    };
    let recovery = resolve_recovery(
        req.recovery_wrap,
        req.recovery_salt,
        req.recovery_verifier,
        &req.new_auth_salt,
        &req.new_master_salt,
        false,
    )
    .await?;
    let new_hash = hash_verifier_async(req.new_verifier).await?;
    if let Some(counter) = totp_claim {
        claim_totp(&state, &account, counter)?;
    }
    let expected_old_hash = account.verifier_hash.clone();
    state.db.with_tx(|tx| {
        // CAS on the verifier hash we checked: if the password changed
        // under us, the rewraps were computed against stale state.
        let current_hash: Option<String> = tx
            .query_row(
                "SELECT verifier_hash FROM users WHERE id = ?1",
                params![user.user_id],
                |row| row.get(0),
            )
            .optional()?;
        if current_hash.as_deref() != Some(expected_old_hash.as_str()) {
            return Err(ApiError::conflict(
                "account changed concurrently; reload and retry",
            ));
        }
        apply_rewrapped(tx, &user.user_id, &req.rewrapped, &ids)?;
        let (wrap, salt, hash) = recovery.apply(current_recovery(tx, &user.user_id)?);
        tx.execute(
            "UPDATE users SET auth_salt = ?1, master_salt = ?2, verifier_hash = ?3, \
                    recovery_wrap = ?4, recovery_salt = ?5, recovery_verifier_hash = ?6, \
                    updated_at = ?7 WHERE id = ?8",
            params![
                req.new_auth_salt,
                req.new_master_salt,
                new_hash,
                wrap,
                salt,
                hash,
                now_unix(),
                user.user_id
            ],
        )?;
        tx.execute(
            "DELETE FROM sessions WHERE user_id = ?1 AND id != ?2",
            params![user.user_id, user.session_id],
        )?;
        tx.execute(
            "DELETE FROM reset_tokens WHERE user_id = ?1",
            params![user.user_id],
        )?;
        audit_tx(
            tx,
            Some(&user.user_id),
            actions::PASSWORD_CHANGED,
            None,
            None,
        )?;
        Ok(())
    })?;
    rotated_response(&state, &user, &headers, &ip)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct TotpSetupResponse {
    secret: String,
    otpauth_url: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TotpSetupRequest {
    #[serde(default)]
    verifier: Option<String>,
    #[serde(default)]
    current_verifier: Option<String>,
}

/// `POST /api/me/totp/setup` `{verifier}` -> `{secret, otpauthUrl}`. The
/// current verifier is REQUIRED and the endpoint is rate limited: a
/// hijacked session alone must not mint a pending secret (which would
/// also clobber an in-progress setup). The secret is stored pending
/// (`totp_enabled = 0`) until confirmed; a fresh setup replaces a
/// pending one. Replacing an *enabled* factor requires disabling it
/// first (verifier + code), so the factor cannot be silently swapped.
async fn totp_setup(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<TotpSetupRequest>,
) -> ApiResult<Json<TotpSetupResponse>> {
    state
        .auth_limiter
        .check(&format!("{}:totp-setup", user.user_id))?;
    let account = state
        .db
        .with_conn(|conn| user_by_id(conn, &user.user_id))?
        .ok_or(ApiError::Unauthorized)?;
    let verifier = req
        .verifier
        .as_deref()
        .or(req.current_verifier.as_deref())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or(ApiError::Unauthorized)?;
    validate_verifier_field("verifier", verifier)?;
    if !verify_verifier_async(verifier.to_string(), account.verifier_hash.clone()).await {
        return Err(ApiError::Unauthorized);
    }
    if account.totp_enabled {
        return Err(ApiError::conflict(
            "two-factor authentication is already enabled; disable it first",
        ));
    }
    let secret = totp::generate_secret();
    state.db.with_conn(|conn| {
        conn.execute(
            "UPDATE users SET totp_secret = ?1, totp_enabled = 0, \
                    totp_last_counter = NULL, updated_at = ?2 WHERE id = ?3",
            params![secret, now_unix(), user.user_id],
        )?;
        Ok::<_, ApiError>(())
    })?;
    Ok(Json(TotpSetupResponse {
        otpauth_url: totp::otpauth_url(&secret, &account.username, "Umbra"),
        secret,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TotpConfirmRequest {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    totp: Option<String>,
    #[serde(default)]
    totp_code: Option<String>,
}

/// `POST /api/me/totp/confirm` `{code}` -> 204 once a valid, unreplayed
/// code proves the authenticator holds the pending secret. Enabling the
/// factor rotates the caller's session and revokes every other session.
async fn totp_confirm(
    State(state): State<AppState>,
    user: AuthUser,
    ip: Option<Extension<ClientIp>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<TotpConfirmRequest>,
) -> ApiResult<Response> {
    let ip = client_ip(&ip);
    state
        .auth_limiter
        .check(&format!("{}:totp-confirm", user.user_id))?;
    let account = state
        .db
        .with_conn(|conn| user_by_id(conn, &user.user_id))?
        .ok_or(ApiError::Unauthorized)?;
    if account.totp_secret.is_none() {
        return Err(ApiError::conflict(
            "no two-factor setup in progress; start setup first",
        ));
    }
    let code = req
        .code
        .as_deref()
        .or(req.totp.as_deref())
        .or(req.totp_code.as_deref());
    require_totp(&state, &account, code)?;
    if !account.totp_enabled {
        state.db.with_tx(|tx| {
            tx.execute(
                "UPDATE users SET totp_enabled = 1, updated_at = ?1 WHERE id = ?2",
                params![now_unix(), user.user_id],
            )?;
            audit_tx(
                tx,
                Some(&user.user_id),
                actions::TOTP_ENABLED,
                None,
                None,
            )?;
            Ok(())
        })?;
        return rotated_response(&state, &user, &headers, &ip);
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TotpDisableRequest {
    verifier: String,
    #[serde(default)]
    totp: Option<String>,
    #[serde(default)]
    totp_code: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

/// `DELETE /api/me/totp` `{verifier, totp}` -> 204. The current verifier
/// AND (when the factor is enabled) a valid, unreplayed TOTP code are
/// both required, so neither a stolen session nor session+password can
/// remove the second factor. Disabling rotates the caller's session and
/// revokes every other session.
async fn totp_disable(
    State(state): State<AppState>,
    user: AuthUser,
    ip: Option<Extension<ClientIp>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<TotpDisableRequest>,
) -> ApiResult<Response> {
    let ip = client_ip(&ip);
    state
        .auth_limiter
        .check(&format!("{}:totp-disable", user.user_id))?;
    validate_verifier_field("verifier", &req.verifier)?;
    let account = state
        .db
        .with_conn(|conn| user_by_id(conn, &user.user_id))?
        .ok_or(ApiError::Unauthorized)?;
    if !verify_verifier_async(req.verifier, account.verifier_hash.clone()).await {
        return Err(ApiError::Unauthorized);
    }
    if account.totp_enabled {
        let code = req
            .totp
            .as_deref()
            .or(req.totp_code.as_deref())
            .or(req.code.as_deref());
        require_totp(&state, &account, code)?;
    }
    state.db.with_tx(|tx| {
        tx.execute(
            "UPDATE users SET totp_secret = NULL, totp_enabled = 0, \
                    totp_last_counter = NULL, updated_at = ?1 WHERE id = ?2",
            params![now_unix(), user.user_id],
        )?;
        if account.totp_enabled {
            audit_tx(
                tx,
                Some(&user.user_id),
                actions::TOTP_DISABLED,
                None,
                None,
            )?;
        }
        Ok(())
    })?;
    if account.totp_enabled {
        rotated_response(&state, &user, &headers, &ip)
    } else {
        // No factor was enabled: nothing credential-grade changed.
        Ok(StatusCode::NO_CONTENT.into_response())
    }
}

/// `GET /api/audit?limit=&offset=` -> the caller's audit entries,
/// newest first (limit clamped server-side).
async fn audit(
    State(state): State<AppState>,
    user: AuthUser,
    uri: axum::http::Uri,
) -> ApiResult<Json<Vec<crate::audit::AuditEntry>>> {
    let mut limit: i64 = 100;
    let mut offset: i64 = 0;
    if let Some(query) = uri.query() {
        for pair in query.split('&') {
            if let Some((key, value)) = pair.split_once('=') {
                match key {
                    "limit" => limit = value.parse().unwrap_or(limit),
                    "offset" => offset = value.parse().unwrap_or(offset),
                    _ => {}
                }
            }
        }
    }
    Ok(Json(list_audit(&state.db, &user.user_id, limit, offset)?))
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    ok: bool,
    version: &'static str,
}

/// `GET /api/health` -> `{ok: true, version}`.
async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        ok: true,
        version: env!("CARGO_PKG_VERSION"),
    })
}

// ---------------------------------------------------------------------------
// Recovery (forgot-password) handlers
// ---------------------------------------------------------------------------

/// Deterministic fake bytes of any length, HMAC-derived from the server
/// secret — the recovery analogue of [`fake_salts`].
fn fake_bytes(server_secret: &[u8; 32], domain: &[u8], username: &str, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut counter: u32 = 0;
    while out.len() < len {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(server_secret).expect("HMAC accepts any key length");
        mac.update(domain);
        mac.update(&[0]);
        mac.update(username.to_ascii_lowercase().as_bytes());
        mac.update(&counter.to_be_bytes());
        out.extend_from_slice(&mac.finalize().into_bytes());
        counter += 1;
    }
    out.truncate(len);
    out
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecoveryStartRequest {
    username: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RecoveryStartResponse {
    recovery_salt: String,
    recovery_wrap: String,
    master_salt: String,
}

/// `POST /api/auth/recovery/start` `{username}` ->
/// `{recoverySalt, recoveryWrap, masterSalt}`. Unknown users and
/// accounts without a recovery key get deterministic fakes of the same
/// shape (16-byte salt, 40-byte AES-KW-sized wrap); unwrapping a fake
/// simply fails client-side, revealing nothing.
async fn recovery_start(
    State(state): State<AppState>,
    ip: Option<Extension<ClientIp>>,
    ApiJson(req): ApiJson<RecoveryStartRequest>,
) -> ApiResult<Json<RecoveryStartResponse>> {
    let ip = client_ip(&ip);
    state.auth_limiter.check(&format!("{ip}:recovery-start"))?;
    let username = req.username.trim();
    if username.len() > 128 {
        return Err(ApiError::bad_request("username is too long"));
    }
    let found = state.db.with_conn(|conn| -> ApiResult<Option<(String, Option<String>, Option<String>)>> {
        let row = conn
            .query_row(
                "SELECT master_salt, recovery_salt, recovery_wrap FROM users \
                 WHERE username = ?1 COLLATE NOCASE",
                params![username],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, Option<String>>(2)?,
                    ))
                },
            )
            .optional()?;
        Ok(row)
    })?;
    let secret = state.db.server_secret();
    let fake_recovery_salt = BASE64.encode(fake_bytes(
        secret,
        b"umbra/fake-recovery-salt/v1",
        username,
        16,
    ));
    let fake_recovery_wrap = BASE64.encode(fake_bytes(
        secret,
        b"umbra/fake-recovery-wrap/v1",
        username,
        40,
    ));
    Ok(Json(match found {
        Some((master_salt, Some(recovery_salt), Some(recovery_wrap))) => RecoveryStartResponse {
            recovery_salt,
            recovery_wrap,
            master_salt,
        },
        Some((master_salt, _, _)) => RecoveryStartResponse {
            recovery_salt: fake_recovery_salt,
            recovery_wrap: fake_recovery_wrap,
            master_salt,
        },
        None => RecoveryStartResponse {
            recovery_salt: fake_recovery_salt,
            recovery_wrap: fake_recovery_wrap,
            master_salt: fake_salts(secret, username).master_salt,
        },
    }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecoveryVerifyRequest {
    username: String,
    recovery_verifier: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RecoveryVerifyResponse {
    reset_token: String,
    /// Alias the web client also accepts.
    recovery_token: String,
    reset_token_expires_at: String,
    nodes: Vec<NodeOut>,
}

/// `POST /api/auth/recovery/verify` `{username, recoveryVerifier}` ->
/// `{resetToken, nodes}` with the account's full node records so the
/// client can decrypt and rewrap them. Rate limited; unknown user, no
/// recovery key, and wrong verifier are one indistinguishable 401
/// (with a dummy Argon2 verify for timing). The reset token is 256-bit,
/// stored SHA-256-hashed, valid 15 minutes, single-use; issuing a new
/// one invalidates any previous token for the account.
async fn recovery_verify(
    State(state): State<AppState>,
    ip: Option<Extension<ClientIp>>,
    ApiJson(req): ApiJson<RecoveryVerifyRequest>,
) -> ApiResult<Json<RecoveryVerifyResponse>> {
    let ip = client_ip(&ip);
    state.auth_limiter.check(&format!("{ip}:recovery-verify"))?;
    let username = req.username.trim().to_string();
    let shape_ok = validate_b64("recoveryVerifier", &req.recovery_verifier, 32, 32).is_ok()
        && username.len() <= 128;
    let found = if shape_ok {
        state.db.with_conn(|conn| -> ApiResult<Option<(String, Option<String>)>> {
            let row = conn
                .query_row(
                    "SELECT id, recovery_verifier_hash FROM users \
                     WHERE username = ?1 COLLATE NOCASE",
                    params![username],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
                )
                .optional()?;
            Ok(row)
        })?
    } else {
        None
    };
    let (user_id, stored_hash) = match found {
        Some((user_id, Some(hash))) => (user_id, hash),
        other => {
            verify_dummy_async(req.recovery_verifier).await;
            if let Some((user_id, None)) = other {
                audit_ignored(
                    &state,
                    Some(&user_id),
                    "recovery_failed",
                    None,
                    Some(&ip),
                );
            }
            return Err(ApiError::Unauthorized);
        }
    };
    if !verify_verifier_async(req.recovery_verifier, stored_hash).await {
        audit_ignored(
            &state,
            Some(&user_id),
            "recovery_failed",
            None,
            Some(&ip),
        );
        return Err(ApiError::Unauthorized);
    }
    let token = generate_token();
    let expires_at = now_unix() + RESET_TOKEN_TTL_SECS;
    let nodes = state.db.with_tx(|tx| {
        tx.execute(
            "DELETE FROM reset_tokens WHERE user_id = ?1",
            params![user_id],
        )?;
        tx.execute(
            "INSERT INTO reset_tokens (token_hash, user_id, expires_at) VALUES (?1, ?2, ?3)",
            params![hash_session_token(&token), user_id, expires_at],
        )?;
        let mut stmt = tx.prepare(
            "SELECT id, kind, meta_iv, meta_ct, wrapped_key, created_at, updated_at, \
                    cipher_bytes FROM nodes WHERE user_id = ?1 ORDER BY created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![user_id], |row| {
            Ok(NodeOut {
                id: row.get(0)?,
                kind: row.get(1)?,
                meta_iv: row.get(2)?,
                meta_ct: row.get(3)?,
                wrapped_key: row.get(4)?,
                created_at: rfc3339(row.get(5)?),
                updated_at: rfc3339(row.get(6)?),
                cipher_bytes: row.get(7)?,
            })
        })?;
        let mut nodes = Vec::new();
        for row in rows {
            nodes.push(row?);
        }
        drop(stmt);
        audit_tx(tx, Some(&user_id), "recovery_verified", None, Some(&ip))?;
        Ok(nodes)
    })?;
    Ok(Json(RecoveryVerifyResponse {
        recovery_token: token.clone(),
        reset_token: token,
        reset_token_expires_at: rfc3339(expires_at),
        nodes,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecoveryResetRequest {
    #[serde(default)]
    reset_token: Option<String>,
    /// Aliases accepted for the web client.
    #[serde(default)]
    recovery_token: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    username: Option<String>,
    new_auth_salt: String,
    new_master_salt: String,
    new_verifier: String,
    rewrapped: Vec<RewrappedNode>,
    #[serde(default, deserialize_with = "double_option")]
    recovery_wrap: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    new_recovery_wrap: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    recovery_salt: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    new_recovery_salt: Option<Option<String>>,
    /// With a reset token this is the *new* recovery verifier; without
    /// one it re-presents the *old* verifier as proof of possession
    /// (and the new one must ride in `newRecoveryVerifier`).
    #[serde(default)]
    recovery_verifier: Option<String>,
    #[serde(default)]
    new_recovery_verifier: Option<String>,
}

/// `POST /api/auth/recovery/reset`: consume the reset token (or, as a
/// fallback, re-verify the old recovery verifier), then atomically
/// install new salts/verifier, the exact rewrapped node set, and the
/// rotated recovery bundle; revoke all sessions and reset TOTP (the
/// recovery key is the break-glass path — see SECURITY_REVIEW F-09);
/// issue a fresh session. Any failure leaves the account untouched.
async fn recovery_reset(
    State(state): State<AppState>,
    ip: Option<Extension<ClientIp>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<RecoveryResetRequest>,
) -> ApiResult<Response> {
    let ip = client_ip(&ip);
    state.auth_limiter.check(&format!("{ip}:recovery-reset"))?;
    validate_salts(&req.new_auth_salt, &req.new_master_salt)?;
    validate_verifier_field("newVerifier", &req.new_verifier)?;
    let ids = validate_rewrapped(&req.rewrapped)?;

    let token = req
        .reset_token
        .clone()
        .or_else(|| req.recovery_token.clone())
        .or_else(|| req.token.clone())
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());

    // Resolve the new recovery verifier and, for the no-token fallback,
    // prove possession of the old recovery key up front. The stored
    // hash is re-checked inside the transaction (CAS) so a concurrent
    // change cannot be clobbered.
    let mut fallback: Option<(String, String)> = None; // (user_id, recovery hash)
    let new_recovery_verifier: Option<Option<String>> = if token.is_some() {
        req.new_recovery_verifier
            .clone()
            .or_else(|| req.recovery_verifier.clone())
            .map(Some)
    } else {
        let (Some(username), Some(old_verifier), Some(new_verifier)) = (
            req.username.as_deref().map(str::trim).filter(|u| !u.is_empty()),
            req.recovery_verifier.as_deref(),
            req.new_recovery_verifier.as_deref(),
        ) else {
            return Err(ApiError::Unauthorized);
        };
        if validate_b64("recoveryVerifier", old_verifier, 32, 32).is_err() || username.len() > 128
        {
            verify_dummy_async(old_verifier.to_string()).await;
            return Err(ApiError::Unauthorized);
        }
        let found = state.db.with_conn(|conn| -> ApiResult<Option<(String, Option<String>)>> {
            let row = conn
                .query_row(
                    "SELECT id, recovery_verifier_hash FROM users \
                     WHERE username = ?1 COLLATE NOCASE",
                    params![username],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
                )
                .optional()?;
            Ok(row)
        })?;
        let (user_id, stored_hash) = match found {
            Some((user_id, Some(hash))) => (user_id, hash),
            _ => {
                verify_dummy_async(old_verifier.to_string()).await;
                return Err(ApiError::Unauthorized);
            }
        };
        if !verify_verifier_async(old_verifier.to_string(), stored_hash.clone()).await {
            audit_ignored(
                &state,
                Some(&user_id),
                "recovery_failed",
                None,
                Some(&ip),
            );
            return Err(ApiError::Unauthorized);
        }
        fallback = Some((user_id, stored_hash));
        Some(Some(new_verifier.to_string()))
    };

    let recovery = resolve_recovery(
        req.new_recovery_wrap.or(req.recovery_wrap),
        req.new_recovery_salt.or(req.recovery_salt),
        new_recovery_verifier,
        &req.new_auth_salt,
        &req.new_master_salt,
        true,
    )
    .await?;
    let new_hash = hash_verifier_async(req.new_verifier).await?;
    let ua = user_agent(&headers);
    let expected_username = req
        .username
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(str::to_string);

    let (user_id, session) = state.db.with_tx(|tx| {
        let user_id = if let Some(token) = &token {
            if token.len() > 128 {
                return Err(ApiError::Unauthorized);
            }
            let row = tx
                .query_row(
                    "SELECT user_id, expires_at FROM reset_tokens WHERE token_hash = ?1",
                    params![hash_session_token(token)],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
                )
                .optional()?;
            let Some((user_id, expires_at)) = row else {
                return Err(ApiError::Unauthorized);
            };
            if expires_at <= now_unix() {
                tx.execute(
                    "DELETE FROM reset_tokens WHERE token_hash = ?1",
                    params![hash_session_token(token)],
                )?;
                return Err(ApiError::Unauthorized);
            }
            user_id
        } else {
            let (user_id, expected_hash) = fallback.clone().expect("fallback resolved above");
            let current: Option<Option<String>> = tx
                .query_row(
                    "SELECT recovery_verifier_hash FROM users WHERE id = ?1",
                    params![user_id],
                    |row| row.get(0),
                )
                .optional()?;
            if current.flatten().as_deref() != Some(expected_hash.as_str()) {
                return Err(ApiError::conflict(
                    "account changed concurrently; restart recovery",
                ));
            }
            user_id
        };
        if let Some(expected) = &expected_username {
            let actual: Option<String> = tx
                .query_row(
                    "SELECT username FROM users WHERE id = ?1",
                    params![user_id],
                    |row| row.get(0),
                )
                .optional()?;
            match actual {
                Some(actual) if actual.eq_ignore_ascii_case(expected) => {}
                _ => return Err(ApiError::Unauthorized),
            }
        }
        apply_rewrapped(tx, &user_id, &req.rewrapped, &ids)?;
        let (wrap, salt, hash) = recovery.apply(current_recovery(tx, &user_id)?);
        tx.execute(
            "UPDATE users SET auth_salt = ?1, master_salt = ?2, verifier_hash = ?3, \
                    recovery_wrap = ?4, recovery_salt = ?5, recovery_verifier_hash = ?6, \
                    totp_secret = NULL, totp_enabled = 0, totp_last_counter = NULL, \
                    updated_at = ?7 WHERE id = ?8",
            params![
                req.new_auth_salt,
                req.new_master_salt,
                new_hash,
                wrap,
                salt,
                hash,
                now_unix(),
                user_id
            ],
        )?;
        // Single-use: the token (and any sibling) dies with the reset,
        // as do all existing sessions.
        tx.execute(
            "DELETE FROM reset_tokens WHERE user_id = ?1",
            params![user_id],
        )?;
        tx.execute(
            "DELETE FROM sessions WHERE user_id = ?1",
            params![user_id],
        )?;
        let session = insert_session_tx(tx, &user_id, ua.as_deref(), Some(&ip))?;
        audit_tx(tx, Some(&user_id), "recovery_reset", None, Some(&ip))?;
        Ok((user_id, session))
    })?;
    let user = me_out(&state, &user_id)?;
    let response = Json(UserResponse { user }).into_response();
    Ok(with_session_cookies(
        response,
        &session,
        state.config.cookie_secure,
    ))
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------

fn set_header(headers: &mut HeaderMap, name: header::HeaderName, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        headers.insert(name, value);
    }
}

/// Contract middleware: client-IP capture (ConnectInfo only), public
/// share rate limiting, CSRF double-submit on mutations, security
/// headers/CSP on every response, cache policy, and seeding the CSRF
/// cookie on `GET /` / `GET /api/health` so the SPA can echo it back.
async fn middleware(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let ip = req
        .extensions()
        .get::<axum::extract::ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    req.extensions_mut().insert(ClientIp(ip.clone()));

    let cookie_header = req
        .headers()
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let had_csrf_cookie = cookie_header
        .as_deref()
        .and_then(|h| parse_cookie(h, CSRF_COOKIE))
        .is_some();

    // Pre-checks that can short-circuit. Their responses still pass
    // through the header post-processing below.
    let mut early: Option<Response> = None;
    // Plaintext refusal: in production, a trusted proxy reporting a
    // non-HTTPS scheme means the request crossed the internet in the
    // clear (or the proxy is misconfigured) — refuse rather than
    // redirect, since a redirect target would have to trust `Host`.
    // Forwarded headers are read ONLY under the operator's explicit
    // proxy declaration; otherwise they are spoofable and ignored.
    // An absent header is allowed (direct health checks); the proxy
    // must strip/overwrite it on every forwarded request.
    if state.config.production && state.config.behind_tls_proxy {
        if let Some(proto) = forwarded_proto(req.headers()) {
            if proto != "https" {
                early = Some(
                    (
                        StatusCode::UPGRADE_REQUIRED,
                        Json(serde_json::json!({
                            "error": "https_required",
                            "message": "this server requires HTTPS",
                        })),
                    )
                        .into_response(),
                );
            }
        }
    }
    // RESIDUAL (slice E, shares.rs is outside this slice's edit set):
    // the public-share metadata handler still writes `access_count` and
    // an audit row on every unauthenticated meta fetch, so link holders
    // can inflate the counter / audit log (bounded by the 60/min/IP
    // limiter below). Fix in shares.rs: count/audit only on first chunk
    // download, or dedupe per (share, IP) over a window.
    if early.is_none()
        && (path.starts_with("/api/public/shares/") || path == "/api/public/shares")
    {
        if let Err(err) = state.share_limiter.check(&ip) {
            early = Some(err.into_response());
        }
    }
    if early.is_none() {
        let is_mutation = matches!(
            method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        );
        // Auth endpoints are pre-session (no CSRF cookie to echo yet);
        // public share endpoints are GET-only. Everything else that
        // mutates must present the double-submit token.
        let exempt = path.starts_with("/api/auth/")
            || path.starts_with("/api/public/shares/")
            || !path.starts_with("/api/");
        if is_mutation && !exempt {
            let csrf_header = req
                .headers()
                .get(CSRF_HEADER)
                .and_then(|v| v.to_str().ok());
            if let Err(err) = check_csrf(cookie_header.as_deref(), csrf_header) {
                early = Some(err.into_response());
            }
        }
    }

    let mut response = match early {
        Some(response) => response,
        None => next.run(req).await,
    };

    let status = response.status();
    let headers = response.headers_mut();
    // Security headers on EVERY response — API, static, SPA shell, and
    // every error/early-exit path above — because this middleware wraps
    // the whole router and post-processes whatever came back.
    set_header(
        headers,
        header::CONTENT_SECURITY_POLICY,
        if state.config.tls_declared() {
            CSP_PRODUCTION
        } else {
            CSP
        },
    );
    set_header(headers, header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set_header(headers, header::REFERRER_POLICY, "no-referrer");
    set_header(
        headers,
        header::HeaderName::from_static("cross-origin-opener-policy"),
        "same-origin",
    );
    set_header(
        headers,
        header::HeaderName::from_static("cross-origin-embedder-policy"),
        "require-corp",
    );
    set_header(
        headers,
        header::HeaderName::from_static("cross-origin-resource-policy"),
        "same-origin",
    );
    set_header(
        headers,
        header::HeaderName::from_static("permissions-policy"),
        PERMISSIONS_POLICY,
    );
    set_header(headers, header::HeaderName::from_static("x-frame-options"), "DENY");
    set_header(
        headers,
        header::HeaderName::from_static("x-permitted-cross-domain-policies"),
        "none",
    );
    // HSTS (preload-ready) only when TLS is explicitly declared in
    // production. Sending it over plaintext HTTP is ignored by browsers
    // at best and can pin a dev hostname to HTTPS at worst; inferring
    // TLS from cookie_secure or request headers is not done.
    if state.config.tls_declared() {
        set_header(
            headers,
            header::STRICT_TRANSPORT_SECURITY,
            "max-age=63072000; includeSubDomains; preload",
        );
    }
    // Logout also drops cached pages/assets. `"storage"` is deliberately
    // not cleared: it would wipe theme/view preferences and the local
    // device store; session/CSRF cookies are cleared by the handler.
    if method == Method::POST && path == "/api/auth/logout" && status.is_success() {
        set_header(
            headers,
            header::HeaderName::from_static("clear-site-data"),
            "\"cache\"",
        );
    }
    if status == StatusCode::TOO_MANY_REQUESTS {
        set_header(headers, header::RETRY_AFTER, "60");
    }

    // Cache policy: API (incl. public shares and chunks), the integrity
    // manifest, every HTML response (SPA shell incl. share pages — so a
    // redeploy's new SRI hashes are picked up immediately), and every
    // error are never stored. Hashed build assets are immutable. Other
    // static files (theme-init.js, favicon) revalidate.
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if path.starts_with("/assets/") && status.is_success() {
        set_header(
            headers,
            header::CACHE_CONTROL,
            "public, max-age=31536000, immutable",
        );
    } else if path.starts_with("/api/")
        || path == "/api"
        || path == "/.well-known/umbra-integrity.json"
        || content_type.starts_with("text/html")
        || !status.is_success()
    {
        set_header(headers, header::CACHE_CONTROL, "no-store");
    } else {
        set_header(headers, header::CACHE_CONTROL, "no-cache");
    }

    // Seed the CSRF cookie before the first mutation. Login/register
    // rotate it via their own Set-Cookie; don't fight those.
    let seed_csrf = method == Method::GET
        && (path == "/" || path == "/api/health" || content_type.starts_with("text/html"))
        && !had_csrf_cookie;
    if seed_csrf {
        let already_set = headers
            .get_all(header::SET_COOKIE)
            .iter()
            .any(|v| v.to_str().map(|s| s.starts_with("umbra_csrf=")).unwrap_or(false));
        if !already_set {
            if let Ok(value) = HeaderValue::from_str(&csrf_cookie(
                &generate_csrf_token(),
                state.config.cookie_secure,
            )) {
                headers.append(header::SET_COOKIE, value);
            }
        }
    }
    response
}

/// Scheme reported by the declared TLS proxy: first value of
/// `X-Forwarded-Proto`, else `proto=` from RFC 7239 `Forwarded`.
/// Callers must gate on `behind_tls_proxy` — untrusted, this is
/// attacker-controlled. Returns lowercased, unquoted value.
fn forwarded_proto(headers: &HeaderMap) -> Option<String> {
    if let Some(value) = headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()) {
        let first = value.split(',').next().unwrap_or("").trim();
        if !first.is_empty() {
            return Some(first.to_ascii_lowercase());
        }
    }
    let forwarded = headers.get(header::FORWARDED).and_then(|v| v.to_str().ok())?;
    for part in forwarded.split(';') {
        if let Some((key, value)) = part.trim().split_once('=') {
            if key.trim().eq_ignore_ascii_case("proto") {
                return Some(
                    value
                        .trim()
                        .trim_matches('"')
                        .split(',')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase(),
                );
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Integrity manifest
// ---------------------------------------------------------------------------

/// Compute the SHA-384 manifest of the resolved web dist, once at
/// startup. Returns the JSON body, or `None` when no frontend build
/// exists / anything cannot be read — a partial manifest would be a
/// false claim, so any failure is an honest 404 from the endpoint.
///
/// Honesty note: the manifest is served by the same origin it describes,
/// so it cannot authenticate that origin against an active MITM (who
/// could rewrite both). Its value is out-of-band comparison: monitors,
/// release tooling, or a pinned copy can detect a changed/corrupted
/// deploy. In-page enforcement is SRI on the HTML (build-time, slice B),
/// which is why HTML is `no-store`.
pub fn compute_integrity_manifest(config: &crate::config::Config) -> Option<String> {
    let web_dir = config.resolve_web_dir()?;
    let mut files = BTreeMap::new();
    collect_integrity(&web_dir, &web_dir, 0, &mut files)?;
    if files.is_empty() {
        return None;
    }
    serde_json::to_string(&serde_json::json!({
        "version": 1,
        "algorithm": "sha384",
        "files": files,
    }))
    .ok()
}

fn collect_integrity(
    root: &FsPath,
    dir: &FsPath,
    depth: usize,
    out: &mut BTreeMap<String, String>,
) -> Option<()> {
    // Bounded walk: a dist tree is small; anything else is not a dist.
    if depth > 16 || out.len() > 10_000 {
        return None;
    }
    let mut entries: Vec<_> = std::fs::read_dir(dir).ok()?.collect::<Result<_, _>>().ok()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        // Never follow symlinks out of the dist tree.
        let meta = std::fs::symlink_metadata(entry.path()).ok()?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_integrity(root, &entry.path(), depth + 1, out)?;
        } else if meta.is_file() {
            let path = entry.path();
            let rel = path.strip_prefix(root).ok()?;
            let key = format!("/{}", rel.to_string_lossy().replace('\\', "/"));
            let mut file = std::fs::File::open(entry.path()).ok()?;
            let mut hasher = Sha384::new();
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = file.read(&mut buf).ok()?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            out.insert(key, format!("sha384-{}", BASE64.encode(hasher.finalize())));
        }
    }
    Some(())
}

/// `GET /.well-known/umbra-integrity.json` — startup-cached manifest,
/// or an honest JSON 404 when no frontend build is present.
async fn integrity_manifest(State(state): State<AppState>) -> Response {
    match state.integrity_manifest.as_ref() {
        Some(body) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.clone()))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
        None => ApiError::NotFound.into_response(),
    }
}

// ---------------------------------------------------------------------------
// Router assembly
// ---------------------------------------------------------------------------

/// Auth/account/recovery/misc routes (this module's handlers).
fn account_routes() -> Router<AppState> {
    Router::new()
        .route("/api/auth/register", post(register))
        .route("/api/auth/login/start", post(login_start))
        .route("/api/auth/login", post(login))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/recovery/start", post(recovery_start))
        .route("/api/auth/recovery/verify", post(recovery_verify))
        .route("/api/auth/recovery/reset", post(recovery_reset))
        .route("/api/me", get(me))
        .route("/api/me/sessions", get(sessions))
        .route("/api/me/sessions/{id}", delete(delete_session))
        .route("/api/me/password", post(change_password))
        .route("/api/me/totp/setup", post(totp_setup))
        .route("/api/me/totp/confirm", post(totp_confirm))
        .route("/api/me/totp", delete(totp_disable))
        .route("/api/audit", get(audit))
        .route("/api/health", get(health))
        .route("/.well-known/umbra-integrity.json", get(integrity_manifest))
        .layer(DefaultBodyLimit::max(MAX_JSON_BODY_BYTES))
}

/// SPA fallback: unknown `/api/*` paths are JSON 404s (never the shell,
/// so API clients don't parse HTML as an error); everything else gets
/// `index.html` for client-side routing. When no frontend build exists,
/// non-API paths 404 with an explanatory JSON error and the API still
/// works.
async fn spa_fallback(
    State(state): State<AppState>,
    req: Request,
) -> Response {
    let path = req.uri().path().to_string();
    if path.starts_with("/api/") || path == "/api" {
        return ApiError::NotFound.into_response();
    }
    // Asset-like paths that reached the fallback do not exist; answering
    // them with the shell would cache HTML as JS/CSS. Extensionless
    // paths are client-side routes and get the shell.
    let last_segment = path.rsplit('/').next().unwrap_or("");
    if path.starts_with("/assets/")
        || (last_segment.contains('.') && !last_segment.ends_with(".html"))
    {
        return ApiError::NotFound.into_response();
    }
    let Some(web_dir) = state.config.resolve_web_dir() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": "not_found",
                "message": "frontend build not found; the API is available under /api",
            })),
        )
            .into_response();
    };
    let index: PathBuf = web_dir.join("index.html");
    match tokio::fs::read(&index).await {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            // no-store (also enforced by middleware): a redeploy's new
            // SRI hashes in the shell must be picked up immediately.
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::from(bytes))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
        Err(_) => ApiError::NotFound.into_response(),
    }
}

/// Build the complete router: API routes plus static frontend serving
/// (`web/dist`, SPA fallback to `index.html`, no directory listing —
/// `ServeDir` never lists, and directory requests resolve to that
/// directory's `index.html` or the SPA fallback).
pub fn router(state: AppState) -> Router {
    let api = account_routes()
        .merge(crate::files::routes())
        .merge(crate::shares::routes());

    let app = match state.config.resolve_web_dir() {
        Some(web_dir) => {
            // ServeDir for real files (never a directory listing); its
            // fallback is the SPA shell handler, which still JSON-404s
            // unknown /api/* and asset-like paths.
            let serve_dir = ServeDir::new(&web_dir)
                .append_index_html_on_directories(true)
                .fallback(axum::routing::get(spa_fallback).with_state(state.clone()));
            api.fallback_service(serve_dir)
        }
        None => {
            tracing::warn!(
                web_dir = %state.config.web_dir.display(),
                "frontend build not found; serving API only"
            );
            api.fallback(spa_fallback)
        }
    };

    app.layer(middleware::from_fn_with_state(state.clone(), middleware))
        .with_state(state)
}
