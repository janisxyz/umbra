//! Share links: owner-side CRUD plus the unauthenticated public
//! endpoints a recipient's browser uses.
//!
//! Zero-knowledge shape (see CONTRACT.md): the decryption material for
//! a share travels in the URL fragment, which browsers never send to
//! the server. The server stores only the share record, the
//! share-metadata ciphertext (`shareMetaIv`/`shareMetaCt`, encrypted
//! under a key that lives in the fragment), and — for password-
//! protected shares — `passwordWrap`, the fragment payload wrapped
//! under a password-derived key. Chunk bytes are served from the same
//! storage keys the owner downloads from; nothing is copied.
//!
//! Public endpoints deliberately return the same 404 for missing,
//! malformed, and expired share IDs so they cannot be probed, and
//! expired shares are deleted on first access after expiry. Rate
//! limiting the public routes (60/min/IP per contract) is coordinator
//! middleware; authentication/CSRF for the owner routes come from the
//! [`AuthUser`] extractor / middleware.

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::audit::{actions, audit_best_effort, audit_tx};
use crate::auth::AuthUser;
use crate::db::{new_id, now_unix, rfc3339};
use crate::error::{ApiError, ApiResult};
use crate::files::{
    check_stored_chunk, chunk_response, parse_uuid, storage_api_err, validate_b64, validate_meta,
    MAX_JSON_BODY_BYTES,
};
use crate::storage::chunk_key;
use crate::AppState;

/// Longest share lifetime accepted: ~10 years. Bounds accidental
/// "expires in the year 9999" records while staying out of the way.
const MAX_SHARE_LIFETIME_SECS: i64 = 10 * 365 * 24 * 60 * 60;
/// Decoded `passwordWrap` length, pinned exactly: the only valid
/// value is salt(16) || iv(12) || AES-GCM(64-byte payload) + tag(16)
/// = 108 bytes. A range would let a malicious/compromised client
/// store a wrap with a truncated salt/IV or a shorter payload that a
/// future client might unwrap into weaker key material; the KDF
/// parameters themselves are fixed client-side and not carried in
/// the blob, so length is the server's only pin.
const PASSWORD_WRAP_BYTES: usize = 16 + 12 + 64 + 16;

fn validate_password_wrap(password_wrap: &str) -> ApiResult<()> {
    validate_b64(
        "passwordWrap",
        password_wrap,
        PASSWORD_WRAP_BYTES,
        PASSWORD_WRAP_BYTES,
    )
}

// ---------------------------------------------------------------------------
// Owner-side shares
// ---------------------------------------------------------------------------

/// `expiresAt` as sent by clients: RFC 3339 string (the frontend) or,
/// tolerated for API users, Unix seconds.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ExpiresAt {
    Rfc3339(String),
    Unix(i64),
}

fn parse_expires_at(value: Option<ExpiresAt>) -> ApiResult<Option<i64>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let unix = match value {
        ExpiresAt::Unix(secs) => secs,
        ExpiresAt::Rfc3339(text) => time::OffsetDateTime::parse(
            text.trim(),
            &time::format_description::well_known::Rfc3339,
        )
        .map(|dt| dt.unix_timestamp())
        .map_err(|_| ApiError::bad_request("expiresAt must be an RFC 3339 timestamp"))?,
    };
    let now = now_unix();
    if unix <= now {
        return Err(ApiError::bad_request("expiresAt must be in the future"));
    }
    if unix > now.saturating_add(MAX_SHARE_LIFETIME_SECS) {
        return Err(ApiError::bad_request("expiresAt is too far in the future"));
    }
    Ok(Some(unix))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateShareRequest {
    node_id: String,
    share_meta_iv: String,
    share_meta_ct: String,
    expires_at: Option<ExpiresAt>,
    /// Base64 salt||iv||ct wrapping the share payload under a share
    /// password; absent for plain fragment links.
    password_wrap: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ShareOut {
    /// Same value as `share_id`; both spellings are emitted because
    /// clients have used each.
    id: String,
    share_id: String,
    node_id: String,
    /// RFC 3339 UTC.
    created_at: String,
    /// RFC 3339 UTC, or `null` for a non-expiring share.
    expires_at: Option<String>,
    password_protected: bool,
    access_count: i64,
}

/// `POST /api/shares` — create a share link for an owned file node.
/// Folders cannot be shared (a share carries one file key).
async fn create_share(
    State(state): State<AppState>,
    user: AuthUser,
    Json(req): Json<CreateShareRequest>,
) -> ApiResult<(StatusCode, Json<ShareOut>)> {
    let node_id = parse_uuid(&req.node_id, "nodeId")?;
    validate_meta(
        "shareMetaIv",
        &req.share_meta_iv,
        "shareMetaCt",
        &req.share_meta_ct,
    )?;
    if let Some(password_wrap) = &req.password_wrap {
        validate_password_wrap(password_wrap)?;
    }
    let expires_at = parse_expires_at(req.expires_at)?;
    let share_id = new_id();
    let now = now_unix();
    let password_protected = req.password_wrap.is_some();

    let out = state.db.with_tx(|tx| -> ApiResult<ShareOut> {
        let kind: Option<String> = tx
            .query_row(
                "SELECT kind FROM nodes WHERE id = ?1 AND user_id = ?2",
                params![node_id, user.user_id],
                |row| row.get(0),
            )
            .optional()?;
        match kind.as_deref() {
            None => return Err(ApiError::NotFound),
            Some("file") => {}
            Some(_) => {
                return Err(ApiError::bad_request("only files can be shared"));
            }
        }
        tx.execute(
            "INSERT INTO shares (id, user_id, node_id, share_meta_iv, share_meta_ct,
                                 password_wrap, expires_at, access_count, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8)",
            params![
                share_id,
                user.user_id,
                node_id,
                req.share_meta_iv,
                req.share_meta_ct,
                req.password_wrap,
                expires_at,
                now
            ],
        )?;
        audit_tx(
            tx,
            Some(&user.user_id),
            actions::SHARE_CREATED,
            Some(&share_id),
            None,
        )?;
        Ok(ShareOut {
            id: share_id.clone(),
            share_id: share_id.clone(),
            node_id: node_id.clone(),
            created_at: rfc3339(now),
            expires_at: expires_at.map(rfc3339),
            password_protected,
            access_count: 0,
        })
    })?;
    Ok((StatusCode::CREATED, Json(out)))
}

/// `GET /api/shares` — the caller's shares, newest first. Share
/// metadata ciphertext and password wraps are not echoed back; the
/// owner has no use for them here.
async fn list_shares(
    State(state): State<AppState>,
    user: AuthUser,
) -> ApiResult<Json<Vec<ShareOut>>> {
    let shares = state.db.with_conn(|conn| -> ApiResult<Vec<ShareOut>> {
        let mut stmt = conn.prepare(
            "SELECT id, node_id, expires_at, password_wrap IS NOT NULL,
                    access_count, created_at
             FROM shares WHERE user_id = ?1
             ORDER BY created_at DESC, id DESC",
        )?;
        let rows = stmt.query_map(params![user.user_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<i64>>(2)?,
                row.get::<_, i64>(3)? != 0,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, node_id, expires_at, password_protected, access_count, created_at) = row?;
            out.push(ShareOut {
                share_id: id.clone(),
                id,
                node_id,
                created_at: rfc3339(created_at),
                expires_at: expires_at.map(rfc3339),
                password_protected,
                access_count,
            });
        }
        Ok(out)
    })?;
    Ok(Json(shares))
}

/// `DELETE /api/shares/{id}` — revoke a share link immediately.
async fn delete_share(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let id = parse_uuid(&id, "id")?;
    let deleted = state.db.with_conn(|conn| -> ApiResult<usize> {
        let changed = conn.execute(
            "DELETE FROM shares WHERE id = ?1 AND user_id = ?2",
            params![id, user.user_id],
        )?;
        Ok(changed)
    })?;
    if deleted == 0 {
        return Err(ApiError::NotFound);
    }
    audit_best_effort(
        &state.db,
        Some(&user.user_id),
        actions::SHARE_DELETED,
        Some(&id),
    );
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Public share access (no authentication; fragment carries the keys)
// ---------------------------------------------------------------------------

struct PublicShare {
    id: String,
    node_id: String,
    owner_id: String,
    share_meta_iv: String,
    share_meta_ct: String,
    password_wrap: Option<String>,
    expires_at: Option<i64>,
    chunk_count: i64,
    cipher_bytes: i64,
}

/// Load a share for public access. Missing, malformed, and expired IDs
/// all produce the identical 404; expired rows are deleted. When
/// `count_access` is set (metadata fetch, not per-chunk), the access
/// counter is incremented.
fn load_public_share(
    state: &AppState,
    raw_id: &str,
    count_access: bool,
) -> ApiResult<PublicShare> {
    // Malformed IDs are indistinguishable from missing ones here.
    let id = parse_uuid(raw_id, "id").map_err(|_| ApiError::NotFound)?;
    let now = now_unix();
    state.db.with_conn(|conn| -> ApiResult<PublicShare> {
        let share = conn
            .query_row(
                "SELECT s.id, s.node_id, s.user_id, s.share_meta_iv, s.share_meta_ct,
                        s.password_wrap, s.expires_at, n.chunk_count, n.cipher_bytes
                 FROM shares s JOIN nodes n
                   ON n.id = s.node_id AND n.user_id = s.user_id
                 WHERE s.id = ?1",
                params![id],
                |row| {
                    Ok(PublicShare {
                        id: row.get(0)?,
                        node_id: row.get(1)?,
                        owner_id: row.get(2)?,
                        share_meta_iv: row.get(3)?,
                        share_meta_ct: row.get(4)?,
                        password_wrap: row.get(5)?,
                        expires_at: row.get(6)?,
                        chunk_count: row.get(7)?,
                        cipher_bytes: row.get(8)?,
                    })
                },
            )
            .optional()?
            .ok_or(ApiError::NotFound)?;
        if let Some(expires_at) = share.expires_at {
            if expires_at <= now {
                // Opportunistic cleanup; the response is the same 404
                // a never-existing share gets.
                let _ = conn.execute("DELETE FROM shares WHERE id = ?1", params![share.id]);
                return Err(ApiError::NotFound);
            }
        }
        if count_access {
            let _ = conn.execute(
                "UPDATE shares SET access_count = access_count + 1 WHERE id = ?1",
                params![share.id],
            );
        }
        Ok(share)
    })
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PublicShareOut {
    share_meta_iv: String,
    share_meta_ct: String,
    /// RFC 3339 UTC, or `null` for a non-expiring share.
    expires_at: Option<String>,
    password_wrap: Option<String>,
    chunk_count: i64,
    cipher_bytes: i64,
}

/// `GET /api/public/shares/{id}` — share metadata ciphertext and shape.
/// The recipient decrypts `shareMetaCt` with the fragment key (or
/// unwraps `passwordWrap` with the share password first).
async fn public_share_meta(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<PublicShareOut>> {
    let share = load_public_share(&state, &id, true)?;
    // The owner sees share accesses in their audit log; the detail is
    // just the share ID, never anything about the visitor.
    audit_best_effort(
        &state.db,
        Some(&share.owner_id),
        actions::SHARE_ACCESSED,
        Some(&share.id),
    );
    Ok(Json(PublicShareOut {
        share_meta_iv: share.share_meta_iv,
        share_meta_ct: share.share_meta_ct,
        expires_at: share.expires_at.map(rfc3339),
        password_wrap: share.password_wrap,
        chunk_count: share.chunk_count,
        cipher_bytes: share.cipher_bytes,
    }))
}

/// `GET /api/public/shares/{id}/chunks/{idx}` — one ciphertext chunk
/// through a share link. Expiry is re-checked on every chunk so a link
/// that expires mid-download stops serving bytes.
async fn public_share_chunk(
    State(state): State<AppState>,
    Path((id, idx)): Path<(String, u64)>,
) -> ApiResult<Response> {
    let share = load_public_share(&state, &id, false)?;
    if idx >= share.chunk_count.max(0) as u64 {
        return Err(ApiError::NotFound);
    }
    let bytes = state
        .storage
        .get_chunk(&chunk_key(&share.owner_id, &share.node_id, idx))
        .await
        .map_err(storage_api_err)?;
    check_stored_chunk(&bytes)?;
    Ok(chunk_response(bytes))
}

/// Routes for share CRUD and public share access.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/shares", post(create_share).get(list_shares))
        .route("/api/shares/{id}", delete(delete_share))
        .route("/api/public/shares/{id}", get(public_share_meta))
        .route("/api/public/shares/{id}/chunks/{idx}", get(public_share_chunk))
        .layer(DefaultBodyLimit::max(MAX_JSON_BODY_BYTES))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    #[test]
    fn password_wrap_length_is_pinned_exactly() {
        let encode = |len: usize| {
            base64::engine::general_purpose::STANDARD.encode(vec![7u8; len])
        };
        assert!(validate_password_wrap(&encode(PASSWORD_WRAP_BYTES)).is_ok());
        for len in [0, 16, 64, 107, 109, 512] {
            assert!(validate_password_wrap(&encode(len)).is_err(), "len={len}");
        }
        assert!(validate_password_wrap("!!!not-base64!!!").is_err());
    }

    #[test]
    fn expires_at_accepts_rfc3339_and_unix_and_rejects_past() {
        let future = now_unix() + 3600;
        assert_eq!(
            parse_expires_at(Some(ExpiresAt::Unix(future))).unwrap(),
            Some(future)
        );
        assert_eq!(
            parse_expires_at(Some(ExpiresAt::Rfc3339(rfc3339(future)))).unwrap(),
            Some(future)
        );
        assert_eq!(parse_expires_at(None).unwrap(), None);
        assert!(parse_expires_at(Some(ExpiresAt::Unix(now_unix() - 1))).is_err());
        assert!(parse_expires_at(Some(ExpiresAt::Rfc3339("tomorrow".into()))).is_err());
        assert!(
            parse_expires_at(Some(ExpiresAt::Unix(
                now_unix() + MAX_SHARE_LIFETIME_SECS + 60
            )))
            .is_err()
        );
    }
}
