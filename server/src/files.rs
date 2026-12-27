//! Node CRUD, resumable uploads, and chunk download.
//!
//! The server only ever sees ciphertext: node metadata arrives as
//! AES-GCM ciphertext (`metaIv`/`metaCt`), file keys arrive AES-KW
//! wrapped (`wrappedKey`), and chunk bodies are `IV || ciphertext`.
//! Parent/folder relationships live inside the encrypted metadata, so
//! the server stores a flat node list per user.
//!
//! Upload lifecycle:
//! 1. `POST /api/uploads` — idempotent per `(user, nodeId)`; returns the
//!    chunk indexes already held so an interrupted upload can resume.
//!    Chunk bytes are written straight to their final storage keys
//!    (see [`crate::storage`]), so completion needs no object moves.
//! 2. `PUT /api/uploads/{id}/chunks/{idx}` — raw ciphertext chunk,
//!    at most 4 MiB + 64 KiB. Re-putting an index rewrites it (no
//!    chunk hash exists to prove a same-size re-put identical).
//! 3. `POST /api/uploads/{id}/complete` — verifies every chunk arrived,
//!    the received ciphertext total matches the declared `cipherBytes`,
//!    and the user's quota; then creates the node, deletes the upload
//!    rows, and audits, all in one transaction. (If that response is
//!    lost, re-`POST /api/uploads` for the nodeId answers 409 "node
//!    already exists" and the client recovers the node via
//!    `GET /api/nodes`.)
//! 4. `DELETE /api/uploads/{id}` — abort: deletes chunk objects, then
//!    the upload rows.
//!
//! Ownership failures return 404 (never 403) so node/upload IDs cannot
//! be probed. Authentication and CSRF are enforced by the
//! [`AuthUser`] extractor / coordinator middleware, not here.

use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::{
    STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD,
};
use base64::Engine as _;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::audit::{actions, audit_best_effort, audit_tx};
use crate::auth::AuthUser;
use crate::db::{new_id, now_unix, rfc3339, used_bytes};
use crate::error::{ApiError, ApiResult};
use crate::storage::{chunk_key, node_prefix, StorageError};
use crate::AppState;

/// Plaintext chunk size chosen by the client (4 MiB). The server only
/// needs the ciphertext bound below.
pub const PLAIN_CHUNK_BYTES: usize = 4 * 1024 * 1024;
/// Maximum accepted ciphertext chunk: 4 MiB plaintext + 64 KiB slack for
/// the IV, GCM tag, and future overhead changes (contract bound).
/// Single-sourced from the storage layer, which enforces the same
/// bound on stored objects.
pub const MAX_CHUNK_BYTES: usize = crate::storage::MAX_CHUNK_OBJECT_BYTES;
/// AES-KW-wrapped 256-bit file key, pinned exactly (32 + 8 bytes of
/// KW integrity overhead). A range would accept wraps of weaker
/// (128/192-bit) keys.
const WRAPPED_KEY_BYTES: usize = 40;
/// Cap on concurrent incomplete uploads per user. Declared in-flight
/// ciphertext counts against quota (see `create_upload`), and this
/// bounds the accounting and row growth.
const MAX_CONCURRENT_UPLOADS: i64 = 100;
/// Minimum ciphertext chunk: 12-byte IV + 16-byte GCM tag (empty
/// plaintext chunk). Anything smaller cannot be a valid chunk.
pub const MIN_CHUNK_BYTES: usize = 12 + 16;
/// Sanity cap on chunks per file (1M × 4 MiB ≈ 4 TiB plaintext).
pub const MAX_TOTAL_CHUNKS: u64 = 1_000_000;
/// Sanity cap on declared ciphertext per file; the per-user quota is
/// the real limit and is checked separately.
pub const MAX_CIPHER_BYTES: u64 = 1 << 40;
/// Body limit for JSON endpoints in this slice (metadata ciphertext is
/// capped far below this; see [`validate_meta`]).
pub const MAX_JSON_BODY_BYTES: usize = 256 * 1024;
/// Decoded metadata ciphertext cap. Real metadata (name/mime/size/…)
/// is a few hundred bytes; 48 KiB leaves generous headroom.
const MAX_META_CT_BYTES: usize = 48 * 1024;
/// AES-GCM IV length used for metadata and share metadata.
const META_IV_BYTES: usize = 12;

// ---------------------------------------------------------------------------
// Shared validation helpers (also used by `shares`)
// ---------------------------------------------------------------------------

/// Parse and normalize a hyphenated UUID. Returns the canonical
/// lowercase form so database lookups and storage keys are stable
/// regardless of the casing the client sent.
pub(crate) fn parse_uuid(value: &str, field: &str) -> ApiResult<String> {
    let value = value.trim();
    if value.len() != 36 {
        return Err(ApiError::bad_request(format!("{field} must be a UUID")));
    }
    let id = uuid::Uuid::parse_str(value)
        .map_err(|_| ApiError::bad_request(format!("{field} must be a UUID")))?;
    // The nil UUID is predictable and never legitimately generated;
    // accepting it would let anyone squat a known node/share id.
    if id.is_nil() {
        return Err(ApiError::bad_request(format!("{field} must be a UUID")));
    }
    Ok(id.to_string())
}

/// Validate a base64 field: it must decode (standard or URL-safe,
/// padded or not) to between `min` and `max` bytes. The original
/// string is stored as sent; the client that produced it decodes it.
pub(crate) fn validate_b64(field: &str, value: &str, min: usize, max: usize) -> ApiResult<()> {
    // Reject oversized encodings before decoding allocates anything.
    if value.len() > (max + 2) / 3 * 4 + 4 {
        return Err(ApiError::bad_request(format!("{field} is too large")));
    }
    let decoded = STANDARD
        .decode(value)
        .or_else(|_| STANDARD_NO_PAD.decode(value))
        .or_else(|_| URL_SAFE.decode(value))
        .or_else(|_| URL_SAFE_NO_PAD.decode(value))
        .map_err(|_| ApiError::bad_request(format!("{field} must be base64")))?;
    if decoded.len() < min || decoded.len() > max {
        return Err(ApiError::bad_request(format!(
            "{field} has an invalid length"
        )));
    }
    Ok(())
}

/// Validate an encrypted-metadata pair: 12-byte IV, ciphertext at least
/// one GCM tag and at most [`MAX_META_CT_BYTES`].
pub(crate) fn validate_meta(iv_field: &str, iv: &str, ct_field: &str, ct: &str) -> ApiResult<()> {
    validate_b64(iv_field, iv, META_IV_BYTES, META_IV_BYTES)?;
    validate_b64(ct_field, ct, 16, MAX_META_CT_BYTES)
}

/// Sanity-check a chunk fetched from storage before serving it: it
/// must be within the same size bounds uploads are held to. An
/// out-of-bounds object means backend tampering/corruption; serving
/// it would hand the client bytes that cannot be a valid chunk (and,
/// unbounded, a memory/bandwidth vector). The storage layer already
/// caps size; this is defense in depth at the serving boundary.
pub(crate) fn check_stored_chunk(bytes: &Bytes) -> ApiResult<()> {
    if bytes.len() < MIN_CHUNK_BYTES || bytes.len() > MAX_CHUNK_BYTES {
        return Err(ApiError::internal(anyhow::anyhow!(
            "stored chunk has invalid size {}",
            bytes.len()
        )));
    }
    Ok(())
}

/// Map a storage failure to an API error: a missing object is a 404,
/// everything else is a logged 500 with no detail leaked.
pub(crate) fn storage_api_err(err: StorageError) -> ApiError {
    match err {
        StorageError::NotFound(_) => ApiError::NotFound,
        other => ApiError::internal(other),
    }
}

/// Raw ciphertext chunk response. `no-store`: chunks are private
/// ciphertext and must not sit in shared caches.
pub(crate) fn chunk_response(bytes: Bytes) -> Response {
    let len = bytes.len();
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, len.to_string())
        .header(header::CACHE_CONTROL, "private, no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

// ---------------------------------------------------------------------------
// Node records
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeOut {
    pub id: String,
    pub kind: String,
    pub meta_iv: String,
    pub meta_ct: String,
    /// Base64 AES-KW-wrapped file key; `null` for folders.
    pub wrapped_key: Option<String>,
    /// RFC 3339 UTC.
    pub created_at: String,
    /// RFC 3339 UTC.
    pub updated_at: String,
    pub cipher_bytes: i64,
}

struct NodeRecord {
    id: String,
    user_id: String,
    kind: String,
    meta_iv: String,
    meta_ct: String,
    wrapped_key: Option<String>,
    chunk_count: i64,
    cipher_bytes: i64,
    created_at: i64,
    updated_at: i64,
}

impl NodeRecord {
    fn out(&self) -> NodeOut {
        NodeOut {
            id: self.id.clone(),
            kind: self.kind.clone(),
            meta_iv: self.meta_iv.clone(),
            meta_ct: self.meta_ct.clone(),
            wrapped_key: self.wrapped_key.clone(),
            created_at: rfc3339(self.created_at),
            updated_at: rfc3339(self.updated_at),
            cipher_bytes: self.cipher_bytes,
        }
    }
}

const NODE_COLUMNS: &str = "id, user_id, kind, meta_iv, meta_ct, wrapped_key, \
    chunk_count, cipher_bytes, created_at, updated_at";

fn node_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<NodeRecord> {
    Ok(NodeRecord {
        id: row.get(0)?,
        user_id: row.get(1)?,
        kind: row.get(2)?,
        meta_iv: row.get(3)?,
        meta_ct: row.get(4)?,
        wrapped_key: row.get(5)?,
        chunk_count: row.get(6)?,
        cipher_bytes: row.get(7)?,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
    })
}

fn fetch_node(conn: &Connection, id: &str) -> ApiResult<Option<NodeRecord>> {
    let node = conn
        .query_row(
            &format!("SELECT {NODE_COLUMNS} FROM nodes WHERE id = ?1"),
            params![id],
            node_from_row,
        )
        .optional()?;
    Ok(node)
}

fn fetch_own_node(conn: &Connection, id: &str, user_id: &str) -> ApiResult<Option<NodeRecord>> {
    let node = conn
        .query_row(
            &format!("SELECT {NODE_COLUMNS} FROM nodes WHERE id = ?1 AND user_id = ?2"),
            params![id, user_id],
            node_from_row,
        )
        .optional()?;
    Ok(node)
}

/// Fail with 413 if storing `additional` more ciphertext bytes would
/// exceed the user's quota. Called at upload init (fail fast) and again
/// inside the completion transaction (authoritative).
fn check_quota(conn: &Connection, user_id: &str, additional: i64) -> ApiResult<()> {
    let quota: Option<i64> = conn
        .query_row(
            "SELECT quota_bytes FROM users WHERE id = ?1",
            params![user_id],
            |row| row.get(0),
        )
        .optional()?;
    // A valid session for a deleted user: treat as unauthenticated.
    let quota = quota.ok_or(ApiError::Unauthorized)?;
    let used = used_bytes(conn, user_id)?;
    match used.checked_add(additional) {
        Some(total) if total <= quota => Ok(()),
        _ => Err(ApiError::QuotaExceeded),
    }
}

// ---------------------------------------------------------------------------
// Node handlers
// ---------------------------------------------------------------------------

/// `GET /api/nodes` — the caller's flat node list (ciphertext only).
async fn list_nodes(
    State(state): State<AppState>,
    user: AuthUser,
) -> ApiResult<Json<Vec<NodeOut>>> {
    let nodes = state.db.with_conn(|conn| -> ApiResult<Vec<NodeOut>> {
        let mut stmt = conn.prepare(&format!(
            "SELECT {NODE_COLUMNS} FROM nodes WHERE user_id = ?1 \
             ORDER BY created_at ASC, id ASC"
        ))?;
        let rows = stmt.query_map(params![user.user_id], node_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?.out());
        }
        Ok(out)
    })?;
    Ok(Json(nodes))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateFolderRequest {
    /// Client-generated UUID (also the metadata AAD).
    id: String,
    meta_iv: String,
    meta_ct: String,
}

/// `POST /api/nodes/folder` — create a metadata-only folder node.
/// Retrying with the same ID returns the existing folder (200);
/// an ID taken by a file or another user conflicts (409).
async fn create_folder(
    State(state): State<AppState>,
    user: AuthUser,
    Json(req): Json<CreateFolderRequest>,
) -> ApiResult<(StatusCode, Json<NodeOut>)> {
    let id = parse_uuid(&req.id, "id")?;
    validate_meta("metaIv", &req.meta_iv, "metaCt", &req.meta_ct)?;
    let now = now_unix();
    let (status, node) = state
        .db
        .with_tx(|tx| -> ApiResult<(StatusCode, NodeOut)> {
        if let Some(existing) = fetch_node(tx, &id)? {
            if existing.user_id == user.user_id && existing.kind == "folder" {
                return Ok((StatusCode::OK, existing.out()));
            }
            return Err(ApiError::conflict("node already exists"));
        }
        // An in-flight upload for this id would complete into a
        // conflict and its chunks share this node's storage prefix;
        // refuse the folder until the upload is aborted/completed.
        let upload_exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM uploads WHERE node_id = ?1)",
            params![id],
            |row| row.get(0),
        )?;
        if upload_exists {
            return Err(ApiError::conflict("node already exists"));
        }
        tx.execute(
            "INSERT INTO nodes (id, user_id, kind, meta_iv, meta_ct, wrapped_key,
                                cipher_bytes, chunk_count, created_at, updated_at)
             VALUES (?1, ?2, 'folder', ?3, ?4, NULL, 0, 0, ?5, ?5)",
            params![id, user.user_id, req.meta_iv, req.meta_ct, now],
        )?;
        audit_tx(
            tx,
            Some(&user.user_id),
            actions::NODE_CREATED,
            Some(&id),
            None,
        )?;
        let node = fetch_own_node(tx, &id, &user.user_id)?.ok_or(ApiError::NotFound)?;
        Ok((StatusCode::CREATED, node.out()))
    })?;
    Ok((status, Json(node)))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateMetaRequest {
    meta_iv: String,
    meta_ct: String,
}

/// `PUT /api/nodes/{id}/meta` — replace a node's encrypted metadata
/// (rename, move, …; the server cannot tell which).
async fn update_meta(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    Json(req): Json<UpdateMetaRequest>,
) -> ApiResult<Json<NodeOut>> {
    let id = parse_uuid(&id, "id")?;
    validate_meta("metaIv", &req.meta_iv, "metaCt", &req.meta_ct)?;
    let node = state.db.with_conn(|conn| -> ApiResult<NodeOut> {
        let changed = conn.execute(
            "UPDATE nodes SET meta_iv = ?1, meta_ct = ?2, updated_at = ?3
             WHERE id = ?4 AND user_id = ?5",
            params![req.meta_iv, req.meta_ct, now_unix(), id, user.user_id],
        )?;
        if changed == 0 {
            return Err(ApiError::NotFound);
        }
        let node = fetch_own_node(conn, &id, &user.user_id)?.ok_or(ApiError::NotFound)?;
        Ok(node.out())
    })?;
    Ok(Json(node))
}

/// `DELETE /api/nodes/{id}` — delete a node, its chunk objects, and its
/// shares. For folders the client deletes descendants first (the server
/// cannot see the tree); deleting the folder node itself is all that
/// remains. Chunk objects are deleted before the row so a storage
/// failure leaves the node intact and the delete retryable.
async fn delete_node(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let id = parse_uuid(&id, "id")?;
    let exists = state.db.with_conn(|conn| -> ApiResult<bool> {
        Ok(fetch_own_node(conn, &id, &user.user_id)?.is_some())
    })?;
    if !exists {
        return Err(ApiError::NotFound);
    }
    state
        .storage
        .delete_prefix(&node_prefix(&user.user_id, &id))
        .await
        .map_err(storage_api_err)?;
    state.db.with_conn(|conn| -> ApiResult<()> {
        conn.execute(
            "DELETE FROM shares WHERE node_id = ?1 AND user_id = ?2",
            params![id, user.user_id],
        )?;
        conn.execute(
            "DELETE FROM nodes WHERE id = ?1 AND user_id = ?2",
            params![id, user.user_id],
        )?;
        Ok(())
    })?;
    audit_best_effort(
        &state.db,
        Some(&user.user_id),
        actions::NODE_DELETED,
        Some(&id),
    );
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/nodes/{id}/chunks/{idx}` — one ciphertext chunk of an
/// owned file node.
async fn download_chunk(
    State(state): State<AppState>,
    user: AuthUser,
    Path((id, idx)): Path<(String, u64)>,
) -> ApiResult<Response> {
    let id = parse_uuid(&id, "id")?;
    let chunk_count = state.db.with_conn(|conn| -> ApiResult<i64> {
        let node = fetch_own_node(conn, &id, &user.user_id)?.ok_or(ApiError::NotFound)?;
        if node.kind != "file" {
            return Err(ApiError::NotFound);
        }
        Ok(node.chunk_count)
    })?;
    if idx >= chunk_count.max(0) as u64 {
        return Err(ApiError::NotFound);
    }
    let bytes = state
        .storage
        .get_chunk(&chunk_key(&user.user_id, &id, idx))
        .await
        .map_err(storage_api_err)?;
    check_stored_chunk(&bytes)?;
    Ok(chunk_response(bytes))
}

// ---------------------------------------------------------------------------
// Resumable upload handlers
// ---------------------------------------------------------------------------

struct UploadRecord {
    id: String,
    node_id: String,
    total_chunks: i64,
    cipher_bytes: i64,
}

fn upload_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<UploadRecord> {
    Ok(UploadRecord {
        id: row.get(0)?,
        node_id: row.get(1)?,
        total_chunks: row.get(2)?,
        cipher_bytes: row.get(3)?,
    })
}

const UPLOAD_COLUMNS: &str = "id, node_id, total_chunks, cipher_bytes";

fn fetch_own_upload(
    conn: &Connection,
    upload_id: &str,
    user_id: &str,
) -> ApiResult<Option<UploadRecord>> {
    let upload = conn
        .query_row(
            &format!("SELECT {UPLOAD_COLUMNS} FROM uploads WHERE id = ?1 AND user_id = ?2"),
            params![upload_id, user_id],
            upload_from_row,
        )
        .optional()?;
    Ok(upload)
}

/// Sorted chunk indexes the server already holds for an upload.
fn received_chunks(conn: &Connection, upload_id: &str) -> ApiResult<Vec<u64>> {
    let mut stmt = conn.prepare(
        "SELECT idx FROM upload_chunks WHERE upload_id = ?1 ORDER BY idx ASC",
    )?;
    let rows = stmt.query_map(params![upload_id], |row| row.get::<_, i64>(0))?;
    let mut received = Vec::new();
    for row in rows {
        // idx is CHECK (idx >= 0); skip anything unconvertible rather
        // than failing the whole resume.
        if let Ok(idx) = u64::try_from(row?) {
            received.push(idx);
        }
    }
    Ok(received)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateUploadRequest {
    node_id: String,
    total_chunks: u64,
    /// Expected total ciphertext bytes (sum of all chunk bodies).
    cipher_bytes: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateUploadResponse {
    upload_id: String,
    received: Vec<u64>,
}

/// `POST /api/uploads` — start or resume an upload. Idempotent per
/// `(user, nodeId)`: an existing incomplete upload with the same shape
/// is returned with its received indexes; the same nodeId with a
/// different shape conflicts (abort first), as does a nodeId that is
/// already a completed node. New uploads are quota pre-checked so the
/// client fails before sending gigabytes; completion re-checks.
async fn create_upload(
    State(state): State<AppState>,
    user: AuthUser,
    Json(req): Json<CreateUploadRequest>,
) -> ApiResult<(StatusCode, Json<CreateUploadResponse>)> {
    let node_id = parse_uuid(&req.node_id, "nodeId")?;
    if req.total_chunks > MAX_TOTAL_CHUNKS {
        return Err(ApiError::bad_request("totalChunks is too large"));
    }
    if req.cipher_bytes > MAX_CIPHER_BYTES {
        return Err(ApiError::payload_too_large("cipherBytes is too large"));
    }
    // Declared shape must be internally consistent: every chunk carries
    // at least IV+tag and at most MAX_CHUNK_BYTES. A zero-byte file has
    // zero chunks and zero ciphertext bytes.
    let min_cipher = req.total_chunks.saturating_mul(MIN_CHUNK_BYTES as u64);
    let max_cipher = req.total_chunks.saturating_mul(MAX_CHUNK_BYTES as u64);
    if req.cipher_bytes < min_cipher || req.cipher_bytes > max_cipher {
        return Err(ApiError::bad_request(
            "cipherBytes is inconsistent with totalChunks",
        ));
    }
    let total_chunks = i64::try_from(req.total_chunks)
        .map_err(|_| ApiError::bad_request("totalChunks is too large"))?;
    let cipher_bytes = i64::try_from(req.cipher_bytes)
        .map_err(|_| ApiError::payload_too_large("cipherBytes is too large"))?;
    let now = now_unix();

    let (status, out) = state.db.with_conn(|conn| -> ApiResult<(StatusCode, CreateUploadResponse)> {
        if fetch_node(conn, &node_id)?.is_some() {
            return Err(ApiError::conflict("node already exists"));
        }
        let existing = conn
            .query_row(
                &format!(
                    "SELECT {UPLOAD_COLUMNS} FROM uploads
                     WHERE user_id = ?1 AND node_id = ?2"
                ),
                params![user.user_id, node_id],
                upload_from_row,
            )
            .optional()?;
        if let Some(upload) = existing {
            if upload.total_chunks != total_chunks || upload.cipher_bytes != cipher_bytes {
                return Err(ApiError::conflict(
                    "an upload for this node is already in progress with \
                     different parameters; abort it first",
                ));
            }
            conn.execute(
                "UPDATE uploads SET updated_at = ?1 WHERE id = ?2",
                params![now, upload.id],
            )?;
            let received = received_chunks(conn, &upload.id)?;
            return Ok((
                StatusCode::OK,
                CreateUploadResponse {
                    upload_id: upload.id,
                    received,
                },
            ));
        }
        // Declared in-flight ciphertext counts against quota, not
        // just completed nodes: otherwise N parallel uploads each
        // sized to the full quota (none ever completed) fill storage
        // far beyond quota. Resuming an existing upload above does
        // not re-charge; it is already in this sum.
        let (inflight_count, inflight_bytes): (i64, i64) = conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(cipher_bytes), 0)
             FROM uploads WHERE user_id = ?1",
            params![user.user_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if inflight_count >= MAX_CONCURRENT_UPLOADS {
            return Err(ApiError::conflict(
                "too many uploads in progress; finish or abort some first",
            ));
        }
        check_quota(
            conn,
            &user.user_id,
            inflight_bytes.saturating_add(cipher_bytes),
        )?;
        let upload_id = new_id();
        conn.execute(
            "INSERT INTO uploads (id, user_id, node_id, total_chunks, cipher_bytes,
                                  created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
            params![
                upload_id,
                user.user_id,
                node_id,
                total_chunks,
                cipher_bytes,
                now
            ],
        )?;
        Ok((
            StatusCode::CREATED,
            CreateUploadResponse {
                upload_id,
                received: Vec::new(),
            },
        ))
    })?;
    Ok((status, Json(out)))
}

#[derive(Debug, Serialize)]
struct ReceivedResponse {
    received: Vec<u64>,
}

/// `PUT /api/uploads/{id}/chunks/{idx}` — store one raw ciphertext
/// chunk. The object is written before its `upload_chunks` row, so a
/// recorded chunk always has its bytes in storage. Re-putting an index
/// always rewrites the object: the server holds no chunk hash, so a
/// same-size re-put cannot be assumed identical — skipping the write
/// would silently keep corrupted/tampered bytes while telling the
/// client the new ones were stored. Cumulative received bytes are
/// capped at the declared `cipherBytes` (leaving room for the minimum
/// size of chunks still outstanding), so storage use cannot exceed
/// what quota accounting charged for this upload.
async fn put_chunk(
    State(state): State<AppState>,
    user: AuthUser,
    Path((upload_id, idx)): Path<(String, u64)>,
    body: Bytes,
) -> ApiResult<Json<ReceivedResponse>> {
    let upload_id = parse_uuid(&upload_id, "id")?;
    if body.len() > MAX_CHUNK_BYTES {
        return Err(ApiError::payload_too_large(format!(
            "chunk exceeds {MAX_CHUNK_BYTES} bytes"
        )));
    }
    if body.len() < MIN_CHUNK_BYTES {
        return Err(ApiError::bad_request(
            "chunk is smaller than an IV plus GCM tag",
        ));
    }
    let idx_i64 = i64::try_from(idx)
        .map_err(|_| ApiError::bad_request("chunk index out of range"))?;
    let size = body.len() as i64;

    let node_id = state.db.with_conn(|conn| -> ApiResult<String> {
        let upload =
            fetch_own_upload(conn, &upload_id, &user.user_id)?.ok_or(ApiError::NotFound)?;
        if idx >= upload.total_chunks.max(0) as u64 {
            return Err(ApiError::bad_request("chunk index out of range"));
        }
        let (other_count, other_bytes): (i64, i64) = conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(cipher_bytes), 0)
             FROM upload_chunks WHERE upload_id = ?1 AND idx != ?2",
            params![upload_id, idx_i64],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let outstanding = (upload.total_chunks - 1 - other_count).max(0);
        let projected = other_bytes
            .saturating_add(size)
            .saturating_add(outstanding.saturating_mul(MIN_CHUNK_BYTES as i64));
        if projected > upload.cipher_bytes {
            return Err(ApiError::bad_request(
                "chunk sizes exceed the declared cipherBytes",
            ));
        }
        Ok(upload.node_id)
    })?;

    let key = chunk_key(&user.user_id, &node_id, idx);
    // DB lock is not held across storage I/O. Always write, even on
    // re-put (see the handler doc comment).
    state
        .storage
        .put_chunk(&key, body)
        .await
        .map_err(storage_api_err)?;

    let received = state.db.with_conn(|conn| -> ApiResult<Vec<u64>> {
        // Re-verify the upload still exists: it may have been aborted
        // while the chunk was in flight. (The just-written object is
        // then orphaned under the node prefix and removed by the next
        // abort/delete of that prefix; it counts against no quota.)
        if fetch_own_upload(conn, &upload_id, &user.user_id)?.is_none() {
            return Err(ApiError::NotFound);
        }
        conn.execute(
            "INSERT INTO upload_chunks (upload_id, idx, cipher_bytes, storage_key, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (upload_id, idx) DO UPDATE SET
                 cipher_bytes = excluded.cipher_bytes,
                 storage_key = excluded.storage_key,
                 created_at = excluded.created_at",
            params![upload_id, idx_i64, size, key, now_unix()],
        )?;
        conn.execute(
            "UPDATE uploads SET updated_at = ?1 WHERE id = ?2",
            params![now_unix(), upload_id],
        )?;
        received_chunks(conn, &upload_id)
    })?;
    Ok(Json(ReceivedResponse { received }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CompleteUploadRequest {
    meta_iv: String,
    meta_ct: String,
    /// Base64 AES-KW-wrapped file key (40 bytes for a 256-bit key).
    wrapped_key: String,
}

/// `POST /api/uploads/{id}/complete` — verify completeness and quota,
/// then create the file node atomically (201 with the node).
async fn complete_upload(
    State(state): State<AppState>,
    user: AuthUser,
    Path(upload_id): Path<String>,
    Json(req): Json<CompleteUploadRequest>,
) -> ApiResult<(StatusCode, Json<NodeOut>)> {
    let upload_id = parse_uuid(&upload_id, "id")?;
    validate_meta("metaIv", &req.meta_iv, "metaCt", &req.meta_ct)?;
    validate_b64(
        "wrappedKey",
        &req.wrapped_key,
        WRAPPED_KEY_BYTES,
        WRAPPED_KEY_BYTES,
    )?;
    let now = now_unix();

    let (status, node) = state.db.with_tx(|tx| -> ApiResult<(StatusCode, NodeOut)> {
        let upload =
            fetch_own_upload(tx, &upload_id, &user.user_id)?.ok_or(ApiError::NotFound)?;
        if fetch_node(tx, &upload.node_id)?.is_some() {
            return Err(ApiError::conflict("node already exists"));
        }

        let (count, total, min_idx, max_idx): (i64, i64, i64, i64) = tx.query_row(
            "SELECT COUNT(*), COALESCE(SUM(cipher_bytes), 0),
                    COALESCE(MIN(idx), 0), COALESCE(MAX(idx), -1)
             FROM upload_chunks WHERE upload_id = ?1",
            params![upload.id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
        if count != upload.total_chunks
            || (upload.total_chunks > 0 && (min_idx != 0 || max_idx != upload.total_chunks - 1))
        {
            return Err(ApiError::conflict(format!(
                "upload incomplete: {count} of {} chunks received",
                upload.total_chunks
            )));
        }
        if total != upload.cipher_bytes {
            return Err(ApiError::bad_request(
                "uploaded chunks do not match the declared cipherBytes",
            ));
        }
        check_quota(tx, &user.user_id, upload.cipher_bytes)?;

        tx.execute(
            "INSERT INTO nodes (id, user_id, kind, meta_iv, meta_ct, wrapped_key,
                                cipher_bytes, chunk_count, created_at, updated_at)
             VALUES (?1, ?2, 'file', ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
            params![
                upload.node_id,
                user.user_id,
                req.meta_iv,
                req.meta_ct,
                req.wrapped_key,
                upload.cipher_bytes,
                upload.total_chunks,
                now
            ],
        )?;
        tx.execute(
            "DELETE FROM upload_chunks WHERE upload_id = ?1",
            params![upload.id],
        )?;
        tx.execute("DELETE FROM uploads WHERE id = ?1", params![upload.id])?;
        audit_tx(
            tx,
            Some(&user.user_id),
            actions::UPLOAD_COMPLETED,
            Some(&upload.node_id),
            None,
        )?;
        let node = fetch_own_node(tx, &upload.node_id, &user.user_id)?
            .ok_or(ApiError::NotFound)?;
        Ok((StatusCode::CREATED, node.out()))
    })?;
    Ok((status, Json(node)))
}

/// `DELETE /api/uploads/{id}` — abort an upload and free its chunks.
/// Objects are deleted before the rows so a storage failure leaves the
/// upload intact and the abort retryable.
async fn abort_upload(
    State(state): State<AppState>,
    user: AuthUser,
    Path(upload_id): Path<String>,
) -> ApiResult<StatusCode> {
    let upload_id = parse_uuid(&upload_id, "id")?;
    let node_id = state.db.with_conn(|conn| -> ApiResult<String> {
        let upload =
            fetch_own_upload(conn, &upload_id, &user.user_id)?.ok_or(ApiError::NotFound)?;
        Ok(upload.node_id)
    })?;
    state
        .storage
        .delete_prefix(&node_prefix(&user.user_id, &node_id))
        .await
        .map_err(storage_api_err)?;
    state.db.with_conn(|conn| -> ApiResult<()> {
        conn.execute(
            "DELETE FROM upload_chunks WHERE upload_id = ?1",
            params![upload_id],
        )?;
        conn.execute(
            "DELETE FROM uploads WHERE id = ?1 AND user_id = ?2",
            params![upload_id, user.user_id],
        )?;
        Ok(())
    })?;
    Ok(StatusCode::NO_CONTENT)
}

/// Routes for nodes, uploads, and chunk download. The chunk `PUT` gets
/// its own router so its body limit (4 MiB + 64 KiB) does not loosen
/// the JSON endpoints' limit, and vice versa. Axum's default 2 MiB
/// limit would reject legitimate chunks, hence the explicit limits.
pub fn routes() -> Router<AppState> {
    let json_routes = Router::new()
        .route("/api/nodes", get(list_nodes))
        .route("/api/nodes/folder", post(create_folder))
        .route("/api/nodes/{id}/meta", put(update_meta))
        .route("/api/nodes/{id}", delete(delete_node))
        .route("/api/nodes/{id}/chunks/{idx}", get(download_chunk))
        .route("/api/uploads", post(create_upload))
        .route("/api/uploads/{id}/complete", post(complete_upload))
        .route("/api/uploads/{id}", delete(abort_upload))
        .layer(DefaultBodyLimit::max(MAX_JSON_BODY_BYTES));
    let chunk_routes = Router::new()
        .route("/api/uploads/{id}/chunks/{idx}", put(put_chunk))
        .layer(DefaultBodyLimit::max(MAX_CHUNK_BYTES));
    json_routes.merge(chunk_routes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD as B64;

    #[test]
    fn parse_uuid_normalizes_and_rejects_junk() {
        let upper = "550E8400-E29B-41D4-A716-446655440000";
        assert_eq!(
            parse_uuid(upper, "id").unwrap(),
            "550e8400-e29b-41d4-a716-446655440000"
        );
        for bad in [
            "",
            "not-a-uuid",
            "550e8400e29b41d4a716446655440000",
            "../etc",
            "00000000-0000-0000-0000-000000000000",
        ] {
            assert!(parse_uuid(bad, "id").is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn stored_chunk_size_bounds_and_b64_variants() {
        assert!(check_stored_chunk(&Bytes::from(vec![0u8; MIN_CHUNK_BYTES])).is_ok());
        assert!(check_stored_chunk(&Bytes::from(vec![0u8; MIN_CHUNK_BYTES - 1])).is_err());
        assert!(check_stored_chunk(&Bytes::from(vec![0u8; MAX_CHUNK_BYTES + 1])).is_err());
        // Standard alphabet without padding is accepted like the
        // other encodings ("+/8" is 0xfb 0xff).
        assert!(validate_b64("f", "+/8", 2, 2).is_ok());
        assert!(validate_b64("f", "+/8=", 2, 2).is_ok());
    }

    #[test]
    fn validate_b64_enforces_decoded_length() {
        let iv = B64.encode([7u8; 12]);
        assert!(validate_b64("metaIv", &iv, 12, 12).is_ok());
        assert!(validate_b64("metaIv", &B64.encode([7u8; 11]), 12, 12).is_err());
        assert!(validate_b64("metaIv", "!!!not-base64!!!", 12, 12).is_err());
        assert!(validate_b64("metaCt", &B64.encode(vec![0u8; 100_000]), 16, MAX_META_CT_BYTES).is_err());
        // URL-safe without padding is accepted too.
        let url_safe = URL_SAFE_NO_PAD.encode([9u8; 40]);
        assert!(validate_b64("wrappedKey", &url_safe, 32, 128).is_ok());
    }
}
