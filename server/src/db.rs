//! SQLite persistence (rusqlite, bundled SQLite, WAL mode).
//!
//! A single connection behind a `Mutex` is deliberate: SQLite serializes
//! writers anyway, Umbra is a self-hosted single-binary server, and one
//! connection makes transactions and pragmas trivially consistent. All
//! queries are short; chunk bytes never pass through the database (they
//! live in the object store), so the lock is never held across I/O.
//! Wrap `Db` in an `Arc` for Axum state.
//!
//! Schema notes (contract-conforming; the server stores no plaintext,
//! filenames, or keys — only ciphertext, wrapped keys, and hashes):
//!
//! * All timestamps are Unix seconds (`INTEGER`). Use [`rfc3339`] when
//!   serializing API responses.
//! * All IDs are UUIDv4 strings, except `audit.id` (autoincrement) and
//!   share IDs, which are also UUIDv4 strings generated server-side.
//! * `users.username` is unique case-insensitively (`COLLATE NOCASE`);
//!   the original casing is preserved for display.
//! * `users.used_bytes` is intentionally *not* stored: it is derived
//!   from `SUM(nodes.cipher_bytes)` (see [`used_bytes`]) so it can never
//!   drift from reality. `quota_bytes` is the per-user limit copied from
//!   config at registration.
//! * `uploads` rows exist only while an upload is in progress: complete
//!   and abort both delete the row (`upload_chunks` cascades). The
//!   `UNIQUE(user_id, node_id)` constraint is what makes
//!   `POST /api/uploads` idempotent per node.
//! * Node chunk bytes are addressed deterministically in the object
//!   store (the storage slice owns the key scheme); the DB records only
//!   `chunk_count`/`cipher_bytes` per node and per-upload-chunk sizes.
//! * `meta` holds instance state, currently the server secret used to
//!   derive deterministic fake salts for unknown usernames.

use std::path::Path;
use std::sync::Mutex;

use anyhow::Context;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use rand::Rng;
use rusqlite::{Connection, OptionalExtension, Transaction};

use crate::error::{ApiError, ApiResult};

/// Current schema version, stored in `PRAGMA user_version`.
pub const SCHEMA_VERSION: i64 = 3;

/// Database handle. See module docs; share via `Arc<Db>`.
pub struct Db {
    conn: Mutex<Connection>,
    server_secret: [u8; 32],
}

impl std::fmt::Debug for Db {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Db").finish_non_exhaustive()
    }
}

impl Db {
    /// Open (creating if needed) the database at `path`, apply pragmas
    /// and migrations, and load or generate the server secret.
    /// The parent directory is created if missing.
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("creating db dir {}", parent.display()))?;
            }
        }
        let conn = Connection::open(path)
            .with_context(|| format!("opening database {}", path.display()))?;
        Self::init(conn)
    }

    /// In-memory database with the full schema, for tests.
    pub fn open_in_memory() -> anyhow::Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(mut conn: Connection) -> anyhow::Result<Self> {
        // WAL for concurrent read/write, NORMAL sync is the standard
        // durability/perf tradeoff under WAL, foreign keys on (SQLite
        // defaults them off per-connection!), generous busy timeout so
        // brief writer contention retries instead of erroring.
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        migrate(&mut conn)?;
        let server_secret = load_or_create_server_secret(&conn)?;
        Ok(Db {
            conn: Mutex::new(conn),
            server_secret,
        })
    }

    /// Run `f` with the locked connection. Keep closures short and free
    /// of network/disk I/O beyond SQLite itself.
    pub fn with_conn<T, E, F>(&self, f: F) -> Result<T, E>
    where
        F: FnOnce(&Connection) -> Result<T, E>,
    {
        let conn = self.conn.lock().expect("database mutex poisoned");
        f(&conn)
    }

    /// Run `f` with mutable access to the locked connection (needed to
    /// start a transaction manually; prefer [`Db::with_tx`]).
    pub fn with_conn_mut<T, E, F>(&self, f: F) -> Result<T, E>
    where
        F: FnOnce(&mut Connection) -> Result<T, E>,
    {
        let mut conn = self.conn.lock().expect("database mutex poisoned");
        f(&mut conn)
    }

    /// Run `f` inside a transaction: commit on `Ok`, roll back on `Err`.
    /// This is the primitive for atomic multi-table operations such as
    /// password change (re-wrap every node) and upload completion
    /// (create node + delete upload + audit).
    pub fn with_tx<T, F>(&self, f: F) -> ApiResult<T>
    where
        F: FnOnce(&Transaction<'_>) -> ApiResult<T>,
    {
        let mut conn = self.conn.lock().expect("database mutex poisoned");
        let tx = conn.transaction()?;
        let value = f(&tx)?;
        tx.commit()?;
        Ok(value)
    }

    /// 32-byte instance secret, generated on first boot and persisted in
    /// the `meta` table. Used to derive fake salts for unknown usernames
    /// (enumeration resistance). Never leaves the server.
    pub fn server_secret(&self) -> &[u8; 32] {
        &self.server_secret
    }
}

fn migrate(conn: &mut Connection) -> anyhow::Result<()> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version > SCHEMA_VERSION {
        anyhow::bail!(
            "database schema version {version} is newer than this binary supports \
             ({SCHEMA_VERSION}); refusing to start"
        );
    }
    if version == SCHEMA_VERSION {
        return Ok(());
    }
    let tx = conn.transaction()?;
    if version < 1 {
        tx.execute_batch(SCHEMA_V1)?;
    }
    if version < 2 {
        // v2: recovery-key login. `recovery_salt`/`recovery_verifier_hash`
        // mirror the auth salt/verifier pair for the recovery key (the
        // verifier itself is never stored, only its Argon2id hash), and
        // `reset_tokens` holds single-use, short-lived password-reset
        // tokens issued after a successful recovery verification. Only
        // the SHA-256 hash of a reset token is stored.
        tx.execute_batch(SCHEMA_V2)?;
    }
    if version < 3 {
        // v3: TOTP replay resistance. `totp_last_counter` is the highest
        // accepted TOTP time-step counter; a code at or below it is a
        // replay and must be rejected (see `claim_totp_counter`).
        tx.execute_batch(SCHEMA_V3)?;
    }
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    tx.commit()?;
    tracing::info!(schema_version = SCHEMA_VERSION, "database migrated");
    Ok(())
}

const SCHEMA_V1: &str = "
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id            TEXT PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
    auth_salt     TEXT NOT NULL,
    master_salt   TEXT NOT NULL,
    verifier_hash TEXT NOT NULL,
    recovery_wrap TEXT,
    totp_secret   TEXT,
    totp_enabled  INTEGER NOT NULL DEFAULT 0 CHECK (totp_enabled IN (0, 1)),
    quota_bytes   INTEGER NOT NULL CHECK (quota_bytes >= 0),
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id           TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash   TEXT NOT NULL UNIQUE,
    user_agent   TEXT,
    ip           TEXT,
    created_at   INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS nodes (
    id           TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind         TEXT NOT NULL CHECK (kind IN ('file', 'folder')),
    meta_iv      TEXT NOT NULL,
    meta_ct      TEXT NOT NULL,
    wrapped_key  TEXT,
    cipher_bytes INTEGER NOT NULL DEFAULT 0 CHECK (cipher_bytes >= 0),
    chunk_count  INTEGER NOT NULL DEFAULT 0 CHECK (chunk_count >= 0),
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL,
    CHECK (kind = 'folder' OR wrapped_key IS NOT NULL),
    CHECK (kind = 'file' OR wrapped_key IS NULL)
);
CREATE INDEX IF NOT EXISTS idx_nodes_user ON nodes(user_id);

CREATE TABLE IF NOT EXISTS uploads (
    id           TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    node_id      TEXT NOT NULL,
    total_chunks INTEGER NOT NULL CHECK (total_chunks >= 0),
    cipher_bytes INTEGER NOT NULL CHECK (cipher_bytes >= 0),
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL,
    UNIQUE (user_id, node_id)
);
CREATE INDEX IF NOT EXISTS idx_uploads_user ON uploads(user_id);

CREATE TABLE IF NOT EXISTS upload_chunks (
    upload_id    TEXT NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
    idx          INTEGER NOT NULL CHECK (idx >= 0),
    cipher_bytes INTEGER NOT NULL CHECK (cipher_bytes >= 0),
    storage_key  TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    PRIMARY KEY (upload_id, idx)
);

CREATE TABLE IF NOT EXISTS shares (
    id               TEXT PRIMARY KEY,
    user_id          TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    node_id          TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    share_meta_iv    TEXT NOT NULL,
    share_meta_ct    TEXT NOT NULL,
    password_wrap    TEXT,
    expires_at       INTEGER,
    access_count     INTEGER NOT NULL DEFAULT 0 CHECK (access_count >= 0),
    created_at       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_shares_user ON shares(user_id);
CREATE INDEX IF NOT EXISTS idx_shares_node ON shares(node_id);

CREATE TABLE IF NOT EXISTS audit (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    TEXT REFERENCES users(id) ON DELETE SET NULL,
    action     TEXT NOT NULL,
    detail     TEXT,
    ip         TEXT,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_user_created ON audit(user_id, created_at DESC);
";

const SCHEMA_V3: &str = "
ALTER TABLE users ADD COLUMN totp_last_counter INTEGER;
";

const SCHEMA_V2: &str = "
ALTER TABLE users ADD COLUMN recovery_salt TEXT;
ALTER TABLE users ADD COLUMN recovery_verifier_hash TEXT;

CREATE TABLE IF NOT EXISTS reset_tokens (
    token_hash TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reset_tokens_user ON reset_tokens(user_id);
";

fn load_or_create_server_secret(conn: &Connection) -> anyhow::Result<[u8; 32]> {
    let existing: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'server_secret'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(encoded) = existing {
        let bytes = BASE64
            .decode(encoded.trim())
            .context("stored server secret is not valid base64")?;
        let secret: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("stored server secret has wrong length"))?;
        return Ok(secret);
    }
    let secret: [u8; 32] = rand::rng().random();
    conn.execute(
        "INSERT INTO meta (key, value) VALUES ('server_secret', ?1)",
        [BASE64.encode(secret)],
    )?;
    tracing::info!("generated new server secret");
    Ok(secret)
}

/// Current Unix time in seconds.
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Format Unix seconds as an RFC 3339 UTC timestamp for API responses,
/// e.g. `2026-12-27T21:12:38Z`. Out-of-range values clamp to the epoch
/// rather than failing a request.
pub fn rfc3339(unix_secs: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(unix_secs)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// New random UUIDv4 string, used for user/session/node/upload IDs.
pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// A row from `users`. `verifier_hash` is an Argon2id PHC string;
/// `totp_secret` is the base32 TOTP seed (server must hold it to verify
/// codes — it is not derived from the password and reveals nothing
/// about file keys).
#[derive(Debug, Clone)]
pub struct User {
    pub id: String,
    pub username: String,
    pub auth_salt: String,
    pub master_salt: String,
    pub verifier_hash: String,
    pub recovery_wrap: Option<String>,
    pub totp_secret: Option<String>,
    pub totp_enabled: bool,
    /// Highest accepted TOTP counter (replay guard, schema v3).
    pub totp_last_counter: Option<i64>,
    pub quota_bytes: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

const USER_COLUMNS: &str = "id, username, auth_salt, master_salt, verifier_hash, \
    recovery_wrap, totp_secret, totp_enabled, totp_last_counter, quota_bytes, \
    created_at, updated_at";

fn user_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<User> {
    Ok(User {
        id: row.get(0)?,
        username: row.get(1)?,
        auth_salt: row.get(2)?,
        master_salt: row.get(3)?,
        verifier_hash: row.get(4)?,
        recovery_wrap: row.get(5)?,
        totp_secret: row.get(6)?,
        totp_enabled: row.get::<_, i64>(7)? != 0,
        totp_last_counter: row.get(8)?,
        quota_bytes: row.get(9)?,
        created_at: row.get(10)?,
        updated_at: row.get(11)?,
    })
}

/// Look up a user by username (case-insensitive, matching the UNIQUE
/// collation). Returns `None` for unknown usernames — callers on the
/// login path must not leak that distinction (see fake salts in
/// [`crate::auth`]).
pub fn user_by_username(conn: &Connection, username: &str) -> ApiResult<Option<User>> {
    let user = conn
        .query_row(
            &format!("SELECT {USER_COLUMNS} FROM users WHERE username = ?1 COLLATE NOCASE"),
            [username],
            user_from_row,
        )
        .optional()?;
    Ok(user)
}

/// Look up a user by ID.
pub fn user_by_id(conn: &Connection, id: &str) -> ApiResult<Option<User>> {
    let user = conn
        .query_row(
            &format!("SELECT {USER_COLUMNS} FROM users WHERE id = ?1"),
            [id],
            user_from_row,
        )
        .optional()?;
    Ok(user)
}

/// Like [`user_by_id`] but maps a missing row to [`ApiError::NotFound`].
pub fn require_user(conn: &Connection, id: &str) -> ApiResult<User> {
    user_by_id(conn, id)?.ok_or(ApiError::NotFound)
}

/// Atomically claim TOTP `counter` for a user: succeeds (`true`) iff it
/// is strictly greater than every previously accepted counter. This is
/// the persisted replay check — one observed code works exactly once,
/// across login/confirm/password-change/disable and across restarts.
/// Callers must only claim after the code verified against the secret
/// (and, where applicable, after the password verifier checked out).
pub fn claim_totp_counter(conn: &Connection, user_id: &str, counter: u64) -> ApiResult<bool> {
    let counter = i64::try_from(counter).map_err(|_| ApiError::TotpInvalid)?;
    let changed = conn.execute(
        "UPDATE users SET totp_last_counter = ?1 WHERE id = ?2 \
         AND (totp_last_counter IS NULL OR totp_last_counter < ?1)",
        rusqlite::params![counter, user_id],
    )?;
    Ok(changed == 1)
}

/// Bytes of ciphertext currently stored for a user (files only; folders
/// have `cipher_bytes = 0`). This is the `usedBytes` API field and the
/// basis for quota checks at upload completion.
pub fn used_bytes(conn: &Connection, user_id: &str) -> ApiResult<i64> {
    let used: i64 = conn.query_row(
        "SELECT COALESCE(SUM(cipher_bytes), 0) FROM nodes WHERE user_id = ?1",
        [user_id],
        |row| row.get(0),
    )?;
    Ok(used)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrations_create_all_contract_tables() {
        let db = Db::open_in_memory().unwrap();
        let tables: Vec<String> = db
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name",
                )?;
                let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap();
        for expected in [
            "audit",
            "meta",
            "nodes",
            "sessions",
            "shares",
            "upload_chunks",
            "uploads",
            "users",
        ] {
            assert!(tables.iter().any(|t| t == expected), "missing {expected}");
        }
    }

    #[test]
    fn server_secret_is_stable_within_instance_and_random_across() {
        let a = Db::open_in_memory().unwrap();
        let b = Db::open_in_memory().unwrap();
        assert_ne!(a.server_secret(), b.server_secret());
        assert_ne!(a.server_secret(), &[0u8; 32]);
    }

    #[test]
    fn username_lookup_is_case_insensitive_and_unique() {
        let db = Db::open_in_memory().unwrap();
        db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO users (id, username, auth_salt, master_salt, verifier_hash,
                                    quota_bytes, created_at, updated_at)
                 VALUES ('u1', 'Alice', 'a', 'm', 'h', 100, 1, 1)",
                [],
            )?;
            Ok::<_, ApiError>(())
        })
        .unwrap();
        let found = db
            .with_conn(|conn| user_by_username(conn, "alice"))
            .unwrap()
            .expect("case-insensitive lookup");
        assert_eq!(found.username, "Alice");
        // Duplicate under different casing violates the UNIQUE constraint
        // and surfaces as 409 via the ApiError conversion.
        let err = db
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO users (id, username, auth_salt, master_salt, verifier_hash,
                                        quota_bytes, created_at, updated_at)
                     VALUES ('u2', 'ALICE', 'a', 'm', 'h', 100, 1, 1)",
                    [],
                )
                .map_err(ApiError::from)?;
                Ok::<_, ApiError>(())
            })
            .unwrap_err();
        assert_eq!(err.code(), "conflict");
    }

    #[test]
    fn with_tx_rolls_back_on_error() {
        let db = Db::open_in_memory().unwrap();
        let result: ApiResult<()> = db.with_tx(|tx| {
            tx.execute(
                "INSERT INTO meta (key, value) VALUES ('probe', '1')",
                [],
            )?;
            Err(ApiError::NotFound)
        });
        assert!(result.is_err());
        let count: i64 = db
            .with_conn(|conn| {
                conn.query_row("SELECT COUNT(*) FROM meta WHERE key = 'probe'", [], |r| {
                    r.get(0)
                })
            })
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn rfc3339_formats_utc() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_700_000_000), "2023-11-14T22:13:20Z");
    }
}
