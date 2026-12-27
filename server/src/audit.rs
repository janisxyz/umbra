//! Append-only audit log: security-relevant events per user, exposed
//! read-only via `GET /api/audit` (own entries only).
//!
//! `detail` is a short human-readable string (e.g. a node ID or byte
//! count). It must never contain passwords, verifiers, tokens, keys, or
//! filenames — the server does not know filenames, and secrets must not
//! be written to disk in a second place.

use rusqlite::{Connection, Transaction};
use serde::Serialize;

use crate::db::{now_unix, rfc3339, Db};
use crate::error::ApiResult;

/// Canonical audit action names. Use these constants instead of string
/// literals so the frontend and docs stay in sync.
pub mod actions {
    pub const REGISTER: &str = "register";
    pub const LOGIN: &str = "login";
    pub const LOGIN_FAILED: &str = "login_failed";
    pub const LOGOUT: &str = "logout";
    pub const PASSWORD_CHANGED: &str = "password_changed";
    pub const TOTP_ENABLED: &str = "totp_enabled";
    pub const TOTP_DISABLED: &str = "totp_disabled";
    pub const SESSION_REVOKED: &str = "session_revoked";
    pub const NODE_CREATED: &str = "node_created";
    pub const NODE_DELETED: &str = "node_deleted";
    pub const UPLOAD_COMPLETED: &str = "upload_completed";
    pub const SHARE_CREATED: &str = "share_created";
    pub const SHARE_DELETED: &str = "share_deleted";
    pub const SHARE_ACCESSED: &str = "share_accessed";
}

/// One audit entry as returned by `GET /api/audit`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    pub id: i64,
    pub action: String,
    pub detail: Option<String>,
    /// RFC 3339 UTC timestamp.
    pub created_at: String,
}

/// Record an audit event. `user_id` is `None` for events not tied to an
/// account (e.g. a failed login for an unknown username — pass `None`
/// there so the log itself does not become an enumeration oracle; the
/// username may go in `detail` only when the account exists).
pub fn audit(
    db: &Db,
    user_id: Option<&str>,
    action: &str,
    detail: Option<&str>,
) -> ApiResult<()> {
    audit_with_ip(db, user_id, action, detail, None)
}

/// Like [`audit`], additionally recording the client IP.
pub fn audit_with_ip(
    db: &Db,
    user_id: Option<&str>,
    action: &str,
    detail: Option<&str>,
    ip: Option<&str>,
) -> ApiResult<()> {
    db.with_conn(|conn| insert(conn, user_id, action, detail, ip))
}

/// Record an audit event inside an existing transaction, so the event
/// commits or rolls back together with the operation it describes
/// (e.g. upload completion).
pub fn audit_tx(
    tx: &Transaction<'_>,
    user_id: Option<&str>,
    action: &str,
    detail: Option<&str>,
    ip: Option<&str>,
) -> ApiResult<()> {
    insert(tx, user_id, action, detail, ip)
}

/// Best-effort variant for paths where the operation already succeeded
/// and an audit failure must not turn it into a client-visible error
/// (e.g. after a share download has started). Failures are logged.
pub fn audit_best_effort(db: &Db, user_id: Option<&str>, action: &str, detail: Option<&str>) {
    if let Err(err) = audit(db, user_id, action, detail) {
        tracing::warn!(action, error = %err, "failed to write audit entry");
    }
}

fn insert(
    conn: &Connection,
    user_id: Option<&str>,
    action: &str,
    detail: Option<&str>,
    ip: Option<&str>,
) -> ApiResult<()> {
    conn.execute(
        "INSERT INTO audit (user_id, action, detail, ip, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        rusqlite::params![user_id, action, detail, ip, now_unix()],
    )?;
    Ok(())
}

/// List a user's audit entries, newest first. `limit` is clamped to
/// `1..=500`; `offset` to `>= 0`.
pub fn list_audit(db: &Db, user_id: &str, limit: i64, offset: i64) -> ApiResult<Vec<AuditEntry>> {
    let limit = limit.clamp(1, 500);
    let offset = offset.max(0);
    db.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT id, action, detail, created_at FROM audit
             WHERE user_id = ?1 ORDER BY id DESC LIMIT ?2 OFFSET ?3",
        )?;
        let rows = stmt.query_map(rusqlite::params![user_id, limit, offset], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        let mut entries = Vec::new();
        for row in rows {
            let (id, action, detail, created_at) = row?;
            entries.push(AuditEntry {
                id,
                action,
                detail,
                created_at: rfc3339(created_at),
            });
        }
        Ok(entries)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_round_trip_newest_first_and_scoped_to_user() {
        let db = Db::open_in_memory().unwrap();
        db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO users (id, username, auth_salt, master_salt, verifier_hash,
                                    quota_bytes, created_at, updated_at)
                 VALUES ('u1', 'alice', 'a', 'm', 'h', 100, 1, 1),
                        ('u2', 'bob', 'a', 'm', 'h', 100, 1, 1)",
                [],
            )?;
            Ok::<_, crate::error::ApiError>(())
        })
        .unwrap();
        audit(&db, Some("u1"), actions::REGISTER, None).unwrap();
        audit(&db, Some("u1"), actions::LOGIN, Some("session s1")).unwrap();
        audit(&db, Some("u2"), actions::LOGIN, None).unwrap();
        audit(&db, None, actions::LOGIN_FAILED, None).unwrap();

        let entries = list_audit(&db, "u1", 100, 0).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].action, actions::LOGIN);
        assert_eq!(entries[1].action, actions::REGISTER);
        assert!(entries[0].created_at.ends_with('Z'));
    }
}
