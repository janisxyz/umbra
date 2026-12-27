//! Encrypted-chunk storage: a small object-store abstraction over local
//! disk and S3 (or S3-compatible) backends, via the `object_store` crate.
//!
//! Only ciphertext ever reaches this layer: chunk bytes are
//! `IV || AES-GCM ciphertext` produced in the browser. Keys are
//! deterministic and contain no plaintext information:
//!
//! ```text
//! users/{user_id}/nodes/{node_id}/chunks/{idx:08}
//! ```
//!
//! Upload chunks are written directly under their final node prefix, so
//! completing an upload is a pure database transaction (no object moves),
//! and aborting an upload / deleting a node is a single prefix delete.
//! The `user_id` segment means two users can never address each other's
//! objects even if they pick the same client-generated node UUID.

use std::fmt;
use std::future::Future;
use std::path::Path as FsPath;
use std::pin::Pin;
use std::sync::Arc;

use axum::body::Bytes;
use futures::StreamExt;
use object_store::aws::AmazonS3Builder;
use object_store::local::LocalFileSystem;
use object_store::path::Path as StorePath;
use object_store::{Error as StoreError, ObjectStore, PutPayload};

use crate::config::{Config, S3Config, StorageKind};

/// Boxed future returned by [`Storage`] methods. Spelled out manually so
/// the trait stays object-safe (`Arc<dyn Storage>` in `AppState`) without
/// an `async-trait` dependency.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub type StorageResult<T> = Result<T, StorageError>;

#[derive(Debug)]
pub enum StorageError {
    /// Key failed validation (traversal, empty segment, bad characters).
    InvalidKey(String),
    /// Backend configuration is incomplete or inconsistent.
    InvalidConfig(String),
    /// Object does not exist. Carries the key for server-side logging.
    NotFound(String),
    Io(std::io::Error),
    Backend(StoreError),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StorageError::InvalidKey(key) => write!(f, "invalid storage key: {key:?}"),
            StorageError::InvalidConfig(msg) => write!(f, "invalid storage config: {msg}"),
            StorageError::NotFound(key) => write!(f, "object not found: {key}"),
            StorageError::Io(err) => write!(f, "storage io error: {err}"),
            StorageError::Backend(err) => write!(f, "storage backend error: {err}"),
        }
    }
}

impl std::error::Error for StorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            StorageError::Io(err) => Some(err),
            StorageError::Backend(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for StorageError {
    fn from(err: std::io::Error) -> Self {
        StorageError::Io(err)
    }
}

impl From<StoreError> for StorageError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::NotFound { path, .. } => StorageError::NotFound(path),
            other => StorageError::Backend(other),
        }
    }
}

/// Chunk storage backend. Implementations must be safe to call
/// concurrently; the database (not this trait) is the source of truth for
/// which chunks exist.
pub trait Storage: Send + Sync {
    /// Store one ciphertext chunk at `key`, overwriting any previous
    /// object at that key (idempotent chunk re-upload).
    fn put_chunk<'a>(&'a self, key: &'a str, data: Bytes) -> BoxFuture<'a, StorageResult<()>>;

    /// Fetch one ciphertext chunk. Missing objects yield
    /// [`StorageError::NotFound`].
    fn get_chunk<'a>(&'a self, key: &'a str) -> BoxFuture<'a, StorageResult<Bytes>>;

    /// Delete every object under `prefix` (a node prefix). Deleting a
    /// prefix with no objects is a successful no-op. Returns the number
    /// of objects deleted.
    fn delete_prefix<'a>(&'a self, prefix: &'a str) -> BoxFuture<'a, StorageResult<usize>>;
}

/// Prefix holding every chunk of one node, e.g.
/// `users/{user_id}/nodes/{node_id}/`.
pub fn node_prefix(user_id: &str, node_id: &str) -> String {
    format!("users/{user_id}/nodes/{node_id}/")
}

/// Key of one chunk, e.g. `users/{user_id}/nodes/{node_id}/chunks/00000003`.
/// The zero-padded index keeps lexicographic listings in chunk order.
pub fn chunk_key(user_id: &str, node_id: &str, idx: u64) -> String {
    format!("{}chunks/{idx:08}", node_prefix(user_id, node_id))
}

/// Validate an internal storage key/prefix and convert it to an
/// `object_store` path. Keys are constructed server-side from UUIDs, so
/// anything outside `[A-Za-z0-9._/-]` segments (no empty, `.` or `..`
/// segments, no backslashes or control characters) indicates a bug or an
/// attack and is rejected rather than normalized.
fn validate_key(key: &str, allow_trailing_slash: bool) -> StorageResult<StorePath> {
    let invalid = || StorageError::InvalidKey(key.to_string());
    if key.is_empty() || key.len() > 1024 || key.contains('\\') {
        return Err(invalid());
    }
    if !allow_trailing_slash && key.ends_with('/') {
        return Err(invalid());
    }
    let trimmed = key.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(invalid());
    }
    for segment in trimmed.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || !segment
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(invalid());
        }
    }
    StorePath::parse(trimmed).map_err(|_| invalid())
}

/// [`Storage`] backed by any `object_store` backend (local fs or S3).
pub struct ObjectStorage {
    store: Arc<dyn ObjectStore>,
}

impl fmt::Debug for ObjectStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObjectStorage").finish_non_exhaustive()
    }
}

impl ObjectStorage {
    pub fn new(store: Arc<dyn ObjectStore>) -> Self {
        ObjectStorage { store }
    }

    /// Local-filesystem backend rooted at `root` (created if missing).
    /// Pass `config.local_chunk_dir()`.
    pub fn local(root: impl AsRef<FsPath>) -> StorageResult<Self> {
        let root = root.as_ref();
        std::fs::create_dir_all(root)?;
        let store = LocalFileSystem::new_with_prefix(root)?;
        Ok(ObjectStorage::new(Arc::new(store)))
    }

    /// S3 / S3-compatible backend. Credentials are optional as a pair:
    /// when absent, `object_store` falls back to the ambient AWS
    /// credential chain (environment / instance role). A custom
    /// `endpoint` (MinIO, R2, …) switches to path-style addressing,
    /// which those services expect; plain `http://` endpoints enable
    /// non-TLS requests for local development only.
    pub fn s3(cfg: &S3Config) -> StorageResult<Self> {
        if cfg.bucket.trim().is_empty() {
            return Err(StorageError::InvalidConfig(
                "UMBRA_S3_BUCKET must not be empty".into(),
            ));
        }
        if cfg.region.trim().is_empty() {
            return Err(StorageError::InvalidConfig(
                "UMBRA_S3_REGION must not be empty".into(),
            ));
        }
        let mut builder = AmazonS3Builder::new()
            .with_bucket_name(cfg.bucket.as_str())
            .with_region(cfg.region.as_str());
        if let Some(endpoint) = &cfg.endpoint {
            builder = builder
                .with_endpoint(endpoint.as_str())
                .with_virtual_hosted_style_request(false)
                .with_allow_http(endpoint.starts_with("http://"));
        }
        match (&cfg.access_key, &cfg.secret_key) {
            (Some(access_key), Some(secret_key)) => {
                builder = builder
                    .with_access_key_id(access_key.as_str())
                    .with_secret_access_key(secret_key.as_str());
            }
            (None, None) => {}
            _ => {
                return Err(StorageError::InvalidConfig(
                    "UMBRA_S3_ACCESS_KEY and UMBRA_S3_SECRET_KEY must be set together".into(),
                ));
            }
        }
        let store = builder.build()?;
        Ok(ObjectStorage::new(Arc::new(store)))
    }
}

/// Build the storage backend selected by `config` (`UMBRA_STORAGE`).
/// This is what the coordinator calls once at startup to fill
/// `AppState.storage`.
pub fn from_config(config: &Config) -> StorageResult<Arc<dyn Storage>> {
    match config.storage {
        StorageKind::Local => Ok(Arc::new(ObjectStorage::local(config.local_chunk_dir())?)),
        StorageKind::S3 => {
            let cfg = config.s3.as_ref().ok_or_else(|| {
                StorageError::InvalidConfig(
                    "UMBRA_STORAGE=s3 but S3 settings are missing".into(),
                )
            })?;
            Ok(Arc::new(ObjectStorage::s3(cfg)?))
        }
    }
}

impl Storage for ObjectStorage {
    fn put_chunk<'a>(&'a self, key: &'a str, data: Bytes) -> BoxFuture<'a, StorageResult<()>> {
        Box::pin(async move {
            let path = validate_key(key, false)?;
            self.store.put(&path, PutPayload::from(data)).await?;
            Ok(())
        })
    }

    fn get_chunk<'a>(&'a self, key: &'a str) -> BoxFuture<'a, StorageResult<Bytes>> {
        Box::pin(async move {
            let path = validate_key(key, false)?;
            let result = self.store.get(&path).await?;
            Ok(result.bytes().await?)
        })
    }

    fn delete_prefix<'a>(&'a self, prefix: &'a str) -> BoxFuture<'a, StorageResult<usize>> {
        Box::pin(async move {
            let path = validate_key(prefix, true)?;
            // Collect first, then delete: deleting while listing can
            // skip entries on some backends.
            let mut paths = Vec::new();
            let mut stream = self.store.list(Some(&path));
            while let Some(item) = stream.next().await {
                match item {
                    Ok(meta) => paths.push(meta.location),
                    // A prefix that was never written lists as empty on
                    // S3; treat an explicit NotFound the same way.
                    Err(StoreError::NotFound { .. }) => break,
                    Err(err) => return Err(err.into()),
                }
            }
            let mut deleted = 0usize;
            for path in paths {
                match self.store.delete(&path).await {
                    Ok(()) => deleted += 1,
                    // Already gone (concurrent delete): still success.
                    Err(StoreError::NotFound { .. }) => {}
                    Err(err) => return Err(err.into()),
                }
            }
            Ok(deleted)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_keys_are_deterministic_and_user_scoped() {
        assert_eq!(
            chunk_key("user-1", "node-1", 3),
            "users/user-1/nodes/node-1/chunks/00000003"
        );
        assert_eq!(node_prefix("user-1", "node-1"), "users/user-1/nodes/node-1/");
        assert!(chunk_key("user-1", "node-1", 0).starts_with(&node_prefix("user-1", "node-1")));
    }

    #[test]
    fn validate_key_rejects_traversal_and_junk() {
        for bad in [
            "",
            "/users/u/nodes/n/chunks/00000000",
            "users/../etc/passwd",
            "users//nodes",
            "users\\u\\nodes",
            "users/u/nodes/n/chunks/00000000/",
            "users/u name/nodes",
        ] {
            assert!(validate_key(bad, false).is_err(), "accepted {bad:?}");
        }
        assert!(validate_key("users/u/nodes/n/", true).is_ok());
        assert!(validate_key("users/u/nodes/n/chunks/00000000", false).is_ok());
    }

    #[tokio::test]
    async fn local_backend_round_trip_and_prefix_delete() {
        let root = std::env::temp_dir().join(format!("umbra-storage-test-{}", uuid::Uuid::new_v4()));
        let storage = ObjectStorage::local(&root).unwrap();
        let key0 = chunk_key("user-1", "node-1", 0);
        let key1 = chunk_key("user-1", "node-1", 1);
        let other = chunk_key("user-1", "node-2", 0);

        storage
            .put_chunk(&key0, Bytes::from_static(b"cipher-zero"))
            .await
            .unwrap();
        storage
            .put_chunk(&key1, Bytes::from_static(b"cipher-one"))
            .await
            .unwrap();
        storage
            .put_chunk(&other, Bytes::from_static(b"keep-me"))
            .await
            .unwrap();
        // Overwrite is idempotent (chunk re-upload).
        storage
            .put_chunk(&key0, Bytes::from_static(b"cipher-zero"))
            .await
            .unwrap();

        assert_eq!(
            storage.get_chunk(&key1).await.unwrap(),
            Bytes::from_static(b"cipher-one")
        );
        assert!(matches!(
            storage
                .get_chunk(&chunk_key("user-1", "node-1", 99))
                .await,
            Err(StorageError::NotFound(_))
        ));

        let deleted = storage
            .delete_prefix(&node_prefix("user-1", "node-1"))
            .await
            .unwrap();
        assert_eq!(deleted, 2);
        assert!(matches!(
            storage.get_chunk(&key0).await,
            Err(StorageError::NotFound(_))
        ));
        assert_eq!(
            storage.get_chunk(&other).await.unwrap(),
            Bytes::from_static(b"keep-me")
        );
        // Deleting an empty prefix is a no-op success.
        assert_eq!(
            storage
                .delete_prefix(&node_prefix("user-1", "node-1"))
                .await
                .unwrap(),
            0
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
