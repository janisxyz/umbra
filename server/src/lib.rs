//! Umbra server library.
//!
//! The binary (`main.rs`) is a thin entry point; routing, middleware and
//! all handlers live here so they can be exercised in tests without a
//! listening socket.

pub mod audit;
pub mod auth;
pub mod config;
pub mod db;
pub mod error;
pub mod files;
pub mod routes;
pub mod shares;
pub mod storage;
pub mod totp;

use std::sync::Arc;

use crate::auth::RateLimiter;
use crate::config::Config;
use crate::db::Db;

/// Shared application state, cloned cheaply into every handler.
#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Db>,
    pub config: Arc<Config>,
    pub storage: Arc<dyn storage::Storage>,
    /// Auth endpoints: 10/minute/IP (contract).
    pub auth_limiter: Arc<RateLimiter>,
    /// Public share endpoints: 60/minute/IP (contract).
    pub share_limiter: Arc<RateLimiter>,
    /// In-memory TOTP replay guard, keyed per user+secret in routes.
    /// Belt-and-braces alongside the persisted `users.totp_last_counter`
    /// (db schema v3), which is the restart-surviving record.
    pub totp_replay: Arc<totp::ReplayGuard>,
    /// SHA-384 integrity manifest for the web dist, computed once here
    /// at startup and served at `/.well-known/umbra-integrity.json`.
    /// `None` when no frontend build exists (the endpoint then 404s).
    /// Restart to refresh after a redeploy — hashed assets are immutable
    /// and `index.html` is `no-store`, so a restart is the deploy unit.
    pub integrity_manifest: Arc<Option<String>>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState").finish_non_exhaustive()
    }
}

impl AppState {
    pub fn new(db: Arc<Db>, config: Arc<Config>, storage: Arc<dyn storage::Storage>) -> Self {
        let integrity_manifest = Arc::new(routes::compute_integrity_manifest(&config));
        AppState {
            db,
            config,
            integrity_manifest,
            storage,
            auth_limiter: Arc::new(RateLimiter::auth()),
            share_limiter: Arc::new(RateLimiter::public_share()),
            totp_replay: Arc::new(totp::ReplayGuard::new()),
        }
    }
}
