//! Umbra server binary: configuration, database, storage, HTTP listener.
//!
//! All routing/handlers live in the library (`umbra_server::routes`) so
//! they are testable without a socket. This entry point only wires the
//! process together and shuts down gracefully on Ctrl-C / SIGTERM.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;
use umbra_server::config::Config;
use umbra_server::db::Db;
use umbra_server::{routes, storage, AppState};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let config = Config::from_env().context("reading configuration")?;
    // Fail closed: production without Secure cookies + a declared
    // TLS-terminating proxy never reaches the listener (also enforced
    // inside `from_env`; repeated here so the refusal is unmissable).
    config.validate().context("transport configuration")?;
    config.ensure_dirs().context("creating data directories")?;
    if config.production {
        tracing::info!(
            "production mode: TLS terminated by declared reverse proxy (UMBRA_BEHIND_TLS_PROXY=1), Secure cookies on, HSTS enabled"
        );
        if !config.bind.ip().is_loopback() {
            tracing::warn!(
                bind = %config.bind,
                "production origin binds a non-loopback address: ensure the port is firewalled so only the TLS proxy can reach it, otherwise X-Forwarded-Proto can be spoofed directly"
            );
        }
    }
    if !config.cookie_secure && !config.bind.ip().is_loopback() {
        tracing::warn!(
            bind = %config.bind,
            "UMBRA_COOKIE_SECURE is off while binding a non-loopback address: \
             session cookies can travel over plaintext HTTP. Set \
             UMBRA_COOKIE_SECURE=1 behind TLS."
        );
    }
    if config.allow_register {
        tracing::info!(
            "registration is open (UMBRA_ALLOW_REGISTER); set it to 0 to close sign-ups"
        );
    }

    let db = Db::open(&config.db_path)
        .with_context(|| format!("opening database {}", config.db_path.display()))?;
    let storage = storage::from_config(&config).context("initializing chunk storage")?;
    let bind = config.bind;
    let state = AppState::new(Arc::new(db), Arc::new(config), storage);
    let app = routes::router(state);

    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .with_context(|| format!("binding {bind}"))?;
    tracing::info!(%bind, version = env!("CARGO_PKG_VERSION"), "umbra-server listening");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .context("serving HTTP")?;
    tracing::info!("umbra-server stopped");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %err, "failed to listen for Ctrl-C");
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(err) => tracing::warn!(error = %err, "failed to listen for SIGTERM"),
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received; draining connections");
}
