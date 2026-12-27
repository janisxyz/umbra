//! Server configuration, read entirely from environment variables.
//!
//! | Variable               | Default              | Meaning                                   |
//! |------------------------|----------------------|-------------------------------------------|
//! | `UMBRA_BIND`           | `127.0.0.1:8080`     | Socket address to listen on               |
//! | `UMBRA_DATA_DIR`       | `./data`             | Local data dir (DB + local chunk store)   |
//! | `UMBRA_DB`             | `<data_dir>/umbra.db`| SQLite database path                      |
//! | `UMBRA_QUOTA_BYTES`    | `10737418240` (10GiB)| Default per-user storage quota            |
//! | `UMBRA_ALLOW_REGISTER` | `1`                  | `0` disables public registration          |
//! | `UMBRA_STORAGE`        | `local`              | `local` or `s3`                           |
//! | `UMBRA_S3_BUCKET`      | —                    | Required when `UMBRA_STORAGE=s3`          |
//! | `UMBRA_S3_REGION`      | —                    | Required when `UMBRA_STORAGE=s3`          |
//! | `UMBRA_S3_ENDPOINT`    | —                    | Optional S3-compatible endpoint URL       |
//! | `UMBRA_S3_ACCESS_KEY`  | —                    | Optional; pair with secret, else ambient  |
//! | `UMBRA_S3_SECRET_KEY`  | —                    | Optional; pair with access key            |
//! | `UMBRA_COOKIE_SECURE`  | `0`                  | `1` behind TLS (adds `Secure` to cookies) |
//! | `UMBRA_WEB_DIR`        | `web/dist`           | Built frontend assets to serve            |
//! | `UMBRA_ENV`            | `development`        | `production` enables fail-closed checks   |
//! | `UMBRA_BEHIND_TLS_PROXY`| `0`                 | `1` declares a TLS-terminating proxy      |
//!
//! ## Production mode (fail-closed)
//!
//! Production is selected with exactly one switch: `UMBRA_ENV=production`
//! (the only other accepted value is `development`; anything else is a
//! startup error, so a typo cannot silently run development settings).
//! There is no native TLS listener: production TLS is terminated by a
//! reverse proxy in front of this process. In production the server
//! **refuses to start** unless both are set:
//!
//! * `UMBRA_COOKIE_SECURE=1` — session/CSRF cookies carry `Secure`.
//! * `UMBRA_BEHIND_TLS_PROXY=1` — the operator declares that a proxy
//!   terminates TLS, strips/overwrites `X-Forwarded-Proto` (and
//!   `Forwarded`), and is the only route to this origin. Only under this
//!   declaration are forwarded-proto headers trusted at all, and only
//!   then are HSTS and CSP `upgrade-insecure-requests` emitted (both are
//!   meaningless-to-harmful over plaintext local HTTP). If the origin is
//!   directly reachable, anyone can spoof `X-Forwarded-Proto: https`, so
//!   bind loopback / firewall the origin port to the proxy.
//!
//! `UMBRA_BEHIND_TLS_PROXY=1` without `UMBRA_COOKIE_SECURE=1` is refused
//! in every mode: declaring TLS while issuing non-`Secure` session
//! cookies is always a misconfiguration.
//!
//! Boolean variables accept `1/0`, `true/false`, `yes/no`, `on/off`
//! (case-insensitive). Anything else is a startup error rather than a
//! silent guess — a typo in `UMBRA_COOKIE_SECURE` must not quietly
//! downgrade cookie security.

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{anyhow, Context};

/// Default per-user quota: 10 GiB.
pub const DEFAULT_QUOTA_BYTES: u64 = 10 * 1024 * 1024 * 1024;
/// Default bind address (loopback; put a TLS reverse proxy in front).
pub const DEFAULT_BIND: &str = "127.0.0.1:8080";

/// Where encrypted chunks live.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageKind {
    /// Local filesystem under `<data_dir>/chunks` (via `object_store` fs).
    Local,
    /// S3 or S3-compatible object storage (via `object_store` aws).
    S3,
}

/// S3 settings. Credentials are optional as a pair: when absent the AWS
/// provider chain (env/instance role) is used by `object_store`.
#[derive(Clone)]
pub struct S3Config {
    pub bucket: String,
    pub region: String,
    pub endpoint: Option<String>,
    pub access_key: Option<String>,
    pub secret_key: Option<String>,
}

impl fmt::Debug for S3Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Config")
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("endpoint", &self.endpoint)
            .field(
                "access_key",
                &self.access_key.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "secret_key",
                &self.secret_key.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Fully-resolved server configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// Address to bind, e.g. `127.0.0.1:8080`.
    pub bind: SocketAddr,
    /// Directory for local state (created on startup).
    pub data_dir: PathBuf,
    /// SQLite database file path.
    pub db_path: PathBuf,
    /// Quota assigned to newly registered users, in bytes of ciphertext.
    pub quota_bytes: u64,
    /// Whether `POST /api/auth/register` is open.
    pub allow_register: bool,
    /// Chunk storage backend selection.
    pub storage: StorageKind,
    /// Present iff `storage == StorageKind::S3`.
    pub s3: Option<S3Config>,
    /// Add the `Secure` attribute to session/CSRF cookies. Must be `true`
    /// whenever the server is reachable over TLS; `false` is only for
    /// localhost development and is warned about loudly at startup.
    pub cookie_secure: bool,
    /// `UMBRA_ENV=production`. Enables fail-closed startup validation,
    /// HSTS, CSP `upgrade-insecure-requests`, and plaintext refusal via
    /// the trusted forwarded-proto header. See module docs.
    pub production: bool,
    /// `UMBRA_BEHIND_TLS_PROXY=1`: a TLS-terminating reverse proxy is
    /// declared in front of this process and is the only route to it.
    /// This is the sole condition under which forwarded-proto headers
    /// are trusted; without it they are attacker-controlled and ignored.
    pub behind_tls_proxy: bool,
    /// Directory containing the built frontend (`web/dist` by default).
    /// May not exist in API-only deployments; the caller decides whether
    /// that is fatal. See [`Config::resolve_web_dir`].
    pub web_dir: PathBuf,
    /// True when `UMBRA_WEB_DIR` was set explicitly (no fallback search).
    pub web_dir_explicit: bool,
}

impl Config {
    /// Read configuration from the process environment.
    ///
    /// Fails fast with a descriptive error on any malformed value; there
    /// are no silent fallbacks for security-relevant settings.
    pub fn from_env() -> anyhow::Result<Self> {
        let bind_raw = env_or("UMBRA_BIND", DEFAULT_BIND);
        let bind: SocketAddr = bind_raw
            .parse()
            .with_context(|| format!("UMBRA_BIND={bind_raw:?} is not a socket address"))?;

        let data_dir = PathBuf::from(env_or("UMBRA_DATA_DIR", "./data"));
        let db_path = match std::env::var("UMBRA_DB") {
            Ok(v) if !v.trim().is_empty() => PathBuf::from(v),
            _ => data_dir.join("umbra.db"),
        };

        let quota_bytes = match std::env::var("UMBRA_QUOTA_BYTES") {
            Ok(v) if !v.trim().is_empty() => {
                let parsed: u64 = v
                    .trim()
                    .parse()
                    .with_context(|| format!("UMBRA_QUOTA_BYTES={v:?} is not a byte count"))?;
                if parsed == 0 {
                    return Err(anyhow!("UMBRA_QUOTA_BYTES must be greater than zero"));
                }
                parsed
            }
            _ => DEFAULT_QUOTA_BYTES,
        };

        let allow_register = parse_bool_env("UMBRA_ALLOW_REGISTER", true)?;
        let production = parse_environment_env()?;
        let behind_tls_proxy = parse_bool_env("UMBRA_BEHIND_TLS_PROXY", false)?;
        let cookie_secure = parse_bool_env("UMBRA_COOKIE_SECURE", false)?;
        if !cookie_secure && !production {
            tracing::warn!(
                "UMBRA_COOKIE_SECURE is not set: session cookies will NOT have the \
                 Secure attribute. This is only acceptable for localhost development; \
                 set UMBRA_COOKIE_SECURE=1 when serving behind TLS."
            );
        }

        let storage_raw = env_or("UMBRA_STORAGE", "local").to_ascii_lowercase();
        let (storage, s3) = match storage_raw.trim() {
            "local" => (StorageKind::Local, None),
            "s3" => {
                let bucket = required_env("UMBRA_S3_BUCKET")?;
                let region = required_env("UMBRA_S3_REGION")?;
                let endpoint = optional_env("UMBRA_S3_ENDPOINT");
                let access_key = optional_env("UMBRA_S3_ACCESS_KEY");
                let secret_key = optional_env("UMBRA_S3_SECRET_KEY");
                if access_key.is_some() != secret_key.is_some() {
                    return Err(anyhow!(
                        "UMBRA_S3_ACCESS_KEY and UMBRA_S3_SECRET_KEY must be set together \
                         (or neither, to use ambient AWS credentials)"
                    ));
                }
                (
                    StorageKind::S3,
                    Some(S3Config {
                        bucket,
                        region,
                        endpoint,
                        access_key,
                        secret_key,
                    }),
                )
            }
            other => {
                return Err(anyhow!(
                    "UMBRA_STORAGE={other:?} is not supported (expected \"local\" or \"s3\")"
                ))
            }
        };

        let (web_dir, web_dir_explicit) = match std::env::var("UMBRA_WEB_DIR") {
            Ok(v) if !v.trim().is_empty() => (PathBuf::from(v), true),
            _ => (PathBuf::from("web/dist"), false),
        };

        let config = Config {
            bind,
            data_dir,
            db_path,
            quota_bytes,
            allow_register,
            storage,
            s3,
            cookie_secure,
            production,
            behind_tls_proxy,
            web_dir,
            web_dir_explicit,
        };
        config.validate()?;
        Ok(config)
    }

    /// Fail-closed transport validation, run by [`Config::from_env`]
    /// (and again by `main` as a belt-and-braces check). Kept as a pure
    /// method so tests can exercise refusal without touching process env.
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.behind_tls_proxy && !self.cookie_secure {
            return Err(anyhow!(
                "UMBRA_BEHIND_TLS_PROXY=1 declares TLS termination but UMBRA_COOKIE_SECURE is not 1: refusing to issue non-Secure session cookies behind TLS"
            ));
        }
        if self.production {
            let mut missing = Vec::new();
            if !self.cookie_secure {
                missing.push("UMBRA_COOKIE_SECURE=1");
            }
            if !self.behind_tls_proxy {
                missing.push(
                    "UMBRA_BEHIND_TLS_PROXY=1 (a TLS-terminating reverse proxy must front this process; there is no native TLS listener)",
                );
            }
            if !missing.is_empty() {
                return Err(anyhow!(
                    "UMBRA_ENV=production refuses to start without: {}",
                    missing.join(" and ")
                ));
            }
        }
        Ok(())
    }

    /// True only when HSTS / `upgrade-insecure-requests` may be emitted:
    /// production with TLS explicitly declared via the proxy flag.
    /// Never inferred from `cookie_secure` alone or from request headers.
    pub fn tls_declared(&self) -> bool {
        self.production && self.behind_tls_proxy
    }

    /// Create the data directory (and the database file's parent
    /// directory, if different). Call once at startup before opening
    /// the database or the local chunk store.
    pub fn ensure_dirs(&self) -> anyhow::Result<()> {
        std::fs::create_dir_all(&self.data_dir)
            .with_context(|| format!("creating data dir {}", self.data_dir.display()))?;
        if let Some(parent) = self.db_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("creating db dir {}", parent.display()))?;
            }
        }
        Ok(())
    }

    /// Directory for locally stored chunks: `<data_dir>/chunks`.
    pub fn local_chunk_dir(&self) -> PathBuf {
        self.data_dir.join("chunks")
    }

    /// Resolve the frontend directory to serve.
    ///
    /// An explicit `UMBRA_WEB_DIR` is used as-is. Otherwise `web/dist`
    /// relative to the current working directory wins, falling back to
    /// `web/dist` next to the executable (the single-binary deployment
    /// layout). Returns `None` when no candidate exists, so the caller
    /// can run API-only with a warning instead of failing.
    pub fn resolve_web_dir(&self) -> Option<PathBuf> {
        if self.web_dir_explicit {
            return self.web_dir.is_dir().then(|| self.web_dir.clone());
        }
        if self.web_dir.is_dir() {
            return Some(self.web_dir.clone());
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let candidate = dir.join("web/dist");
                if candidate.is_dir() {
                    return Some(candidate);
                }
            }
        }
        None
    }
}

fn env_or(name: &str, default: &str) -> String {
    match std::env::var(name) {
        Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => default.to_string(),
    }
}

fn optional_env(name: &str) -> Option<String> {
    match std::env::var(name) {
        Ok(v) if !v.trim().is_empty() => Some(v.trim().to_string()),
        _ => None,
    }
}

fn required_env(name: &str) -> anyhow::Result<String> {
    optional_env(name).ok_or_else(|| anyhow!("{name} must be set when UMBRA_STORAGE=s3"))
}

/// `UMBRA_ENV`: `production` or `development` (default). Unknown values
/// are a startup error rather than a silent development fallback.
fn parse_environment_env() -> anyhow::Result<bool> {
    match std::env::var("UMBRA_ENV") {
        Ok(v) => parse_environment(&v).ok_or_else(|| {
            anyhow!("UMBRA_ENV={v:?} is not supported (expected \"production\" or \"development\")")
        }),
        Err(_) => Ok(false),
    }
}

fn parse_environment(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "development" => Some(false),
        "production" => Some(true),
        _ => None,
    }
}

fn parse_bool_env(name: &str, default: bool) -> anyhow::Result<bool> {
    match std::env::var(name) {
        Ok(v) => parse_bool(&v).ok_or_else(|| {
            anyhow!("{name}={v:?} is not a boolean (expected 1/0, true/false, yes/no, on/off)")
        }),
        Err(_) => Ok(default),
    }
}

fn parse_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bool_accepts_documented_forms() {
        for v in ["1", "true", "TRUE", " yes ", "on"] {
            assert_eq!(parse_bool(v), Some(true), "{v}");
        }
        for v in ["0", "false", "False", "no", "off"] {
            assert_eq!(parse_bool(v), Some(false), "{v}");
        }
        for v in ["", "2", "enabled", "y"] {
            assert_eq!(parse_bool(v), None, "{v}");
        }
    }

    #[test]
    fn environment_parsing_is_strict() {
        assert_eq!(parse_environment("production"), Some(true));
        assert_eq!(parse_environment(" Production "), Some(true));
        assert_eq!(parse_environment("development"), Some(false));
        assert_eq!(parse_environment(""), Some(false));
        // Typos/abbreviations must not silently select development.
        for v in ["prod", "prodcution", "staging", "1"] {
            assert_eq!(parse_environment(v), None, "{v}");
        }
    }

    fn bare_config(production: bool, cookie_secure: bool, behind_tls_proxy: bool) -> Config {
        Config {
            bind: "127.0.0.1:8080".parse().unwrap(),
            data_dir: PathBuf::from("./data"),
            db_path: PathBuf::from("./data/umbra.db"),
            quota_bytes: DEFAULT_QUOTA_BYTES,
            allow_register: true,
            storage: StorageKind::Local,
            s3: None,
            cookie_secure,
            production,
            behind_tls_proxy,
            web_dir: PathBuf::from("web/dist"),
            web_dir_explicit: false,
        }
    }

    #[test]
    fn production_validation_fails_closed() {
        // Development defaults are fine; production requires both flags.
        assert!(bare_config(false, false, false).validate().is_ok());
        assert!(bare_config(true, true, true).validate().is_ok());
        for (cookie, proxy) in [(false, false), (true, false), (false, true)] {
            let err = bare_config(true, cookie, proxy).validate().unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("production") || msg.contains("UMBRA_COOKIE_SECURE"),
                "{msg}"
            );
        }
        // TLS declared without Secure cookies is refused in any mode.
        assert!(bare_config(false, false, true).validate().is_err());
        // HSTS gating: only production + declared TLS.
        assert!(bare_config(true, true, true).tls_declared());
        assert!(!bare_config(false, true, true).tls_declared());
        assert!(!bare_config(true, true, false).tls_declared());
    }

    #[test]
    fn s3_debug_redacts_credentials() {
        let cfg = S3Config {
            bucket: "b".into(),
            region: "r".into(),
            endpoint: None,
            access_key: Some("AKIA-EXAMPLE".into()),
            secret_key: Some("super-secret".into()),
        };
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("AKIA-EXAMPLE"));
        assert!(!rendered.contains("super-secret"));
        assert!(rendered.contains("<redacted>"));
    }
}
