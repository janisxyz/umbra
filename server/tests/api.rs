//! Integration tests for the Umbra server.
//!
//! The router lives in the library (`umbra_server::routes::router`), so
//! these tests spin the real Axum app on an ephemeral loopback socket
//! with an in-memory database and a temp-dir chunk store, then drive it
//! over HTTP with a minimal hand-rolled client (no extra dev-dependencies:
//! `tower`'s `oneshot` is not a direct dependency, and a real socket also
//! exercises `ConnectInfo`-based rate limiting exactly as production).
//!
//! Crypto values (salts, verifiers, metadata ciphertext, wrapped keys)
//! are opaque base64 of the correct decoded lengths: the server must
//! never need real key material, and these tests prove it doesn't.
//! Real client crypto is covered by `web/src/crypto.test.ts` and
//! end-to-end by `scripts/e2e.mjs`.
//!
//! Limitation: S3 storage is not exercised (no object-store mock in the
//! dependency tree); local storage is tested directly and via HTTP.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha384};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use umbra_server::config::{Config, S3Config, StorageKind};
use umbra_server::db::{self, Db};
use umbra_server::error::ApiError;
use umbra_server::storage::{chunk_key, node_prefix, ObjectStorage, Storage, StorageError};
use umbra_server::{audit, auth, routes, totp, AppState};

// ---------------------------------------------------------------------------
// Test harness
// ---------------------------------------------------------------------------

static SEED: AtomicU64 = AtomicU64::new(1);

/// Deterministic base64 of `len` bytes filled with a fresh seed byte, so
/// every salt/verifier/ciphertext in a test is distinct.
fn b64_bytes(len: usize) -> String {
    let seed = SEED.fetch_add(1, Ordering::Relaxed) as u8;
    B64.encode(vec![seed; len])
}

fn meta_iv() -> String {
    b64_bytes(12)
}
fn meta_ct() -> String {
    b64_bytes(64)
}
fn wrapped_key() -> String {
    b64_bytes(40) // AES-KW of a 256-bit file key
}

struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|_| {
            panic!(
                "expected JSON body, got status {} body {:?}",
                self.status,
                String::from_utf8_lossy(&self.body)
            )
        })
    }
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn set_cookies(&self) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, v)| v.as_str())
            .collect()
    }
    fn error_code(&self) -> String {
        self.json()["error"].as_str().unwrap_or_default().to_string()
    }
    fn assert_status(&self, expected: u16) -> &Self {
        assert_eq!(
            self.status,
            expected,
            "expected HTTP {expected}, got {} body {}",
            self.status,
            String::from_utf8_lossy(&self.body)
        );
        self
    }
}

enum ReqBody {
    Json(Value),
    Raw(Vec<u8>),
    Text(String),
}

#[derive(Clone, Copy, PartialEq)]
enum Csrf {
    Auto,
    Omit,
    Wrong,
}

struct Opts {
    cookies: bool,
    csrf: Csrf,
    cookie_header: Option<String>,
    extra_headers: Vec<(&'static str, &'static str)>,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            cookies: true,
            csrf: Csrf::Auto,
            cookie_header: None,
            extra_headers: Vec::new(),
        }
    }
}

/// One browser-like client: its own cookie jar against a shared server.
struct Client {
    addr: SocketAddr,
    cookies: HashMap<String, String>,
}

impl Client {
    fn new(addr: SocketAddr) -> Self {
        Client {
            addr,
            cookies: HashMap::new(),
        }
    }

    async fn raw_req(
        &mut self,
        method: &str,
        path: &str,
        body: Option<ReqBody>,
        opts: Opts,
    ) -> Resp {
        let (content_type, payload): (Option<&str>, Vec<u8>) = match &body {
            Some(ReqBody::Json(value)) => (
                Some("application/json"),
                serde_json::to_vec(value).unwrap(),
            ),
            Some(ReqBody::Raw(bytes)) => (Some("application/octet-stream"), bytes.clone()),
            Some(ReqBody::Text(text)) => (Some("application/json"), text.clone().into_bytes()),
            None => (None, Vec::new()),
        };

        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            self.addr
        );
        if let Some(ct) = content_type {
            request.push_str(&format!("Content-Type: {ct}\r\n"));
        }
        request.push_str(&format!("Content-Length: {}\r\n", payload.len()));
        let cookie_header = opts.cookie_header.clone().or_else(|| {
            if opts.cookies && !self.cookies.is_empty() {
                Some(
                    self.cookies
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join("; "),
                )
            } else {
                None
            }
        });
        if let Some(cookie) = &cookie_header {
            request.push_str(&format!("Cookie: {cookie}\r\n"));
        }
        for (name, value) in &opts.extra_headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        if matches!(method, "POST" | "PUT" | "PATCH" | "DELETE") {
            match opts.csrf {
                Csrf::Auto => {
                    if let Some(token) = self.cookies.get(auth::CSRF_COOKIE) {
                        request.push_str(&format!("{}: {token}\r\n", auth::CSRF_HEADER));
                    }
                }
                Csrf::Wrong => {
                    request.push_str(&format!("{}: wrong-token\r\n", auth::CSRF_HEADER));
                }
                Csrf::Omit => {}
            }
        }
        request.push_str("\r\n");

        let mut wire = request.into_bytes();
        wire.extend_from_slice(&payload);
        let resp = raw_http(self.addr, &wire).await;

        for cookie in resp.set_cookies() {
            let pair = cookie.split(';').next().unwrap_or_default();
            if let Some((name, value)) = pair.split_once('=') {
                if value.is_empty() {
                    self.cookies.remove(name.trim());
                } else {
                    self.cookies
                        .insert(name.trim().to_string(), value.trim().to_string());
                }
            }
        }
        resp
    }

    async fn get(&mut self, path: &str) -> Resp {
        self.raw_req("GET", path, None, Opts::default()).await
    }
    async fn get_with_headers(
        &mut self,
        path: &str,
        extra_headers: Vec<(&'static str, &'static str)>,
    ) -> Resp {
        self.raw_req(
            "GET",
            path,
            None,
            Opts {
                extra_headers,
                ..Opts::default()
            },
        )
        .await
    }
    async fn post_json(&mut self, path: &str, body: Value) -> Resp {
        self.raw_req("POST", path, Some(ReqBody::Json(body)), Opts::default())
            .await
    }
    async fn put_json(&mut self, path: &str, body: Value) -> Resp {
        self.raw_req("PUT", path, Some(ReqBody::Json(body)), Opts::default())
            .await
    }
    async fn put_raw(&mut self, path: &str, body: Vec<u8>) -> Resp {
        self.raw_req("PUT", path, Some(ReqBody::Raw(body)), Opts::default())
            .await
    }
    async fn delete(&mut self, path: &str) -> Resp {
        self.raw_req("DELETE", path, None, Opts::default()).await
    }
    async fn delete_json(&mut self, path: &str, body: Value) -> Resp {
        self.raw_req(
            "DELETE",
            path,
            Some(ReqBody::Json(body)),
            Opts::default(),
        )
        .await
    }
    /// Request with no cookies at all (unauthenticated / public probes).
    async fn anon(&mut self, method: &str, path: &str, body: Option<Value>) -> Resp {
        self.raw_req(
            method,
            path,
            body.map(ReqBody::Json),
            Opts {
                cookies: false,
                csrf: Csrf::Omit,
                cookie_header: None,
                extra_headers: Vec::new(),
            },
        )
        .await
    }
}

async fn raw_http(addr: SocketAddr, wire: &[u8]) -> Resp {
    let mut stream = TcpStream::connect(addr).await.expect("connect test server");
    stream.write_all(wire).await.expect("write request");
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), stream.read_to_end(&mut raw))
        .await
        .expect("response within 30s")
        .expect("read response");

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("response has header terminator");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .expect("status line");
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    let mut body = raw[split + 4..].to_vec();
    if headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    }) {
        body = decode_chunked(&body);
    }
    Resp {
        status,
        headers,
        body,
    }
}

fn decode_chunked(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = data;
    loop {
        let line_end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .expect("chunk size line");
        let size = usize::from_str_radix(
            String::from_utf8_lossy(&rest[..line_end]).trim(),
            16,
        )
        .expect("chunk size hex");
        rest = &rest[line_end + 2..];
        if size == 0 {
            break;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..]; // chunk + CRLF
    }
    out
}

/// A running app instance with fresh DB, storage, and rate limiters.
struct TestApp {
    addr: SocketAddr,
    db: Arc<Db>,
    dir: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

impl TestApp {
    async fn start() -> Self {
        Self::with_options(10 * 1024 * 1024 * 1024, true).await
    }

    async fn with_options(quota_bytes: u64, allow_register: bool) -> Self {
        Self::start_inner(quota_bytes, allow_register, |_, _| {}).await
    }

    /// Start with a mutated config (production flags, a real web dir…).
    /// The closure runs before `AppState::new`, so startup-computed
    /// state (the integrity manifest) sees the mutated config.
    async fn with_config(mutate: impl FnOnce(&mut Config, &PathBuf)) -> Self {
        Self::start_inner(10 * 1024 * 1024 * 1024, true, mutate).await
    }

    async fn start_inner(
        quota_bytes: u64,
        allow_register: bool,
        mutate: impl FnOnce(&mut Config, &PathBuf),
    ) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "umbra-api-test-{}-{}",
            std::process::id(),
            db::new_id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.clone(),
            db_path: dir.join("umbra.db"),
            quota_bytes,
            allow_register,
            storage: StorageKind::Local,
            s3: None,
            cookie_secure: false,
            production: false,
            behind_tls_proxy: false,
            web_dir: dir.join("no-such-web-dir"),
            web_dir_explicit: true,
        };
        mutate(&mut config, &dir);
        let db = Arc::new(Db::open_in_memory().unwrap());
        let storage = ObjectStorage::local(dir.join("chunks")).unwrap();
        let state = AppState::new(db.clone(), Arc::new(config), Arc::new(storage));
        let app = routes::router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        TestApp {
            addr,
            db,
            dir,
            task,
        }
    }

    fn client(&self) -> Client {
        Client::new(self.addr)
    }
}

impl Drop for TestApp {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Credentials as the client would derive them (opaque to the server).
#[derive(Clone)]
struct Account {
    username: String,
    auth_salt: String,
    master_salt: String,
    verifier: String,
}

impl Account {
    fn new(username: &str) -> Self {
        Account {
            username: username.to_string(),
            auth_salt: b64_bytes(16),
            master_salt: b64_bytes(16),
            verifier: b64_bytes(32),
        }
    }
    fn register_body(&self) -> Value {
        json!({
            "username": self.username,
            "authSalt": self.auth_salt,
            "masterSalt": self.master_salt,
            "verifier": self.verifier,
        })
    }
    fn login_body(&self) -> Value {
        json!({ "username": self.username, "verifier": self.verifier })
    }
}

async fn register(client: &mut Client, account: &Account) -> Resp {
    let resp = client
        .post_json("/api/auth/register", account.register_body())
        .await;
    resp.assert_status(201);
    resp
}

/// Upload `chunks` as a new file node and complete it; returns node JSON.
async fn upload_file(client: &mut Client, node_id: &str, chunks: &[Vec<u8>]) -> Value {
    let cipher_bytes: usize = chunks.iter().map(|c| c.len()).sum();
    let created = client
        .post_json(
            "/api/uploads",
            json!({
                "nodeId": node_id,
                "totalChunks": chunks.len(),
                "cipherBytes": cipher_bytes,
            }),
        )
        .await;
    created.assert_status(201);
    let upload_id = created.json()["uploadId"].as_str().unwrap().to_string();
    for (idx, chunk) in chunks.iter().enumerate() {
        client
            .put_raw(
                &format!("/api/uploads/{upload_id}/chunks/{idx}"),
                chunk.clone(),
            )
            .await
            .assert_status(200);
    }
    let complete = client
        .post_json(
            &format!("/api/uploads/{upload_id}/complete"),
            json!({
                "metaIv": meta_iv(),
                "metaCt": meta_ct(),
                "wrappedKey": wrapped_key(),
            }),
        )
        .await;
    complete.assert_status(201);
    complete.json()
}

async fn create_folder(client: &mut Client, folder_id: &str) -> Resp {
    client
        .post_json(
            "/api/nodes/folder",
            json!({ "id": folder_id, "metaIv": meta_iv(), "metaCt": meta_ct() }),
        )
        .await
}

// ---------------------------------------------------------------------------
// HTTP integration tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn health_security_headers_and_unknown_api_paths() {
    let app = TestApp::start().await;
    let mut client = app.client();

    let health = client.get("/api/health").await;
    health.assert_status(200);
    let body = health.json();
    assert_eq!(body["ok"], json!(true));
    assert!(body["version"].as_str().is_some_and(|v| !v.is_empty()));

    let csp = health.header("content-security-policy").unwrap_or_default();
    assert!(csp.contains("default-src 'self'"), "CSP: {csp}");
    assert!(csp.contains("frame-ancestors 'none'"), "CSP: {csp}");
    assert_eq!(health.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(health.header("referrer-policy"), Some("no-referrer"));
    assert_eq!(health.header("cache-control"), Some("no-store"));
    // Health seeds the CSRF cookie so the SPA can mutate immediately.
    assert!(
        health
            .set_cookies()
            .iter()
            .any(|c| c.starts_with("umbra_csrf=")),
        "health must seed umbra_csrf: {:?}",
        health.set_cookies()
    );

    // Unknown API paths are JSON 404s in the contract shape, never HTML.
    let missing = client.get("/api/definitely-not-a-route").await;
    missing.assert_status(404);
    assert_eq!(missing.error_code(), "not_found");
    assert!(missing.json()["message"].as_str().is_some());

    // Malformed JSON on an ApiJson route speaks the contract shape too.
    let malformed = client
        .raw_req(
            "POST",
            "/api/auth/register",
            Some(ReqBody::Text("{not json".to_string())),
            Opts::default(),
        )
        .await;
    malformed.assert_status(400);
    assert_eq!(malformed.error_code(), "bad_request");
}


/// The full security-header set must be present on every response kind.
/// `production` additionally requires preload-ready HSTS and CSP
/// `upgrade-insecure-requests`; outside it both must be absent.
fn assert_security_headers(resp: &Resp, production: bool) {
    let csp = resp.header("content-security-policy").unwrap_or_default();
    for directive in [
        "default-src 'self'",
        "script-src 'self'",
        "script-src-attr 'none'",
        "style-src 'self'",
        "style-src-attr 'unsafe-inline'",
        "img-src 'self' data: blob:",
        "connect-src 'self'",
        "font-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "frame-ancestors 'none'",
        "form-action 'self'",
        "worker-src 'none'",
        "manifest-src 'self'",
    ] {
        assert!(csp.contains(directive), "CSP missing {directive}: {csp}");
    }
    // The blanket inline-style allowance is gone; only attributes remain.
    assert!(!csp.contains("style-src 'self' 'unsafe-inline'"), "CSP: {csp}");
    assert_eq!(resp.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(resp.header("referrer-policy"), Some("no-referrer"));
    assert_eq!(resp.header("x-frame-options"), Some("DENY"));
    assert_eq!(
        resp.header("cross-origin-opener-policy"),
        Some("same-origin")
    );
    assert_eq!(
        resp.header("cross-origin-embedder-policy"),
        Some("require-corp")
    );
    assert_eq!(
        resp.header("cross-origin-resource-policy"),
        Some("same-origin")
    );
    assert_eq!(
        resp.header("x-permitted-cross-domain-policies"),
        Some("none")
    );
    let permissions = resp.header("permissions-policy").unwrap_or_default();
    for feature in ["camera=()", "microphone=()", "geolocation=()", "payment=()", "usb=()"] {
        assert!(permissions.contains(feature), "Permissions-Policy: {permissions}");
    }
    if production {
        assert_eq!(
            resp.header("strict-transport-security"),
            Some("max-age=63072000; includeSubDomains; preload")
        );
        assert!(csp.contains("upgrade-insecure-requests"), "CSP: {csp}");
    } else {
        assert_eq!(resp.header("strict-transport-security"), None);
        assert!(!csp.contains("upgrade-insecure-requests"), "CSP: {csp}");
    }
}

#[tokio::test]
async fn security_headers_cache_and_integrity_on_all_response_kinds() {
    let index_html = "<!doctype html><html><body>umbra</body></html>";
    let asset_js = "console.log('umbra');";
    let app = TestApp::with_config(|config, dir| {
        let web = dir.join("web-dist");
        std::fs::create_dir_all(web.join("assets")).unwrap();
        std::fs::write(web.join("index.html"), index_html).unwrap();
        std::fs::write(web.join("assets/app-abc123.js"), asset_js).unwrap();
        std::fs::write(web.join("theme-init.js"), "void 0;").unwrap();
        config.web_dir = web;
    })
    .await;
    let mut client = app.client();

    // API success + API error.
    let health = client.get("/api/health").await;
    health.assert_status(200);
    assert_security_headers(&health, false);
    assert_eq!(health.header("cache-control"), Some("no-store"));
    let missing = client.get("/api/definitely-not-a-route").await;
    missing.assert_status(404);
    assert_security_headers(&missing, false);
    assert_eq!(missing.header("cache-control"), Some("no-store"));

    // SPA shell and a share-page client route: HTML is never stored, so
    // a redeploy's SRI hashes are picked up immediately.
    for path in ["/", "/index.html", "/s/some-share-token"] {
        let page = client.get(path).await;
        page.assert_status(200);
        assert_security_headers(&page, false);
        assert_eq!(page.header("cache-control"), Some("no-store"), "{path}");
        assert_eq!(page.body, index_html.as_bytes(), "{path}");
    }

    // Hashed asset immutable; unhashed static revalidates; missing
    // asset is an error and therefore no-store, still with headers.
    let asset = client.get("/assets/app-abc123.js").await;
    asset.assert_status(200);
    assert_security_headers(&asset, false);
    assert_eq!(
        asset.header("cache-control"),
        Some("public, max-age=31536000, immutable")
    );
    let theme = client.get("/theme-init.js").await;
    theme.assert_status(200);
    assert_eq!(theme.header("cache-control"), Some("no-cache"));
    let gone = client.get("/assets/nope-000.js").await;
    gone.assert_status(404);
    assert_security_headers(&gone, false);
    assert_eq!(gone.header("cache-control"), Some("no-store"));

    // Integrity manifest: shape, exact SHA-384 of the served bytes.
    let manifest = client.get("/.well-known/umbra-integrity.json").await;
    manifest.assert_status(200);
    assert_security_headers(&manifest, false);
    assert_eq!(manifest.header("cache-control"), Some("no-store"));
    let body = manifest.json();
    assert_eq!(body["version"], json!(1));
    assert_eq!(body["algorithm"], json!("sha384"));
    let files = body["files"].as_object().expect("files object");
    assert_eq!(files.len(), 3, "{body}");
    for (path, contents) in [
        ("/index.html", index_html),
        ("/assets/app-abc123.js", asset_js),
    ] {
        let expected = format!("sha384-{}", B64.encode(Sha384::digest(contents)));
        assert_eq!(files[path], json!(expected), "{path}");
    }

    // No frontend build: honest 404, still fully headered.
    let bare = TestApp::start().await;
    let mut bare_client = bare.client();
    let absent = bare_client.get("/.well-known/umbra-integrity.json").await;
    absent.assert_status(404);
    assert_eq!(absent.error_code(), "not_found");
    assert_security_headers(&absent, false);
    assert_eq!(absent.header("cache-control"), Some("no-store"));
}

#[tokio::test]
async fn production_hsts_and_plaintext_refusal() {
    let app = TestApp::with_config(|config, _| {
        config.production = true;
        config.behind_tls_proxy = true;
        config.cookie_secure = true;
    })
    .await;
    let mut client = app.client();

    // Declared TLS + https from the trusted proxy: HSTS preload-ready,
    // CSP upgrade, Secure cookies.
    let ok = client
        .get_with_headers("/api/health", vec![("X-Forwarded-Proto", "https")])
        .await;
    ok.assert_status(200);
    assert_security_headers(&ok, true);
    assert!(
        ok.set_cookies().iter().any(|c| c.contains("; Secure")),
        "prod cookies must be Secure: {:?}",
        ok.set_cookies()
    );

    // Plaintext reported by the trusted proxy is refused (426), with
    // the full header set, via either forwarded header form.
    for headers in [
        vec![("X-Forwarded-Proto", "http")],
        vec![("X-Forwarded-Proto", "http, https")],
        vec![("Forwarded", "for=192.0.2.1;proto=http")],
    ] {
        let refused = client.get_with_headers("/api/health", headers).await;
        refused.assert_status(426);
        assert_eq!(refused.error_code(), "https_required");
        assert_security_headers(&refused, true);
        assert_eq!(refused.header("cache-control"), Some("no-store"));
    }

    // Absent header: allowed (direct health checks); the proxy is
    // responsible for always setting/overwriting it.
    let direct = client.get("/api/health").await;
    direct.assert_status(200);
    assert_security_headers(&direct, true);

    // Without the proxy declaration the same header is spoofable and
    // must be ignored entirely — no refusal, no HSTS.
    let dev = TestApp::start().await;
    let mut dev_client = dev.client();
    let spoofed = dev_client
        .get_with_headers("/api/health", vec![("X-Forwarded-Proto", "http")])
        .await;
    spoofed.assert_status(200);
    assert_security_headers(&spoofed, false);
}

#[tokio::test]
async fn logout_clears_site_data_cache() {
    let app = TestApp::start().await;
    let mut client = app.client();
    let account = Account::new("logout-headers");
    register(&mut client, &account).await;
    let logout = client.post_json("/api/auth/logout", json!({})).await;
    logout.assert_status(204);
    assert_eq!(logout.header("clear-site-data"), Some("\"cache\""));
    assert_security_headers(&logout, false);
    assert_eq!(logout.header("cache-control"), Some("no-store"));
}

#[test]
fn production_config_refusal() {
    let base = Config {
        bind: "127.0.0.1:8080".parse().unwrap(),
        data_dir: PathBuf::from("./data"),
        db_path: PathBuf::from("./data/umbra.db"),
        quota_bytes: umbra_server::config::DEFAULT_QUOTA_BYTES,
        allow_register: true,
        storage: StorageKind::Local,
        s3: None,
        cookie_secure: false,
        production: true,
        behind_tls_proxy: false,
        web_dir: PathBuf::from("web/dist"),
        web_dir_explicit: false,
    };
    // Neither flag: error names both requirements.
    let err = base.validate().unwrap_err().to_string();
    assert!(err.contains("UMBRA_COOKIE_SECURE=1"), "{err}");
    assert!(err.contains("UMBRA_BEHIND_TLS_PROXY=1"), "{err}");
    // Only one flag is still a refusal.
    let mut only_cookie = base.clone();
    only_cookie.cookie_secure = true;
    assert!(only_cookie.validate().is_err());
    let mut only_proxy = base.clone();
    only_proxy.behind_tls_proxy = true;
    assert!(only_proxy.validate().is_err());
    // Both flags: starts. Development defaults: starts.
    let mut prod = base.clone();
    prod.cookie_secure = true;
    prod.behind_tls_proxy = true;
    assert!(prod.validate().is_ok());
    assert!(prod.tls_declared());
    let mut dev = base;
    dev.production = false;
    assert!(dev.validate().is_ok());
    assert!(!dev.tls_declared());
}

#[tokio::test]
async fn register_login_logout_flow() {
    let app = TestApp::start().await;
    let mut client = app.client();
    let account = Account::new("alice");

    let resp = register(&mut client, &account).await;
    let user = &resp.json()["user"];
    assert_eq!(user["username"], json!("alice"));
    assert_eq!(user["usedBytes"], json!(0));
    assert_eq!(user["totpEnabled"], json!(false));
    assert!(user["quotaBytes"].as_i64().unwrap() > 0);
    assert!(user["createdAt"].as_str().unwrap().ends_with('Z'));

    let cookies = resp.set_cookies();
    let session_cookie = cookies
        .iter()
        .find(|c| c.starts_with("umbra_session="))
        .expect("session cookie");
    assert!(session_cookie.contains("HttpOnly"), "{session_cookie}");
    assert!(session_cookie.contains("SameSite=Lax"), "{session_cookie}");
    let csrf_cookie = cookies
        .iter()
        .find(|c| c.starts_with("umbra_csrf="))
        .expect("csrf cookie");
    assert!(!csrf_cookie.contains("HttpOnly"), "{csrf_cookie}");
    let session_token = client.cookies[auth::SESSION_COOKIE].clone();

    client.get("/api/me").await.assert_status(200);

    // Duplicate username (any casing) conflicts.
    let mut other = app.client();
    let dup = other
        .post_json(
            "/api/auth/register",
            Account::new("ALICE").register_body(),
        )
        .await;
    dup.assert_status(409);
    assert_eq!(dup.error_code(), "conflict");

    // Equal auth/master salts are rejected (verifier must never be able
    // to coincide with master-key material).
    let mut equal_salts = Account::new("bob");
    equal_salts.master_salt = equal_salts.auth_salt.clone();
    other
        .post_json("/api/auth/register", equal_salts.register_body())
        .await
        .assert_status(400);

    // Username and verifier shape validation.
    for bad_name in ["ab", "has space", "slash/name", &"x".repeat(33)] {
        other
            .post_json(
                "/api/auth/register",
                Account::new(bad_name).register_body(),
            )
            .await
            .assert_status(400);
    }
    let mut short_verifier = Account::new("carol");
    short_verifier.verifier = b64_bytes(16);
    other
        .post_json("/api/auth/register", short_verifier.register_body())
        .await
        .assert_status(400);

    // login/start: real salts for a real user (case-insensitive),
    // deterministic fake salts of identical shape for unknown users.
    let start = other
        .anon(
            "POST",
            "/api/auth/login/start",
            Some(json!({ "username": "Alice" })),
        )
        .await;
    start.assert_status(200);
    assert_eq!(start.json()["authSalt"], json!(account.auth_salt));
    assert_eq!(start.json()["masterSalt"], json!(account.master_salt));

    let fake1 = other
        .anon(
            "POST",
            "/api/auth/login/start",
            Some(json!({ "username": "no-such-user" })),
        )
        .await;
    let fake2 = other
        .anon(
            "POST",
            "/api/auth/login/start",
            Some(json!({ "username": "NO-SUCH-USER" })),
        )
        .await;
    fake1.assert_status(200);
    assert_eq!(fake1.json(), fake2.json(), "fake salts must be deterministic");
    assert_ne!(fake1.json()["authSalt"], fake1.json()["masterSalt"]);
    assert_eq!(
        B64.decode(fake1.json()["authSalt"].as_str().unwrap())
            .unwrap()
            .len(),
        16
    );

    // Wrong verifier and unknown user are the same 401.
    let mut wrong = account.clone();
    wrong.verifier = b64_bytes(32);
    let wrong_login = other
        .anon("POST", "/api/auth/login", Some(wrong.login_body()))
        .await;
    wrong_login.assert_status(401);
    assert_eq!(wrong_login.error_code(), "unauthorized");
    let unknown_login = other
        .anon(
            "POST",
            "/api/auth/login",
            Some(Account::new("ghost").login_body()),
        )
        .await;
    unknown_login.assert_status(401);
    assert_eq!(unknown_login.error_code(), wrong_login.error_code());

    // Correct login issues a fresh session.
    let login = other.post_json("/api/auth/login", account.login_body()).await;
    login.assert_status(200);
    assert_eq!(login.json()["user"]["username"], json!("alice"));
    other.get("/api/me").await.assert_status(200);

    // Logout revokes the session server-side: replaying the old token
    // afterwards is a 401, not just a cleared cookie.
    client
        .post_json("/api/auth/logout", json!({}))
        .await
        .assert_status(204);
    client.get("/api/me").await.assert_status(401);
    let replay = client
        .raw_req(
            "GET",
            "/api/me",
            None,
            Opts {
                cookies: false,
                csrf: Csrf::Omit,
                cookie_header: Some(format!("umbra_session={session_token}")),
                extra_headers: Vec::new(),
            },
        )
        .await;
    replay.assert_status(401);
}

#[tokio::test]
async fn registration_can_be_disabled() {
    let app = TestApp::with_options(1024 * 1024, false).await;
    let mut client = app.client();
    let resp = client
        .post_json("/api/auth/register", Account::new("alice").register_body())
        .await;
    resp.assert_status(403);
    assert_eq!(resp.error_code(), "registration_disabled");
    // Health still works on a closed instance.
    client.get("/api/health").await.assert_status(200);
}

#[tokio::test]
async fn unauthenticated_requests_and_csrf() {
    let app = TestApp::start().await;
    let mut client = app.client();

    for path in ["/api/me", "/api/nodes", "/api/shares", "/api/audit", "/api/me/sessions"] {
        let resp = client.anon("GET", path, None).await;
        resp.assert_status(401);
        assert_eq!(resp.error_code(), "unauthorized", "{path}");
    }
    // A bogus session cookie is the same indistinguishable 401.
    let bogus = client
        .raw_req(
            "GET",
            "/api/nodes",
            None,
            Opts {
                cookies: false,
                csrf: Csrf::Omit,
                cookie_header: Some("umbra_session=not-a-real-token".to_string()),
                extra_headers: Vec::new(),
            },
        )
        .await;
    bogus.assert_status(401);

    let account = Account::new("alice");
    register(&mut client, &account).await;

    // Mutations without / with a wrong CSRF header are 403; the session
    // cookie alone must never authorize a state change.
    let folder_id = db::new_id();
    let body = json!({ "id": folder_id, "metaIv": meta_iv(), "metaCt": meta_ct() });
    for csrf in [Csrf::Omit, Csrf::Wrong] {
        let resp = client
            .raw_req(
                "POST",
                "/api/nodes/folder",
                Some(ReqBody::Json(body.clone())),
                Opts {
                    cookies: true,
                    csrf,
                    cookie_header: None,
                    extra_headers: Vec::new(),
                },
            )
            .await;
        resp.assert_status(403);
        assert_eq!(resp.error_code(), "forbidden");
    }

    // With the double-submit header the same request succeeds, and a
    // retry with the same client-generated id is idempotent (200).
    let created = create_folder(&mut client, &folder_id).await;
    created.assert_status(201);
    assert_eq!(created.json()["kind"], json!("folder"));
    assert_eq!(created.json()["wrappedKey"], Value::Null);
    assert_eq!(created.json()["cipherBytes"], json!(0));
    create_folder(&mut client, &folder_id).await.assert_status(200);

    // Metadata update (rename/move) round-trips ciphertext verbatim.
    let new_ct = meta_ct();
    let updated = client
        .put_json(
            &format!("/api/nodes/{folder_id}/meta"),
            json!({ "metaIv": meta_iv(), "metaCt": new_ct }),
        )
        .await;
    updated.assert_status(200);
    assert_eq!(updated.json()["metaCt"], json!(new_ct));

    // Malformed node ids are 400s, missing nodes 404s.
    client
        .put_json(
            "/api/nodes/not-a-uuid/meta",
            json!({ "metaIv": meta_iv(), "metaCt": meta_ct() }),
        )
        .await
        .assert_status(400);
    client
        .delete(&format!("/api/nodes/{}", db::new_id()))
        .await
        .assert_status(404);
}

#[tokio::test]
async fn upload_download_resume_and_idor() {
    let app = TestApp::start().await;
    let mut alice = app.client();
    let mut bob = app.client();
    register(&mut alice, &Account::new("alice")).await;
    register(&mut bob, &Account::new("bob")).await;

    let node_id = db::new_id();
    let chunk0 = vec![0xA0u8; 100];
    let chunk1 = vec![0xB1u8; 50];
    let cipher_bytes = chunk0.len() + chunk1.len();

    // Inconsistent declared shape is rejected before any bytes move.
    alice
        .post_json(
            "/api/uploads",
            json!({ "nodeId": node_id, "totalChunks": 2, "cipherBytes": 10 }),
        )
        .await
        .assert_status(400);

    let created = alice
        .post_json(
            "/api/uploads",
            json!({
                "nodeId": node_id,
                "totalChunks": 2,
                "cipherBytes": cipher_bytes,
            }),
        )
        .await;
    created.assert_status(201);
    let upload_id = created.json()["uploadId"].as_str().unwrap().to_string();
    assert_eq!(created.json()["received"], json!([]));

    // Completing early conflicts; out-of-range and undersized chunks 400.
    alice
        .post_json(
            &format!("/api/uploads/{upload_id}/complete"),
            json!({ "metaIv": meta_iv(), "metaCt": meta_ct(), "wrappedKey": wrapped_key() }),
        )
        .await
        .assert_status(409);
    alice
        .put_raw(&format!("/api/uploads/{upload_id}/chunks/2"), chunk0.clone())
        .await
        .assert_status(400);
    alice
        .put_raw(&format!("/api/uploads/{upload_id}/chunks/0"), vec![1u8; 10])
        .await
        .assert_status(400);

    // Bob cannot touch Alice's upload (404, not 403: no existence leak).
    bob.put_raw(&format!("/api/uploads/{upload_id}/chunks/0"), chunk0.clone())
        .await
        .assert_status(404);
    bob.delete(&format!("/api/uploads/{upload_id}"))
        .await
        .assert_status(404);

    let put0 = alice
        .put_raw(&format!("/api/uploads/{upload_id}/chunks/0"), chunk0.clone())
        .await;
    put0.assert_status(200);
    assert_eq!(put0.json()["received"], json!([0]));

    // Resume: same nodeId + same shape returns the in-flight upload with
    // progress; a different shape for the same nodeId conflicts.
    let resume = alice
        .post_json(
            "/api/uploads",
            json!({
                "nodeId": node_id,
                "totalChunks": 2,
                "cipherBytes": cipher_bytes,
            }),
        )
        .await;
    resume.assert_status(200);
    assert_eq!(resume.json()["uploadId"], json!(upload_id));
    assert_eq!(resume.json()["received"], json!([0]));
    alice
        .post_json(
            "/api/uploads",
            json!({ "nodeId": node_id, "totalChunks": 3, "cipherBytes": 300 }),
        )
        .await
        .assert_status(409);

    alice
        .put_raw(&format!("/api/uploads/{upload_id}/chunks/1"), chunk1.clone())
        .await
        .assert_status(200);
    let complete = alice
        .post_json(
            &format!("/api/uploads/{upload_id}/complete"),
            json!({ "metaIv": meta_iv(), "metaCt": meta_ct(), "wrappedKey": wrapped_key() }),
        )
        .await;
    complete.assert_status(201);
    assert_eq!(complete.json()["id"], json!(node_id));
    assert_eq!(complete.json()["kind"], json!("file"));
    assert_eq!(complete.json()["cipherBytes"], json!(cipher_bytes));

    // The nodeId is now taken: a fresh upload for it conflicts.
    alice
        .post_json(
            "/api/uploads",
            json!({
                "nodeId": node_id,
                "totalChunks": 2,
                "cipherBytes": cipher_bytes,
            }),
        )
        .await
        .assert_status(409);

    // Listing is scoped to the owner; usage accounts ciphertext bytes.
    let alice_nodes = alice.get("/api/nodes").await;
    alice_nodes.assert_status(200);
    assert_eq!(alice_nodes.json().as_array().unwrap().len(), 1);
    let bob_nodes = bob.get("/api/nodes").await;
    assert_eq!(bob_nodes.json().as_array().unwrap().len(), 0);
    let me = alice.get("/api/me").await;
    assert_eq!(me.json()["usedBytes"], json!(cipher_bytes));

    // Download returns the exact stored ciphertext chunks.
    for (idx, expected) in [(0, &chunk0), (1, &chunk1)] {
        let got = alice
            .get(&format!("/api/nodes/{node_id}/chunks/{idx}"))
            .await;
        got.assert_status(200);
        assert_eq!(&got.body, expected);
        assert_eq!(
            got.header("content-type"),
            Some("application/octet-stream")
        );
    }
    alice
        .get(&format!("/api/nodes/{node_id}/chunks/2"))
        .await
        .assert_status(404);

    // IDOR: every owner-scoped operation 404s for Bob.
    bob.get(&format!("/api/nodes/{node_id}/chunks/0"))
        .await
        .assert_status(404);
    bob.put_json(
        &format!("/api/nodes/{node_id}/meta"),
        json!({ "metaIv": meta_iv(), "metaCt": meta_ct() }),
    )
    .await
    .assert_status(404);
    bob.delete(&format!("/api/nodes/{node_id}"))
        .await
        .assert_status(404);
    bob.post_json(
        "/api/shares",
        json!({
            "nodeId": node_id,
            "shareMetaIv": meta_iv(),
            "shareMetaCt": meta_ct(),
        }),
    )
    .await
    .assert_status(404);

    // Delete removes node + chunks; afterwards everything 404s.
    alice
        .delete(&format!("/api/nodes/{node_id}"))
        .await
        .assert_status(204);
    alice
        .get(&format!("/api/nodes/{node_id}/chunks/0"))
        .await
        .assert_status(404);
    alice
        .delete(&format!("/api/nodes/{node_id}"))
        .await
        .assert_status(404);
    let me = alice.get("/api/me").await;
    assert_eq!(me.json()["usedBytes"], json!(0));
}

#[tokio::test]
async fn quota_enforced_and_abort_frees_upload() {
    let app = TestApp::with_options(200, true).await;
    let mut client = app.client();
    register(&mut client, &Account::new("alice")).await;

    // Declared ciphertext over quota fails fast at upload creation.
    let over = client
        .post_json(
            "/api/uploads",
            json!({ "nodeId": db::new_id(), "totalChunks": 1, "cipherBytes": 300 }),
        )
        .await;
    over.assert_status(413);
    assert_eq!(over.error_code(), "quota_exceeded");

    // A fitting upload completes and consumes quota...
    let node_id = db::new_id();
    upload_file(&mut client, &node_id, &[vec![7u8; 150]]).await;
    let me = client.get("/api/me").await;
    assert_eq!(me.json()["usedBytes"], json!(150));
    assert_eq!(me.json()["quotaBytes"], json!(200));

    // ...so the next one that would exceed it is refused.
    client
        .post_json(
            "/api/uploads",
            json!({ "nodeId": db::new_id(), "totalChunks": 1, "cipherBytes": 100 }),
        )
        .await
        .assert_status(413);

    // Abort frees an in-flight upload; the nodeId can be reused and the
    // aborted upload can no longer be completed.
    let app2 = TestApp::start().await;
    let mut client2 = app2.client();
    register(&mut client2, &Account::new("alice")).await;
    let node_id = db::new_id();
    let created = client2
        .post_json(
            "/api/uploads",
            json!({ "nodeId": node_id, "totalChunks": 1, "cipherBytes": 100 }),
        )
        .await;
    created.assert_status(201);
    let upload_id = created.json()["uploadId"].as_str().unwrap().to_string();
    client2
        .put_raw(&format!("/api/uploads/{upload_id}/chunks/0"), vec![1u8; 100])
        .await
        .assert_status(200);
    client2
        .delete(&format!("/api/uploads/{upload_id}"))
        .await
        .assert_status(204);
    client2
        .post_json(
            &format!("/api/uploads/{upload_id}/complete"),
            json!({ "metaIv": meta_iv(), "metaCt": meta_ct(), "wrappedKey": wrapped_key() }),
        )
        .await
        .assert_status(404);
    // Same nodeId starts cleanly after abort.
    upload_file(&mut client2, &node_id, &[vec![2u8; 100]]).await;
}

#[tokio::test]
async fn shares_public_access_expiry_and_idor() {
    let app = TestApp::start().await;
    let mut alice = app.client();
    let mut bob = app.client();
    let mut anon = app.client();
    register(&mut alice, &Account::new("alice")).await;
    register(&mut bob, &Account::new("bob")).await;

    let node_id = db::new_id();
    let chunk = vec![0x5Au8; 80];
    upload_file(&mut alice, &node_id, std::slice::from_ref(&chunk)).await;
    let folder_id = db::new_id();
    create_folder(&mut alice, &folder_id).await.assert_status(201);

    // Folders cannot be shared; past expiry and malformed password wraps
    // are validation errors.
    alice
        .post_json(
            "/api/shares",
            json!({ "nodeId": folder_id, "shareMetaIv": meta_iv(), "shareMetaCt": meta_ct() }),
        )
        .await
        .assert_status(400);
    alice
        .post_json(
            "/api/shares",
            json!({
                "nodeId": node_id,
                "shareMetaIv": meta_iv(),
                "shareMetaCt": meta_ct(),
                "expiresAt": db::now_unix() - 60,
            }),
        )
        .await
        .assert_status(400);
    alice
        .post_json(
            "/api/shares",
            json!({
                "nodeId": node_id,
                "shareMetaIv": meta_iv(),
                "shareMetaCt": meta_ct(),
                "passwordWrap": b64_bytes(16),
            }),
        )
        .await
        .assert_status(400);

    let share_meta_ct = meta_ct();
    let created = alice
        .post_json(
            "/api/shares",
            json!({
                "nodeId": node_id,
                "shareMetaIv": meta_iv(),
                "shareMetaCt": share_meta_ct,
                "expiresAt": db::rfc3339(db::now_unix() + 3600),
            }),
        )
        .await;
    created.assert_status(201);
    let share_id = created.json()["shareId"].as_str().unwrap().to_string();
    assert_eq!(created.json()["nodeId"], json!(node_id));
    assert_eq!(created.json()["passwordProtected"], json!(false));

    // Owner listing is scoped; Bob sees none and cannot delete Alice's.
    let alice_shares = alice.get("/api/shares").await;
    assert_eq!(alice_shares.json().as_array().unwrap().len(), 1);
    let bob_shares = bob.get("/api/shares").await;
    assert_eq!(bob_shares.json().as_array().unwrap().len(), 0);
    bob.delete(&format!("/api/shares/{share_id}"))
        .await
        .assert_status(404);

    // Public access needs no session and returns shape + ciphertext meta.
    let public = anon
        .anon("GET", &format!("/api/public/shares/{share_id}"), None)
        .await;
    public.assert_status(200);
    assert_eq!(public.json()["shareMetaCt"], json!(share_meta_ct));
    assert_eq!(public.json()["chunkCount"], json!(1));
    assert_eq!(public.json()["cipherBytes"], json!(80));
    assert_eq!(public.json()["passwordWrap"], Value::Null);
    assert!(public.json()["expiresAt"].as_str().is_some());

    let public_chunk = anon
        .anon(
            "GET",
            &format!("/api/public/shares/{share_id}/chunks/0"),
            None,
        )
        .await;
    public_chunk.assert_status(200);
    assert_eq!(public_chunk.body, chunk);
    anon.anon(
        "GET",
        &format!("/api/public/shares/{share_id}/chunks/1"),
        None,
    )
    .await
    .assert_status(404);

    // Unknown and malformed share ids are indistinguishable 404s.
    for bad_id in [db::new_id(), "not-a-uuid".to_string(), "../etc".to_string()] {
        let resp = anon
            .anon("GET", &format!("/api/public/shares/{bad_id}"), None)
            .await;
        resp.assert_status(404);
        assert_eq!(resp.error_code(), "not_found");
    }

    // Expiry is enforced on access (simulate the clock passing).
    app.db
        .with_conn(|conn| {
            conn.execute(
                "UPDATE shares SET expires_at = ?1 WHERE id = ?2",
                rusqlite::params![db::now_unix() - 1, share_id],
            )?;
            Ok::<_, ApiError>(())
        })
        .unwrap();
    anon.anon("GET", &format!("/api/public/shares/{share_id}"), None)
        .await
        .assert_status(404);
    anon.anon(
        "GET",
        &format!("/api/public/shares/{share_id}/chunks/0"),
        None,
    )
    .await
    .assert_status(404);

    // Deleting a share revokes it immediately.
    let created2 = alice
        .post_json(
            "/api/shares",
            json!({
                "nodeId": node_id,
                "shareMetaIv": meta_iv(),
                "shareMetaCt": meta_ct(),
                "passwordWrap": b64_bytes(108),
            }),
        )
        .await;
    created2.assert_status(201);
    assert_eq!(created2.json()["passwordProtected"], json!(true));
    let share2_id = created2.json()["shareId"].as_str().unwrap().to_string();
    let public2 = anon
        .anon("GET", &format!("/api/public/shares/{share2_id}"), None)
        .await;
    public2.assert_status(200);
    assert!(public2.json()["passwordWrap"].as_str().is_some());
    alice
        .delete(&format!("/api/shares/{share2_id}"))
        .await
        .assert_status(204);
    anon.anon("GET", &format!("/api/public/shares/{share2_id}"), None)
        .await
        .assert_status(404);
    alice
        .delete(&format!("/api/shares/{share2_id}"))
        .await
        .assert_status(404);
}

fn wrong_totp_code(secret: &str) -> String {
    let now = db::now_unix();
    let valid: Vec<String> = [-30, 0, 30]
        .iter()
        .filter_map(|offset| totp::code_at(secret, now + offset))
        .collect();
    (0..100)
        .map(|n| format!("{n:06}"))
        .find(|candidate| !valid.contains(candidate))
        .unwrap()
}

#[tokio::test]
async fn totp_lifecycle() {
    let app = TestApp::start().await;
    let mut client = app.client();
    let account = Account::new("alice");
    register(&mut client, &account).await;

    // Confirm before setup conflicts.
    client
        .post_json("/api/me/totp/confirm", json!({ "code": "123456" }))
        .await
        .assert_status(409);

    // Setup without the current verifier is rejected: a session alone
    // must not mint a pending second factor.
    client
        .post_json("/api/me/totp/setup", json!({}))
        .await
        .assert_status(401);
    let setup = client
        .post_json(
            "/api/me/totp/setup",
            json!({ "verifier": account.verifier }),
        )
        .await;
    setup.assert_status(200);
    let secret = setup.json()["secret"].as_str().unwrap().to_string();
    assert_eq!(secret.len(), 32, "160-bit base32 secret");
    let otpauth = setup.json()["otpauthUrl"].as_str().unwrap().to_string();
    assert!(otpauth.starts_with("otpauth://totp/"), "{otpauth}");
    assert!(otpauth.contains(&secret), "{otpauth}");
    assert!(otpauth.contains("issuer=Umbra"), "{otpauth}");

    // Wrong code does not enable; the right code does.
    let wrong = client
        .post_json(
            "/api/me/totp/confirm",
            json!({ "code": wrong_totp_code(&secret) }),
        )
        .await;
    wrong.assert_status(401);
    assert_eq!(wrong.error_code(), "totp_invalid");
    let me = client.get("/api/me").await;
    assert_eq!(me.json()["totpEnabled"], json!(false));

    // Previous-step code: valid now, and leaves the current/next-step
    // codes unburned for the login/disable below (replay guard).
    let code = totp::code_at(&secret, db::now_unix() - 30).unwrap();
    client
        .post_json("/api/me/totp/confirm", json!({ "code": code }))
        .await
        .assert_status(204);
    let me = client.get("/api/me").await;
    assert_eq!(me.json()["totpEnabled"], json!(true));

    // An enabled factor cannot be silently replaced via setup.
    client
        .post_json(
            "/api/me/totp/setup",
            json!({ "verifier": account.verifier }),
        )
        .await
        .assert_status(409);

    // Login now requires TOTP, revealed only after the verifier checks.
    let mut fresh = app.client();
    let no_totp = fresh.post_json("/api/auth/login", account.login_body()).await;
    no_totp.assert_status(401);
    assert_eq!(no_totp.error_code(), "totp_required");
    let bad_totp = fresh
        .post_json(
            "/api/auth/login",
            json!({
                "username": account.username,
                "verifier": account.verifier,
                "totp": wrong_totp_code(&secret),
            }),
        )
        .await;
    bad_totp.assert_status(401);
    assert_eq!(bad_totp.error_code(), "totp_invalid");
    let code = totp::code_at(&secret, db::now_unix()).unwrap();
    fresh
        .post_json(
            "/api/auth/login",
            json!({
                "username": account.username,
                "verifier": account.verifier,
                "totp": code,
            }),
        )
        .await
        .assert_status(200);

    // Disabling requires verifier AND a valid code, not just a session
    // (and not just session+password: no downgrade by omission).
    client
        .delete_json("/api/me/totp", json!({ "verifier": b64_bytes(32) }))
        .await
        .assert_status(401);
    let no_code = client
        .delete_json("/api/me/totp", json!({ "verifier": account.verifier }))
        .await;
    no_code.assert_status(401);
    assert_eq!(no_code.error_code(), "totp_required");
    let code = totp::code_at(&secret, db::now_unix() + 30).unwrap();
    client
        .delete_json(
            "/api/me/totp",
            json!({ "verifier": account.verifier, "totp": code }),
        )
        .await
        .assert_status(204);
    let me = client.get("/api/me").await;
    assert_eq!(me.json()["totpEnabled"], json!(false));

    // And login is back to verifier-only.
    let mut fresh2 = app.client();
    fresh2
        .post_json("/api/auth/login", account.login_body())
        .await
        .assert_status(200);
}


/// Enable TOTP for `account` on `client`, confirming with the
/// previous-step code so current/next-step codes stay unburned.
/// Returns the secret.
async fn enable_totp(client: &mut Client, account: &Account) -> String {
    let setup = client
        .post_json(
            "/api/me/totp/setup",
            json!({ "verifier": account.verifier }),
        )
        .await;
    setup.assert_status(200);
    let secret = setup.json()["secret"].as_str().unwrap().to_string();
    let code = totp::code_at(&secret, db::now_unix() - 30).unwrap();
    client
        .post_json("/api/me/totp/confirm", json!({ "code": code }))
        .await
        .assert_status(204);
    secret
}

#[tokio::test]
async fn totp_required_for_password_change_and_disable_and_sessions_rotate() {
    let app = TestApp::start().await;
    let mut client = app.client();
    let account = Account::new("alice");
    register(&mut client, &account).await;

    // A second live session; enabling TOTP must revoke it and rotate ours.
    let mut other = app.client();
    other
        .post_json("/api/auth/login", account.login_body())
        .await
        .assert_status(200);
    let old_token = client.cookies[auth::SESSION_COOKIE].clone();
    let secret = enable_totp(&mut client, &account).await;
    assert_ne!(
        client.cookies[auth::SESSION_COOKIE], old_token,
        "TOTP enable rotates the session token"
    );
    other.get("/api/me").await.assert_status(401);
    // The pre-rotation token is dead even presented directly.
    let mut stale = app.client();
    stale
        .raw_req(
            "GET",
            "/api/me",
            None,
            Opts {
                cookies: false,
                csrf: Csrf::Omit,
                cookie_header: Some(format!("{}={old_token}", auth::SESSION_COOKIE)),
                extra_headers: Vec::new(),
            },
        )
        .await
        .assert_status(401);
    client.get("/api/me").await.assert_status(200);

    // Disable without a code: rejected, factor stays enabled.
    let no_code = client
        .delete_json("/api/me/totp", json!({ "verifier": account.verifier }))
        .await;
    no_code.assert_status(401);
    assert_eq!(no_code.error_code(), "totp_required");
    assert_eq!(client.get("/api/me").await.json()["totpEnabled"], json!(true));

    // Fresh login with the current-step code (second session again).
    let mut other2 = app.client();
    let code = totp::code_at(&secret, db::now_unix()).unwrap();
    other2
        .post_json(
            "/api/auth/login",
            json!({
                "username": account.username,
                "verifier": account.verifier,
                "totpCode": code,
            }),
        )
        .await
        .assert_status(200);

    // Password change without a code: rejected, nothing changes.
    let new_account = Account::new("alice");
    let change = |totp_code: Option<String>| {
        let mut body = json!({
            "currentVerifier": account.verifier,
            "newAuthSalt": new_account.auth_salt,
            "newMasterSalt": new_account.master_salt,
            "newVerifier": new_account.verifier,
            "rewrapped": [],
        });
        if let Some(code) = totp_code {
            body["totpCode"] = json!(code);
        }
        body
    };
    let rejected = client.post_json("/api/me/password", change(None)).await;
    rejected.assert_status(401);
    assert_eq!(rejected.error_code(), "totp_required");

    // With the next-step code it succeeds, rotates our session again,
    // and revokes the other session.
    let before = client.cookies[auth::SESSION_COOKIE].clone();
    let code = totp::code_at(&secret, db::now_unix() + 30).unwrap();
    let changed = client
        .post_json("/api/me/password", change(Some(code)))
        .await;
    changed.assert_status(204);
    assert!(
        changed
            .set_cookies()
            .iter()
            .any(|c| c.starts_with(&format!("{}=", auth::SESSION_COOKIE))),
        "password change sets a fresh session cookie"
    );
    assert_ne!(client.cookies[auth::SESSION_COOKIE], before);
    client.get("/api/me").await.assert_status(200);
    other2.get("/api/me").await.assert_status(401);
    let start = client
        .anon(
            "POST",
            "/api/auth/login/start",
            Some(json!({ "username": "alice" })),
        )
        .await;
    assert_eq!(start.json()["authSalt"], json!(new_account.auth_salt));
}

#[tokio::test]
async fn totp_codes_cannot_be_replayed() {
    let app = TestApp::start().await;
    let mut client = app.client();
    let account = Account::new("alice");
    register(&mut client, &account).await;
    let secret = enable_totp(&mut client, &account).await;

    // The confirm code (previous step) is burned: login with it fails
    // even though it is still inside its validity window.
    let confirm_code = totp::code_at(&secret, db::now_unix() - 30).unwrap();
    let mut fresh = app.client();
    let replay = fresh
        .post_json(
            "/api/auth/login",
            json!({
                "username": account.username,
                "verifier": account.verifier,
                "totp": confirm_code,
            }),
        )
        .await;
    replay.assert_status(401);
    assert_eq!(replay.error_code(), "totp_invalid");

    // Current-step code works exactly once.
    let code = totp::code_at(&secret, db::now_unix()).unwrap();
    fresh
        .post_json(
            "/api/auth/login",
            json!({
                "username": account.username,
                "verifier": account.verifier,
                "totp": code,
            }),
        )
        .await
        .assert_status(200);
    let mut fresh2 = app.client();
    let replay = fresh2
        .post_json(
            "/api/auth/login",
            json!({
                "username": account.username,
                "verifier": account.verifier,
                "totp": code,
            }),
        )
        .await;
    replay.assert_status(401);
    assert_eq!(replay.error_code(), "totp_invalid");
}

#[tokio::test]
async fn recovery_wrap_and_rewrapped_key_lengths_are_pinned() {
    let app = TestApp::start().await;
    let mut client = app.client();
    let account = Account::new("alice");
    // recoveryWrap is an AES-KW blob: exactly 40 bytes, no range.
    for len in [39usize, 41] {
        let mut body = account.register_body();
        body["recoveryWrap"] = json!(b64_bytes(len));
        client
            .anon("POST", "/api/auth/register", Some(body))
            .await
            .assert_status(400);
    }
    let mut body = account.register_body();
    body["recoveryWrap"] = json!(b64_bytes(40));
    client
        .post_json("/api/auth/register", body)
        .await
        .assert_status(201);

    // Rewrapped wrappedKey likewise: exactly 40.
    let file_id = db::new_id();
    upload_file(&mut client, &file_id, &[vec![7u8; 32]]).await;
    let new_account = Account::new("alice");
    for len in [39usize, 41] {
        client
            .post_json(
                "/api/me/password",
                json!({
                    "currentVerifier": account.verifier,
                    "newAuthSalt": new_account.auth_salt,
                    "newMasterSalt": new_account.master_salt,
                    "newVerifier": new_account.verifier,
                    "rewrapped": [{
                        "nodeId": file_id,
                        "wrappedKey": b64_bytes(len),
                        "metaIv": meta_iv(),
                        "metaCt": meta_ct(),
                    }],
                }),
            )
            .await
            .assert_status(400);
    }
}

#[tokio::test]
async fn login_start_is_rate_limited() {
    let app = TestApp::start().await;
    let mut client = app.client();
    for attempt in 1..=10 {
        let resp = client
            .anon(
                "POST",
                "/api/auth/login/start",
                Some(json!({ "username": "ghost" })),
            )
            .await;
        assert_eq!(resp.status, 200, "attempt {attempt}");
    }
    client
        .anon(
            "POST",
            "/api/auth/login/start",
            Some(json!({ "username": "ghost" })),
        )
        .await
        .assert_status(429);
}

#[tokio::test]
async fn password_change_rewraps_and_revokes_other_sessions() {
    let app = TestApp::start().await;
    let mut client = app.client();
    let account = Account::new("alice");
    register(&mut client, &account).await;

    let file_id = db::new_id();
    upload_file(&mut client, &file_id, &[vec![3u8; 64]]).await;
    let folder_id = db::new_id();
    create_folder(&mut client, &folder_id).await.assert_status(201);

    // A second live session for the same account.
    let mut other_session = app.client();
    other_session
        .post_json("/api/auth/login", account.login_body())
        .await
        .assert_status(200);
    other_session.get("/api/me").await.assert_status(200);

    let new_account = Account::new("alice");
    let rewrapped_full = json!([
        {
            "nodeId": file_id,
            "wrappedKey": wrapped_key(),
            "metaIv": meta_iv(),
            "metaCt": meta_ct(),
        },
        {
            "nodeId": folder_id,
            "wrappedKey": Value::Null,
            "metaIv": meta_iv(),
            "metaCt": meta_ct(),
        },
    ]);
    let change_body = |current: &str, rewrapped: Value| {
        json!({
            "currentVerifier": current,
            "newAuthSalt": new_account.auth_salt,
            "newMasterSalt": new_account.master_salt,
            "newVerifier": new_account.verifier,
            "rewrapped": rewrapped,
        })
    };

    // A rewrapped set that omits a node would strand it under the old
    // master key: 409 and no writes.
    let incomplete = client
        .post_json(
            "/api/me/password",
            change_body(&account.verifier, json!([rewrapped_full[0].clone()])),
        )
        .await;
    incomplete.assert_status(409);

    // Wrong current verifier: 401, nothing changes.
    client
        .post_json(
            "/api/me/password",
            change_body(&b64_bytes(32), rewrapped_full.clone()),
        )
        .await
        .assert_status(401);
    let start = client
        .anon(
            "POST",
            "/api/auth/login/start",
            Some(json!({ "username": "alice" })),
        )
        .await;
    assert_eq!(start.json()["authSalt"], json!(account.auth_salt));

    // Correct change: 204, other sessions revoked, current one rotated
    // (the cookie jar picks up the fresh token).
    client
        .post_json(
            "/api/me/password",
            change_body(&account.verifier, rewrapped_full),
        )
        .await
        .assert_status(204);
    client.get("/api/me").await.assert_status(200);
    other_session.get("/api/me").await.assert_status(401);

    // Salts rotated; old verifier dead, new verifier works.
    let start = client
        .anon(
            "POST",
            "/api/auth/login/start",
            Some(json!({ "username": "alice" })),
        )
        .await;
    assert_eq!(start.json()["authSalt"], json!(new_account.auth_salt));
    assert_eq!(start.json()["masterSalt"], json!(new_account.master_salt));
    let mut fresh = app.client();
    fresh
        .anon("POST", "/api/auth/login", Some(account.login_body()))
        .await
        .assert_status(401);
    fresh
        .post_json("/api/auth/login", new_account.login_body())
        .await
        .assert_status(200);
}

#[tokio::test]
async fn recovery_flow_resets_password_and_revokes_sessions() {
    let app = TestApp::start().await;
    let mut client = app.client();
    let account = Account::new("alice");
    let recovery_wrap = b64_bytes(40);
    let recovery_salt = b64_bytes(16);
    let recovery_verifier = b64_bytes(32);
    let mut body = account.register_body();
    body["recoveryWrap"] = json!(recovery_wrap);
    body["recoverySalt"] = json!(recovery_salt);
    body["recoveryVerifier"] = json!(recovery_verifier);
    client
        .post_json("/api/auth/register", body)
        .await
        .assert_status(201);

    let file_id = db::new_id();
    upload_file(&mut client, &file_id, &[vec![9u8; 64]]).await;

    let mut anon = app.client();
    // Recovery start returns the stored bundle for a real account and
    // deterministic fakes of the same shape for unknown users.
    let start = anon
        .anon(
            "POST",
            "/api/auth/recovery/start",
            Some(json!({ "username": "alice" })),
        )
        .await;
    start.assert_status(200);
    assert_eq!(start.json()["recoverySalt"], json!(recovery_salt));
    assert_eq!(start.json()["recoveryWrap"], json!(recovery_wrap));
    assert_eq!(start.json()["masterSalt"], json!(account.master_salt));
    let fake = anon
        .anon(
            "POST",
            "/api/auth/recovery/start",
            Some(json!({ "username": "ghost" })),
        )
        .await;
    fake.assert_status(200);
    assert_eq!(
        B64.decode(fake.json()["recoverySalt"].as_str().unwrap())
            .unwrap()
            .len(),
        16
    );
    assert_eq!(
        B64.decode(fake.json()["recoveryWrap"].as_str().unwrap())
            .unwrap()
            .len(),
        40
    );

    // Wrong recovery verifier and unknown user: same 401.
    anon.anon(
        "POST",
        "/api/auth/recovery/verify",
        Some(json!({ "username": "alice", "recoveryVerifier": b64_bytes(32) })),
    )
    .await
    .assert_status(401);
    anon.anon(
        "POST",
        "/api/auth/recovery/verify",
        Some(json!({ "username": "ghost", "recoveryVerifier": recovery_verifier })),
    )
    .await
    .assert_status(401);

    // Correct verifier yields a reset token plus the node records the
    // client must rewrap.
    let verify = anon
        .anon(
            "POST",
            "/api/auth/recovery/verify",
            Some(json!({
                "username": "alice",
                "recoveryVerifier": recovery_verifier,
            })),
        )
        .await;
    verify.assert_status(200);
    let reset_token = verify.json()["resetToken"].as_str().unwrap().to_string();
    let nodes = verify.json()["nodes"].as_array().unwrap().clone();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0]["id"], json!(file_id));

    let new_account = Account::new("alice");
    let reset_body = json!({
        "resetToken": reset_token,
        "newAuthSalt": new_account.auth_salt,
        "newMasterSalt": new_account.master_salt,
        "newVerifier": new_account.verifier,
        "rewrapped": [{
            "nodeId": file_id,
            "wrappedKey": wrapped_key(),
            "metaIv": meta_iv(),
            "metaCt": meta_ct(),
        }],
        "recoveryWrap": b64_bytes(40),
        "recoverySalt": b64_bytes(16),
        "recoveryVerifier": b64_bytes(32),
    });
    let reset = anon
        .anon("POST", "/api/auth/recovery/reset", Some(reset_body.clone()))
        .await;
    reset.assert_status(200);
    assert_eq!(reset.json()["user"]["username"], json!("alice"));

    // All pre-reset sessions are revoked; the reset issued a fresh one
    // (absorbed by `anon`'s jar even though the request was anonymous).
    client.get("/api/me").await.assert_status(401);
    anon.get("/api/me").await.assert_status(200);

    // The token is single-use, the old password is dead, the new works.
    anon.anon("POST", "/api/auth/recovery/reset", Some(reset_body))
        .await
        .assert_status(401);
    let mut fresh = app.client();
    fresh
        .anon("POST", "/api/auth/login", Some(account.login_body()))
        .await
        .assert_status(401);
    fresh
        .post_json("/api/auth/login", new_account.login_body())
        .await
        .assert_status(200);
}

#[tokio::test]
async fn sessions_list_and_revoke() {
    let app = TestApp::start().await;
    let mut client = app.client();
    let account = Account::new("alice");
    register(&mut client, &account).await;

    let mut second = app.client();
    second
        .post_json("/api/auth/login", account.login_body())
        .await
        .assert_status(200);

    let sessions = client.get("/api/me/sessions").await;
    sessions.assert_status(200);
    let list = sessions.json().as_array().unwrap().clone();
    assert_eq!(list.len(), 2);
    assert_eq!(
        list.iter().filter(|s| s["current"] == json!(true)).count(),
        1,
        "exactly one current session: {list:?}"
    );
    let other_id = list
        .iter()
        .find(|s| s["current"] == json!(false))
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Revoking the other session kills it; unknown ids 404.
    client
        .delete(&format!("/api/me/sessions/{other_id}"))
        .await
        .assert_status(204);
    second.get("/api/me").await.assert_status(401);
    client
        .delete(&format!("/api/me/sessions/{}", db::new_id()))
        .await
        .assert_status(404);

    // Another user's session id is equally invisible.
    let mut bob = app.client();
    register(&mut bob, &Account::new("bob")).await;
    let bob_sessions = bob.get("/api/me/sessions").await;
    let bob_session_id = bob_sessions.json()[0]["id"].as_str().unwrap().to_string();
    client
        .delete(&format!("/api/me/sessions/{bob_session_id}"))
        .await
        .assert_status(404);
    bob.get("/api/me").await.assert_status(200);
}

#[tokio::test]
async fn audit_log_is_scoped_to_owner() {
    let app = TestApp::start().await;
    let mut alice = app.client();
    let mut bob = app.client();
    register(&mut alice, &Account::new("alice")).await;
    register(&mut bob, &Account::new("bob")).await;

    let node_id = db::new_id();
    upload_file(&mut alice, &node_id, &[vec![1u8; 64]]).await;
    alice
        .post_json(
            "/api/shares",
            json!({
                "nodeId": node_id,
                "shareMetaIv": meta_iv(),
                "shareMetaCt": meta_ct(),
            }),
        )
        .await
        .assert_status(201);

    let audit = alice.get("/api/audit").await;
    audit.assert_status(200);
    let actions: Vec<String> = audit
        .json()
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap().to_string())
        .collect();
    for expected in ["register", "upload_completed", "share_created"] {
        assert!(actions.iter().any(|a| a == expected), "{actions:?}");
    }
    // Newest first.
    assert_eq!(actions.first().map(String::as_str), Some("share_created"));

    // Bob's log contains only his own events.
    let bob_audit = bob.get("/api/audit").await;
    let bob_actions: Vec<String> = bob_audit
        .json()
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(bob_actions, vec!["register".to_string()]);

    // limit is honoured (and clamped server-side).
    let limited = alice.get("/api/audit?limit=1").await;
    assert_eq!(limited.json().as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn auth_rate_limit_returns_429() {
    let app = TestApp::start().await;
    let mut client = app.client();
    // Contract: 10 auth attempts/minute/IP. Unknown users still cost a
    // (dummy) Argon2 verify, so this also proves the limiter counts them.
    for attempt in 1..=10 {
        let resp = client
            .anon(
                "POST",
                "/api/auth/login",
                Some(Account::new("ghost").login_body()),
            )
            .await;
        assert_eq!(resp.status, 401, "attempt {attempt}");
    }
    let limited = client
        .anon(
            "POST",
            "/api/auth/login",
            Some(Account::new("ghost").login_body()),
        )
        .await;
    limited.assert_status(429);
    assert_eq!(limited.error_code(), "rate_limited");
    assert!(limited.header("retry-after").is_some());
}

// ---------------------------------------------------------------------------
// Library-level tests (db / auth / totp / storage / config / error)
// ---------------------------------------------------------------------------

#[test]
fn totp_rfc6238_vectors_and_window() {
    // RFC 6238 Appendix B secret: ASCII "12345678901234567890".
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    for (t, eight_digit) in [
        (59, "94287082"),
        (1_111_111_109, "07081804"),
        (1_234_567_890, "89005924"),
        (2_000_000_000, "69279037"),
    ] {
        assert_eq!(
            totp::code_at(secret, t).unwrap(),
            &eight_digit[2..],
            "t={t}"
        );
    }

    let t = 1_700_000_000;
    let code = totp::code_at(secret, t).unwrap();
    assert!(totp::verify(secret, &code, t));
    assert!(totp::verify(secret, &code, t - totp::PERIOD_SECS));
    assert!(totp::verify(secret, &code, t + totp::PERIOD_SECS));
    assert!(!totp::verify(secret, &code, t + 2 * totp::PERIOD_SECS));
    assert!(!totp::verify(secret, &code, t - 2 * totp::PERIOD_SECS));

    // Malformed codes/secrets fail closed.
    assert!(!totp::verify(secret, "12345", t));
    assert!(!totp::verify(secret, "1234567", t));
    assert!(!totp::verify(secret, "abcdef", t));
    assert!(!totp::verify("!!!", &code, t));
    assert!(totp::code_at("!!!", t).is_none());

    let generated = totp::generate_secret();
    assert_eq!(generated.len(), 32);
    assert_eq!(
        totp::base32_decode(&generated).unwrap().len(),
        totp::SECRET_BYTES
    );
    assert_ne!(generated, totp::generate_secret());
    let url = totp::otpauth_url(&generated, "alice@example", "Umbra");
    assert!(url.contains("alice%40example"), "{url}");
    assert!(url.contains("digits=6"), "{url}");
    assert!(url.contains("period=30"), "{url}");

    for len in 0..=32usize {
        let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
        assert_eq!(
            totp::base32_decode(&totp::base32_encode(&data)).unwrap(),
            data,
            "len={len}"
        );
    }
}

#[test]
fn auth_primitives() {
    // Verifier hashing: Argon2id PHC, salted, wrong/malformed rejected.
    let verifier = b64_bytes(32);
    let hash1 = auth::hash_verifier(&verifier).unwrap();
    let hash2 = auth::hash_verifier(&verifier).unwrap();
    assert!(hash1.starts_with("$argon2id$"), "{hash1}");
    assert_ne!(hash1, hash2, "fresh salt per hash");
    assert!(auth::verify_verifier(&verifier, &hash1));
    assert!(auth::verify_verifier(&verifier, &hash2));
    assert!(!auth::verify_verifier(&b64_bytes(32), &hash1));
    assert!(!auth::verify_verifier(&verifier, "not-a-phc-string"));
    assert!(!auth::verify_verifier_dummy(&verifier));
    assert_eq!(
        auth::hash_verifier("short").unwrap_err().status().as_u16(),
        400
    );

    // Tokens: 256-bit base64url, unique; only the SHA-256 hash is stored.
    let token = auth::generate_session_token();
    assert_eq!(token.len(), 43);
    assert!(token
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    assert_ne!(token, auth::generate_session_token());
    assert_ne!(auth::generate_csrf_token(), auth::generate_csrf_token());
    let hashed = auth::hash_session_token(&token);
    assert_eq!(hashed.len(), 64);
    assert!(hashed.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(hashed, auth::hash_session_token(&token));
    assert_ne!(hashed, auth::hash_session_token("other"));

    assert!(auth::constant_time_eq("abc", "abc"));
    assert!(!auth::constant_time_eq("abc", "abd"));
    assert!(!auth::constant_time_eq("abc", "abcd"));

    // Fake salts: deterministic, case-insensitive, purpose-separated,
    // secret-dependent, correct shape.
    let secret = [7u8; 32];
    let a = auth::fake_salts(&secret, "Alice");
    let b = auth::fake_salts(&secret, "alice");
    assert_eq!(a.auth_salt, b.auth_salt);
    assert_eq!(a.master_salt, b.master_salt);
    assert_ne!(a.auth_salt, a.master_salt);
    assert_eq!(B64.decode(&a.auth_salt).unwrap().len(), 16);
    assert_ne!(a.auth_salt, auth::fake_salts(&secret, "bob").auth_salt);
    assert_ne!(a.auth_salt, auth::fake_salts(&[8u8; 32], "alice").auth_salt);

    // Validation helpers.
    for ok in ["abc", "a.b-c_d", &"x".repeat(32)] {
        assert!(auth::validate_username(ok).is_ok(), "{ok}");
    }
    for bad in ["", "ab", "has space", "a/b", "üsername", &"x".repeat(33)] {
        assert!(auth::validate_username(bad).is_err(), "{bad}");
    }
    assert_eq!(
        auth::validate_b64("salt", &b64_bytes(16), 16, 16)
            .unwrap()
            .len(),
        16
    );
    assert!(auth::validate_b64("salt", &b64_bytes(15), 16, 16).is_err());
    assert!(auth::validate_b64("salt", "!!!", 16, 16).is_err());
    // URL-safe unpadded is accepted too.
    let url_safe = b64_bytes(32).replace('+', "-").replace('/', "_");
    assert!(auth::validate_b64("verifier", &url_safe.trim_end_matches('='), 32, 32).is_ok());

    // Cookie construction and CSRF double-submit.
    let session = auth::session_cookie("tok", true);
    assert!(session.starts_with("umbra_session=tok;"), "{session}");
    assert!(session.contains("HttpOnly"));
    assert!(session.contains("SameSite=Lax"));
    assert!(session.contains("Secure"));
    assert!(!auth::session_cookie("tok", false).contains("Secure"));
    assert!(!auth::csrf_cookie("tok", true).contains("HttpOnly"));
    for cleared in auth::clear_cookies(false) {
        assert!(cleared.contains("Max-Age=0"), "{cleared}");
    }
    assert_eq!(
        auth::parse_cookie("a=1; umbra_csrf=xyz; b=2", "umbra_csrf"),
        Some("xyz".to_string())
    );
    assert_eq!(auth::parse_cookie("a=1", "umbra_csrf"), None);
    assert_eq!(auth::parse_cookie("umbra_csrf=", "umbra_csrf"), None);

    assert!(auth::check_csrf(Some("umbra_csrf=xyz"), Some("xyz")).is_ok());
    for (cookie, header) in [
        (None, Some("xyz")),
        (Some("umbra_csrf=xyz"), None),
        (Some("umbra_csrf=xyz"), Some("nope")),
        (None, None),
    ] {
        let err = auth::check_csrf(cookie, header).unwrap_err();
        assert_eq!(err.status().as_u16(), 403);
        assert_eq!(err.code(), "forbidden");
    }

    // Rate limiter: per-key sliding window with contract presets.
    let limiter = auth::RateLimiter::new(3, Duration::from_secs(60));
    for _ in 0..3 {
        assert!(limiter.check("1.2.3.4").is_ok());
    }
    let err = limiter.check("1.2.3.4").unwrap_err();
    assert_eq!(err.status().as_u16(), 429);
    assert_eq!(err.code(), "rate_limited");
    assert!(limiter.check("5.6.7.8").is_ok(), "other keys unaffected");

    let auth_limiter = auth::RateLimiter::auth();
    for _ in 0..10 {
        assert!(auth_limiter.check("ip").is_ok());
    }
    assert!(auth_limiter.check("ip").is_err());
    let share_limiter = auth::RateLimiter::public_share();
    for _ in 0..60 {
        assert!(share_limiter.check("ip").is_ok());
    }
    assert!(share_limiter.check("ip").is_err());
}

fn insert_user(db: &Db, username: &str) -> String {
    let id = db::new_id();
    let now = db::now_unix();
    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO users (id, username, auth_salt, master_salt, verifier_hash,
                                quota_bytes, created_at, updated_at)
             VALUES (?1, ?2, 'auth', 'master', 'hash', 1000, ?3, ?3)",
            rusqlite::params![id, username, now],
        )?;
        Ok::<_, ApiError>(())
    })
    .unwrap();
    id
}

#[test]
fn db_schema_constraints_transactions_and_sessions() {
    let db = Db::open_in_memory().unwrap();
    assert_eq!(db.server_secret().len(), 32);
    assert_ne!(
        db.server_secret(),
        Db::open_in_memory().unwrap().server_secret(),
        "each instance generates its own secret"
    );

    let alice_id = insert_user(&db, "Alice");
    let bob_id = insert_user(&db, "bob");

    // Case-insensitive lookup; missing users are None / 404.
    db.with_conn(|conn| {
        let found = db::user_by_username(conn, "ALICE")?.unwrap();
        assert_eq!(found.id, alice_id);
        assert_eq!(found.username, "Alice");
        assert!(db::user_by_username(conn, "ghost")?.is_none());
        assert_eq!(db::require_user(conn, &alice_id)?.username, "Alice");
        let err = db::require_user(conn, &db::new_id()).unwrap_err();
        assert_eq!(err.status().as_u16(), 404);
        Ok::<_, ApiError>(())
    })
    .unwrap();

    // Duplicate username in any casing maps to 409, not a raw SQL error.
    let dup = db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO users (id, username, auth_salt, master_salt, verifier_hash,
                                quota_bytes, created_at, updated_at)
             VALUES (?1, 'alice', 'a', 'm', 'h', 1, 0, 0)",
            [db::new_id()],
        )?;
        Ok::<_, ApiError>(())
    });
    let err = dup.unwrap_err();
    assert_eq!(err.status().as_u16(), 409);
    assert_eq!(err.code(), "conflict");

    // Schema CHECKs: files need a wrapped key, folders must not have one;
    // foreign keys are enforced.
    let insert_node = |user_id: &str, kind: &str, wrapped: Option<&str>, cipher: i64| {
        db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO nodes (id, user_id, kind, meta_iv, meta_ct, wrapped_key,
                                    cipher_bytes, chunk_count, created_at, updated_at)
                 VALUES (?1, ?2, ?3, 'iv', 'ct', ?4, ?5, 1, 0, 0)",
                rusqlite::params![db::new_id(), user_id, kind, wrapped, cipher],
            )?;
            Ok::<_, ApiError>(())
        })
    };
    assert!(insert_node(&alice_id, "file", None, 10).is_err());
    assert!(insert_node(&alice_id, "folder", Some("wrapped"), 0).is_err());
    assert!(insert_node(&db::new_id(), "file", Some("wrapped"), 10).is_err());
    insert_node(&alice_id, "file", Some("wrapped"), 100).unwrap();
    insert_node(&alice_id, "folder", None, 0).unwrap();
    insert_node(&bob_id, "file", Some("wrapped"), 50).unwrap();

    // used_bytes is per-user ciphertext accounting.
    db.with_conn(|conn| {
        assert_eq!(db::used_bytes(conn, &alice_id)?, 100);
        assert_eq!(db::used_bytes(conn, &bob_id)?, 50);
        assert_eq!(db::used_bytes(conn, &db::new_id())?, 0);
        Ok::<_, ApiError>(())
    })
    .unwrap();

    // Transactions roll back on error and commit on success.
    let rolled_back: Result<(), ApiError> = db.with_tx(|tx| {
        tx.execute(
            "INSERT INTO users (id, username, auth_salt, master_salt, verifier_hash,
                                quota_bytes, created_at, updated_at)
             VALUES (?1, 'carol', 'a', 'm', 'h', 1, 0, 0)",
            [db::new_id()],
        )?;
        Err(ApiError::bad_request("abort"))
    });
    assert!(rolled_back.is_err());
    db.with_conn(|conn| {
        assert!(db::user_by_username(conn, "carol")?.is_none());
        Ok::<_, ApiError>(())
    })
    .unwrap();
    insert_user(&db, "carol");

    // Sessions: create/authenticate/list/revoke, hashed at rest, expiry.
    let created = auth::create_session(&db, &alice_id, Some("test-agent"), Some("127.0.0.1"))
        .unwrap();
    let session = auth::authenticate(&db, &created.token).unwrap();
    assert_eq!(session.user_id, alice_id);
    assert_eq!(session.username, "Alice");
    assert_eq!(session.session_id, created.session_id);
    db.with_conn(|conn| {
        let stored: String = conn.query_row(
            "SELECT token_hash FROM sessions WHERE id = ?1",
            [&created.session_id],
            |row| row.get(0),
        )?;
        assert_ne!(stored, created.token, "raw token must not be stored");
        assert_eq!(stored, auth::hash_session_token(&created.token));
        Ok::<_, ApiError>(())
    })
    .unwrap();

    let second = auth::create_session(&db, &alice_id, None, None).unwrap();
    let listed = auth::list_sessions(&db, &alice_id, Some(&created.session_id)).unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed.iter().filter(|s| s.current).count(), 1);

    // Revoking another user's session is a no-op (IDOR guard).
    assert!(!auth::revoke_session(&db, &bob_id, &created.session_id).unwrap());
    assert!(auth::authenticate(&db, &created.token).is_ok());
    // Revoke-others keeps the named session.
    assert_eq!(
        auth::revoke_other_sessions(&db, &alice_id, &created.session_id).unwrap(),
        1
    );
    assert_eq!(
        auth::authenticate(&db, &second.token).unwrap_err().status().as_u16(),
        401
    );
    assert!(auth::authenticate(&db, &created.token).is_ok());

    // Expired sessions are rejected and cleaned up; garbage is 401.
    db.with_conn(|conn| {
        conn.execute(
            "UPDATE sessions SET expires_at = ?1 WHERE id = ?2",
            rusqlite::params![db::now_unix() - 1, created.session_id],
        )?;
        Ok::<_, ApiError>(())
    })
    .unwrap();
    assert_eq!(
        auth::authenticate(&db, &created.token).unwrap_err().status().as_u16(),
        401
    );
    assert!(auth::list_sessions(&db, &alice_id, None).unwrap().is_empty());
    for bad in ["", "nope", &"x".repeat(200)] {
        assert_eq!(
            auth::authenticate(&db, bad).unwrap_err().status().as_u16(),
            401
        );
    }
    // Logout deletion is idempotent.
    auth::delete_session_by_token(&db, "never-existed").unwrap();

    // Audit log: scoped, newest first, limit clamped.
    audit::audit(&db, Some(&alice_id), audit::actions::REGISTER, None).unwrap();
    audit::audit(&db, Some(&alice_id), audit::actions::LOGIN, None).unwrap();
    audit::audit(&db, Some(&bob_id), audit::actions::REGISTER, None).unwrap();
    let entries = audit::list_audit(&db, &alice_id, 100, 0).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].action, "login");
    assert_eq!(audit::list_audit(&db, &alice_id, 1, 0).unwrap().len(), 1);
    assert_eq!(audit::list_audit(&db, &bob_id, 100, 0).unwrap().len(), 1);

    // Time/id helpers.
    assert_eq!(db::rfc3339(0), "1970-01-01T00:00:00Z");
    assert_eq!(db::rfc3339(1_700_000_000), "2023-11-14T22:13:20Z");
    assert_ne!(db::new_id(), db::new_id());
    assert!(db::now_unix() > 1_700_000_000);
}

#[tokio::test]
async fn storage_round_trip_and_key_validation() {
    let dir = std::env::temp_dir().join(format!("umbra-storage-test-{}", db::new_id()));
    let storage = ObjectStorage::local(&dir).unwrap();
    let user = db::new_id();
    let node = db::new_id();
    let key0 = chunk_key(&user, &node, 0);
    let key1 = chunk_key(&user, &node, 1);
    assert_eq!(
        key0,
        format!("users/{user}/nodes/{node}/chunks/00000000")
    );
    assert!(key0.starts_with(&node_prefix(&user, &node)));

    storage
        .put_chunk(&key0, axum::body::Bytes::from_static(b"cipher-zero"))
        .await
        .unwrap();
    storage
        .put_chunk(&key1, axum::body::Bytes::from_static(b"cipher-one"))
        .await
        .unwrap();
    // Overwrite is idempotent (chunk re-upload).
    storage
        .put_chunk(&key0, axum::body::Bytes::from_static(b"cipher-zero-v2"))
        .await
        .unwrap();
    assert_eq!(
        storage.get_chunk(&key0).await.unwrap().as_ref(),
        b"cipher-zero-v2"
    );
    assert_eq!(storage.get_chunk(&key1).await.unwrap().as_ref(), b"cipher-one");

    // Missing objects are a typed NotFound (handlers map it to 404).
    let missing = storage
        .get_chunk(&chunk_key(&user, &node, 99))
        .await
        .unwrap_err();
    assert!(matches!(missing, StorageError::NotFound(_)), "{missing:?}");

    // Prefix delete removes exactly that node's chunks; repeating is a
    // successful no-op.
    let other_node = db::new_id();
    storage
        .put_chunk(
            &chunk_key(&user, &other_node, 0),
            axum::body::Bytes::from_static(b"keep-me"),
        )
        .await
        .unwrap();
    let deleted = storage
        .delete_prefix(&node_prefix(&user, &node))
        .await
        .unwrap();
    assert_eq!(deleted, 2);
    assert!(storage.get_chunk(&key0).await.is_err());
    assert_eq!(
        storage
            .get_chunk(&chunk_key(&user, &other_node, 0))
            .await
            .unwrap()
            .as_ref(),
        b"keep-me"
    );
    assert_eq!(
        storage.delete_prefix(&node_prefix(&user, &node)).await.unwrap(),
        0
    );

    // Traversal / malformed keys are rejected, never normalized.
    for bad in [
        "../escape",
        "users/../../etc/passwd",
        "users//nodes",
        "users/./nodes",
        "users\\windows",
        "",
        "/absolute",
    ] {
        let err = storage
            .put_chunk(bad, axum::body::Bytes::from_static(b"x"))
            .await
            .unwrap_err();
        assert!(
            matches!(err, StorageError::InvalidKey(_)),
            "{bad:?} -> {err:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn config_and_error_surface() {
    // Error mapping: stable codes, contract statuses, no internal leaks.
    let cases: Vec<(ApiError, u16, &str)> = vec![
        (ApiError::bad_request("bad"), 400, "bad_request"),
        (ApiError::Unauthorized, 401, "unauthorized"),
        (ApiError::TotpRequired, 401, "totp_required"),
        (ApiError::TotpInvalid, 401, "totp_invalid"),
        (ApiError::forbidden("no"), 403, "forbidden"),
        (ApiError::RegistrationDisabled, 403, "registration_disabled"),
        (ApiError::NotFound, 404, "not_found"),
        (ApiError::conflict("dup"), 409, "conflict"),
        (ApiError::payload_too_large("big"), 413, "payload_too_large"),
        (ApiError::QuotaExceeded, 413, "quota_exceeded"),
        (ApiError::TooManyRequests, 429, "rate_limited"),
        (
            ApiError::internal(anyhow::anyhow!("db password is hunter2")),
            500,
            "internal",
        ),
    ];
    for (err, status, code) in cases {
        assert_eq!(err.status().as_u16(), status, "{code}");
        assert_eq!(err.code(), code);
        assert!(!err.message().contains("hunter2"), "internal detail leaked");
    }

    // Config helpers without touching process env (parallel-test safe).
    let dir = std::env::temp_dir().join(format!("umbra-config-test-{}", db::new_id()));
    let config = Config {
        bind: "127.0.0.1:8080".parse().unwrap(),
        data_dir: dir.clone(),
        db_path: dir.join("nested").join("umbra.db"),
        quota_bytes: umbra_server::config::DEFAULT_QUOTA_BYTES,
        allow_register: true,
        storage: StorageKind::Local,
        s3: None,
        cookie_secure: false,
        production: false,
        behind_tls_proxy: false,
        web_dir: dir.join("missing-web"),
        web_dir_explicit: true,
    };
    assert_eq!(config.local_chunk_dir(), dir.join("chunks"));
    assert_eq!(config.resolve_web_dir(), None);
    config.ensure_dirs().unwrap();
    assert!(dir.is_dir());
    assert!(dir.join("nested").is_dir());
    let _ = std::fs::remove_dir_all(&dir);

    // S3 credentials never appear in Debug output.
    let s3 = S3Config {
        bucket: "bucket".to_string(),
        region: "eu-central-1".to_string(),
        endpoint: None,
        access_key: Some("AKIA-EXAMPLE".to_string()),
        secret_key: Some("super-secret-value".to_string()),
    };
    let debug = format!("{s3:?}");
    assert!(!debug.contains("AKIA-EXAMPLE"), "{debug}");
    assert!(!debug.contains("super-secret-value"), "{debug}");
    assert!(debug.contains("<redacted>"), "{debug}");
}
