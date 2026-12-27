# Umbra

Zero-knowledge, self-hosted file hosting. Files are encrypted in your
browser before upload; the server stores only ciphertext and never sees
your password, your file keys, your filenames, or your folder structure.

Umbra is a single Rust binary (`umbra-server`) plus a static web bundle.
It runs on one small machine with an embedded SQLite database, and stores
encrypted chunks either on local disk or in any S3-compatible bucket.

> **Read this first:** zero-knowledge means exactly that. If you lose your
> password *and* your recovery key, your files are gone — nobody, including
> the server operator, can decrypt them or reset your account. See
> [SECURITY.md](SECURITY.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
> for the full security model and its honest limits.

## What it does

- **Client-side encryption.** Every file gets a random AES-256-GCM key,
  wrapped with a master key derived from your password in the browser
  (WebCrypto only, no custom primitives). Filenames, MIME types, sizes and
  the folder tree live in encrypted metadata; the server sees a flat list
  of opaque nodes with ciphertext sizes and timestamps.
- **Resumable chunked uploads.** Plaintext is split into 4 MiB chunks,
  each encrypted separately (random IV, AAD bound to file id + chunk
  index), so interrupted uploads resume instead of restarting.
- **Share links.** A share link carries the file key in the URL fragment
  (`#/s/<shareId>.<key>`). Fragments are never sent to the server, so
  anyone with the link can decrypt — and the server still cannot. Shares
  can expire and can additionally be password-protected.
- **Accounts.** Username + password (the password itself never leaves the
  browser; see below), optional TOTP two-factor, session management,
  audit log, per-user quota, and an optional 256-bit recovery key shown
  once at registration.
- **Self-hosting without ceremony.** One binary, SQLite, local disk or
  S3. No external database, cache, queue, or Node runtime in production.

## Architecture

```
┌────────────────────────────── Browser ──────────────────────────────┐
│  React SPA (web/)                                                    │
│                                                                      │
│  password ──PBKDF2-HMAC-SHA256, 600k iters, distinct salts──┬─► masterKey
│                                                             │   (AES-256-GCM
│                                                             │    + AES-KW)
│                                                             └─► authVerifier
│                                                                 (sent over
│                                                                  TLS only)
│  file ──► 4 MiB chunks ──AES-256-GCM(fileKey, IV, AAD)──► ciphertext │
│  fileKey ──AES-KW(masterKey)──► wrappedKey                           │
│  metadata {name, mime, size, parentId, …} ──AES-GCM(masterKey)──► ct │
│  share link: key material travels in the URL #fragment only          │
└──────────────────────────────┬───────────────────────────────────────┘
                               │ HTTPS (JSON API + raw chunk bytes)
                               │ session cookie + CSRF header
┌──────────────────────────────▼───────────────────────────────────────┐
│  umbra-server (Rust, Axum)                                           │
│  auth · nodes · resumable uploads · shares · quota · audit · CSP     │
│  stores: Argon2id(verifier), wrapped keys, encrypted metadata,       │
│          ciphertext chunks, salts, timestamps, sizes                 │
│  never stores: password, masterKey, fileKeys, filenames, plaintext   │
└───────────────┬──────────────────────────────────┬───────────────────┘
                │                                  │
        ┌───────▼────────┐               ┌─────────▼─────────────────┐
        │ SQLite         │               │ Chunk storage             │
        │ data/umbra.db  │               │ local disk (data dir)     │
        │ users, nodes,  │               │ or S3-compatible bucket   │
        │ shares,        │               │ (object_store)            │
        │ sessions, audit│               │                           │
        └────────────────┘               └───────────────────────────┘
```

### Repository layout

```
server/                  Rust crate — the umbra-server binary (Axum + rusqlite)
web/                     Vite + React + TypeScript frontend (builds to web/dist)
Dockerfile               Multi-stage image: web build → server build → slim runtime
docker-compose.yml       One-service deployment (+ optional Caddy TLS profile)
docs/THREAT_MODEL.md     Assets, adversaries, mitigations, residual risks
SECURITY.md              Security model and vulnerability reporting
```

## Stack choices

### Rust (Axum) + static SPA, not Next.js

Zero-knowledge crypto is client-only by definition: the server must never
receive keys or plaintext, so there is nothing useful for server-side
rendering to render. A Next.js deployment would add a Node runtime, a
second process to supervise, and a larger attack surface to every
self-hosted install, in exchange for SSR the product cannot use. Instead,
the frontend is a static Vite build (`web/dist`) served by the same Axum
binary that serves the API — one process, one port, one thing to put
behind TLS. Rust gives a small static-ish binary, memory safety on the
network-facing side, and `rusqlite` with bundled SQLite, so there is no
database server to install or back up separately.

The honest cost: the deliverable is "one binary **plus** the `web/dist`
assets", not a literally single file. The Docker image bundles both; the
bare-binary install below keeps them side by side.

### PBKDF2-HMAC-SHA256, not Argon2-wasm

Key derivation in the browser uses PBKDF2-HMAC-SHA256 with 600,000
iterations (the OWASP recommendation) and a separate 16-byte random salt
per purpose (master key vs. auth verifier). Argon2id is the stronger KDF
on paper — memory-hardness raises the cost of offline guessing — but in a
browser it means shipping a WASM implementation: extra supply-chain
surface to audit and pin, and a CSP that must allow `wasm-unsafe-eval`.
PBKDF2 is native WebCrypto, implemented and reviewed by the browser
vendor, with no extra code in the trust path.

The tradeoff is real and worth stating plainly: PBKDF2 is not
memory-hard, so a leaked database (which contains an Argon2id hash of
your auth verifier — see [SECURITY.md](SECURITY.md)) gives an attacker an
offline password-guessing oracle that GPUs attack efficiently. The
600,000-iteration work factor and a strong, unique password are what
stand in the way. If your threat model assumes database leaks and weak
passwords, use a long passphrase.

### The rest

- **SQLite (bundled)** — the metadata workload is small; one file to back
  up with the chunks. Not built for multi-instance horizontal scaling.
- **`object_store`** — one storage abstraction for local disk and
  S3-compatible object storage, chosen by environment variable.
- **WebCrypto only** — AES-256-GCM, AES-KW, PBKDF2, SHA-256. No
  hand-rolled primitives, no JS crypto library in the trust path.

## Self-hosting

### Option A: Docker Compose (recommended)

Requirements: Docker with the Compose plugin.

```sh
git clone <repository-url> umbra
cd umbra
docker compose up -d --build
```

Then open <http://localhost:8080>, register the first account, and —
once your accounts exist — consider closing registration (below).

Data lives in the named volume `umbra-data` (mounted at `/data` in the
container): the SQLite database and, for local storage, the encrypted
chunks. The container runs as a non-root user, drops all capabilities,
and has a healthcheck against `GET /api/health`.

**Before exposing it to a network, put TLS in front of it.** Umbra's
auth verifier and session cookie assume transport encryption. Either use
your existing reverse proxy, or the bundled Caddy profile:

1. Create a `Caddyfile` next to `docker-compose.yml`:

   ```
   files.example.com {
       reverse_proxy umbra:8080
   }
   ```

2. In `docker-compose.yml`, set `UMBRA_COOKIE_SECURE: "1"` on the
   `umbra` service and remove its `ports:` mapping so it is only
   reachable through Caddy.
3. Start with the TLS profile:

   ```sh
   docker compose --profile tls up -d --build
   ```

   Caddy obtains and renews a Let's Encrypt certificate automatically
   (ports 80/443 must reach the host, and `files.example.com` must
   resolve to it).

> `UMBRA_COOKIE_SECURE=1` marks the session cookie `Secure`, so browsers
> only send it over HTTPS. That is what you want behind TLS — but it also
> means login will not stick over plain `http://` (other than
> `localhost`, which browsers treat as trustworthy). If you log in and
> are immediately logged out again, this flag and your URL scheme
> disagree.

### Option B: bare binary

Requirements to build: a stable Rust toolchain and Node.js 22+ (build
time only; Node is not needed to run Umbra).

```sh
git clone <repository-url> umbra
cd umbra

# Build the frontend into web/dist
npm --prefix web ci
npm --prefix web run build

# Build the server
cargo build --release --manifest-path server/Cargo.toml
```

Install the binary and the web bundle side by side, then run from that
directory (the server looks for `web/dist` relative to the working
directory, then relative to the executable; `UMBRA_WEB_DIR` overrides
both):

```sh
mkdir -p /opt/umbra/web
cp server/target/release/umbra-server /opt/umbra/
cp -r web/dist /opt/umbra/web/dist
cd /opt/umbra
UMBRA_BIND=127.0.0.1:8080 ./umbra-server
```

Put your reverse proxy (Caddy, nginx, …) in front for TLS and set
`UMBRA_COOKIE_SECURE=1`. A minimal systemd unit:

```ini
[Unit]
Description=Umbra
After=network.target

[Service]
WorkingDirectory=/opt/umbra
ExecStart=/opt/umbra/umbra-server
Environment=UMBRA_BIND=127.0.0.1:8080
Environment=UMBRA_DATA_DIR=/var/lib/umbra
Environment=UMBRA_COOKIE_SECURE=1
User=umbra
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/umbra

[Install]
WantedBy=multi-user.target
```

(Create the `umbra` user and `/var/lib/umbra` owned by it first.)

### Configuration

All configuration is via environment variables; there is no config file.

| Variable | Default | Meaning |
|---|---|---|
| `UMBRA_BIND` | `127.0.0.1:8080` | Address/port to listen on. The Docker image sets `0.0.0.0:8080` inside the container. Bind to localhost and proxy if anything else shares the host. |
| `UMBRA_DATA_DIR` | `./data` | Directory for the database and (local storage) chunks. Created if missing. |
| `UMBRA_DB` | `<UMBRA_DATA_DIR>/umbra.db` | SQLite database path. Set explicitly if you move the DB out of the data dir. |
| `UMBRA_WEB_DIR` | `web/dist` | Built frontend directory, relative to the working directory, then the executable directory. |
| `UMBRA_QUOTA_BYTES` | `10737418240` (10 GiB) | Per-user storage quota in bytes (ciphertext). Applies to every account. |
| `UMBRA_ALLOW_REGISTER` | `1` | Set to `0` to disable public registration once your accounts exist. |
| `UMBRA_COOKIE_SECURE` | `0` | Set to `1` behind TLS so the session cookie is `Secure`. `0` exists for localhost development; the server warns loudly when it is off. |
| `UMBRA_STORAGE` | `local` | Chunk storage backend: `local` (under `UMBRA_DATA_DIR`) or `s3`. |
| `UMBRA_S3_BUCKET` | — | Bucket name. Required when `UMBRA_STORAGE=s3`. |
| `UMBRA_S3_REGION` | — | Bucket region. Required when `UMBRA_STORAGE=s3`. |
| `UMBRA_S3_ENDPOINT` | — | Custom endpoint for S3-compatible providers (MinIO, Backblaze B2, Cloudflare R2, …). Omit for AWS S3. |
| `UMBRA_S3_ACCESS_KEY` | — | Access key id for the bucket; set together with the secret key, or omit both to use ambient credentials (e.g. an instance role). Scope it to this bucket only. |
| `UMBRA_S3_SECRET_KEY` | — | Secret access key, paired with the access key. Inject via your secret manager or an env file with tight permissions; never commit it. |

Example S3 deployment (Compose `environment:` or your shell):

```sh
UMBRA_STORAGE=s3
UMBRA_S3_BUCKET=my-umbra-chunks
UMBRA_S3_REGION=eu-central-1
UMBRA_S3_ENDPOINT=https://s3.example-provider.com
UMBRA_S3_ACCESS_KEY=...
UMBRA_S3_SECRET_KEY=...
```

Chunks in S3 are ciphertext like everywhere else; the bucket operator
learns object sizes and access timing, nothing about contents. The
SQLite database still lives on the server host and is just as critical
to back up (below).

### First-run checklist

1. Start Umbra, register your account(s), save the recovery key somewhere
   offline when it is shown.
2. Enable TOTP in settings.
3. Set `UMBRA_ALLOW_REGISTER=0` and restart, unless you intend to run a
   public instance.
4. Confirm TLS is in front and `UMBRA_COOKIE_SECURE=1` before using it
   from anywhere but localhost.
5. Set up backups (next section) and test a restore before you need it.

## Backups

An Umbra instance is two things, and you need **both**, from the same
point in time:

1. **The SQLite database** (`umbra.db`) — accounts, salts, wrapped file
   keys, encrypted metadata, share records, sessions, audit log.
2. **The chunk storage** — the local data directory, or the S3 bucket.

The database without the chunks is a catalogue of files that no longer
exist; chunks without the database are undecryptable ciphertext with no
wrapped keys and no metadata. Losing either loses everything, and
zero-knowledge means there is no support desk to call.

A simple, consistent local backup (briefly stopping writes is the
simplest way to get a matching pair):

```sh
docker compose stop umbra
docker run --rm -v umbra-data:/data -v "$PWD":/backup alpine \
    tar czf /backup/umbra-backup-$(date +%F).tar.gz -C /data .
docker compose start umbra
```

Notes:

- If you cannot stop the service, use SQLite's online backup
  (`sqlite3 umbra.db ".backup umbra-backup.db"`) and snapshot the chunk
  store immediately after; a chunk written between the two may be
  missing or orphaned, which shows up as a file that fails to download
  or wasted space, respectively.
- With S3 storage, enable bucket versioning and back up the database on
  the same schedule; restore both to the same point in time.
- Backups contain wrapped keys and verifier hashes: treat them as
  sensitive. Encrypt them at rest (e.g. `age`, restic, borg) and keep at
  least one copy off the host.
- Your password and recovery key are **not** in any backup. Store the
  recovery key separately from the backups.
- Test restores: start a throwaway instance from the backup, log in, and
  download a file end-to-end. An untested backup is a hope, not a backup.

To restore: stop Umbra, replace the data directory contents (and bucket
contents, for S3) with the backup, start Umbra, log in.

## Honest limitations

- **No password recovery.** Password + recovery key both lost = data
  lost. This is the design, not a bug.
- **The server serves the client.** A malicious or compromised server can
  ship backdoored JavaScript that captures your password or keys at next
  login. Zero-knowledge protects data at rest from a passive server; it
  cannot protect you from an actively malicious one serving the app.
  Self-hosting code you have reviewed is the mitigation. See the
  [threat model](docs/THREAT_MODEL.md).
- **Auth is a verifier, not SRP/OPAQUE.** Your password never leaves the
  browser, but the derived verifier sent at login is password-equivalent
  *for logging in* (not for decryption) if captured. TLS and rate
  limiting mitigate; the details are in [SECURITY.md](SECURITY.md).
- **Metadata leakage.** The server sees usernames, node counts and kinds
  (file vs. folder), ciphertext sizes, timestamps, share existence and
  expiry, and access patterns. It does not see names, contents, or tree
  structure.
- **PBKDF2, not Argon2**, in the browser (justified above). Weak
  passwords are guessable offline if the database leaks.
- **Single instance.** SQLite + one process. No clustering, no
  multi-writer, no built-in TLS (use a reverse proxy), no email flows
  (no password reset, no invites).
- **No deduplication or compression** — ciphertext does not dedupe, and
  compressing after encryption does nothing. Quota counts ciphertext.
- **Share links are bearer credentials.** Anyone holding the full link
  can decrypt until the share expires or is deleted. Password-protected
  shares and short expiries reduce, not eliminate, this.
- **Pre-1.0.** Expect schema and API changes between versions; back up
  before upgrading.

## Development

Requirements: stable Rust, Node.js 22+.

```sh
# Terminal 1 — API server on 127.0.0.1:8080
cargo run --manifest-path server/Cargo.toml

# Terminal 2 — frontend dev server (Vite) with hot reload,
# http://127.0.0.1:5173, proxying /api to the server on :8080
npm --prefix web ci
npm --prefix web run dev
```

For a production-like run, build the frontend (`npm --prefix web run
build`) and let the server serve `web/dist` itself.

Checks (the same ones CI runs):

```sh
cargo fmt --manifest-path server/Cargo.toml -- --check
cargo clippy --manifest-path server/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path server/Cargo.toml

npm --prefix web ci
npm --prefix web exec tsc -- --noEmit
npm --prefix web test
npm --prefix web run build

docker build -t umbra .
```

Health check: `curl http://127.0.0.1:8080/api/health` →
`{"ok":true,"version":"..."}`.

## License

MIT — see [LICENSE](LICENSE).
