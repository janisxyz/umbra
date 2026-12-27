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
docker-compose.yml       Fail-closed profiles: `local` (loopback) / `tls` (Caddy)
Caddyfile                Production TLS termination (edit the domain first)
scripts/verify-bundle.mjs  Out-of-band check of a deployed bundle vs. its release
docs/THREAT_MODEL.md     Assets, adversaries, mitigations, residual risks
docs/SUPPLY_CHAIN.md     Pinning, audits, SBOM, verifiable releases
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

Compose has two explicit profiles and **plain `docker compose up`
starts nothing** — deliberately fail-closed, so a production host can
never silently come up in the insecure local configuration. You must
choose:

**Local / single-machine only** (plain HTTP, loopback only):

```sh
git clone <repository-url> umbra
cd umbra
docker compose --profile local up -d --build
```

Then open <http://127.0.0.1:8080>, register the first account, and —
once your accounts exist — consider closing registration (below). This
profile publishes only `127.0.0.1:8080`, runs with
`UMBRA_ENV=development`, and session cookies are **not** `Secure`. Do
not widen the port mapping or expose it to a network: the auth verifier
and session cookie assume transport encryption, and plain HTTP beyond
loopback hands both — and the client JavaScript itself — to any network
attacker (see [SECURITY.md](SECURITY.md#mitm-what-is-prevented-detected-and-still-possible)).

**Production** (Caddy terminates TLS; the app publishes no port):

1. Edit the committed `Caddyfile`: replace `files.example.com` with your
   real domain. It must resolve to this host and ports 80/443 must reach
   it. The placeholder cannot obtain a certificate, so an unedited file
   fails closed instead of serving something insecure.
2. Start the TLS profile:

   ```sh
   docker compose --profile tls up -d --build
   ```

   Caddy obtains and renews a Let's Encrypt certificate automatically,
   serves TLS 1.2+ only, and is the **only** published service. The app
   container publishes no port at all — it is reachable only through
   Caddy on the Compose network, so plaintext access cannot bypass
   TLS/HSTS — and runs with the production trio
   `UMBRA_ENV=production`, `UMBRA_COOKIE_SECURE=1`,
   `UMBRA_BEHIND_TLS_PROXY=1` (below). No manual env/port edits are
   needed or wanted.

Enabling both profiles at once errors out (the two app services share
one container name) rather than double-running against the same volume.

Data lives in the named volume `umbra-data` (mounted at `/data` in the
container): the SQLite database and, for local storage, the encrypted
chunks. Containers run with read-only root filesystems, dropped
capabilities, and healthchecks; the app runs as a non-root user.

> `UMBRA_COOKIE_SECURE=1` marks the session cookie `Secure`, so browsers
> only send it over HTTPS. That is what you want behind TLS — but it also
> means login will not stick over plain `http://` (other than
> `localhost`, which browsers treat as trustworthy). If you log in and
> are immediately logged out again, this flag and your URL scheme
> disagree. On its own it is **not** a production deployment: production
> also requires `UMBRA_ENV=production` and `UMBRA_BEHIND_TLS_PROXY=1`,
> and the server refuses to start in production without all three
> agreeing (next sections).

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

That bare invocation is a loopback development run. For production, put
your reverse proxy (Caddy, nginx, …) in front for TLS — it must be the
only route to the origin, and must strip/overwrite `X-Forwarded-Proto`
(and `Forwarded`) rather than passing through client-supplied values —
bind the server to loopback (or firewall its port to the proxy), and
set **all three** production variables. The server is fail-closed here:
`UMBRA_ENV=production` refuses to start unless
`UMBRA_COOKIE_SECURE=1` **and** `UMBRA_BEHIND_TLS_PROXY=1` are also set,
and `UMBRA_BEHIND_TLS_PROXY=1` without `UMBRA_COOKIE_SECURE=1` is
refused in every mode. There is no native TLS listener; the proxy
declaration is how the server knows TLS exists. A minimal systemd unit:

```ini
[Unit]
Description=Umbra
After=network.target

[Service]
WorkingDirectory=/opt/umbra
ExecStart=/opt/umbra/umbra-server
Environment=UMBRA_BIND=127.0.0.1:8080
Environment=UMBRA_DATA_DIR=/var/lib/umbra
Environment=UMBRA_ENV=production
Environment=UMBRA_COOKIE_SECURE=1
Environment=UMBRA_BEHIND_TLS_PROXY=1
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
| `UMBRA_ENV` | `development` | `production` or `development` only; anything else is a startup error. Production is fail-closed: it refuses to start without both variables below. |
| `UMBRA_COOKIE_SECURE` | `0` | `1` marks session/CSRF cookies `Secure` (HTTPS only). Required in production; `0` exists for loopback development and the server warns loudly when it is off. Alone it does not enable HSTS or production checks. |
| `UMBRA_BEHIND_TLS_PROXY` | `0` | `1` declares that a TLS-terminating reverse proxy fronts this process, is the only route to it, and overwrites forwarding headers. Required in production; refused without `UMBRA_COOKIE_SECURE=1`. Only under this declaration (in production) are HSTS / CSP `upgrade-insecure-requests` emitted and forwarded-proto headers consulted — a forwarded non-HTTPS scheme is then refused with `426`. Never set it if the origin is directly reachable: anyone could spoof `X-Forwarded-Proto: https`. |
| `UMBRA_STORAGE` | `local` | Chunk storage backend: `local` (under `UMBRA_DATA_DIR`) or `s3`. |
| `UMBRA_S3_BUCKET` | — | Bucket name. Required when `UMBRA_STORAGE=s3`. |
| `UMBRA_S3_REGION` | — | Bucket region. Required when `UMBRA_STORAGE=s3`. |
| `UMBRA_S3_ENDPOINT` | — | Custom endpoint for S3-compatible providers (MinIO, Backblaze B2, Cloudflare R2, …). Omit for AWS S3. Must be `https://`; plain `http://` is refused (loopback endpoints only outside production). |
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
4. Confirm you are on the production shape before using it from anywhere
   but localhost: TLS in front (Compose `--profile tls`, or your own
   proxy as the only route to a loopback-bound origin) **and**
   `UMBRA_ENV=production` + `UMBRA_COOKIE_SECURE=1` +
   `UMBRA_BEHIND_TLS_PROXY=1`. `UMBRA_COOKIE_SECURE=1` alone is not
   production.
5. Verify the deployed bundle against the release fingerprint (next
   section) before entering a password you care about.
6. Set up backups (below) and test a restore before you need it.

## Verifying the deployed bundle

Umbra's encryption runs in JavaScript the server delivers, so "is the
served bundle the release I think it is?" is a real question, not
ceremony. The build pins every JS/CSS asset (including `theme-init.js`)
with a SHA-384 Subresource Integrity hash in `index.html`, emits
`web/dist/integrity.json`, and the server exposes the same per-file
hashes at `GET /.well-known/umbra-integrity.json`. SRI makes the
*browser* refuse an asset that was tampered with independently of
`index.html`; it cannot authenticate `index.html` itself, because the
hashes live in it. That last step needs an out-of-band anchor: the
**bundle fingerprint published with the release** (GitHub release
notes), checked with the bundled script from a checkout you trust:

```sh
# 1. Get the fingerprint from the release notes for the exact version
#    deployed — NOT from the server being checked. A fingerprint fetched
#    from the deployment proves only self-consistency.
# 2. Run the verifier (Node 22+; TLS verification is always on, there is
#    no --insecure; plain http:// is refused except on loopback):
node scripts/verify-bundle.mjs https://files.example.com \
    --fingerprint sha384-<from the release notes> --strict-headers
# Exit 0 + "OK: deployed bundle matches…" = the index page and every
# script/style asset it references hash to the release fingerprint.
# Exit 1 = mismatch: do not enter your password; investigate first.
# Exit 2 = the check itself could not run (network, bad arguments…).
```

Weaker variants, for completeness: with no `--fingerprint` the script
compares against the deployment's own served `integrity.json`, and
`--integrity <file-or-url>` compares against a manifest you supply
(use a local file obtained with the release, not a URL on the server
being checked, for this to mean anything). Both detect a corrupted or
partially-tampered deploy; neither detects a server/MITM that rewrites
the bundle and its manifest consistently. Only the release fingerprint
(or a release `integrity.json` obtained out-of-band) does that — and
only at the moment you run it, from the network position you run it
from. It does not prove the server will serve the same bytes to your
browser tomorrow, or to anyone else. See
[SECURITY.md](SECURITY.md#verifying-a-deployment-before-you-trust-it)
for the full procedure and limits.

**Publishing a fingerprint (maintainers / self-builders).** For every
release, publish in the release notes — i.e. somewhere a user can read
without trusting the deployment — the bundle fingerprint and that
build's `integrity.json`, alongside artifact checksums/SBOMs
([docs/SUPPLY_CHAIN.md](docs/SUPPLY_CHAIN.md)). Produce the fingerprint
from a build you trust, never by blessing an unknown deployment:

```sh
# Against a trusted local build of the release tag:
docker compose --profile local up -d --build   # or serve web/dist locally
node scripts/verify-bundle.mjs http://127.0.0.1:8080 --print
# → "bundle fingerprint: sha384-…"  (publish this exact string)
```

A fingerprint nobody publishes verifies nothing; a fingerprint
published only on the deployment itself is decoration.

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
# Stop the profile you actually run (plain `docker compose` has no
# services; the production app service is `umbra-prod`):
docker compose --profile tls stop umbra-prod   # or: --profile local stop umbra
docker run --rm -v umbra-data:/data -v "$PWD":/backup alpine \
    tar czf /backup/umbra-backup-$(date +%F).tar.gz -C /data .
docker compose --profile tls start umbra-prod  # or: --profile local start umbra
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
- **The server serves the client.** A malicious or compromised server —
  or a network attacker with a valid certificate for the domain — can
  ship backdoored JavaScript that captures your password or keys at next
  login. Zero-knowledge protects data at rest from a passive server; it
  cannot protect you from an actively malicious one serving the app.
  SRI pins assets to `index.html`, and `scripts/verify-bundle.mjs`
  against a release fingerprint published out-of-band detects a bundle
  that is not the release (above) — but neither turns web delivery into
  a verified standalone client, and an attacker who controls the server
  can serve the genuine bundle to your check and a backdoored one to
  your browser. Self-hosting code you have reviewed is the structural
  mitigation. See the [threat model](docs/THREAT_MODEL.md).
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
