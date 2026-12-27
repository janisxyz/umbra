# Security policy and model

Umbra is zero-knowledge file hosting: encryption and decryption happen in
the browser, and the server stores only ciphertext. This document states
precisely what that does and does not guarantee. The adversary-by-adversary
analysis is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Security model in one paragraph

Your password never leaves your browser. From it, the client derives two
independent values with PBKDF2-HMAC-SHA256 (600,000 iterations, separate
16-byte random salts): a **master key** that wraps per-file keys and
encrypts metadata, and an **auth verifier** that is sent to the server
over TLS at registration/login and stored only as an Argon2id hash. Each
file has a random AES-256-GCM file key; content is encrypted in 4 MiB
chunks with random IVs and AAD bound to the file id and chunk index, and
the file key is wrapped (AES-KW) under the master key. Filenames, MIME
types, sizes and folder structure exist only inside metadata encrypted
under the master key. Share links carry key material in the URL fragment,
which browsers never send to servers. All cryptography is WebCrypto
(AES-256-GCM, AES-KW, PBKDF2, SHA-256); there are no custom primitives
and no third-party crypto library in the trust path.

## What the server can and cannot see

| The server **can** see | The server **cannot** see |
|---|---|
| Username, account creation time | Your password |
| Salts, and the Argon2id hash of your auth verifier | Your master key or any file key |
| Number of nodes, and whether each is a file or folder | Filenames, MIME types, folder structure |
| Ciphertext sizes (hence approximate plaintext sizes) | File contents |
| Node/share creation, modification and expiry timestamps | Share-link key material (URL fragment) |
| Wrapped file keys and encrypted metadata (opaque blobs) | Anything inside a password-protected share |
| Share existence, expiry, and download timing/counts | — |
| IP addresses, request timing, quota usage | — |
| Session token hashes, TOTP secret (if enabled), audit events | — |

Two consequences worth internalising:

- **Size and timing are metadata too.** An observer of the server or the
  database can tell how many files you have, roughly how big each is,
  and when you access them. Umbra does not pad files or hide access
  patterns.
- **TOTP secrets are stored server-side** (the server must verify codes),
  so a database leak exposes them. TOTP protects against a stolen
  password/verifier, not against a leaked database. It is a second factor
  for login; it plays no role in decryption.

## Authentication: the honest version

Umbra does **not** use SRP or OPAQUE. The protocol is:

1. The client derives the auth verifier from your password and a
   server-provided salt, and sends the verifier to the server over TLS.
2. The server compares it against the stored Argon2id hash
   (constant-time comparison) and issues a session cookie.
3. The session token is 256-bit random, stored server-side only as a
   SHA-256 hash, in an `HttpOnly`, `SameSite=Lax` cookie (`Secure` when
   `UMBRA_COOKIE_SECURE=1`). Mutations additionally require a CSRF header
   matching a companion cookie.

What this means:

- **A captured verifier is password-equivalent for login.** Anyone who
  obtains your verifier in transit or from a compromised client can log
  in as you (subject to TOTP). They still cannot decrypt your files —
  decryption needs the master key, which is derived with a different
  salt and never transmitted — but they can delete files, create shares
  of ciphertext they cannot read, and exhaust quota. This is why TLS is
  not optional outside localhost, and why auth endpoints are rate
  limited (10/min/IP).
- **A database leak is an offline-guessing oracle.** The stored
  Argon2id(verifier) hash lets an attacker test password guesses
  offline: guess → PBKDF2 (600k iterations) → verifier → Argon2id check.
  That is comparable to leaking a well-hashed password database — the
  work factors slow guessing, they do not prevent it. A long, unique
  passphrase is the real defence. Note the asymmetry: even a cracked
  password only helps if the attacker also has the ciphertext; and
  cracking is per-account, since salts are per-user and per-purpose.
- **No user enumeration (as far as the API shape goes).** Login start
  returns deterministic fake salts for unknown usernames, in the same
  shape as real ones, and failure paths burn a dummy Argon2 verification
  so unknown-user and wrong-verifier failures cost the same work. This
  removes the obvious oracle; it is not a proof that no timing or
  behavioural side channel exists.
- **Crypto parameters are pinned, never negotiated.** KDF iterations
  (600,000), hash (SHA-256), key/salt/IV sizes, chunk size and the exact
  shapes of salts and wrapped keys are client-side constants. The
  protocol never sends them, and the client rejects a server response
  that tries to supply weaker/different values (a downgrade tripwire),
  as well as malformed or wrong-length salts/wraps, before deriving
  anything. Server-side, stored Argon2id verifier hashes are likewise
  checked against pinned parameter floors — a downgraded stored hash
  fails closed instead of verifying cheaply. This stops a
  server/MITM that can only tamper with API responses from quietly
  weakening derivation; it does not stop one that can replace the
  client JavaScript itself (below).
- **TOTP, where enabled, is required — not optional — on the sensitive
  flows** (login, password change, disabling/replacing the factor), a
  code is single-use (replay of an accepted code is rejected), the
  stored secret must be exactly full-length or verification fails
  closed, and sessions rotate on privilege changes so a pre-change
  session token does not silently carry over. None of this makes TOTP
  survive a database leak (above): it raises the bar for a stolen
  verifier/session, nothing more.
- **Recovery key.** At registration you may generate a random 256-bit
  recovery key, shown once. A copy of the master key wrapped under it is
  stored server-side. Whoever holds the recovery key can decrypt
  everything, so treat it like the password. Without password *or*
  recovery key, data is unrecoverable — by design.

### Why PBKDF2 and not Argon2 in the browser

Argon2id is memory-hard and would raise offline-guessing cost further,
but in the browser it requires shipping a WASM implementation: more
supply-chain surface in the most sensitive code path, and a CSP that must
allow `wasm-unsafe-eval`. PBKDF2-HMAC-SHA256 at 600,000 iterations
(OWASP's recommendation) is native WebCrypto. We chose the smaller,
vendor-reviewed trust path and documented the cost: PBKDF2 is not
memory-hard, so password strength matters more. (The server-side hash of
the verifier *is* Argon2id, where no WASM is needed.)

## Transport and browser hardening

- **TLS is required** for any non-loopback deployment; Umbra itself
  serves plain HTTP and expects a reverse proxy (the README's Compose
  `--profile tls` Caddy setup, TLS 1.2+, or your own) to terminate TLS
  as the only route to the origin. Production is fail-closed:
  `UMBRA_ENV=production` refuses to start unless
  `UMBRA_COOKIE_SECURE=1` **and** `UMBRA_BEHIND_TLS_PROXY=1` are set,
  and the proxy flag without `Secure` cookies is refused in every mode.
  `UMBRA_COOKIE_SECURE=1` alone is not a production deployment and
  enables neither HSTS nor the production checks. Plain
  `docker compose up` starts nothing; `--profile local` is loopback
  HTTP development only.
- **HSTS is emitted by the app, production-only:**
  `Strict-Transport-Security: max-age=63072000; includeSubDomains;
  preload`, and only when production TLS is explicitly declared
  (`UMBRA_ENV=production` + `UMBRA_BEHIND_TLS_PROXY=1`) — never inferred
  from `UMBRA_COOKIE_SECURE` alone or from request headers, and never
  over plaintext local HTTP. (The bundled Caddyfile also sets an HSTS
  header at the TLS edge, so proxy-generated errors are covered; it is
  not "the proxy's job instead".) The value is preload-*ready*; that is
  not the same as being on browsers' preload lists, which requires a
  separate submission — until then, a browser's first-ever visit is
  still trust-on-first-use (below). Production CSP also adds
  `upgrade-insecure-requests`. In production, if the declared proxy
  reports a forwarded scheme other than HTTPS, the request is refused
  with `426` rather than served or redirected; forwarded headers are
  consulted only under that declaration, and the proxy must
  strip/overwrite them — if the origin is directly reachable, they are
  spoofable and the declaration is a lie.
- **Content-Security-Policy:** `default-src 'self'; script-src 'self';
  script-src-attr 'none'; style-src 'self'; style-src-elem 'self';
  style-src-attr 'unsafe-inline'; img-src 'self' data: blob:;
  connect-src 'self'; font-src 'self'; object-src 'none';
  base-uri 'none'; frame-ancestors 'none'; form-action 'self';
  worker-src 'none'; frame-src 'none'; media-src 'self' blob:;
  manifest-src 'self'` (plus `upgrade-insecure-requests` in
  production), with `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy:
  same-origin`, `Cross-Origin-Embedder-Policy: require-corp`,
  `Cross-Origin-Resource-Policy: same-origin`, `X-Frame-Options: DENY`,
  and a `Permissions-Policy` denying the powerful features the app does
  not use (camera, microphone, geolocation, payment, USB, …). The one
  residual exception is `style-src-attr 'unsafe-inline'`: the SPA uses
  React inline `style` attributes pervasively, so the exception is
  scoped to style *attributes* — `<style>` elements, external
  stylesheets and all scripts remain same-origin-only, with no inline
  scripts or event handlers. It is a real, if narrow, weakening (an
  injection that can set attributes could restyle/UI-redress; it cannot
  run script) and removing it needs a frontend refactor. No third-party
  scripts, fonts, or analytics — an XSS here would be catastrophic (it
  could read keys from memory), so the CSP is deliberately strict and
  the app loads nothing cross-origin; the build fails if the bundle
  references an external script/style.
- **Cache policy:** API responses, HTML (the app shell, including share
  pages) and errors are `Cache-Control: no-store`, so a redeploy's new
  SRI hashes are picked up immediately and authenticated responses are
  not left in shared/browser caches; hashed build assets are immutable.
  This is hygiene, not a MITM defence: it stops stale-shell confusion,
  not a live attacker.
- **Bundle integrity (SRI + manifest):** the build injects SHA-384
  `integrity` attributes for every built JS/CSS asset (including
  `theme-init.js`) into `index.html`, emits `dist/integrity.json`, and
  the server serves per-file SHA-384 hashes at
  `GET /.well-known/umbra-integrity.json`. See the MITM section for
  exactly what this does and does not prove.
- **Storage transport:** an S3 endpoint must be `https://`; plain
  `http://` endpoints are refused (loopback only, outside production),
  so ciphertext and bucket credentials are not sent in the clear to a
  storage provider. The chunks are ciphertext either way; this protects
  credentials and metadata, and is not a substitute for TLS to users.
- **Rate limits:** auth endpoints 10/min/IP, public share endpoints
  60/min/IP.
- **Logs** never contain request bodies, verifiers, keys, or filenames.
- **Share links:** key material lives in the URL fragment. Fragments are
  not sent in HTTP requests, not written to server logs, and — with
  `Referrer-Policy: no-referrer` — not leaked via referrers. They *are*
  visible to anyone you send the link to, in browser history, and in any
  screenshot or chat log containing the link. Password-protected shares
  wrap the payload under a PBKDF2-derived key so the link alone is not
  enough; the password must travel by a different channel to mean
  anything.

## MITM: what is prevented, detected, and still possible

"MITM" covers several different attackers, and the honest answer
differs by which one. Assume a production deployment (TLS proxy as the
only route, the fail-closed production trio set) unless stated.

### Prevented (assuming TLS is deployed and the certificate is valid)

- **Passive sniffing** of the verifier, session cookie, ciphertext and
  metadata in transit: TLS confidentiality. A network observer still
  sees destination, timing and approximate sizes (metadata leakage,
  below).
- **Cookie theft over plain HTTP:** `Secure` session/CSRF cookies are
  not sent over `http://`; HSTS (after a first trusted visit, or via
  preload if the operator submits the domain) stops downgrade to HTTP
  for the host; a forwarded non-HTTPS scheme reaching the app in
  production is refused (`426`); the production app publishes no
  plaintext port to bypass the proxy.
- **Asset-only tampering:** if an attacker can alter a JS/CSS asset but
  not `index.html` (a corrupted/mirrored asset, a partial deploy, a
  storage-level swap), the browser refuses it — its SHA-384 will not
  match the SRI hash pinned in the shell.
- **Crypto downgrade via API responses:** parameters are pinned in the
  client and server-supplied weaker values are rejected (above), so
  tampering with salts/parameters in transit or from a
  response-tampering server cannot quietly reduce KDF work, swap the
  hash, or shrink keys/salts/wraps below their exact shapes. Stored
  Argon2id hashes and TOTP secrets are likewise pinned server-side.
- **User enumeration via the login API shape**, and share-link key
  leakage via referrers/logs (fragment transport + `no-referrer`):
  see above. These remove specific oracles; they do not make the
  service anonymous or side-channel-free.

### Detected (not prevented — someone must look, and act)

- **A deployed bundle that is not the release:** comparing the served
  `index.html` + assets against the bundle fingerprint published with
  the release (GitHub release notes), using
  `scripts/verify-bundle.mjs`, detects a backdoored or substituted
  bundle — *if* the fingerprint was obtained out-of-band, *if* the
  check is run from a network position the attacker does not also
  control, and *at the moment it is run*. Comparing against the
  deployment's own `integrity.json` /
  `/.well-known/umbra-integrity.json` detects only inconsistency
  (corruption, partial tampering), because whoever rewrites the bundle
  can rewrite the manifest to match.
- **Rollback/replay of older valid state, best-effort:** the client
  remembers per-account watermarks (newest `updatedAt` seen per node,
  plus deletion tombstones) in `localStorage` and refuses a listing
  that regresses below them. This catches an honest restore-from-backup
  and naive replay. It is **not** a cryptographic guarantee: clearing
  site data, a fresh browser or private mode resets it, `updatedAt` is
  server-asserted (a malicious server can lie it forward while rolling
  ciphertext back), and there is no server-signed version counter.
  AES-GCM still detects *tampered* ciphertext; rollback to an older
  *valid* state is exactly what it cannot see.
- **Tampered ciphertext/metadata** fails AES-GCM/AES-KW authentication
  on the client rather than decrypting to attacker-chosen plaintext.

### Still possible, and why

- **MITM with a valid certificate for your domain** (compromised or
  coerced CA, mis-issuance, a locally-installed root, DNS+ACME
  hijack), **a compromised server, or a compromised operator** can
  serve a backdoored `index.html` *and* matching backdoored JS
  consistently. SRI does not stop this: the SRI hashes are anchored in
  `index.html`, so whoever rewrites the shell rewrites the hashes.
  Headers do not stop it either: CSP/HSTS are assertions by the same
  origin being impersonated. The only counter is out-of-band bundle
  verification (above) — which such an attacker can still evade by
  serving the genuine bundle to the verifier's requests and the
  backdoored one to the victim's browser (different IP, user-agent,
  timing, or simply after the check). Treat verification as detection
  with a window, not as a proof of future or universal honesty.
- **First-visit trust-on-first-use (TOFU):** HSTS only protects a
  browser that has already visited over trusted HTTPS (unless the
  domain is actually on the preload list — the header being
  preload-ready does not put it there), and bundle verification only
  helps if run before the first password entry. A first visit over a
  hostile network with a forged-but-accepted certificate is not
  distinguishable by the app.
- **Malicious-server JavaScript is inherent to web-delivered
  zero-knowledge.** The party storing your ciphertext also supplies,
  on every load, the code that handles your password and keys. No
  header, SRI hash or in-page check changes that trust root; a client
  obtained and verified out-of-band (signed standalone app) would, and
  Umbra does not currently provide one. Self-hosting reviewed code is
  the structural mitigation, which is why this matters most for users
  of someone else's instance.
- **Verifier capture remains login-equivalent** (not
  decryption-equivalent): anyone who captures the auth verifier — via
  a compromised client, a backdoored bundle, or a TLS failure — can
  log in as you subject to TOTP, delete data and exhaust quota, but
  cannot derive the master key from it. TLS, `Secure` cookies and
  rate limiting shrink the capture surface; the verifier design (not
  SRP/OPAQUE) is why capture matters at all.
- **Metadata leakage:** destination, connection timing, request sizes,
  and — to the server itself — usernames, node counts/kinds, ciphertext
  sizes, timestamps, share existence/expiry and access patterns. TLS
  hides content from the network, not existence or shape, and nothing
  here pads traffic or hides IPs from the server.
- **Availability:** a MITM or operator can always drop, delay or refuse
  traffic/data. Integrity checks detect substitution; nothing here
  compels delivery. Backups under your control are the answer.

### Verifying a deployment before you trust it

Exact procedure. Do this before first entering your password on an
instance you do not operate, after every upgrade, and whenever
something about the deployment changes unexpectedly:

1. **Get the expected fingerprint out-of-band.** From the GitHub
   release notes for the exact version the instance claims to run,
   copy the published bundle fingerprint (`sha384-…`). Do not take it
   from the instance, its `integrity.json`, or
   `/.well-known/umbra-integrity.json` — a value supplied by the thing
   being checked proves nothing about it. If the release publishes no
   fingerprint, stop: there is currently nothing trustworthy to compare
   against, and running the script without one only checks
   self-consistency. Ask the operator/maintainer to publish it, or
   build from the reviewed tag yourself and use `--print` on your own
   build to produce the expected value.
2. **Get the verifier from a trusted source.** Clone the repository (or
   use an existing trusted checkout) at the release tag; you need
   Node 22+. Do not download `verify-bundle.mjs` from the instance
   being checked.
3. **Run it against the deployment's public HTTPS origin**, ideally
   from a network you trust and, where practical, the same network you
   will browse from:

   ```sh
   node scripts/verify-bundle.mjs https://files.example.com \
       --fingerprint sha384-<from the release notes> --strict-headers
   ```

   TLS certificate verification is always on (there is deliberately no
   `--insecure` flag) and plain `http://` is refused except on
   loopback. `--strict-headers` additionally fails if HSTS/CSP are
   missing from `/`.
4. **Read the exit code, not just the output.** `0` with
   `OK: deployed bundle matches…`: the served index page and every
   script/style asset it references hash to the release fingerprint, at
   this moment, from here. `1`: mismatch — **do not enter your
   password**; the bundle is not the release (backdoor, wrong version,
   or broken deploy are all possible, and the script cannot tell you
   which). `2`: the check could not run (network/arguments); that is
   "unknown", not "safe".
5. **Only then log in**, over HTTPS, checking the browser shows the
   expected domain with a valid certificate (no warning click-through —
   a certificate warning during this procedure invalidates it).
6. **Re-verify on change.** A passing check is a point-in-time
   observation, not a standing guarantee: repeat after upgrades and
   periodically for instances you do not operate, and treat a
   fingerprint change without a corresponding release as an incident
   until explained.

Operators: publish the fingerprint and `integrity.json` with every
release, in the release notes, produced from a trusted build of the
tag (`node scripts/verify-bundle.mjs http://127.0.0.1:8080 --print`
against your own local build — never against an unknown deployment to
"bless" it). See [docs/SUPPLY_CHAIN.md](docs/SUPPLY_CHAIN.md); note the
hardened CI there is proposed in `docs/ci-workflow-proposed.yml` and is
not live until a maintainer copies it over `.github/workflows/ci.yml`.
Dependabot proposals likewise only help if a human reviews them; they
are never auto-merged.

## What zero-knowledge does not protect against

- **A malicious or compromised server serving the app.** The server
  delivers the JavaScript that handles your password and keys. A hostile
  operator (or an attacker who compromises the host) can serve modified
  JS that exfiltrates secrets at your next login, even though previously
  stored ciphertext remains safe from passive inspection. This is
  inherent to browser-delivered zero-knowledge apps. Mitigations:
  self-host, review/pin the version you deploy, verify the deployed
  bundle against the release fingerprint out-of-band (above), and treat
  unexpected client changes with suspicion. That verification detects a
  substituted bundle at check time; it is not a signed standalone
  client, and Umbra does not currently provide one, nor a guarantee of
  bit-for-bit reproducible builds (see docs/SUPPLY_CHAIN.md for what is
  pinned/published and where reproducibility stops).
- **A compromised client device** (malware, malicious browser extension,
  unlocked session). Keys exist in browser memory while you are logged
  in; anything that can read that memory or your screen wins.
- **Weak passwords** combined with a database leak (above).
- **Traffic analysis**: sizes, timing, IPs (above).
- **Availability attacks** by the operator: they can delete or withhold
  ciphertext. Backups under your control are the answer; integrity of
  returned ciphertext is protected by AES-GCM authentication — tampered
  chunks or metadata fail decryption rather than decrypting to garbage.

## Supported versions

Umbra is pre-1.0. Only the latest release (or `main`, if you build from
source) receives security fixes. Back up before upgrading.

## Reporting a vulnerability

Please report security issues privately — do not open a public issue for
anything exploitable.

- Preferred: GitHub's private vulnerability reporting ("Security" tab →
  "Report a vulnerability") on the project repository, if enabled.
- Otherwise, contact the maintainer directly through the repository
  owner's GitHub profile and ask for a private channel before sending
  details.

Include: the version or commit, deployment shape (Docker/binary, storage
backend), a minimal reproduction, and the impact as you understand it.
Proof-of-concept against your own instance is welcome; do not test
against instances you do not operate.

This is a small open-source project: reports are handled on a best-effort
basis, there is no bug bounty, and no response-time SLA is promised.
Please give a reasonable window to fix before public disclosure; credit
is given in the release notes unless you ask otherwise.
