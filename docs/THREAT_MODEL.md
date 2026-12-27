# Threat model

This document describes what Umbra protects, from whom, and — just as
importantly — where the protection ends. It complements
[SECURITY.md](../SECURITY.md), which covers the security model and
reporting. Claims here describe the design as specified; if code and
document disagree, that is a bug in one of them, and a security-relevant
one.

## System summary

A browser client derives a master key and an auth verifier from the
user's password (PBKDF2-HMAC-SHA256, 600,000 iterations, distinct
16-byte salts). Files are encrypted client-side with per-file
AES-256-GCM keys (4 MiB chunks, random IVs, AAD = file id ‖ chunk
index); file keys are wrapped (AES-KW) under the master key; metadata
(name, MIME, size, parent, timestamps) is AES-GCM-encrypted under the
master key. The Rust server stores ciphertext chunks (local disk or S3),
wrapped keys, encrypted metadata, salts, an Argon2id hash of the auth
verifier, session token hashes, TOTP secrets, share records, and an
audit log. Share links carry key material in the URL fragment. An
optional 256-bit recovery key wraps a copy of the master key.

## Assets

| Asset | Where it exists | Impact if compromised |
|---|---|---|
| Password | User's head / password manager; browser memory during derivation | Full account + decryption (with ciphertext) |
| Master key | Browser memory while logged in; wrapped copies server-side (under password-derived key and optionally recovery key) | Decrypt all metadata and unwrap all file keys |
| File keys | Browser memory; wrapped under master key; raw inside share-link fragments | Decrypt that file |
| Plaintext + metadata (names, structure) | Client device only | The thing being protected |
| Auth verifier | Browser memory; in transit over TLS at login; Argon2id hash at rest | Login as the user (not decryption) |
| Recovery key | Shown once; wherever the user stored it | Decrypt everything (via wrapped master key) |
| Session token | Browser cookie; SHA-256 hash server-side | Act as the user until expiry/revocation (not decryption of new sessions' keys — but see XSS) |
| Ciphertext + wrapped keys + encrypted metadata | Server disk / S3 bucket; backups | Offline password guessing; decryption if password is weak or later compromised |
| Availability of ciphertext | Server / bucket / backups | Data loss if no independent backup |

## Trust boundaries

1. **Client device ↔ browser app.** The app code is delivered by the
   server on every load. The device, OS, and browser are trusted; the
   delivered code is trusted only as far as the server is (see
   "Malicious server").
2. **Browser ↔ server (TLS).** Everything crossing it is ciphertext,
   wrapped keys, salts, the auth verifier, and session cookies. TLS
   protects confidentiality and integrity in transit; the verifier's
   sensitivity makes this boundary load-bearing.
3. **Server ↔ storage (disk/S3).** The storage operator sees ciphertext
   objects, sizes, and access timing. Content confidentiality does not
   depend on storage; integrity is checked by AES-GCM on the client.
4. **Share recipient ↔ link.** Possession of the full link (fragment
   included) is possession of the file key. There is no identity check
   on public share endpoints beyond optional password and expiry.

## Adversaries

### 1. Malicious or compromised server

*Capabilities:* full control of server code, database, stored
ciphertext, and the JavaScript served to clients; can observe all
requests; can delete, withhold, or roll back data.

*What they cannot do (passively):* decrypt stored files or metadata,
learn filenames or folder structure, or recover passwords from stored
Argon2id verifier hashes except by offline guessing (see "Database
leak"). Previously uploaded data stays confidential against an operator
who only inspects what is stored.

*What they can do (actively):* serve modified client JavaScript that
captures the password, master key, or plaintext at the next login or
upload. This is the fundamental limit of browser-delivered
zero-knowledge software: the party you are hiding data from also
supplies the code that does the hiding. SRI does not change this: the
SHA-384 hashes are anchored in `index.html`, so a server that rewrites
the shell rewrites the hashes and serves a consistently backdoored
bundle. They can also refuse service, delete ciphertext, serve
stale/rolled-back ciphertext (clients detect tampering via AES-GCM,
but a rollback to an older *valid* ciphertext state is not detectable
by cryptography alone; the client's `localStorage` rollback watermarks
refuse a listing that regresses below what that browser has seen —
best-effort detection that catches honest restores and naive replay,
reset by clearing site data or a fresh browser, and evadable by lying
`updatedAt` forward, since there is no server-signed version counter),
and perform traffic analysis (sizes, timing, IPs, node counts/kinds).
What they cannot do merely by tampering with API responses is weaken
the client's pinned crypto parameters (KDF iterations/hash, key/salt/
wrap shapes are client constants; server-supplied weaker values are
rejected) — that protection evaporates if they replace the JavaScript
itself, which is precisely the capability above.

*Mitigations:* self-hosting code you have reviewed; pinning versions
and treating client changes as security events; out-of-band bundle
verification (`scripts/verify-bundle.mjs` against the fingerprint
published with the GitHub release — detection at check time, from the
checker's network position; a selective server can serve the genuine
bundle to the checker and a backdoored one to a victim, so this is a
tripwire, not a proof); TLS so a network attacker without a valid
certificate cannot impersonate the server to inject code; strict CSP
so *third parties* cannot inject code (it does not constrain the
server itself); backups under user control against deletion.

*Residual risk:* **high and inherent** for users of someone else's
instance. Umbra's zero-knowledge guarantee is "the operator cannot read
your stored data", not "the operator cannot attack your next session".
Anyone who needs the stronger guarantee needs a client obtained and
verified out-of-band, which Umbra does not currently provide.

### 2. Database leak (and/or chunk-storage leak)

*Capabilities:* read access to `umbra.db`, and possibly the chunk store
or a backup, without live server control. No ability to serve code.

*What they get:* usernames, salts, Argon2id verifier hashes, TOTP
secrets, session token hashes, wrapped file keys, encrypted metadata,
ciphertext sizes/timestamps, share records, audit log.

*What they cannot do directly:* decrypt anything, log in with the
verifier hash (the server hashes what is presented; presenting the hash
does not match), or reuse session hashes as cookies.

*The real attack:* offline password guessing. For each guess: PBKDF2
(600k iterations) → verifier → Argon2id comparison. PBKDF2 is not
memory-hard, so GPUs test guesses efficiently; the Argon2id step adds
cost per guess but the KDF dominates the design tradeoff (see
SECURITY.md for why PBKDF2 is used in the browser). A strong passphrase
makes this infeasible; a reused or dictionary password falls, and then
*everything* decrypts, because the same password derives the master
key. Leaked TOTP secrets additionally defeat the second factor for
future logins. If chunks leak with the database, a cracked password
yields full plaintext offline, no server interaction needed.

*Mitigations:* per-user, per-purpose salts (no cross-user or rainbow
attacks); OWASP-strength iteration count; Argon2id verifier hashing;
session tokens stored hashed; optional recovery key is random 256-bit
(not guessable, though its wrapped master-key copy is in the leak);
encrypt backups and scope S3 credentials to one bucket; close
registration and enable TOTP to raise the bar for live login even
though TOTP does not survive this leak.

*Residual risk:* **entirely password-strength-dependent.** This is the
adversary the KDF parameters and passphrase advice exist for.

### 3. Cross-site scripting (XSS) and client-side injection

*Capabilities:* script execution in the Umbra origin in a victim's
browser (via an application bug, a compromised dependency in the web
bundle, or — equivalently — the malicious-server case above).

*Impact:* total for that session. Script in the origin can read keys
from memory, capture the password as typed, exfiltrate plaintext, and
act with the user's session. Zero-knowledge offers no defence once
attacker code runs where decryption happens. `HttpOnly` cookies stop
token *theft* but not session *use* from within the page.

*Mitigations:* strict CSP (`script-src 'self'`, `script-src-attr
'none'` — no inline scripts, event handlers or `unsafe-eval`;
`style-src`/`style-src-elem 'self'` with the one residual exception
`style-src-attr 'unsafe-inline'` for React inline `style` attributes,
which permits attribute-level restyling/UI redress if an injection can
set attributes but not script execution; `object-src 'none'`,
`base-uri 'none'`, `frame-ancestors 'none'`, `worker-src 'none'`,
`connect-src 'self'`, plus `upgrade-insecure-requests` in production);
no third-party scripts, fonts, analytics, or CDN assets — everything is
same-origin from the reviewed bundle, the build fails on an external
script/style reference, and SRI pins each asset to the shell;
`Referrer-Policy: no-referrer`; COOP `same-origin`, COEP
`require-corp`, CORP `same-origin`, and a `Permissions-Policy` denying
unused powerful features; `no-store` on API/HTML so a stale shell is
not served from cache; framework-level output escaping (React) and no
`dangerouslySetInnerHTML` on user-controlled data; filenames and
metadata are decrypted client-side and must always be treated as
attacker-controlled strings when rendered (a file named with markup is
the classic stored-XSS vector in file hosts, including via share pages).

*Residual risk:* a single XSS bug is a full compromise of whoever loads
it while logged in. The mitigation is keeping the client surface small
and auditable; there is no cryptographic backstop.

### 4. Share-link leakage

*Capabilities:* obtains a share URL — from chat logs, email, browser
history sync, screenshots, shoulder-surfing, a recipient forwarding it,
or logs of any system the link was pasted into.

*Impact:* the fragment contains the raw file key and share metadata
key, so the holder can download and decrypt that file, and see its
name/size, until the share expires or is deleted. They cannot reach
other files, the account, or the master key: share keys are per-file
and independent. Password-protected shares wrap the payload under a
PBKDF2-derived key, so a leaked link alone is insufficient — but the
wrapped payload is fetchable from the public endpoint, giving an
offline guessing oracle against the share password, so weak share
passwords fall the same way weak account passwords do.

*Mitigations:* fragment-only key transport (never in server logs,
request lines, or referrers — reinforced by `no-referrer`); optional
expiry; optional password (sent via a separate channel); share deletion
revokes future downloads; public share endpoints rate-limited
(60/min/IP) and return identical 404s for expired vs. nonexistent
shares; share ids are random and unguessable.

*Residual risk:* **bearer-credential semantics are inherent.** A link
is a key. Expiry and passwords shrink the window; nothing un-shares a
file someone already downloaded.

### 5. Network attacker (MITM)

*Capabilities:* observes or modifies traffic between browser and
server (hostile Wi-Fi, compromised router/ISP, DNS hijack). Two cases
must be distinguished: **without** a valid certificate for the domain,
and **with** one (compromised/coerced CA, mis-issuance, locally
installed root, DNS+ACME hijack). The second case collapses into
adversary 1 for code delivery; no header or in-page check distinguishes
it, because the impersonated origin asserts those headers itself.

**Prevented** (production deployment: TLS proxy as the only route,
`UMBRA_ENV=production` + `UMBRA_COOKIE_SECURE=1` +
`UMBRA_BEHIND_TLS_PROXY=1`, valid certificate):

- *Passive sniffing* of verifier, cookies, ciphertext, metadata
  content — TLS confidentiality. Destination, timing and approximate
  sizes remain visible.
- *Cookie theft / downgrade over plain HTTP* — `Secure` cookies are
  not sent over `http://`; app-emitted HSTS
  (`max-age=63072000; includeSubDomains; preload`, production-only,
  never inferred from `UMBRA_COOKIE_SECURE` alone; the bundled Caddy
  also sets HSTS at the edge) pins returning browsers to HTTPS; a
  forwarded non-HTTPS scheme reaching the app is refused (`426`); the
  production app publishes no plaintext port to bypass the proxy.
  Forwarded headers are trusted only under the operator's proxy
  declaration and only to refuse plaintext — if the origin is directly
  reachable, that declaration is spoofable and this bullet is void.
- *Asset-only tampering* — SRI SHA-384 hashes in `index.html` make the
  browser refuse a JS/CSS asset (including `theme-init.js`) altered
  independently of the shell.
- *Crypto downgrade via tampered API responses* — KDF/cipher
  parameters and exact salt/wrap shapes are pinned client constants;
  server-supplied weaker values are rejected before derivation.
  Stored Argon2id parameters and TOTP secret length are pinned
  server-side; TOTP codes are required on sensitive flows and
  single-use, and sessions rotate on privilege changes.
- *Enumeration and referrer leakage oracles* — deterministic fake
  salts + dummy Argon2 work for unknown users; share keys in the URL
  fragment with `Referrer-Policy: no-referrer`. Specific oracles
  removed, not anonymity provided.

**Detected** (someone must run the check and act on it):

- *Substituted/backdoored bundle* — `scripts/verify-bundle.mjs`
  against the bundle fingerprint published with the GitHub release
  detects a served `index.html` + assets that are not that release.
  Only with the fingerprint obtained out-of-band (comparing against
  the deployment's own `integrity.json` or
  `/.well-known/umbra-integrity.json` proves self-consistency only —
  whoever rewrites the bundle rewrites the manifest), only from the
  network position checked, and only at check time. A selective
  attacker serves genuine bytes to the checker and backdoored bytes to
  the victim.
- *Rollback to older valid state* — client `localStorage` watermarks
  refuse listings regressing below what that browser has seen.
  Best-effort: reset by clearing site data / fresh browser / private
  mode, evadable by a server lying `updatedAt` forward, no
  server-signed counter. Catches honest restores and naive replay.
- *Tampered ciphertext/metadata* — AES-GCM/AES-KW authentication
  failure on the client.

**Still possible, and why:**

- *MITM with a valid certificate, compromised server, or compromised
  CA/operator* serves backdoored `index.html` + JS consistently. SRI
  anchors in `index.html`; rewriting the shell rewrites the hashes.
  This is inherent to web-delivered zero-knowledge: the server supplies
  the code that handles the password on every load. Out-of-band bundle
  verification (above) is detection with a window, not prevention.
- *First-visit TOFU:* HSTS protects only browsers that have already
  visited over trusted HTTPS, unless the domain is actually submitted
  to and accepted on the preload list — a preload-*ready* header does
  not preload anything. Bundle verification likewise only helps if run
  before the first password entry.
- *Verifier capture is login-equivalent, not decryption-equivalent:*
  a captured verifier (compromised client, backdoored bundle, TLS
  failure) logs in subject to TOTP and can delete/exhaust quota, but
  cannot derive the master key. Not using SRP/OPAQUE is why capture
  matters; TLS/`Secure` cookies/rate limits shrink the surface.
- *Metadata leakage:* destination, timing, sizes to the network;
  usernames, node counts/kinds, ciphertext sizes, timestamps, share
  existence and access patterns to the server. No padding, no IP
  hiding.
- *Availability:* dropping/delaying/refusing traffic or data is always
  available to a MITM/operator; integrity detection does not compel
  delivery.

*Without TLS (plain HTTP beyond loopback):* full compromise — verifier
capture, session cookie theft, and trivial client code injection
escalating to password/key capture. This is why the server binds
loopback by default, plain `docker compose up` starts nothing,
`--profile local` is loopback-only development, production refuses to
start without the full production trio (`UMBRA_COOKIE_SECURE=1` alone
is not production), and an S3 endpoint over plain `http://` is refused
outside loopback development. None of the prevented/detected claims
above survive a plain-HTTP deployment.

*User verification procedure* (full version in
[SECURITY.md](../SECURITY.md#verifying-a-deployment-before-you-trust-it)):
(1) copy the bundle fingerprint from the GitHub release notes for the
exact version — never from the instance being checked; if none is
published, there is nothing trustworthy to compare against;
(2) get `scripts/verify-bundle.mjs` from a trusted checkout at that
tag (Node 22+), not from the instance; (3) run
`node scripts/verify-bundle.mjs https://files.example.com --fingerprint sha384-<release> --strict-headers`
(TLS verification always on, no `--insecure`, plain HTTP refused
off-loopback); (4) exit `0`/`OK` = served bundle matches the release
here and now, exit `1` = mismatch — do not enter your password,
exit `2` = unknown, not safe; (5) only then log in over HTTPS with no
certificate warning; (6) re-verify after upgrades and periodically —
a pass is point-in-time, not a standing guarantee. Operators must
publish the fingerprint + `integrity.json` with every release from a
trusted build (`--print` against their own build, never to bless an
unknown deployment); an unpublished or self-published fingerprint
verifies nothing.

*Residual risk:* valid-certificate MITM / compromised server (high,
inherent — adversary 1); first-visit TOFU; traffic analysis; user
clicking through certificate warnings; operator TLS misconfiguration
(directly reachable origin, unedited placeholder domain fails closed,
but a proxy that passes through client forwarding headers voids the
`426`/scheme logic).

### 6. Malicious user (authenticated or anonymous)

*Capabilities:* an account (if registration is open) or just network
access; can send arbitrary API requests, ignore the official client,
and automate.

*Attacks and mitigations:*

- **Credential stuffing / online guessing:** auth rate limit
  (10/min/IP), Argon2id verifier check cost, optional TOTP, fake salts
  for unknown users (no enumeration oracle). IP-based limits are weak
  against distributed guessing; TOTP and strong passwords carry the
  rest.
- **Quota / storage exhaustion:** per-user quota checked on upload
  completion, chunk size caps (≤ 4 MiB + 64 KiB), resumable-upload
  state is per-user and abortable. An operator who leaves registration
  open should expect abuse; `UMBRA_ALLOW_REGISTER=0` exists for this.
- **Accessing other users' data:** every node/chunk/share query is
  scoped to the session's user; ids are client-generated UUIDs but
  ownership is enforced server-side regardless — knowing an id grants
  nothing without a share record. Ciphertext confidentiality does not
  depend on this, but availability and metadata privacy do.
- **Share abuse:** creating shares of their own files is a feature;
  guessing others' share ids is infeasible (random ids) and rate
  limited; expired/missing shares are indistinguishable.
- **Resource exhaustion:** request size limits, rate limits, and
  SQLite's single-writer nature bound the blast radius; Umbra has no
  built-in DDoS protection — that belongs to the proxy/hosting layer.
- **Uploading illegal or harmful content:** the operator cannot inspect
  ciphertext. This is a real operational/legal consideration for anyone
  running a public instance, and a reason registration defaults are the
  operator's explicit choice.

*Residual risk:* abuse of a public instance is an operations problem
with partial technical mitigations; a private instance with closed
registration reduces this adversary to "people you gave accounts to".

### 7. Other adversaries, briefly

- **Compromised client device / browser extension / malware:** keys and
  plaintext exist in memory and on screen; out of scope, total impact.
  Locking the session and closing the tab shrink exposure.
- **Storage provider (S3):** sees ciphertext objects, sizes, timing.
  Cannot decrypt; can delete/withhold (backups/versioning mitigate);
  tampering is detected by AES-GCM on download. The endpoint must be
  `https://` (plain HTTP refused outside loopback development), so
  bucket credentials/ciphertext are not sent to it in the clear.
- **Physical access to the server host:** equivalent to database +
  storage leak, plus the ability to modify served code going forward
  (escalates to adversary 1). Disk encryption protects powered-off
  media only.
- **Coerced operator / legal compulsion:** the operator can hand over
  ciphertext and metadata, and can be compelled to modify the client
  prospectively. Stored data remains protected by user passwords;
  future sessions do not. Self-hosting is the structural mitigation.
- **Quantum adversary (future):** AES-256 and SHA-256 retain ~128-bit
  post-quantum security; PBKDF2 guessing gets a quadratic speedup.
  Harvest-now-decrypt-later applies to leaked ciphertext if the
  password is ever cracked. No post-quantum-specific measures are
  taken; symmetric crypto is the least exposed category.

## Summary of residual risks

| Risk | Severity | Primary defence |
|---|---|---|
| Malicious server / valid-cert MITM injects client code | High, inherent to web delivery | Self-host reviewed code; pin versions; verify bundle vs. release fingerprint out-of-band (detection, point-in-time) |
| Weak password + database leak | High, password-dependent | Long passphrase; 600k-iteration PBKDF2; Argon2id verifier hash |
| XSS in client | High if a bug exists | Strict CSP (residual `style-src-attr 'unsafe-inline'`), SRI, no third-party code, escape decrypted metadata |
| Share link forwarded/leaked | Medium, per-file | Expiry, share password, delete share |
| Plain-HTTP deployment | High, operator error | Fail-closed production trio + TLS proxy as only route; Compose starts nothing by default; loopback-only local profile |
| Rollback to older valid state | Medium; detected best-effort | Client watermarks (resettable, server-asserted timestamps); backups |
| Metadata/traffic analysis | Low–medium, inherent | None beyond TLS; sizes/timing/counts visible to server |
| Operator deletes/withholds data | Medium | Independent encrypted backups, tested restores |
| Public-instance abuse | Medium, operational | Close registration, quotas, rate limits |

## Out of scope

Endpoint compromise, browser/OS vulnerabilities, side channels beyond
constant-time secret comparison, anonymity (Umbra is not Tor; IPs are
visible to the server), and content moderation of ciphertext.
