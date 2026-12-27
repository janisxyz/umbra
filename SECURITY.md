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
- **No user enumeration.** Login start returns deterministic fake salts
  for unknown usernames, in the same shape as real ones.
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

- **TLS is required** for any non-localhost deployment; Umbra itself
  serves plain HTTP and expects a reverse proxy (see the README's Caddy
  profile) to terminate TLS. Set `UMBRA_COOKIE_SECURE=1` behind TLS.
- **Content-Security-Policy:** `default-src 'self'; script-src 'self';
  style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:;
  connect-src 'self'; object-src 'none'; base-uri 'none';
  frame-ancestors 'none'`, plus `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, and `Cross-Origin-Opener-Policy:
  same-origin`. No third-party scripts, fonts, or analytics — an XSS
  here would be catastrophic (it could read keys from memory), so the
  CSP is deliberately strict and the app loads nothing cross-origin.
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

## What zero-knowledge does not protect against

- **A malicious or compromised server serving the app.** The server
  delivers the JavaScript that handles your password and keys. A hostile
  operator (or an attacker who compromises the host) can serve modified
  JS that exfiltrates secrets at your next login, even though previously
  stored ciphertext remains safe from passive inspection. This is
  inherent to browser-delivered zero-knowledge apps. Mitigations:
  self-host, review/pin the version you deploy, and treat unexpected
  client changes with suspicion. Umbra does not currently provide
  reproducible-build verification or a signed standalone client.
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
