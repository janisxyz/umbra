# Umbra security attack review

Scope: design review of `CONTRACT.md` only (no implementation existed at review
time). Every finding is a contract gap or an implementation requirement the
coordinator must pin down before slices build against it. Severities assume an
internet-exposed self-hosted instance with untrusted registered users and
untrusted share recipients; the operator is trusted only in the self-hosted
case (see F-01 for why that assumption is load-bearing).

## Verdict

The core crypto shape is sound: per-file keys, AES-GCM chunks with
`AAD = fileId || i`, encrypted metadata with server-visible structure limited
to flat nodes, hashed session tokens, fragment-carried share keys. Nothing
here requires a redesign. But the contract leaves unspecified exactly the
details that get exploited: domain separation between auth and master
derivation, quota reservation timing, IDOR scoping on the password-change
rewrap array, share-password offline brute force, preview of decrypted
HTML/SVG, recovery-flow endpoints that don't exist yet, and client-side
enforcement duties (chunk count/length checks) that truncation resistance
depends on. Ship-blocking items are ranked first.

## Must-fix before ship (ranked)

1. **F-02** Domain-separate auth/master derivation; reject equal salts
   server-side. Without this, one client bug makes `verifier == masterKey`.
2. **F-03** Decrypted-file preview isolation (blob-URL HTML/SVG = same-origin
   script execution with the victim's session and CSRF cookie).
3. **F-04** Quota reservation at upload creation + actual-byte accounting;
   quota is currently checked only at `complete`, so disk-fill is free.
4. **F-05** IDOR scoping checklist for every endpoint, especially
   `POST /api/me/password` `rewrapped[]` and upload/share/session ids.
5. **F-06** Password-change atomicity: exact node-set match under a version
   CAS, session revocation, TOTP requirement. Partial rewrap = permanent
   data loss or old-password decryptability.
6. **F-07** Share-password wrap parameters + offline-brute-force honesty;
   parameters are currently unspecified, and the wrap is fetchable by anyone
   holding the shareId.
7. **F-08** Client chunk-manifest enforcement (count, per-chunk length, total
   size) written into the contract; truncation detection depends on it.
8. **F-09** Recovery flow actually specified end-to-end (there is currently
   no endpoint that lets a recovery key log you in or reset auth).
9. **F-10** Cookie attributes pinned (`__Host-` prefix or equivalent),
   CSRF token bound to the session server-side, session expiry/rotation.
10. **F-11** TOTP secret storage, replay tracking, per-account attempt limits,
    and requiring verifier+TOTP to disable/replace.
11. **F-12** Storage-key construction from validated UUIDs only; chunk
    overwrite/state-machine rules for uploads.
12. **F-13** CSP completion (`form-action`, `worker-src`, `frame-src`,
    `media-src`, Trusted Types) and a hard ban on `dangerouslySetInnerHTML`.
13. **F-14** Rate limits beyond auth/public-share (register, TOTP confirm,
    password change, uploads, downloads, node/share creation) and a
    trusted-proxy rule for `X-Forwarded-For`.
14. **F-15** Registration-open-by-default + 10 GiB quota = free anonymous
    storage on any exposed instance; close registration after first user or
    warn at setup, not just in README.

## Later / hardening

- **F-01** Malicious-server JS: reproducible builds, signed release hashes,
  optional service-worker update pinning, native/CLI decryptor. Inherent to
  web-delivered zero-knowledge; mitigate and document, cannot eliminate.
- **F-16** Metadata/traffic leakage reduction: pad metadata to size buckets,
  optional last-chunk padding, coarsen timestamps. Document the rest.
- **F-17** Rollback/freshness: node version counters in AAD + CAS on meta
  PUT; server can currently replay old meta/wrappedKey/chunk snapshots.
- **F-18** OPAQUE/SRP to replace verifier capture/replay; Argon2id parameter
  pinning and password-strength floor in the interim.
- **F-19** Separate origin for the public share page.
- **F-20** Audit-log privacy/retention, log redaction of shareIds, supply
  chain (lockfiles, pinned CI actions, SBOM).

---

## Findings

### F-01 — Malicious/compromised server serves backdoored JS (Critical, inherent)

**Exploit.** Whoever controls the served bundle — hostile operator, compromised
host, compromised CI/npm dependency — ships JS that reads the password at the
login form before PBKDF2, or exports the extractable fileKeys/masterKey raw
material (see F-09: recovery wrap forces extractability somewhere), or reads
share fragments on the share page. CSP `script-src 'self'` is no defence: the
backdoor *is* `'self'`. SRI is equally useless when the same server serves the
HTML containing the integrity hash; it only helps if assets come from a
separate CDN the operator doesn't control, which contradicts single-binary
self-hosting. `connect-src 'self'` doesn't even block exfiltration of a
captured key by *injected* script: it can POST the key encoded into a chunk
upload, a node metadata blob, or a share creation to the attacker's own
account on the same instance.

**Fix (mitigations, honestly labelled).** SECURITY.md must state plainly:
zero-knowledge protects data at rest and in transit from a passive server; it
does not protect against an actively malicious server at login time, so the
trust model is "you trust whoever serves the JS" — which is why self-hosting
is the security boundary. Then: reproducible frontend builds with published
signed bundle hashes; lockfiles + `cargo audit`/`npm audit` in CI; GitHub
Actions pinned by SHA. Optional later: a service worker that pins the bundle
hash on first visit and prompts on change (TOFU — first load still trusted,
and the SW itself is server-served, so present it as tamper-evidence, not
proof). A small native CLI decryptor gives paranoid users an out-of-band path
for recovery. Non-extractable `CryptoKey`s for day-to-day master/file keys
raise the bar from "export key" to "use key as oracle while unlocked" — still
fatal during the session, but auto-lock on idle and key wipe on logout shrink
the window. Do not market "the server can never see your files" without the
active-server caveat.

### F-02 — Auth/master derivation collision; verifier capture (Critical)

**Exploit.** `masterKey` and `authVerifier` are both PBKDF2-HMAC-SHA256
outputs from the same password, distinguished only by salt. If a client bug,
a malicious client at registration, or a future refactor ever uses the same
salt (or the server accepts `authSalt == masterSalt` from a hand-crafted
register request), the verifier sent to the server *is* the master key
material. The server (or anyone capturing one login) can then unwrap every
fileKey. The contract says "distinct salts" but nothing enforces it, and
salt equality is exactly the kind of invariant that silently breaks.

Separately, even when correct: a captured verifier (TLS-terminating proxy
logs, server memory, XSS, backdoored JS) is a permanent login credential
until password change, and worse, an offline password-guessing oracle at raw
PBKDF2 speed — the server's Argon2id hash doesn't help because the attacker
has the pre-Argon2 value. 600k PBKDF2-HMAC-SHA256 is OWASP-acceptable but
GPU-friendly (thousands of guesses/sec/GPU); a weak password falls, and then
`masterSalt` (public via `login/start`) yields the masterKey. So verifier
capture → password recovery → full decryption, for weak passwords. The
contract's honest note understates this: it says captured verifier is "not
for decryption", which is only true for strong passwords.

**Fix.** Domain-separate inside the KDF input, not just by salt:
PBKDF2 password input = `"umbra-auth-v1\0" || password` vs
`"umbra-master-v1\0" || password` (same for share-password and recovery
derivations, F-07/F-09). Then even identical salts cannot equate the keys.
Server additionally rejects `authSalt == masterSalt`, validates both salts
are exactly 16 bytes and verifier exactly 32 bytes, canonical base64 only.
Pin Argon2id parameters for the stored verifier hash (e.g. m=64 MiB, t=3,
p=1; state them in the contract — currently unspecified) so a DB leak forces
PBKDF2+Argon2id per guess. Enforce a password floor client-side (length ≥ 12
plus a local strength estimator; no third-party breach-check API — it would
break `connect-src 'self'` and leak prefixes). NFC-normalize the password
before UTF-8 encoding and cap length (e.g. 1024 bytes) so the same password
typed on different platforms derives the same keys and PBKDF2 isn't a DoS
vector. Long-term: OPAQUE removes verifier capture/replay entirely; note it
as the known upgrade path in SECURITY.md.

### F-03 — Decrypted preview = stored XSS with session access (Critical)

**Exploit.** Metadata `mime` and `name` are attacker-controlled in any shared
file. If the app previews a decrypted `text/html` or `image/svg+xml` file by
navigating to (or iframing without sandbox) a `blob:` URL, that document's
origin is the app origin. Its script can read the JS-readable `umbra_csrf`
cookie, call every API endpoint with the victim's session, enumerate nodes,
delete files, create shares of the victim's files (it can't decrypt them
without the masterKey in memory — but if the victim is unlocked, it can also
reach into page state via same-origin DOM access from a non-sandboxed
iframe). React escaping does not save you here; this bypasses React entirely.
The same applies to `dangerouslySetInnerHTML` anywhere near filenames, audit
messages, or server error strings, and to rendering SVG inline in the DOM.

**Fix.** Contract-level rules: (1) `dangerouslySetInnerHTML` banned, lint
enforced; filenames/mime/audit/error text render as React text nodes only.
(2) Preview allowlist: images via `<img src=blob:>` (SVG in `<img>` context
cannot script), video/audio via media elements, PDF via browser viewer,
text/code as escaped text. HTML/SVG-as-document and everything else:
download-only. If rich preview is ever added, it goes in
`<iframe sandbox="">` (no `allow-scripts`, no `allow-same-origin`) — and
even then, never with the masterKey unlocked in the parent. (3) Downloads:
sanitize the filename for the `download` attribute (strip path separators,
control chars, leading dots; warn on double extensions and executable types
from shares). (4) The share page must not load auth state or unlock anything;
a recipient opening a malicious share while logged in as an owner must get a
page with no session use (see also F-19, separate origin). (5) Cap decoded
image dimensions/pixels and never auto-extract archives client-side — a
shared zip/image bomb is a recipient-side DoS; ciphertext quota does nothing
about plaintext expansion.

### F-04 — Quota bypass and storage exhaustion (High)

**Exploit.** Quota is checked at `POST /api/uploads/:id/complete` only.
An attacker opens uploads and PUTs chunks forever without completing:
`totalChunks` and `cipherBytes` are client-declared and unbounded in the
contract, incomplete uploads have no expiry, and chunk PUTs are not
rate-limited. Disk fills; S3 bill grows. Variants: declare small
`cipherBytes`, upload large actual bytes (nothing says the server sums actual
received bytes); PUT the same chunk index repeatedly with different content
if accounting counts PUTs instead of stored bytes (or the reverse — overwrite
to change content after accounting); run parallel `complete` calls that each
pass a check-then-insert quota test; farm accounts (registration open,
10 GiB each, F-15). Metadata, shareMeta, passwordWrap, audit rows, and folder
nodes are unquota'd and unbounded in size — a single `metaCt` could be
gigabytes if body limits aren't set (Axum's default 2 MiB JSON limit must be
set deliberately per-route, not inherited by accident).

**Fix.** Reserve quota at `POST /api/uploads`: validate `totalChunks` against
a hard cap and `cipherBytes` against the only values consistent with it
(each chunk = 12 B IV + 16 B tag + ≤4 MiB plaintext; total must lie in
`[28·n, n·(4 MiB+28)]` and, once chunk sizes are known, match exactly).
Account actual stored bytes transactionally on each chunk PUT (delta on
overwrite, see F-12), release on abort/expiry/delete. `complete` re-checks
inside the same SQLite transaction that inserts the node and increments
`usedBytes` — no check-then-act race. Incomplete uploads expire (e.g. 24 h)
with chunk GC; cap concurrent incomplete uploads per user (e.g. 8) and total
reserved bytes ≤ quota. Per-route body limits: chunk PUT ≤ 4 MiB + 64 KiB
(already stated — enforce while streaming, abort early, don't buffer then
check), meta/shareMeta/passwordWrap ≤ a few KiB (metadata JSON for a long
filename is < 1 KiB; cap `metaCt` at, say, 8 KiB and `passwordWrap` at 1 KiB),
`rewrapped[]` length ≤ node count. Global disk-full behaviour: fail uploads
with 507/413, never corrupt existing nodes. Integer types: `u64` with checked
arithmetic for `totalChunks × chunkSize` and `usedBytes` deltas — no `i64`
wraparound via crafted counts.

### F-05 — IDOR: every id is attacker-controlled (High)

**Exploit.** The contract says "own only" in two places and leaves the rest
implicit. The dangerous ones: `POST /api/me/password` with `rewrapped[]`
containing *another user's* nodeIds — if the server updates by nodeId alone,
an attacker overwrites a victim's `wrappedKey`/`metaCt` (destruction, or
planting attacker-known keys). `POST /api/shares {nodeId}` for a victim's
node (share creation must verify ownership; the attacker can't decrypt, but
can expose ciphertext + shareMeta they craft, and DoS by share spam).
`PUT /api/nodes/:id/meta`, `DELETE /api/nodes/:id`,
`GET /api/nodes/:id/chunks/:idx` against foreign ids. Upload ids:
`PUT/POST/DELETE /api/uploads/:id/...` — uploadId entropy is unspecified; if
it's sequential or short, chunk injection into someone else's upload is
trivial. `DELETE /api/me/sessions/:id` for another user's session.
`POST /api/uploads {nodeId}` / `POST /api/nodes/folder {id}` /
`complete` creating a node whose client-chosen UUID collides with an existing
node (own or foreign) — PK conflict must never become an overwrite.
`GET /api/audit` scoping. Error-oracle: foreign id → 403 vs missing → 404
leaks existence; use 404 for both, everywhere, including public share chunk
endpoints (missing vs expired vs out-of-range index must be indistinguishable
in status and body).

**Fix.** One rule, stated once in the contract and applied mechanically:
every query that touches a user-owned row includes `AND user_id = ?` from the
session, never from the request; node primary key is `(user_id, id)` or
globally unique with insert-or-409 (never upsert). All server-generated ids
(uploadId, shareId, session id) are ≥128-bit random. `rewrapped[]` validated
as a set: no duplicates, every id owned by caller, count exactly equals the
caller's node count (F-06). Add an IDOR test matrix to CI: for each endpoint
× {foreign id, missing id, malformed id} assert identical 404.

### F-06 — Password change: partial rewrap, races, session survival (High)

**Exploit.** `POST /api/me/password` is the most destructive endpoint in the
system. Failure modes: (a) client omits a node (concurrent upload completing
on another device, pagination bug, malicious client) → that node's
`wrappedKey`/meta stays under the old masterKey: either permanently
undecryptable for the user, or still decryptable by anyone who captured the
old password/verifier-derived material — silently defeating the password
change. (b) `recoveryWrap` not updated in the same transaction → old recovery
key still unwraps the old masterKey. (c) Other sessions survive → a stolen
session persists through the very action users take to evict it. (d) No TOTP
required → captured verifier + any session = full account re-keying to an
attacker password (lockout + decryption of everything, since the attacker
supplies the rewraps only if they can decrypt… they can't without the old
masterKey, but they *can* supply garbage rewraps and destroy the account —
require proof of current masterKey possession implicitly by verifying
rewrapped entries decrypt? Server can't. So at minimum require currentVerifier
+ TOTP + rate limit, and make the client verify its own rewrap set before
sending). (e) Huge `rewrapped[]` payload as DoS. (f) Server rollback: a
malicious/backup-restored server keeps the old verifier + old rewraps; the
old password works again. Inherent to server-stored state; document.
(g) Users believe password change revokes shares and old-key access: it does
neither — shares carry raw fileKeys, and anyone who copied ciphertext +
old masterKey keeps access. True compromise recovery = rotate fileKeys,
re-encrypt chunks, revoke shares, revoke sessions. The UI must not claim
otherwise.

**Fix.** Single SQLite transaction: verify currentVerifier (Argon2id) and
TOTP if enabled; check an `accountVersion`/node-set version the client read
before rewrapping (CAS — if nodes changed since, 409 and client retries);
require `rewrapped` id set == exactly all owned node ids (files *and*
folders — folder meta is master-encrypted too); update salts/verifier/
recoveryWrap; revoke all other sessions, rotate the current session token
and CSRF token; audit-log. Reject `newAuthSalt == newMasterSalt`, salts equal
to the old ones, and `newVerifier` equal to the old. Rate-limit per account.
Client-side: after commit, re-fetch nodes and spot-verify decryption under
the new masterKey before declaring success.

### F-07 — Share links: leakage and password-wrap brute force (High)

**Exploit.** The fragment payload is the raw fileKey + shareMetaKey: a bearer
capability with no expiry binding. It leaks via browser history (and history
sync to other devices), clipboard managers, screenshots, chat/email link
previewers (the fragment isn't sent to *your* server, but pasting the full
URL into a third-party platform hands the fragment to that platform's
servers/logs), and any extension with page access. `Referrer-Policy:
no-referrer` (already required) stops the classic Referer leak, but only if
the share page contains no outbound navigation before the fragment is
scrubbed — and server logs must never see it, which holds only if client JS
never puts `location.href`/`location.hash` into an API call, error report, or
audit event. Revoking a share or its expiry stops future fetches; anyone who
already downloaded chunks + key decrypts forever. Password change doesn't
touch shares. Re-uploading a new version under the same fileKey would extend
old shares to new content.

Password-protected shares are weaker than they look: `GET
/api/public/shares/:id` hands `passwordWrap` to anyone with the shareId, so
brute force is *offline* and the 60/min rate limit is irrelevant after one
fetch. The contract doesn't specify the wrap's PBKDF2 iterations, salt
length, IV, or AAD at all. A human-chosen share password ("hunter2"-class)
falls in minutes. Also `passwordWrap` presence itself reveals the share is
password-protected, and `shareMetaCt` length + `cipherBytes`/`chunkCount`
leak name length and exact file size to unauthenticated holders of the link.

**Fix.** Specify passwordWrap fully: PBKDF2-HMAC-SHA256 600k iterations
(same as account KDF), 16 B salt, AES-256-GCM, 12 B IV, domain-separated KDF
input (`"umbra-share-v1\0" || password`), AAD binding the wrap to the share
(see F-17 on needing a client-generated shareId or a two-step create to have
an id to bind). UI: strength meter + generated-passphrase option, and copy
that says the password is the only thing protecting the link if the link
leaks, and that weak passwords can be guessed offline. Scrub the fragment
with `history.replaceState` immediately after parsing, before any fetch;
never log `location` anywhere; share page loads no third-party anything
(CSP already ensures this — keep it that way). Fresh fileKey per file
version, always; share creation forbidden for folders (contract currently
allows `nodeId` of a folder, whose children the recipient cannot reach since
`parentId` lives in each child's encrypted metadata — either 400 it or design
recursive sharing explicitly; silent half-sharing is the worst outcome).
Validate `expiresAt` (not in the past, cap at e.g. 1 year). ShareId ≥128-bit
random; public endpoints return identical 404 for missing/expired, and chunk
fetches re-check expiry/revocation on every chunk, not just the metadata
fetch. Document bearer-link semantics in the share dialog: "anyone with this
link", revocation limits, history/preview leakage.

### F-08 — Chunk truncation, reordering, Franken-files (High)

**Analysis.** Reordering and cross-file splicing are properly prevented:
`AAD = fileId || i` means a chunk moved to another index or file fails GCM.
Duplication of chunk *i* at position *j* likewise fails. **Truncation is
detected only if the client enforces the manifest**: `chunkCount` and `size`
live in AES-GCM-encrypted metadata, so a server that withholds the last
chunks produces a download that is short — but the contract never states the
client's enforcement duties. A client that streams "chunks until 404" or
trusts `cipherBytes` from the API response will happily assemble a truncated
file (e.g. a truncated archive/backup that still opens). Same for extra
chunks beyond `chunkCount`, a short middle chunk (plaintext length ≠
`plainChunkSize` for non-final chunks), and total plaintext ≠ `size`.
Zero-byte files: `chunkCount` 0 vs 1 is unspecified — pin it (0 chunks,
`size` 0) or implementations will diverge. Upload resume has a related hole:
`POST /api/uploads` is idempotent per nodeId and returns the existing
incomplete upload, but if the retry is for *different content* (file edited
between attempts, same nodeId, same fileKey reused) the result is a
Franken-file whose every chunk individually passes GCM. And metadata
validation: `plainChunkSize`, `size`, `chunkCount` must be mutually
consistent (`chunkCount == ceil(size / plainChunkSize)`, with the zero case
pinned) and capped, or a crafted shareMeta (share creator is untrusted to the
recipient) drives huge allocations on the recipient's device.

**Fix.** Write the client verification contract explicitly: fetch exactly
`chunkCount` chunks; each non-final plaintext is exactly `plainChunkSize`,
final is `size - plainChunkSize·(chunkCount-1)`; total equals `size`; any
missing/extra/short chunk is a hard error, never a partial file. Strengthen
AAD to bind the manifest cryptographically:
`"umbra-chunk-v1" || nodeId(16 raw bytes) || version(u64 BE) || i(u64 BE) ||
chunkCount(u64 BE) || plainLen(u32 BE)` — then truncation/reordering fails
even against rolled-back metadata (F-17), and the encoding is unambiguous
(specify nodeId as 16 raw UUID bytes, not the 36-char string). Upload
creation binds to a content manifest: client sends a hash of the metadata
ciphertext (or chunk-hash list root); resume with a different manifest →
409, forcing abort-and-restart. New fileKey per upload/version (also bounds
IV-collision exposure, F-18). Share recipient validates shareMeta ranges
against server-reported `cipherBytes` before allocating; stream decryption
to disk (OPFS/File System Access) rather than assembling multi-GB Blobs in
memory.

### F-09 — Recovery key: flow doesn't exist; extractability trap (High)

**Exploit/gap.** The contract stores a `recoveryWrap` but defines no endpoint
to use it. A user who forgets their password cannot log in (login needs the
verifier, which needs the password), so the recovery key currently recovers
nothing. Also unspecified: wrap construction (AES-KW with the raw 256-bit
recovery key? PBKDF2-derived?), encoding/checksum of the shown key, rotation/
revocation, whether recovery bypasses TOTP. Implementation trap: WebCrypto
PBKDF2 `deriveKey` with `extractable=false` produces a masterKey that cannot
be wrapped by a recovery key or re-wrapped on password change. Whoever
implements this will discover they need raw master key material in JS memory
(`deriveBits`, then import subkeys) — that decision, and how long raw material
lives and where (never localStorage/IndexedDB; memory only; best-effort
zeroize, acknowledging JS can't guarantee it), must be made in the contract,
not improvised per slice. A recovery key that bypasses TOTP is a full
account-takeover credential; one that doesn't leaves TOTP-loss users locked
out despite holding the recovery key. Either is defensible; silence is not.

**Fix.** Specify: recovery key = 256-bit random, shown once as grouped
base32/base64url with a checksum, user must re-enter/confirm before
registration completes; wrap = AES-256-GCM under a key derived via
HKDF/PBKDF2-domain-separated input `"umbra-recovery-v1"` from the raw key
(or AES-KW directly — pick one, with AAD = userId). Add
`POST /api/auth/recover`: client proves possession via a domain-separated
recovery verifier registered alongside the wrap (server stores Argon2id hash,
same pattern as auth verifier), then sets new salts/verifier/rewraps exactly
like password change (F-06 rules), revokes all sessions, audit-logs, and
rotates the recovery key (old wrap invalidated). Rate-limit per account + IP
hard (this is a password-equivalent endpoint). Decide and document the TOTP
interaction; recommendation: recovery resets password *and* TOTP (it's the
break-glass path) with prominent warnings and an audit event + optional
delay/notification if email ever exists. Settings UI: regenerate/revoke
recovery key (requires verifier + TOTP). Derive master secret via
`deriveBits`, import separate non-extractable subkeys for metadata encryption
and fileKey wrapping (HKDF with distinct info labels), keep raw bits only for
the duration of register/password-change/recovery operations.

### F-10 — Session and CSRF details unspecified (High)

**Exploit.** "Cookie session `umbra_session` HttpOnly SameSite=Lax, CSRF
header must equal cookie `umbra_csrf`" leaves open: cookie `Path`/`Domain`/
`Secure` (default `UMBRA_COOKIE_SECURE=0` — a deployment behind a TLS proxy
that forgets the env var gets session cookies sendable over plaintext HTTP on
the same host, and `__Host-` protections unavailable); CSRF token entropy,
whether it's bound to the session or merely two attacker-settable cookies
compared for equality (cookie-tossing from a sibling subdomain: attacker sets
`umbra_csrf` for the parent domain, and if the session cookie is also
domain-scoped, the double-submit check compares attacker-chosen values);
session fixation (token must be server-generated and rotated at
login/register/password-change/TOTP-change — none stated); idle/absolute
expiry (none stated — a stolen session could be valid forever); CORS (must be
absent, not permissive); `Origin` checking as defence-in-depth. SameSite=Lax
permits top-level GET navigation with cookies, so every GET must be
side-effect-free — true in this API, state it as an invariant so nobody adds
a GET-based delete/share-revoke later.

**Fix.** Pin it: cookies `Path=/`, no `Domain` (host-only), `Secure` +
`__Host-` prefix whenever not on localhost (and refuse/warn loudly at startup
if `UMBRA_COOKIE_SECURE=0` with a non-loopback bind or proxy headers
present); `umbra_csrf` JS-readable by design, 256-bit, stored server-side
hashed alongside the session and compared in constant time against the
*session's* token, not just cookie-vs-header; rotate session + CSRF on every
privilege change; idle timeout (e.g. 24 h) + absolute (e.g. 30 d), both
server-enforced; logout invalidates server-side. Mutations additionally
require `Content-Type: application/json` (or raw for chunk PUT) and reject
mismatched `Origin`/`Referer` when present. No CORS headers, ever. HSTS when
behind TLS. `GET /api/me/sessions` shows created/last-seen/IP/UA; deleting a
session is user-scoped (F-05) and the current session is marked.

### F-11 — TOTP weaknesses (Medium-High)

**Exploit.** Secret storage unspecified — plaintext in SQLite means a DB leak
hands out the second factor (still needs the verifier, but combined with a
weak password it's game over; and DB leak + verifier hash is exactly the
offline-guessing scenario). No replay protection stated: a code is valid for
its window (±1 step = up to 90 s) and reusable within it — shoulder-surfed or
phished codes replay. No per-account attempt limit: auth rate limit is
10/min/IP, so distributed guessing of a 6-digit code (10^6 space, 3 valid at
once) is feasible over days. `DELETE /api/me/totp {verifier}` requires no
current TOTP code: captured verifier + stolen session removes the second
factor. Setup has no stated pending-secret expiry or verifier requirement, so
a hijacked session can enroll an attacker's authenticator and lock the owner
out (or add a silent second factor the attacker controls). `otpauthUrl`
contains the secret — it must never be logged or put in audit events.
Error distinction `totp_required` vs `totp_invalid` is fine *after* verifier
check; ensure wrong-verifier + missing-TOTP returns the generic credential
error, not `totp_required`, or it becomes a verifier-validity oracle.

**Fix.** Encrypt TOTP secrets at rest with a server key from env
(`UMBRA_SECRET_KEY`, generated+persisted with 0600 perms if unset, documented
as required for backups) — AES-256-GCM, AAD = userId. Track last-accepted
counter per user, reject reuse. Per-account TOTP attempt budget with
exponential backoff (and audit events); account lockout DoS trade-off
documented. Setup/confirm/disable all require currentVerifier; disable and
replace additionally require a current TOTP code; pending secret expires in
10 min and a new setup invalidates the old. 160-bit secret, SHA-1/6-digit/
30 s for authenticator compatibility (state it; don't invent SHA-256 TOTP
that half of authenticators mishandle). No recovery codes exist in the
contract — either add single-use hashed recovery codes or document that
TOTP loss = recovery-key path (F-09 decision).

### F-12 — Storage keys, path traversal, chunk overwrite (High)

**Exploit.** Node ids are client-generated UUIDs; upload/share ids and chunk
indices arrive in URL paths. If any of these is interpolated into a local
filesystem path or S3 key without strict validation, `..%2f..%2f` style
values (Axum path decoding behaviour must be verified, not assumed) traverse
out of the data dir — read/write arbitrary files as the server user, or
overwrite another user's chunks. Chunk PUT overwrite: re-PUTting index *i*
with different bytes after `complete` (if the state machine allows it)
corrupts a published file or swaps content under an existing share; re-PUT
during upload with different bytes than a concurrent `complete` is reading
creates a torn file. Abort/delete racing chunk PUT orphans objects; node
delete racing share chunk GET serves chunks of a deleted file. Local storage
under a symlinked data dir, or S3 bucket left public, exposes ciphertext +
metadata wholesale (confidentiality holds cryptographically, but availability
and metadata privacy don't).

**Fix.** Parse ids as UUIDs (or fixed-format tokens) at the handler boundary;
reject anything else before it touches storage. Storage keys built only from
server-side components: `users/{user_id}/nodes/{node_id}/chunks/{idx:020}`,
idx a parsed `u64` bounded by the upload's `totalChunks`. Upload state
machine explicit: `open → completed | aborted | expired`; chunk PUT allowed
only in `open`, idempotent for identical bytes (compare length + hash),
overwrite with different bytes allowed only in `open` with quota delta
accounting (F-04) — or simpler, first-write-wins per index and a differing
re-PUT is 409. `complete` is a CAS on state inside the quota transaction;
chunk PUT after complete/abort → 409. Deletes tombstone the node row first
(share/chunk GETs 404 immediately), then GC objects asynchronously. Startup
checks: data dir perms, DB file 0600; S3: no presigned URLs (keep it that
way — a presigned GET URL is a bearer capability that outlives share
revocation), document bucket-must-be-private, consider SSE for defence in
depth. SQLite: parameterized queries only (rusqlite), `LIKE` never used for
username lookup (wildcard enumeration).

### F-13 — CSP and header gaps (Medium)

**Exploit/gap.** The stated CSP is a good start (`script-src 'self'` with no
`unsafe-inline`/`unsafe-eval` is the important part — keep Vite from emitting
inline bootstrap scripts or JSON config blocks, or someone will "fix" it by
adding `unsafe-inline`). Missing directives that don't fall back to
`default-src`: `form-action` (an injected form can POST anywhere — credential
phishing on the real origin), `worker-src` (falls back to `script-src
'self'`, so injected script can register a persistent service worker that
survives logout and intercepts future logins — set `worker-src 'none'` unless
a SW is deliberately adopted per F-01), `frame-src` (set `'none'`; previews
are blob/object based per F-03), `media-src 'self' blob:` (needed for
video/audio preview; currently `default-src 'self'` will break blob media
and tempt a sloppy fix), `font-src 'self'`, `manifest-src 'self'`.
`style-src 'unsafe-inline'` is needed for React inline styles; scope it as
`style-src 'self'; style-src-attr 'unsafe-inline'` if the build allows, since
inline *style elements* enable CSS-injection exfiltration tricks that
attribute-only does not. `img-src data: blob:` is necessary for previews;
note it also gives injected script a (limited, same-origin-constrained)
exfil channel via `connect-src 'self'` endpoints as in F-01 — CSP is
defence-in-depth, not the boundary. Missing headers: `Cross-Origin-Resource-
Policy: same-origin`, `Permissions-Policy` (camera/mic/geolocation/payment
`()`), HSTS behind TLS. COOP is present; COEP unnecessary.

**Fix.** Adopt:
`default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline';
img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self';
font-src 'self'; manifest-src 'self'; worker-src 'none'; frame-src 'none';
form-action 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'`
plus `require-trusted-types-for 'script'` with a Trusted Types policy if the
React build tolerates it (test; it kills DOM-XSS sinks wholesale). Serve the
SPA shell and API with the same header set; `nosniff` and `no-referrer`
already required — verify they apply to chunk downloads and error responses
too, not just HTML. Chunk download responses: `Content-Type:
application/octet-stream`, `Content-Disposition: attachment` with a generic
filename (server doesn't know the real name — never reflect a client-supplied
one), `Cache-Control: no-store` on API and share responses (shared-computer
and proxy caching of ciphertext + shareMeta).

### F-14 — Rate limiting and abuse gaps (Medium-High)

**Exploit.** Only auth (10/min/IP) and public share (60/min/IP) limits exist.
Unlimited: registration (account/quota farming, F-15), `login/start`
(username probing + fake-salt computation), TOTP confirm, password change
verifier guessing with a stolen session, node/folder creation, meta PUT
(storage churn + version spam), share creation, chunk PUT bandwidth, owner
chunk download (egress cost; also a stolen session exfiltrating at line
rate), `GET /api/nodes` (full metadata dump, expensive at 100k nodes),
audit-log flooding via repeated failed actions. IP-based limits are only as
good as IP determination: if the server trusts `X-Forwarded-For`
unconditionally, every limit is bypassable by header spoofing and audit IPs
are forgeable; if it never trusts it, all users behind the recommended
reverse proxy share one bucket and lock each other out. IPv6 attackers rotate
within a /64. Public-share 60/min/IP still permits 60 chunk GETs/min =
~240 MiB/min/IP egress, multiplied across IPs — share links are bandwidth
amplifiers for S3 egress billing.

**Fix.** Per-route limits, keyed by IP *and* account where authenticated:
register 5/hour/IP; login/start 30/min/IP; login 10/min/IP + per-account
backoff; TOTP confirm/password-change/recovery strict per-account; uploads
(chunk PUT bytes/min per user), downloads (bytes/min per user and per share),
node/share creation per user per hour; `GET /api/nodes` paginated or at least
ETag/conditional. `UMBRA_TRUST_PROXY=0` default; only then parse
`X-Forwarded-For` (rightmost untrusted hop), and document that enabling it
without a proxy that strips the header voids rate limiting. Bucket IPv6 by
/64. Request timeouts and concurrency caps (slowloris), no request-body
decompression (or cap decompressed size — gzip bombs against JSON endpoints).
429 responses carry `Retry-After` and don't reveal whether the account
exists. Audit-log writes themselves rate-capped/retention-capped so the log
isn't the DoS.

### F-15 — Open registration + quota = free storage (Medium, deployment)

**Exploit.** Defaults: `UMBRA_ALLOW_REGISTER=1`, quota 10 GiB. The first
person to find an exposed instance (the README will tell people to put it
behind a domain) registers accounts and fills the disk / runs up S3 costs;
combined with F-04's incomplete-upload hole they don't even need to complete
uploads. Username squatting and impersonation (`admin`, `support`) on
multi-user instances. Case-sensitivity: `Alice` vs `alice` as distinct
accounts is a phishing/confusion vector; charset is already restricted
(good — no Unicode homographs), but canonicalization is unstated.

**Fix.** First-run flow: first registered user becomes admin and registration
auto-closes (env can re-open), or setup prints a one-time registration token.
At minimum, startup warning when registration is open on a non-loopback bind.
Usernames canonicalized to lowercase for uniqueness (display name is separate
and encrypted anyway — actually there is no display name; just lowercase the
username). Reserved names blocked. Document per-user quota override as a
post-ship admin feature; the global env quota is fine for v1 if registration
is closed by default after setup.

### F-16 — Metadata and traffic leakage (Medium, document + pad)

**What the server (and anyone with DB/object access) learns despite
encryption:** username, account creation, TOTP enabled, node count, kind
(file vs folder — folder structure size leaks), exact ciphertext size per
file (plaintext size within 28 bytes/chunk; last chunk gives size to the
byte), chunk count, created/updated timestamps (rename/move activity timing;
`metaCt` length change leaks name-length change), upload/download timing and
volumes, share existence/expiry/password-protected flag, share access times
and recipient IPs (correlates owner ↔ recipient), total used quota, password
change events and node count at change time, client IPs/User-Agents in audit
log. `metaCt` length leaks approximate name+mime length. The contract's
"server sees flat node list + kind + ciphertext sizes + timestamps only"
should be expanded into this list in THREAT_MODEL.md — "only" is doing heavy
lifting.

**Fix.** Cheap wins: pad metadata JSON to fixed buckets (e.g. 512 B / 1 KiB /
4 KiB) before encryption; pad shareMeta likewise. Optional setting: pad final
chunk plaintext to a bucket (64 KiB/1 MiB) — costs storage, hides exact size;
default off, document the trade-off. Don't put recipient IPs in the
owner-visible audit log (hash or omit; server logs are the operator's
business, the owner's audit view is a correlation leak). Coarsen
`createdAt`/`updatedAt` granularity if sorting allows (day-level is probably
too coarse for UX; hour-level still helps). Everything else is inherent to a
server-mediated design — say so.

### F-17 — Rollback, freshness, and unbound ciphertexts (Medium)

**Exploit.** AES-GCM gives authenticity, not freshness. A malicious or
backup-restored server can replay an old `metaCt` + `wrappedKey` + chunk set:
renamed/moved files revert, deleted-then-recreated content resurrects,
password change rolls back (F-06f), a share's meta/chunks revert to an older
version of the file. Concurrent devices editing metadata: `PUT
/api/nodes/:id/meta` is last-write-wins with no version check, so a stale
client silently clobbers a rename/move, and folder-graph corruption (cycles,
orphans, excessive depth) from a buggy/malicious client is accepted into
encrypted metadata that every other client must then parse defensively.
Unbound ciphertexts: `wrappedKey` via AES-KW has no AAD/context — swapping
wrappedKeys between two of the user's files fails downstream (chunk AAD
mismatch) so it's DoS-grade, not confidentiality, but AES-KW is also
deterministic (equal fileKeys → equal wraps; fileKeys are random so this is
theoretical) and gives no version binding. `shareMeta` encryption has no AAD
specified at all; per-share keys make cross-share swaps fail, but within-share
rollback works. `passwordWrap` likewise unbound (F-07).

**Fix.** Node `version` counter server-side, incremented on meta PUT, required
as `If-Match`/body field (CAS, 409 on stale); include version in metadata AAD
(`fileId || version`) and chunk AAD (F-08) so replayed old ciphertexts fail
decryption on clients that have seen newer state. Full rollback resistance
across fresh devices needs a client-pinned manifest root (e.g. hash chain
over node versions stored in an encrypted account blob) — later hardening,
document the residual. Replace AES-KW with AES-GCM key wrapping (random IV,
AAD = `"umbra-wrap-v1" || userId || nodeId || version`) or AES-KWP; this also
unifies wrap format with recovery/share wraps. Client-side metadata schema
validation with hard caps: name ≤ 255 chars, mime ≤ 127, parentId UUID or
null, timestamps sane, graph acyclic, depth ≤ 64, duplicate ids rejected —
a hostile share or corrupted account must not hang the client. Folder delete:
server can't see descendants (encrypted parentId), so orphaned nodes remain
consuming quota until a client garbage-collects; document and add a client
"repair/orphan sweep" rather than pretending delete is recursive.

### F-18 — Crypto parameter pinning (Medium)

Items the contract must state explicitly so slices don't diverge:
AES-GCM tag length 128 bits everywhere; IVs 12 B random from
`crypto.getRandomValues`; salts 16 B; shareId/uploadId/session ≥128-bit;
fileKey/shareMetaKey/recovery key 256-bit; strict canonical base64/base64url
decoding with exact length checks on every crypto field (`metaIv` 12 B,
`wrappedKey` 40 B if AES-KW stays, `shareMetaIv` 12 B, passwordWrap/recovery
wrap internal layout versioned: `{v, salt, iv, ct}` with iteration count
stored or fixed-by-version). IV collision analysis: random 12 B IVs under a
per-file key are safe (birthday bound ~2^32 chunks ≈ 16 EiB at 4 MiB — quota
makes it unreachable) *provided fileKeys are never reused across versions*
(F-08) — state that as an invariant. Metadata IVs under the long-lived
masterKey: millions of renames is still far from 2^32, acceptable; the
subkey split in F-09 reduces blast radius anyway. PBKDF2 600k is the OWASP
floor for HMAC-SHA256, not a margin — document the Argon2-wasm trade-off as
already planned, and revisit if a vetted Argon2id WASM with a pinned hash and
`wasm-unsafe-eval`-free instantiation becomes practical; note the current
choice means GPU offline guessing is the binding constraint on password
strength (F-02). Username enumeration via `login/start`: fake salts must be
HMAC(serverSecret, `"umbra-fake-salt-v1" || normalizedUsername`) truncated to
16 B, encoded identically to real salts; the server secret must be stable
across restarts (persisted, 0600) or fake salts change and become an oracle;
response timing for known vs unknown user should be in the same ballpark
(dummy Argon2id verify on unknown-user login, generic error). Registration
409 on taken username is an unavoidable enumeration channel on open instances
— acceptable, document; it makes `login/start` anti-enumeration mostly about
not leaking salts/TOTP state, which it achieves if the above holds.

### F-19 — Share page on the app origin (Medium)

**Exploit.** The public share route lives on the same origin as the
authenticated app. Any XSS-class bug reachable from share content (F-03) or
from shareMeta fields rendered on that page executes with the owner's session
if the owner opens their own link. The share page also trains recipients to
enter share passwords on the app origin — a lookalike instance phishes both
share passwords and account passwords interchangeably.

**Fix.** Ship-now minimum: share route loads no session, calls no
authenticated endpoints, renders shareMeta fields as text only, scrubs the
fragment immediately (F-07). Later: optional separate share origin
(`UMBRA_SHARE_ORIGIN`) serving only the share page + public endpoints, with
host-only session cookies ensuring no credential crosses over. Document that
recipients should verify the instance domain out-of-band for sensitive
shares.

### F-20 — Logs, audit, supply chain, misc (Low-Medium)

- **Logs:** "logs never contain bodies" is necessary but not sufficient —
  default Axum/tower-http tracing logs request URIs, which contain shareIds
  (bearer locators), node/upload ids, and usernames in paths if any are ever
  added. Redact `/api/public/shares/:id` and id segments in log output;
  never log `Authorization`/cookies/`otpauthUrl`/verifiers. Log injection via
  username/nodeId reflected into log lines — structured logging with escaped
  fields. Health endpoint version string is minor fingerprinting; keep it,
  it's useful for support, but don't add build details.
- **Audit log:** own-only (F-05), retention cap, no recipient IPs (F-16),
  events for login success/failure, password change, TOTP change, recovery
  use, share create/revoke, session revoke. Audit rows are server-written;
  a malicious server can forge them — don't present the audit log as proof
  against the operator.
- **DB/object backups** contain verifier hashes, salts, TOTP secrets
  (encrypted per F-11), recovery wraps, and all ciphertext: document backup
  handling and that `UMBRA_SECRET_KEY`/fake-salt secret must be backed up
  with the DB or TOTP/fake-salt continuity breaks.
- **Supply chain:** lockfiles committed, CI installs with `--locked`/
  `npm ci`, actions pinned by SHA, dependency audit in CI, SBOM on release.
  The frontend dependency tree is part of the trusted computing base for key
  handling (F-01) — keep it small, no analytics/error-reporting SDKs (they'd
  also violate `connect-src 'self'` and could capture fragments).
- **Error messages:** `{error, message}` with generic messages; no stack
  traces, SQL errors, filesystem paths, or S3 errors reflected to clients
  (path/bucket disclosure). 404 uniformity per F-05.
- **Timing:** constant-time compare for session/CSRF tokens (stated);
  verifier check goes through Argon2id verify (inherently not a string
  compare — ensure unknown-user path does dummy verify, F-18).

## What is already right (keep)

Per-file random keys; chunk AAD binding file+index; encrypted metadata
including parentId; distinct auth/master salts (pending F-02 domain
separation); Argon2id over the verifier at rest; fake salts on `login/start`;
hashed session tokens; HttpOnly + SameSite=Lax + double-submit CSRF;
`no-referrer`, COOP, nosniff, restrictive CSP skeleton; fragment-carried share
keys with same-error 404 on expired/missing shares; no presigned S3 URLs; no
third-party requests implied by `connect-src 'self'`; honest SECURITY.md
notes planned for verifier capture and the PBKDF2/Argon2 trade-off. The fixes
above are about pinning down the unspecified edges, not reworking the design.
