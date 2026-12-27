# Supply-chain & deployment hardening

Umbra's security rests on JavaScript served by the server: a tampered
bundle can exfiltrate passwords/keys before encryption while looking
identical. This document covers how dependencies are pinned, audited
and updated, how releases are made verifiable, and how a deployment
is hardened. It complements `SECURITY.md` / `docs/THREAT_MODEL.md`.

## 1. Pinned dependencies (lockfiles are the source of truth)

- **Rust:** `server/Cargo.lock` is committed. Builds use
  `cargo build --locked` (Dockerfile, CI), which fails rather than
  silently re-resolving if the lockfile is stale/missing.
- **Web:** `web/package-lock.json` is committed. Builds use `npm ci`,
  which installs exactly the lockfile and fails if it disagrees with
  `package.json`. There is deliberately **no `npm install` fallback**
  anywhere (Dockerfile/CI): a missing lockfile is a build failure,
  not an invitation to resolve fresh, unreviewed versions.
- **GitHub Actions:** every `uses:` is pinned to a full 40-character
  commit SHA with the version as a trailing comment
  (`actions/checkout@<sha> # v4.4.0`). Tags/branches are mutable and
  have been repointed in real attacks; SHAs cannot move. Dependabot
  understands this form and bumps SHA + comment together.
- **Container base images** (`node:22-bookworm-slim`,
  `rust:1-bookworm`, `debian:bookworm-slim`, `caddy:2-alpine`) are
  floating tags, updated via Dependabot's docker/docker-compose
  ecosystems. For a release build, pin by digest and record the
  digests in the release notes:

  ```sh
  docker buildx imagetools inspect node:22-bookworm-slim   # get digest
  # then build with e.g. node:22-bookworm-slim@sha256:<digest>
  ```

  Digest pinning trades automatic base-image security patches for
  reproducibility — only do it together with the Dependabot review
  cadence below, never as a set-and-forget.

## 2. Auditing & updates

Run before every release, and review Dependabot PRs weekly
(`.github/dependabot.yml`: cargo, npm, docker, docker-compose and
github-actions, Mondays; security updates arrive immediately).
Dependabot PRs are **never auto-merged** — a human reviews the
changelog/diff, because the update channel itself is an attack path.

```sh
# Rust: known-vulnerability scan against the RustSec advisory DB.
cargo install cargo-audit --locked   # once
cd server && cargo audit             # exit != 0 on vulnerabilities

# Web: npm's advisory audit (production deps are what ships).
cd web && npm audit --omit=dev
npm audit                            # include dev deps before releases
```

CI (see §5) runs both audits on every push/PR so a newly disclosed
advisory against already-pinned versions fails loudly instead of
waiting for the next Dependabot cycle. Treat audit failures as
release blockers unless a written exception (advisory ID, why it is
not exploitable here, expiry date) is recorded in the PR.

## 3. SBOM (software bill of materials)

Generate per release and attach to the release (not committed;
`sbom/` is gitignored):

```sh
mkdir -p sbom
# Rust (CycloneDX):
cargo install cargo-cyclonedx --locked   # once
(cd server && cargo cyclonedx --format json)
mv server/*.cdx.json sbom/umbra-server.cdx.json

# Web (CycloneDX via npm's built-in SBOM; needs the lockfile):
cd web && npm sbom --sbom-format cyclonedx > ../sbom/umbra-web.cdx.json
```

An SBOM lets users/downstream scanners match a newly disclosed CVE
against exactly what a release contains, without rebuilding it.

## 4. Reproducible builds & signed, verifiable releases

- Build releases from a clean checkout of the release tag with the
  committed lockfiles (`--locked` / `npm ci` as above) and set
  `SOURCE_DATE_EPOCH` to the tag commit time so embedded timestamps
  are stable:

  ```sh
  export SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
  docker build --build-arg SOURCE_DATE_EPOCH -t umbra:<version> .
  ```

  (Bit-for-bit reproducibility also needs digest-pinned base images,
  §1, and identical toolchain versions; record `rustc --version`,
  `node --version` and base digests in the release notes. Where full
  reproducibility is not achieved, the bundle fingerprint below is
  the verification anchor.)
- **Publish with every release**, in the release notes:
  1. the web bundle **SHA-384 fingerprint** and the `integrity.json`
     for that build (per-file SHA-384 hashes + fingerprint);
  2. SHA-256 checksums of any binary/image artifacts;
  3. the SBOMs (§3);
  4. a signature over the checksums/fingerprint, e.g. keyless cosign
     (Sigstore, tied to the release workflow identity) for images:

     ```sh
     cosign sign --yes <registry>/umbra@sha256:<digest>
     cosign verify <registry>/umbra@sha256:<digest> \
       --certificate-identity-regexp 'https://github.com/<owner>/<repo>/.*' \
       --certificate-oidc-issuer https://token.actions.githubusercontent.com
     ```

     or minisign for files/checksum lists, with the public key
     published in the repo and in release notes:

     ```sh
     minisign -Sm SHA256SUMS            # sign
     minisign -Vm SHA256SUMS -P <pubkey>  # verify
     ```

  Signing keys must never live in the repo or in CI secrets beyond a
  dedicated, environment-protected release job.
- **Users verify a deployment** (their own or one they are about to
  trust with a password) with the fingerprint from the release notes
  obtained out-of-band — not from the server being checked:

  ```sh
  node scripts/verify-bundle.mjs https://files.example.com \
      --fingerprint sha384-<from release notes>
  # or, against integrity.json served by the deployment (weaker:
  # only proves self-consistency, not authenticity):
  node scripts/verify-bundle.mjs https://files.example.com
  ```

  The script fetches `/` plus every script/style asset it references,
  computes SHA-384 hashes, checks SRI attributes if present, rejects
  cross-origin assets and off-origin redirects, warns on missing
  HSTS/CSP (`--strict-headers` to fail), and exits nonzero on any
  mismatch. TLS verification is always on; plain HTTP is refused
  except on loopback. Maintainers produce the fingerprint with
  `--print` against a trusted local build.

## 5. CI hardening

The hardened workflow is proposed in `docs/ci-workflow-proposed.yml`
(SHA-pinned actions, least-privilege `permissions: contents: read`,
`persist-credentials: false`, locked installs, `cargo audit`,
`npm audit`, SBOM generation + artifact upload). It is **not** live
until a maintainer copies it over `.github/workflows/ci.yml` —
automation used to prepare it cannot push workflow files. When
copying, re-resolve each action SHA against its tag
(`gh api repos/<owner>/<repo>/git/ref/tags/<tag> --jq .object.sha`)
if any time has passed, and keep the `# vX.Y.Z` comments so
Dependabot can maintain the pins.

## 6. Deployment hardening (Compose + Caddy)

- Two explicit profiles, **nothing runs by default** (fail-closed):
  `--profile local` = plain HTTP on `127.0.0.1:8080` only;
  `--profile tls` = production. Enabling both errors (shared
  `container_name`) instead of double-running against one volume.
- Production app (`umbra-prod`) publishes **no port**; Caddy is the
  only entry point, so plaintext access cannot bypass TLS/HSTS. The
  app runs with `UMBRA_ENV=production`, `UMBRA_COOKIE_SECURE=1`,
  `UMBRA_BEHIND_TLS_PROXY=1`.
- Caddy (`./Caddyfile`, committed, secret-free): TLS 1.2/1.3 only
  with explicit curves, HSTS (`max-age=31536000; includeSubDomains`),
  `Server` header stripped, admin API **off** (the app container
  cannot reconfigure the proxy over the Docker network), and
  `X-Forwarded-Proto/-Host/-For` + `X-Real-IP` **overwritten** from
  the real connection — client-supplied forwarding headers are never
  trusted. Other security headers (CSP etc.) are set by the app and
  pass through unduplicated. The placeholder domain cannot obtain a
  certificate: an unedited Caddyfile fails closed.
- Containers: non-root app user (`10001:10001`), read-only root
  filesystems, writable paths limited to the data volume + small
  tmpfs, `cap_drop: ALL` (Caddy additionally gets only
  `NET_BIND_SERVICE`), `no-new-privileges`, PID/CPU/memory limits,
  bounded log rotation. Caddy still runs as root inside its container
  (official-image requirement for low ports + cert volumes) — the
  caps/read-only/limits above are the containment; do not add
  capabilities to it.
- **Secrets are environment-only.** The server has no `*_FILE` /
  Docker-secrets support (`server/src/config.rs` reads env vars
  only), so compose `secrets:` mounts would silently do nothing.
  Put `UMBRA_S3_ACCESS_KEY` / `UMBRA_S3_SECRET_KEY` etc. in a
  gitignored `.env` (`chmod 600`) or inject them from your platform
  secret manager; never commit literal values. If `_FILE` support is
  added to the server later, switch to compose secrets and update
  this section.
- Back up `umbra-data` **and** `caddy-data` (certificates/ACME
  account) as units; losing `caddy-data` risks Let's Encrypt rate
  limits on re-issuance.
