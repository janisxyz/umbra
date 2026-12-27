#!/usr/bin/env node
// verify-bundle.mjs — verify a deployed Umbra web bundle against the
// integrity data published with its release.
//
// Why: Umbra's encryption happens in JavaScript served by the server.
// A compromised/MITM'd server could serve altered JS that exfiltrates
// keys/passwords while looking identical. This script fetches the
// deployed index page and every asset it references, computes SHA-384
// hashes, and compares them against (a) integrity.json and/or (b) an
// expected bundle fingerprint obtained out-of-band (release notes).
// Any mismatch exits nonzero. See docs/SUPPLY_CHAIN.md.
//
// Usage:
//   node scripts/verify-bundle.mjs https://files.example.com
//   node scripts/verify-bundle.mjs https://files.example.com \
//       --fingerprint sha384-<base64 from the release notes>
//   node scripts/verify-bundle.mjs https://files.example.com \
//       --integrity ./integrity.json        # local file or URL
//   node scripts/verify-bundle.mjs https://files.example.com --print
//       # print computed hashes/fingerprint, compare nothing
//       # (for producing the release fingerprint — run it against a
//       #  build you trust, never to bless an unknown deployment)
//
// Exit codes: 0 = verified (or --print), 1 = mismatch, 2 = error.
// TLS certificate verification is always on; there is deliberately no
// --insecure flag. Plain http:// is accepted only for loopback hosts.
//
// Bundle fingerprint definition (stable; publish this in releases):
//   sha384-<base64( SHA-384( concat over index+assets sorted by path
//                             of "<path> sha384-<base64>\n" ) )>
// where <path> is the URL pathname (index is "/").
//
// integrity.json accepted shapes:
//   { "fingerprint": "sha384-...", "files": { "/assets/x.js": "sha384-..." } }
//   { "assets": { ...same map... } }
//   { "files": [ { "path": "/assets/x.js", "integrity": "sha384-..." } ] }
//   { "/assets/x.js": "sha384-...", ... }          (flat map)
// Hash values may be "sha384-<base64>", bare base64, or hex.

import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";

const TIMEOUT_MS = 15_000;

function fail(code, msg) {
  console.error(`verify-bundle: ${msg}`);
  process.exit(code);
}

function parseArgs(argv) {
  const opts = { print: false, strictHeaders: false };
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--print") opts.print = true;
    else if (a === "--strict-headers") opts.strictHeaders = true;
    else if (a === "--fingerprint") opts.fingerprint = argv[++i];
    else if (a === "--integrity") opts.integrity = argv[++i];
    else if (a === "--help" || a === "-h") {
      console.log("Usage: node scripts/verify-bundle.mjs <base-url> [--fingerprint sha384-...] [--integrity <file-or-url>] [--print] [--strict-headers]");
      process.exit(0);
    } else if (a.startsWith("--")) fail(2, `unknown option ${a}`);
    else positional.push(a);
  }
  if (positional.length !== 1) fail(2, "exactly one base URL is required (see --help)");
  if ((opts.fingerprint !== undefined && !opts.fingerprint) ||
      (opts.integrity !== undefined && !opts.integrity)) {
    fail(2, "--fingerprint/--integrity require a value");
  }
  opts.base = positional[0];
  return opts;
}

function sha384(buf) {
  return "sha384-" + createHash("sha384").update(buf).digest("base64");
}

// Normalise a hash from integrity.json to "sha384-<base64>".
function normaliseHash(value) {
  if (typeof value !== "string") return null;
  const v = value.trim();
  if (v.startsWith("sha384-")) return v;
  if (/^[0-9a-fA-F]{96}$/.test(v)) {
    return "sha384-" + Buffer.from(v, "hex").toString("base64");
  }
  if (/^[A-Za-z0-9+/=]{64}$/.test(v)) return "sha384-" + v;
  return null;
}

async function fetchBytes(url, baseOrigin) {
  let res;
  try {
    res = await fetch(url, {
      redirect: "follow",
      signal: AbortSignal.timeout(TIMEOUT_MS),
      headers: { "user-agent": "umbra-verify-bundle" },
    });
  } catch (e) {
    fail(2, `fetch failed for ${url}: ${e.message}`);
  }
  if (!res.ok) fail(2, `fetch failed for ${url}: HTTP ${res.status}`);
  // A redirect off-origin means we are no longer verifying the
  // deployment we were pointed at.
  if (new URL(res.url).origin !== baseOrigin) {
    fail(1, `${url} redirected off-origin to ${res.url}`);
  }
  return { buf: Buffer.from(await res.arrayBuffer()), headers: res.headers };
}

// Extract same-origin script/stylesheet asset paths from index HTML,
// plus any SRI integrity attributes to cross-check.
function parseAssets(html, baseUrl) {
  const assets = new Map(); // pathname -> sri attr or null
  const tagRe = /<(?:script|link)\b[^>]*>/gi;
  for (const tag of html.match(tagRe) ?? []) {
    const ref = tag.match(/\b(?:src|href)\s*=\s*"([^"]+)"/i)?.[1]
      ?? tag.match(/\b(?:src|href)\s*=\s*'([^']+)'/i)?.[1];
    if (!ref || ref.startsWith("data:") || ref.startsWith("#")) continue;
    let url;
    try { url = new URL(ref, baseUrl); } catch { continue; }
    if (url.origin !== baseUrl.origin) {
      fail(1, `index references cross-origin asset ${url.href} — refusing to trust it`);
    }
    const sri = tag.match(/\bintegrity\s*=\s*"([^"]+)"/i)?.[1] ?? null;
    assets.set(url.pathname, sri);
  }
  return assets;
}

function parseIntegrity(json) {
  const out = { fingerprint: null, files: new Map() };
  if (!json || typeof json !== "object") fail(2, "integrity data is not a JSON object");
  out.fingerprint = normaliseHash(json.fingerprint ?? json.bundle ?? json.bundleFingerprint);
  const add = (path, hash) => {
    const h = normaliseHash(hash);
    if (!h) fail(2, `unrecognised hash format for ${path} in integrity data`);
    out.files.set(path.startsWith("/") ? path : "/" + path, h);
  };
  const map = json.files && !Array.isArray(json.files) ? json.files
    : json.assets && !Array.isArray(json.assets) ? json.assets
    : null;
  if (map) for (const [p, h] of Object.entries(map)) add(p, h);
  else if (Array.isArray(json.files) || Array.isArray(json.assets)) {
    for (const e of json.files ?? json.assets) {
      add(e.path ?? e.name, e.integrity ?? e.sha384 ?? e.hash);
    }
  } else {
    for (const [p, h] of Object.entries(json)) {
      if (typeof h === "string" && p.startsWith("/")) add(p, h);
    }
  }
  return out;
}

async function loadIntegrity(opts, baseUrl) {
  const source = opts.integrity ?? new URL("/integrity.json", baseUrl).href;
  let text;
  if (/^https?:\/\//i.test(source)) {
    const { buf } = await fetchBytes(source, baseUrl.origin);
    text = buf.toString("utf8");
  } else {
    try { text = await readFile(source, "utf8"); }
    catch (e) { fail(2, `cannot read integrity file ${source}: ${e.message}`); }
  }
  try { return parseIntegrity(JSON.parse(text)); }
  catch (e) {
    if (e instanceof SyntaxError) fail(2, `integrity data from ${source} is not valid JSON`);
    throw e;
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  let baseUrl;
  try { baseUrl = new URL(opts.base); } catch { fail(2, `invalid base URL: ${opts.base}`); }
  const loopback = ["localhost", "127.0.0.1", "::1"].includes(baseUrl.hostname);
  if (baseUrl.protocol === "http:" && !loopback) {
    fail(2, "refusing plain http:// for a non-loopback host — bundle verification over an unauthenticated channel proves nothing");
  }
  if (baseUrl.protocol !== "https:" && baseUrl.protocol !== "http:") {
    fail(2, `unsupported protocol ${baseUrl.protocol}`);
  }

  const indexUrl = new URL("/", baseUrl);
  const { buf: indexBuf, headers } = await fetchBytes(indexUrl.href, baseUrl.origin);
  const computed = new Map();
  computed.set("/", sha384(indexBuf));

  const assets = parseAssets(indexBuf.toString("utf8"), baseUrl);
  if (assets.size === 0) fail(1, "index page references no script/style assets — not an Umbra bundle?");
  let mismatches = 0;
  for (const [path, sri] of [...assets.entries()].sort()) {
    const { buf } = await fetchBytes(new URL(path, baseUrl).href, baseUrl.origin);
    const hash = sha384(buf);
    computed.set(path, hash);
    if (sri && normaliseHash(sri) !== hash) {
      console.error(`MISMATCH ${path}: SRI attribute ${sri} != computed ${hash}`);
      mismatches++;
    }
  }

  const fingerprint = sha384(Buffer.from(
    [...computed.entries()].sort(([a], [b]) => a.localeCompare(b))
      .map(([p, h]) => `${p} ${h}\n`).join(""),
    "utf8",
  ));

  for (const [p, h] of [...computed.entries()].sort()) console.log(`${h}  ${p}`);
  console.log(`bundle fingerprint: ${fingerprint}`);

  // Transport/header sanity (warnings unless --strict-headers).
  const headerProblems = [];
  if (baseUrl.protocol === "https:" && !headers.get("strict-transport-security")) {
    headerProblems.push("missing Strict-Transport-Security on /");
  }
  if (!headers.get("content-security-policy")) {
    headerProblems.push("missing Content-Security-Policy on /");
  }
  for (const p of headerProblems) {
    console.error(`${opts.strictHeaders ? "MISMATCH" : "warning"}: ${p}`);
    if (opts.strictHeaders) mismatches++;
  }

  if (opts.print) {
    if (mismatches) fail(1, `${mismatches} problem(s) found`);
    console.log("(--print: nothing compared)");
    return;
  }

  const expectedFingerprint = normaliseHash(opts.fingerprint);
  if (opts.fingerprint && !expectedFingerprint) {
    fail(2, `--fingerprint is not a sha384 hash: ${opts.fingerprint}`);
  }

  // integrity.json is consulted unless the caller supplied ONLY an
  // out-of-band fingerprint and explicitly no integrity source.
  let integrity = null;
  if (opts.integrity || !expectedFingerprint) {
    integrity = await loadIntegrity(opts, baseUrl);
  }

  if (integrity) {
    for (const [path, hash] of computed) {
      const listed = integrity.files.get(path)
        ?? (path === "/" ? integrity.files.get("/index.html") : undefined);
      if (integrity.files.size > 0 && !listed) {
        console.error(`MISMATCH ${path}: served but not listed in integrity data`);
        mismatches++;
      } else if (listed && listed !== hash) {
        console.error(`MISMATCH ${path}: integrity ${listed} != computed ${hash}`);
        mismatches++;
      }
    }
    for (const path of integrity.files.keys()) {
      if (!computed.has(path) && path !== "/index.html") {
        console.error(`MISMATCH ${path}: listed in integrity data but not referenced by index`);
        mismatches++;
      }
    }
    if (integrity.fingerprint && integrity.fingerprint !== fingerprint) {
      console.error(`MISMATCH bundle fingerprint: integrity ${integrity.fingerprint} != computed ${fingerprint}`);
      mismatches++;
    }
    if (!integrity.fingerprint && integrity.files.size === 0) {
      fail(2, "integrity data contains neither a fingerprint nor file hashes");
    }
  }

  if (expectedFingerprint && expectedFingerprint !== fingerprint) {
    console.error(`MISMATCH bundle fingerprint: expected ${expectedFingerprint} != computed ${fingerprint}`);
    mismatches++;
  }

  if (mismatches) fail(1, `${mismatches} mismatch(es) — DO NOT TRUST this deployment's JavaScript`);
  console.log("OK: deployed bundle matches the expected integrity data.");
}

await main();
