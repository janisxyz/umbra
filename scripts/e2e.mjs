#!/usr/bin/env node
/**
 * Umbra end-to-end test against a running server.
 *
 *   UMBRA_URL=http://127.0.0.1:18080 node scripts/e2e.mjs
 *
 * Defaults to http://127.0.0.1:18080. Requires Node >= 18 (global fetch +
 * WebCrypto) and a server with registration enabled
 * (UMBRA_ALLOW_REGISTER=1) and at least ~6 MiB of quota for the new user.
 *
 * This script is an independent re-implementation of the client crypto in
 * web/src/crypto.ts (it imports nothing from the web build), so it catches
 * drift between the documented wire format and the server:
 *
 *   verifier  = PBKDF2-HMAC-SHA256("umbra-auth-v1\0"   || NFC(password),
 *                                 authSalt, 600k, 256 bit)
 *   masterKey = PBKDF2-HMAC-SHA256("umbra-master-v1\0" || NFC(password),
 *                                 masterSalt, 600k) -> AES-256-GCM
 *   metadata  = AES-GCM(masterKey, random IV, AAD = nodeId UTF-8)
 *   fileKey   = random AES-256-GCM, wrapped with AES-KW under masterKey
 *   chunk i   = IV || AES-GCM(fileKey, IV, AAD = nodeId || u64BE(i), plain)
 *   share     = fragment payload base64url(fileKey raw || shareMetaKey raw);
 *               share metadata AES-GCM(shareMetaKey, AAD "umbra-share-meta-v1")
 *               and includes nodeId (chunk AAD binding for the recipient)
 *
 * Flow: health -> unauthenticated 401 -> register (with recovery bundle)
 * -> CSRF-missing 403 -> folder -> resumable upload of a real 5 MiB
 * two-chunk file -> node list + metadata decrypt + unwrap -> download +
 * decrypt + byte equality -> share -> public download via fragment
 * payload + byte equality -> unknown share 404 -> wrong-password login
 * 401 -> correct login -> cleanup (share/node/folder delete, logout).
 *
 * Note on rate limits: auth endpoints allow 10/min/IP. One run makes
 * 1 register + 1 login/start + 2 login calls, so a few runs per minute
 * against the same server are fine; rapid-fire reruns may see 429s.
 *
 * Exit code 0 = every check passed, 1 = first failure (with context).
 * Set UMBRA_E2E_KEEP=1 to skip cleanup and keep the created account/data.
 */

const BASE = (process.env.UMBRA_URL || 'http://127.0.0.1:18080').replace(/\/+$/, '');
const KEEP = process.env.UMBRA_E2E_KEEP === '1';

const PBKDF2_ITERATIONS = 600_000;
const PLAIN_CHUNK_SIZE = 4 * 1024 * 1024;
const FILE_SIZE = 5 * 1024 * 1024; // 2 chunks: 4 MiB + 1 MiB
const FILE_NAME = 'e2e-5mib.bin';

const subtle = globalThis.crypto?.subtle;
if (!subtle || typeof fetch !== 'function') {
  console.error('e2e: Node >= 18 with global fetch and WebCrypto is required.');
  process.exit(1);
}

const utf8 = new TextEncoder();
const utf8Decoder = new TextDecoder();

// ---------------------------------------------------------------------------
// Tiny assertion / reporting harness
// ---------------------------------------------------------------------------

let checks = 0;
const startedAt = Date.now();

function check(name, condition, detail = '') {
  checks += 1;
  if (!condition) {
    throw new Error(`check failed: ${name}${detail ? ` — ${detail}` : ''}`);
  }
  console.log(`  ok ${String(checks).padStart(2)}  ${name}`);
}

function step(name) {
  console.log(`\n== ${name}`);
}

function expectStatus(name, res, expected) {
  const list = Array.isArray(expected) ? expected : [expected];
  check(
    `${name} -> ${list.join('|')}`,
    list.includes(res.status),
    `got ${res.status}: ${res.text.slice(0, 300)}`,
  );
}

function expectBytesEqual(name, actual, expected) {
  let mismatch = -1;
  if (actual.byteLength === expected.byteLength) {
    for (let i = 0; i < actual.byteLength; i++) {
      if (actual[i] !== expected[i]) {
        mismatch = i;
        break;
      }
    }
  }
  check(
    name,
    actual.byteLength === expected.byteLength && mismatch === -1,
    `lengths ${actual.byteLength} vs ${expected.byteLength}, first mismatch at ${mismatch}`,
  );
}

async function sha256Hex(bytes) {
  const digest = new Uint8Array(await subtle.digest('SHA-256', bytes));
  return [...digest].map((b) => b.toString(16).padStart(2, '0')).join('');
}

// ---------------------------------------------------------------------------
// Encodings (mirror crypto.ts: standard base64 on the wire, base64url only
// in the share fragment)
// ---------------------------------------------------------------------------

function toBase64(bytes) {
  let binary = '';
  const stepSize = 0x8000;
  for (let i = 0; i < bytes.length; i += stepSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + stepSize));
  }
  return btoa(binary);
}

function fromBase64(value) {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function toBase64Url(bytes) {
  return toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(value) {
  const b64 = value.replace(/-/g, '+').replace(/_/g, '/');
  return fromBase64(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
}

function randomBytes(length) {
  const bytes = new Uint8Array(length);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

function concatBytes(parts) {
  const out = new Uint8Array(parts.reduce((sum, p) => sum + p.byteLength, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Client crypto replication (see header; keep in sync with web/src/crypto.ts)
// ---------------------------------------------------------------------------

async function importPassword(password, domain) {
  const material = concatBytes([
    utf8.encode(domain),
    utf8.encode(password.normalize('NFC')),
  ]);
  return subtle.importKey('raw', material, 'PBKDF2', false, [
    'deriveKey',
    'deriveBits',
  ]);
}

function pbkdf2Params(saltBytes) {
  return {
    name: 'PBKDF2',
    salt: saltBytes,
    iterations: PBKDF2_ITERATIONS,
    hash: 'SHA-256',
  };
}

async function deriveVerifier(password, authSaltB64) {
  const base = await importPassword(password, 'umbra-auth-v1\0');
  const bits = await subtle.deriveBits(
    pbkdf2Params(fromBase64(authSaltB64)),
    base,
    256,
  );
  return toBase64(new Uint8Array(bits));
}

async function deriveMasterKey(password, masterSaltB64) {
  const base = await importPassword(password, 'umbra-master-v1\0');
  return subtle.deriveKey(
    pbkdf2Params(fromBase64(masterSaltB64)),
    base,
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey'],
  );
}

async function exportRaw(key) {
  return new Uint8Array(await subtle.exportKey('raw', key));
}

async function importAesGcmKey(raw) {
  return subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, true, [
    'encrypt',
    'decrypt',
  ]);
}

/** AES-KW handle over the master key material (crypto.ts masterWrapKey). */
async function masterWrapKey(masterKey) {
  return subtle.importKey(
    'raw',
    await exportRaw(masterKey),
    { name: 'AES-KW', length: 256 },
    false,
    ['wrapKey', 'unwrapKey'],
  );
}

async function encryptJson(key, aad, value) {
  const iv = randomBytes(12);
  const ct = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    key,
    utf8.encode(JSON.stringify(value)),
  );
  return { iv: toBase64(iv), ct: toBase64(new Uint8Array(ct)) };
}

async function decryptJson(key, aad, ivB64, ctB64) {
  const plain = await subtle.decrypt(
    { name: 'AES-GCM', iv: fromBase64(ivB64), additionalData: aad },
    key,
    fromBase64(ctB64),
  );
  return JSON.parse(utf8Decoder.decode(plain));
}

function chunkAad(nodeId, index) {
  const idBytes = utf8.encode(nodeId);
  const aad = new Uint8Array(idBytes.byteLength + 8);
  aad.set(idBytes, 0);
  new DataView(aad.buffer).setBigUint64(idBytes.byteLength, BigInt(index), false);
  return aad;
}

async function encryptChunk(fileKey, nodeId, index, plain) {
  const iv = randomBytes(12);
  const ct = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: chunkAad(nodeId, index) },
    fileKey,
    plain,
  );
  return concatBytes([iv, new Uint8Array(ct)]);
}

async function decryptChunk(fileKey, nodeId, index, stored) {
  const plain = await subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: stored.slice(0, 12),
      additionalData: chunkAad(nodeId, index),
    },
    fileKey,
    stored.slice(12),
  );
  return new Uint8Array(plain);
}

/**
 * Recovery bundle: random 256-bit recovery key wraps the master key
 * (AES-KW); the recovery verifier is PBKDF2 over
 * "umbra-recovery-v1\0" || rawRecoveryKey with a fresh salt.
 */
async function makeRecoveryBundle(masterKey) {
  const raw = randomBytes(32);
  const recoverySalt = toBase64(randomBytes(16));
  const wrapKey = await subtle.importKey(
    'raw',
    raw,
    { name: 'AES-KW', length: 256 },
    false,
    ['wrapKey', 'unwrapKey'],
  );
  const recoveryWrap = toBase64(
    new Uint8Array(await subtle.wrapKey('raw', masterKey, wrapKey, 'AES-KW')),
  );
  const material = concatBytes([utf8.encode('umbra-recovery-v1\0'), raw]);
  const base = await subtle.importKey('raw', material, 'PBKDF2', false, [
    'deriveBits',
  ]);
  const bits = await subtle.deriveBits(
    pbkdf2Params(fromBase64(recoverySalt)),
    base,
    256,
  );
  return {
    recoveryWrap,
    recoverySalt,
    recoveryVerifier: toBase64(new Uint8Array(bits)),
  };
}

// ---------------------------------------------------------------------------
// HTTP client with a cookie jar (session + CSRF double-submit)
// ---------------------------------------------------------------------------

class Client {
  constructor() {
    this.cookies = new Map();
  }

  cookieHeader() {
    return [...this.cookies.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
  }

  absorbCookies(headers) {
    const setCookies =
      typeof headers.getSetCookie === 'function'
        ? headers.getSetCookie()
        : [headers.get('set-cookie')].filter(Boolean);
    for (const line of setCookies) {
      const pair = line.split(';', 1)[0];
      const eq = pair.indexOf('=');
      if (eq === -1) continue;
      const name = pair.slice(0, eq).trim();
      const value = pair.slice(eq + 1).trim();
      if (value === '') this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
    return setCookies;
  }

  /**
   * options: { json, raw (Uint8Array), csrf: true|false|'wrong',
   *            cookies: boolean (send jar; default true) }
   * Mutations send x-umbra-csrf from the jar unless csrf === false.
   */
  async request(method, path, options = {}) {
    const headers = { Accept: 'application/json' };
    let body;
    if (options.json !== undefined) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(options.json);
    } else if (options.raw !== undefined) {
      headers['Content-Type'] = 'application/octet-stream';
      body = options.raw;
    }
    if (options.cookies !== false && this.cookies.size > 0) {
      headers.Cookie = this.cookieHeader();
    }
    const mutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method);
    if (mutating && options.csrf !== false) {
      const token =
        options.csrf === 'wrong'
          ? 'wrong-csrf-token'
          : this.cookies.get('umbra_csrf');
      if (token) headers['x-umbra-csrf'] = token;
    }

    let res;
    try {
      res = await fetch(`${BASE}${path}`, { method, headers, body });
    } catch (err) {
      throw new Error(
        `${method} ${path} failed to reach ${BASE} (${err.message}). ` +
          'Is the server running there? Set UMBRA_URL to its base URL.',
      );
    }
    const bytes = new Uint8Array(await res.arrayBuffer());
    const setCookies = this.absorbCookies(res.headers);
    const text = utf8Decoder.decode(bytes);
    let json;
    try {
      json = text ? JSON.parse(text) : undefined;
    } catch {
      json = undefined;
    }
    return { status: res.status, headers: res.headers, setCookies, bytes, text, json };
  }
}

// ---------------------------------------------------------------------------
// Deterministic 5 MiB test file: seeded PRNG + known markers at the start,
// the chunk boundary, and the end, so truncation/reordering is obvious.
// ---------------------------------------------------------------------------

function makeTestFile() {
  const data = new Uint8Array(FILE_SIZE);
  let state = 0x5eed1234;
  for (let i = 0; i < data.length; i++) {
    // mulberry32
    state = (state + 0x6d2b79f5) | 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    data[i] = ((t ^ (t >>> 14)) >>> 0) & 0xff;
  }
  const markers = [
    [0, 'UMBRA-E2E-START'],
    [PLAIN_CHUNK_SIZE - 8, 'UMBRA-E2E-BOUNDARY'],
    [FILE_SIZE - 16, 'UMBRA-E2E-END!!!'],
  ];
  for (const [offset, marker] of markers) data.set(utf8.encode(marker), offset);
  return data;
}

// ---------------------------------------------------------------------------
// Main flow
// ---------------------------------------------------------------------------

async function main() {
  const suffix = `${Date.now().toString(36)}${Math.floor(Math.random() * 1e4)}`;
  const username = `e2e_${suffix}`.slice(0, 32);
  const password = `e2e-password-${suffix}-correct-horse`;
  const client = new Client();
  const anon = new Client(); // never holds cookies: public/unauth probes

  let folderId;
  let nodeId;
  let shareId;
  let registered = false;

  console.log(`Umbra e2e against ${BASE} as ${username}`);

  try {
    step('health + unauthenticated access');
    const health = await client.request('GET', '/api/health');
    expectStatus('GET /api/health', health, 200);
    check('health reports ok', health.json?.ok === true, health.text);
    check(
      'security headers present (CSP + nosniff)',
      (health.headers.get('content-security-policy') || '').includes(
        "default-src 'self'",
      ) && health.headers.get('x-content-type-options') === 'nosniff',
    );

    const unauthNodes = await anon.request('GET', '/api/nodes', { cookies: false });
    expectStatus('GET /api/nodes without session', unauthNodes, 401);
    check(
      '401 uses contract error shape',
      unauthNodes.json?.error === 'unauthorized',
      unauthNodes.text,
    );
    const unauthMe = await anon.request('GET', '/api/me', { cookies: false });
    expectStatus('GET /api/me without session', unauthMe, 401);

    step('register with client-derived keys + recovery bundle');
    const authSalt = toBase64(randomBytes(16));
    const masterSalt = toBase64(randomBytes(16));
    check('auth/master salts differ', authSalt !== masterSalt);
    const [verifier, masterKey] = await Promise.all([
      deriveVerifier(password, authSalt),
      deriveMasterKey(password, masterSalt),
    ]);
    // Domain separation, proven locally before anything is sent: with the
    // same salt the verifier must still not equal the master key bytes.
    const sameSaltMaster = await deriveMasterKey(password, authSalt);
    check(
      'domain separation: verifier != master key even with identical salt',
      toBase64(await exportRaw(sameSaltMaster)) !== verifier,
    );
    const recovery = await makeRecoveryBundle(masterKey);

    const register = await client.request('POST', '/api/auth/register', {
      json: { username, authSalt, masterSalt, verifier, ...recovery },
    });
    expectStatus('POST /api/auth/register', register, 201);
    registered = true;
    check(
      'register returns the user',
      register.json?.user?.username === username,
      register.text,
    );
    check(
      'session + CSRF cookies set, session is HttpOnly',
      client.cookies.has('umbra_session') &&
        client.cookies.has('umbra_csrf') &&
        register.setCookies.some(
          (c) => c.startsWith('umbra_session=') && /httponly/i.test(c),
        ),
      register.setCookies.join(' | '),
    );

    const me = await client.request('GET', '/api/me');
    expectStatus('GET /api/me with session', me, 200);
    check(
      'me reports username, zero usage, TOTP off',
      me.json?.username === username &&
        me.json?.usedBytes === 0 &&
        me.json?.totpEnabled === false,
      me.text,
    );

    step('CSRF double-submit');
    folderId = globalThis.crypto.randomUUID();
    const folderMeta = await encryptJson(masterKey, utf8.encode(folderId), {
      name: 'e2e folder',
      mime: 'inode/directory',
      size: 0,
      parentId: null,
      createdAt: new Date().toISOString(),
      modifiedAt: new Date().toISOString(),
      chunkCount: 0,
      plainChunkSize: PLAIN_CHUNK_SIZE,
    });
    const folderBody = { id: folderId, metaIv: folderMeta.iv, metaCt: folderMeta.ct };

    const csrfMissing = await client.request('POST', '/api/nodes/folder', {
      json: folderBody,
      csrf: false,
    });
    expectStatus('POST /api/nodes/folder without CSRF header', csrfMissing, 403);
    const csrfWrong = await client.request('POST', '/api/nodes/folder', {
      json: folderBody,
      csrf: 'wrong',
    });
    expectStatus('POST /api/nodes/folder with wrong CSRF header', csrfWrong, 403);

    const folder = await client.request('POST', '/api/nodes/folder', {
      json: folderBody,
    });
    expectStatus('POST /api/nodes/folder with CSRF header', folder, 201);
    check(
      'folder node echoed (kind=folder, no wrapped key)',
      folder.json?.id === folderId &&
        folder.json?.kind === 'folder' &&
        folder.json?.wrappedKey === null,
      folder.text,
    );

    step('resumable upload of a 5 MiB two-chunk file');
    const plain = makeTestFile();
    const plainSha = await sha256Hex(plain);
    console.log(`  file: ${FILE_SIZE} bytes, sha256 ${plainSha.slice(0, 16)}…`);
    nodeId = globalThis.crypto.randomUUID();
    const fileKey = await subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const chunkCount = Math.ceil(FILE_SIZE / PLAIN_CHUNK_SIZE);
    const cipherChunks = [];
    for (let i = 0; i < chunkCount; i++) {
      const slice = plain.subarray(
        i * PLAIN_CHUNK_SIZE,
        Math.min(FILE_SIZE, (i + 1) * PLAIN_CHUNK_SIZE),
      );
      cipherChunks.push(await encryptChunk(fileKey, nodeId, i, slice));
    }
    const cipherBytes = cipherChunks.reduce((sum, c) => sum + c.byteLength, 0);
    check(
      'ciphertext size = plaintext + 28 bytes/chunk',
      cipherBytes === FILE_SIZE + chunkCount * 28,
      `${cipherBytes}`,
    );

    const createUpload = await client.request('POST', '/api/uploads', {
      json: { nodeId, totalChunks: chunkCount, cipherBytes },
    });
    expectStatus('POST /api/uploads', createUpload, [200, 201]);
    const uploadId = createUpload.json?.uploadId;
    check(
      'upload created with no chunks received',
      typeof uploadId === 'string' &&
        Array.isArray(createUpload.json?.received) &&
        createUpload.json.received.length === 0,
      createUpload.text,
    );

    for (let i = 0; i < chunkCount; i++) {
      const put = await client.request(
        'PUT',
        `/api/uploads/${uploadId}/chunks/${i}`,
        { raw: cipherChunks[i] },
      );
      expectStatus(`PUT chunk ${i} (${cipherChunks[i].byteLength} bytes)`, put, 200);
      check(
        `server reports chunk ${i} received`,
        Array.isArray(put.json?.received) && put.json.received.includes(i),
        put.text,
      );
    }

    // Resumability: re-creating the same upload returns it with progress.
    const resume = await client.request('POST', '/api/uploads', {
      json: { nodeId, totalChunks: chunkCount, cipherBytes },
    });
    expectStatus('POST /api/uploads again (resume)', resume, 200);
    check(
      'resume returns same uploadId and both received indexes',
      resume.json?.uploadId === uploadId &&
        resume.json?.received?.length === chunkCount,
      resume.text,
    );

    const now = new Date().toISOString();
    const meta = await encryptJson(masterKey, utf8.encode(nodeId), {
      name: FILE_NAME,
      mime: 'application/octet-stream',
      size: FILE_SIZE,
      parentId: folderId,
      createdAt: now,
      modifiedAt: now,
      chunkCount,
      plainChunkSize: PLAIN_CHUNK_SIZE,
    });
    const wrappedKey = toBase64(
      new Uint8Array(
        await subtle.wrapKey('raw', fileKey, await masterWrapKey(masterKey), 'AES-KW'),
      ),
    );
    const complete = await client.request(
      'POST',
      `/api/uploads/${uploadId}/complete`,
      { json: { metaIv: meta.iv, metaCt: meta.ct, wrappedKey } },
    );
    expectStatus('POST /api/uploads/:id/complete', complete, [200, 201]);
    check(
      'completed node matches upload',
      complete.json?.id === nodeId &&
        complete.json?.kind === 'file' &&
        complete.json?.cipherBytes === cipherBytes,
      complete.text,
    );

    step('node list, metadata decrypt, download + decrypt');
    const nodes = await client.request('GET', '/api/nodes');
    expectStatus('GET /api/nodes', nodes, 200);
    const nodeList = Array.isArray(nodes.json) ? nodes.json : nodes.json?.nodes;
    const node = nodeList?.find((n) => n.id === nodeId);
    check('uploaded node is listed', Boolean(node), nodes.text.slice(0, 300));
    check(
      'server stored wrapped key + metadata verbatim (ciphertext only)',
      node.wrappedKey === wrappedKey &&
        node.metaIv === meta.iv &&
        node.metaCt === meta.ct &&
        !nodes.text.includes(FILE_NAME),
    );
    const decryptedMeta = await decryptJson(
      masterKey,
      utf8.encode(nodeId),
      node.metaIv,
      node.metaCt,
    );
    check(
      'metadata decrypts to the original name/size/parent',
      decryptedMeta.name === FILE_NAME &&
        decryptedMeta.size === FILE_SIZE &&
        decryptedMeta.parentId === folderId &&
        decryptedMeta.chunkCount === chunkCount,
      JSON.stringify(decryptedMeta),
    );

    // Unwrap the file key exactly as a fresh login would, and use that
    // key (not the in-memory original) for the download.
    const unwrappedFileKey = await subtle.unwrapKey(
      'raw',
      fromBase64(node.wrappedKey),
      await masterWrapKey(masterKey),
      'AES-KW',
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    expectBytesEqual(
      'unwrapped file key equals original',
      await exportRaw(unwrappedFileKey),
      await exportRaw(fileKey),
    );

    const downloadedParts = [];
    for (let i = 0; i < chunkCount; i++) {
      const chunk = await client.request('GET', `/api/nodes/${nodeId}/chunks/${i}`);
      expectStatus(`GET /api/nodes/:id/chunks/${i}`, chunk, 200);
      expectBytesEqual(
        `chunk ${i} ciphertext round-trips through storage`,
        chunk.bytes,
        cipherChunks[i],
      );
      downloadedParts.push(
        await decryptChunk(unwrappedFileKey, nodeId, i, chunk.bytes),
      );
    }
    const downloaded = concatBytes(downloadedParts);
    expectBytesEqual('downloaded file is byte-identical', downloaded, plain);
    check(
      'downloaded sha256 matches original',
      (await sha256Hex(downloaded)) === plainSha,
    );

    // Tamper evidence: one flipped ciphertext byte must fail GCM.
    const tampered = new Uint8Array(cipherChunks[0]);
    tampered[tampered.byteLength - 1] ^= 0xff;
    let tamperRejected = false;
    try {
      await decryptChunk(unwrappedFileKey, nodeId, 0, tampered);
    } catch {
      tamperRejected = true;
    }
    check('tampered chunk fails decryption', tamperRejected);

    const meAfter = await client.request('GET', '/api/me');
    check(
      'usedBytes accounts the ciphertext',
      meAfter.json?.usedBytes === cipherBytes,
      meAfter.text,
    );

    step('share link: public download via fragment payload');
    const shareMetaKey = await subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
    const payload = toBase64Url(
      concatBytes([await exportRaw(fileKey), await exportRaw(shareMetaKey)]),
    );
    const shareMeta = await encryptJson(
      shareMetaKey,
      utf8.encode('umbra-share-meta-v1'),
      {
        nodeId,
        name: FILE_NAME,
        mime: 'application/octet-stream',
        size: FILE_SIZE,
        chunkCount,
        plainChunkSize: PLAIN_CHUNK_SIZE,
      },
    );
    const createShare = await client.request('POST', '/api/shares', {
      json: {
        nodeId,
        shareMetaIv: shareMeta.iv,
        shareMetaCt: shareMeta.ct,
      },
    });
    expectStatus('POST /api/shares', createShare, [200, 201]);
    shareId = createShare.json?.shareId ?? createShare.json?.id;
    check('share created with an id', typeof shareId === 'string', createShare.text);

    // Simulate the recipient: parse the fragment exactly as the SPA would
    // (#/s/<shareId>.<payload>) and use only what the fragment carries.
    const fragment = `#/s/${shareId}.${payload}`;
    const match = fragment.match(/^#\/s\/([^.]+)\.(.+)$/);
    check('share fragment parses', Boolean(match));
    const [, parsedShareId, parsedPayload] = match;
    const payloadRaw = fromBase64Url(parsedPayload);
    check('fragment payload is 64 bytes (two keys)', payloadRaw.byteLength === 64);
    const recipientFileKey = await importAesGcmKey(payloadRaw.slice(0, 32));
    const recipientMetaKey = await importAesGcmKey(payloadRaw.slice(32));

    const publicMeta = await anon.request(
      'GET',
      `/api/public/shares/${parsedShareId}`,
      { cookies: false },
    );
    expectStatus('GET /api/public/shares/:id (no auth)', publicMeta, 200);
    check(
      'public share reports chunk shape, no password wrap',
      publicMeta.json?.chunkCount === chunkCount &&
        publicMeta.json?.cipherBytes === cipherBytes &&
        !publicMeta.json?.passwordWrap,
      publicMeta.text,
    );
    const recipientMeta = await decryptJson(
      recipientMetaKey,
      utf8.encode('umbra-share-meta-v1'),
      publicMeta.json.shareMetaIv,
      publicMeta.json.shareMetaCt,
    );
    check(
      'share metadata decrypts (name/size/nodeId)',
      recipientMeta.name === FILE_NAME &&
        recipientMeta.size === FILE_SIZE &&
        recipientMeta.nodeId === nodeId,
      JSON.stringify(recipientMeta),
    );

    const sharedParts = [];
    for (let i = 0; i < recipientMeta.chunkCount; i++) {
      const chunk = await anon.request(
        'GET',
        `/api/public/shares/${parsedShareId}/chunks/${i}`,
        { cookies: false },
      );
      expectStatus(`GET public share chunk ${i} (no auth)`, chunk, 200);
      sharedParts.push(
        await decryptChunk(recipientFileKey, recipientMeta.nodeId, i, chunk.bytes),
      );
    }
    const shared = concatBytes(sharedParts);
    expectBytesEqual('shared download is byte-identical', shared, plain);
    check('shared sha256 matches original', (await sha256Hex(shared)) === plainSha);

    const unknownShare = await anon.request(
      'GET',
      `/api/public/shares/${globalThis.crypto.randomUUID()}`,
      { cookies: false },
    );
    expectStatus('GET unknown public share', unknownShare, 404);

    step('login: wrong password 401, correct password succeeds');
    const loginStart = await anon.request('POST', '/api/auth/login/start', {
      json: { username },
      cookies: false,
    });
    expectStatus('POST /api/auth/login/start', loginStart, 200);
    check(
      'login/start returns the registered salts',
      loginStart.json?.authSalt === authSalt &&
        loginStart.json?.masterSalt === masterSalt,
      loginStart.text,
    );

    const wrongVerifier = await deriveVerifier(
      `${password}-wrong`,
      loginStart.json.authSalt,
    );
    const wrongLogin = await anon.request('POST', '/api/auth/login', {
      json: { username, verifier: wrongVerifier },
      cookies: false,
    });
    expectStatus('POST /api/auth/login with wrong password', wrongLogin, 401);

    const correctVerifier = await deriveVerifier(
      password,
      loginStart.json.authSalt,
    );
    check('re-derived verifier matches registration', correctVerifier === verifier);
    const login = await client.request('POST', '/api/auth/login', {
      json: { username, verifier: correctVerifier },
    });
    expectStatus('POST /api/auth/login with correct password', login, 200);
    check(
      'login returns the user and rotates cookies',
      login.json?.user?.username === username && client.cookies.has('umbra_session'),
      login.text,
    );

    if (KEEP) {
      console.log('\nUMBRA_E2E_KEEP=1: skipping cleanup.');
      console.log(`  username: ${username}`);
      console.log(`  share fragment: ${fragment}`);
    } else {
      step('cleanup');
      const deleteShare = await client.request('DELETE', `/api/shares/${shareId}`);
      expectStatus('DELETE /api/shares/:id', deleteShare, [200, 204]);
      shareId = undefined;
      const goneShare = await anon.request(
        'GET',
        `/api/public/shares/${parsedShareId}`,
        { cookies: false },
      );
      expectStatus('deleted share is gone publicly', goneShare, 404);

      const deleteNode = await client.request('DELETE', `/api/nodes/${nodeId}`);
      expectStatus('DELETE /api/nodes/:id (file)', deleteNode, [200, 204]);
      nodeId = undefined;
      const deleteFolder = await client.request('DELETE', `/api/nodes/${folderId}`);
      expectStatus('DELETE /api/nodes/:id (folder)', deleteFolder, [200, 204]);
      folderId = undefined;

      const logout = await client.request('POST', '/api/auth/logout', { json: {} });
      expectStatus('POST /api/auth/logout', logout, [200, 204]);
      const meAfterLogout = await client.request('GET', '/api/me');
      expectStatus('GET /api/me after logout', meAfterLogout, 401);
    }
  } catch (err) {
    // Best-effort cleanup so a failed run does not litter the instance,
    // then surface the original failure.
    if (registered && !KEEP) {
      for (const [label, path] of [
        ['share', shareId && `/api/shares/${shareId}`],
        ['node', nodeId && `/api/nodes/${nodeId}`],
        ['folder', folderId && `/api/nodes/${folderId}`],
      ]) {
        if (!path) continue;
        try {
          await client.request('DELETE', path);
        } catch {
          console.error(`  (cleanup of ${label} failed; ignoring)`);
        }
      }
    }
    throw err;
  }

  const seconds = ((Date.now() - startedAt) / 1000).toFixed(1);
  console.log(`\nPASS: ${checks} checks in ${seconds}s against ${BASE}`);
}

main().catch((err) => {
  console.error(`\nFAIL: ${err.message}`);
  process.exit(1);
});
