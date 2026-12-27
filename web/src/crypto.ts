/**
 * Umbra client-side cryptography. WebCrypto only — no custom primitives,
 * no dependencies.
 *
 * Key hierarchy (see CONTRACT.md):
 *   "umbra-auth-v1\0"||password
 *        ──PBKDF2-HMAC-SHA256, 600k, authSalt──▶ authVerifier (sent to
 *   │                                                  server over TLS only;
 *   │                                                  server Argon2id-hashes it)
 *   "umbra-master-v1\0"||password
 *        ──PBKDF2-HMAC-SHA256, 600k, masterSalt─▶ masterKey (AES-256-GCM,
 *                                                      never leaves the client)
 *   The domain prefixes separate the derivations inside the KDF input
 *   itself (F-02), so even identical salts can never make the verifier
 *   equal the master key material.
 *   masterKey ──AES-KW──▶ wraps a random per-file fileKey
 *   masterKey ──AES-GCM, AAD = nodeId──▶ node metadata JSON
 *   fileKey   ──AES-GCM, random IV, AAD = nodeId || chunkIndex (u64 BE)──▶ chunks
 *   recoveryKey (random 256-bit) ──AES-KW──▶ wraps a copy of masterKey
 *   share link fragment payload = fileKey raw || shareMetaKey raw (base64url)
 *
 * Encodings: salts, verifier, IVs, ciphertexts and wrapped keys are standard
 * base64 (padded) on the wire. Only the share fragment payload is base64url.
 * AAD node ids are the UTF-8 bytes of the UUID string.
 *
 * Parameter pinning (MITM/downgrade hardening): every KDF/cipher parameter
 * below is a client-side constant. No iteration count, hash, key length,
 * salt length, IV length or chunk size is ever taken from a server
 * response; `assertPinnedCryptoParams` rejects a response that tries to
 * supply a different value, and server-supplied salts/wraps/IVs are
 * validated for exact length and canonical base64 before use.
 */

import type {
  EncryptedMetadata,
  EncryptedShareMetadata,
  NodeMetadata,
  ShareMetadata,
} from './types';

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

export const PBKDF2_ITERATIONS = 600_000;
/** Pinned PBKDF2 PRF. Never negotiated with the server. */
export const PBKDF2_HASH = 'SHA-256';
/** Pinned derived-key size for every PBKDF2 use (auth/master/recovery/share). */
export const AES_KEY_BITS = 256;
export const SALT_BYTES = 16;
export const IV_BYTES = 12;
export const KEY_BYTES = 32;
/** AES-KW wrap of a 256-bit key: 32 key bytes + 8 integrity bytes. */
export const WRAPPED_KEY_BYTES = KEY_BYTES + 8;
/** Share fragment payload: fileKey raw || shareMetaKey raw. */
export const SHARE_PAYLOAD_BYTES = KEY_BYTES * 2;
/** Stored share password wrap: salt || iv || payload ct || GCM tag. */
export const SHARE_PASSWORD_WRAP_BYTES =
  SALT_BYTES + IV_BYTES + SHARE_PAYLOAD_BYTES + 16;
/** Plaintext chunk size: 4 MiB. Ciphertext chunk = IV (12) || ct || GCM tag (16). */
export const PLAIN_CHUNK_SIZE = 4 * 1024 * 1024;
/** Overhead added to every stored chunk: 12-byte IV + 16-byte GCM tag. */
export const CHUNK_OVERHEAD_BYTES = IV_BYTES + 16;

const AUTH_KDF_DOMAIN = 'umbra-auth-v1\0';
const MASTER_KDF_DOMAIN = 'umbra-master-v1\0';
const RECOVERY_KDF_DOMAIN = 'umbra-recovery-v1\0';
const SHARE_KDF_DOMAIN = 'umbra-share-v1\0';
const SHARE_META_AAD = 'umbra-share-meta-v1';
const SHARE_PASSWORD_AAD = 'umbra-share-password-v1';

/** Thrown for malformed input, wrong keys, and corrupted ciphertext. */
export class CryptoError extends Error {
  cause?: unknown;

  constructor(message: string, cause?: unknown) {
    super(message);
    this.name = 'CryptoError';
    if (cause !== undefined) this.cause = cause;
  }
}

type Bytes = Uint8Array<ArrayBuffer>;

function subtle(): SubtleCrypto {
  const c = globalThis.crypto;
  if (!c || !c.subtle) {
    throw new CryptoError(
      'WebCrypto is unavailable. Umbra requires a secure context (HTTPS or localhost).',
    );
  }
  return c.subtle;
}

function randomBytes(length: number): Bytes {
  const bytes = new Uint8Array(length);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

const utf8 = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

/** Normalize caller-supplied bytes to a Uint8Array backed by an ArrayBuffer. */
function toBytes(data: ArrayBuffer | Uint8Array): Bytes {
  if (data instanceof Uint8Array) {
    return data.buffer instanceof ArrayBuffer
      ? (data as Bytes)
      : new Uint8Array(data);
  }
  return new Uint8Array(data);
}

function concatBytes(parts: Bytes[]): Bytes {
  const total = parts.reduce((sum, p) => sum + p.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Base64 / base64url / UUID helpers
// ---------------------------------------------------------------------------

const B64_ALPHABET = /^[A-Za-z0-9+/]*={0,2}$/;
const B64URL_ALPHABET = /^[A-Za-z0-9_-]*={0,2}$/;

/** Standard base64 (padded), as used for every value sent to the server. */
export function toBase64(data: ArrayBuffer | Uint8Array): string {
  const bytes = toBytes(data);
  let binary = '';
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    binary += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(binary);
}

/** Decode standard base64. Padding may be omitted; anything else invalid throws. */
export function fromBase64(value: string): Bytes {
  if (typeof value !== 'string' || !B64_ALPHABET.test(value)) {
    throw new CryptoError('Invalid base64 value.');
  }
  const unpadded = value.replace(/=+$/, '');
  if (unpadded.length % 4 === 1) throw new CryptoError('Invalid base64 length.');
  const padded = unpadded + '='.repeat((4 - (unpadded.length % 4)) % 4);
  let binary: string;
  try {
    binary = atob(padded);
  } catch (err) {
    throw new CryptoError('Invalid base64 value.', err);
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/** URL-safe base64 without padding, as used in share-link fragments. */
export function toBase64Url(data: ArrayBuffer | Uint8Array): string {
  return toBase64(data).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Decode base64url (padding optional). */
export function fromBase64Url(value: string): Bytes {
  if (typeof value !== 'string' || !B64URL_ALPHABET.test(value)) {
    throw new CryptoError('Invalid base64url value.');
  }
  return fromBase64(value.replace(/-/g, '+').replace(/_/g, '/'));
}

/** Short aliases. */
export const b64 = toBase64;
export const b64url = toBase64Url;

/**
 * Validate a server-supplied base64 value before it is used as key
 * material: it must be a string, decode to exactly `byteLength` bytes
 * (or at least that many when `exact` is false, for ciphertexts), and be
 * canonical padded standard base64 — re-encoding the decoded bytes must
 * reproduce the input byte-for-byte. That rejects missing/extra padding,
 * non-zero pad bits and alternate encodings a MITM could use to smuggle
 * a different salt/IV/wrap past shape checks. Returns the value.
 */
export function assertCanonicalBase64(
  value: unknown,
  byteLength: number,
  label: string,
  exact = true,
): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new CryptoError(`Invalid ${label}: expected base64.`);
  }
  const bytes = fromBase64(value);
  if (exact ? bytes.byteLength !== byteLength : bytes.byteLength < byteLength) {
    throw new CryptoError(
      `Invalid ${label}: expected ${exact ? 'exactly' : 'at least'} ${byteLength} bytes.`,
    );
  }
  if (toBase64(bytes) !== value) {
    throw new CryptoError(`Invalid ${label}: non-canonical base64.`);
  }
  return value;
}

/** Validate one server-supplied KDF salt: exactly SALT_BYTES, canonical. */
export function validateSalt(value: unknown, label = 'salt'): string {
  return assertCanonicalBase64(value, SALT_BYTES, label);
}

/**
 * Validate the auth/master salt pair from login/start (or any server
 * response): both exactly SALT_BYTES canonical base64, and — critically —
 * not equal to each other. Domain separation already keeps the verifier
 * distinct from the master key under equal salts, but a server handing
 * back one salt for both is either broken or attacking, so the client
 * refuses before deriving anything.
 */
export function validateSaltPair(authSalt: unknown, masterSalt: unknown): Salts {
  const auth = validateSalt(authSalt, 'authSalt');
  const master = validateSalt(masterSalt, 'masterSalt');
  if (auth === master) {
    throw new CryptoError(
      'Server returned identical auth and master salts; refusing to derive keys.',
    );
  }
  return { authSalt: auth, masterSalt: master };
}

const KNOWN_DIGESTS = new Set([
  'md5', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512', 'sha512224',
  'sha512256', 'sha3224', 'sha3256', 'sha3384', 'sha3512',
]);

function normalizedParamName(key: string): string {
  return key.toLowerCase().replace(/[_-]/g, '');
}

function normalizedParamValue(value: unknown): string | null {
  return typeof value === 'string'
    ? value.toLowerCase().replace(/[_\s-]/g, '')
    : null;
}

/**
 * Downgrade tripwire for server JSON: recursively inspect a parsed
 * response and reject any crypto parameter that disagrees with the
 * pinned client constants. The protocol never sends these fields, so a
 * response carrying e.g. `iterations: 1`, `kdfHash: "SHA-1"`,
 * `keyLength: 128` or `saltBytes: 4` is a MITM/broken server trying to
 * weaken client crypto — refuse instead of silently ignoring it, so the
 * attempt is visible. Matching values (600000 / SHA-256 / 256 / 16 / 12)
 * are tolerated but never used; derivation always reads the constants.
 */
export function assertPinnedCryptoParams(value: unknown, path = '$'): void {
  const seen = new WeakSet<object>();
  const visit = (node: unknown, at: string, depth: number): void => {
    if (!node || typeof node !== 'object' || depth > 12) return;
    if (seen.has(node)) return;
    seen.add(node);
    if (Array.isArray(node)) {
      node.forEach((item, i) => visit(item, `${at}[${i}]`, depth + 1));
      return;
    }
    for (const [key, field] of Object.entries(node as Record<string, unknown>)) {
      const name = normalizedParamName(key);
      const here = `${at}.${key}`;
      const reject = (expected: string): never => {
        throw new CryptoError(
          `Server supplied crypto parameter ${here}=${JSON.stringify(field)}; ` +
            `pinned client value is ${expected}. Refusing (possible downgrade).`,
        );
      };
      if (
        name === 'iterations' || name === 'pbkdf2iterations' ||
        name === 'kdfiterations' || name === 'iterationcount'
      ) {
        if (field !== PBKDF2_ITERATIONS) reject(String(PBKDF2_ITERATIONS));
      } else if (
        name === 'kdf' || name === 'kdfalgorithm' || name === 'pbkdf2algorithm' ||
        name === 'passwordkdf'
      ) {
        const v = normalizedParamValue(field);
        if (v !== 'pbkdf2' && v !== 'pbkdf2hmacsha256') reject('PBKDF2-HMAC-SHA-256');
      } else if (name === 'kdfhash' || name === 'pbkdf2hash' || name === 'kdfdigest') {
        if (normalizedParamValue(field) !== 'sha256') reject(PBKDF2_HASH);
      } else if (name === 'hash' || name === 'hashalgorithm' || name === 'digest') {
        // Only trip on recognizable digest names; an opaque file hash in
        // some other field is not a KDF parameter.
        const v = normalizedParamValue(field);
        if (v !== null && KNOWN_DIGESTS.has(v) && v !== 'sha256') reject(PBKDF2_HASH);
      } else if (
        name === 'keylength' || name === 'keybits' || name === 'derivedkeylength' ||
        name === 'derivedkeybits' || name === 'masterkeylength' || name === 'keysizebits'
      ) {
        if (field !== AES_KEY_BITS) reject(String(AES_KEY_BITS));
      } else if (
        name === 'saltlength' || name === 'saltbytes' || name === 'saltlengthbytes'
      ) {
        if (field !== SALT_BYTES) reject(String(SALT_BYTES));
      } else if (name === 'ivlength' || name === 'ivbytes' || name === 'noncelength') {
        if (field !== IV_BYTES) reject(String(IV_BYTES));
      } else if (name === 'plainchunksize') {
        if (field !== PLAIN_CHUNK_SIZE) reject(String(PLAIN_CHUNK_SIZE));
      } else if (name === 'kdfversion' || name === 'cryptoversion') {
        if (field !== 1 && field !== '1' && field !== 'v1') reject('1');
      } else if (name === 'algorithm' || name === 'cipher') {
        const v = normalizedParamValue(field);
        if (
          v !== null &&
          (/argon2|scrypt|bcrypt/.test(v) ||
            (v.includes('pbkdf2') && v !== 'pbkdf2' && v !== 'pbkdf2hmacsha256') ||
            v.includes('aes128') || v.includes('aes192'))
        ) {
          reject('PBKDF2-HMAC-SHA-256 / AES-256-GCM');
        }
      }
      visit(field, here, depth + 1);
    }
  };
  visit(value, path, 0);
}

/** Random UUID v4 (client-generated node ids). */
export function uuid(): string {
  const c = globalThis.crypto;
  if (typeof c.randomUUID === 'function') return c.randomUUID();
  const bytes = randomBytes(16);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

// ---------------------------------------------------------------------------
// Password key derivation
// ---------------------------------------------------------------------------

export interface Salts {
  authSalt: string;
  masterSalt: string;
}

/** Two independent 16-byte salts, base64. Generate fresh ones at register / password change. */
export function generateSalts(): Salts {
  return {
    authSalt: toBase64(randomBytes(SALT_BYTES)),
    masterSalt: toBase64(randomBytes(SALT_BYTES)),
  };
}

async function importKdfMaterial(material: Bytes): Promise<CryptoKey> {
  return subtle().importKey('raw', material, 'PBKDF2', false, [
    'deriveKey',
    'deriveBits',
  ]);
}

/**
 * PBKDF2 base key for a password under a domain-separation prefix:
 * material = utf8(domain) || utf8(NFC(password)). The NUL-terminated
 * domain makes the boundary unambiguous. Passwords are NFC-normalized so
 * the same password typed on different platforms derives the same keys,
 * and capped at 1024 UTF-8 bytes so PBKDF2 is not a DoS vector (F-02).
 */
async function importPassword(password: string, domain: string): Promise<CryptoKey> {
  if (typeof password !== 'string' || password.length === 0) {
    throw new CryptoError('Password must not be empty.');
  }
  const passwordBytes = utf8.encode(password.normalize('NFC'));
  if (passwordBytes.byteLength > 1024) {
    throw new CryptoError('Password is too long (1024 bytes maximum).');
  }
  return importKdfMaterial(concatBytes([utf8.encode(domain), passwordBytes]));
}

function pbkdf2Params(salt: Bytes): Pbkdf2Params {
  if (salt.byteLength !== SALT_BYTES) {
    throw new CryptoError(`Salt must be exactly ${SALT_BYTES} bytes.`);
  }
  // Iterations and hash come only from the pinned constants above —
  // never from a server response (see assertPinnedCryptoParams).
  return { name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: PBKDF2_HASH };
}

function pbkdf2ParamsFromB64(saltB64: string, label: string): Pbkdf2Params {
  return pbkdf2Params(fromBase64(validateSalt(saltB64, label)));
}

/**
 * Derive the 256-bit auth verifier (base64). This is the only
 * password-derived value ever sent to the server, and only over TLS.
 */
export async function deriveVerifier(
  password: string,
  authSaltB64: string,
): Promise<string> {
  const base = await importPassword(password, AUTH_KDF_DOMAIN);
  const bits = await subtle().deriveBits(
    pbkdf2ParamsFromB64(authSaltB64, 'authSalt'),
    base,
    AES_KEY_BITS,
  );
  return toBase64(bits);
}

/**
 * Derive the master key (AES-256-GCM, extractable so it can be wrapped by
 * the recovery key and re-imported as AES-KW for file-key wrapping;
 * usages encrypt/decrypt/wrapKey/unwrapKey).
 */
export async function deriveMasterKey(
  password: string,
  masterSaltB64: string,
): Promise<CryptoKey> {
  const base = await importPassword(password, MASTER_KDF_DOMAIN);
  return subtle().deriveKey(
    pbkdf2ParamsFromB64(masterSaltB64, 'masterSalt'),
    base,
    { name: 'AES-GCM', length: AES_KEY_BITS },
    true,
    ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey'],
  );
}

export interface DerivedKeys {
  masterKey: CryptoKey;
  verifierB64: string;
}

/** Derive both password keys in parallel (register + login). */
export async function deriveKeys(
  password: string,
  authSaltB64: string,
  masterSaltB64: string,
): Promise<DerivedKeys> {
  // Reject equal/malformed salts before any derivation (downgrade guard).
  validateSaltPair(authSaltB64, masterSaltB64);
  const [masterKey, verifierB64] = await Promise.all([
    deriveMasterKey(password, masterSaltB64),
    deriveVerifier(password, authSaltB64),
  ]);
  return { masterKey, verifierB64 };
}

// ---------------------------------------------------------------------------
// Node metadata
// ---------------------------------------------------------------------------

async function encryptJson(
  key: CryptoKey,
  aad: Bytes,
  value: unknown,
): Promise<{ iv: string; ct: string }> {
  const iv = randomBytes(IV_BYTES);
  const ct = await subtle().encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    key,
    utf8.encode(JSON.stringify(value)),
  );
  return { iv: toBase64(iv), ct: toBase64(ct) };
}

async function decryptJson<T>(
  key: CryptoKey,
  aad: Bytes,
  ivB64: string,
  ctB64: string,
  what: string,
): Promise<T> {
  const iv = fromBase64(assertCanonicalBase64(ivB64, IV_BYTES, `${what} IV`));
  // Ciphertext must be canonical base64 and carry at least a GCM tag.
  assertCanonicalBase64(ctB64, 16, `${what} ciphertext`, false);
  let plain: ArrayBuffer;
  try {
    plain = await subtle().decrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      key,
      fromBase64(ctB64),
    );
  } catch (err) {
    throw new CryptoError(
      `Could not decrypt ${what}: wrong key or corrupted data.`,
      err,
    );
  }
  try {
    return JSON.parse(utf8Decoder.decode(plain)) as T;
  } catch (err) {
    throw new CryptoError(`Decrypted ${what} is not valid JSON.`, err);
  }
}

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function assertNodeMetadata(meta: unknown): asserts meta is NodeMetadata {
  const m = meta as Partial<NodeMetadata> | null;
  if (
    !m ||
    typeof m !== 'object' ||
    typeof m.name !== 'string' ||
    typeof m.mime !== 'string' ||
    !Number.isSafeInteger(m.size) ||
    (m.size as number) < 0 ||
    !(m.parentId === null ||
      (typeof m.parentId === 'string' && UUID_RE.test(m.parentId))) ||
    typeof m.createdAt !== 'string' ||
    Number.isNaN(Date.parse(m.createdAt)) ||
    typeof m.modifiedAt !== 'string' ||
    Number.isNaN(Date.parse(m.modifiedAt)) ||
    !Number.isSafeInteger(m.chunkCount) ||
    (m.chunkCount as number) < 0 ||
    // Chunk size is pinned client-side; metadata claiming another size is
    // not something this client produced and must not steer downloads.
    m.plainChunkSize !== PLAIN_CHUNK_SIZE ||
    // Size/chunkCount must already agree here, not only at download time.
    m.chunkCount !== chunkCountForSize(m.size as number)
  ) {
    throw new CryptoError('Decrypted node metadata has an unexpected shape.');
  }
}

/** Encrypt node metadata under the master key. AAD is the node id (UTF-8). */
export async function encryptMetadata(
  masterKey: CryptoKey,
  nodeId: string,
  meta: NodeMetadata,
): Promise<EncryptedMetadata> {
  const { iv, ct } = await encryptJson(masterKey, utf8.encode(nodeId), meta);
  return { metaIv: iv, metaCt: ct };
}

export function decryptMetadata(
  masterKey: CryptoKey,
  nodeId: string,
  encrypted: EncryptedMetadata,
): Promise<NodeMetadata>;
export function decryptMetadata(
  masterKey: CryptoKey,
  nodeId: string,
  metaIvB64: string,
  metaCtB64: string,
): Promise<NodeMetadata>;
export async function decryptMetadata(
  masterKey: CryptoKey,
  nodeId: string,
  encryptedOrIv: EncryptedMetadata | string,
  metaCtB64?: string,
): Promise<NodeMetadata> {
  const metaIv = typeof encryptedOrIv === 'string' ? encryptedOrIv : encryptedOrIv.metaIv;
  const metaCt = typeof encryptedOrIv === 'string' ? metaCtB64 : encryptedOrIv.metaCt;
  if (!metaCt) throw new CryptoError('Missing metadata ciphertext.');
  const meta = await decryptJson<unknown>(
    masterKey,
    utf8.encode(nodeId),
    metaIv,
    metaCt,
    'node metadata',
  );
  assertNodeMetadata(meta);
  return meta;
}

// ---------------------------------------------------------------------------
// Per-file keys
// ---------------------------------------------------------------------------

/** Random per-file key (AES-256-GCM, extractable so it can be shared/wrapped). */
export async function createFileKey(): Promise<CryptoKey> {
  return subtle().generateKey({ name: 'AES-GCM', length: AES_KEY_BITS }, true, [
    'encrypt',
    'decrypt',
  ]);
}

/**
 * The master key is an AES-GCM key (metadata), but WebCrypto requires the
 * wrapping key's algorithm to match the wrap algorithm — an AES-GCM key
 * cannot perform AES-KW. So file-key wrapping re-imports the master key's
 * raw bytes as an AES-KW key (same key material, second handle), cached
 * per master key. This is why the master key must stay extractable.
 */
const masterWrapKeyCache = new WeakMap<CryptoKey, Promise<CryptoKey>>();

function masterWrapKey(masterKey: CryptoKey): Promise<CryptoKey> {
  let cached = masterWrapKeyCache.get(masterKey);
  if (!cached) {
    cached = (async () => {
      const raw = await exportKeyRaw(masterKey);
      return subtle().importKey('raw', raw, { name: 'AES-KW', length: AES_KEY_BITS }, false, [
        'wrapKey',
        'unwrapKey',
      ]);
    })();
    masterWrapKeyCache.set(masterKey, cached);
  }
  return cached;
}

/** Wrap a file key with the master key (AES-KW). Returns base64 (40 bytes). */
export async function wrapFileKey(
  masterKey: CryptoKey,
  fileKey: CryptoKey,
): Promise<string> {
  const wrappingKey = await masterWrapKey(masterKey);
  const wrapped = await subtle().wrapKey('raw', fileKey, wrappingKey, 'AES-KW');
  return toBase64(wrapped);
}

/** Unwrap a file key previously wrapped with wrapFileKey. */
export async function unwrapFileKey(
  masterKey: CryptoKey,
  wrappedKeyB64: string,
): Promise<CryptoKey> {
  try {
    const wrappingKey = await masterWrapKey(masterKey);
    return await subtle().unwrapKey(
      'raw',
      fromBase64(assertCanonicalBase64(wrappedKeyB64, WRAPPED_KEY_BYTES, 'wrapped file key')),
      wrappingKey,
      'AES-KW',
      { name: 'AES-GCM', length: AES_KEY_BITS },
      true,
      ['encrypt', 'decrypt'],
    );
  } catch (err) {
    throw new CryptoError(
      'Could not unwrap file key: wrong master key or corrupted data.',
      err,
    );
  }
}

/** Export a key's raw 32 bytes (share payloads). Key must be extractable. */
export async function exportKeyRaw(key: CryptoKey): Promise<Bytes> {
  const raw = await subtle().exportKey('raw', key);
  const bytes = new Uint8Array(raw);
  if (bytes.byteLength !== KEY_BYTES) {
    throw new CryptoError('Expected a 256-bit key.');
  }
  return bytes;
}

/** Import raw 32 bytes as an AES-256-GCM key (file key / shareMetaKey). */
export async function importAesGcmKey(raw: ArrayBuffer | Uint8Array): Promise<CryptoKey> {
  const bytes = toBytes(raw);
  if (bytes.byteLength !== KEY_BYTES) {
    throw new CryptoError('Expected a 256-bit key.');
  }
  return subtle().importKey('raw', bytes, { name: 'AES-GCM', length: AES_KEY_BITS }, true, [
    'encrypt',
    'decrypt',
  ]);
}

// ---------------------------------------------------------------------------
// File chunks
// ---------------------------------------------------------------------------

function chunkAad(nodeId: string, index: number): Bytes {
  if (!Number.isSafeInteger(index) || index < 0) {
    throw new CryptoError('Chunk index must be a non-negative integer.');
  }
  const idBytes = utf8.encode(nodeId);
  const aad = new Uint8Array(idBytes.byteLength + 8);
  aad.set(idBytes, 0);
  // Chunk index as u64 big-endian, per contract.
  new DataView(aad.buffer).setBigUint64(idBytes.byteLength, BigInt(index), false);
  return aad;
}

/**
 * Encrypt one plaintext chunk (at most PLAIN_CHUNK_SIZE bytes).
 * Returns IV || ciphertext (including the 16-byte GCM tag), ready to upload.
 * AAD = nodeId (UTF-8) || index (u64 BE), so chunks cannot be reordered,
 * duplicated across files, or truncated without detection.
 */
export async function encryptChunk(
  fileKey: CryptoKey,
  nodeId: string,
  index: number,
  plain: ArrayBuffer | Uint8Array,
): Promise<Uint8Array> {
  const plainBytes = toBytes(plain);
  if (plainBytes.byteLength > PLAIN_CHUNK_SIZE) {
    throw new CryptoError(
      `Chunk plaintext exceeds ${PLAIN_CHUNK_SIZE} bytes; split the file first.`,
    );
  }
  const iv = randomBytes(IV_BYTES);
  const ct = await subtle().encrypt(
    { name: 'AES-GCM', iv, additionalData: chunkAad(nodeId, index) },
    fileKey,
    plainBytes,
  );
  return concatBytes([iv, new Uint8Array(ct)]);
}

/** Decrypt one stored chunk (IV || ciphertext) back to plaintext bytes. */
export async function decryptChunk(
  fileKey: CryptoKey,
  nodeId: string,
  index: number,
  data: ArrayBuffer | Uint8Array,
): Promise<ArrayBuffer> {
  const bytes = toBytes(data);
  if (bytes.byteLength < CHUNK_OVERHEAD_BYTES) {
    throw new CryptoError('Chunk is too short to be valid ciphertext.');
  }
  const iv = bytes.slice(0, IV_BYTES);
  const ct = bytes.slice(IV_BYTES);
  try {
    return await subtle().decrypt(
      { name: 'AES-GCM', iv, additionalData: chunkAad(nodeId, index) },
      fileKey,
      ct,
    );
  } catch (err) {
    throw new CryptoError(
      `Could not decrypt chunk ${index}: wrong key or corrupted data.`,
      err,
    );
  }
}

/** Number of chunks needed for a plaintext size (0-byte files have 0 chunks). */
export function chunkCountForSize(size: number): number {
  if (!Number.isSafeInteger(size) || size < 0) {
    throw new CryptoError('Size must be a non-negative integer.');
  }
  return Math.ceil(size / PLAIN_CHUNK_SIZE);
}

/** Expected stored ciphertext size for a plaintext size. */
export function cipherBytesForSize(size: number): number {
  return size + chunkCountForSize(size) * CHUNK_OVERHEAD_BYTES;
}

// ---------------------------------------------------------------------------
// Download manifest enforcement (F-08: truncation resistance)
// ---------------------------------------------------------------------------

export interface ChunkManifest {
  size: number;
  chunkCount: number;
  plainChunkSize?: number;
}

/**
 * Validate decrypted metadata as a chunk manifest before downloading.
 * GCM alone does not detect a server withholding trailing chunks, so the
 * client must enforce: size/chunkCount are sane integers, plainChunkSize
 * is exactly PLAIN_CHUNK_SIZE (4 MiB), chunkCount == ceil(size / 4 MiB)
 * (0 for a 0-byte file), and — when the server reported them — its
 * chunkCount and cipherBytes agree with the encrypted metadata.
 * Throws CryptoError on any inconsistency; never download a partial file.
 */
export function validateChunkManifest(
  meta: ChunkManifest,
  server?: { chunkCount?: number; cipherBytes?: number },
): void {
  const { size, chunkCount } = meta;
  if (!Number.isSafeInteger(size) || size < 0) {
    throw new CryptoError('File metadata has an invalid size.');
  }
  if (!Number.isSafeInteger(chunkCount) || chunkCount < 0) {
    throw new CryptoError('File metadata has an invalid chunk count.');
  }
  const plainChunkSize = meta.plainChunkSize ?? PLAIN_CHUNK_SIZE;
  if (plainChunkSize !== PLAIN_CHUNK_SIZE) {
    throw new CryptoError('File metadata has an unsupported chunk size.');
  }
  if (chunkCount !== chunkCountForSize(size)) {
    throw new CryptoError(
      'File metadata is inconsistent (chunk count does not match size); refusing to download.',
    );
  }
  if (server?.chunkCount !== undefined && server.chunkCount !== chunkCount) {
    throw new CryptoError(
      'The server reported a different chunk count than the encrypted metadata; refusing to download.',
    );
  }
  if (
    server?.cipherBytes !== undefined &&
    server.cipherBytes !== cipherBytesForSize(size)
  ) {
    throw new CryptoError(
      'The server reported a different ciphertext size than the encrypted metadata; refusing to download.',
    );
  }
}

/** Exact plaintext length chunk `index` must decrypt to (4 MiB except last). */
export function expectedChunkPlainLength(
  size: number,
  chunkCount: number,
  index: number,
): number {
  if (!Number.isSafeInteger(index) || index < 0 || index >= chunkCount) {
    throw new CryptoError('Chunk index is out of range for this file.');
  }
  return index < chunkCount - 1
    ? PLAIN_CHUNK_SIZE
    : size - PLAIN_CHUNK_SIZE * (chunkCount - 1);
}

/**
 * Enforce one downloaded chunk's exact lengths: ciphertext must be
 * expectedPlain + IV/tag overhead, and the decrypted plaintext must be
 * exactly the manifest length. Call before/after decryptChunk.
 */
export function assertChunkLengths(
  size: number,
  chunkCount: number,
  index: number,
  cipherByteLength: number,
  plainByteLength?: number,
): void {
  const expectedPlain = expectedChunkPlainLength(size, chunkCount, index);
  if (cipherByteLength !== expectedPlain + CHUNK_OVERHEAD_BYTES) {
    throw new CryptoError(
      `Chunk ${index} has the wrong length (truncated or padded download); refusing to assemble the file.`,
    );
  }
  if (plainByteLength !== undefined && plainByteLength !== expectedPlain) {
    throw new CryptoError(
      `Chunk ${index} decrypted to the wrong length; refusing to assemble the file.`,
    );
  }
}

// ---------------------------------------------------------------------------
// Recovery key (random 256-bit, base32 grouped display, wraps the master key)
// ---------------------------------------------------------------------------

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** RFC 4648 base32, uppercase, no padding. 32 bytes encode to 52 characters. */
export function toBase32(data: ArrayBuffer | Uint8Array): string {
  const bytes = toBytes(data);
  let out = '';
  let buffer = 0;
  let bits = 0;
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32_ALPHABET[(buffer >>> bits) & 0x1f];
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(buffer << (5 - bits)) & 0x1f];
  }
  return out;
}

/** Decode RFC 4648 base32 (padding optional, case-insensitive). */
export function fromBase32(value: string): Bytes {
  const clean = value.replace(/=+$/, '').toUpperCase();
  const out: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const char of clean) {
    const digit = BASE32_ALPHABET.indexOf(char);
    if (digit === -1) throw new CryptoError('Invalid base32 character.');
    buffer = (buffer << 5) | digit;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((buffer >>> bits) & 0xff);
    }
  }
  // Leftover bits are padding and must be zero in a canonical encoding.
  if (bits > 0 && (buffer & ((1 << bits) - 1)) !== 0) {
    throw new CryptoError('Invalid base32 padding bits.');
  }
  return new Uint8Array(out);
}

/** Group a base32 string in blocks of 4 for display: "ABCD-EFGH-…". */
export function formatRecoveryKey(raw: ArrayBuffer | Uint8Array): string {
  return toBase32(raw).replace(/(.{4})(?=.)/g, '$1-');
}

async function importRecoveryKeyBytes(raw: Bytes): Promise<CryptoKey> {
  if (raw.byteLength !== KEY_BYTES) {
    throw new CryptoError('Recovery key must be 256 bits.');
  }
  return subtle().importKey('raw', raw, { name: 'AES-KW', length: AES_KEY_BITS }, false, [
    'wrapKey',
    'unwrapKey',
  ]);
}

export interface RecoveryKey {
  /** AES-KW key that wraps/unwraps the master key. Non-extractable. */
  key: CryptoKey;
  /** Grouped base32 to show the user exactly once, e.g. "ABCD-EFGH-…". */
  display: string;
}

/**
 * Generate a fresh recovery key. Show `display` once and warn that anyone
 * holding it can decrypt everything; it is never sent to the server.
 */
export async function generateRecoveryKey(): Promise<RecoveryKey> {
  const raw = randomBytes(KEY_BYTES);
  return { key: await importRecoveryKeyBytes(raw), display: formatRecoveryKey(raw) };
}

/**
 * Parse a user-entered recovery key (grouping dashes, spaces, and case are
 * ignored) back into an AES-KW key. A typo still parses if it stays valid
 * base32, but AES-KW integrity checking makes the unwrap fail.
 */
export async function parseRecoveryKey(display: string): Promise<CryptoKey> {
  if (typeof display !== 'string') throw new CryptoError('Invalid recovery key.');
  const clean = display.replace(/[\s-]/g, '');
  let raw: Bytes;
  try {
    raw = fromBase32(clean);
  } catch (err) {
    throw new CryptoError('That recovery key is not valid base32.', err);
  }
  if (raw.byteLength !== KEY_BYTES) {
    throw new CryptoError('That recovery key has the wrong length.');
  }
  return importRecoveryKeyBytes(raw);
}

/**
 * Raw 32 bytes of a recovery key given either the raw bytes or the
 * grouped base32 display string (dashes/spaces/case ignored).
 */
export function parseRecoveryKeyRaw(
  recoveryKeyRawOrDisplay: Uint8Array | ArrayBuffer | string,
): Bytes {
  if (typeof recoveryKeyRawOrDisplay !== 'string') {
    const raw = toBytes(recoveryKeyRawOrDisplay);
    if (raw.byteLength !== KEY_BYTES) {
      throw new CryptoError('Recovery key must be 256 bits.');
    }
    return raw.slice();
  }
  const clean = recoveryKeyRawOrDisplay.replace(/[\s-]/g, '');
  let raw: Bytes;
  try {
    raw = fromBase32(clean);
  } catch (err) {
    throw new CryptoError('That recovery key is not valid base32.', err);
  }
  if (raw.byteLength !== KEY_BYTES) {
    throw new CryptoError('That recovery key has the wrong length.');
  }
  return raw;
}

/**
 * Recovery verifier: PBKDF2-HMAC-SHA256, 600k iterations, over
 * "umbra-recovery-v1\0" || rawRecoveryKeyBytes with the per-account
 * recoverySalt. Registered alongside the recovery wrap (server stores an
 * Argon2id hash) so the recovery flow can prove possession of the key
 * without sending the key itself (F-09). Domain-separated from the wrap
 * use of the same raw key and from password derivations. Returns base64.
 */
export async function deriveRecoveryVerifier(
  recoveryKeyRawOrDisplay: Uint8Array | ArrayBuffer | string,
  recoverySaltB64: string,
): Promise<string> {
  const raw = parseRecoveryKeyRaw(recoveryKeyRawOrDisplay);
  const base = await importKdfMaterial(
    concatBytes([utf8.encode(RECOVERY_KDF_DOMAIN), raw]),
  );
  const bits = await subtle().deriveBits(
    pbkdf2ParamsFromB64(recoverySaltB64, 'recoverySalt'),
    base,
    AES_KEY_BITS,
  );
  return toBase64(bits);
}

export interface RecoveryBundle {
  /** Grouped base32 to show the user exactly once. */
  display: string;
  /** Base64 AES-KW wrap of the master key under the new recovery key. */
  recoveryWrap: string;
  /** Base64, 16 random bytes. */
  recoverySalt: string;
  /** Base64 recovery verifier (see deriveRecoveryVerifier). */
  recoveryVerifier: string;
}

/**
 * Generate a fresh recovery key and everything the server needs to store
 * for it: the wrap of `masterKey`, a fresh recovery salt, and the
 * recovery verifier. Show `display` once; send the other three fields.
 * Used at registration, password change, and recovery reset (rotation).
 */
export async function generateRecoveryBundle(
  masterKey: CryptoKey,
): Promise<RecoveryBundle> {
  const raw = randomBytes(KEY_BYTES);
  const recoverySalt = toBase64(randomBytes(SALT_BYTES));
  const [recoveryWrap, recoveryVerifier] = await Promise.all([
    wrapMasterKeyForRecovery(await importRecoveryKeyBytes(raw), masterKey),
    deriveRecoveryVerifier(raw, recoverySalt),
  ]);
  return {
    display: formatRecoveryKey(raw),
    recoveryWrap,
    recoverySalt,
    recoveryVerifier,
  };
}

/**
 * Wrap a copy of the master key under the recovery key (AES-KW).
 * Returns base64 for the `recoveryWrap` field. Accepts the CryptoKey from
 * generateRecoveryKey/parseRecoveryKey, or the display string directly.
 */
export async function wrapMasterKeyForRecovery(
  recoveryKey: CryptoKey | string,
  masterKey: CryptoKey,
): Promise<string> {
  const key =
    typeof recoveryKey === 'string' ? await parseRecoveryKey(recoveryKey) : recoveryKey;
  const wrapped = await subtle().wrapKey('raw', masterKey, key, 'AES-KW');
  return toBase64(wrapped);
}

/**
 * Recover the master key from its recovery wrap. The returned key has the
 * same usages/extractability as a password-derived master key.
 */
export async function unwrapMasterKeyWithRecovery(
  recoveryKey: CryptoKey | string,
  recoveryWrapB64: string,
): Promise<CryptoKey> {
  const key =
    typeof recoveryKey === 'string' ? await parseRecoveryKey(recoveryKey) : recoveryKey;
  try {
    return await subtle().unwrapKey(
      'raw',
      fromBase64(
        assertCanonicalBase64(recoveryWrapB64, WRAPPED_KEY_BYTES, 'recovery wrap'),
      ),
      key,
      'AES-KW',
      { name: 'AES-GCM', length: AES_KEY_BITS },
      true,
      ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey'],
    );
  } catch (err) {
    throw new CryptoError(
      'Could not unwrap the master key: wrong recovery key or corrupted data.',
      err,
    );
  }
}

/** Alias matching the wrap name. */
export const unwrapMasterKeyForRecovery = unwrapMasterKeyWithRecovery;

// ---------------------------------------------------------------------------
// Share links
// ---------------------------------------------------------------------------

/** Random key encrypting a share's public metadata (name/mime/size). */
export async function createShareMetaKey(): Promise<CryptoKey> {
  return subtle().generateKey({ name: 'AES-GCM', length: AES_KEY_BITS }, true, [
    'encrypt',
    'decrypt',
  ]);
}

/**
 * Encode a share-link fragment payload: fileKey raw || shareMetaKey raw,
 * base64url. The full fragment is `#/s/<shareId>.<payload>`; fragments are
 * never sent to the server.
 */
export async function encodeSharePayload(
  fileKey: CryptoKey,
  shareMetaKey: CryptoKey,
): Promise<string> {
  const [fileRaw, metaRaw] = await Promise.all([
    exportKeyRaw(fileKey),
    exportKeyRaw(shareMetaKey),
  ]);
  return toBase64Url(concatBytes([fileRaw, metaRaw]));
}

export interface ShareKeys {
  fileKey: CryptoKey;
  shareMetaKey: CryptoKey;
}

/** Decode a share-link fragment payload back into its two keys. */
export async function decodeSharePayload(payloadB64Url: string): Promise<ShareKeys> {
  const raw = fromBase64Url(payloadB64Url);
  if (raw.byteLength !== KEY_BYTES * 2) {
    throw new CryptoError('Share payload has the wrong length.');
  }
  const [fileKey, shareMetaKey] = await Promise.all([
    importAesGcmKey(raw.slice(0, KEY_BYTES)),
    importAesGcmKey(raw.slice(KEY_BYTES)),
  ]);
  return { fileKey, shareMetaKey };
}

/**
 * Password-protect a share payload for server-side storage as `passwordWrap`.
 * PBKDF2-HMAC-SHA256 (600k) derives an AES-GCM key; the stored value is
 * base64(salt || iv || ciphertext) over the raw 64-byte payload. The link
 * fragment then carries only the shareId.
 */
export async function wrapSharePayloadWithPassword(
  payloadB64Url: string,
  password: string,
): Promise<string> {
  const raw = fromBase64Url(payloadB64Url);
  if (raw.byteLength !== KEY_BYTES * 2) {
    throw new CryptoError('Share payload has the wrong length.');
  }
  const salt = randomBytes(SALT_BYTES);
  const iv = randomBytes(IV_BYTES);
  const base = await importPassword(password, SHARE_KDF_DOMAIN);
  const key = await subtle().deriveKey(
    pbkdf2Params(salt),
    base,
    { name: 'AES-GCM', length: AES_KEY_BITS },
    false,
    ['encrypt'],
  );
  const ct = await subtle().encrypt(
    { name: 'AES-GCM', iv, additionalData: utf8.encode(SHARE_PASSWORD_AAD) },
    key,
    raw,
  );
  return toBase64(concatBytes([salt, iv, new Uint8Array(ct)]));
}

/** Reverse wrapSharePayloadWithPassword; returns the base64url payload. */
export async function unwrapSharePayloadWithPassword(
  passwordWrapB64: string,
  password: string,
): Promise<string> {
  // Exact pinned shape: canonical base64 of salt || iv || ct || tag for a
  // 64-byte payload. Anything longer/shorter is not a wrap this client
  // produced; refuse before deriving (no server-steered lengths).
  const stored = fromBase64(
    assertCanonicalBase64(
      passwordWrapB64,
      SHARE_PASSWORD_WRAP_BYTES,
      'share password wrap',
    ),
  );
  const headerBytes = SALT_BYTES + IV_BYTES;
  const salt = stored.slice(0, SALT_BYTES);
  const iv = stored.slice(SALT_BYTES, headerBytes);
  const ct = stored.slice(headerBytes);
  const base = await importPassword(password, SHARE_KDF_DOMAIN);
  const key = await subtle().deriveKey(
    pbkdf2Params(salt),
    base,
    { name: 'AES-GCM', length: AES_KEY_BITS },
    false,
    ['decrypt'],
  );
  let raw: ArrayBuffer;
  try {
    raw = await subtle().decrypt(
      { name: 'AES-GCM', iv, additionalData: utf8.encode(SHARE_PASSWORD_AAD) },
      key,
      ct,
    );
  } catch (err) {
    throw new CryptoError('Wrong share password or corrupted data.', err);
  }
  if (raw.byteLength !== KEY_BYTES * 2) {
    throw new CryptoError('Unwrapped share payload has the wrong length.');
  }
  return toBase64Url(raw);
}

/** Encrypt share metadata under the shareMetaKey. */
export async function encryptShareMetadata(
  shareMetaKey: CryptoKey,
  meta: ShareMetadata,
): Promise<EncryptedShareMetadata> {
  const { iv, ct } = await encryptJson(
    shareMetaKey,
    utf8.encode(SHARE_META_AAD),
    meta,
  );
  return { shareMetaIv: iv, shareMetaCt: ct };
}

export function decryptShareMetadata(
  shareMetaKey: CryptoKey,
  encrypted: EncryptedShareMetadata,
): Promise<ShareMetadata>;
export function decryptShareMetadata(
  shareMetaKey: CryptoKey,
  shareMetaIvB64: string,
  shareMetaCtB64: string,
): Promise<ShareMetadata>;
export async function decryptShareMetadata(
  shareMetaKey: CryptoKey,
  encryptedOrIv: EncryptedShareMetadata | string,
  shareMetaCtB64?: string,
): Promise<ShareMetadata> {
  const shareMetaIv =
    typeof encryptedOrIv === 'string' ? encryptedOrIv : encryptedOrIv.shareMetaIv;
  const shareMetaCt =
    typeof encryptedOrIv === 'string' ? shareMetaCtB64 : encryptedOrIv.shareMetaCt;
  if (!shareMetaCt) throw new CryptoError('Missing share metadata ciphertext.');
  const meta = await decryptJson<ShareMetadata>(
    shareMetaKey,
    utf8.encode(SHARE_META_AAD),
    shareMetaIv,
    shareMetaCt,
    'share metadata',
  );
  if (
    !meta ||
    typeof meta.name !== 'string' ||
    typeof meta.mime !== 'string' ||
    typeof meta.nodeId !== 'string' ||
    !UUID_RE.test(meta.nodeId) ||
    !Number.isSafeInteger(meta.size) ||
    meta.size < 0 ||
    !Number.isSafeInteger(meta.chunkCount) ||
    meta.chunkCount < 0 ||
    (meta.plainChunkSize !== undefined && meta.plainChunkSize !== PLAIN_CHUNK_SIZE) ||
    meta.chunkCount !== chunkCountForSize(meta.size)
  ) {
    throw new CryptoError('Decrypted share metadata has an unexpected shape.');
  }
  return meta;
}
