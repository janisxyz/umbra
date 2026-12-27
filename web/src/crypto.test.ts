/**
 * Unit tests for the Umbra client crypto (crypto.ts).
 *
 * These pin the contract in CONTRACT.md plus the domain-separation fix
 * from docs/SECURITY_REVIEW.md (F-02): the auth verifier and the master
 * key must be independent even if a client bug ever reuses one salt for
 * both derivations (expected construction: PBKDF2 password input
 * "umbra-auth-v1\0" || password vs "umbra-master-v1\0" || password).
 * The domain-separation test is written against behaviour, not the
 * construction, so any equivalent separation passes it.
 *
 * PBKDF2 at 600k iterations is deliberately slow; derivations are shared
 * via beforeAll where possible and timeouts are raised accordingly.
 * Run with: npm test   (tsc --noEmit && vitest run)
 */

import { beforeAll, describe, expect, it } from 'vitest';

import {
  AES_KEY_BITS,
  CHUNK_OVERHEAD_BYTES,
  PBKDF2_HASH,
  SHARE_PASSWORD_WRAP_BYTES,
  WRAPPED_KEY_BYTES,
  assertCanonicalBase64,
  assertChunkLengths,
  assertPinnedCryptoParams,
  CryptoError,
  IV_BYTES,
  KEY_BYTES,
  PBKDF2_ITERATIONS,
  PLAIN_CHUNK_SIZE,
  SALT_BYTES,
  chunkCountForSize,
  cipherBytesForSize,
  createFileKey,
  createShareMetaKey,
  decodeSharePayload,
  decryptChunk,
  decryptMetadata,
  decryptShareMetadata,
  deriveKeys,
  deriveMasterKey,
  deriveRecoveryVerifier,
  deriveVerifier,
  encodeSharePayload,
  expectedChunkPlainLength,
  encryptChunk,
  encryptMetadata,
  encryptShareMetadata,
  exportKeyRaw,
  formatRecoveryKey,
  fromBase32,
  fromBase64,
  fromBase64Url,
  generateRecoveryBundle,
  generateRecoveryKey,
  generateSalts,
  importAesGcmKey,
  parseRecoveryKey,
  parseRecoveryKeyRaw,
  toBase32,
  toBase64,
  toBase64Url,
  unwrapFileKey,
  unwrapMasterKeyWithRecovery,
  unwrapSharePayloadWithPassword,
  uuid,
  validateChunkManifest,
  validateSalt,
  validateSaltPair,
  wrapFileKey,
  wrapMasterKeyForRecovery,
  wrapSharePayloadWithPassword,
} from './crypto';
import type { NodeMetadata, ShareMetadata } from './types';

const PASSWORD = 'correct horse battery staple (test only)';
const NODE_ID = '11111111-2222-4333-8444-555555555555';
const OTHER_NODE_ID = '99999999-8888-4777-a666-555555555555';

// Fixed 16-byte salts so derivations are reproducible across runs.
const AUTH_SALT = toBase64(new Uint8Array([
  0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
  0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
]));
const MASTER_SALT = toBase64(new Uint8Array([
  0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88,
  0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00,
]));

const META: NodeMetadata = {
  name: 'quarterly report (final).pdf',
  mime: 'application/pdf',
  size: 5 * 1024 * 1024,
  parentId: null,
  createdAt: '2026-12-27T21:00:00.000Z',
  modifiedAt: '2026-12-27T21:05:00.000Z',
  chunkCount: 2,
  plainChunkSize: PLAIN_CHUNK_SIZE,
};

const SHARE_META: ShareMetadata = {
  nodeId: '11111111-2222-4333-8444-555555555555',
  name: META.name,
  mime: META.mime,
  size: META.size,
  chunkCount: 2,
  plainChunkSize: PLAIN_CHUNK_SIZE,
};

function asBytes(data: ArrayBuffer | Uint8Array): Uint8Array {
  return data instanceof Uint8Array ? data : new Uint8Array(data);
}

function expectBytesEqual(
  actual: ArrayBuffer | Uint8Array,
  expected: ArrayBuffer | Uint8Array,
): void {
  const a = asBytes(actual);
  const b = asBytes(expected);
  expect(a.byteLength).toBe(b.byteLength);
  let mismatch = -1;
  for (let i = 0; i < a.byteLength; i++) {
    if (a[i] !== b[i]) {
      mismatch = i;
      break;
    }
  }
  expect(mismatch, `bytes differ at offset ${mismatch}`).toBe(-1);
}

/** Copy with one byte flipped — the classic ciphertext-tamper probe. */
function tampered(data: Uint8Array, offset = data.byteLength - 1): Uint8Array {
  const copy = new Uint8Array(data);
  copy[offset] ^= 0xff;
  return copy;
}

function pattern(length: number): Uint8Array {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) out[i] = (i * 31 + (i >> 8) + 7) & 0xff;
  return out;
}

let masterKey: CryptoKey;
let verifierB64: string;

beforeAll(async () => {
  const derived = await deriveKeys(PASSWORD, AUTH_SALT, MASTER_SALT);
  masterKey = derived.masterKey;
  verifierB64 = derived.verifierB64;
}, 120_000);

describe('contract constants', () => {
  it('pins KDF and chunk parameters (weakening them must fail loudly)', () => {
    expect(PBKDF2_ITERATIONS).toBe(600_000);
    expect(PBKDF2_HASH).toBe('SHA-256');
    expect(AES_KEY_BITS).toBe(256);
    expect(SALT_BYTES).toBe(16);
    expect(WRAPPED_KEY_BYTES).toBe(40);
    expect(SHARE_PASSWORD_WRAP_BYTES).toBe(16 + 12 + 64 + 16);
    expect(IV_BYTES).toBe(12);
    expect(KEY_BYTES).toBe(32);
    expect(PLAIN_CHUNK_SIZE).toBe(4 * 1024 * 1024);
    expect(CHUNK_OVERHEAD_BYTES).toBe(28); // 12-byte IV + 16-byte GCM tag
  });

  it('chunkCountForSize / cipherBytesForSize cover edge sizes', () => {
    expect(chunkCountForSize(0)).toBe(0);
    expect(chunkCountForSize(1)).toBe(1);
    expect(chunkCountForSize(PLAIN_CHUNK_SIZE)).toBe(1);
    expect(chunkCountForSize(PLAIN_CHUNK_SIZE + 1)).toBe(2);
    expect(chunkCountForSize(5 * 1024 * 1024)).toBe(2);
    expect(cipherBytesForSize(0)).toBe(0);
    expect(cipherBytesForSize(5 * 1024 * 1024)).toBe(
      5 * 1024 * 1024 + 2 * CHUNK_OVERHEAD_BYTES,
    );
    expect(() => chunkCountForSize(-1)).toThrow(CryptoError);
    expect(() => chunkCountForSize(1.5)).toThrow(CryptoError);
  });
});

describe('encodings', () => {
  it('base64 round-trips every byte value and tolerates missing padding', () => {
    const all = new Uint8Array(256).map((_, i) => i);
    const encoded = toBase64(all);
    expectBytesEqual(fromBase64(encoded), all);
    expectBytesEqual(fromBase64(encoded.replace(/=+$/, '')), all);
    expect(fromBase64('')).toEqual(new Uint8Array(0));
  });

  it('base64url uses the URL-safe alphabet without padding', () => {
    // 0xfb 0xff 0xfe encodes with '+' and '/' in standard base64.
    const data = new Uint8Array([0xfb, 0xff, 0xfe, 0xfb, 0xff]);
    const encoded = toBase64Url(data);
    expect(encoded).not.toMatch(/[+/=]/);
    expect(encoded).toMatch(/[-_]/);
    expectBytesEqual(fromBase64Url(encoded), data);
  });

  it('rejects malformed base64 / base64url', () => {
    expect(() => fromBase64('not base64!')).toThrow(CryptoError);
    expect(() => fromBase64('abcde')).toThrow(CryptoError); // length % 4 == 1
    expect(() => fromBase64Url('a+b/c')).toThrow(CryptoError); // std alphabet
  });

  it('base32 round-trips and matches the RFC 4648 test secret', () => {
    const secret = new TextEncoder().encode('12345678901234567890');
    expect(toBase32(secret)).toBe('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
    for (let len = 0; len <= 32; len++) {
      const data = pattern(len);
      expectBytesEqual(fromBase32(toBase32(data)), data);
    }
    expectBytesEqual(
      fromBase32('gezdgnbvgy3tqojqgezdgnbvgy3tqojq'),
      secret,
    );
    expect(() => fromBase32('ABC!')).toThrow(CryptoError);
  });

  it('uuid produces unique RFC 4122 v4 ids', () => {
    const re = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
    const ids = new Set(Array.from({ length: 100 }, () => uuid()));
    expect(ids.size).toBe(100);
    for (const id of ids) expect(id).toMatch(re);
  });

  it('generateSalts returns two independent 16-byte salts', () => {
    const a = generateSalts();
    const b = generateSalts();
    expect(fromBase64(a.authSalt)).toHaveLength(SALT_BYTES);
    expect(fromBase64(a.masterSalt)).toHaveLength(SALT_BYTES);
    expect(a.authSalt).not.toBe(a.masterSalt);
    expect(a.authSalt).not.toBe(b.authSalt);
    expect(a.masterSalt).not.toBe(b.masterSalt);
  });
});

describe('password key derivation', () => {
  it('derives a 256-bit verifier, deterministically', async () => {
    expect(fromBase64(verifierB64)).toHaveLength(KEY_BYTES);
    // Same password + salt must reproduce the verifier (login depends on it).
    await expect(deriveVerifier(PASSWORD, AUTH_SALT)).resolves.toBe(verifierB64);
  }, 60_000);

  it('verifier changes with password and with salt', async () => {
    const [wrongPassword, wrongSalt] = await Promise.all([
      deriveVerifier(`${PASSWORD}!`, AUTH_SALT),
      deriveVerifier(PASSWORD, MASTER_SALT),
    ]);
    expect(wrongPassword).not.toBe(verifierB64);
    expect(wrongSalt).not.toBe(verifierB64);
  }, 60_000);

  it('master key is extractable AES-256-GCM with wrap usages', async () => {
    expect(masterKey.algorithm).toMatchObject({ name: 'AES-GCM', length: 256 });
    expect(masterKey.extractable).toBe(true);
    expect(masterKey.usages).toEqual(
      expect.arrayContaining(['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']),
    );
    expect(await exportKeyRaw(masterKey)).toHaveLength(KEY_BYTES);
  });

  it('domain separation: auth verifier != master key even with identical salt', async () => {
    // F-02: if a client bug ever used one salt for both derivations, the
    // verifier sent to the server must still not be the master key.
    // Expected construction prefixes the PBKDF2 password input with
    // "umbra-auth-v1\0" / "umbra-master-v1\0" respectively.
    const [verifier, master] = await Promise.all([
      deriveVerifier(PASSWORD, AUTH_SALT),
      deriveMasterKey(PASSWORD, AUTH_SALT),
    ]);
    const masterRaw = await exportKeyRaw(master);
    expectBytesNotEqual(fromBase64(verifier), masterRaw);

    // Stronger: the verifier bytes must not decrypt metadata that the
    // same-salt master key encrypted.
    const encrypted = await encryptMetadata(master, NODE_ID, META);
    const verifierAsKey = await importAesGcmKey(fromBase64(verifier));
    await expect(
      decryptMetadata(verifierAsKey, NODE_ID, encrypted),
    ).rejects.toThrow(CryptoError);
  }, 60_000);

  it('rejects empty passwords and short/invalid salts before deriving', async () => {
    await expect(deriveVerifier('', AUTH_SALT)).rejects.toThrow(CryptoError);
    await expect(
      deriveVerifier(PASSWORD, toBase64(new Uint8Array(8))),
    ).rejects.toThrow(CryptoError);
    await expect(deriveMasterKey(PASSWORD, '!!!')).rejects.toThrow(CryptoError);
  });
});

function expectBytesNotEqual(a: Uint8Array, b: Uint8Array): void {
  const equal =
    a.byteLength === b.byteLength && a.every((byte, i) => byte === b[i]);
  expect(equal, 'byte strings must differ').toBe(false);
}

describe('node metadata', () => {
  it('round-trips, with a fresh IV per encryption', async () => {
    const first = await encryptMetadata(masterKey, NODE_ID, META);
    const second = await encryptMetadata(masterKey, NODE_ID, META);
    expect(fromBase64(first.metaIv)).toHaveLength(IV_BYTES);
    expect(first.metaIv).not.toBe(second.metaIv);
    expect(first.metaCt).not.toBe(second.metaCt);
    // The plaintext name must not be visible in the ciphertext encoding.
    expect(first.metaCt).not.toContain('quarterly');
    await expect(decryptMetadata(masterKey, NODE_ID, first)).resolves.toEqual(META);
    await expect(
      decryptMetadata(masterKey, NODE_ID, second.metaIv, second.metaCt),
    ).resolves.toEqual(META);
  });

  it('AAD binding: metadata cannot be moved to another node id', async () => {
    const encrypted = await encryptMetadata(masterKey, NODE_ID, META);
    await expect(
      decryptMetadata(masterKey, OTHER_NODE_ID, encrypted),
    ).rejects.toThrow(CryptoError);
  });

  it('tampered ciphertext and wrong key are rejected', async () => {
    const encrypted = await encryptMetadata(masterKey, NODE_ID, META);
    const flipped = {
      metaIv: encrypted.metaIv,
      metaCt: toBase64(tampered(fromBase64(encrypted.metaCt))),
    };
    await expect(decryptMetadata(masterKey, NODE_ID, flipped)).rejects.toThrow(
      CryptoError,
    );

    const wrongKey = await importAesGcmKey(pattern(KEY_BYTES));
    await expect(decryptMetadata(wrongKey, NODE_ID, encrypted)).rejects.toThrow(
      CryptoError,
    );

    await expect(
      decryptMetadata(masterKey, NODE_ID, toBase64(new Uint8Array(5)), encrypted.metaCt),
    ).rejects.toThrow(CryptoError);
  });
});

describe('per-file keys', () => {
  it('wrap/unwrap round-trips the exact file key (AES-KW, 40 bytes)', async () => {
    const fileKey = await createFileKey();
    const wrapped = await wrapFileKey(masterKey, fileKey);
    expect(fromBase64(wrapped)).toHaveLength(40);
    const unwrapped = await unwrapFileKey(masterKey, wrapped);
    expectBytesEqual(await exportKeyRaw(unwrapped), await exportKeyRaw(fileKey));
  });

  it('tampered wrap and wrong master key are rejected', async () => {
    const fileKey = await createFileKey();
    const wrapped = await wrapFileKey(masterKey, fileKey);
    await expect(
      unwrapFileKey(masterKey, toBase64(tampered(fromBase64(wrapped)))),
    ).rejects.toThrow(CryptoError);

    const wrongMaster = await importAesGcmKey(pattern(KEY_BYTES));
    await expect(unwrapFileKey(wrongMaster, wrapped)).rejects.toThrow(CryptoError);
    await expect(unwrapFileKey(masterKey, '!!!')).rejects.toThrow(CryptoError);
  });

  it('importAesGcmKey / exportKeyRaw enforce 256-bit keys', async () => {
    await expect(importAesGcmKey(new Uint8Array(16))).rejects.toThrow(CryptoError);
    const key = await importAesGcmKey(pattern(KEY_BYTES));
    expectBytesEqual(await exportKeyRaw(key), pattern(KEY_BYTES));
  });
});

describe('file chunks', () => {
  it('round-trips binary data; stored form is IV || ct || tag', async () => {
    const fileKey = await createFileKey();
    const plain = pattern(100_003);
    const stored = await encryptChunk(fileKey, NODE_ID, 0, plain);
    expect(stored.byteLength).toBe(plain.byteLength + CHUNK_OVERHEAD_BYTES);
    expectBytesEqual(await decryptChunk(fileKey, NODE_ID, 0, stored), plain);

    // Fresh IV per encryption of identical plaintext.
    const again = await encryptChunk(fileKey, NODE_ID, 0, plain);
    expectBytesNotEqual(stored.subarray(0, IV_BYTES), again.subarray(0, IV_BYTES));
  });

  it('round-trips an empty chunk', async () => {
    const fileKey = await createFileKey();
    const stored = await encryptChunk(fileKey, NODE_ID, 0, new Uint8Array(0));
    expect(stored.byteLength).toBe(CHUNK_OVERHEAD_BYTES);
    expect((await decryptChunk(fileKey, NODE_ID, 0, stored)).byteLength).toBe(0);
  });

  it('AAD binding: chunk index and node id are authenticated', async () => {
    const fileKey = await createFileKey();
    const plain = pattern(4096);
    const chunk0 = await encryptChunk(fileKey, NODE_ID, 0, plain);
    const chunk1 = await encryptChunk(fileKey, NODE_ID, 1, plain);

    // Reordering / duplicating chunks must be detected.
    await expect(decryptChunk(fileKey, NODE_ID, 1, chunk0)).rejects.toThrow(
      CryptoError,
    );
    await expect(decryptChunk(fileKey, NODE_ID, 0, chunk1)).rejects.toThrow(
      CryptoError,
    );
    // Transplanting a chunk into another file must be detected.
    await expect(decryptChunk(fileKey, OTHER_NODE_ID, 0, chunk0)).rejects.toThrow(
      CryptoError,
    );
    // A large index (u64 BE encoding) round-trips and stays bound.
    const far = await encryptChunk(fileKey, NODE_ID, 2 ** 33 + 5, plain);
    expectBytesEqual(
      await decryptChunk(fileKey, NODE_ID, 2 ** 33 + 5, far),
      plain,
    );
    await expect(
      decryptChunk(fileKey, NODE_ID, 2 ** 33 + 6, far),
    ).rejects.toThrow(CryptoError);
  });

  it('tampering with IV, ciphertext, or tag is rejected', async () => {
    const fileKey = await createFileKey();
    const stored = await encryptChunk(fileKey, NODE_ID, 0, pattern(1024));
    await expect(
      decryptChunk(fileKey, NODE_ID, 0, tampered(stored, 0)), // IV byte
    ).rejects.toThrow(CryptoError);
    await expect(
      decryptChunk(fileKey, NODE_ID, 0, tampered(stored, IV_BYTES + 10)), // ct byte
    ).rejects.toThrow(CryptoError);
    await expect(
      decryptChunk(fileKey, NODE_ID, 0, tampered(stored)), // tag byte
    ).rejects.toThrow(CryptoError);
    await expect(
      decryptChunk(fileKey, NODE_ID, 0, stored.subarray(0, stored.byteLength - 1)),
    ).rejects.toThrow(CryptoError);
    await expect(
      decryptChunk(fileKey, NODE_ID, 0, new Uint8Array(CHUNK_OVERHEAD_BYTES - 1)),
    ).rejects.toThrow(CryptoError);

    const wrongKey = await createFileKey();
    await expect(decryptChunk(wrongKey, NODE_ID, 0, stored)).rejects.toThrow(
      CryptoError,
    );
  });

  it('rejects oversize plaintext and invalid indexes', async () => {
    const fileKey = await createFileKey();
    await expect(
      encryptChunk(fileKey, NODE_ID, 0, new Uint8Array(PLAIN_CHUNK_SIZE + 1)),
    ).rejects.toThrow(CryptoError);
    await expect(
      encryptChunk(fileKey, NODE_ID, -1, pattern(8)),
    ).rejects.toThrow(CryptoError);
    await expect(
      encryptChunk(fileKey, NODE_ID, 1.5, pattern(8)),
    ).rejects.toThrow(CryptoError);
  });
});

describe('recovery key', () => {
  it('display form is grouped base32 of 256 bits', async () => {
    const { display } = await generateRecoveryKey();
    // 32 bytes -> 52 base32 chars -> 13 groups of 4.
    expect(display).toMatch(/^([A-Z2-7]{4}-){12}[A-Z2-7]{4}$/);
    expect(fromBase32(display.replace(/-/g, ''))).toHaveLength(KEY_BYTES);
    expect(formatRecoveryKey(new Uint8Array(KEY_BYTES))).toBe(
      'AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA',
    );
  });

  it('wrap/unwrap recovers the exact master key', async () => {
    const recovery = await generateRecoveryKey();
    const wrap = await wrapMasterKeyForRecovery(recovery.key, masterKey);
    expect(fromBase64(wrap)).toHaveLength(40); // AES-KW of a 32-byte key

    const recovered = await unwrapMasterKeyWithRecovery(recovery.key, wrap);
    expectBytesEqual(await exportKeyRaw(recovered), await exportKeyRaw(masterKey));

    // The recovered key must actually decrypt data (usages preserved):
    // metadata encrypted under the password master key opens with it.
    const encrypted = await encryptMetadata(masterKey, NODE_ID, META);
    await expect(decryptMetadata(recovered, NODE_ID, encrypted)).resolves.toEqual(
      META,
    );
  });

  it('accepts the display string with dashes, spaces, and lowercase', async () => {
    const recovery = await generateRecoveryKey();
    const wrap = await wrapMasterKeyForRecovery(recovery.display, masterKey);
    const typed = recovery.display.toLowerCase().replace(/-/g, ' ');
    const recovered = await unwrapMasterKeyWithRecovery(typed, wrap);
    expectBytesEqual(await exportKeyRaw(recovered), await exportKeyRaw(masterKey));

    const parsed = await parseRecoveryKey(recovery.display);
    await expect(
      unwrapMasterKeyWithRecovery(parsed, wrap),
    ).resolves.toBeDefined();
  });

  it('wrong recovery key, tampered wrap, and malformed input are rejected', async () => {
    const recovery = await generateRecoveryKey();
    const other = await generateRecoveryKey();
    const wrap = await wrapMasterKeyForRecovery(recovery.key, masterKey);

    await expect(unwrapMasterKeyWithRecovery(other.key, wrap)).rejects.toThrow(
      CryptoError,
    );
    await expect(
      unwrapMasterKeyWithRecovery(
        recovery.key,
        toBase64(tampered(fromBase64(wrap))),
      ),
    ).rejects.toThrow(CryptoError);
    await expect(parseRecoveryKey('not a recovery key!')).rejects.toThrow(
      CryptoError,
    );
    await expect(parseRecoveryKey('ABCD-EFGH')).rejects.toThrow(CryptoError);
  });
});

describe('share links', () => {
  it('fragment payload round-trips fileKey || shareMetaKey', async () => {
    const fileKey = await createFileKey();
    const shareMetaKey = await createShareMetaKey();
    const payload = await encodeSharePayload(fileKey, shareMetaKey);

    // 64 raw bytes -> 86 base64url chars, no padding, fragment-safe.
    expect(payload).toMatch(/^[A-Za-z0-9_-]{86}$/);
    expect(fromBase64Url(payload)).toHaveLength(KEY_BYTES * 2);

    const decoded = await decodeSharePayload(payload);
    expectBytesEqual(await exportKeyRaw(decoded.fileKey), await exportKeyRaw(fileKey));
    expectBytesEqual(
      await exportKeyRaw(decoded.shareMetaKey),
      await exportKeyRaw(shareMetaKey),
    );

    // The decoded file key decrypts chunks encrypted under the original.
    const plain = pattern(2048);
    const stored = await encryptChunk(fileKey, NODE_ID, 0, plain);
    expectBytesEqual(await decryptChunk(decoded.fileKey, NODE_ID, 0, stored), plain);
  });

  it('rejects payloads of the wrong length or alphabet', async () => {
    await expect(
      decodeSharePayload(toBase64Url(new Uint8Array(KEY_BYTES))),
    ).rejects.toThrow(CryptoError);
    await expect(decodeSharePayload('a+b/c=')).rejects.toThrow(CryptoError);
  });

  it('share metadata round-trips; tamper and wrong key are rejected', async () => {
    const shareMetaKey = await createShareMetaKey();
    const encrypted = await encryptShareMetadata(shareMetaKey, SHARE_META);
    expect(encrypted.shareMetaCt).not.toContain('quarterly');
    await expect(decryptShareMetadata(shareMetaKey, encrypted)).resolves.toEqual(
      SHARE_META,
    );
    await expect(
      decryptShareMetadata(
        shareMetaKey,
        encrypted.shareMetaIv,
        encrypted.shareMetaCt,
      ),
    ).resolves.toEqual(SHARE_META);

    await expect(
      decryptShareMetadata(shareMetaKey, {
        shareMetaIv: encrypted.shareMetaIv,
        shareMetaCt: toBase64(tampered(fromBase64(encrypted.shareMetaCt))),
      }),
    ).rejects.toThrow(CryptoError);

    const wrongKey = await createShareMetaKey();
    await expect(decryptShareMetadata(wrongKey, encrypted)).rejects.toThrow(
      CryptoError,
    );
  });
});

describe('share password wrap', () => {
  it('round-trips the payload; stored form hides it', async () => {
    const payload = await encodeSharePayload(
      await createFileKey(),
      await createShareMetaKey(),
    );
    const stored = await wrapSharePayloadWithPassword(payload, 'share password 123');

    // base64(salt 16 || iv 12 || ct 64 || tag 16) = 108 bytes decoded.
    expect(fromBase64(stored)).toHaveLength(SALT_BYTES + IV_BYTES + 64 + 16);
    expect(stored).not.toContain(payload);

    await expect(
      unwrapSharePayloadWithPassword(stored, 'share password 123'),
    ).resolves.toBe(payload);

    // And the unwrapped payload is a working share payload.
    const decoded = await decodeSharePayload(payload);
    expect(await exportKeyRaw(decoded.fileKey)).toHaveLength(KEY_BYTES);
  }, 60_000);

  it('wrong password and tampered wrap are rejected', async () => {
    const payload = await encodeSharePayload(
      await createFileKey(),
      await createShareMetaKey(),
    );
    const stored = await wrapSharePayloadWithPassword(payload, 'right password');

    await expect(
      unwrapSharePayloadWithPassword(stored, 'wrong password'),
    ).rejects.toThrow(CryptoError);
    await expect(
      unwrapSharePayloadWithPassword(
        toBase64(tampered(fromBase64(stored))),
        'right password',
      ),
    ).rejects.toThrow(CryptoError);
    await expect(unwrapSharePayloadWithPassword(stored, '')).rejects.toThrow(
      CryptoError,
    );
  }, 60_000);

  it('rejects malformed payloads and wraps before deriving', async () => {
    await expect(
      wrapSharePayloadWithPassword(toBase64Url(new Uint8Array(10)), 'pw'),
    ).rejects.toThrow(CryptoError);
    await expect(
      unwrapSharePayloadWithPassword(toBase64(new Uint8Array(10)), 'pw'),
    ).rejects.toThrow(CryptoError);
  });
});

describe('download manifest enforcement (truncation resistance)', () => {
  const size = 5 * 1024 * 1024; // 2 chunks: 4 MiB + 1 MiB

  it('accepts a consistent manifest, with and without server figures', () => {
    expect(() =>
      validateChunkManifest({ size, chunkCount: 2, plainChunkSize: PLAIN_CHUNK_SIZE }),
    ).not.toThrow();
    expect(() =>
      validateChunkManifest(
        { size, chunkCount: 2 },
        { chunkCount: 2, cipherBytes: cipherBytesForSize(size) },
      ),
    ).not.toThrow();
    expect(() => validateChunkManifest({ size: 0, chunkCount: 0 })).not.toThrow();
  });

  it('rejects inconsistent size/chunkCount/chunk-size', () => {
    // Server withholding the trailing chunk shows up as chunkCount 1 here.
    expect(() => validateChunkManifest({ size, chunkCount: 1 })).toThrow(CryptoError);
    expect(() => validateChunkManifest({ size, chunkCount: 3 })).toThrow(CryptoError);
    expect(() => validateChunkManifest({ size: 0, chunkCount: 1 })).toThrow(CryptoError);
    expect(() =>
      validateChunkManifest({ size, chunkCount: 2, plainChunkSize: 1024 * 1024 }),
    ).toThrow(CryptoError);
    expect(() => validateChunkManifest({ size: -1, chunkCount: 0 })).toThrow(
      CryptoError,
    );
  });

  it('rejects server figures that disagree with encrypted metadata', () => {
    expect(() =>
      validateChunkManifest({ size, chunkCount: 2 }, { chunkCount: 1 }),
    ).toThrow(CryptoError);
    expect(() =>
      validateChunkManifest(
        { size, chunkCount: 2 },
        { cipherBytes: cipherBytesForSize(size) - CHUNK_OVERHEAD_BYTES },
      ),
    ).toThrow(CryptoError);
  });

  it('expectedChunkPlainLength / assertChunkLengths pin exact lengths', () => {
    expect(expectedChunkPlainLength(size, 2, 0)).toBe(PLAIN_CHUNK_SIZE);
    expect(expectedChunkPlainLength(size, 2, 1)).toBe(1024 * 1024);
    expect(() => expectedChunkPlainLength(size, 2, 2)).toThrow(CryptoError);
    expect(() => expectedChunkPlainLength(size, 2, -1)).toThrow(CryptoError);

    expect(() =>
      assertChunkLengths(size, 2, 1, 1024 * 1024 + CHUNK_OVERHEAD_BYTES, 1024 * 1024),
    ).not.toThrow();
    // Truncated and padded chunks are both refused.
    expect(() =>
      assertChunkLengths(size, 2, 1, 1024 * 1024 + CHUNK_OVERHEAD_BYTES - 1),
    ).toThrow(CryptoError);
    expect(() =>
      assertChunkLengths(size, 2, 1, 1024 * 1024 + CHUNK_OVERHEAD_BYTES + 1),
    ).toThrow(CryptoError);
    expect(() =>
      assertChunkLengths(size, 2, 0, PLAIN_CHUNK_SIZE + CHUNK_OVERHEAD_BYTES, 10),
    ).toThrow(CryptoError);
  });
});

describe('recovery bundle + verifier', () => {
  it('bundle unwraps to the master key and its verifier reproduces', async () => {
    const bundle = await generateRecoveryBundle(masterKey);
    expect(bundle.display).toMatch(/^([A-Z2-7]{4}-){12}[A-Z2-7]{4}$/);
    expect(fromBase64(bundle.recoverySalt)).toHaveLength(SALT_BYTES);
    expect(fromBase64(bundle.recoveryVerifier)).toHaveLength(KEY_BYTES);
    expect(fromBase64(bundle.recoveryWrap)).toHaveLength(40);

    const recovered = await unwrapMasterKeyWithRecovery(
      bundle.display,
      bundle.recoveryWrap,
    );
    expectBytesEqual(await exportKeyRaw(recovered), await exportKeyRaw(masterKey));

    // Possession proof: same key + salt reproduces the verifier; the
    // display-string and raw-bytes forms agree.
    await expect(
      deriveRecoveryVerifier(bundle.display, bundle.recoverySalt),
    ).resolves.toBe(bundle.recoveryVerifier);
    expectBytesEqual(
      parseRecoveryKeyRaw(bundle.display),
      fromBase32(bundle.display.replace(/-/g, '')),
    );
  }, 60_000);

  it('recovery verifier is domain-separated from the password verifier', async () => {
    // Same salt, unrelated inputs: values must differ, and a different
    // recovery key must produce a different verifier.
    const bundle = await generateRecoveryBundle(masterKey);
    const other = await generateRecoveryBundle(masterKey);
    expect(bundle.recoveryVerifier).not.toBe(other.recoveryVerifier);
    const asPasswordVerifier = await deriveVerifier(
      bundle.display,
      bundle.recoverySalt,
    );
    expect(asPasswordVerifier).not.toBe(bundle.recoveryVerifier);
  }, 60_000);

  it('parseRecoveryKeyRaw validates length and alphabet', () => {
    expect(() => parseRecoveryKeyRaw(new Uint8Array(16))).toThrow(CryptoError);
    expect(() => parseRecoveryKeyRaw('ABCD')).toThrow(CryptoError);
    expect(parseRecoveryKeyRaw(pattern(KEY_BYTES))).toEqual(pattern(KEY_BYTES));
  });
});

describe('password normalization', () => {
  it('NFC-equivalent passwords derive identical verifiers', async () => {
    const composed = 'café — mot de passe très long';
    const decomposed = composed.normalize('NFD');
    expect(composed).not.toBe(decomposed);
    const [a, b] = await Promise.all([
      deriveVerifier(composed, AUTH_SALT),
      deriveVerifier(decomposed, AUTH_SALT),
    ]);
    expect(a).toBe(b);
  }, 60_000);

  it('rejects passwords over 1024 UTF-8 bytes before deriving', async () => {
    await expect(deriveVerifier('x'.repeat(1025), AUTH_SALT)).rejects.toThrow(
      CryptoError,
    );
  });
});

describe('parameter pinning / server downgrade rejection', () => {
  it('assertPinnedCryptoParams accepts ordinary and matching responses', () => {
    // Normal protocol responses carry no crypto parameters at all.
    expect(() =>
      assertPinnedCryptoParams({ authSalt: AUTH_SALT, masterSalt: MASTER_SALT }),
    ).not.toThrow();
    expect(() =>
      assertPinnedCryptoParams({ ok: true, version: '0.1.0' }),
    ).not.toThrow();
    expect(() =>
      assertPinnedCryptoParams({
        nodes: [{ id: NODE_ID, cipherBytes: 123, updatedAt: '2026-12-27T21:00:00Z' }],
      }),
    ).not.toThrow();
    // An opaque file hash is not a KDF parameter.
    expect(() =>
      assertPinnedCryptoParams({ details: { hash: 'a94a8fe5ccb19ba61c4c0873d391e987' } }),
    ).not.toThrow();
    // Matching values are tolerated (but never used for derivation).
    expect(() =>
      assertPinnedCryptoParams({
        kdf: 'PBKDF2-HMAC-SHA-256',
        iterations: 600_000,
        kdfHash: 'SHA-256',
        keyLength: 256,
        saltBytes: 16,
        ivBytes: 12,
        plainChunkSize: PLAIN_CHUNK_SIZE,
        cryptoVersion: 1,
      }),
    ).not.toThrow();
  });

  it('assertPinnedCryptoParams rejects downgraded parameters anywhere', () => {
    const downgrades: unknown[] = [
      { iterations: 1 },
      { iterations: 599_999 },
      { iterations: '600000' }, // wrong type is still a mismatch
      { pbkdf2Iterations: 1000 },
      { kdfParams: { iterations: 1000, hash: 'SHA-256' } }, // nested
      { nodes: [{ kdf_iterations: 10 }] }, // snake_case, in an array
      { kdf: 'argon2id' },
      { kdfAlgorithm: 'scrypt' },
      { kdfHash: 'SHA-1' },
      { hash: 'SHA-1' },
      { hashAlgorithm: 'md5' },
      { keyLength: 128 },
      { derivedKeyBits: 128 },
      { saltBytes: 4 },
      { saltLength: 8 },
      { ivBytes: 8 },
      { plainChunkSize: 1024 * 1024 },
      { cryptoVersion: 2 },
      { algorithm: 'AES-128-GCM' },
      { algorithm: 'PBKDF2-HMAC-SHA-1' },
    ];
    for (const body of downgrades) {
      expect(() => assertPinnedCryptoParams(body), JSON.stringify(body)).toThrow(
        CryptoError,
      );
    }
  });

  it('salts must be exactly 16 canonical base64 bytes', () => {
    expect(validateSalt(AUTH_SALT)).toBe(AUTH_SALT);
    // Short, oversized, missing padding, non-canonical pad bits, junk.
    expect(() => validateSalt(toBase64(new Uint8Array(8)))).toThrow(CryptoError);
    expect(() => validateSalt(toBase64(new Uint8Array(32)))).toThrow(CryptoError);
    expect(() => validateSalt(AUTH_SALT.replace(/=+$/, ''))).toThrow(CryptoError);
    const zeroSalt = toBase64(new Uint8Array(SALT_BYTES)); // ends "AA=="
    expect(zeroSalt.endsWith('AA==')).toBe(true);
    expect(() => validateSalt(`${zeroSalt.slice(0, -4)}AB==`)).toThrow(CryptoError);
    expect(() => validateSalt('!!!')).toThrow(CryptoError);
    expect(() => validateSalt(42)).toThrow(CryptoError);
    expect(() => validateSalt(null)).toThrow(CryptoError);
  });

  it('auth and master salts must differ (client-side rejection)', async () => {
    expect(validateSaltPair(AUTH_SALT, MASTER_SALT)).toEqual({
      authSalt: AUTH_SALT,
      masterSalt: MASTER_SALT,
    });
    expect(() => validateSaltPair(AUTH_SALT, AUTH_SALT)).toThrow(CryptoError);
    // deriveKeys refuses before deriving, even though domain separation
    // would keep the outputs distinct.
    await expect(deriveKeys(PASSWORD, AUTH_SALT, AUTH_SALT)).rejects.toThrow(
      CryptoError,
    );
  });

  it('derivations reject oversized / non-canonical server salts', async () => {
    const oversized = toBase64(new Uint8Array(64));
    await expect(deriveVerifier(PASSWORD, oversized)).rejects.toThrow(CryptoError);
    await expect(deriveMasterKey(PASSWORD, oversized)).rejects.toThrow(CryptoError);
    await expect(
      deriveVerifier(PASSWORD, AUTH_SALT.replace(/=+$/, '')),
    ).rejects.toThrow(CryptoError);
    const recovery = await generateRecoveryKey();
    await expect(
      deriveRecoveryVerifier(recovery.display, toBase64(new Uint8Array(8))),
    ).rejects.toThrow(CryptoError);
    await expect(deriveRecoveryVerifier(recovery.display, oversized)).rejects.toThrow(
      CryptoError,
    );
  });

  it('assertCanonicalBase64 pins exact lengths and canonical form', () => {
    const wrap = toBase64(new Uint8Array(WRAPPED_KEY_BYTES));
    expect(assertCanonicalBase64(wrap, WRAPPED_KEY_BYTES, 'wrap')).toBe(wrap);
    expect(() =>
      assertCanonicalBase64(toBase64(new Uint8Array(32)), WRAPPED_KEY_BYTES, 'wrap'),
    ).toThrow(CryptoError);
    expect(() =>
      assertCanonicalBase64(wrap.replace(/=+$/, ''), WRAPPED_KEY_BYTES, 'wrap'),
    ).toThrow(CryptoError);
  });

  it('wrapped keys of the wrong length are rejected before unwrap', async () => {
    await expect(
      unwrapFileKey(masterKey, toBase64(new Uint8Array(32))),
    ).rejects.toThrow(CryptoError);
    const recovery = await generateRecoveryKey();
    await expect(
      unwrapMasterKeyWithRecovery(recovery.key, toBase64(new Uint8Array(39))),
    ).rejects.toThrow(CryptoError);
  });

  it('share password wrap must be the exact pinned length', async () => {
    const payload = await encodeSharePayload(
      await createFileKey(),
      await createShareMetaKey(),
    );
    const stored = await wrapSharePayloadWithPassword(payload, 'share password 123');
    const raw = fromBase64(stored);
    expect(raw).toHaveLength(SHARE_PASSWORD_WRAP_BYTES);
    // One byte appended or removed: refused before deriving.
    const padded = new Uint8Array(raw.byteLength + 1);
    padded.set(raw);
    await expect(
      unwrapSharePayloadWithPassword(toBase64(padded), 'share password 123'),
    ).rejects.toThrow(CryptoError);
    await expect(
      unwrapSharePayloadWithPassword(
        toBase64(raw.subarray(0, raw.byteLength - 1)),
        'share password 123',
      ),
    ).rejects.toThrow(CryptoError);
  }, 60_000);

  it('metadata with unpinned chunk size or inconsistent counts is rejected', async () => {
    for (const bad of [
      { ...META, plainChunkSize: 1024 * 1024 },
      { ...META, chunkCount: 1 }, // size says 2
      { ...META, chunkCount: 3 },
      { ...META, size: -1 },
      { ...META, parentId: 'root' },
      { ...META, modifiedAt: 'not a date' },
    ]) {
      const encrypted = await encryptMetadata(masterKey, NODE_ID, bad);
      await expect(decryptMetadata(masterKey, NODE_ID, encrypted)).rejects.toThrow(
        CryptoError,
      );
    }
  });

  it('share metadata with unpinned chunk size or counts is rejected', async () => {
    const shareMetaKey = await createShareMetaKey();
    for (const bad of [
      { ...SHARE_META, plainChunkSize: 1024 },
      { ...SHARE_META, chunkCount: 1 },
      { ...SHARE_META, nodeId: 'not-a-uuid' },
    ]) {
      const encrypted = await encryptShareMetadata(shareMetaKey, bad);
      await expect(decryptShareMetadata(shareMetaKey, encrypted)).rejects.toThrow(
        CryptoError,
      );
    }
  });

  it('non-canonical metadata IV/ciphertext encodings are rejected', async () => {
    const encrypted = await encryptMetadata(masterKey, NODE_ID, META);
    await expect(
      decryptMetadata(masterKey, NODE_ID, {
        metaIv: `${encrypted.metaIv}=`, // spurious padding: non-canonical
        metaCt: encrypted.metaCt,
      }),
    ).rejects.toThrow(CryptoError);
    await expect(
      decryptMetadata(masterKey, NODE_ID, {
        metaIv: encrypted.metaIv,
        metaCt: `${encrypted.metaCt}=`,
      }),
    ).rejects.toThrow(CryptoError);
  });
});
