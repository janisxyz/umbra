/**
 * Browser-local bookkeeping that must never contain plaintext secrets.
 *
 * Two things are stored in localStorage, both useless without the master key
 * (which itself is never stored):
 *
 * 1. Pending uploads — enough ciphertext (encrypted metadata + wrapped file
 *    key + server upload id) to resume an interrupted upload after the tab
 *    is closed and reopened. The user re-selects the file; chunks the server
 *    already holds are skipped.
 *
 * 2. Share-link payloads — the key material from a share link's fragment,
 *    encrypted under the master key, so the owner can copy the link again
 *    later from this browser. (The server cannot reconstruct a link: it
 *    never sees the fragment.) On another browser the link simply cannot be
 *    re-copied; the share still works and can be revoked.
 */

import {
  decryptMetadata,
  encryptMetadata,
  fromBase64,
  toBase64,
  unwrapFileKey,
  wrapFileKey,
} from '../crypto';

const PENDING_KEY = 'umbra.pendingUploads.v1';
const SHARE_LINKS_KEY = 'umbra.shareLinks.v1';

export interface PendingUpload {
  username: string;
  nodeId: string;
  uploadId: string;
  wrappedKey: string;
  metaIv: string;
  metaCt: string;
  cipherBytes: number;
  totalChunks: number;
  /** Plaintext size, used to check the re-selected file matches. */
  size: number;
  createdAt: string;
}

interface StoredShareLink {
  username: string;
  shareId: string;
  iv: string;
  ct: string;
}

function readJson<T>(key: string, fallback: T): T {
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return fallback;
    const parsed = JSON.parse(raw) as unknown;
    return (parsed as T) ?? fallback;
  } catch {
    return fallback;
  }
}

function writeJson(key: string, value: unknown): void {
  try {
    window.localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Storage full/blocked: resume-after-reload just won't be available.
  }
}

// ---------------------------------------------------------------- pending uploads

export function loadPendingUploads(username: string): PendingUpload[] {
  const all = readJson<PendingUpload[]>(PENDING_KEY, []);
  if (!Array.isArray(all)) return [];
  return all.filter((p) => p && p.username === username && typeof p.nodeId === 'string');
}

export function savePendingUpload(pending: PendingUpload): void {
  const all = readJson<PendingUpload[]>(PENDING_KEY, []);
  const list = Array.isArray(all) ? all : [];
  const next = list.filter((p) => p.nodeId !== pending.nodeId);
  next.push(pending);
  writeJson(PENDING_KEY, next);
}

export function removePendingUpload(nodeId: string): void {
  const all = readJson<PendingUpload[]>(PENDING_KEY, []);
  if (!Array.isArray(all)) return;
  writeJson(
    PENDING_KEY,
    all.filter((p) => p.nodeId !== nodeId),
  );
}

// ---------------------------------------------------------------- share links

const utf8 = new TextEncoder();
const utf8Decoder = new TextDecoder();

async function encryptWithMaster(
  masterKey: CryptoKey,
  aad: string,
  plaintext: string,
): Promise<{ iv: string; ct: string }> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: utf8.encode(aad) },
    masterKey,
    utf8.encode(plaintext),
  );
  return { iv: toBase64(iv), ct: toBase64(ct) };
}

async function decryptWithMaster(
  masterKey: CryptoKey,
  aad: string,
  ivB64: string,
  ctB64: string,
): Promise<string> {
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: fromBase64(ivB64), additionalData: utf8.encode(aad) },
    masterKey,
    fromBase64(ctB64),
  );
  return utf8Decoder.decode(plain);
}

function shareLinkAad(shareId: string): string {
  return `umbra-share-link:${shareId}`;
}

export async function saveShareLinkPayload(
  username: string,
  masterKey: CryptoKey,
  shareId: string,
  payloadB64Url: string,
): Promise<void> {
  const { iv, ct } = await encryptWithMaster(masterKey, shareLinkAad(shareId), payloadB64Url);
  const all = readJson<StoredShareLink[]>(SHARE_LINKS_KEY, []);
  const list = Array.isArray(all) ? all : [];
  const next = list.filter((s) => s.shareId !== shareId);
  next.push({ username, shareId, iv, ct });
  writeJson(SHARE_LINKS_KEY, next);
}

/** Returns the stored fragment payload, or null if this browser doesn't have it. */
export async function loadShareLinkPayload(
  username: string,
  masterKey: CryptoKey,
  shareId: string,
): Promise<string | null> {
  const all = readJson<StoredShareLink[]>(SHARE_LINKS_KEY, []);
  if (!Array.isArray(all)) return null;
  const entry = all.find((s) => s.shareId === shareId && s.username === username);
  if (!entry) return null;
  try {
    return await decryptWithMaster(masterKey, shareLinkAad(shareId), entry.iv, entry.ct);
  } catch {
    return null;
  }
}

export function hasShareLinkPayload(username: string, shareId: string): boolean {
  const all = readJson<StoredShareLink[]>(SHARE_LINKS_KEY, []);
  return Array.isArray(all) && all.some((s) => s.shareId === shareId && s.username === username);
}

export function removeShareLinkPayload(shareId: string): void {
  const all = readJson<StoredShareLink[]>(SHARE_LINKS_KEY, []);
  if (!Array.isArray(all)) return;
  writeJson(
    SHARE_LINKS_KEY,
    all.filter((s) => s.shareId !== shareId),
  );
}

// ------------------------------------------------------- password-change support

/**
 * Re-encrypt everything stored locally under the old master key so pending
 * uploads and saved share links keep working after a password change.
 * Entries that fail to decrypt under the old key are dropped.
 */
export async function rewrapLocalStores(
  username: string,
  oldMasterKey: CryptoKey,
  newMasterKey: CryptoKey,
): Promise<void> {
  const pending = loadPendingUploads(username);
  for (const entry of pending) {
    try {
      const meta = await decryptMetadata(oldMasterKey, entry.nodeId, entry.metaIv, entry.metaCt);
      const fileKey = await unwrapFileKey(oldMasterKey, entry.wrappedKey);
      const [enc, wrappedKey] = await Promise.all([
        encryptMetadata(newMasterKey, entry.nodeId, meta),
        wrapFileKey(newMasterKey, fileKey),
      ]);
      savePendingUpload({ ...entry, metaIv: enc.metaIv, metaCt: enc.metaCt, wrappedKey });
    } catch {
      removePendingUpload(entry.nodeId);
    }
  }

  const links = readJson<StoredShareLink[]>(SHARE_LINKS_KEY, []);
  if (Array.isArray(links)) {
    for (const entry of links.filter((s) => s.username === username)) {
      try {
        const payload = await decryptWithMaster(
          oldMasterKey,
          shareLinkAad(entry.shareId),
          entry.iv,
          entry.ct,
        );
        await saveShareLinkPayload(username, newMasterKey, entry.shareId, payload);
      } catch {
        removeShareLinkPayload(entry.shareId);
      }
    }
  }
}

/** Full share URL for a share id (+ fragment payload when not password-protected). */
export function shareUrl(shareId: string, payloadB64Url?: string | null): string {
  const base = `${window.location.origin}${window.location.pathname}`;
  return payloadB64Url ? `${base}#/s/${shareId}.${payloadB64Url}` : `${base}#/s/${shareId}`;
}
