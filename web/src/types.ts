/**
 * Shared wire + domain types for Umbra.
 *
 * These mirror CONTRACT.md exactly. All timestamps are ISO-8601 strings.
 * All `*Iv` / `*Ct` / salt / verifier / wrapped-key fields are standard
 * base64 (padded). The only base64url value in the system is the share-link
 * fragment payload, which never reaches the server (see crypto.ts).
 */

// ---------------------------------------------------------------------------
// Plaintext metadata (exists only client-side, encrypted before upload)
// ---------------------------------------------------------------------------

export type NodeKind = 'file' | 'folder';

/** Metadata JSON encrypted under the master key (AAD = node id). */
export interface NodeMetadata {
  name: string;
  /** MIME type; folders use "inode/directory" or "". */
  mime: string;
  /** Plaintext size in bytes; 0 for folders. */
  size: number;
  /** Parent folder node id, or null at the root. Encrypted: server never sees the tree. */
  parentId: string | null;
  createdAt: string;
  modifiedAt: string;
  /** Number of encrypted chunks; 0 for folders. */
  chunkCount: number;
  /** Plaintext chunk size used for this file (see PLAIN_CHUNK_SIZE in crypto.ts). */
  plainChunkSize: number;
}

/** Metadata JSON encrypted under a share's shareMetaKey for public share pages. */
export interface ShareMetadata {
  /** Node id: chunk ciphertext is bound to it (AAD), so the recipient needs it. Encrypted under shareMetaKey; the server never sees it. */
  nodeId: string;
  name: string;
  mime: string;
  /** Plaintext size in bytes. */
  size: number;
  chunkCount: number;
  plainChunkSize?: number;
}

/** AES-GCM metadata ciphertext as stored server-side. */
export interface EncryptedMetadata {
  metaIv: string;
  metaCt: string;
}

/** AES-GCM share-metadata ciphertext as stored server-side. */
export interface EncryptedShareMetadata {
  shareMetaIv: string;
  shareMetaCt: string;
}

// ---------------------------------------------------------------------------
// Server records (ciphertext only — the server never sees names or keys)
// ---------------------------------------------------------------------------

export interface NodeRecord {
  id: string;
  kind: NodeKind;
  metaIv: string;
  metaCt: string;
  /** Base64 AES-KW-wrapped file key; null for folders. */
  wrappedKey: string | null;
  createdAt: string;
  updatedAt: string;
  /** Total stored ciphertext bytes (IV + tag included per chunk). */
  cipherBytes: number;
}

export interface User {
  username: string;
  quotaBytes: number;
  usedBytes: number;
  totpEnabled: boolean;
  createdAt: string;
}

/** GET /api/me returns the user object directly. */
export type MeResponse = User;

export interface SessionInfo {
  id: string;
  createdAt: string;
  expiresAt: string;
  lastSeenAt?: string;
  userAgent?: string;
  ip?: string;
  /** True for the session making the request, when the server marks it. */
  current?: boolean;
}

export interface ShareRecord {
  /** Same value as `shareId`; both are populated by api.ts for convenience. */
  id: string;
  shareId: string;
  nodeId: string;
  createdAt: string;
  expiresAt: string | null;
  /** True when the share payload is password-wrapped server-side. */
  passwordProtected: boolean;
}

export interface AuditEntry {
  id: string | number;
  action: string;
  createdAt: string;
  ip?: string;
  userAgent?: string;
  details?: Record<string, unknown>;
}

export interface HealthResponse {
  ok: boolean;
  version: string;
}

// ---------------------------------------------------------------------------
// Auth requests / responses
// ---------------------------------------------------------------------------

export interface RegisterRequest {
  username: string;
  /** Base64, 16 random bytes. */
  authSalt: string;
  /** Base64, 16 random bytes. */
  masterSalt: string;
  /** Base64 256-bit PBKDF2 output. The password itself is never sent. */
  verifier: string;
  /** Base64 AES-KW wrap of the master key under the recovery key, if generated. */
  recoveryWrap?: string;
  /** Base64, 16 random bytes; salt for the recovery verifier derivation. */
  recoverySalt?: string;
  /** Base64 recovery verifier; server stores an Argon2id hash of it. */
  recoveryVerifier?: string;
}

export interface RegisterResponse {
  user: User;
}

export interface LoginStartResponse {
  authSalt: string;
  masterSalt: string;
}

export interface LoginRequest {
  username: string;
  verifier: string;
  totp?: string;
}

export interface LoginResponse {
  user: User;
}

/** One node re-wrapped / re-encrypted under the new master key. */
export interface RewrappedNode {
  nodeId: string;
  /** Base64 AES-KW-wrapped file key; null for folders (metadata only). */
  wrappedKey: string | null;
  metaIv: string;
  metaCt: string;
}

export interface ChangePasswordRequest {
  currentVerifier: string;
  newAuthSalt: string;
  newMasterSalt: string;
  newVerifier: string;
  rewrapped: RewrappedNode[];
  /**
   * Current TOTP code. Required by the server when two-factor
   * authentication is enabled; without a valid code it answers 401
   * `totp_required` / `totp_invalid` and changes nothing. Omit when
   * TOTP is off.
   */
  totp?: string;
  /**
   * Master key re-wrapped under the (existing or newly generated) recovery
   * key. Omit or null to clear any stored recovery wrap — the old wrap is
   * useless after a password change because it wraps the old master key.
   */
  recoveryWrap?: string | null;
  /** Fresh recovery salt for the re-issued recovery key; null clears it. */
  recoverySalt?: string | null;
  /** Fresh recovery verifier for the re-issued recovery key; null clears it. */
  recoveryVerifier?: string | null;
}

// ---------------------------------------------------------------------------
// Recovery (forgot password) flow
// ---------------------------------------------------------------------------

export interface RecoveryStartRequest {
  username: string;
}

/**
 * Stored recovery wrap + salt for the account. Unknown users / accounts
 * without a recovery key get fake values of the same shape (no enumeration);
 * unwrapping them simply fails client-side.
 */
export interface RecoveryStartResponse {
  recoveryWrap: string | null;
  recoverySalt: string | null;
}

export interface RecoveryVerifyRequest {
  username: string;
  /** Base64 recovery verifier derived from the entered recovery key. */
  recoveryVerifier: string;
}

export interface RecoveryVerifyResponse {
  /** The account's nodes (ciphertext), to decrypt + rewrap client-side. */
  nodes: NodeRecord[];
  /** Short-lived reset token, when the server issues one. */
  recoveryToken?: string;
}

export interface RecoveryResetRequest {
  username: string;
  /** Old recovery verifier: proof of possession when no token was issued. */
  recoveryVerifier: string;
  /** Token from recovery/verify, when the server issued one. */
  recoveryToken?: string;
  newAuthSalt: string;
  newMasterSalt: string;
  newVerifier: string;
  rewrapped: RewrappedNode[];
  /** New recovery bundle (rotated key): wrap of the new master key… */
  newRecoveryWrap: string;
  /** …its salt… */
  newRecoverySalt: string;
  /** …and its verifier. The old recovery key stops working. */
  newRecoveryVerifier: string;
}

export interface RecoveryResetResponse {
  user: User;
}

/**
 * POST /api/me/totp/setup body: step-up proof of the current password.
 * `verifier` is the current auth verifier, derived from the password and
 * the login/start auth salt exactly like login (never the password).
 */
export interface TotpSetupRequest {
  verifier: string;
}

/**
 * DELETE /api/me/totp body: step-up proof of both factors — the current
 * auth verifier plus a current TOTP code.
 */
export interface TotpDisableRequest {
  verifier: string;
  totp: string;
}

export interface TotpSetupResponse {
  secret: string;
  otpauthUrl: string;
}

// ---------------------------------------------------------------------------
// Node / upload requests / responses
// ---------------------------------------------------------------------------

export interface CreateFolderRequest {
  /** Client-generated UUID (also the metadata AAD). */
  id: string;
  metaIv: string;
  metaCt: string;
}

export interface UpdateNodeMetaRequest {
  metaIv: string;
  metaCt: string;
}

export interface CreateUploadRequest {
  nodeId: string;
  totalChunks: number;
  /** Expected total ciphertext bytes, for quota pre-checks. */
  cipherBytes: number;
}

export interface CreateUploadResponse {
  uploadId: string;
  /** Chunk indexes the server already holds (resumable upload). */
  received: number[];
}

export interface UploadChunkResponse {
  received: number[];
}

export interface CompleteUploadRequest {
  metaIv: string;
  metaCt: string;
  /** Base64 AES-KW-wrapped file key. */
  wrappedKey: string;
}

// ---------------------------------------------------------------------------
// Share requests / responses
// ---------------------------------------------------------------------------

export interface CreateShareRequest {
  nodeId: string;
  shareMetaIv: string;
  shareMetaCt: string;
  expiresAt?: string | null;
  /**
   * Base64 salt||iv||ct wrapping the share payload under a share password
   * (see wrapSharePayloadWithPassword in crypto.ts). When present, the link
   * fragment carries only the shareId.
   */
  passwordWrap?: string;
}

export interface CreateShareResponse {
  shareId: string;
}

export interface PublicShareResponse {
  shareMetaIv: string;
  shareMetaCt: string;
  expiresAt: string | null;
  passwordWrap?: string | null;
  chunkCount: number;
  cipherBytes: number;
}

// ---------------------------------------------------------------------------
// Errors + progress
// ---------------------------------------------------------------------------

/** Server error body: `{ error: "code", message: "..." }`. */
export interface ApiErrorBody {
  error: string;
  message: string;
}

export interface TransferProgress {
  loaded: number;
  /** Total bytes, or 0 when unknown. */
  total: number;
  /** 0–100, or null when the total is unknown. */
  percent: number | null;
}

export type ProgressCallback = (progress: TransferProgress) => void;
