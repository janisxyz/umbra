/**
 * Typed fetch client for the Umbra API (see CONTRACT.md).
 *
 * - Same-origin relative paths; the Axum server serves the SPA and /api.
 * - Session cookie `umbra_session` (HttpOnly) rides along via
 *   `credentials: 'include'`.
 * - Every mutation sends header `x-umbra-csrf` copied from the readable
 *   `umbra_csrf` cookie, when that cookie is present. (The server must set
 *   the CSRF cookie before the first mutation — e.g. on the SPA / health
 *   response — or exempt the auth endpoints.)
 * - Non-2xx responses throw ApiError with the server's `{error, message}`.
 *   Network failures throw ApiError with status 0 and code "network_error".
 *   Aborts propagate as DOMException AbortError, untouched.
 * - Chunk upload uses XMLHttpRequest for upload progress; downloads use
 *   fetch and can report progress via the response stream.
 */

import type {
  AuditEntry,
  ChangePasswordRequest,
  CompleteUploadRequest,
  CreateFolderRequest,
  CreateShareRequest,
  CreateShareResponse,
  CreateUploadRequest,
  CreateUploadResponse,
  HealthResponse,
  LoginRequest,
  LoginResponse,
  LoginStartResponse,
  MeResponse,
  NodeRecord,
  ProgressCallback,
  PublicShareResponse,
  RecoveryResetRequest,
  RecoveryResetResponse,
  RecoveryStartResponse,
  RecoveryVerifyResponse,
  RegisterRequest,
  RegisterResponse,
  SessionInfo,
  ShareRecord,
  TotpSetupResponse,
  UpdateNodeMetaRequest,
  UploadChunkResponse,
} from './types';

export const CSRF_COOKIE = 'umbra_csrf';
export const CSRF_HEADER = 'x-umbra-csrf';

/** Error thrown for every failed API call. `code` is the server's error code. */
export class ApiError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

/** Read the CSRF token from the `umbra_csrf` cookie, or null when absent. */
export function getCsrfToken(): string | null {
  if (typeof document === 'undefined') return null;
  for (const part of document.cookie.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    if (part.slice(0, eq).trim() === CSRF_COOKIE) {
      const value = part.slice(eq + 1).trim();
      try {
        return decodeURIComponent(value);
      } catch {
        return value;
      }
    }
  }
  return null;
}

const MUTATING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function isAbortError(err: unknown): boolean {
  return err instanceof DOMException && err.name === 'AbortError';
}

function networkError(err: unknown): ApiError {
  const message =
    err instanceof Error && err.message
      ? `Network request failed: ${err.message}`
      : 'Network request failed.';
  return new ApiError(0, 'network_error', message);
}

function errorFromBody(status: number, body: unknown, fallbackText: string): ApiError {
  if (body && typeof body === 'object') {
    const { error, message } = body as { error?: unknown; message?: unknown };
    if (typeof error === 'string' && error.length > 0) {
      return new ApiError(
        status,
        error,
        typeof message === 'string' && message.length > 0
          ? message
          : `Request failed (${status}).`,
      );
    }
  }
  return new ApiError(
    status,
    `http_${status}`,
    fallbackText.trim().length > 0
      ? fallbackText.trim().slice(0, 300)
      : `Request failed (${status}).`,
  );
}

interface RequestOptions {
  signal?: AbortSignal;
}

async function request<T>(
  method: string,
  path: string,
  body?: unknown,
  options?: RequestOptions,
): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (MUTATING.has(method)) {
    const csrf = getCsrfToken();
    if (csrf) headers[CSRF_HEADER] = csrf;
  }

  let res: Response;
  try {
    res = await fetch(path, {
      method,
      headers,
      credentials: 'include',
      cache: 'no-store',
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: options?.signal,
    });
  } catch (err) {
    if (isAbortError(err)) throw err;
    throw networkError(err);
  }

  const text = await res.text();
  let parsed: unknown = undefined;
  if (text.length > 0) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = undefined;
    }
  }
  if (!res.ok) throw errorFromBody(res.status, parsed, text);
  return parsed as T;
}

/** Tolerate either a bare array or `{ <key>: [...] }` list responses. */
function asArray<T>(data: unknown, key: string): T[] {
  if (Array.isArray(data)) return data as T[];
  if (data && typeof data === 'object') {
    const inner = (data as Record<string, unknown>)[key];
    if (Array.isArray(inner)) return inner as T[];
  }
  throw new ApiError(0, 'bad_response', `Expected a list response for ${key}.`);
}

/** Tolerate either a bare node or `{ node: {...} }` creation responses. */
function asNode(data: unknown): NodeRecord {
  if (data && typeof data === 'object' && 'node' in data) {
    return (data as { node: NodeRecord }).node;
  }
  return data as NodeRecord;
}

const enc = encodeURIComponent;

// ---------------------------------------------------------------------------
// Health + auth
// ---------------------------------------------------------------------------

export function health(options?: RequestOptions): Promise<HealthResponse> {
  return request<HealthResponse>('GET', '/api/health', undefined, options);
}

export function register(req: RegisterRequest): Promise<RegisterResponse> {
  return request<RegisterResponse>('POST', '/api/auth/register', req);
}

/** Fetch the salts needed to derive keys. Unknown users get fake salts of the same shape. */
export function loginStart(username: string): Promise<LoginStartResponse> {
  return request<LoginStartResponse>('POST', '/api/auth/login/start', { username });
}

/**
 * Log in with the derived verifier. Throws ApiError code "totp_required" or
 * "totp_invalid" (401) when TOTP applies.
 */
export function login(req: LoginRequest): Promise<LoginResponse> {
  return request<LoginResponse>('POST', '/api/auth/login', req);
}

export async function logout(): Promise<void> {
  await request<unknown>('POST', '/api/auth/logout');
}

export function getMe(options?: RequestOptions): Promise<MeResponse> {
  return request<MeResponse>('GET', '/api/me', undefined, options);
}

export async function listSessions(): Promise<SessionInfo[]> {
  return asArray<SessionInfo>(await request<unknown>('GET', '/api/me/sessions'), 'sessions');
}

export async function deleteSession(id: string): Promise<void> {
  await request<unknown>('DELETE', `/api/me/sessions/${enc(id)}`);
}

/** Atomic password change: client re-wraps/re-encrypts everything first. */
export async function changePassword(req: ChangePasswordRequest): Promise<void> {
  await request<unknown>('POST', '/api/me/password', req);
}

export function setupTotp(): Promise<TotpSetupResponse> {
  return request<TotpSetupResponse>('POST', '/api/me/totp/setup');
}

export async function confirmTotp(code: string): Promise<void> {
  await request<unknown>('POST', '/api/me/totp/confirm', { code });
}

export async function disableTotp(verifier: string): Promise<void> {
  await request<unknown>('DELETE', '/api/me/totp', { verifier });
}

// ---------------------------------------------------------------------------
// Recovery (forgot password)
// ---------------------------------------------------------------------------

/**
 * Start recovery: fetch the stored recovery wrap + salt for a username.
 * Unknown users get fake values of the same shape (no enumeration).
 */
export async function recoveryStart(username: string): Promise<RecoveryStartResponse> {
  const data = await request<Record<string, unknown>>(
    'POST',
    '/api/auth/recovery/start',
    { username },
  );
  return {
    recoveryWrap: typeof data.recoveryWrap === 'string' ? data.recoveryWrap : null,
    recoverySalt: typeof data.recoverySalt === 'string' ? data.recoverySalt : null,
  };
}

/**
 * Prove possession of the recovery key with its derived verifier. On
 * success the server returns the account's nodes (ciphertext) so the
 * client can decrypt and rewrap them under a new password, plus a
 * short-lived reset token when it issues one.
 */
export async function recoveryVerify(
  username: string,
  recoveryVerifier: string,
): Promise<RecoveryVerifyResponse> {
  const data = await request<unknown>('POST', '/api/auth/recovery/verify', {
    username,
    recoveryVerifier,
  });
  const nodes = asArray<NodeRecord>(data, 'nodes');
  let recoveryToken: string | undefined;
  if (data && typeof data === 'object') {
    const record = data as Record<string, unknown>;
    for (const key of ['recoveryToken', 'resetToken', 'token']) {
      if (typeof record[key] === 'string' && record[key]) {
        recoveryToken = record[key] as string;
        break;
      }
    }
  }
  return { nodes, ...(recoveryToken ? { recoveryToken } : {}) };
}

/**
 * Finish recovery: install new salts/verifier, the rewrapped node set,
 * and a rotated recovery bundle; the server creates a session (cookies),
 * revokes other sessions, and clears TOTP. The new bundle is sent under
 * both `newRecovery*` and unprefixed names; when a reset token proves
 * possession, `recoveryVerifier` carries the *new* verifier, otherwise
 * it re-presents the old verifier as proof and the new one rides in
 * `newRecoveryVerifier`.
 */
export async function recoveryReset(
  req: RecoveryResetRequest,
): Promise<RecoveryResetResponse> {
  const hasToken = Boolean(req.recoveryToken);
  const data = await request<unknown>('POST', '/api/auth/recovery/reset', {
    username: req.username,
    recoveryVerifier: hasToken ? req.newRecoveryVerifier : req.recoveryVerifier,
    ...(hasToken
      ? { recoveryToken: req.recoveryToken, token: req.recoveryToken }
      : {}),
    newAuthSalt: req.newAuthSalt,
    newMasterSalt: req.newMasterSalt,
    newVerifier: req.newVerifier,
    rewrapped: req.rewrapped,
    newRecoveryWrap: req.newRecoveryWrap,
    newRecoverySalt: req.newRecoverySalt,
    newRecoveryVerifier: req.newRecoveryVerifier,
    recoveryWrap: req.newRecoveryWrap,
    recoverySalt: req.newRecoverySalt,
  });
  if (data && typeof data === 'object' && 'user' in data) {
    return data as RecoveryResetResponse;
  }
  // Bare user object, or an empty body with only session cookies: the
  // caller can fall back to GET /api/me.
  return { user: data as RecoveryResetResponse['user'] };
}

// ---------------------------------------------------------------------------
// Nodes
// ---------------------------------------------------------------------------

export async function listNodes(options?: RequestOptions): Promise<NodeRecord[]> {
  return asArray<NodeRecord>(
    await request<unknown>('GET', '/api/nodes', undefined, options),
    'nodes',
  );
}

export async function createFolder(req: CreateFolderRequest): Promise<NodeRecord> {
  return asNode(await request<unknown>('POST', '/api/nodes/folder', req));
}

export async function updateNodeMeta(
  id: string,
  req: UpdateNodeMetaRequest,
): Promise<void> {
  await request<unknown>('PUT', `/api/nodes/${enc(id)}/meta`, req);
}

/** Delete a node, its chunks, and its shares. Folders: delete descendants first. */
export async function deleteNode(id: string): Promise<void> {
  await request<unknown>('DELETE', `/api/nodes/${enc(id)}`);
}

// ---------------------------------------------------------------------------
// Upload (resumable)
// ---------------------------------------------------------------------------

/** Start or resume an upload; idempotent per nodeId. `received` lists held chunks. */
export function createUpload(req: CreateUploadRequest): Promise<CreateUploadResponse> {
  return request<CreateUploadResponse>('POST', '/api/uploads', req);
}

export const startUpload = createUpload;

export interface UploadChunkOptions {
  onProgress?: ProgressCallback;
  signal?: AbortSignal;
}

/**
 * Upload one ciphertext chunk (IV || ct, at most 4 MiB + 64 KiB) with
 * progress via XMLHttpRequest. Accepts a progress callback directly or an
 * options object.
 */
export function uploadChunk(
  uploadId: string,
  index: number,
  data: ArrayBuffer | Uint8Array | Blob,
  onProgressOrOptions?: ProgressCallback | UploadChunkOptions,
): Promise<UploadChunkResponse> {
  const options: UploadChunkOptions =
    typeof onProgressOrOptions === 'function'
      ? { onProgress: onProgressOrOptions }
      : (onProgressOrOptions ?? {});

  return new Promise<UploadChunkResponse>((resolve, reject) => {
    if (options.signal?.aborted) {
      reject(new DOMException('The operation was aborted.', 'AbortError'));
      return;
    }

    const xhr = new XMLHttpRequest();
    xhr.open('PUT', `/api/uploads/${enc(uploadId)}/chunks/${index}`);
    xhr.withCredentials = true;
    xhr.setRequestHeader('Content-Type', 'application/octet-stream');
    xhr.setRequestHeader('Accept', 'application/json');
    const csrf = getCsrfToken();
    if (csrf) xhr.setRequestHeader(CSRF_HEADER, csrf);

    const onAbort = () => xhr.abort();
    options.signal?.addEventListener('abort', onAbort, { once: true });
    const cleanup = () => options.signal?.removeEventListener('abort', onAbort);

    if (options.onProgress) {
      const report = options.onProgress;
      xhr.upload.onprogress = (event) => {
        report({
          loaded: event.loaded,
          total: event.lengthComputable ? event.total : 0,
          percent:
            event.lengthComputable && event.total > 0
              ? Math.min(100, (event.loaded / event.total) * 100)
              : null,
        });
      };
    }

    xhr.onload = () => {
      cleanup();
      const text = xhr.responseText ?? '';
      let parsed: unknown = undefined;
      if (text.length > 0) {
        try {
          parsed = JSON.parse(text);
        } catch {
          parsed = undefined;
        }
      }
      if (xhr.status >= 200 && xhr.status < 300) {
        const received =
          parsed &&
          typeof parsed === 'object' &&
          Array.isArray((parsed as { received?: unknown }).received)
            ? ((parsed as { received: number[] }).received as number[])
            : [];
        resolve({ received });
      } else {
        reject(errorFromBody(xhr.status, parsed, text));
      }
    };
    xhr.onerror = () => {
      cleanup();
      reject(new ApiError(0, 'network_error', 'Network request failed during upload.'));
    };
    xhr.ontimeout = () => {
      cleanup();
      reject(new ApiError(0, 'network_error', 'Upload timed out.'));
    };
    xhr.onabort = () => {
      cleanup();
      reject(new DOMException('The operation was aborted.', 'AbortError'));
    };

    // Uint8Array views must send exactly their byte range, not the backing buffer.
    const body: XMLHttpRequestBodyInit =
      data instanceof Uint8Array
        ? (data.buffer.slice(
            data.byteOffset,
            data.byteOffset + data.byteLength,
          ) as ArrayBuffer)
        : data;
    xhr.send(body);
  });
}

/** Finish an upload: creates the node (quota-checked server-side). */
export async function completeUpload(
  uploadId: string,
  req: CompleteUploadRequest,
): Promise<NodeRecord> {
  return asNode(await request<unknown>('POST', `/api/uploads/${enc(uploadId)}/complete`, req));
}

/** Abort an upload and free its chunks. */
export async function abortUpload(uploadId: string): Promise<void> {
  await request<unknown>('DELETE', `/api/uploads/${enc(uploadId)}`);
}

export const deleteUpload = abortUpload;

// ---------------------------------------------------------------------------
// Download
// ---------------------------------------------------------------------------

async function downloadBytes(
  path: string,
  onProgress?: ProgressCallback,
  signal?: AbortSignal,
): Promise<ArrayBuffer> {
  let res: Response;
  try {
    res = await fetch(path, {
      method: 'GET',
      credentials: 'include',
      cache: 'no-store',
      signal,
    });
  } catch (err) {
    if (isAbortError(err)) throw err;
    throw networkError(err);
  }

  if (!res.ok) {
    const text = await res.text();
    let parsed: unknown = undefined;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = undefined;
    }
    throw errorFromBody(res.status, parsed, text);
  }

  if (!onProgress || !res.body) {
    const buffer = await res.arrayBuffer();
    onProgress?.({ loaded: buffer.byteLength, total: buffer.byteLength, percent: 100 });
    return buffer;
  }

  const totalHeader = res.headers.get('content-length');
  const total = totalHeader ? Number.parseInt(totalHeader, 10) || 0 : 0;
  const reader = res.body.getReader();
  const parts: Uint8Array[] = [];
  let loaded = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      parts.push(value);
      loaded += value.byteLength;
      onProgress({
        loaded,
        total,
        percent: total > 0 ? Math.min(100, (loaded / total) * 100) : null,
      });
    }
  }
  const out = new Uint8Array(loaded);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out.buffer;
}

export interface DownloadOptions {
  onProgress?: ProgressCallback;
  signal?: AbortSignal;
}

/** Download one ciphertext chunk (IV || ct) of an owned node. */
export function downloadChunk(
  nodeId: string,
  index: number,
  options?: DownloadOptions,
): Promise<ArrayBuffer> {
  return downloadBytes(
    `/api/nodes/${enc(nodeId)}/chunks/${index}`,
    options?.onProgress,
    options?.signal,
  );
}

// ---------------------------------------------------------------------------
// Shares
// ---------------------------------------------------------------------------

export async function createShare(req: CreateShareRequest): Promise<CreateShareResponse> {
  const data = await request<{ shareId?: string; id?: string }>(
    'POST',
    '/api/shares',
    req,
  );
  const shareId = data.shareId ?? data.id;
  if (!shareId) {
    throw new ApiError(0, 'bad_response', 'Share creation returned no shareId.');
  }
  return { shareId };
}

export async function listShares(): Promise<ShareRecord[]> {
  const raw = asArray<Record<string, unknown>>(
    await request<unknown>('GET', '/api/shares'),
    'shares',
  );
  return raw.map((share) => {
    const id = String(share.id ?? share.shareId ?? '');
    return {
      id,
      shareId: String(share.shareId ?? share.id ?? ''),
      nodeId: String(share.nodeId ?? ''),
      createdAt: String(share.createdAt ?? ''),
      expiresAt: (share.expiresAt as string | null | undefined) ?? null,
      passwordProtected:
        typeof share.passwordProtected === 'boolean'
          ? share.passwordProtected
          : Boolean(share.passwordWrap),
    };
  });
}

export async function deleteShare(id: string): Promise<void> {
  await request<unknown>('DELETE', `/api/shares/${enc(id)}`);
}

/** Public share info. Expired and missing shares both 404 with the same error. */
export function getPublicShare(id: string): Promise<PublicShareResponse> {
  return request<PublicShareResponse>('GET', `/api/public/shares/${enc(id)}`);
}

/** Download one ciphertext chunk through a public share. */
export function downloadPublicShareChunk(
  shareId: string,
  index: number,
  options?: DownloadOptions,
): Promise<ArrayBuffer> {
  return downloadBytes(
    `/api/public/shares/${enc(shareId)}/chunks/${index}`,
    options?.onProgress,
    options?.signal,
  );
}

// ---------------------------------------------------------------------------
// Misc
// ---------------------------------------------------------------------------

export async function listAudit(): Promise<AuditEntry[]> {
  return asArray<AuditEntry>(await request<unknown>('GET', '/api/audit'), 'audit');
}

export const getAudit = listAudit;

/** All endpoints as one object, for callers that prefer `api.listNodes()` style. */
export const api = {
  health,
  register,
  loginStart,
  login,
  logout,
  getMe,
  listSessions,
  deleteSession,
  changePassword,
  recoveryStart,
  recoveryVerify,
  recoveryReset,
  setupTotp,
  confirmTotp,
  disableTotp,
  listNodes,
  createFolder,
  updateNodeMeta,
  deleteNode,
  createUpload,
  startUpload,
  uploadChunk,
  completeUpload,
  abortUpload,
  deleteUpload,
  downloadChunk,
  createShare,
  listShares,
  deleteShare,
  getPublicShare,
  downloadPublicShareChunk,
  listAudit,
  getAudit,
};
