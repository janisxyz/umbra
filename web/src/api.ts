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
 * - MITM/downgrade hardening: crypto parameters are pinned client-side
 *   (crypto.ts). Every JSON response is screened for server-supplied KDF
 *   parameters that disagree with the pinned constants, salts/wraps/IVs
 *   are shape-validated before use, and node listings are checked
 *   against per-account localStorage watermarks so a rolled-back server
 *   state is refused instead of silently accepted (see below).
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
  TotpDisableRequest,
  TotpSetupRequest,
  TotpSetupResponse,
  UpdateNodeMetaRequest,
  UploadChunkResponse,
} from './types';
import {
  CryptoError,
  IV_BYTES,
  SHARE_PASSWORD_WRAP_BYTES,
  WRAPPED_KEY_BYTES,
  assertCanonicalBase64,
  assertPinnedCryptoParams,
  deriveVerifier,
  validateSalt,
  validateSaltPair,
} from './crypto';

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
  // Downgrade tripwire: the protocol never sends crypto parameters, so a
  // response carrying weaker ones (iterations/hash/key length/…) is a
  // MITM or broken server. Refuse loudly rather than ignore it.
  try {
    assertPinnedCryptoParams(parsed);
  } catch (err) {
    if (err instanceof CryptoError) {
      throw new ApiError(0, 'crypto_param_mismatch', err.message);
    }
    throw err;
  }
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

/** Wrap a crypto shape-validation failure as an ApiError for callers. */
function badResponse(err: unknown): ApiError {
  return new ApiError(
    0,
    'bad_response',
    err instanceof Error ? err.message : 'Malformed server response.',
  );
}

const NODE_ID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Shape-validate one server node record before any of it reaches crypto:
 * UUID id, canonical 12-byte meta IV, canonical metadata ciphertext,
 * wrapped key either null or exactly one AES-KW wrap, sane cipherBytes
 * and a parseable updatedAt. Anything else is a broken/hostile server.
 */
function validateNodeRecord(record: NodeRecord): NodeRecord {
  try {
    if (!record || typeof record !== 'object') throw new CryptoError('Invalid node record.');
    if (typeof record.id !== 'string' || !NODE_ID_RE.test(record.id)) {
      throw new CryptoError('Invalid node id in server response.');
    }
    if (record.kind !== 'file' && record.kind !== 'folder') {
      throw new CryptoError('Invalid node kind in server response.');
    }
    assertCanonicalBase64(record.metaIv, IV_BYTES, 'node metadata IV');
    assertCanonicalBase64(record.metaCt, 16, 'node metadata ciphertext', false);
    if (record.wrappedKey !== null) {
      assertCanonicalBase64(record.wrappedKey, WRAPPED_KEY_BYTES, 'wrapped file key');
    }
    if (!Number.isSafeInteger(record.cipherBytes) || record.cipherBytes < 0) {
      throw new CryptoError('Invalid cipherBytes in server response.');
    }
    if (
      typeof record.updatedAt !== 'string' ||
      Number.isNaN(Date.parse(record.updatedAt))
    ) {
      throw new CryptoError('Invalid updatedAt in server response.');
    }
  } catch (err) {
    throw badResponse(err);
  }
  return record;
}

// ---------------------------------------------------------------------------
// Rollback watermarks
//
// GCM/AAD stop a server forging or transplanting ciphertext, but not
// replaying an older, valid state (DB rollback / MITM replay). As a
// client-side monotonic check we remember, per account, the newest
// updatedAt seen for each node id in localStorage, plus a tombstone
// timestamp when this client deletes a node. A listing in which a known
// node reappears with an older updatedAt (or a deleted node reappears at
// all) is refused with code "rollback_detected" instead of silently
// presenting rolled-back data.
//
// Limits, honestly: localStorage is attacker-clearable (clearing site
// data, a fresh browser, or private mode resets the check), updatedAt is
// server-asserted plaintext (a malicious server can lie it forward while
// rolling ciphertext back — this catches honest-server restores and
// naive replay, not a fully malicious server), and a deliberate server
// restore will trip it until site data is cleared. There is no
// server-signed version counter in the protocol; that would be the real
// fix and needs a server change.
// ---------------------------------------------------------------------------

const WATERMARK_PREFIX = 'umbra.nodeWatermarks.v1.';
const WATERMARK_MAX_ENTRIES = 20_000;

/** Account whose nodes listNodes() is serving; set by auth calls below. */
let currentAccount: string | null = null;

/**
 * Whether the current account has TOTP enabled, as last reported by the
 * server (`totpEnabled` on the user object from getMe/login/register).
 * Null when unknown: step-up flows then try without a code first and
 * prompt only if the server answers `totp_required`.
 */
let currentTotpEnabled: boolean | null = null;

function noteAccount(user: unknown): void {
  if (
    user &&
    typeof user === 'object' &&
    typeof (user as { username?: unknown }).username === 'string'
  ) {
    currentAccount = (user as { username: string }).username;
    const totpEnabled = (user as { totpEnabled?: unknown }).totpEnabled;
    if (typeof totpEnabled === 'boolean') currentTotpEnabled = totpEnabled;
  }
}

function readWatermarks(account: string): Record<string, number> {
  try {
    const raw = window.localStorage.getItem(WATERMARK_PREFIX + encodeURIComponent(account));
    if (!raw) return {};
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    const out: Record<string, number> = {};
    for (const [id, ms] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof ms === 'number' && Number.isFinite(ms)) out[id] = ms;
    }
    return out;
  } catch {
    return {};
  }
}

function writeWatermarks(account: string, marks: Record<string, number>): void {
  try {
    const entries = Object.entries(marks);
    // Bound growth; dropping the oldest tombstones only weakens the
    // check for long-deleted nodes, never creates a false refusal.
    const kept =
      entries.length > WATERMARK_MAX_ENTRIES
        ? entries.sort((a, b) => b[1] - a[1]).slice(0, WATERMARK_MAX_ENTRIES)
        : entries;
    window.localStorage.setItem(
      WATERMARK_PREFIX + encodeURIComponent(account),
      JSON.stringify(Object.fromEntries(kept)),
    );
  } catch {
    // Storage unavailable/full: the check degrades to this session only.
  }
}

/**
 * Refuse a node listing that regresses below the watermarks for
 * `account`, otherwise advance the watermarks. No-ops when the account
 * is unknown or localStorage is unavailable (e.g. tests).
 */
function checkNodeWatermarks(account: string | null, records: NodeRecord[]): void {
  if (!account || typeof window === 'undefined') return;
  const marks = readWatermarks(account);
  for (const record of records) {
    const seen = marks[record.id];
    const updatedMs = Date.parse(record.updatedAt);
    if (seen !== undefined && updatedMs < seen) {
      throw new ApiError(
        0,
        'rollback_detected',
        'The server returned an older version of a file than this browser ' +
          'has already seen. This can mean the server was restored from a ' +
          'backup, or its data was rolled back. Refusing to show possibly ' +
          'rolled-back files; if the restore was intentional, clear this ' +
          "site's browser data to reset the check.",
      );
    }
  }
  let changed = false;
  for (const record of records) {
    const updatedMs = Date.parse(record.updatedAt);
    if (marks[record.id] === undefined || updatedMs > marks[record.id]) {
      marks[record.id] = updatedMs;
      changed = true;
    }
  }
  if (changed) writeWatermarks(account, marks);
}

/** Tombstone a node this client deleted, so its reappearance is refused. */
function tombstoneNode(id: string): void {
  if (!currentAccount || typeof window === 'undefined') return;
  const marks = readWatermarks(currentAccount);
  marks[id] = Math.max(marks[id] ?? 0, Date.now());
  writeWatermarks(currentAccount, marks);
}

// ---------------------------------------------------------------------------
// Health + auth
// ---------------------------------------------------------------------------

export function health(options?: RequestOptions): Promise<HealthResponse> {
  return request<HealthResponse>('GET', '/api/health', undefined, options);
}

export async function register(req: RegisterRequest): Promise<RegisterResponse> {
  const data = await request<RegisterResponse>('POST', '/api/auth/register', req);
  noteAccount(data?.user);
  return data;
}

/** Fetch the salts needed to derive keys. Unknown users get fake salts of the same shape. */
export async function loginStart(username: string): Promise<LoginStartResponse> {
  const data = await request<Record<string, unknown>>(
    'POST',
    '/api/auth/login/start',
    { username },
  );
  try {
    // Exact-length canonical salts, auth != master, before any derivation.
    // Extra fields (e.g. smuggled KDF params) are dropped, and mismatched
    // params were already refused by the request() tripwire.
    return validateSaltPair(data?.authSalt, data?.masterSalt);
  } catch (err) {
    throw badResponse(err);
  }
}

/**
 * Log in with the derived verifier. Throws ApiError code "totp_required" or
 * "totp_invalid" (401) when TOTP applies.
 */
export async function login(req: LoginRequest): Promise<LoginResponse> {
  const data = await request<LoginResponse>('POST', '/api/auth/login', req);
  noteAccount(data?.user);
  if (!currentAccount) currentAccount = req.username;
  if (!data?.user) currentTotpEnabled = null;
  return data;
}

export async function logout(): Promise<void> {
  await request<unknown>('POST', '/api/auth/logout');
  currentAccount = null;
  currentTotpEnabled = null;
}

export async function getMe(options?: RequestOptions): Promise<MeResponse> {
  const data = await request<MeResponse>('GET', '/api/me', undefined, options);
  noteAccount(data);
  return data;
}

export async function listSessions(): Promise<SessionInfo[]> {
  return asArray<SessionInfo>(await request<unknown>('GET', '/api/me/sessions'), 'sessions');
}

export async function deleteSession(id: string): Promise<void> {
  await request<unknown>('DELETE', `/api/me/sessions/${enc(id)}`);
}

// ---------------------------------------------------------------------------
// Step-up proof for sensitive account changes
//
// The hardened server requires fresh proof beyond the session cookie:
//   - TOTP setup:   POST   /api/me/totp/setup  { verifier }
//   - TOTP disable: DELETE /api/me/totp        { verifier, totp }
//   - Password change with TOTP on: a current code in `totp`
//     (401 totp_required / totp_invalid without a valid one; the server
//     changes nothing on those answers, so retrying with a code is safe).
// Callers may pass the proof explicitly. When they omit it, the API asks
// the registered UI handler (App.tsx mounts the modal) for the password
// or code and derives the verifier from the password exactly like
// password change derives `currentVerifier`: loginStart salts +
// deriveVerifier. The password itself never leaves the browser. A wrong
// password/code re-prompts with the error shown, up to
// MAX_STEP_UP_ATTEMPTS prompts; cancelling throws ApiError code
// "cancelled" and nothing is changed. These endpoints rotate the
// session: the fresh session/CSRF cookies ride the response and the
// browser stores them automatically (the CSRF header is re-read from
// the cookie on every request, so the next mutation uses the new one).
// ---------------------------------------------------------------------------

/** One step-up confirmation the UI must collect from the user. */
export interface StepUpPrompt {
  kind: 'password' | 'totp';
  title: string;
  message: string;
  confirmLabel: string;
  /** Why the previous attempt was rejected; shown in the prompt. */
  error?: string;
}

/** Resolves with the entered password/code, or null when cancelled. */
export type StepUpPromptHandler = (prompt: StepUpPrompt) => Promise<string | null>;

let stepUpPromptHandler: StepUpPromptHandler | null = null;

/** Register (or clear, with null) the UI that collects step-up proof. */
export function setStepUpPromptHandler(handler: StepUpPromptHandler | null): void {
  stepUpPromptHandler = handler;
}

const MAX_STEP_UP_ATTEMPTS = 3;

async function promptStepUp(prompt: StepUpPrompt): Promise<string> {
  if (!stepUpPromptHandler) {
    throw new ApiError(
      0,
      'step_up_unavailable',
      'This action needs extra confirmation, but no confirmation prompt is ' +
        'available. Reload the page and try again.',
    );
  }
  const value = await stepUpPromptHandler(prompt);
  if (value === null) {
    throw new ApiError(0, 'cancelled', 'Cancelled — nothing was changed.');
  }
  return value;
}

function isTotpError(err: unknown): err is ApiError {
  return (
    err instanceof ApiError &&
    (err.code === 'totp_required' || err.code === 'totp_invalid')
  );
}

const TOTP_CODE_REJECTED =
  'That code was not accepted. Check the time on your device and enter the next code.';

/**
 * Atomic password change: client re-wraps/re-encrypts everything first.
 * When TOTP is enabled the server also requires a current code: pass it
 * as `req.totp`, or omit it and the user is prompted (up front when
 * getMe/login reported TOTP on; after a `totp_required` answer when the
 * state was unknown or stale). A rejected code re-prompts instead of
 * failing the whole change.
 */
export async function changePassword(req: ChangePasswordRequest): Promise<void> {
  let totp = req.totp;
  let prompts = 0;
  let promptError: string | undefined;
  for (;;) {
    if (!totp && currentTotpEnabled === true) {
      prompts += 1;
      totp = await promptStepUp({
        kind: 'totp',
        title: 'Enter your two-factor code',
        message:
          'Two-factor authentication is on for this account, so changing ' +
          'your password also requires a current code from your ' +
          'authenticator app.',
        confirmLabel: 'Change password',
        ...(promptError ? { error: promptError } : {}),
      });
    }
    try {
      await request<unknown>(
        'POST',
        '/api/me/password',
        totp ? { ...req, totp } : req,
      );
      return;
    } catch (err) {
      if (!isTotpError(err) || prompts >= MAX_STEP_UP_ATTEMPTS) throw err;
      // The server rejected the change, so nothing was applied; collect
      // a (fresh) code and retry the same payload.
      currentTotpEnabled = true;
      promptError =
        err.code === 'totp_invalid'
          ? TOTP_CODE_REJECTED
          : 'Two-factor authentication is on for this account. Enter a ' +
            'current code from your authenticator app to continue.';
      totp = undefined;
    }
  }
}

/**
 * Start TOTP setup. The server requires step-up proof of the current
 * password as `{ verifier }`: pass the current auth verifier explicitly,
 * or omit it and the user is prompted for their password, from which the
 * verifier is derived (loginStart salts + deriveVerifier, the same
 * derivation password change uses for `currentVerifier`). A wrong
 * password re-prompts; cancelling throws code "cancelled".
 */
export async function setupTotp(verifier?: string): Promise<TotpSetupResponse> {
  if (verifier) {
    const body: TotpSetupRequest = { verifier };
    return request<TotpSetupResponse>('POST', '/api/me/totp/setup', body);
  }
  if (!currentAccount) {
    throw new ApiError(
      0,
      'step_up_unavailable',
      'Your session is not fully loaded. Sign in again, then set up ' +
        'two-factor authentication.',
    );
  }
  const username = currentAccount;
  let authSalt: string | null = null;
  let promptError: string | undefined;
  for (let attempt = 1; attempt <= MAX_STEP_UP_ATTEMPTS; attempt += 1) {
    const password = await promptStepUp({
      kind: 'password',
      title: 'Confirm your password',
      message:
        'Enter your password to set up two-factor authentication. Your ' +
        'password never leaves this browser — only a derived verifier ' +
        'is sent to prove it is you.',
      confirmLabel: 'Continue',
      ...(promptError ? { error: promptError } : {}),
    });
    if (authSalt === null) {
      authSalt = (await loginStart(username)).authSalt;
    }
    const derived = await deriveVerifier(password, authSalt);
    try {
      const body: TotpSetupRequest = { verifier: derived };
      return await request<TotpSetupResponse>('POST', '/api/me/totp/setup', body);
    } catch (err) {
      if (!(err instanceof ApiError) || err.status !== 401) throw err;
      if (attempt === MAX_STEP_UP_ATTEMPTS) {
        throw new ApiError(
          err.status,
          err.code,
          'That password is incorrect. Two-factor setup was not started.',
        );
      }
      promptError = 'That password is incorrect. Try again.';
    }
  }
  // Unreachable: the loop returns or throws on its last attempt.
  throw new ApiError(0, 'step_up_unavailable', 'Two-factor setup did not start.');
}

export async function confirmTotp(code: string): Promise<void> {
  await request<unknown>('POST', '/api/me/totp/confirm', { code });
  currentTotpEnabled = true;
}

/**
 * Disable TOTP. The server requires proof of both factors,
 * `{ verifier, totp }`: pass the current auth verifier and a current
 * code explicitly, or omit the code and the user is prompted for it. A
 * rejected code re-prompts; a wrong verifier fails as an incorrect
 * password. Cancelling throws code "cancelled" and TOTP stays on.
 */
export async function disableTotp(verifier: string, totp?: string): Promise<void> {
  if (totp) {
    const body: TotpDisableRequest = { verifier, totp };
    await request<unknown>('DELETE', '/api/me/totp', body);
    currentTotpEnabled = false;
    return;
  }
  let promptError: string | undefined;
  for (let attempt = 1; attempt <= MAX_STEP_UP_ATTEMPTS; attempt += 1) {
    const code = await promptStepUp({
      kind: 'totp',
      title: 'Enter your two-factor code',
      message:
        'Turning off two-factor authentication also requires a current ' +
        'code from your authenticator app.',
      confirmLabel: 'Turn off',
      ...(promptError ? { error: promptError } : {}),
    });
    try {
      const body: TotpDisableRequest = { verifier, totp: code };
      await request<unknown>('DELETE', '/api/me/totp', body);
      currentTotpEnabled = false;
      return;
    } catch (err) {
      if (isTotpError(err)) {
        if (attempt === MAX_STEP_UP_ATTEMPTS) {
          throw new ApiError(
            err.status,
            err.code,
            `${TOTP_CODE_REJECTED} Two-factor authentication is still on.`,
          );
        }
        promptError = TOTP_CODE_REJECTED;
        continue;
      }
      if (err instanceof ApiError && err.status === 401) {
        throw new ApiError(err.status, err.code, 'That password is incorrect.');
      }
      throw err;
    }
  }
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
  const recoveryWrap =
    typeof data.recoveryWrap === 'string' ? data.recoveryWrap : null;
  const recoverySalt =
    typeof data.recoverySalt === 'string' ? data.recoverySalt : null;
  try {
    // Wrap and salt arrive together (real or fake, same shape) or not at
    // all; validate exact shapes before either reaches crypto.
    if ((recoveryWrap === null) !== (recoverySalt === null)) {
      throw new CryptoError('Recovery response is missing its wrap or salt.');
    }
    if (recoveryWrap !== null) {
      assertCanonicalBase64(recoveryWrap, WRAPPED_KEY_BYTES, 'recovery wrap');
    }
    if (recoverySalt !== null) validateSalt(recoverySalt, 'recoverySalt');
  } catch (err) {
    throw badResponse(err);
  }
  return { recoveryWrap, recoverySalt };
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
  const nodes = asArray<NodeRecord>(data, 'nodes').map(validateNodeRecord);
  checkNodeWatermarks(username, nodes);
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
    noteAccount((data as RecoveryResetResponse).user);
    if (!currentAccount) currentAccount = req.username;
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
  const records = asArray<NodeRecord>(
    await request<unknown>('GET', '/api/nodes', undefined, options),
    'nodes',
  ).map(validateNodeRecord);
  checkNodeWatermarks(currentAccount, records);
  return records;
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
  tombstoneNode(id);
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
        try {
          assertPinnedCryptoParams(parsed);
        } catch (err) {
          reject(
            err instanceof CryptoError
              ? new ApiError(0, 'crypto_param_mismatch', err.message)
              : err,
          );
          return;
        }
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
export async function getPublicShare(id: string): Promise<PublicShareResponse> {
  const data = await request<PublicShareResponse>(
    'GET',
    `/api/public/shares/${enc(id)}`,
  );
  try {
    assertCanonicalBase64(data?.shareMetaIv, IV_BYTES, 'share metadata IV');
    assertCanonicalBase64(data?.shareMetaCt, 16, 'share metadata ciphertext', false);
    if (data.passwordWrap !== null && data.passwordWrap !== undefined) {
      // Exact pinned salt||iv||ct||tag shape; lengths are never server-steered.
      assertCanonicalBase64(
        data.passwordWrap,
        SHARE_PASSWORD_WRAP_BYTES,
        'share password wrap',
      );
    }
    if (!Number.isSafeInteger(data.chunkCount) || data.chunkCount < 0) {
      throw new CryptoError('Invalid chunkCount in share response.');
    }
    if (!Number.isSafeInteger(data.cipherBytes) || data.cipherBytes < 0) {
      throw new CryptoError('Invalid cipherBytes in share response.');
    }
  } catch (err) {
    throw badResponse(err);
  }
  return data;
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
  setStepUpPromptHandler,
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
