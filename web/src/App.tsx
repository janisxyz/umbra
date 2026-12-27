import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
} from 'react';
import { api, ApiError, setStepUpPromptHandler, type StepUpPrompt } from './api';
import {
  PLAIN_CHUNK_SIZE,
  assertChunkLengths,
  chunkCountForSize,
  cipherBytesForSize,
  createFileKey,
  decryptChunk,
  decryptMetadata,
  encryptChunk,
  encryptMetadata,
  unwrapFileKey,
  uuid,
  validateChunkManifest,
  wrapFileKey,
} from './crypto';
import type { NodeMetadata, NodeRecord, User } from './types';
import { AppContext, type ToastKind, type UploadEntry } from './lib/context';
import { downloadBlob, errorMessage, formatBytes, isAbortError, sleep } from './lib/format';
import {
  loadPendingUploads,
  removePendingUpload,
  savePendingUpload,
  type PendingUpload,
} from './lib/localStore';
import { childrenOf, nodeName, uniqueName, type DecryptedNode } from './lib/nodes';
import { useTheme } from './lib/theme';
import type { Transfer } from './lib/transfers';
import { AuditPage } from './components/AuditPage';
import { AuthScreen, type AuthMode } from './components/AuthScreen';
import { FileBrowser } from './components/FileBrowser';
import { PublicSharePage } from './components/PublicSharePage';
import { SettingsPage } from './components/SettingsPage';
import { SharesPage } from './components/SharesPage';
import { TransferPanel } from './components/TransferPanel';
import { Banner, LoadingCenter, Modal, PasswordField } from './components/ui';
import {
  IconActivity,
  IconCheck,
  IconFolder,
  IconInfo,
  IconLogout,
  IconSettings,
  IconShare,
  IconAlert,
  LogoMark,
} from './components/Icons';

// ------------------------------------------------------------------- routing

type Route =
  | { name: 'files' }
  | { name: 'shares' }
  | { name: 'activity' }
  | { name: 'settings' }
  | { name: 'public-share'; shareId: string; payload: string | null };

function parseRoute(hash: string): Route {
  const path = hash.replace(/^#/, '');
  if (path.startsWith('/s/')) {
    const rest = path.slice(3);
    const dot = rest.indexOf('.');
    if (dot === -1) return { name: 'public-share', shareId: rest, payload: null };
    return {
      name: 'public-share',
      shareId: rest.slice(0, dot),
      payload: rest.slice(dot + 1) || null,
    };
  }
  if (path === '/shares') return { name: 'shares' };
  if (path === '/activity') return { name: 'activity' };
  if (path === '/settings') return { name: 'settings' };
  return { name: 'files' };
}

function navigate(route: 'files' | 'shares' | 'activity' | 'settings') {
  window.location.hash = route === 'files' ? '#/' : `#/${route}`;
}

// --------------------------------------------------------------------- toasts

interface Toast {
  id: number;
  kind: ToastKind;
  message: string;
}

// ------------------------------------------------------------------ transfers

interface UploadJobData {
  file: File;
  nodeId: string;
  meta: NodeMetadata;
  metaIv: string;
  metaCt: string;
  wrappedKey: string;
  fileKey: CryptoKey;
}

interface Job {
  kind: 'upload' | 'download';
  nodeId: string;
  controller: AbortController | null;
  run: (job: Job) => Promise<void>;
}

const MAX_PARALLEL_TRANSFERS = 2;
const CHUNK_ATTEMPTS = 3;

function isRetryable(err: unknown): boolean {
  if (isAbortError(err)) return false;
  if (err instanceof ApiError) {
    return err.status === 0 || err.status === 429 || err.status >= 500;
  }
  return true;
}

// ------------------------------------------------------- step-up prompts
//
// Sensitive account changes (TOTP setup/disable, password change with
// TOTP on) need fresh proof beyond the session cookie. api.ts asks the
// registered handler for the password or TOTP code; this host renders
// that request as a modal in the app's design and resolves with the
// entered value, or null when the user cancels. Prompts queue, so a
// re-prompt after a rejected password/code simply replaces the modal
// with the error shown.

interface PendingStepUpPrompt {
  id: number;
  prompt: StepUpPrompt;
  resolve: (value: string | null) => void;
}

function StepUpPromptModal({
  prompt,
  onSettle,
}: {
  prompt: StepUpPrompt;
  onSettle: (value: string | null) => void;
}) {
  const [value, setValue] = useState('');
  const [fieldError, setFieldError] = useState<string | null>(null);
  const error = fieldError ?? prompt.error ?? null;

  function submit(e: FormEvent) {
    e.preventDefault();
    if (prompt.kind === 'password') {
      if (!value) {
        setFieldError('Enter your password to continue.');
        return;
      }
      onSettle(value);
      return;
    }
    const code = value.replace(/\s/g, '');
    if (!/^\d{6}$/.test(code)) {
      setFieldError('Enter the 6-digit code from your authenticator app.');
      return;
    }
    onSettle(code);
  }

  return (
    <Modal
      title={prompt.title}
      onClose={() => onSettle(null)}
      footer={
        <>
          <button type="button" className="btn" onClick={() => onSettle(null)}>
            Cancel
          </button>
          <button type="submit" form="step-up-form" className="btn btn-primary">
            {prompt.confirmLabel}
          </button>
        </>
      }
    >
      <form id="step-up-form" onSubmit={submit} className="stack">
        <p className="muted" style={{ margin: 0, fontSize: 14.5 }}>
          {prompt.message}
        </p>
        {prompt.kind === 'password' ? (
          <PasswordField
            id="step-up-password"
            label="Password"
            value={value}
            onChange={(next) => {
              setValue(next);
              setFieldError(null);
            }}
            autoComplete="current-password"
            error={error ?? undefined}
            autoFocus
          />
        ) : (
          <div className="field">
            <label className="label" htmlFor="step-up-totp-code">
              Code from your app
            </label>
            <input
              id="step-up-totp-code"
              className={`input mono${error ? ' invalid' : ''}`}
              style={{ fontSize: 19, letterSpacing: '0.35em', textAlign: 'center' }}
              value={value}
              onChange={(e) => {
                setValue(e.target.value.replace(/[^\d]/g, '').slice(0, 6));
                setFieldError(null);
              }}
              inputMode="numeric"
              autoComplete="one-time-code"
              placeholder="000000"
              aria-invalid={error ? true : undefined}
              autoFocus
            />
            {error && <span className="field-error">{error}</span>}
          </div>
        )}
      </form>
    </Modal>
  );
}

function StepUpPromptHost() {
  const [current, setCurrent] = useState<PendingStepUpPrompt | null>(null);
  const currentRef = useRef<PendingStepUpPrompt | null>(null);
  const queueRef = useRef<PendingStepUpPrompt[]>([]);
  const nextId = useRef(0);

  useEffect(() => {
    setStepUpPromptHandler(
      (prompt) =>
        new Promise<string | null>((resolve) => {
          nextId.current += 1;
          const pending: PendingStepUpPrompt = { id: nextId.current, prompt, resolve };
          if (currentRef.current) {
            queueRef.current.push(pending);
          } else {
            currentRef.current = pending;
            setCurrent(pending);
          }
        }),
    );
    return () => {
      setStepUpPromptHandler(null);
      // Never leave an api call waiting on a prompt that is gone.
      currentRef.current?.resolve(null);
      currentRef.current = null;
      for (const pending of queueRef.current) pending.resolve(null);
      queueRef.current = [];
    };
  }, []);

  const settle = useCallback((value: string | null) => {
    const pending = currentRef.current;
    if (!pending) return;
    pending.resolve(value);
    const next = queueRef.current.shift() ?? null;
    currentRef.current = next;
    setCurrent(next);
  }, []);

  if (!current) return null;
  return (
    <StepUpPromptModal key={current.id} prompt={current.prompt} onSettle={settle} />
  );
}

// ------------------------------------------------------------------------ app

type AuthState =
  | { phase: 'booting' }
  | { phase: 'boot-error'; message: string }
  | { phase: 'auth'; mode: AuthMode; unlockUsername?: string }
  | { phase: 'app'; me: User; masterKey: CryptoKey };

export default function App() {
  const [theme, setTheme] = useTheme();
  const [route, setRoute] = useState<Route>(() => parseRoute(window.location.hash));
  const [auth, setAuth] = useState<AuthState>({ phase: 'booting' });
  const [folderId, setFolderId] = useState<string | null>(null);

  const [nodes, setNodes] = useState<DecryptedNode[]>([]);
  const [nodesLoading, setNodesLoading] = useState(false);
  const [nodesError, setNodesError] = useState<string | null>(null);

  const [toasts, setToasts] = useState<Toast[]>([]);
  const toastId = useRef(0);

  const [transfers, setTransfers] = useState<Transfer[]>([]);
  const jobs = useRef(new Map<string, Job>());
  const activeTransfers = useRef(0);
  const transfersRef = useRef<Transfer[]>([]);
  transfersRef.current = transfers;
  const progressStamp = useRef(new Map<string, number>());

  const [storedPending, setStoredPending] = useState<PendingUpload[]>([]);

  const authRef = useRef(auth);
  authRef.current = auth;
  const nodesRef = useRef(nodes);
  nodesRef.current = nodes;

  // ------------------------------------------------------------------ toasts
  const toast = useCallback((kind: ToastKind, message: string) => {
    toastId.current += 1;
    const id = toastId.current;
    setToasts((prev) => [...prev.slice(-3), { id, kind, message }]);
    window.setTimeout(
      () => setToasts((prev) => prev.filter((t) => t.id !== id)),
      kind === 'error' ? 8000 : 5000,
    );
  }, []);

  // ----------------------------------------------------------------- routing
  useEffect(() => {
    const onHashChange = () => setRoute(parseRoute(window.location.hash));
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  // -------------------------------------------------------------------- boot
  const boot = useCallback(async () => {
    setAuth({ phase: 'booting' });
    try {
      const me = await api.getMe();
      // Session cookie is valid, but encryption keys live only in memory:
      // ask for the password to unlock rather than pretending to be ready.
      setAuth({ phase: 'auth', mode: 'unlock', unlockUsername: me.username });
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        setAuth({ phase: 'auth', mode: 'login' });
      } else {
        setAuth({
          phase: 'boot-error',
          message: errorMessage(
            err,
            'Could not reach the Umbra server. Check that it is running and try again.',
          ),
        });
      }
    }
  }, []);

  useEffect(() => {
    void boot();
  }, [boot]);

  // ------------------------------------------------------------------- nodes
  const refreshNodes = useCallback(async () => {
    const current = authRef.current;
    if (current.phase !== 'app') return;
    setNodesLoading(true);
    setNodesError(null);
    try {
      const records = await api.listNodes();
      const decrypted = await Promise.all(
        records.map(async (record): Promise<DecryptedNode> => {
          try {
            const meta = await decryptMetadata(
              current.masterKey,
              record.id,
              record.metaIv,
              record.metaCt,
            );
            return { record, meta };
          } catch {
            return { record, meta: null };
          }
        }),
      );
      setNodes(decrypted);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setAuth({ phase: 'auth', mode: 'login' });
        toast('error', 'Your session expired. Sign in again to continue.');
      } else {
        setNodesError(errorMessage(err, 'Could not load your files.'));
      }
    } finally {
      setNodesLoading(false);
    }
  }, [toast]);

  const refreshMe = useCallback(async () => {
    try {
      const me = await api.getMe();
      setAuth((prev) => (prev.phase === 'app' ? { ...prev, me } : prev));
    } catch {
      // Quota display will refresh on next load; not worth an error toast.
    }
  }, []);

  const refreshPending = useCallback(() => {
    const current = authRef.current;
    if (current.phase === 'app') {
      setStoredPending(loadPendingUploads(current.me.username));
    } else {
      setStoredPending([]);
    }
  }, []);

  const upsertNode = useCallback((rawRecord: NodeRecord, meta: NodeMetadata) => {
    // Tolerate sparse creation responses: the metadata we just encrypted is
    // authoritative for kind/name, the record for id/ciphertext accounting.
    const record: NodeRecord = {
      ...rawRecord,
      kind: rawRecord.kind ?? (meta.mime === 'inode/directory' ? 'folder' : 'file'),
      wrappedKey: rawRecord.wrappedKey ?? null,
      cipherBytes: rawRecord.cipherBytes ?? 0,
      createdAt: rawRecord.createdAt ?? meta.createdAt,
      updatedAt: rawRecord.updatedAt ?? meta.modifiedAt,
    };
    setNodes((prev) => {
      const index = prev.findIndex((n) => n.record.id === record.id);
      if (index === -1) return [...prev, { record, meta }];
      const next = [...prev];
      next[index] = { record, meta };
      return next;
    });
  }, []);

  const removeNodes = useCallback((ids: string[]) => {
    const removed = new Set(ids);
    setNodes((prev) => prev.filter((n) => !removed.has(n.record.id)));
  }, []);

  const patchNodeMeta = useCallback((id: string, meta: NodeMetadata) => {
    setNodes((prev) =>
      prev.map((n) => (n.record.id === id ? { ...n, meta } : n)),
    );
  }, []);

  // ------------------------------------------------------------- auth events
  const handleAuthenticated = useCallback(
    (me: User, masterKey: CryptoKey) => {
      setAuth({ phase: 'app', me, masterKey });
      setFolderId(null);
      setNodes([]);
      setNodesLoading(true);
      setNodesError(null);
      if (parseRoute(window.location.hash).name === 'public-share') {
        navigate('files');
      }
      // refreshNodes reads authRef, which updates on render; run after tick.
      window.setTimeout(() => {
        void refreshNodes();
        refreshPending();
      }, 0);
    },
    [refreshNodes, refreshPending],
  );

  const logout = useCallback(async () => {
    for (const job of jobs.current.values()) job.controller?.abort();
    jobs.current.clear();
    setTransfers([]);
    setNodes([]);
    setStoredPending([]);
    try {
      await api.logout();
    } catch {
      // Local sign-out proceeds even if the server call fails; keys are
      // dropped from memory either way.
    }
    setAuth({ phase: 'auth', mode: 'login' });
    navigate('files');
  }, []);

  // --------------------------------------------------------- transfer engine
  const updateTransfer = useCallback((id: string, patch: Partial<Transfer>) => {
    // Keep the ref in sync synchronously: the queue pump reads it outside
    // React's render cycle and must never resurrect a cancelled transfer.
    transfersRef.current = transfersRef.current.map((t) =>
      t.id === id ? { ...t, ...patch } : t,
    );
    setTransfers(transfersRef.current);
  }, []);

  const updateProgress = useCallback(
    (id: string, doneBytes: number) => {
      const now = Date.now();
      const last = progressStamp.current.get(id) ?? 0;
      if (now - last < 120) return;
      progressStamp.current.set(id, now);
      updateTransfer(id, { doneBytes });
    },
    [updateTransfer],
  );

  const pumpQueue = useCallback(() => {
    while (activeTransfers.current < MAX_PARALLEL_TRANSFERS) {
      const next = transfersRef.current.find((t) => t.status === 'queued');
      if (!next) return;
      const job = jobs.current.get(next.id);
      if (!job) {
        updateTransfer(next.id, { status: 'error', error: 'Transfer was lost. Please retry.' });
        continue;
      }
      activeTransfers.current += 1;
      updateTransfer(next.id, { status: 'active', error: undefined });
      // Keep the ref in sync so the loop above does not pick it twice.
      transfersRef.current = transfersRef.current.map((t) =>
        t.id === next.id ? { ...t, status: 'active' as const } : t,
      );
      void (async () => {
        try {
          await job.run(job);
          updateTransfer(next.id, { status: 'done', note: undefined });
          window.setTimeout(() => {
            setTransfers((prev) =>
              prev.filter((t) => !(t.id === next.id && t.status === 'done')),
            );
            jobs.current.delete(next.id);
          }, 9000);
        } catch (err) {
          if (isAbortError(err)) {
            updateTransfer(next.id, { status: 'cancelled', note: undefined });
          } else {
            updateTransfer(next.id, {
              status: 'error',
              note: undefined,
              error: errorMessage(
                err,
                job.kind === 'upload'
                  ? 'Upload failed. Retrying resumes from the chunks already on the server.'
                  : 'Download failed. Please try again.',
              ),
            });
          }
        } finally {
          job.controller = null;
          activeTransfers.current -= 1;
          refreshPending();
          pumpQueue();
        }
      })();
    }
  }, [refreshPending, updateTransfer]);

  const enqueueTransfer = useCallback(
    (transfer: Transfer, job: Job) => {
      jobs.current.set(transfer.id, job);
      setTransfers((prev) => {
        const next = [...prev, transfer];
        transfersRef.current = next;
        return next;
      });
      window.setTimeout(pumpQueue, 0);
    },
    [pumpQueue],
  );

  const cancelTransfer = useCallback(
    (id: string) => {
      const transfer = transfersRef.current.find((t) => t.id === id);
      const job = jobs.current.get(id);
      if (!transfer || !job) return;
      if (transfer.status === 'queued') {
        updateTransfer(id, { status: 'cancelled' });
      } else if (transfer.status === 'active') {
        job.controller?.abort();
      }
    },
    [updateTransfer],
  );

  const retryTransfer = useCallback(
    (id: string) => {
      updateTransfer(id, { status: 'queued', error: undefined, doneBytes: 0 });
      transfersRef.current = transfersRef.current.map((t) =>
        t.id === id ? { ...t, status: 'queued' as const, doneBytes: 0 } : t,
      );
      window.setTimeout(pumpQueue, 0);
    },
    [pumpQueue, updateTransfer],
  );

  const dismissTransfer = useCallback((id: string) => {
    jobs.current.delete(id);
    transfersRef.current = transfersRef.current.filter((t) => t.id !== id);
    setTransfers(transfersRef.current);
  }, []);

  const clearFinishedTransfers = useCallback(() => {
    for (const t of transfersRef.current) {
      if (t.status === 'done') jobs.current.delete(t.id);
    }
    transfersRef.current = transfersRef.current.filter((t) => t.status !== 'done');
    setTransfers(transfersRef.current);
  }, []);

  // ------------------------------------------------------------------ upload
  const makeUploadJob = useCallback(
    (transferId: string, data: UploadJobData): Job => {
      const job: Job = {
        kind: 'upload',
        nodeId: data.nodeId,
        controller: null,
        run: async (self) => {
          const current = authRef.current;
          if (current.phase !== 'app') throw new Error('You are signed out.');
          const controller = new AbortController();
          self.controller = controller;
          const { file, meta } = data;
          const totalChunks = meta.chunkCount;
          const cipherBytes = cipherBytesForSize(meta.size);

          const { uploadId, received } = await api.createUpload({
            nodeId: data.nodeId,
            totalChunks,
            cipherBytes,
          });
          // Persist enough ciphertext to resume after a tab close.
          savePendingUpload({
            username: current.me.username,
            nodeId: data.nodeId,
            uploadId,
            wrappedKey: data.wrappedKey,
            metaIv: data.metaIv,
            metaCt: data.metaCt,
            cipherBytes,
            totalChunks,
            size: meta.size,
            createdAt: new Date().toISOString(),
          });
          refreshPending();

          const receivedSet = new Set(received);
          const plainLength = (index: number) =>
            Math.min(PLAIN_CHUNK_SIZE, meta.size - index * PLAIN_CHUNK_SIZE);
          let confirmed = 0;
          for (const index of receivedSet) {
            if (index >= 0 && index < totalChunks) confirmed += plainLength(index);
          }
          updateTransfer(transferId, {
            doneBytes: confirmed,
            note:
              receivedSet.size > 0
                ? `Resuming — ${receivedSet.size} of ${totalChunks} chunks already on the server`
                : undefined,
          });

          for (let index = 0; index < totalChunks; index += 1) {
            if (receivedSet.has(index)) continue;
            if (controller.signal.aborted) {
              throw new DOMException('The operation was aborted.', 'AbortError');
            }
            const start = index * PLAIN_CHUNK_SIZE;
            const plain = await file.slice(start, start + PLAIN_CHUNK_SIZE).arrayBuffer();
            const cipher = await encryptChunk(data.fileKey, data.nodeId, index, plain);
            let lastError: unknown = null;
            let uploaded = false;
            for (let attempt = 0; attempt < CHUNK_ATTEMPTS && !uploaded; attempt += 1) {
              try {
                await api.uploadChunk(uploadId, index, cipher, {
                  signal: controller.signal,
                  onProgress: ({ loaded, total }) => {
                    const fraction = total > 0 ? Math.min(1, loaded / total) : 0;
                    updateProgress(transferId, confirmed + fraction * plain.byteLength);
                  },
                });
                uploaded = true;
              } catch (err) {
                if (isAbortError(err)) throw err;
                lastError = err;
                if (!isRetryable(err) || attempt === CHUNK_ATTEMPTS - 1) throw err;
                await sleep(700 * (attempt + 1));
              }
            }
            if (!uploaded) throw lastError ?? new Error('Chunk upload failed.');
            confirmed += plain.byteLength;
            updateProgress(transferId, confirmed);
          }

          if (authRef.current.phase !== 'app') {
            throw new DOMException('The operation was aborted.', 'AbortError');
          }
          const record = await api.completeUpload(uploadId, {
            metaIv: data.metaIv,
            metaCt: data.metaCt,
            wrappedKey: data.wrappedKey,
          });
          removePendingUpload(data.nodeId);
          upsertNode(record, meta);
          updateTransfer(transferId, { doneBytes: meta.size });
          void refreshMe();
        },
      };
      return job;
    },
    [refreshMe, refreshPending, updateProgress, updateTransfer, upsertNode],
  );

  const queueUploads = useCallback(
    async (entries: UploadEntry[], parentId: string | null) => {
      const current = authRef.current;
      if (current.phase !== 'app' || entries.length === 0) return;
      const totalSize = entries.reduce((sum, e) => sum + e.file.size, 0);
      const free = current.me.quotaBytes - current.me.usedBytes;
      if (totalSize > free) {
        toast(
          'error',
          `Not enough storage: this upload needs ${formatBytes(totalSize)} but only ${formatBytes(Math.max(0, free))} is free.`,
        );
        return;
      }

      // Resolve/create folders for directory uploads. Work on a local copy
      // of the node list so folders created in this batch are visible to
      // later entries before React state settles.
      const localNodes: DecryptedNode[] = [...nodesRef.current];
      const folderIdByPath = new Map<string, string | null>();
      folderIdByPath.set('', parentId);

      const ensureFolderPath = async (dirPath: string): Promise<string | null> => {
        if (folderIdByPath.has(dirPath)) return folderIdByPath.get(dirPath)!;
        const segments = dirPath.split('/').filter(Boolean);
        let parent: string | null = parentId;
        let walked = '';
        for (const segment of segments) {
          walked = walked ? `${walked}/${segment}` : segment;
          if (folderIdByPath.has(walked)) {
            parent = folderIdByPath.get(walked)!;
            continue;
          }
          const existing = childrenOf(localNodes, parent).find(
            (n) =>
              n.record.kind === 'folder' &&
              nodeName(n).toLowerCase() === segment.toLowerCase(),
          );
          if (existing) {
            parent = existing.record.id;
          } else {
            const id = uuid();
            const now = new Date().toISOString();
            const meta: NodeMetadata = {
              name: segment,
              mime: 'inode/directory',
              size: 0,
              parentId: parent,
              createdAt: now,
              modifiedAt: now,
              chunkCount: 0,
              plainChunkSize: 0,
            };
            const enc = await encryptMetadata(current.masterKey, id, meta);
            const record = await api.createFolder({
              id,
              metaIv: enc.metaIv,
              metaCt: enc.metaCt,
            });
            localNodes.push({ record, meta });
            upsertNode(record, meta);
            parent = id;
          }
          folderIdByPath.set(walked, parent);
        }
        folderIdByPath.set(dirPath, parent);
        return parent;
      };

      // Names already taken per destination folder (existing + this batch).
      const takenByParent = new Map<string, string[]>();
      const takenNames = (pid: string | null): string[] => {
        const key = pid ?? '';
        if (!takenByParent.has(key)) {
          takenByParent.set(key, childrenOf(localNodes, pid).map(nodeName));
        }
        return takenByParent.get(key)!;
      };

      try {
        for (const entry of entries) {
          const relative = entry.relativePath ?? entry.file.name;
          const slash = relative.lastIndexOf('/');
          const dirPath = slash === -1 ? '' : relative.slice(0, slash);
          const destination = dirPath ? await ensureFolderPath(dirPath) : parentId;
          const names = takenNames(destination);
          const name = uniqueName(entry.file.name, names);
          names.push(name);

          const nodeId = uuid();
          const fileKey = await createFileKey();
          const now = new Date().toISOString();
          const meta: NodeMetadata = {
            name,
            mime: entry.file.type || 'application/octet-stream',
            size: entry.file.size,
            parentId: destination,
            createdAt: now,
            modifiedAt: entry.file.lastModified
              ? new Date(entry.file.lastModified).toISOString()
              : now,
            chunkCount: chunkCountForSize(entry.file.size),
            plainChunkSize: PLAIN_CHUNK_SIZE,
          };
          const [enc, wrappedKey] = await Promise.all([
            encryptMetadata(current.masterKey, nodeId, meta),
            wrapFileKey(current.masterKey, fileKey),
          ]);
          const transferId = uuid();
          enqueueTransfer(
            {
              id: transferId,
              kind: 'upload',
              name,
              size: entry.file.size,
              doneBytes: 0,
              status: 'queued',
            },
            makeUploadJob(transferId, {
              file: entry.file,
              nodeId,
              meta,
              metaIv: enc.metaIv,
              metaCt: enc.metaCt,
              wrappedKey,
              fileKey,
            }),
          );
        }
      } catch (err) {
        toast('error', errorMessage(err, 'Could not start the upload.'));
      }
    },
    [enqueueTransfer, makeUploadJob, toast, upsertNode],
  );

  const resumePendingUpload = useCallback(
    (pending: PendingUpload, file: File) => {
      const current = authRef.current;
      if (current.phase !== 'app') return;
      void (async () => {
        try {
          const [meta, fileKey] = await Promise.all([
            decryptMetadata(current.masterKey, pending.nodeId, pending.metaIv, pending.metaCt),
            unwrapFileKey(current.masterKey, pending.wrappedKey),
          ]);
          const transferId = uuid();
          enqueueTransfer(
            {
              id: transferId,
              kind: 'upload',
              name: meta.name,
              size: meta.size,
              doneBytes: 0,
              status: 'queued',
              note: 'Resuming interrupted upload',
            },
            makeUploadJob(transferId, {
              file,
              nodeId: pending.nodeId,
              meta,
              metaIv: pending.metaIv,
              metaCt: pending.metaCt,
              wrappedKey: pending.wrappedKey,
              fileKey,
            }),
          );
          toast('info', `Resuming upload of “${meta.name}”.`);
        } catch (err) {
          toast('error', errorMessage(err, 'Could not resume that upload.'));
        }
      })();
    },
    [enqueueTransfer, makeUploadJob, toast],
  );

  const discardPendingUpload = useCallback(
    async (pending: PendingUpload) => {
      try {
        await api.abortUpload(pending.uploadId);
      } catch {
        // Already gone server-side is fine; local cleanup is what matters.
      }
      removePendingUpload(pending.nodeId);
      refreshPending();
      toast('success', 'Unfinished upload discarded.');
    },
    [refreshPending, toast],
  );

  // ---------------------------------------------------------------- download
  const queueDownload = useCallback(
    (node: DecryptedNode) => {
      const current = authRef.current;
      if (current.phase !== 'app' || !node.meta || !node.record.wrappedKey) return;
      const meta = node.meta;
      const wrappedKey = node.record.wrappedKey;
      const nodeId = node.record.id;
      if (meta.size > 500 * 1024 * 1024) {
        toast(
          'info',
          `“${meta.name}” is ${formatBytes(meta.size)}. It will be decrypted in this tab's memory — keep the tab open until it finishes.`,
        );
      }
      const transferId = uuid();
      const job: Job = {
        kind: 'download',
        nodeId,
        controller: null,
        run: async (self) => {
          const controller = new AbortController();
          self.controller = controller;
          // F-08: enforce the encrypted manifest (chunk count, 4 MiB
          // chunks, total size) so a server withholding or padding
          // chunks produces a hard error, never a partial file.
          // cipherBytes is only checked when the record carries it
          // (sparse creation responses report 0).
          validateChunkManifest(meta, {
            ...(node.record.cipherBytes > 0
              ? { cipherBytes: node.record.cipherBytes }
              : {}),
          });
          const fileKey = await unwrapFileKey(current.masterKey, wrappedKey);
          const parts: BlobPart[] = [];
          let confirmed = 0;
          for (let index = 0; index < meta.chunkCount; index += 1) {
            if (controller.signal.aborted) {
              throw new DOMException('The operation was aborted.', 'AbortError');
            }
            let cipher: ArrayBuffer | null = null;
            let lastError: unknown = null;
            for (let attempt = 0; attempt < CHUNK_ATTEMPTS && cipher === null; attempt += 1) {
              try {
                cipher = await api.downloadChunk(nodeId, index, {
                  signal: controller.signal,
                  onProgress: ({ loaded }) =>
                    updateProgress(transferId, Math.min(meta.size, confirmed + loaded)),
                });
              } catch (err) {
                if (isAbortError(err)) throw err;
                lastError = err;
                if (!isRetryable(err) || attempt === CHUNK_ATTEMPTS - 1) throw err;
                await sleep(700 * (attempt + 1));
              }
            }
            if (cipher === null) throw lastError ?? new Error('Chunk download failed.');
            assertChunkLengths(meta.size, meta.chunkCount, index, cipher.byteLength);
            const plain = await decryptChunk(fileKey, nodeId, index, cipher);
            assertChunkLengths(
              meta.size,
              meta.chunkCount,
              index,
              cipher.byteLength,
              plain.byteLength,
            );
            parts.push(plain);
            confirmed += plain.byteLength;
            updateProgress(transferId, confirmed);
          }
          if (parts.length !== meta.chunkCount || confirmed !== meta.size) {
            throw new Error(
              'The download was incomplete (size does not match the encrypted metadata); no file was saved.',
            );
          }
          downloadBlob(
            new Blob(parts, { type: meta.mime || 'application/octet-stream' }),
            meta.name,
          );
          updateTransfer(transferId, { doneBytes: meta.size });
        },
      };
      enqueueTransfer(
        {
          id: transferId,
          kind: 'download',
          name: meta.name,
          size: meta.size,
          doneBytes: 0,
          status: 'queued',
        },
        job,
      );
    },
    [enqueueTransfer, toast, updateProgress, updateTransfer],
  );

  // Pending uploads that are not already in the transfer queue.
  const pendingUploads = useMemo(() => {
    const activeNodeIds = new Set<string>();
    for (const transfer of transfers) {
      if (transfer.status === 'queued' || transfer.status === 'active') {
        const job = jobs.current.get(transfer.id);
        if (job) activeNodeIds.add(job.nodeId);
      }
    }
    return storedPending.filter((p) => !activeNodeIds.has(p.nodeId));
  }, [storedPending, transfers]);

  // ------------------------------------------------------------------ render
  const toastStack = (
    <div className="toast-stack" aria-live="polite">
      {toasts.map((t) => (
        <div key={t.id} className={`toast toast-${t.kind}`} role="status">
          {t.kind === 'success' ? (
            <IconCheck size={17} />
          ) : t.kind === 'error' ? (
            <IconAlert size={17} />
          ) : (
            <IconInfo size={17} />
          )}
          <span>{t.message}</span>
        </div>
      ))}
    </div>
  );

  if (route.name === 'public-share') {
    return (
      <>
        <PublicSharePage
          shareId={route.shareId}
          payload={route.payload}
          theme={theme}
          onThemeChange={setTheme}
        />
        {toastStack}
      </>
    );
  }

  if (auth.phase === 'booting') {
    return (
      <div className="auth-page">
        <LoadingCenter label="Opening Umbra…" />
      </div>
    );
  }

  if (auth.phase === 'boot-error') {
    return (
      <div className="auth-page">
        <div className="auth-wrap">
          <div className="auth-brand">
            <span className="logo-mark">
              <LogoMark size={28} />
            </span>
            <h1>Umbra</h1>
          </div>
          <div className="auth-card stack">
            <Banner kind="error">{auth.message}</Banner>
            <button type="button" className="btn btn-primary btn-block btn-lg" onClick={() => void boot()}>
              Try again
            </button>
          </div>
        </div>
      </div>
    );
  }

  if (auth.phase === 'auth') {
    return (
      <>
        <AuthScreen
          initialMode={auth.mode}
          unlockUsername={auth.unlockUsername}
          theme={theme}
          onThemeChange={setTheme}
          onAuthenticated={handleAuthenticated}
          onSignOut={() => void logout()}
        />
        {toastStack}
      </>
    );
  }

  const { me, masterKey } = auth;
  const quotaPercent = me.quotaBytes > 0 ? Math.min(100, (me.usedBytes / me.quotaBytes) * 100) : 0;

  const contextValue = {
    me,
    masterKey,
    nodes,
    nodesLoading,
    nodesError,
    refreshNodes,
    refreshMe,
    upsertNode,
    removeNodes,
    patchNodeMeta,
    toast,
    queueUploads,
    queueDownload,
    pendingUploads,
    resumePendingUpload,
    discardPendingUpload,
    setMasterKey: (key: CryptoKey) =>
      setAuth((prev) => (prev.phase === 'app' ? { ...prev, masterKey: key } : prev)),
    setMe: (next: User) =>
      setAuth((prev) => (prev.phase === 'app' ? { ...prev, me: next } : prev)),
    logout,
  };

  const navItems = [
    { route: 'files' as const, label: 'My files', icon: <IconFolder size={19} /> },
    { route: 'shares' as const, label: 'Shared links', icon: <IconShare size={19} /> },
    { route: 'activity' as const, label: 'Activity', icon: <IconActivity size={19} /> },
    { route: 'settings' as const, label: 'Settings', icon: <IconSettings size={19} /> },
  ];

  return (
    <AppContext.Provider value={contextValue}>
      <div className="app-shell">
        <aside className="sidebar">
          <div className="sidebar-logo">
            <span className="logo-mark">
              <LogoMark size={20} />
            </span>
            <span>Umbra</span>
          </div>
          <nav aria-label="Main">
            {navItems.map((item) => (
              <button
                key={item.route}
                type="button"
                className={`nav-item${route.name === item.route ? ' active' : ''}`}
                aria-current={route.name === item.route ? 'page' : undefined}
                title={item.label}
                onClick={() => navigate(item.route)}
              >
                {item.icon}
                <span>{item.label}</span>
              </button>
            ))}
          </nav>
          <div className="sidebar-footer">
            <div className="quota-mini">
              <div>
                {formatBytes(me.usedBytes)} of {formatBytes(me.quotaBytes)} used
              </div>
              <div
                className="quota-bar"
                role="progressbar"
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={Math.round(quotaPercent)}
                aria-label="Storage used"
              >
                <div
                  className={`quota-fill${quotaPercent >= 98 ? ' full' : quotaPercent >= 85 ? ' near' : ''}`}
                  style={{ width: `${quotaPercent}%` }}
                />
              </div>
              <div>{formatBytes(Math.max(0, me.quotaBytes - me.usedBytes))} free</div>
            </div>
            <div className="user-chip">
              <span className="avatar" aria-hidden="true">
                {me.username.slice(0, 1)}
              </span>
              <span className="user-meta" style={{ flex: 1, minWidth: 0 }}>
                <span
                  style={{
                    display: 'block',
                    fontWeight: 600,
                    fontSize: 14,
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                    whiteSpace: 'nowrap',
                  }}
                >
                  {me.username}
                </span>
                <span className="small faint">Zero-knowledge vault</span>
              </span>
              <button
                type="button"
                className="icon-btn"
                aria-label="Sign out"
                title="Sign out"
                onClick={() => void logout()}
              >
                <IconLogout size={18} />
              </button>
            </div>
          </div>
        </aside>

        <main className="main">
          <div className="content">
            {route.name === 'files' && (
              <FileBrowser folderId={folderId} onNavigate={setFolderId} />
            )}
            {route.name === 'shares' && (
              <SharesPage onGoToFiles={() => navigate('files')} />
            )}
            {route.name === 'activity' && <AuditPage />}
            {route.name === 'settings' && (
              <SettingsPage theme={theme} onThemeChange={setTheme} />
            )}
          </div>
        </main>
      </div>

      <TransferPanel
        transfers={transfers}
        onCancel={cancelTransfer}
        onRetry={retryTransfer}
        onDismiss={dismissTransfer}
        onClearFinished={clearFinishedTransfers}
      />
      <StepUpPromptHost />
      {toastStack}
    </AppContext.Provider>
  );
}
