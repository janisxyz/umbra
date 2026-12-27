import { useEffect, useRef, useState, type FormEvent } from 'react';
import { api, ApiError } from '../api';
import {
  assertChunkLengths,
  decodeSharePayload,
  decryptChunk,
  decryptShareMetadata,
  unwrapSharePayloadWithPassword,
  validateChunkManifest,
  type ShareKeys,
} from '../crypto';
import type { PublicShareResponse, ShareMetadata } from '../types';
import {
  downloadBlob,
  errorMessage,
  formatBytes,
  formatDateTime,
  isAbortError,
  sleep,
} from '../lib/format';
import type { ThemePreference } from '../lib/theme';
import { Banner, FileTypeIcon, LoadingCenter, PasswordField } from './ui';
import { IconDownload, IconLock, IconMoon, IconShield, IconSun, IconX, LogoMark } from './Icons';

type PageState =
  | { phase: 'loading' }
  | { phase: 'not-found' }
  | { phase: 'error'; message: string }
  | { phase: 'password'; share: PublicShareResponse }
  | { phase: 'ready'; share: PublicShareResponse; meta: ShareMetadata; keys: ShareKeys };

interface PublicSharePageProps {
  shareId: string;
  /** Fragment payload (key material) when the link is not password-protected. */
  payload: string | null;
  theme: ThemePreference;
  onThemeChange: (pref: ThemePreference) => void;
}

export function PublicSharePage({ shareId, payload, theme, onThemeChange }: PublicSharePageProps) {
  const [state, setState] = useState<PageState>({ phase: 'loading' });
  const [password, setPassword] = useState('');
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [unlocking, setUnlocking] = useState(false);
  const [download, setDownload] = useState<{
    active: boolean;
    doneBytes: number;
    error: string | null;
    finished: boolean;
  }>({ active: false, doneBytes: 0, error: null, finished: false });
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      setState({ phase: 'loading' });
      try {
        const share = await api.getPublicShare(shareId);
        if (cancelled) return;
        if (share.passwordWrap && !payload) {
          setState({ phase: 'password', share });
          return;
        }
        if (!payload) {
          setState({
            phase: 'error',
            message:
              'This link is incomplete — the decryption key that belongs after the # is missing. Ask the sender for the full link.',
          });
          return;
        }
        const keys = await decodeSharePayload(payload);
        const meta = await decryptShareMetadata(
          keys.shareMetaKey,
          share.shareMetaIv,
          share.shareMetaCt,
        );
        if (!cancelled) setState({ phase: 'ready', share, meta, keys });
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiError && err.status === 404) {
          // Expired and nonexistent shares deliberately look identical.
          setState({ phase: 'not-found' });
        } else if (err instanceof ApiError) {
          setState({ phase: 'error', message: errorMessage(err) });
        } else {
          setState({
            phase: 'error',
            message:
              'This link could not be decrypted. It may have been copied incompletely — ask the sender to share it again.',
          });
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [shareId, payload]);

  async function handlePasswordSubmit(e: FormEvent) {
    e.preventDefault();
    if (state.phase !== 'password' || !state.share.passwordWrap) return;
    if (!password) {
      setPasswordError('Enter the password for this link.');
      return;
    }
    setUnlocking(true);
    setPasswordError(null);
    try {
      const unlockedPayload = await unwrapSharePayloadWithPassword(
        state.share.passwordWrap,
        password,
      );
      const keys = await decodeSharePayload(unlockedPayload);
      const meta = await decryptShareMetadata(
        keys.shareMetaKey,
        state.share.shareMetaIv,
        state.share.shareMetaCt,
      );
      setPassword('');
      setState({ phase: 'ready', share: state.share, meta, keys });
    } catch {
      setPasswordError('That password is incorrect. Check it and try again.');
    } finally {
      setUnlocking(false);
    }
  }

  async function startDownload() {
    if (state.phase !== 'ready') return;
    const { share, meta, keys } = state;
    // F-08: enforce the encrypted manifest against what the server
    // reports before fetching anything — a truncated or padded share
    // must fail loudly, never assemble a partial file.
    try {
      validateChunkManifest(meta, {
        chunkCount: share.chunkCount,
        cipherBytes: share.cipherBytes,
      });
    } catch {
      setDownload({
        active: false,
        doneBytes: 0,
        finished: false,
        error:
          'This share is inconsistent (its chunk count or size does not match the encrypted metadata), so it was not downloaded. Ask the sender to create a new link.',
      });
      return;
    }
    const controller = new AbortController();
    abortRef.current = controller;
    setDownload({ active: true, doneBytes: 0, error: null, finished: false });
    const parts: BlobPart[] = [];
    let doneBytes = 0;
    try {
      for (let index = 0; index < meta.chunkCount; index += 1) {
        let cipher: ArrayBuffer | null = null;
        let lastError: unknown = null;
        for (let attempt = 0; attempt < 3 && cipher === null; attempt += 1) {
          try {
            cipher = await api.downloadPublicShareChunk(shareId, index, {
              signal: controller.signal,
              onProgress: ({ loaded }) => {
                // Ciphertext bytes track plaintext closely enough for progress.
                setDownload((d) => ({ ...d, doneBytes: Math.min(meta.size, doneBytes + loaded) }));
              },
            });
          } catch (err) {
            if (isAbortError(err)) throw err;
            lastError = err;
            if (err instanceof ApiError && err.status >= 400 && err.status < 500 && err.status !== 429) {
              throw err;
            }
            if (attempt < 2) await sleep(600 * (attempt + 1));
          }
        }
        if (cipher === null) throw lastError ?? new Error('Download failed.');
        assertChunkLengths(meta.size, meta.chunkCount, index, cipher.byteLength);
        const plain = await decryptChunk(keys.fileKey, meta.nodeId, index, cipher);
        assertChunkLengths(
          meta.size,
          meta.chunkCount,
          index,
          cipher.byteLength,
          plain.byteLength,
        );
        parts.push(plain);
        doneBytes += plain.byteLength;
        setDownload((d) => ({ ...d, doneBytes }));
      }
      if (parts.length !== meta.chunkCount || doneBytes !== meta.size) {
        throw new Error(
          'The download was incomplete (size does not match the encrypted metadata); no file was saved.',
        );
      }
      downloadBlob(new Blob(parts, { type: meta.mime || 'application/octet-stream' }), meta.name);
      setDownload({ active: false, doneBytes: meta.size, error: null, finished: true });
    } catch (err) {
      if (isAbortError(err)) {
        setDownload({ active: false, doneBytes: 0, error: null, finished: false });
      } else if (err instanceof ApiError && err.status === 404) {
        setState({ phase: 'not-found' });
      } else {
        setDownload({
          active: false,
          doneBytes,
          finished: false,
          error: errorMessage(
            err,
            'The download failed partway through. Check your connection and try again.',
          ),
        });
      }
    } finally {
      abortRef.current = null;
    }
  }

  const dark = theme === 'dark';
  const percent =
    state.phase === 'ready' && state.meta.size > 0
      ? Math.min(100, (download.doneBytes / state.meta.size) * 100)
      : download.finished
        ? 100
        : 0;

  return (
    <div className="share-page">
      <button
        type="button"
        className="icon-btn auth-theme"
        aria-label={dark ? 'Switch to light theme' : 'Switch to dark theme'}
        onClick={() => onThemeChange(dark ? 'light' : 'dark')}
      >
        {dark ? <IconSun size={19} /> : <IconMoon size={19} />}
      </button>

      <div style={{ width: '100%', maxWidth: 460 }}>
        <div className="auth-brand">
          <span className="logo-mark">
            <LogoMark size={28} />
          </span>
          <h1 style={{ fontSize: 22 }}>Umbra</h1>
        </div>

        <div className="share-card">
          {state.phase === 'loading' && <LoadingCenter label="Loading shared file…" />}

          {state.phase === 'not-found' && (
            <>
              <div className="empty-icon" style={{ margin: '0 auto 14px' }}>
                <IconLock size={30} />
              </div>
              <h2 className="share-name">This link is no longer available</h2>
              <p className="share-meta">
                It may have expired or been revoked by the person who shared it. Ask them to
                send a new link.
              </p>
            </>
          )}

          {state.phase === 'error' && (
            <>
              <div className="empty-icon" style={{ margin: '0 auto 14px' }}>
                <IconLock size={30} />
              </div>
              <h2 className="share-name">Something went wrong</h2>
              <p className="share-meta">{state.message}</p>
              <button
                type="button"
                className="btn btn-primary"
                style={{ marginTop: 18 }}
                onClick={() => window.location.reload()}
              >
                Try again
              </button>
            </>
          )}

          {state.phase === 'password' && (
            <form onSubmit={handlePasswordSubmit} className="stack" style={{ textAlign: 'left' }}>
              <div style={{ textAlign: 'center' }}>
                <div className="empty-icon" style={{ margin: '0 auto 14px' }}>
                  <IconLock size={30} />
                </div>
                <h2 className="share-name">Password required</h2>
                <p className="share-meta">
                  The person who shared this file protected it with a password. Enter it to
                  decrypt the file in your browser.
                </p>
                {state.share.expiresAt && (
                  <p className="share-meta small">
                    Link expires {formatDateTime(state.share.expiresAt)}
                  </p>
                )}
              </div>
              <PasswordField
                id="share-password-input"
                label="Share password"
                value={password}
                onChange={setPassword}
                autoComplete="off"
                placeholder="Password from the sender"
                error={passwordError ?? undefined}
                disabled={unlocking}
                autoFocus
              />
              <button type="submit" className="btn btn-primary btn-block btn-lg" disabled={unlocking}>
                {unlocking ? (
                  <>
                    <span className="spinner" aria-hidden="true" /> Checking password…
                  </>
                ) : (
                  <>
                    <IconLock size={17} /> Unlock file
                  </>
                )}
              </button>
            </form>
          )}

          {state.phase === 'ready' && (
            <>
              <FileTypeIcon
                name={state.meta.name}
                mime={state.meta.mime}
                kind="file"
                size={34}
              />
              <h2 className="share-name" style={{ marginTop: 14 }}>
                {state.meta.name}
              </h2>
              <p className="share-meta">
                {formatBytes(state.meta.size)}
                {state.share.expiresAt
                  ? ` · link expires ${formatDateTime(state.share.expiresAt)}`
                  : ''}
              </p>

              {download.error && (
                <div style={{ marginTop: 16, textAlign: 'left' }}>
                  <Banner kind="error">{download.error}</Banner>
                </div>
              )}
              {download.finished && (
                <div style={{ marginTop: 16, textAlign: 'left' }}>
                  <Banner kind="success">
                    Downloaded and decrypted. Check your downloads folder for “
                    {state.meta.name}”.
                  </Banner>
                </div>
              )}

              {(download.active || download.finished) && (
                <div
                  className="progress"
                  role="progressbar"
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-valuenow={Math.round(percent)}
                  aria-label="Download progress"
                  style={{ marginTop: 18 }}
                >
                  <div
                    className={`progress-bar${download.finished ? ' done' : ''}`}
                    style={{ width: `${percent}%` }}
                  />
                </div>
              )}
              {download.active && (
                <p className="small faint" style={{ margin: '8px 0 0' }}>
                  {formatBytes(download.doneBytes)} of {formatBytes(state.meta.size)} ·{' '}
                  {Math.round(percent)}% — decrypting in your browser
                </p>
              )}

              <div className="row" style={{ justifyContent: 'center', marginTop: 20 }}>
                {download.active ? (
                  <button
                    type="button"
                    className="btn btn-lg"
                    onClick={() => abortRef.current?.abort()}
                  >
                    <IconX size={17} /> Cancel download
                  </button>
                ) : (
                  <button
                    type="button"
                    className="btn btn-primary btn-lg"
                    onClick={() => void startDownload()}
                  >
                    <IconDownload size={18} />
                    {download.finished || download.error ? 'Download again' : 'Download file'}
                  </button>
                )}
              </div>
              {state.meta.size > 500 * 1024 * 1024 && (
                <p className="small faint" style={{ marginTop: 12 }}>
                  This is a large file. It is decrypted in your browser&apos;s memory, so keep
                  this tab open until the download finishes.
                </p>
              )}
            </>
          )}

          <div className="share-foot">
            <IconShield size={15} />
            End-to-end encrypted — the server cannot read this file, and the key in the link
            never leaves your browser.
          </div>
        </div>
      </div>
    </div>
  );
}
