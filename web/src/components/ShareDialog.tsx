import { useMemo, useState } from 'react';
import { api } from '../api';
import {
  createShareMetaKey,
  encodeSharePayload,
  encryptShareMetadata,
  unwrapFileKey,
  wrapSharePayloadWithPassword,
} from '../crypto';
import type { ShareMetadata } from '../types';
import { useApp } from '../lib/context';
import { errorMessage, formatBytes } from '../lib/format';
import { saveShareLinkPayload, shareUrl } from '../lib/localStore';
import { nodeName, type DecryptedNode } from '../lib/nodes';
import { Banner, CopyButton, Modal, PasswordField } from './ui';
import { FileTypeIcon } from './ui';
import { IconCheck, IconLink, IconLock } from './Icons';

type ExpiryChoice = 'never' | '1h' | '24h' | '7d' | '30d' | 'custom';

const EXPIRY_MS: Record<Exclude<ExpiryChoice, 'never' | 'custom'>, number> = {
  '1h': 60 * 60 * 1000,
  '24h': 24 * 60 * 60 * 1000,
  '7d': 7 * 24 * 60 * 60 * 1000,
  '30d': 30 * 24 * 60 * 60 * 1000,
};

export function ShareDialog({ node, onClose }: { node: DecryptedNode; onClose: () => void }) {
  const { me, masterKey, toast } = useApp();
  const [expiry, setExpiry] = useState<ExpiryChoice>('7d');
  const [customExpiry, setCustomExpiry] = useState('');
  const [usePassword, setUsePassword] = useState(false);
  const [sharePassword, setSharePassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [createdLink, setCreatedLink] = useState<string | null>(null);
  const [createdWithPassword, setCreatedWithPassword] = useState(false);

  const meta = node.meta;
  const minCustom = useMemo(() => {
    const d = new Date(Date.now() + 5 * 60 * 1000);
    d.setSeconds(0, 0);
    const pad = (n: number) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }, []);

  async function createLink() {
    if (!meta || !node.record.wrappedKey) return;
    setError(null);

    let expiresAt: string | null = null;
    if (expiry === 'custom') {
      const when = new Date(customExpiry);
      if (!customExpiry || Number.isNaN(when.getTime()) || when.getTime() <= Date.now()) {
        setError('Choose an expiry time in the future.');
        return;
      }
      expiresAt = when.toISOString();
    } else if (expiry !== 'never') {
      expiresAt = new Date(Date.now() + EXPIRY_MS[expiry]).toISOString();
    }
    if (usePassword && sharePassword.length < 6) {
      setError('Use a share password of at least 6 characters, or turn the password off.');
      return;
    }

    setBusy(true);
    try {
      const fileKey = await unwrapFileKey(masterKey, node.record.wrappedKey);
      const shareMetaKey = await createShareMetaKey();
      // nodeId rides inside the encrypted share metadata: chunk ciphertext is
      // bound to the node id (AAD), and the recipient has no other way to
      // learn it. It is encrypted under shareMetaKey, so the server never
      // sees it.
      const shareMeta: ShareMetadata = {
        name: meta.name,
        mime: meta.mime,
        size: meta.size,
        chunkCount: meta.chunkCount,
        plainChunkSize: meta.plainChunkSize,
        nodeId: node.record.id,
      };
      const encrypted = await encryptShareMetadata(shareMetaKey, shareMeta);
      const payload = await encodeSharePayload(fileKey, shareMetaKey);
      const passwordWrap = usePassword
        ? await wrapSharePayloadWithPassword(payload, sharePassword)
        : undefined;

      const { shareId } = await api.createShare({
        nodeId: node.record.id,
        shareMetaIv: encrypted.shareMetaIv,
        shareMetaCt: encrypted.shareMetaCt,
        expiresAt,
        ...(passwordWrap ? { passwordWrap } : {}),
      });

      if (!usePassword) {
        // Remember the fragment payload (encrypted under the master key) so
        // the link can be copied again later from this browser.
        await saveShareLinkPayload(me.username, masterKey, shareId, payload);
      }
      setCreatedLink(shareUrl(shareId, usePassword ? null : payload));
      setCreatedWithPassword(usePassword);
    } catch (err) {
      setError(errorMessage(err, 'Could not create the share link. Please try again.'));
    } finally {
      setBusy(false);
    }
  }

  if (!meta) return null;

  if (createdLink) {
    return (
      <Modal
        title="Share link ready"
        onClose={onClose}
        footer={
          <button type="button" className="btn btn-primary" onClick={onClose} data-autofocus>
            Done
          </button>
        }
      >
        <div className="row">
          <FileTypeIcon name={meta.name} mime={meta.mime} kind="file" />
          <div style={{ minWidth: 0 }}>
            <div className="file-name">{meta.name}</div>
            <div className="small faint">{formatBytes(meta.size)}</div>
          </div>
        </div>
        <div className="field">
          <label className="label" htmlFor="share-link">
            Link
          </label>
          <div className="copy-row">
            <input id="share-link" className="input" readOnly value={createdLink} onFocus={(e) => e.target.select()} />
            <CopyButton
              text={createdLink}
              className="btn btn-primary"
              onCopied={(ok) => {
                if (!ok) toast('error', 'Copy failed — select the link and copy it manually.');
              }}
            />
          </div>
        </div>
        {createdWithPassword ? (
          <Banner kind="info">
            This link is password-protected. Send the password to the recipient through a
            different channel than the link itself.
          </Banner>
        ) : (
          <Banner kind="warn">
            Anyone with this link can download and decrypt the file — the decryption key is in
            the link itself (after the <span className="mono">#</span>, so it is never sent to
            the server). Share it only with people you trust, and revoke it from{' '}
            <strong>Shared links</strong> when it is no longer needed.
          </Banner>
        )}
      </Modal>
    );
  }

  return (
    <Modal
      title={`Share “${nodeName(node)}”`}
      onClose={onClose}
      dismissible={!busy}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button type="button" className="btn btn-primary" onClick={createLink} disabled={busy} data-autofocus>
            {busy ? <span className="spinner" aria-hidden="true" /> : <IconLink size={16} />}
            Create link
          </button>
        </>
      }
    >
      <div className="row">
        <FileTypeIcon name={meta.name} mime={meta.mime} kind="file" />
        <div style={{ minWidth: 0 }}>
          <div className="file-name">{meta.name}</div>
          <div className="small faint">
            {formatBytes(meta.size)} · encrypted end-to-end for the recipient
          </div>
        </div>
      </div>

      {error && <Banner kind="error">{error}</Banner>}

      <div className="field">
        <label className="label" htmlFor="share-expiry">
          Link expires
        </label>
        <select
          id="share-expiry"
          className="input"
          value={expiry}
          onChange={(e) => setExpiry(e.target.value as ExpiryChoice)}
          disabled={busy}
        >
          <option value="1h">In 1 hour</option>
          <option value="24h">In 24 hours</option>
          <option value="7d">In 7 days</option>
          <option value="30d">In 30 days</option>
          <option value="never">Never</option>
          <option value="custom">Custom date and time…</option>
        </select>
        {expiry === 'never' && (
          <span className="hint">
            The link works until you revoke it. An expiry is safer for most shares.
          </span>
        )}
      </div>

      {expiry === 'custom' && (
        <div className="field">
          <label className="label" htmlFor="share-expiry-custom">
            Expires at
          </label>
          <input
            id="share-expiry-custom"
            type="datetime-local"
            className="input"
            value={customExpiry}
            min={minCustom}
            onChange={(e) => setCustomExpiry(e.target.value)}
            disabled={busy}
          />
        </div>
      )}

      <label className="checkbox-row">
        <input
          type="checkbox"
          checked={usePassword}
          onChange={(e) => setUsePassword(e.target.checked)}
          disabled={busy}
        />
        <span>
          <strong>Require a password</strong>
          <span className="muted" style={{ display: 'block', fontSize: 13.5 }}>
            The recipient must enter it before the file can be decrypted. The link alone is
            then useless.
          </span>
        </span>
      </label>

      {usePassword && (
        <PasswordField
          id="share-password"
          label="Share password"
          value={sharePassword}
          onChange={setSharePassword}
          autoComplete="new-password"
          placeholder="Password for this link"
          hint="Send it separately from the link. It cannot be recovered later."
          disabled={busy}
        />
      )}

      <p className="small faint row" style={{ gap: 7, margin: 0 }}>
        <IconLock size={14} />
        The file stays encrypted on the server; decryption happens in the recipient&apos;s
        browser. <IconCheck size={14} /> You can revoke the link at any time.
      </p>
    </Modal>
  );
}
