import { useCallback, useEffect, useState } from 'react';
import { api } from '../api';
import type { ShareRecord } from '../types';
import { useApp } from '../lib/context';
import { copyText, errorMessage, formatBytes, formatDateTime, formatRelative } from '../lib/format';
import {
  hasShareLinkPayload,
  loadShareLinkPayload,
  removeShareLinkPayload,
  shareUrl,
} from '../lib/localStore';
import { nodeName } from '../lib/nodes';
import { Banner, ConfirmDialog, EmptyState, FileTypeIcon, LoadingCenter } from './ui';
import { IconCopy, IconLock, IconRefresh, IconShare, IconTrash } from './Icons';

export function SharesPage({ onGoToFiles }: { onGoToFiles: () => void }) {
  const { me, masterKey, nodes, toast } = useApp();
  const [shares, setShares] = useState<ShareRecord[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<ShareRecord | null>(null);
  const [revoking, setRevoking] = useState(false);
  const [copyingId, setCopyingId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const list = await api.listShares();
      list.sort((a, b) => (b.createdAt || '').localeCompare(a.createdAt || ''));
      setShares(list);
    } catch (err) {
      setError(errorMessage(err, 'Could not load your share links.'));
      setShares(null);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function copyLink(share: ShareRecord) {
    setCopyingId(share.id);
    try {
      if (share.passwordProtected) {
        const ok = await copyText(shareUrl(share.shareId));
        toast(ok ? 'success' : 'error', ok ? 'Link copied. Remember to send the password separately.' : 'Copy failed — your browser blocked clipboard access.');
        return;
      }
      const payload = await loadShareLinkPayload(me.username, masterKey, share.shareId);
      if (!payload) {
        toast(
          'error',
          'This link was created in another browser, so its key is not stored here and it cannot be re-copied. Create a new share link for the file instead.',
        );
        return;
      }
      const ok = await copyText(shareUrl(share.shareId, payload));
      toast(ok ? 'success' : 'error', ok ? 'Link copied.' : 'Copy failed — your browser blocked clipboard access.');
    } finally {
      setCopyingId(null);
    }
  }

  async function revoke() {
    if (!revokeTarget) return;
    setRevoking(true);
    try {
      await api.deleteShare(revokeTarget.id);
      removeShareLinkPayload(revokeTarget.shareId);
      setShares((prev) => (prev ? prev.filter((s) => s.id !== revokeTarget.id) : prev));
      toast('success', 'Share link revoked. It no longer works.');
      setRevokeTarget(null);
    } catch (err) {
      toast('error', errorMessage(err, 'Could not revoke the link.'));
    } finally {
      setRevoking(false);
    }
  }

  const nodeFor = (share: ShareRecord) => nodes.find((n) => n.record.id === share.nodeId);

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title">Shared links</h1>
          <div className="page-subtitle">
            Links you have created. Anyone holding a link can download the file until it
            expires or you revoke it.
          </div>
        </div>
        <div className="spacer" />
        <button type="button" className="btn" onClick={() => void load()}>
          <IconRefresh size={16} /> Refresh
        </button>
      </div>

      {error ? (
        <div className="card">
          <EmptyState
            icon={<IconRefresh size={30} />}
            title="Could not load share links"
            body={error}
            action={
              <button type="button" className="btn btn-primary" onClick={() => void load()}>
                Try again
              </button>
            }
          />
        </div>
      ) : shares === null ? (
        <div className="card">
          <LoadingCenter label="Loading your share links…" />
        </div>
      ) : shares.length === 0 ? (
        <div className="card">
          <EmptyState
            icon={<IconShare size={30} />}
            title="No share links yet"
            body="Share a file from My files to create an encrypted link. You choose when it expires and whether it needs a password, and you can revoke it at any time."
            action={
              <button type="button" className="btn btn-primary" onClick={onGoToFiles}>
                Go to my files
              </button>
            }
          />
        </div>
      ) : (
        <div className="card" style={{ overflowX: 'auto' }}>
          <table className="file-table">
            <thead>
              <tr>
                <th>File</th>
                <th className="hide-sm">Created</th>
                <th>Expires</th>
                <th className="hide-sm">Protection</th>
                <th aria-label="Actions" style={{ width: 190 }} />
              </tr>
            </thead>
            <tbody>
              {shares.map((share) => {
                const node = nodeFor(share);
                const expired =
                  share.expiresAt !== null && new Date(share.expiresAt).getTime() <= Date.now();
                const copyable =
                  share.passwordProtected || hasShareLinkPayload(me.username, share.shareId);
                return (
                  <tr key={share.id}>
                    <td>
                      <div className="file-name-cell">
                        <FileTypeIcon
                          name={node ? nodeName(node) : ''}
                          mime={node?.meta?.mime ?? ''}
                          kind="file"
                          broken={!node}
                        />
                        <div style={{ minWidth: 0 }}>
                          <span className="file-name">
                            {node ? nodeName(node) : 'File no longer exists'}
                          </span>
                          <div className="file-path">
                            {node?.meta ? formatBytes(node.meta.size) : 'The shared file was deleted'}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td className="hide-sm muted" title={formatDateTime(share.createdAt)}>
                      {share.createdAt ? formatRelative(share.createdAt) : '—'}
                    </td>
                    <td>
                      {expired ? (
                        <span className="badge badge-danger">Expired</span>
                      ) : share.expiresAt ? (
                        <span title={formatDateTime(share.expiresAt)}>
                          {formatRelative(share.expiresAt)}
                        </span>
                      ) : (
                        <span className="badge badge-warning">Never</span>
                      )}
                    </td>
                    <td className="hide-sm">
                      {share.passwordProtected ? (
                        <span className="badge badge-accent">
                          <IconLock size={12} /> Password
                        </span>
                      ) : (
                        <span className="badge">Link only</span>
                      )}
                    </td>
                    <td>
                      <div className="row" style={{ gap: 6, justifyContent: 'flex-end' }}>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={expired || copyingId === share.id}
                          title={
                            copyable
                              ? 'Copy the full share link'
                              : 'Created in another browser — the link key is not stored here, so it cannot be re-copied. Create a new link instead.'
                          }
                          onClick={() => void copyLink(share)}
                        >
                          <IconCopy size={14} /> Copy link
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger-ghost"
                          onClick={() => setRevokeTarget(share)}
                        >
                          <IconTrash size={14} /> Revoke
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <div style={{ marginTop: 16 }}>
        <Banner kind="info">
          Link keys are never stored on the server. For links created in this browser, Umbra
          keeps an encrypted copy of the key locally so you can copy the link again; links
          created elsewhere cannot be re-copied, only revoked.
        </Banner>
      </div>

      {revokeTarget && (
        <ConfirmDialog
          title="Revoke this share link?"
          danger
          busy={revoking}
          confirmLabel="Revoke link"
          onClose={() => setRevokeTarget(null)}
          onConfirm={() => void revoke()}
          body={
            <p style={{ margin: 0 }}>
              The link for “
              {nodeFor(revokeTarget) ? nodeName(nodeFor(revokeTarget)!) : 'this file'}” stops
              working immediately for everyone who has it. The file itself is not deleted, and
              you can create a new link at any time.
            </p>
          }
        />
      )}
    </div>
  );
}
