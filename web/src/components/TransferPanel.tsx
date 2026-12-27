import type { Transfer } from '../lib/transfers';
import { formatBytes } from '../lib/format';
import { IconCheck, IconDownload, IconRefresh, IconUpload, IconX } from './Icons';

interface TransferPanelProps {
  transfers: Transfer[];
  onCancel: (id: string) => void;
  onRetry: (id: string) => void;
  onDismiss: (id: string) => void;
  onClearFinished: () => void;
}

function statusText(transfer: Transfer): string {
  const percent =
    transfer.size > 0 ? Math.min(100, Math.round((transfer.doneBytes / transfer.size) * 100)) : 100;
  switch (transfer.status) {
    case 'queued':
      return 'Waiting…';
    case 'active':
      return transfer.size === 0
        ? 'Working…'
        : `${formatBytes(transfer.doneBytes)} of ${formatBytes(transfer.size)} · ${percent}%`;
    case 'done':
      return transfer.kind === 'upload' ? 'Uploaded and encrypted' : 'Downloaded and decrypted';
    case 'cancelled':
      return transfer.kind === 'upload'
        ? 'Cancelled — retry resumes where it left off'
        : 'Cancelled';
    case 'error':
      return 'Failed';
  }
}

export function TransferPanel({
  transfers,
  onCancel,
  onRetry,
  onDismiss,
  onClearFinished,
}: TransferPanelProps) {
  if (transfers.length === 0) return null;
  const activeCount = transfers.filter(
    (t) => t.status === 'active' || t.status === 'queued',
  ).length;
  const hasFinished = transfers.some((t) => t.status === 'done');

  return (
    <section className="transfer-panel" aria-label="Transfers">
      <div className="transfer-head">
        {activeCount > 0 ? (
          <>
            <span className="spinner" aria-hidden="true" />
            Transferring {activeCount} file{activeCount === 1 ? '' : 's'}…
          </>
        ) : (
          'Transfers'
        )}
        <div className="spacer" />
        {hasFinished && (
          <button type="button" className="btn btn-sm btn-ghost" onClick={onClearFinished}>
            Clear finished
          </button>
        )}
      </div>
      <div className="transfer-list">
        {transfers.map((transfer) => {
          const percent =
            transfer.status === 'done'
              ? 100
              : transfer.size > 0
                ? Math.min(100, (transfer.doneBytes / transfer.size) * 100)
                : 0;
          return (
            <div key={transfer.id} className="transfer-item">
              <div className="row" style={{ gap: 9 }}>
                <span
                  style={{
                    color:
                      transfer.status === 'done'
                        ? 'var(--success)'
                        : transfer.status === 'error'
                          ? 'var(--danger)'
                          : 'var(--accent-strong)',
                    display: 'flex',
                  }}
                >
                  {transfer.status === 'done' ? (
                    <IconCheck size={17} />
                  ) : transfer.kind === 'upload' ? (
                    <IconUpload size={17} />
                  ) : (
                    <IconDownload size={17} />
                  )}
                </span>
                <span className="transfer-name" title={transfer.name}>
                  {transfer.name}
                </span>
                {(transfer.status === 'active' || transfer.status === 'queued') && (
                  <button
                    type="button"
                    className="icon-btn"
                    style={{ width: 28, height: 28 }}
                    aria-label={`Cancel ${transfer.name}`}
                    onClick={() => onCancel(transfer.id)}
                  >
                    <IconX size={15} />
                  </button>
                )}
                {(transfer.status === 'error' || transfer.status === 'cancelled') && (
                  <>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => onRetry(transfer.id)}
                    >
                      <IconRefresh size={14} /> Retry
                    </button>
                    <button
                      type="button"
                      className="icon-btn"
                      style={{ width: 28, height: 28 }}
                      aria-label={`Dismiss ${transfer.name}`}
                      onClick={() => onDismiss(transfer.id)}
                    >
                      <IconX size={15} />
                    </button>
                  </>
                )}
                {transfer.status === 'done' && (
                  <button
                    type="button"
                    className="icon-btn"
                    style={{ width: 28, height: 28 }}
                    aria-label={`Dismiss ${transfer.name}`}
                    onClick={() => onDismiss(transfer.id)}
                  >
                    <IconX size={15} />
                  </button>
                )}
              </div>
              <div
                className={`progress${transfer.status === 'active' && transfer.size === 0 ? ' indeterminate' : ''}`}
                role="progressbar"
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={Math.round(percent)}
                aria-label={`${transfer.name} progress`}
              >
                <div
                  className={`progress-bar${transfer.status === 'done' ? ' done' : ''}${transfer.status === 'error' ? ' failed' : ''}`}
                  style={{ width: `${percent}%` }}
                />
              </div>
              <div className="transfer-meta">
                {statusText(transfer)}
                {transfer.note && transfer.status === 'active' ? ` · ${transfer.note}` : ''}
              </div>
              {transfer.status === 'error' && transfer.error && (
                <div className="transfer-error">{transfer.error}</div>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
}
