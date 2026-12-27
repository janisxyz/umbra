import { useCallback, useEffect, useState } from 'react';
import { api } from '../api';
import type { AuditEntry } from '../types';
import {
  describeUserAgent,
  errorMessage,
  formatDateTime,
  formatRelative,
  humanizeAction,
} from '../lib/format';
import { EmptyState, LoadingCenter } from './ui';
import { IconActivity, IconRefresh } from './Icons';

export function AuditPage() {
  const [entries, setEntries] = useState<AuditEntry[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const list = await api.listAudit();
      list.sort((a, b) => (b.createdAt || '').localeCompare(a.createdAt || ''));
      setEntries(list);
    } catch (err) {
      setError(errorMessage(err, 'Could not load your activity log.'));
      setEntries(null);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title">Activity</h1>
          <div className="page-subtitle">
            Security-relevant events on your account, as recorded by the server. File names
            and contents never appear here — the server does not know them.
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
            title="Could not load activity"
            body={error}
            action={
              <button type="button" className="btn btn-primary" onClick={() => void load()}>
                Try again
              </button>
            }
          />
        </div>
      ) : entries === null ? (
        <div className="card">
          <LoadingCenter label="Loading activity…" />
        </div>
      ) : entries.length === 0 ? (
        <div className="card">
          <EmptyState
            icon={<IconActivity size={30} />}
            title="No activity recorded yet"
            body="Sign-ins, uploads, share links and security changes on your account will appear here."
          />
        </div>
      ) : (
        <div className="card" style={{ overflowX: 'auto' }}>
          <table className="audit-table">
            <thead>
              <tr>
                <th>Event</th>
                <th>When</th>
                <th className="hide-sm">Device</th>
                <th className="hide-sm">IP address</th>
              </tr>
            </thead>
            <tbody>
              {entries.map((entry) => (
                <tr key={String(entry.id)}>
                  <td style={{ fontWeight: 550 }}>{humanizeAction(entry.action)}</td>
                  <td className="muted" title={formatDateTime(entry.createdAt)}>
                    {formatRelative(entry.createdAt)}
                    <span className="faint"> · {formatDateTime(entry.createdAt)}</span>
                  </td>
                  <td className="hide-sm muted">
                    {entry.userAgent ? describeUserAgent(entry.userAgent) : '—'}
                  </td>
                  <td className="hide-sm muted mono" style={{ fontSize: 13 }}>
                    {entry.ip ?? '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
