import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api, ApiError } from '../api';
import {
  decryptMetadata,
  deriveKeys,
  encryptMetadata,
  generateRecoveryBundle,
  generateSalts,
  unwrapFileKey,
  wrapFileKey,
} from '../crypto';
import type { RewrappedNode, SessionInfo } from '../types';
import { useApp } from '../lib/context';
import {
  describeUserAgent,
  downloadBlob,
  errorMessage,
  formatBytes,
  formatDate,
  formatDateTime,
  formatRelative,
} from '../lib/format';
import { rewrapLocalStores } from '../lib/localStore';
import type { ThemePreference } from '../lib/theme';
import { Banner, ConfirmDialog, CopyButton, EmptyState, Modal, PasswordField } from './ui';
import {
  IconCheck,
  IconDownload,
  IconKey,
  IconLogout,
  IconMonitor,
  IconMoon,
  IconPhone,
  IconRefresh,
  IconShield,
  IconSun,
} from './Icons';

// ------------------------------------------------------------ change password

function ChangePasswordModal({ onClose }: { onClose: () => void }) {
  const { me, masterKey, nodes, pendingUploads, setMasterKey, toast } = useApp();
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [stage, setStage] = useState<'form' | 'working' | 'recovery'>('form');
  const [progress, setProgress] = useState({ done: 0, total: 0 });
  const [error, setError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [recoveryDisplay, setRecoveryDisplay] = useState('');
  const [savedRecovery, setSavedRecovery] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    const errors: Record<string, string> = {};
    if (!currentPassword) errors.current = 'Enter your current password.';
    if (newPassword.length < 10) errors.next = 'Use at least 10 characters.';
    if (newPassword === currentPassword && newPassword) {
      errors.next = 'The new password must be different from the current one.';
    }
    if (confirmPassword !== newPassword) errors.confirm = 'Passwords do not match.';
    setFieldErrors(errors);
    if (Object.keys(errors).length > 0) return;

    const unreadable = nodes.filter((n) => n.meta === null);
    if (unreadable.length > 0) {
      setError(
        `${unreadable.length} item(s) in your vault cannot be decrypted, so they cannot be re-encrypted under a new password. Delete them first, then change your password.`,
      );
      return;
    }

    setStage('working');
    setError(null);
    setProgress({ done: 0, total: nodes.length });
    try {
      const salts = await api.loginStart(me.username);
      const oldKeys = await deriveKeys(currentPassword, salts.authSalt, salts.masterSalt);
      // Verify the current password locally before doing any work: if it can
      // decrypt existing metadata, it is right. (With an empty vault the
      // server's verifier check is the only test.)
      if (nodes.length > 0) {
        const sample = nodes[0];
        try {
          await decryptMetadata(oldKeys.masterKey, sample.record.id, sample.record.metaIv, sample.record.metaCt);
        } catch {
          setStage('form');
          setFieldErrors({ current: 'That is not your current password.' });
          return;
        }
      }

      const newSalts = generateSalts();
      const newKeys = await deriveKeys(newPassword, newSalts.authSalt, newSalts.masterSalt);
      const recovery = await generateRecoveryBundle(newKeys.masterKey);

      // Re-encrypt every metadata record and re-wrap every file key under
      // the new master key. File contents (chunks) are untouched: file keys
      // themselves do not change, only their wrapping.
      const rewrapped: RewrappedNode[] = [];
      for (let i = 0; i < nodes.length; i += 1) {
        const node = nodes[i];
        const meta = node.meta!;
        const enc = await encryptMetadata(newKeys.masterKey, node.record.id, meta);
        let wrappedKey: string | null = null;
        if (node.record.kind === 'file' && node.record.wrappedKey) {
          const fileKey = await unwrapFileKey(oldKeys.masterKey, node.record.wrappedKey);
          wrappedKey = await wrapFileKey(newKeys.masterKey, fileKey);
        }
        rewrapped.push({
          nodeId: node.record.id,
          wrappedKey,
          metaIv: enc.metaIv,
          metaCt: enc.metaCt,
        });
        if (i % 10 === 0 || i === nodes.length - 1) {
          setProgress({ done: i + 1, total: nodes.length });
        }
      }

      await api.changePassword({
        currentVerifier: oldKeys.verifierB64,
        newAuthSalt: newSalts.authSalt,
        newMasterSalt: newSalts.masterSalt,
        newVerifier: newKeys.verifierB64,
        rewrapped,
        recoveryWrap: recovery.recoveryWrap,
        recoverySalt: recovery.recoverySalt,
        recoveryVerifier: recovery.recoveryVerifier,
      });

      // Keep locally stored pending uploads / share links usable.
      await rewrapLocalStores(me.username, masterKey, newKeys.masterKey);
      setMasterKey(newKeys.masterKey);
      setRecoveryDisplay(recovery.display);
      setSavedRecovery(false);
      setStage('recovery');
      toast('success', 'Password changed. Your files were re-encrypted under the new key.');
    } catch (err) {
      setStage('form');
      if (err instanceof ApiError && err.status === 401) {
        setFieldErrors({ current: 'That is not your current password.' });
      } else {
        setError(
          errorMessage(
            err,
            'The password change did not complete. Your old password still works — nothing was changed.',
          ),
        );
      }
    }
  }

  if (stage === 'recovery') {
    return (
      <Modal title="Save your new recovery key" onClose={onClose} dismissible={savedRecovery}>
        <p className="muted" style={{ margin: 0, fontSize: 14.5 }}>
          Changing your password issued a new recovery key. The old one no longer works.
          This new key is shown once:
        </p>
        <div className="recovery-key" aria-label="Your new recovery key">
          {recoveryDisplay}
        </div>
        <div className="row" style={{ gap: 10 }}>
          <CopyButton text={recoveryDisplay} label="Copy key" />
          <button
            type="button"
            className="btn"
            onClick={() =>
              downloadBlob(
                new Blob(
                  [
                    `Umbra recovery key for ${me.username}\n\n${recoveryDisplay}\n\n` +
                      'Keep this somewhere safe and offline. Anyone with this key can ' +
                      'decrypt your files. Without your password and this key, your ' +
                      'files cannot be recovered by anyone.\n',
                  ],
                  { type: 'text/plain' },
                ),
                'umbra-recovery-key.txt',
              )
            }
          >
            <IconDownload size={16} /> Download
          </button>
        </div>
        <label className="checkbox-row">
          <input
            type="checkbox"
            checked={savedRecovery}
            onChange={(e) => setSavedRecovery(e.target.checked)}
          />
          <span>I have saved my new recovery key somewhere safe.</span>
        </label>
        <button
          type="button"
          className="btn btn-primary btn-block"
          disabled={!savedRecovery}
          onClick={onClose}
        >
          Done
        </button>
      </Modal>
    );
  }

  const working = stage === 'working';
  return (
    <Modal
      title="Change password"
      onClose={onClose}
      dismissible={!working}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose} disabled={working}>
            Cancel
          </button>
          <button
            type="submit"
            form="change-password-form"
            className="btn btn-primary"
            disabled={working}
          >
            {working && <span className="spinner" aria-hidden="true" />}
            {working ? 'Re-encrypting…' : 'Change password'}
          </button>
        </>
      }
    >
      <form id="change-password-form" onSubmit={submit} className="stack">
        {error && <Banner kind="error">{error}</Banner>}
        {pendingUploads.length > 0 && (
          <Banner kind="warn">
            You have {pendingUploads.length} unfinished upload
            {pendingUploads.length === 1 ? '' : 's'}. They will be re-encrypted under the
            new password too, but finish or discard any uploads still in progress first —
            a file that completes mid-change would be encrypted under the old password.
          </Banner>
        )}
        <p className="muted" style={{ margin: 0, fontSize: 14.5 }}>
          Your password derives your encryption keys, so changing it re-encrypts the metadata
          and keys for all {nodes.length} item{nodes.length === 1 ? '' : 's'} in your vault
          (file contents are not re-uploaded) and issues a new recovery key. Other signed-in
          devices will need the new password next time they unlock.
        </p>
        <PasswordField
          id="cp-current"
          label="Current password"
          value={currentPassword}
          onChange={setCurrentPassword}
          autoComplete="current-password"
          error={fieldErrors.current}
          disabled={working}
          autoFocus
        />
        <PasswordField
          id="cp-new"
          label="New password"
          value={newPassword}
          onChange={setNewPassword}
          autoComplete="new-password"
          error={fieldErrors.next}
          disabled={working}
          showStrength
        />
        <PasswordField
          id="cp-confirm"
          label="Confirm new password"
          value={confirmPassword}
          onChange={setConfirmPassword}
          autoComplete="new-password"
          error={fieldErrors.confirm}
          disabled={working}
        />
        {working && (
          <div>
            <div
              className="progress"
              role="progressbar"
              aria-valuemin={0}
              aria-valuemax={Math.max(1, progress.total)}
              aria-valuenow={progress.done}
              aria-label="Re-encryption progress"
            >
              <div
                className="progress-bar"
                style={{
                  width: `${progress.total === 0 ? 100 : (progress.done / progress.total) * 100}%`,
                }}
              />
            </div>
            <p className="small faint" style={{ margin: '8px 0 0' }}>
              {progress.total === 0
                ? 'Deriving new keys in your browser…'
                : `Re-encrypting ${progress.done} of ${progress.total} items… keep this tab open.`}
            </p>
          </div>
        )}
      </form>
    </Modal>
  );
}

// -------------------------------------------------------------------- TOTP

function TotpSetupModal({ onClose }: { onClose: () => void }) {
  const { me, setMe, toast } = useApp();
  const [secret, setSecret] = useState<string | null>(null);
  const [otpauthUrl, setOtpauthUrl] = useState('');
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const setup = await api.setupTotp();
        if (!cancelled) {
          setSecret(setup.secret);
          setOtpauthUrl(setup.otpauthUrl);
        }
      } catch (err) {
        if (!cancelled) {
          setError(errorMessage(err, 'Could not start two-factor setup.'));
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  async function confirm(e: FormEvent) {
    e.preventDefault();
    const cleaned = code.replace(/\s/g, '');
    if (!/^\d{6}$/.test(cleaned)) {
      setError('Enter the 6-digit code from your authenticator app.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api.confirmTotp(cleaned);
      setMe({ ...me, totpEnabled: true });
      toast('success', 'Two-factor authentication is on. You will need a code at sign-in.');
      onClose();
    } catch (err) {
      setError(
        err instanceof ApiError
          ? 'That code was not accepted. Make sure the secret was entered correctly and try the next code.'
          : errorMessage(err, 'Could not enable two-factor authentication.'),
      );
    } finally {
      setBusy(false);
    }
  }

  const groupedSecret = secret ? secret.replace(/(.{4})/g, '$1 ').trim() : '';

  return (
    <Modal
      title="Set up two-factor authentication"
      onClose={onClose}
      dismissible={!busy}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button
            type="submit"
            form="totp-setup-form"
            className="btn btn-primary"
            disabled={busy || !secret}
          >
            {busy && <span className="spinner" aria-hidden="true" />}
            Confirm and enable
          </button>
        </>
      }
    >
      <form id="totp-setup-form" onSubmit={confirm} className="stack">
        {error && <Banner kind="error">{error}</Banner>}
        <p className="muted" style={{ margin: 0, fontSize: 14.5 }}>
          Add this secret to your authenticator app (for example Aegis, 1Password, or Google
          Authenticator) as a time-based (TOTP) account, then enter the code it shows.
          Two-factor protects sign-in; it does not change your encryption keys.
        </p>
        {secret === null && !error ? (
          <div className="loading-center" style={{ padding: 28 }}>
            <span className="spinner" aria-hidden="true" />
            <span>Generating a secret…</span>
          </div>
        ) : secret ? (
          <>
            <div className="field">
              <span className="label">Secret key</span>
              <div className="code-box" aria-label="TOTP secret key">
                {groupedSecret}
              </div>
              <div className="row">
                <CopyButton text={secret} label="Copy secret" className="btn btn-sm" />
                {otpauthUrl && <CopyButton text={otpauthUrl} label="Copy otpauth link" className="btn btn-sm" />}
              </div>
              <span className="hint">
                Most apps accept the secret typed or pasted manually. Keep it private — anyone
                with it can generate your sign-in codes.
              </span>
            </div>
            <div className="field">
              <label className="label" htmlFor="totp-confirm-code">
                Code from your app
              </label>
              <input
                id="totp-confirm-code"
                className="input mono"
                style={{ fontSize: 19, letterSpacing: '0.35em', textAlign: 'center' }}
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/[^\d]/g, '').slice(0, 6))}
                inputMode="numeric"
                autoComplete="one-time-code"
                placeholder="000000"
                disabled={busy}
              />
            </div>
          </>
        ) : null}
      </form>
    </Modal>
  );
}

function TotpDisableModal({ onClose }: { onClose: () => void }) {
  const { me, setMe, toast } = useApp();
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!password) {
      setError('Enter your password to confirm.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const salts = await api.loginStart(me.username);
      const { verifierB64 } = await deriveKeys(password, salts.authSalt, salts.masterSalt);
      await api.disableTotp(verifierB64);
      setMe({ ...me, totpEnabled: false });
      toast('success', 'Two-factor authentication is off.');
      onClose();
    } catch (err) {
      setError(
        err instanceof ApiError && err.code === 'totp_invalid'
          ? 'That code was not accepted. Two-factor authentication is still on.'
          : err instanceof ApiError && err.status === 401
            ? 'That password is incorrect.'
            : errorMessage(err, 'Could not disable two-factor authentication.'),
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title="Turn off two-factor authentication?"
      onClose={onClose}
      dismissible={!busy}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose} disabled={busy}>
            Keep it on
          </button>
          <button
            type="submit"
            form="totp-disable-form"
            className="btn btn-danger"
            disabled={busy}
          >
            {busy && <span className="spinner" aria-hidden="true" />}
            Turn off
          </button>
        </>
      }
    >
      <form id="totp-disable-form" onSubmit={submit} className="stack">
        {error && <Banner kind="error">{error}</Banner>}
        <p className="muted" style={{ margin: 0, fontSize: 14.5 }}>
          Sign-in will then need only your password. Enter your password to confirm this is
          you.
        </p>
        <PasswordField
          id="totp-disable-password"
          label="Password"
          value={password}
          onChange={setPassword}
          autoComplete="current-password"
          disabled={busy}
          autoFocus
        />
      </form>
    </Modal>
  );
}

// ------------------------------------------------------------------ settings

interface SettingsPageProps {
  theme: ThemePreference;
  onThemeChange: (pref: ThemePreference) => void;
}

export function SettingsPage({ theme, onThemeChange }: SettingsPageProps) {
  const { me, toast, logout } = useApp();
  const [sessions, setSessions] = useState<SessionInfo[] | null>(null);
  const [sessionsError, setSessionsError] = useState<string | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<SessionInfo | null>(null);
  const [revoking, setRevoking] = useState(false);
  const [revokingOthers, setRevokingOthers] = useState(false);
  const [changePasswordOpen, setChangePasswordOpen] = useState(false);
  const [totpSetupOpen, setTotpSetupOpen] = useState(false);
  const [totpDisableOpen, setTotpDisableOpen] = useState(false);
  const [version, setVersion] = useState<string | null>(null);

  const loadSessions = useCallback(async () => {
    setSessionsError(null);
    try {
      const list = await api.listSessions();
      list.sort((a, b) => {
        if (a.current && !b.current) return -1;
        if (!a.current && b.current) return 1;
        return (b.createdAt || '').localeCompare(a.createdAt || '');
      });
      setSessions(list);
    } catch (err) {
      setSessionsError(errorMessage(err, 'Could not load your sessions.'));
      setSessions(null);
    }
  }, []);

  useEffect(() => {
    void loadSessions();
    api
      .health()
      .then((health) => setVersion(health.version))
      .catch(() => setVersion(null));
  }, [loadSessions]);

  async function revokeSession(session: SessionInfo) {
    setRevoking(true);
    try {
      await api.deleteSession(session.id);
      setSessions((prev) => (prev ? prev.filter((s) => s.id !== session.id) : prev));
      toast('success', 'Session revoked. That device is signed out.');
      setRevokeTarget(null);
    } catch (err) {
      toast('error', errorMessage(err, 'Could not revoke the session.'));
    } finally {
      setRevoking(false);
    }
  }

  async function revokeOtherSessions() {
    if (!sessions) return;
    const others = sessions.filter((s) => !s.current);
    if (others.length === 0) return;
    setRevokingOthers(true);
    try {
      for (const session of others) {
        await api.deleteSession(session.id);
      }
      setSessions((prev) => (prev ? prev.filter((s) => s.current) : prev));
      toast('success', `Signed out ${others.length} other session${others.length === 1 ? '' : 's'}.`);
    } catch (err) {
      toast('error', errorMessage(err, 'Could not revoke every session.'));
      void loadSessions();
    } finally {
      setRevokingOthers(false);
    }
  }

  const quotaPercent = me.quotaBytes > 0 ? Math.min(100, (me.usedBytes / me.quotaBytes) * 100) : 0;
  const otherSessions = sessions?.filter((s) => !s.current) ?? [];

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title">Settings</h1>
          <div className="page-subtitle">Account, security, and appearance.</div>
        </div>
      </div>

      <div className="settings-stack">
        {/* ---------------------------------------------------------- account */}
        <section className="card settings-card" aria-label="Account">
          <h2>Account</h2>
          <dl style={{ margin: '10px 0 0' }}>
            <div className="kv">
              <dt>Username</dt>
              <dd>{me.username}</dd>
            </div>
            <div className="kv">
              <dt>Member since</dt>
              <dd>{formatDate(me.createdAt)}</dd>
            </div>
          </dl>
          <div style={{ marginTop: 16 }}>
            <div className="row" style={{ justifyContent: 'space-between', marginBottom: 8 }}>
              <span className="label">Storage</span>
              <span className="small muted">
                {formatBytes(me.usedBytes)} of {formatBytes(me.quotaBytes)} used (
                {quotaPercent.toFixed(quotaPercent < 1 && me.usedBytes > 0 ? 1 : 0)}%)
              </span>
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
            <p className="small faint" style={{ margin: '8px 0 0' }}>
              Usage counts encrypted data on the server, which is slightly larger than your
              files (an IV and authentication tag per 4 MiB chunk).
            </p>
          </div>
        </section>

        {/* ------------------------------------------------------- appearance */}
        <section className="card settings-card" aria-label="Appearance">
          <h2>Appearance</h2>
          <p className="card-sub">Theme for this browser.</p>
          <div className="segmented" role="group" aria-label="Theme" style={{ marginTop: 16 }}>
            <button
              type="button"
              className={theme === 'system' ? 'active' : ''}
              aria-pressed={theme === 'system'}
              onClick={() => onThemeChange('system')}
            >
              <IconMonitor size={15} /> System
            </button>
            <button
              type="button"
              className={theme === 'light' ? 'active' : ''}
              aria-pressed={theme === 'light'}
              onClick={() => onThemeChange('light')}
            >
              <IconSun size={15} /> Light
            </button>
            <button
              type="button"
              className={theme === 'dark' ? 'active' : ''}
              aria-pressed={theme === 'dark'}
              onClick={() => onThemeChange('dark')}
            >
              <IconMoon size={15} /> Dark
            </button>
          </div>
        </section>

        {/* --------------------------------------------------------- security */}
        <section className="card settings-card" aria-label="Security">
          <h2>Security</h2>
          <p className="card-sub">
            Your password never leaves this browser. It derives the keys that decrypt your
            files; the server only stores a verifier it cannot decrypt anything with.
          </p>

          <div className="session-row" style={{ marginTop: 8 }}>
            <span className="session-icon">
              <IconKey size={19} />
            </span>
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{ fontWeight: 600 }}>Password</div>
              <div className="small muted">
                Changing it re-encrypts your vault keys and issues a new recovery key.
              </div>
            </div>
            <button type="button" className="btn" onClick={() => setChangePasswordOpen(true)}>
              Change password
            </button>
          </div>

          <div className="session-row">
            <span className="session-icon">
              <IconShield size={19} />
            </span>
            <div style={{ flex: 1, minWidth: 0 }}>
              <div className="row" style={{ gap: 8 }}>
                <span style={{ fontWeight: 600 }}>Two-factor authentication</span>
                {me.totpEnabled ? (
                  <span className="badge badge-success">
                    <IconCheck size={12} /> On
                  </span>
                ) : (
                  <span className="badge">Off</span>
                )}
              </div>
              <div className="small muted">
                {me.totpEnabled
                  ? 'A code from your authenticator app is required at sign-in.'
                  : 'Require a code from an authenticator app at sign-in, on top of your password.'}
              </div>
            </div>
            {me.totpEnabled ? (
              <button type="button" className="btn" onClick={() => setTotpDisableOpen(true)}>
                Turn off
              </button>
            ) : (
              <button type="button" className="btn btn-primary" onClick={() => setTotpSetupOpen(true)}>
                Set up
              </button>
            )}
          </div>

          <div className="session-row">
            <span className="session-icon">
              <IconKey size={19} />
            </span>
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{ fontWeight: 600 }}>Recovery key</div>
              <div className="small muted">
                Shown once at registration and re-issued whenever you change your password.
                It wraps a copy of your master key, so keep it offline and separate from your
                password. Without your password <em>and</em> this key, your files cannot be
                recovered by anyone — including the server operator.
              </div>
            </div>
          </div>
        </section>

        {/* --------------------------------------------------------- sessions */}
        <section className="card settings-card" aria-label="Sessions">
          <div className="row">
            <div style={{ flex: 1 }}>
              <h2>Signed-in sessions</h2>
              <p className="card-sub">
                Revoking a session signs that device out. Your encryption keys are never
                stored server-side, so a session alone cannot decrypt files without your
                password.
              </p>
            </div>
            <button type="button" className="btn btn-sm" onClick={() => void loadSessions()}>
              <IconRefresh size={15} /> Refresh
            </button>
          </div>

          {sessionsError ? (
            <div style={{ marginTop: 14 }}>
              <Banner kind="error">{sessionsError}</Banner>
            </div>
          ) : sessions === null ? (
            <div className="loading-center" style={{ padding: 32 }}>
              <span className="spinner" aria-hidden="true" />
              <span>Loading sessions…</span>
            </div>
          ) : sessions.length === 0 ? (
            <EmptyState
              icon={<IconMonitor size={28} />}
              title="No sessions found"
              body="The server did not return any sessions for your account."
            />
          ) : (
            <>
              <div style={{ marginTop: 6 }}>
                {sessions.map((session) => {
                  const mobile = /Android|iPhone|iPad/i.test(session.userAgent ?? '');
                  return (
                    <div key={session.id} className="session-row">
                      <span className="session-icon">
                        {mobile ? <IconPhone size={19} /> : <IconMonitor size={19} />}
                      </span>
                      <div style={{ flex: 1, minWidth: 0 }}>
                        <div className="row" style={{ gap: 8 }}>
                          <span style={{ fontWeight: 600 }}>
                            {describeUserAgent(session.userAgent)}
                          </span>
                          {session.current && <span className="badge badge-accent">This device</span>}
                        </div>
                        <div className="small muted">
                          Signed in {formatRelative(session.createdAt)}
                          {session.lastSeenAt
                            ? ` · last active ${formatRelative(session.lastSeenAt)}`
                            : ''}
                          {session.ip ? ` · ${session.ip}` : ''}
                          {session.expiresAt
                            ? ` · expires ${formatDateTime(session.expiresAt)}`
                            : ''}
                        </div>
                      </div>
                      <button
                        type="button"
                        className="btn btn-sm btn-danger-ghost"
                        disabled={session.current}
                        title={
                          session.current
                            ? 'Use Sign out to end this session'
                            : 'Sign this device out'
                        }
                        onClick={() => setRevokeTarget(session)}
                      >
                        Revoke
                      </button>
                    </div>
                  );
                })}
              </div>
              {otherSessions.length > 0 && (
                <button
                  type="button"
                  className="btn btn-danger-ghost"
                  style={{ marginTop: 14 }}
                  disabled={revokingOthers}
                  onClick={() => void revokeOtherSessions()}
                >
                  {revokingOthers && <span className="spinner" aria-hidden="true" />}
                  Sign out all other sessions ({otherSessions.length})
                </button>
              )}
            </>
          )}
        </section>

        {/* ------------------------------------------------------------ about */}
        <section className="card settings-card" aria-label="About">
          <h2>About this server</h2>
          <dl style={{ margin: '10px 0 0' }}>
            <div className="kv">
              <dt>Umbra version</dt>
              <dd>{version ?? '—'}</dd>
            </div>
            <div className="kv">
              <dt>Encryption</dt>
              <dd>AES-256-GCM, keys derived in your browser (PBKDF2, 600k iterations)</dd>
            </div>
          </dl>
          <button
            type="button"
            className="btn"
            style={{ marginTop: 16 }}
            onClick={() => void logout()}
          >
            <IconLogout size={16} /> Sign out
          </button>
          <p className="small faint" style={{ margin: '10px 0 0' }}>
            Signing out clears your keys from this browser&apos;s memory. You will need your
            password (and two-factor code, if enabled) to get back in.
          </p>
        </section>
      </div>

      {changePasswordOpen && <ChangePasswordModal onClose={() => setChangePasswordOpen(false)} />}
      {totpSetupOpen && <TotpSetupModal onClose={() => setTotpSetupOpen(false)} />}
      {totpDisableOpen && <TotpDisableModal onClose={() => setTotpDisableOpen(false)} />}
      {revokeTarget && (
        <ConfirmDialog
          title="Revoke this session?"
          danger
          busy={revoking}
          confirmLabel="Revoke session"
          onClose={() => setRevokeTarget(null)}
          onConfirm={() => void revokeSession(revokeTarget)}
          body={
            <p style={{ margin: 0 }}>
              {describeUserAgent(revokeTarget.userAgent)}
              {revokeTarget.ip ? ` (${revokeTarget.ip})` : ''} will be signed out
              immediately and will need your password to sign in again.
            </p>
          }
        />
      )}
    </div>
  );
}
