import { useRef, useState, type FormEvent } from 'react';
import { api, ApiError } from '../api';
import {
  decryptMetadata,
  deriveKeys,
  deriveRecoveryVerifier,
  encryptMetadata,
  generateRecoveryBundle,
  generateSalts,
  unwrapFileKey,
  unwrapMasterKeyWithRecovery,
  wrapFileKey,
} from '../crypto';
import type { NodeMetadata, NodeRecord, RecoveryResetRequest, User } from '../types';
import { rewrapLocalStores } from '../lib/localStore';
import { downloadBlob, errorMessage } from '../lib/format';
import type { ThemePreference } from '../lib/theme';
import { Banner, CopyButton, PasswordField } from './ui';
import { IconDownload, IconKey, IconLock, IconMoon, IconShield, IconSun } from './Icons';
import { LogoMark } from './Icons';

export type AuthMode = 'login' | 'register' | 'unlock';

interface AuthScreenProps {
  initialMode: AuthMode;
  /** Set in unlock mode: the session cookie is still valid, keys are not. */
  unlockUsername?: string;
  theme: ThemePreference;
  onThemeChange: (pref: ThemePreference) => void;
  onAuthenticated: (user: User, masterKey: CryptoKey) => void;
  onSignOut: () => void;
}

const USERNAME_RE = /^[a-zA-Z0-9_.-]{3,32}$/;
const MIN_PASSWORD_LENGTH = 10;

interface PendingLogin {
  username: string;
  verifier: string;
  masterKey: CryptoKey;
}

interface PendingRegistration {
  user: User;
  masterKey: CryptoKey;
  recoveryDisplay: string;
}

/** In-progress forgot-password recovery, held only in memory. */
interface RecoverySession {
  username: string;
  recoveryWrap: string;
  recoverySalt: string;
  oldMasterKey?: CryptoKey;
  /** Old recovery verifier (proof of possession). */
  recoveryVerifier?: string;
  recoveryToken?: string;
  /** Nodes returned by recovery/verify, already decrypted locally. */
  nodes?: { record: NodeRecord; meta: NodeMetadata }[];
}

interface PendingRecoveryReset {
  username: string;
  oldMasterKey: CryptoKey;
  newMasterKey: CryptoKey;
  newRecoveryDisplay: string;
  request: RecoveryResetRequest;
}

export function AuthScreen({
  initialMode,
  unlockUsername,
  theme,
  onThemeChange,
  onAuthenticated,
  onSignOut,
}: AuthScreenProps) {
  const [mode, setMode] = useState<AuthMode>(initialMode);
  const [username, setUsername] = useState(unlockUsername ?? '');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [acknowledged, setAcknowledged] = useState(false);
  const [totpCode, setTotpCode] = useState('');
  const [stage, setStage] = useState<
    | 'credentials'
    | 'totp'
    | 'recovery'
    | 'forgot-username'
    | 'forgot-key'
    | 'forgot-password'
    | 'forgot-newkey'
  >('credentials');
  const [busy, setBusy] = useState(false);
  const [busyLabel, setBusyLabel] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [savedRecovery, setSavedRecovery] = useState(false);
  const [recoveryKeyInput, setRecoveryKeyInput] = useState('');
  const [recoveryNewPassword, setRecoveryNewPassword] = useState('');
  const [recoveryConfirmPassword, setRecoveryConfirmPassword] = useState('');

  const pendingLogin = useRef<PendingLogin | null>(null);
  const pendingRegistration = useRef<PendingRegistration | null>(null);
  const recoverySession = useRef<RecoverySession | null>(null);
  const pendingRecoveryReset = useRef<PendingRecoveryReset | null>(null);

  const switchMode = (next: AuthMode) => {
    setMode(next);
    setStage('credentials');
    setError(null);
    setFieldErrors({});
    setPassword('');
    setConfirmPassword('');
    setTotpCode('');
    pendingLogin.current = null;
  };

  async function finishLogin(pending: PendingLogin, totp?: string) {
    const { user } = await api.login({
      username: pending.username,
      verifier: pending.verifier,
      ...(totp ? { totp } : {}),
    });
    onAuthenticated(user, pending.masterKey);
  }

  async function handleLoginSubmit(e: FormEvent) {
    e.preventDefault();
    const name = mode === 'unlock' ? (unlockUsername ?? username) : username.trim();
    const errors: Record<string, string> = {};
    if (!name) errors.username = 'Enter your username.';
    if (!password) errors.password = 'Enter your password.';
    setFieldErrors(errors);
    if (Object.keys(errors).length > 0) return;

    setBusy(true);
    setError(null);
    setBusyLabel('Deriving keys in your browser…');
    try {
      const salts = await api.loginStart(name);
      const { masterKey, verifierB64 } = await deriveKeys(
        password,
        salts.authSalt,
        salts.masterSalt,
      );
      const pending: PendingLogin = { username: name, verifier: verifierB64, masterKey };
      pendingLogin.current = pending;
      setBusyLabel('Signing in…');
      await finishLogin(pending);
    } catch (err) {
      if (err instanceof ApiError && err.code === 'totp_required') {
        setStage('totp');
        setTotpCode('');
      } else if (err instanceof ApiError && err.status === 401) {
        setError('Incorrect username or password.');
      } else {
        setError(errorMessage(err, 'Could not sign in. Please try again.'));
      }
    } finally {
      setBusy(false);
      setBusyLabel('');
    }
  }

  async function handleTotpSubmit(e: FormEvent) {
    e.preventDefault();
    const pending = pendingLogin.current;
    if (!pending) {
      setStage('credentials');
      return;
    }
    const code = totpCode.replace(/\s/g, '');
    if (!/^\d{6}$/.test(code)) {
      setFieldErrors({ totp: 'Enter the 6-digit code from your authenticator app.' });
      return;
    }
    setBusy(true);
    setError(null);
    setFieldErrors({});
    try {
      await finishLogin(pending, code);
    } catch (err) {
      if (err instanceof ApiError && (err.code === 'totp_invalid' || err.status === 401)) {
        setFieldErrors({ totp: 'That code was not accepted. Check the time on your device and try the next code.' });
      } else {
        setError(errorMessage(err, 'Could not verify the code. Please try again.'));
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleRegisterSubmit(e: FormEvent) {
    e.preventDefault();
    const name = username.trim();
    const errors: Record<string, string> = {};
    if (!USERNAME_RE.test(name)) {
      errors.username = 'Use 3–32 characters: letters, numbers, dot, dash or underscore.';
    }
    if (password.length < MIN_PASSWORD_LENGTH) {
      errors.password = `Use at least ${MIN_PASSWORD_LENGTH} characters. This password is the only thing protecting your files.`;
    }
    if (confirmPassword !== password) {
      errors.confirm = 'Passwords do not match.';
    }
    if (!acknowledged) {
      errors.ack = 'Please confirm you understand there is no password reset.';
    }
    setFieldErrors(errors);
    if (Object.keys(errors).length > 0) return;

    setBusy(true);
    setError(null);
    setBusyLabel('Generating your keys in your browser…');
    try {
      const salts = generateSalts();
      const { masterKey, verifierB64 } = await deriveKeys(
        password,
        salts.authSalt,
        salts.masterSalt,
      );
      const recovery = await generateRecoveryBundle(masterKey);
      setBusyLabel('Creating your account…');
      const { user } = await api.register({
        username: name,
        authSalt: salts.authSalt,
        masterSalt: salts.masterSalt,
        verifier: verifierB64,
        recoveryWrap: recovery.recoveryWrap,
        recoverySalt: recovery.recoverySalt,
        recoveryVerifier: recovery.recoveryVerifier,
      });
      pendingRegistration.current = { user, masterKey, recoveryDisplay: recovery.display };
      setSavedRecovery(false);
      setStage('recovery');
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setFieldErrors({ username: 'That username is already taken.' });
      } else if (err instanceof ApiError && err.status === 403) {
        setError('Registration is closed on this server. If you already have an account, sign in instead.');
      } else {
        setError(errorMessage(err, 'Could not create your account. Please try again.'));
      }
    } finally {
      setBusy(false);
      setBusyLabel('');
    }
  }

  // ------------------------------------------------- forgot-password flow
  function startForgotPassword() {
    setStage('forgot-username');
    setError(null);
    setFieldErrors({});
    setPassword('');
    setRecoveryKeyInput('');
    setRecoveryNewPassword('');
    setRecoveryConfirmPassword('');
    recoverySession.current = null;
    pendingRecoveryReset.current = null;
    if (unlockUsername) setUsername(unlockUsername);
  }

  function cancelForgotPassword() {
    setStage('credentials');
    setError(null);
    setFieldErrors({});
    setRecoveryKeyInput('');
    setRecoveryNewPassword('');
    setRecoveryConfirmPassword('');
    recoverySession.current = null;
    pendingRecoveryReset.current = null;
  }

  async function handleForgotUsernameSubmit(e: FormEvent) {
    e.preventDefault();
    const name = username.trim();
    if (!name) {
      setFieldErrors({ username: 'Enter your username.' });
      return;
    }
    setBusy(true);
    setError(null);
    setFieldErrors({});
    setBusyLabel('Looking up your recovery key…');
    try {
      const start = await api.recoveryStart(name);
      if (!start.recoveryWrap || !start.recoverySalt) {
        setError(
          'No recovery key is available for that account. Without your password or recovery key, your files cannot be recovered.',
        );
        return;
      }
      recoverySession.current = {
        username: name,
        recoveryWrap: start.recoveryWrap,
        recoverySalt: start.recoverySalt,
      };
      setRecoveryKeyInput('');
      setStage('forgot-key');
    } catch (err) {
      setError(errorMessage(err, 'Could not start recovery. Please try again.'));
    } finally {
      setBusy(false);
      setBusyLabel('');
    }
  }

  async function handleForgotKeySubmit(e: FormEvent) {
    e.preventDefault();
    const session = recoverySession.current;
    if (!session) {
      setStage('forgot-username');
      return;
    }
    if (!recoveryKeyInput.trim()) {
      setFieldErrors({ recoveryKey: 'Enter your recovery key.' });
      return;
    }
    setBusy(true);
    setError(null);
    setFieldErrors({});
    setBusyLabel('Checking your recovery key in your browser…');
    try {
      // Unwrap locally first: a wrong key fails here and never reaches
      // the server. The key itself is never sent; only its derived
      // verifier proves possession.
      let oldMasterKey: CryptoKey;
      try {
        oldMasterKey = await unwrapMasterKeyWithRecovery(
          recoveryKeyInput,
          session.recoveryWrap,
        );
      } catch {
        setFieldErrors({
          recoveryKey:
            'That recovery key did not unlock this account. Check it for typos and try again.',
        });
        return;
      }
      const recoveryVerifier = await deriveRecoveryVerifier(
        recoveryKeyInput,
        session.recoverySalt,
      );
      setBusyLabel('Verifying with the server…');
      const verified = await api.recoveryVerify(session.username, recoveryVerifier);
      // Decrypt every node's metadata now: if anything cannot be read
      // under the recovered master key, abort rather than rewrap a
      // partial vault and lose the rest.
      const nodes: { record: NodeRecord; meta: NodeMetadata }[] = [];
      for (const record of verified.nodes) {
        const meta = await decryptMetadata(
          oldMasterKey,
          record.id,
          record.metaIv,
          record.metaCt,
        );
        if (record.kind === 'file' && !record.wrappedKey) {
          throw new Error('A file in your vault is missing its wrapped key.');
        }
        nodes.push({ record, meta });
      }
      session.oldMasterKey = oldMasterKey;
      session.recoveryVerifier = recoveryVerifier;
      session.recoveryToken = verified.recoveryToken;
      session.nodes = nodes;
      setRecoveryKeyInput('');
      setStage('forgot-password');
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        setFieldErrors({
          recoveryKey: 'The server did not accept that recovery key. Please try again.',
        });
      } else {
        setError(
          errorMessage(
            err,
            'Recovery could not be verified, or part of your vault could not be decrypted. Nothing was changed.',
          ),
        );
      }
    } finally {
      setBusy(false);
      setBusyLabel('');
    }
  }

  async function handleForgotPasswordSubmit(e: FormEvent) {
    e.preventDefault();
    const session = recoverySession.current;
    if (!session?.oldMasterKey || !session.recoveryVerifier || !session.nodes) {
      setStage('forgot-username');
      return;
    }
    const errors: Record<string, string> = {};
    if (recoveryNewPassword.length < MIN_PASSWORD_LENGTH) {
      errors.next = `Use at least ${MIN_PASSWORD_LENGTH} characters. This password is the only thing protecting your files.`;
    }
    if (recoveryConfirmPassword !== recoveryNewPassword) {
      errors.confirm = 'Passwords do not match.';
    }
    setFieldErrors(errors);
    if (Object.keys(errors).length > 0) return;

    setBusy(true);
    setError(null);
    setBusyLabel('Deriving new keys in your browser…');
    try {
      const newSalts = generateSalts();
      const newKeys = await deriveKeys(
        recoveryNewPassword,
        newSalts.authSalt,
        newSalts.masterSalt,
      );
      // Re-encrypt all metadata and re-wrap all file keys under the new
      // master key; file contents (chunks) are untouched.
      const rewrapped = [];
      for (let i = 0; i < session.nodes.length; i += 1) {
        const { record, meta } = session.nodes[i];
        const enc = await encryptMetadata(newKeys.masterKey, record.id, meta);
        let wrappedKey: string | null = null;
        if (record.kind === 'file' && record.wrappedKey) {
          const fileKey = await unwrapFileKey(session.oldMasterKey, record.wrappedKey);
          wrappedKey = await wrapFileKey(newKeys.masterKey, fileKey);
        }
        rewrapped.push({
          nodeId: record.id,
          wrappedKey,
          metaIv: enc.metaIv,
          metaCt: enc.metaCt,
        });
        if (i % 25 === 0) {
          setBusyLabel(`Re-encrypting your vault… ${i + 1} of ${session.nodes.length}`);
        }
      }
      const bundle = await generateRecoveryBundle(newKeys.masterKey);
      pendingRecoveryReset.current = {
        username: session.username,
        oldMasterKey: session.oldMasterKey,
        newMasterKey: newKeys.masterKey,
        newRecoveryDisplay: bundle.display,
        request: {
          username: session.username,
          recoveryVerifier: session.recoveryVerifier,
          ...(session.recoveryToken
            ? { recoveryToken: session.recoveryToken }
            : {}),
          newAuthSalt: newSalts.authSalt,
          newMasterSalt: newSalts.masterSalt,
          newVerifier: newKeys.verifierB64,
          rewrapped,
          newRecoveryWrap: bundle.recoveryWrap,
          newRecoverySalt: bundle.recoverySalt,
          newRecoveryVerifier: bundle.recoveryVerifier,
        },
      };
      setRecoveryNewPassword('');
      setRecoveryConfirmPassword('');
      setSavedRecovery(false);
      setStage('forgot-newkey');
    } catch (err) {
      setError(
        errorMessage(
          err,
          'Could not prepare the password reset. Nothing was changed — please try again.',
        ),
      );
    } finally {
      setBusy(false);
      setBusyLabel('');
    }
  }

  async function handleForgotResetSubmit() {
    const pending = pendingRecoveryReset.current;
    if (!pending) {
      setStage('forgot-username');
      return;
    }
    setBusy(true);
    setError(null);
    setBusyLabel('Finishing recovery…');
    try {
      const { user: resetUser } = await api.recoveryReset(pending.request);
      const user =
        resetUser && typeof resetUser.username === 'string'
          ? resetUser
          : await api.getMe();
      // Keep locally stored pending uploads / share links usable.
      try {
        await rewrapLocalStores(pending.username, pending.oldMasterKey, pending.newMasterKey);
      } catch {
        // Best effort only; the account itself is already recovered.
      }
      recoverySession.current = null;
      pendingRecoveryReset.current = null;
      onAuthenticated(user, pending.newMasterKey);
    } catch (err) {
      // Keep the exact same pending reset (and the recovery key already
      // shown) so a retry cannot invalidate the key the user just saved.
      setError(
        errorMessage(
          err,
          'The reset did not complete. Your saved new recovery key is still the right one — try again.',
        ),
      );
    } finally {
      setBusy(false);
      setBusyLabel('');
    }
  }

  const dark = theme === 'dark';
  const themeButton = (
    <button
      type="button"
      className="icon-btn auth-theme"
      aria-label={dark ? 'Switch to light theme' : 'Switch to dark theme'}
      onClick={() => onThemeChange(dark ? 'light' : 'dark')}
    >
      {dark ? <IconSun size={19} /> : <IconMoon size={19} />}
    </button>
  );

  // ---------------------------------------------------------- recovery step
  if (stage === 'recovery' && pendingRegistration.current) {
    const { user, masterKey, recoveryDisplay } = pendingRegistration.current;
    return (
      <div className="auth-page">
        {themeButton}
        <div className="auth-wrap">
          <div className="auth-brand">
            <span className="logo-mark">
              <LogoMark size={28} />
            </span>
            <h1>Save your recovery key</h1>
            <p>
              This is shown once and never stored anywhere we can retrieve it. It is the only
              way back into your files if you forget your password.
            </p>
          </div>
          <div className="auth-card stack">
            <div className="recovery-key" aria-label="Your recovery key">
              {recoveryDisplay}
            </div>
            <div className="row" style={{ gap: 10 }}>
              <CopyButton text={recoveryDisplay} label="Copy key" className="btn" />
              <button
                type="button"
                className="btn"
                onClick={() =>
                  downloadBlob(
                    new Blob(
                      [
                        `Umbra recovery key for ${user.username}\n\n${recoveryDisplay}\n\n` +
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
            <Banner kind="warn">
              Store it offline — a password manager or a printed copy. Do not keep it in the
              same place as your password, and do not close this tab until you have saved it.
            </Banner>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={savedRecovery}
                onChange={(e) => setSavedRecovery(e.target.checked)}
              />
              <span>I have saved my recovery key somewhere safe.</span>
            </label>
            <button
              type="button"
              className="btn btn-primary btn-block btn-lg"
              disabled={!savedRecovery}
              onClick={() => onAuthenticated(user, masterKey)}
            >
              Continue to my files
            </button>
          </div>
        </div>
      </div>
    );
  }


  // -------------------------------------------------- forgot-password steps
  if (stage.startsWith('forgot-')) {
    const headings: Record<string, { title: string; body: string }> = {
      'forgot-username': {
        title: 'Recover your account',
        body: 'Enter your username, then your recovery key. Recovery sets a new password and issues a new recovery key; the old password and old recovery key stop working, and two-factor authentication is turned off so you can set it up again.',
      },
      'forgot-key': {
        title: 'Enter your recovery key',
        body: 'The key is checked in your browser and never sent to the server. Dashes, spaces and letter case do not matter.',
      },
      'forgot-password': {
        title: 'Choose a new password',
        body: 'Your recovery key checked out and your vault was decrypted in this browser. Choose a new password; everything will be re-encrypted under it.',
      },
      'forgot-newkey': {
        title: 'Save your new recovery key',
        body: 'Recovery issues a new recovery key and invalidates the old one. This new key is shown once — save it before finishing.',
      },
    };
    const heading = headings[stage];
    return (
      <div className="auth-page">
        {themeButton}
        <div className="auth-wrap">
          <div className="auth-brand">
            <span className="logo-mark">
              <LogoMark size={28} />
            </span>
            <h1>{heading.title}</h1>
            <p>{heading.body}</p>
          </div>

          {stage === 'forgot-username' && (
            <form className="auth-card stack" onSubmit={handleForgotUsernameSubmit} noValidate>
              {error && <Banner kind="error">{error}</Banner>}
              <div className="field">
                <label className="label" htmlFor="forgot-username">
                  Username
                </label>
                <input
                  id="forgot-username"
                  className={`input${fieldErrors.username ? ' invalid' : ''}`}
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  autoComplete="username"
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  disabled={busy}
                  autoFocus
                />
                {fieldErrors.username && (
                  <span className="field-error">{fieldErrors.username}</span>
                )}
              </div>
              <button type="submit" className="btn btn-primary btn-block btn-lg" disabled={busy}>
                {busy ? (
                  <>
                    <span className="spinner" aria-hidden="true" />
                    {busyLabel || 'Working…'}
                  </>
                ) : (
                  <>
                    <IconKey size={17} /> Continue
                  </>
                )}
              </button>
              <button
                type="button"
                className="btn btn-ghost btn-block"
                disabled={busy}
                onClick={cancelForgotPassword}
              >
                Back to sign in
              </button>
            </form>
          )}

          {stage === 'forgot-key' && (
            <form className="auth-card stack" onSubmit={handleForgotKeySubmit} noValidate>
              {error && <Banner kind="error">{error}</Banner>}
              <div className="field">
                <label className="label" htmlFor="forgot-recovery-key">
                  Recovery key for {recoverySession.current?.username}
                </label>
                <textarea
                  id="forgot-recovery-key"
                  className={`input mono${fieldErrors.recoveryKey ? ' invalid' : ''}`}
                  style={{ minHeight: 84, resize: 'vertical', wordBreak: 'break-all' }}
                  value={recoveryKeyInput}
                  onChange={(e) => setRecoveryKeyInput(e.target.value)}
                  autoComplete="off"
                  autoCapitalize="characters"
                  autoCorrect="off"
                  spellCheck={false}
                  placeholder="ABCD-EFGH-IJKL-…"
                  disabled={busy}
                  autoFocus
                />
                {fieldErrors.recoveryKey && (
                  <span className="field-error">{fieldErrors.recoveryKey}</span>
                )}
                <span className="hint">
                  This is the key shown once when you registered (or last changed your
                  password). Anyone holding it can decrypt your files, so never share it.
                </span>
              </div>
              <button type="submit" className="btn btn-primary btn-block btn-lg" disabled={busy}>
                {busy ? (
                  <>
                    <span className="spinner" aria-hidden="true" />
                    {busyLabel || 'Working…'}
                  </>
                ) : (
                  <>
                    <IconLock size={17} /> Verify recovery key
                  </>
                )}
              </button>
              <button
                type="button"
                className="btn btn-ghost btn-block"
                disabled={busy}
                onClick={cancelForgotPassword}
              >
                Back to sign in
              </button>
            </form>
          )}

          {stage === 'forgot-password' && (
            <form className="auth-card stack" onSubmit={handleForgotPasswordSubmit} noValidate>
              {error && <Banner kind="error">{error}</Banner>}
              <Banner kind="success">
                Recovery key verified
                {recoverySession.current?.nodes
                  ? ` — ${recoverySession.current.nodes.length} item${recoverySession.current.nodes.length === 1 ? '' : 's'} decrypted in this browser.`
                  : '.'}
              </Banner>
              <PasswordField
                id="forgot-new-password"
                label="New password"
                value={recoveryNewPassword}
                onChange={setRecoveryNewPassword}
                autoComplete="new-password"
                placeholder="Choose a strong password"
                error={fieldErrors.next}
                disabled={busy}
                autoFocus
                showStrength
              />
              <PasswordField
                id="forgot-confirm-password"
                label="Confirm new password"
                value={recoveryConfirmPassword}
                onChange={setRecoveryConfirmPassword}
                autoComplete="new-password"
                placeholder="Repeat your new password"
                error={fieldErrors.confirm}
                disabled={busy}
              />
              <button type="submit" className="btn btn-primary btn-block btn-lg" disabled={busy}>
                {busy ? (
                  <>
                    <span className="spinner" aria-hidden="true" />
                    {busyLabel || 'Working…'}
                  </>
                ) : (
                  <>
                    <IconKey size={17} /> Re-encrypt under new password
                  </>
                )}
              </button>
              <button
                type="button"
                className="btn btn-ghost btn-block"
                disabled={busy}
                onClick={cancelForgotPassword}
              >
                Cancel recovery
              </button>
            </form>
          )}

          {stage === 'forgot-newkey' && pendingRecoveryReset.current && (
            <div className="auth-card stack">
              {error && <Banner kind="error">{error}</Banner>}
              <div className="recovery-key" aria-label="Your new recovery key">
                {pendingRecoveryReset.current.newRecoveryDisplay}
              </div>
              <div className="row" style={{ gap: 10 }}>
                <CopyButton
                  text={pendingRecoveryReset.current.newRecoveryDisplay}
                  label="Copy key"
                  className="btn"
                />
                <button
                  type="button"
                  className="btn"
                  onClick={() =>
                    downloadBlob(
                      new Blob(
                        [
                          `Umbra recovery key for ${pendingRecoveryReset.current?.username}\n\n${pendingRecoveryReset.current?.newRecoveryDisplay}\n\n` +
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
              <Banner kind="warn">
                Store it offline, separate from your new password. Finishing recovery signs
                out your other sessions and turns off two-factor authentication.
              </Banner>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={savedRecovery}
                  onChange={(e) => setSavedRecovery(e.target.checked)}
                  disabled={busy}
                />
                <span>I have saved my new recovery key somewhere safe.</span>
              </label>
              <button
                type="button"
                className="btn btn-primary btn-block btn-lg"
                disabled={!savedRecovery || busy}
                onClick={() => void handleForgotResetSubmit()}
              >
                {busy ? (
                  <>
                    <span className="spinner" aria-hidden="true" />
                    {busyLabel || 'Working…'}
                  </>
                ) : (
                  'Finish recovery and open my files'
                )}
              </button>
            </div>
          )}
        </div>
      </div>
    );
  }

  // --------------------------------------------------------------- TOTP step
  if (stage === 'totp') {
    return (
      <div className="auth-page">
        {themeButton}
        <div className="auth-wrap">
          <div className="auth-brand">
            <span className="logo-mark">
              <LogoMark size={28} />
            </span>
            <h1>Two-factor authentication</h1>
            <p>Enter the 6-digit code from your authenticator app to finish signing in.</p>
          </div>
          <form className="auth-card stack" onSubmit={handleTotpSubmit}>
            {error && <Banner kind="error">{error}</Banner>}
            <div className="field">
              <label className="label" htmlFor="totp-code">
                Authentication code
              </label>
              <input
                id="totp-code"
                className={`input mono${fieldErrors.totp ? ' invalid' : ''}`}
                style={{ fontSize: 20, letterSpacing: '0.35em', textAlign: 'center' }}
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value.replace(/[^\d]/g, '').slice(0, 6))}
                inputMode="numeric"
                autoComplete="one-time-code"
                placeholder="000000"
                autoFocus
                disabled={busy}
              />
              {fieldErrors.totp && <span className="field-error">{fieldErrors.totp}</span>}
            </div>
            <button type="submit" className="btn btn-primary btn-block btn-lg" disabled={busy}>
              {busy ? <span className="spinner" aria-hidden="true" /> : <IconShield size={17} />}
              Verify and sign in
            </button>
            <button
              type="button"
              className="btn btn-ghost btn-block"
              disabled={busy}
              onClick={() => {
                setStage('credentials');
                setError(null);
                setFieldErrors({});
                pendingLogin.current = null;
              }}
            >
              Back
            </button>
          </form>
        </div>
      </div>
    );
  }

  // -------------------------------------------------------- login / register
  const isRegister = mode === 'register';
  const isUnlock = mode === 'unlock';
  return (
    <div className="auth-page">
      {themeButton}
      <div className="auth-wrap">
        <div className="auth-brand">
          <span className="logo-mark">
            <LogoMark size={28} />
          </span>
          <h1>{isRegister ? 'Create your account' : isUnlock ? 'Welcome back' : 'Sign in to Umbra'}</h1>
          <p>
            {isUnlock
              ? `You are signed in as ${unlockUsername}, but your encryption keys are never stored — enter your password to unlock your files.`
              : 'Your files are encrypted in your browser. The server never sees your password, your file names, or your data.'}
          </p>
        </div>

        <form
          className="auth-card stack"
          onSubmit={isRegister ? handleRegisterSubmit : handleLoginSubmit}
          noValidate
        >
          {error && <Banner kind="error">{error}</Banner>}

          {!isUnlock && (
            <div className="field">
              <label className="label" htmlFor="auth-username">
                Username
              </label>
              <input
                id="auth-username"
                className={`input${fieldErrors.username ? ' invalid' : ''}`}
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                autoComplete="username"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                placeholder="e.g. ada"
                disabled={busy}
                autoFocus
              />
              {fieldErrors.username && <span className="field-error">{fieldErrors.username}</span>}
            </div>
          )}

          <PasswordField
            id="auth-password"
            label="Password"
            value={password}
            onChange={setPassword}
            autoComplete={isRegister ? 'new-password' : 'current-password'}
            placeholder={isRegister ? 'Choose a strong password' : 'Your password'}
            error={fieldErrors.password}
            disabled={busy}
            autoFocus={isUnlock}
            showStrength={isRegister}
          />

          {isRegister && (
            <>
              <PasswordField
                id="auth-confirm"
                label="Confirm password"
                value={confirmPassword}
                onChange={setConfirmPassword}
                autoComplete="new-password"
                placeholder="Repeat your password"
                error={fieldErrors.confirm}
                disabled={busy}
              />
              <Banner kind="warn">
                <strong>There is no password reset.</strong> Umbra is zero-knowledge: your
                password unlocks your encryption keys and is never sent to the server. If you
                lose your password <em>and</em> your recovery key, your files are gone for
                good — nobody, including the server operator, can recover them.
              </Banner>
              <div>
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={acknowledged}
                    onChange={(e) => setAcknowledged(e.target.checked)}
                    disabled={busy}
                  />
                  <span>
                    I understand that only my password and recovery key can unlock my files,
                    and I will store both safely.
                  </span>
                </label>
                {fieldErrors.ack && (
                  <span className="field-error" style={{ display: 'block', marginTop: 6 }}>
                    {fieldErrors.ack}
                  </span>
                )}
              </div>
            </>
          )}

          <button type="submit" className="btn btn-primary btn-block btn-lg" disabled={busy}>
            {busy ? (
              <>
                <span className="spinner" aria-hidden="true" />
                {busyLabel || 'Working…'}
              </>
            ) : isRegister ? (
              <>
                <IconKey size={17} /> Create account
              </>
            ) : (
              <>
                <IconLock size={17} /> {isUnlock ? 'Unlock my files' : 'Sign in'}
              </>
            )}
          </button>

          {!isRegister && (
            <button
              type="button"
              className="btn btn-ghost btn-block"
              onClick={startForgotPassword}
              disabled={busy}
            >
              Forgot your password? Use your recovery key
            </button>
          )}

          {isUnlock && (
            <button type="button" className="btn btn-ghost btn-block" onClick={onSignOut} disabled={busy}>
              Sign out instead
            </button>
          )}
        </form>

        {!isUnlock && (
          <p className="auth-foot">
            {isRegister ? (
              <>
                Already have an account?{' '}
                <button type="button" className="link-btn" onClick={() => switchMode('login')}>
                  Sign in
                </button>
              </>
            ) : (
              <>
                New to Umbra?{' '}
                <button type="button" className="link-btn" onClick={() => switchMode('register')}>
                  Create an account
                </button>
              </>
            )}
          </p>
        )}
      </div>
    </div>
  );
}
