import { ApiError } from '../api';

/** Human-readable byte size, e.g. "4.2 MB". Uses binary units like most file managers. */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '—';
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  const value = bytes / 1024 ** i;
  const text = value >= 100 || i === 0 ? value.toFixed(0) : value.toFixed(1).replace(/\.0$/, '');
  return `${text} ${units[i]}`;
}

export function formatDate(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

/** "3 hours ago" style relative time; falls back to a date for old timestamps. */
export function formatRelative(iso: string | null | undefined): string {
  if (!iso) return '—';
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return '—';
  const diffMs = Date.now() - then;
  const future = diffMs < 0;
  const abs = Math.abs(diffMs);
  const minute = 60_000;
  const hour = 60 * minute;
  const day = 24 * hour;
  let text: string;
  if (abs < minute) text = 'just now';
  else if (abs < hour) text = `${Math.floor(abs / minute)} min`;
  else if (abs < day) text = `${Math.floor(abs / hour)} h`;
  else if (abs < 30 * day) text = `${Math.floor(abs / day)} d`;
  else return formatDate(iso);
  if (text === 'just now') return text;
  return future ? `in ${text}` : `${text} ago`;
}

export type FileCategory =
  | 'folder'
  | 'image'
  | 'video'
  | 'audio'
  | 'doc'
  | 'archive'
  | 'code'
  | 'file';

const ARCHIVE_EXT = new Set(['zip', 'tar', 'gz', 'bz2', 'xz', '7z', 'rar', 'zst', 'iso', 'dmg']);
const CODE_EXT = new Set([
  'js', 'ts', 'tsx', 'jsx', 'rs', 'py', 'go', 'c', 'h', 'cpp', 'java', 'rb', 'php', 'html',
  'css', 'json', 'toml', 'yaml', 'yml', 'sh', 'sql', 'md',
]);
const DOC_EXT = new Set([
  'pdf', 'doc', 'docx', 'odt', 'rtf', 'txt', 'xls', 'xlsx', 'ods', 'csv', 'ppt', 'pptx', 'odp',
  'epub',
]);

export function fileCategory(name: string, mime: string, kind: 'file' | 'folder'): FileCategory {
  if (kind === 'folder') return 'folder';
  const m = (mime || '').toLowerCase();
  if (m.startsWith('image/')) return 'image';
  if (m.startsWith('video/')) return 'video';
  if (m.startsWith('audio/')) return 'audio';
  if (m === 'application/pdf' || m.startsWith('text/') && !m.includes('html')) {
    // fall through to extension checks for code-ish text files
    if (m === 'application/pdf') return 'doc';
  }
  const ext = name.includes('.') ? name.split('.').pop()!.toLowerCase() : '';
  if (ARCHIVE_EXT.has(ext)) return 'archive';
  if (CODE_EXT.has(ext)) return 'code';
  if (DOC_EXT.has(ext)) return 'doc';
  if (m.startsWith('text/') || m.includes('document') || m.includes('spreadsheet')) return 'doc';
  return 'file';
}

export function fileExtension(name: string): string {
  const i = name.lastIndexOf('.');
  return i > 0 ? name.slice(i + 1).toLowerCase() : '';
}

/** Split "report.final.pdf" into ["report.final", ".pdf"] for rename UX. */
export function splitName(name: string): [string, string] {
  const i = name.lastIndexOf('.');
  if (i <= 0) return [name, ''];
  return [name.slice(0, i), name.slice(i)];
}

/** 0 (empty) to 4 (strong). Length dominates; variety helps. */
export function passwordStrength(password: string): { score: number; label: string } {
  if (!password) return { score: 0, label: '' };
  let points = 0;
  if (password.length >= 8) points += 1;
  if (password.length >= 12) points += 1;
  if (password.length >= 16) points += 1;
  const variety = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^a-zA-Z0-9]/].filter((r) => r.test(password)).length;
  if (variety >= 3) points += 1;
  if (variety === 4 && password.length >= 12) points += 1;
  const score = Math.max(1, Math.min(4, points - 1));
  const label = ['', 'Weak', 'Fair', 'Good', 'Strong'][score];
  return { score, label };
}

/** Turn any thrown value into a message safe and useful to show the user. */
export function errorMessage(err: unknown, fallback = 'Something went wrong. Please try again.'): string {
  if (err instanceof ApiError) {
    if (err.code === 'network_error') {
      return 'Could not reach the server. Check your connection and try again.';
    }
    if (err.status === 429) return 'Too many attempts. Wait a minute and try again.';
    if (err.status === 413) return 'That file is larger than your remaining storage quota.';
    return err.message || fallback;
  }
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export function isAbortError(err: unknown): boolean {
  return err instanceof DOMException && err.name === 'AbortError';
}

/** "share_created" -> "Share created"; unknown codes stay readable. */
export function humanizeAction(action: string): string {
  const known: Record<string, string> = {
    register: 'Account created',
    login: 'Signed in',
    login_failed: 'Failed sign-in attempt',
    logout: 'Signed out',
    password_change: 'Password changed',
    password_changed: 'Password changed',
    totp_enabled: 'Two-factor authentication enabled',
    totp_disabled: 'Two-factor authentication disabled',
    session_revoked: 'Session revoked',
    upload_complete: 'File uploaded',
    upload_completed: 'File uploaded',
    file_uploaded: 'File uploaded',
    node_created: 'Item created',
    folder_created: 'Folder created',
    node_deleted: 'Item deleted',
    file_deleted: 'File deleted',
    share_created: 'Share link created',
    share_deleted: 'Share link revoked',
    share_revoked: 'Share link revoked',
    share_download: 'Shared file downloaded',
  };
  if (known[action]) return known[action];
  const text = action.replace(/[_-]+/g, ' ').trim();
  return text ? text[0].toUpperCase() + text.slice(1) : 'Activity';
}

/** Short, friendly device label from a user-agent string. */
export function describeUserAgent(ua: string | undefined): string {
  if (!ua) return 'Unknown device';
  const browser =
    /Edg\//.test(ua) ? 'Edge'
    : /OPR\//.test(ua) ? 'Opera'
    : /Firefox\//.test(ua) ? 'Firefox'
    : /Chrome\//.test(ua) ? 'Chrome'
    : /Safari\//.test(ua) ? 'Safari'
    : 'Browser';
  const os =
    /Windows/.test(ua) ? 'Windows'
    : /Android/.test(ua) ? 'Android'
    : /iPhone|iPad|iOS/.test(ua) ? 'iOS'
    : /Mac OS X|Macintosh/.test(ua) ? 'macOS'
    : /Linux/.test(ua) ? 'Linux'
    : '';
  return os ? `${browser} on ${os}` : browser;
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    // Clipboard API needs a secure context + permission; fall back to a
    // temporary textarea + execCommand for plain-http self-hosted setups.
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      document.body.removeChild(ta);
      return ok;
    } catch {
      return false;
    }
  }
}

export function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  // Give the browser a moment to start the download before revoking.
  window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}
