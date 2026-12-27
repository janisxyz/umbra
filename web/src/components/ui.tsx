import {
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { copyText, fileCategory, passwordStrength } from '../lib/format';
import {
  IconAlert,
  IconArchive,
  IconAudio,
  IconCheck,
  IconCode,
  IconCopy,
  IconDoc,
  IconEye,
  IconEyeOff,
  IconFile,
  IconFolder,
  IconImage,
  IconInfo,
  IconVideo,
  IconX,
} from './Icons';

// --------------------------------------------------------------------- modal

interface ModalProps {
  title: string;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
  /** Set false for steps the user must not dismiss (e.g. recovery key). */
  dismissible?: boolean;
}

export function Modal({ title, onClose, children, footer, wide, dismissible = true }: ModalProps) {
  const dialogRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const previouslyFocused = document.activeElement as HTMLElement | null;
    const dialog = dialogRef.current;
    const focusTarget =
      dialog?.querySelector<HTMLElement>('[data-autofocus]') ??
      dialog?.querySelector<HTMLElement>('input, select, textarea, button');
    focusTarget?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && dismissible) onClose();
      if (e.key === 'Tab' && dialog) {
        // Keep tab focus inside the dialog.
        const focusable = Array.from(
          dialog.querySelectorAll<HTMLElement>(
            'button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), a[href], [tabindex]:not([tabindex="-1"])',
          ),
        ).filter((el) => el.offsetParent !== null);
        if (focusable.length === 0) return;
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('keydown', onKey);
      previouslyFocused?.focus?.();
    };
  }, [onClose, dismissible]);

  return (
    <div
      className="modal-backdrop"
      onMouseDown={(e) => {
        if (dismissible && e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={dialogRef}
        className={`modal${wide ? ' modal-wide' : ''}`}
        role="dialog"
        aria-modal="true"
        aria-label={title}
      >
        <div className="modal-head">
          <h2>{title}</h2>
          {dismissible && (
            <button type="button" className="icon-btn" onClick={onClose} aria-label="Close">
              <IconX size={18} />
            </button>
          )}
        </div>
        <div className="modal-body">{children}</div>
        {footer && <div className="modal-foot">{footer}</div>}
      </div>
    </div>
  );
}

interface ConfirmProps {
  title: string;
  body: ReactNode;
  confirmLabel: string;
  danger?: boolean;
  busy?: boolean;
  onConfirm: () => void;
  onClose: () => void;
}

export function ConfirmDialog({
  title,
  body,
  confirmLabel,
  danger,
  busy,
  onConfirm,
  onClose,
}: ConfirmProps) {
  return (
    <Modal
      title={title}
      onClose={onClose}
      dismissible={!busy}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button
            type="button"
            className={`btn ${danger ? 'btn-danger' : 'btn-primary'}`}
            onClick={onConfirm}
            disabled={busy}
            data-autofocus
          >
            {busy ? <span className="spinner" aria-hidden="true" /> : null}
            {confirmLabel}
          </button>
        </>
      }
    >
      <div className="muted" style={{ fontSize: 14.5 }}>
        {body}
      </div>
    </Modal>
  );
}

// -------------------------------------------------------------------- banner

export function Banner({
  kind = 'info',
  children,
}: {
  kind?: 'info' | 'warn' | 'error' | 'success';
  children: ReactNode;
}) {
  const icon =
    kind === 'error' || kind === 'warn' ? <IconAlert size={18} /> : kind === 'success' ? <IconCheck size={18} /> : <IconInfo size={18} />;
  return (
    <div className={`banner banner-${kind}`} role={kind === 'error' ? 'alert' : 'status'}>
      {icon}
      <div>{children}</div>
    </div>
  );
}

// --------------------------------------------------------------- empty state

export function EmptyState({
  icon,
  title,
  body,
  action,
}: {
  icon: ReactNode;
  title: string;
  body: string;
  action?: ReactNode;
}) {
  return (
    <div className="empty-state">
      <div className="empty-icon">{icon}</div>
      <h3>{title}</h3>
      <p>{body}</p>
      {action}
    </div>
  );
}

export function LoadingCenter({ label }: { label: string }) {
  return (
    <div className="loading-center" role="status" aria-live="polite">
      <span className="spinner spinner-lg" aria-hidden="true" />
      <span>{label}</span>
    </div>
  );
}

// ---------------------------------------------------------------------- menu

export interface MenuItem {
  label: string;
  icon?: ReactNode;
  danger?: boolean;
  disabled?: boolean;
  hint?: string;
  onClick: () => void;
}

export function Menu({
  items,
  label = 'More actions',
  children,
}: {
  items: Array<MenuItem | 'sep'>;
  label?: string;
  children?: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const [position, setPosition] = useState<{ top: number; right: number } | null>(null);
  const anchorRef = useRef<HTMLSpanElement>(null);

  const toggle = () => {
    if (!open && anchorRef.current) {
      // Fixed positioning so the menu is never clipped by a scrollable
      // table/card ancestor; flip above the anchor near the viewport bottom.
      const rect = anchorRef.current.getBoundingClientRect();
      const estimatedHeight = items.length * 40 + 16;
      const below = window.innerHeight - rect.bottom;
      const top =
        below < estimatedHeight && rect.top > estimatedHeight
          ? rect.top - estimatedHeight - 4
          : rect.bottom + 6;
      setPosition({ top, right: Math.max(8, window.innerWidth - rect.right) });
    }
    setOpen((v) => !v);
  };

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: PointerEvent) => {
      if (!anchorRef.current?.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    const onScrollOrResize = () => setOpen(false);
    document.addEventListener('pointerdown', onPointerDown);
    document.addEventListener('keydown', onKey);
    window.addEventListener('scroll', onScrollOrResize, true);
    window.addEventListener('resize', onScrollOrResize);
    return () => {
      document.removeEventListener('pointerdown', onPointerDown);
      document.removeEventListener('keydown', onKey);
      window.removeEventListener('scroll', onScrollOrResize, true);
      window.removeEventListener('resize', onScrollOrResize);
    };
  }, [open]);

  return (
    <span className="menu-anchor" ref={anchorRef}>
      <button
        type="button"
        className="icon-btn"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={label}
        onClick={(e) => {
          e.stopPropagation();
          toggle();
        }}
      >
        {children}
      </button>
      {open && (
        <div
          className="menu"
          role="menu"
          style={
            position
              ? { position: 'fixed', top: position.top, right: position.right }
              : undefined
          }
        >
          {items.map((item, i) =>
            item === 'sep' ? (
              <hr key={`sep-${i}`} className="menu-sep" />
            ) : (
              <button
                key={item.label}
                type="button"
                role="menuitem"
                className={`menu-item${item.danger ? ' danger' : ''}`}
                disabled={item.disabled}
                title={item.hint}
                onClick={(e) => {
                  e.stopPropagation();
                  setOpen(false);
                  item.onClick();
                }}
              >
                {item.icon}
                <span>{item.label}</span>
              </button>
            ),
          )}
        </div>
      )}
    </span>
  );
}

// -------------------------------------------------------------------- fields

interface PasswordFieldProps {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  autoComplete?: string;
  placeholder?: string;
  hint?: string;
  error?: string;
  disabled?: boolean;
  autoFocus?: boolean;
  showStrength?: boolean;
}

export function PasswordField({
  id,
  label,
  value,
  onChange,
  autoComplete = 'current-password',
  placeholder,
  hint,
  error,
  disabled,
  autoFocus,
  showStrength,
}: PasswordFieldProps) {
  const [visible, setVisible] = useState(false);
  const strength = passwordStrength(value);
  return (
    <div className="field">
      <label className="label" htmlFor={id}>
        {label}
      </label>
      <div className="input-wrap">
        <input
          id={id}
          className={`input${error ? ' invalid' : ''}`}
          type={visible ? 'text' : 'password'}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          autoComplete={autoComplete}
          placeholder={placeholder}
          disabled={disabled}
          autoFocus={autoFocus}
          aria-invalid={error ? true : undefined}
        />
        <button
          type="button"
          className="icon-btn input-action"
          onClick={() => setVisible((v) => !v)}
          aria-label={visible ? 'Hide password' : 'Show password'}
          tabIndex={-1}
        >
          {visible ? <IconEyeOff size={18} /> : <IconEye size={18} />}
        </button>
      </div>
      {showStrength && value.length > 0 && (
        <>
          <div className="strength" aria-hidden="true">
            {[1, 2, 3, 4].map((i) => (
              <span key={i} className={i <= strength.score ? `on-${strength.score}` : ''} />
            ))}
          </div>
          <span className="hint">
            {strength.label}
            {value.length < 12 ? ' — 12 or more characters recommended.' : '.'}
          </span>
        </>
      )}
      {error ? (
        <span className="field-error">{error}</span>
      ) : hint ? (
        <span className="hint">{hint}</span>
      ) : null}
    </div>
  );
}

export function CopyButton({
  text,
  label = 'Copy',
  copiedLabel = 'Copied',
  className = 'btn',
  onCopied,
}: {
  text: string;
  label?: string;
  copiedLabel?: string;
  className?: string;
  onCopied?: (ok: boolean) => void;
}) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className={className}
      onClick={async () => {
        const ok = await copyText(text);
        onCopied?.(ok);
        if (ok) {
          setCopied(true);
          window.setTimeout(() => setCopied(false), 2000);
        }
      }}
    >
      {copied ? <IconCheck size={16} /> : <IconCopy size={16} />}
      {copied ? copiedLabel : label}
    </button>
  );
}

// ---------------------------------------------------------------- file icons

export function FileTypeIcon({
  name,
  mime,
  kind,
  broken,
  size = 20,
}: {
  name: string;
  mime: string;
  kind: 'file' | 'folder';
  broken?: boolean;
  size?: number;
}) {
  if (broken) {
    return (
      <span className="file-icon broken" aria-hidden="true">
        <IconAlert size={size} />
      </span>
    );
  }
  const category = fileCategory(name, mime, kind);
  const icon =
    category === 'folder' ? <IconFolder size={size} />
    : category === 'image' ? <IconImage size={size} />
    : category === 'video' ? <IconVideo size={size} />
    : category === 'audio' ? <IconAudio size={size} />
    : category === 'doc' ? <IconDoc size={size} />
    : category === 'archive' ? <IconArchive size={size} />
    : category === 'code' ? <IconCode size={size} />
    : <IconFile size={size} />;
  return (
    <span className={`file-icon ${category}`} aria-hidden="true">
      {icon}
    </span>
  );
}
