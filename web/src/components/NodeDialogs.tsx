import { useMemo, useState, type FormEvent } from 'react';
import { api } from '../api';
import { encryptMetadata, uuid } from '../crypto';
import type { NodeMetadata } from '../types';
import { useApp } from '../lib/context';
import { errorMessage, formatBytes, splitName } from '../lib/format';
import {
  ancestorsOf,
  childrenOf,
  descendantsOf,
  isDescendantOf,
  nodeName,
  uniqueName,
  type DecryptedNode,
} from '../lib/nodes';
import { Banner, ConfirmDialog, Modal } from './ui';
import { IconFolder } from './Icons';

function validateName(name: string): string | null {
  const trimmed = name.trim();
  if (!trimmed) return 'Enter a name.';
  if (trimmed === '.' || trimmed === '..') return 'That name is not allowed.';
  if (trimmed.includes('/') || trimmed.includes('\\')) return 'Names cannot contain / or \\.';
  if (trimmed.length > 255) return 'Keep the name under 255 characters.';
  return null;
}

// --------------------------------------------------------------- new folder

export function NewFolderDialog({
  parentId,
  onClose,
  onCreated,
}: {
  parentId: string | null;
  onClose: () => void;
  onCreated?: (id: string) => void;
}) {
  const { masterKey, nodes, upsertNode, toast } = useApp();
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    const problem = validateName(name);
    if (problem) {
      setError(problem);
      return;
    }
    const siblings = childrenOf(nodes, parentId).map(nodeName);
    const finalName = uniqueName(name.trim(), siblings);
    setBusy(true);
    setError(null);
    try {
      const id = uuid();
      const now = new Date().toISOString();
      const meta: NodeMetadata = {
        name: finalName,
        mime: 'inode/directory',
        size: 0,
        parentId,
        createdAt: now,
        modifiedAt: now,
        chunkCount: 0,
        plainChunkSize: 0,
      };
      const enc = await encryptMetadata(masterKey, id, meta);
      const record = await api.createFolder({ id, metaIv: enc.metaIv, metaCt: enc.metaCt });
      upsertNode(record, meta);
      toast('success', `Folder “${finalName}” created.`);
      onCreated?.(id);
      onClose();
    } catch (err) {
      setError(errorMessage(err, 'Could not create the folder.'));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title="New folder"
      onClose={onClose}
      dismissible={!busy}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button type="submit" form="new-folder-form" className="btn btn-primary" disabled={busy}>
            {busy && <span className="spinner" aria-hidden="true" />}
            Create folder
          </button>
        </>
      }
    >
      <form id="new-folder-form" onSubmit={submit} className="stack">
        {error && <Banner kind="error">{error}</Banner>}
        <div className="field">
          <label className="label" htmlFor="folder-name">
            Folder name
          </label>
          <input
            id="folder-name"
            className="input"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. Documents"
            autoFocus
            disabled={busy}
            maxLength={255}
          />
          <span className="hint">Folder names are encrypted too — the server never sees them.</span>
        </div>
      </form>
    </Modal>
  );
}

// -------------------------------------------------------------------- rename

export function RenameDialog({ node, onClose }: { node: DecryptedNode; onClose: () => void }) {
  const { masterKey, nodes, patchNodeMeta, toast } = useApp();
  const [name, setName] = useState(node.meta?.name ?? '');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!node.meta) return null;
  const meta = node.meta;

  async function submit(e: FormEvent) {
    e.preventDefault();
    const trimmed = name.trim();
    const problem = validateName(trimmed);
    if (problem) {
      setError(problem);
      return;
    }
    if (trimmed === meta.name) {
      onClose();
      return;
    }
    const clash = childrenOf(nodes, meta.parentId).some(
      (sibling) =>
        sibling.record.id !== node.record.id &&
        nodeName(sibling).toLowerCase() === trimmed.toLowerCase(),
    );
    if (clash) {
      setError(`“${trimmed}” already exists in this folder.`);
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const next: NodeMetadata = {
        ...meta,
        name: trimmed,
        modifiedAt: new Date().toISOString(),
      };
      const enc = await encryptMetadata(masterKey, node.record.id, next);
      await api.updateNodeMeta(node.record.id, enc);
      patchNodeMeta(node.record.id, next);
      toast('success', `Renamed to “${trimmed}”.`);
      onClose();
    } catch (err) {
      setError(errorMessage(err, 'Could not rename the item.'));
    } finally {
      setBusy(false);
    }
  }

  const [base] = splitName(meta.name);
  return (
    <Modal
      title={`Rename ${node.record.kind}`}
      onClose={onClose}
      dismissible={!busy}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button type="submit" form="rename-form" className="btn btn-primary" disabled={busy}>
            {busy && <span className="spinner" aria-hidden="true" />}
            Rename
          </button>
        </>
      }
    >
      <form id="rename-form" onSubmit={submit} className="stack">
        {error && <Banner kind="error">{error}</Banner>}
        <div className="field">
          <label className="label" htmlFor="rename-name">
            Name
          </label>
          <input
            id="rename-name"
            className="input"
            value={name}
            onChange={(e) => setName(e.target.value)}
            autoFocus
            disabled={busy}
            maxLength={255}
            onFocus={(e) => {
              // Select the base name, keep the extension out of the selection.
              if (node.record.kind === 'file' && base) {
                e.target.setSelectionRange(0, base.length);
              } else {
                e.target.select();
              }
            }}
          />
        </div>
      </form>
    </Modal>
  );
}

// ---------------------------------------------------------------------- move

export function MoveDialog({
  targets,
  onClose,
}: {
  targets: DecryptedNode[];
  onClose: () => void;
}) {
  const { masterKey, nodes, patchNodeMeta, toast } = useApp();
  const currentParent = targets[0]?.meta?.parentId ?? null;
  const [destination, setDestination] = useState<string | null>(currentParent);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  /** Flattened folder tree with depth, excluding targets and their subtrees. */
  const folderOptions = useMemo(() => {
    const targetIds = new Set(targets.map((t) => t.record.id));
    const options: Array<{ id: string | null; label: string; depth: number }> = [
      { id: null, label: 'My files', depth: 0 },
    ];
    const walk = (parentId: string | null, depth: number) => {
      const folders = childrenOf(nodes, parentId)
        .filter((n) => n.record.kind === 'folder')
        .sort((a, b) => nodeName(a).localeCompare(nodeName(b)));
      for (const folder of folders) {
        const blocked =
          targetIds.has(folder.record.id) ||
          targets.some(
            (t) => t.record.kind === 'folder' && isDescendantOf(nodes, folder.record.id, t.record.id),
          );
        if (blocked) continue;
        options.push({ id: folder.record.id, label: nodeName(folder), depth });
        walk(folder.record.id, depth + 1);
      }
    };
    walk(null, 1);
    return options;
  }, [nodes, targets]);

  async function submit() {
    const movable = targets.filter((t) => t.meta && t.meta.parentId !== destination);
    if (movable.length === 0) {
      onClose();
      return;
    }
    setBusy(true);
    setError(null);
    const destinationNames = childrenOf(nodes, destination).map(nodeName);
    let moved = 0;
    try {
      for (const target of movable) {
        const meta = target.meta!;
        // Avoid name collisions at the destination by suffixing.
        const name = uniqueName(meta.name, destinationNames);
        destinationNames.push(name);
        const next: NodeMetadata = {
          ...meta,
          name,
          parentId: destination,
          modifiedAt: new Date().toISOString(),
        };
        const enc = await encryptMetadata(masterKey, target.record.id, next);
        await api.updateNodeMeta(target.record.id, enc);
        patchNodeMeta(target.record.id, next);
        moved += 1;
      }
      const destLabel =
        destination === null
          ? 'My files'
          : nodeName(ancestorsOf(nodes, destination).slice(-1)[0] ?? targets[0]);
      toast(
        'success',
        moved === 1 ? `Moved to ${destLabel}.` : `Moved ${moved} items to ${destLabel}.`,
      );
      onClose();
    } catch (err) {
      setError(
        errorMessage(err, 'Could not move the item.') +
          (moved > 0 ? ` ${moved} item(s) were already moved.` : ''),
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title={targets.length === 1 ? `Move “${nodeName(targets[0])}”` : `Move ${targets.length} items`}
      onClose={onClose}
      dismissible={!busy}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={submit}
            disabled={busy || targets.every((t) => (t.meta?.parentId ?? null) === destination)}
          >
            {busy && <span className="spinner" aria-hidden="true" />}
            Move here
          </button>
        </>
      }
    >
      {error && <Banner kind="error">{error}</Banner>}
      <div className="field">
        <span className="label">Destination folder</span>
        <div className="folder-picker" role="listbox" aria-label="Destination folder">
          {folderOptions.map((option) => (
            <button
              key={option.id ?? 'root'}
              type="button"
              role="option"
              aria-selected={destination === option.id}
              className={`folder-option${destination === option.id ? ' active' : ''}`}
              style={{ paddingLeft: 10 + option.depth * 20 }}
              onClick={() => setDestination(option.id)}
              disabled={busy}
            >
              <IconFolder size={17} />
              <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {option.label}
              </span>
              {option.id === currentParent && <span className="badge">Current</span>}
            </button>
          ))}
        </div>
        <span className="hint">
          Moving only re-encrypts metadata — file contents are not re-uploaded.
        </span>
      </div>
    </Modal>
  );
}

// -------------------------------------------------------------------- delete

export function DeleteDialog({
  targets,
  onClose,
  onDeleted,
}: {
  targets: DecryptedNode[];
  onClose: () => void;
  onDeleted?: () => void;
}) {
  const { nodes, removeNodes, refreshMe, toast } = useApp();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const { totalItems, totalBytes, hasFolder } = useMemo(() => {
    let items = 0;
    let bytes = 0;
    let folder = false;
    const counted = new Set<string>();
    for (const target of targets) {
      if (counted.has(target.record.id)) continue;
      counted.add(target.record.id);
      items += 1;
      bytes += target.meta?.size ?? 0;
      if (target.record.kind === 'folder') {
        folder = true;
        for (const descendant of descendantsOf(nodes, target.record.id)) {
          if (counted.has(descendant.record.id)) continue;
          counted.add(descendant.record.id);
          items += 1;
          bytes += descendant.meta?.size ?? 0;
        }
      }
    }
    return { totalItems: items, totalBytes: bytes, hasFolder: folder };
  }, [nodes, targets]);

  async function confirm() {
    setBusy(true);
    setError(null);
    // Deepest first: the server deletes one node at a time and folders must
    // be empty of known descendants before they go.
    const ordered: DecryptedNode[] = [];
    const seen = new Set<string>();
    const sortedTargets = [...targets].sort((a, b) =>
      a.record.kind === b.record.kind ? 0 : a.record.kind === 'file' ? -1 : 1,
    );
    for (const target of sortedTargets) {
      if (target.record.kind === 'folder') {
        for (const descendant of descendantsOf(nodes, target.record.id)) {
          if (!seen.has(descendant.record.id)) {
            seen.add(descendant.record.id);
            ordered.push(descendant);
          }
        }
      }
      if (!seen.has(target.record.id)) {
        seen.add(target.record.id);
        ordered.push(target);
      }
    }
    const deletedIds: string[] = [];
    try {
      for (const node of ordered) {
        await api.deleteNode(node.record.id);
        deletedIds.push(node.record.id);
      }
      removeNodes(deletedIds);
      await refreshMe();
      toast(
        'success',
        targets.length === 1
          ? `“${nodeName(targets[0])}” deleted.`
          : `${targets.length} items deleted.`,
      );
      onDeleted?.();
      onClose();
    } catch (err) {
      if (deletedIds.length > 0) removeNodes(deletedIds);
      setError(
        errorMessage(err, 'Could not delete everything.') +
          (deletedIds.length > 0 ? ` ${deletedIds.length} item(s) were deleted.` : ''),
      );
      setBusy(false);
    }
  }

  const single = targets.length === 1 ? targets[0] : null;
  return (
    <ConfirmDialog
      title={single ? `Delete “${nodeName(single)}”?` : `Delete ${targets.length} items?`}
      danger
      busy={busy}
      confirmLabel={busy ? 'Deleting…' : 'Delete permanently'}
      onConfirm={confirm}
      onClose={onClose}
      body={
        <div className="stack" style={{ gap: 10 }}>
          {error && <Banner kind="error">{error}</Banner>}
          <p style={{ margin: 0 }}>
            {hasFolder
              ? `This permanently deletes ${totalItems} item${totalItems === 1 ? '' : 's'} (${formatBytes(totalBytes)}), including everything inside ${single ? 'the folder' : 'the selected folders'}.`
              : `This permanently deletes ${totalItems === 1 ? 'the file' : `${totalItems} files`} (${formatBytes(totalBytes)}).`}
          </p>
          <p style={{ margin: 0 }}>
            Any share links to {totalItems === 1 ? 'it' : 'them'} stop working immediately.
            There is no trash and no undo — the encrypted data is removed from the server.
          </p>
        </div>
      }
    />
  );
}
