import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { decryptMetadata } from '../crypto';
import { useApp, type UploadEntry } from '../lib/context';
import { formatBytes, formatDate, formatRelative } from '../lib/format';
import type { PendingUpload } from '../lib/localStore';
import {
  ancestorsOf,
  childrenOf,
  nodeName,
  pathOf,
  rootNodes,
  sortNodes,
  type DecryptedNode,
  type SortDirection,
  type SortKey,
} from '../lib/nodes';
import { DeleteDialog, MoveDialog, NewFolderDialog, RenameDialog } from './NodeDialogs';
import { ShareDialog } from './ShareDialog';
import { Banner, ConfirmDialog, EmptyState, FileTypeIcon, Menu } from './ui';
import {
  IconChevronRight,
  IconDownload,
  IconDots,
  IconFolder,
  IconFolderPlus,
  IconGrid,
  IconList,
  IconLock,
  IconMove,
  IconPencil,
  IconRefresh,
  IconSearch,
  IconShare,
  IconTrash,
  IconUpload,
  IconX,
} from './Icons';

type ViewMode = 'list' | 'grid';

function storedPreference<T extends string>(key: string, fallback: T, allowed: T[]): T {
  try {
    const value = window.localStorage.getItem(key) as T | null;
    return value && allowed.includes(value) ? value : fallback;
  } catch {
    return fallback;
  }
}

function storePreference(key: string, value: string) {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // Non-essential preference; ignore.
  }
}

// ------------------------------------------------------- drag & drop entries

interface FileSystemEntryLike {
  isFile: boolean;
  isDirectory: boolean;
  name: string;
  file?: (success: (file: File) => void, error?: (err: unknown) => void) => void;
  createReader?: () => {
    readEntries: (
      success: (entries: FileSystemEntryLike[]) => void,
      error?: (err: unknown) => void,
    ) => void;
  };
}

async function traverseEntry(entry: FileSystemEntryLike, prefix: string): Promise<UploadEntry[]> {
  if (entry.isFile && entry.file) {
    const file = await new Promise<File>((resolve, reject) => entry.file!(resolve, reject));
    return [{ file, relativePath: prefix ? `${prefix}/${file.name}` : file.name }];
  }
  if (entry.isDirectory && entry.createReader) {
    const reader = entry.createReader();
    const children: FileSystemEntryLike[] = [];
    // readEntries returns batches; keep calling until it returns none.
    for (;;) {
      const batch = await new Promise<FileSystemEntryLike[]>((resolve, reject) =>
        reader.readEntries(resolve, reject),
      );
      if (batch.length === 0) break;
      children.push(...batch);
    }
    const nested = await Promise.all(
      children.map((child) => traverseEntry(child, prefix ? `${prefix}/${entry.name}` : entry.name)),
    );
    return nested.flat();
  }
  return [];
}

async function entriesFromDrop(dataTransfer: DataTransfer): Promise<UploadEntry[]> {
  const items = Array.from(dataTransfer.items).filter((item) => item.kind === 'file');
  const entries: UploadEntry[] = [];
  let usedEntryApi = false;
  for (const item of items) {
    const getEntry = (item as unknown as { webkitGetAsEntry?: () => FileSystemEntryLike | null })
      .webkitGetAsEntry;
    const entry = typeof getEntry === 'function' ? getEntry.call(item) : null;
    if (entry) {
      usedEntryApi = true;
      entries.push(...(await traverseEntry(entry, '')));
    }
  }
  if (usedEntryApi) return entries;
  return Array.from(dataTransfer.files).map((file) => ({ file }));
}

// ------------------------------------------------------------ pending banner

function PendingUploadsBanner() {
  const { pendingUploads, masterKey, resumePendingUpload, discardPendingUpload, toast } =
    useApp();
  const [names, setNames] = useState<Record<string, string>>({});
  const [discardTarget, setDiscardTarget] = useState<PendingUpload | null>(null);
  const [discarding, setDiscarding] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const resumeTarget = useRef<PendingUpload | null>(null);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      const resolved: Record<string, string> = {};
      for (const pending of pendingUploads) {
        try {
          const meta = await decryptMetadata(
            masterKey,
            pending.nodeId,
            pending.metaIv,
            pending.metaCt,
          );
          resolved[pending.nodeId] = meta.name;
        } catch {
          resolved[pending.nodeId] = 'Unfinished upload';
        }
      }
      if (!cancelled) setNames(resolved);
    })();
    return () => {
      cancelled = true;
    };
  }, [pendingUploads, masterKey]);

  if (pendingUploads.length === 0) return null;

  return (
    <div className="stack" style={{ gap: 10, marginBottom: 16 }}>
      {pendingUploads.map((pending) => (
        <Banner key={pending.nodeId} kind="info">
          <div className="row" style={{ flexWrap: 'wrap' }}>
            <div style={{ flex: 1, minWidth: 220 }}>
              <strong>Unfinished upload: {names[pending.nodeId] ?? '…'}</strong>
              <div className="small muted">
                {formatBytes(pending.size)} · started {formatRelative(pending.createdAt)}.
                Re-select the same file to resume — chunks already on the server are skipped,
                so nothing is uploaded twice.
              </div>
            </div>
            <button
              type="button"
              className="btn btn-sm btn-primary"
              onClick={() => {
                resumeTarget.current = pending;
                fileInputRef.current?.click();
              }}
            >
              <IconUpload size={15} /> Resume upload
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setDiscardTarget(pending)}
            >
              Discard
            </button>
          </div>
        </Banner>
      ))}
      <input
        ref={fileInputRef}
        type="file"
        hidden
        onChange={(e) => {
          const file = e.target.files?.[0];
          const pending = resumeTarget.current;
          e.target.value = '';
          if (!file || !pending) return;
          const expectedName = names[pending.nodeId];
          if (file.size !== pending.size || (expectedName && file.name !== expectedName)) {
            toast(
              'error',
              `That is not the same file. Resume needs “${expectedName ?? 'the original file'}” (${formatBytes(pending.size)}).`,
            );
            return;
          }
          resumePendingUpload(pending, file);
        }}
      />
      {discardTarget && (
        <ConfirmDialog
          title="Discard unfinished upload?"
          danger
          busy={discarding}
          confirmLabel="Discard upload"
          onClose={() => setDiscardTarget(null)}
          onConfirm={async () => {
            setDiscarding(true);
            try {
              await discardPendingUpload(discardTarget);
              setDiscardTarget(null);
            } finally {
              setDiscarding(false);
            }
          }}
          body={
            <p style={{ margin: 0 }}>
              The encrypted chunks already uploaded for “
              {names[discardTarget.nodeId] ?? 'this file'}” will be deleted from the server.
              The original file on your device is not affected.
            </p>
          }
        />
      )}
    </div>
  );
}

// ------------------------------------------------------------------- browser

interface FileBrowserProps {
  folderId: string | null;
  onNavigate: (folderId: string | null) => void;
}

export function FileBrowser({ folderId, onNavigate }: FileBrowserProps) {
  const {
    me,
    nodes,
    nodesLoading,
    nodesError,
    refreshNodes,
    queueUploads,
    queueDownload,
    toast,
  } = useApp();

  const [view, setView] = useState<ViewMode>(() =>
    storedPreference('umbra.view', 'list', ['list', 'grid']),
  );
  const [sortKey, setSortKey] = useState<SortKey>(() =>
    storedPreference('umbra.sortKey', 'name', ['name', 'size', 'modified', 'type']),
  );
  const [sortDirection, setSortDirection] = useState<SortDirection>(() =>
    storedPreference('umbra.sortDirection', 'asc', ['asc', 'desc']),
  );
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [dragging, setDragging] = useState(false);
  const dragDepth = useRef(0);

  const [newFolderOpen, setNewFolderOpen] = useState(false);
  const [renameTarget, setRenameTarget] = useState<DecryptedNode | null>(null);
  const [moveTargets, setMoveTargets] = useState<DecryptedNode[] | null>(null);
  const [deleteTargets, setDeleteTargets] = useState<DecryptedNode[] | null>(null);
  const [shareTarget, setShareTarget] = useState<DecryptedNode | null>(null);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const folderInputRef = useRef<HTMLInputElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => storePreference('umbra.view', view), [view]);
  useEffect(() => storePreference('umbra.sortKey', sortKey), [sortKey]);
  useEffect(() => storePreference('umbra.sortDirection', sortDirection), [sortDirection]);

  // If the open folder was deleted (here or elsewhere), fall back to root.
  useEffect(() => {
    if (folderId && !nodesLoading && !nodes.some((n) => n.record.id === folderId)) {
      onNavigate(null);
    }
  }, [folderId, nodes, nodesLoading, onNavigate]);

  useEffect(() => {
    setSelected(new Set());
  }, [folderId, search]);

  const searching = search.trim().length > 0;
  const visible = useMemo(() => {
    let list: DecryptedNode[];
    if (searching) {
      const query = search.trim().toLowerCase();
      list = nodes.filter((n) => nodeName(n).toLowerCase().includes(query));
    } else if (folderId === null) {
      list = rootNodes(nodes);
    } else {
      list = childrenOf(nodes, folderId);
    }
    return sortNodes(list, sortKey, sortDirection);
  }, [nodes, folderId, search, searching, sortKey, sortDirection]);

  const breadcrumb = useMemo(() => ancestorsOf(nodes, folderId), [nodes, folderId]);
  const selectedNodes = useMemo(
    () => nodes.filter((n) => selected.has(n.record.id)),
    [nodes, selected],
  );
  const quotaPercent = me.quotaBytes > 0 ? (me.usedBytes / me.quotaBytes) * 100 : 0;

  const handleEntries = useCallback(
    (entries: UploadEntry[]) => {
      const files = entries.filter((entry) => entry.file.size >= 0);
      if (files.length === 0) return;
      void queueUploads(files, searching ? null : folderId);
    },
    [queueUploads, folderId, searching],
  );

  // Window-wide drag & drop while the browser is mounted.
  useEffect(() => {
    const hasFiles = (e: DragEvent) =>
      Array.from(e.dataTransfer?.types ?? []).includes('Files');
    const onDragEnter = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      dragDepth.current += 1;
      setDragging(true);
    };
    const onDragOver = (e: DragEvent) => {
      if (hasFiles(e)) e.preventDefault();
    };
    const onDragLeave = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      dragDepth.current = Math.max(0, dragDepth.current - 1);
      if (dragDepth.current === 0) setDragging(false);
    };
    const onDrop = (e: DragEvent) => {
      if (!hasFiles(e) || !e.dataTransfer) return;
      e.preventDefault();
      dragDepth.current = 0;
      setDragging(false);
      void entriesFromDrop(e.dataTransfer)
        .then(handleEntries)
        .catch(() => toast('error', 'Could not read the dropped files.'));
    };
    window.addEventListener('dragenter', onDragEnter);
    window.addEventListener('dragover', onDragOver);
    window.addEventListener('dragleave', onDragLeave);
    window.addEventListener('drop', onDrop);
    return () => {
      window.removeEventListener('dragenter', onDragEnter);
      window.removeEventListener('dragover', onDragOver);
      window.removeEventListener('dragleave', onDragLeave);
      window.removeEventListener('drop', onDrop);
    };
  }, [handleEntries, toast]);

  // "/" focuses search, like many file managers.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement;
      if (e.key === '/' && !/INPUT|TEXTAREA|SELECT/.test(target.tagName)) {
        e.preventDefault();
        searchInputRef.current?.focus();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  function toggleSelected(id: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function openNode(node: DecryptedNode) {
    if (node.record.kind === 'folder' && node.meta) {
      setSearch('');
      onNavigate(node.record.id);
    } else if (node.record.kind === 'file' && node.meta) {
      queueDownload(node);
    }
  }

  function itemMenu(node: DecryptedNode) {
    const broken = node.meta === null;
    return (
      <Menu
        label={`Actions for ${nodeName(node)}`}
        items={[
          ...(node.record.kind === 'folder' && !broken
            ? [{ label: 'Open', icon: <IconFolder size={16} />, onClick: () => openNode(node) }]
            : []),
          ...(node.record.kind === 'file' && !broken
            ? [
                {
                  label: 'Download',
                  icon: <IconDownload size={16} />,
                  onClick: () => queueDownload(node),
                },
                {
                  label: 'Share link…',
                  icon: <IconShare size={16} />,
                  onClick: () => setShareTarget(node),
                },
              ]
            : []),
          ...(node.record.kind === 'folder' && !broken
            ? [
                {
                  label: 'Share link…',
                  icon: <IconShare size={16} />,
                  disabled: true,
                  hint: 'Folders cannot be shared yet — share the files inside instead.',
                  onClick: () => undefined,
                },
              ]
            : []),
          'sep' as const,
          {
            label: 'Rename…',
            icon: <IconPencil size={16} />,
            disabled: broken,
            onClick: () => setRenameTarget(node),
          },
          {
            label: 'Move to…',
            icon: <IconMove size={16} />,
            disabled: broken,
            onClick: () => setMoveTargets([node]),
          },
          'sep' as const,
          {
            label: 'Delete…',
            icon: <IconTrash size={16} />,
            danger: true,
            onClick: () => setDeleteTargets([node]),
          },
        ]}
      >
        <IconDots size={18} />
      </Menu>
    );
  }

  function onSortHeader(key: SortKey) {
    if (sortKey === key) {
      setSortDirection((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortKey(key);
      setSortDirection('asc');
    }
  }

  const sortIndicator = (key: SortKey) =>
    sortKey === key ? (sortDirection === 'asc' ? ' ↑' : ' ↓') : '';

  const allVisibleSelected =
    visible.length > 0 && visible.every((n) => selected.has(n.record.id));

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title">My files</h1>
          <div className="page-subtitle row" style={{ gap: 6 }}>
            <IconLock size={13} />
            Encrypted in your browser before upload — the server only stores ciphertext.
          </div>
        </div>
        <div className="spacer" />
        <button type="button" className="btn" onClick={() => setNewFolderOpen(true)}>
          <IconFolderPlus size={17} /> New folder
        </button>
        <div className="row" style={{ gap: 6 }}>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => fileInputRef.current?.click()}
          >
            <IconUpload size={17} /> Upload
          </button>
          <Menu
            label="More upload options"
            items={[
              {
                label: 'Upload files…',
                icon: <IconUpload size={16} />,
                onClick: () => fileInputRef.current?.click(),
              },
              {
                label: 'Upload a folder…',
                icon: <IconFolder size={16} />,
                onClick: () => folderInputRef.current?.click(),
              },
            ]}
          >
            <IconDots size={18} />
          </Menu>
        </div>
      </div>

      <input
        ref={fileInputRef}
        type="file"
        multiple
        hidden
        onChange={(e) => {
          const files = Array.from(e.target.files ?? []).map((file) => ({ file }));
          e.target.value = '';
          handleEntries(files);
        }}
      />
      <input
        ref={folderInputRef}
        type="file"
        hidden
        // Non-standard but widely supported directory picker attributes.
        {...({ webkitdirectory: '', directory: '' } as Record<string, string>)}
        onChange={(e) => {
          const files = Array.from(e.target.files ?? []).map((file) => ({
            file,
            relativePath:
              (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name,
          }));
          e.target.value = '';
          handleEntries(files);
        }}
      />

      <PendingUploadsBanner />

      {quotaPercent >= 90 && (
        <div style={{ marginBottom: 16 }}>
          <Banner kind="warn">
            You have used {formatBytes(me.usedBytes)} of {formatBytes(me.quotaBytes)} (
            {Math.round(quotaPercent)}%). Delete something or ask the server operator for more
            space before uploading large files.
          </Banner>
        </div>
      )}

      <div className="toolbar">
        {searching ? (
          <div className="row" style={{ gap: 8 }}>
            <strong style={{ fontSize: 15 }}>
              {visible.length} result{visible.length === 1 ? '' : 's'} for “{search.trim()}”
            </strong>
            <button type="button" className="btn btn-sm btn-ghost" onClick={() => setSearch('')}>
              Clear search
            </button>
          </div>
        ) : (
          <nav className="breadcrumb" aria-label="Folder path">
            <button
              type="button"
              className={`crumb${folderId === null ? ' current' : ''}`}
              onClick={() => onNavigate(null)}
            >
              My files
            </button>
            {breadcrumb.map((folder, i) => (
              <span key={folder.record.id} className="row" style={{ gap: 3 }}>
                <span className="crumb-sep">
                  <IconChevronRight size={15} />
                </span>
                <button
                  type="button"
                  className={`crumb${i === breadcrumb.length - 1 ? ' current' : ''}`}
                  onClick={() => onNavigate(folder.record.id)}
                >
                  {nodeName(folder)}
                </button>
              </span>
            ))}
          </nav>
        )}

        <div className="search-box">
          <IconSearch size={17} />
          <input
            ref={searchInputRef}
            className="input"
            type="search"
            placeholder="Search your files…  ( / )"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            aria-label="Search your files"
          />
          {search && (
            <button
              type="button"
              className="icon-btn search-clear"
              aria-label="Clear search"
              onClick={() => setSearch('')}
            >
              <IconX size={15} />
            </button>
          )}
        </div>

        <select
          className="input"
          style={{ width: 'auto', borderRadius: 99, paddingTop: 8, paddingBottom: 8 }}
          value={`${sortKey}:${sortDirection}`}
          aria-label="Sort by"
          onChange={(e) => {
            const [key, direction] = e.target.value.split(':') as [SortKey, SortDirection];
            setSortKey(key);
            setSortDirection(direction);
          }}
        >
          <option value="name:asc">Name A–Z</option>
          <option value="name:desc">Name Z–A</option>
          <option value="modified:desc">Newest first</option>
          <option value="modified:asc">Oldest first</option>
          <option value="size:desc">Largest first</option>
          <option value="size:asc">Smallest first</option>
          <option value="type:asc">Type</option>
        </select>

        <div className="segmented" role="group" aria-label="View mode">
          <button
            type="button"
            className={view === 'list' ? 'active' : ''}
            aria-pressed={view === 'list'}
            onClick={() => setView('list')}
          >
            <IconList size={16} /> List
          </button>
          <button
            type="button"
            className={view === 'grid' ? 'active' : ''}
            aria-pressed={view === 'grid'}
            onClick={() => setView('grid')}
          >
            <IconGrid size={16} /> Grid
          </button>
        </div>
      </div>

      {selectedNodes.length > 0 && (
        <div className="selection-bar" role="status">
          <span>
            {selectedNodes.length} selected
            {selectedNodes.some((n) => n.meta) &&
              ` · ${formatBytes(selectedNodes.reduce((sum, n) => sum + (n.meta?.size ?? 0), 0))}`}
          </span>
          <div className="spacer" />
          <button
            type="button"
            className="btn btn-sm"
            disabled={!selectedNodes.some((n) => n.record.kind === 'file' && n.meta)}
            onClick={() => {
              const files = selectedNodes.filter((n) => n.record.kind === 'file' && n.meta);
              files.forEach(queueDownload);
              if (files.length < selectedNodes.length) {
                toast('info', 'Folders cannot be downloaded as a whole — their files were queued individually where selected.');
              }
            }}
          >
            <IconDownload size={15} /> Download
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={selectedNodes.some((n) => n.meta === null)}
            onClick={() => setMoveTargets(selectedNodes)}
          >
            <IconMove size={15} /> Move
          </button>
          <button
            type="button"
            className="btn btn-sm btn-danger-ghost"
            onClick={() => setDeleteTargets(selectedNodes)}
          >
            <IconTrash size={15} /> Delete
          </button>
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            onClick={() => setSelected(new Set())}
          >
            Clear
          </button>
        </div>
      )}

      {nodesError ? (
        <div className="card">
          <EmptyState
            icon={<IconRefresh size={30} />}
            title="Could not load your files"
            body={nodesError}
            action={
              <button type="button" className="btn btn-primary" onClick={() => void refreshNodes()}>
                Try again
              </button>
            }
          />
        </div>
      ) : nodesLoading ? (
        <div className="card" style={{ padding: 18 }} aria-label="Loading your files">
          {[0, 1, 2, 3, 4].map((i) => (
            <div key={i} className="row" style={{ padding: '9px 0' }}>
              <span className="skeleton" style={{ width: 38, height: 38, borderRadius: 10 }} />
              <span className="skeleton" style={{ height: 15, width: `${42 - i * 5}%` }} />
              <span className="spacer" />
              <span className="skeleton" style={{ height: 15, width: 70 }} />
            </div>
          ))}
          <p className="small faint" style={{ margin: '10px 0 0' }}>
            Fetching and decrypting your file list…
          </p>
        </div>
      ) : visible.length === 0 ? (
        <div className="card">
          {searching ? (
            <EmptyState
              icon={<IconSearch size={30} />}
              title="No matches"
              body={`Nothing in your files matches “${search.trim()}”. Search runs locally over decrypted names, so it covers every folder.`}
              action={
                <button type="button" className="btn" onClick={() => setSearch('')}>
                  Clear search
                </button>
              }
            />
          ) : folderId === null && nodes.length === 0 ? (
            <EmptyState
              icon={<IconUpload size={30} />}
              title="Your vault is empty"
              body="Drop files anywhere on this page, or use Upload. Each file is encrypted in your browser in 4 MiB chunks before anything is sent — interrupted uploads can be resumed without re-sending finished chunks."
              action={
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => fileInputRef.current?.click()}
                >
                  <IconUpload size={16} /> Upload your first file
                </button>
              }
            />
          ) : (
            <EmptyState
              icon={<IconFolder size={30} />}
              title="This folder is empty"
              body="Drop files here to upload them into this folder, or create a subfolder."
              action={
                <div className="row">
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => fileInputRef.current?.click()}
                  >
                    <IconUpload size={16} /> Upload files
                  </button>
                  <button type="button" className="btn" onClick={() => setNewFolderOpen(true)}>
                    <IconFolderPlus size={16} /> New folder
                  </button>
                </div>
              }
            />
          )}
        </div>
      ) : view === 'list' ? (
        <div className="card" style={{ overflowX: 'auto' }}>
          <table className="file-table">
            <thead>
              <tr>
                <th className="check-cell">
                  <input
                    type="checkbox"
                    aria-label="Select all"
                    checked={allVisibleSelected}
                    onChange={(e) =>
                      setSelected(
                        e.target.checked
                          ? new Set(visible.map((n) => n.record.id))
                          : new Set(),
                      )
                    }
                  />
                </th>
                <th className="sortable" onClick={() => onSortHeader('name')}>
                  Name{sortIndicator('name')}
                </th>
                <th className="sortable hide-sm" onClick={() => onSortHeader('modified')}>
                  Modified{sortIndicator('modified')}
                </th>
                <th className="sortable" onClick={() => onSortHeader('size')}>
                  Size{sortIndicator('size')}
                </th>
                <th aria-label="Actions" style={{ width: 52 }} />
              </tr>
            </thead>
            <tbody>
              {visible.map((node) => {
                const broken = node.meta === null;
                const isSelected = selected.has(node.record.id);
                return (
                  <tr
                    key={node.record.id}
                    className={isSelected ? 'selected' : ''}
                    onDoubleClick={() => openNode(node)}
                  >
                    <td className="check-cell">
                      <input
                        type="checkbox"
                        aria-label={`Select ${nodeName(node)}`}
                        checked={isSelected}
                        onChange={() => toggleSelected(node.record.id)}
                      />
                    </td>
                    <td>
                      <div className="file-name-cell">
                        <FileTypeIcon
                          name={nodeName(node)}
                          mime={node.meta?.mime ?? ''}
                          kind={node.record.kind}
                          broken={broken}
                        />
                        <div style={{ minWidth: 0 }}>
                          {node.record.kind === 'folder' && !broken ? (
                            <button
                              type="button"
                              className="link-btn file-name"
                              style={{ color: 'var(--text)', display: 'block', textAlign: 'left' }}
                              onClick={() => openNode(node)}
                            >
                              {nodeName(node)}
                            </button>
                          ) : (
                            <span className="file-name" title={nodeName(node)}>
                              {nodeName(node)}
                            </span>
                          )}
                          {searching && <div className="file-path">{pathOf(nodes, node)}</div>}
                          {broken && (
                            <div className="file-path" style={{ color: 'var(--danger)' }}>
                              Could not be decrypted — the stored data may be corrupted. You can
                              still delete it to reclaim space.
                            </div>
                          )}
                        </div>
                      </div>
                    </td>
                    <td className="hide-sm muted" title={formatDate(node.meta?.modifiedAt)}>
                      {node.meta ? formatRelative(node.meta.modifiedAt) : '—'}
                    </td>
                    <td className="muted">
                      {node.record.kind === 'folder' ? '—' : formatBytes(node.meta?.size ?? node.record.cipherBytes)}
                    </td>
                    <td>{itemMenu(node)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="file-grid">
          {visible.map((node) => {
            const broken = node.meta === null;
            const isSelected = selected.has(node.record.id);
            return (
              <div
                key={node.record.id}
                className={`file-card${isSelected ? ' selected' : ''}`}
                role="button"
                tabIndex={0}
                aria-label={nodeName(node)}
                onClick={() => {
                  if (node.record.kind === 'folder' && !broken) openNode(node);
                  else toggleSelected(node.record.id);
                }}
                onDoubleClick={() => openNode(node)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') openNode(node);
                  if (e.key === ' ') {
                    e.preventDefault();
                    toggleSelected(node.record.id);
                  }
                }}
              >
                <span
                  className="file-card-check"
                  onClick={(e) => e.stopPropagation()}
                  onDoubleClick={(e) => e.stopPropagation()}
                >
                  <input
                    type="checkbox"
                    aria-label={`Select ${nodeName(node)}`}
                    checked={isSelected}
                    onChange={() => toggleSelected(node.record.id)}
                  />
                </span>
                <span className="file-card-menu">{itemMenu(node)}</span>
                <FileTypeIcon
                  name={nodeName(node)}
                  mime={node.meta?.mime ?? ''}
                  kind={node.record.kind}
                  broken={broken}
                  size={24}
                />
                <div className="file-card-name" title={nodeName(node)}>
                  {nodeName(node)}
                </div>
                <div className="file-card-meta">
                  {broken
                    ? 'Unreadable'
                    : node.record.kind === 'folder'
                      ? searching
                        ? pathOf(nodes, node)
                        : 'Folder'
                      : `${formatBytes(node.meta?.size ?? 0)} · ${formatRelative(node.meta?.modifiedAt)}`}
                </div>
              </div>
            );
          })}
        </div>
      )}

      <p className="small faint" style={{ marginTop: 16 }}>
        Tip: drag files or folders anywhere onto this page to upload. Uploads are encrypted
        chunk by chunk in your browser; if one is interrupted, retrying resumes from the
        chunks the server already has.
      </p>

      {dragging && (
        <div className="drop-overlay" aria-hidden="true">
          <div className="drop-box">
            <IconUpload size={40} />
            <h2>Drop to upload</h2>
            <p>
              {searching || folderId === null
                ? 'Files will be encrypted and added to My files.'
                : `Files will be encrypted and added to “${nodeName(breadcrumb[breadcrumb.length - 1])}”.`}
            </p>
          </div>
        </div>
      )}

      {newFolderOpen && (
        <NewFolderDialog parentId={searching ? null : folderId} onClose={() => setNewFolderOpen(false)} />
      )}
      {renameTarget && <RenameDialog node={renameTarget} onClose={() => setRenameTarget(null)} />}
      {moveTargets && <MoveDialog targets={moveTargets} onClose={() => setMoveTargets(null)} />}
      {deleteTargets && (
        <DeleteDialog
          targets={deleteTargets}
          onClose={() => setDeleteTargets(null)}
          onDeleted={() => setSelected(new Set())}
        />
      )}
      {shareTarget && <ShareDialog node={shareTarget} onClose={() => setShareTarget(null)} />}
    </div>
  );
}
