import { createContext, useContext } from 'react';
import type { NodeMetadata, NodeRecord, User } from '../types';
import type { DecryptedNode } from './nodes';
import type { PendingUpload } from './localStore';

export type ToastKind = 'success' | 'error' | 'info';

export interface UploadEntry {
  file: File;
  /** Path relative to the destination folder, for folder uploads. */
  relativePath?: string;
}

export interface AppContextValue {
  me: User;
  masterKey: CryptoKey;
  nodes: DecryptedNode[];
  nodesLoading: boolean;
  nodesError: string | null;
  refreshNodes: () => Promise<void>;
  refreshMe: () => Promise<void>;
  /** Insert or replace a node locally after a mutation, without a refetch. */
  upsertNode: (record: NodeRecord, meta: NodeMetadata) => void;
  removeNodes: (ids: string[]) => void;
  patchNodeMeta: (id: string, meta: NodeMetadata) => void;
  toast: (kind: ToastKind, message: string) => void;
  /** Queue files for encrypted chunked upload into a folder (null = root). */
  queueUploads: (entries: UploadEntry[], parentId: string | null) => Promise<void>;
  /** Queue an encrypted download + decrypt + save for a file node. */
  queueDownload: (node: DecryptedNode) => void;
  /** Interrupted uploads from a previous session that can be resumed. */
  pendingUploads: PendingUpload[];
  resumePendingUpload: (pending: PendingUpload, file: File) => void;
  discardPendingUpload: (pending: PendingUpload) => Promise<void>;
  /** Called after a password change so the app swaps in the new master key. */
  setMasterKey: (key: CryptoKey) => void;
  setMe: (me: User) => void;
  logout: () => Promise<void>;
}

export const AppContext = createContext<AppContextValue | null>(null);

export function useApp(): AppContextValue {
  const ctx = useContext(AppContext);
  if (!ctx) throw new Error('useApp must be used inside the authenticated app shell.');
  return ctx;
}
