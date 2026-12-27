import type { NodeMetadata, NodeRecord } from '../types';

/**
 * A node whose metadata has been decrypted in the browser.
 * `meta` is null when decryption failed (corrupted data or wrong key);
 * such items are shown as unreadable rather than silently dropped, so the
 * user can still delete them and reclaim quota.
 */
export interface DecryptedNode {
  record: NodeRecord;
  meta: NodeMetadata | null;
}

export function nodeName(node: DecryptedNode): string {
  return node.meta?.name ?? 'Unreadable item';
}

export function childrenOf(nodes: DecryptedNode[], parentId: string | null): DecryptedNode[] {
  return nodes.filter((n) => n.meta !== null && n.meta.parentId === parentId);
}

/** Unreadable nodes have no known parent; surface them at the root. */
export function rootNodes(nodes: DecryptedNode[]): DecryptedNode[] {
  return nodes.filter((n) => n.meta === null || n.meta.parentId === null);
}

export function byId(nodes: DecryptedNode[]): Map<string, DecryptedNode> {
  return new Map(nodes.map((n) => [n.record.id, n]));
}

/** Ancestor chain from the root down to (and including) the given folder. */
export function ancestorsOf(nodes: DecryptedNode[], folderId: string | null): DecryptedNode[] {
  if (!folderId) return [];
  const map = byId(nodes);
  const chain: DecryptedNode[] = [];
  const seen = new Set<string>();
  let current = map.get(folderId);
  while (current && !seen.has(current.record.id)) {
    seen.add(current.record.id);
    chain.unshift(current);
    const parentId = current.meta?.parentId ?? null;
    current = parentId ? map.get(parentId) : undefined;
  }
  return chain;
}

/** Display path like "Documents / Taxes" for search results. */
export function pathOf(nodes: DecryptedNode[], node: DecryptedNode): string {
  const parentId = node.meta?.parentId ?? null;
  if (!parentId) return 'My files';
  const chain = ancestorsOf(nodes, parentId);
  return chain.map(nodeName).join(' / ') || 'My files';
}

/** All descendants of a folder, deepest first (safe deletion order). */
export function descendantsOf(nodes: DecryptedNode[], folderId: string): DecryptedNode[] {
  const result: DecryptedNode[] = [];
  const queue: Array<{ id: string; depth: number }> = [{ id: folderId, depth: 0 }];
  const seen = new Set<string>([folderId]);
  const withDepth: Array<{ node: DecryptedNode; depth: number }> = [];
  while (queue.length > 0) {
    const { id, depth } = queue.shift()!;
    for (const child of childrenOf(nodes, id)) {
      if (seen.has(child.record.id)) continue;
      seen.add(child.record.id);
      withDepth.push({ node: child, depth: depth + 1 });
      if (child.record.kind === 'folder') {
        queue.push({ id: child.record.id, depth: depth + 1 });
      }
    }
  }
  withDepth.sort((a, b) => b.depth - a.depth);
  for (const entry of withDepth) result.push(entry.node);
  return result;
}

export function isDescendantOf(
  nodes: DecryptedNode[],
  candidateId: string,
  ancestorId: string,
): boolean {
  if (candidateId === ancestorId) return true;
  return descendantsOf(nodes, ancestorId).some((n) => n.record.id === candidateId);
}

/** Total plaintext size of a folder subtree (for delete confirmations). */
export function subtreeSize(nodes: DecryptedNode[], folderId: string): number {
  return descendantsOf(nodes, folderId).reduce((sum, n) => sum + (n.meta?.size ?? 0), 0);
}

/**
 * Pick a name that does not collide with siblings: "report.pdf",
 * "report (1).pdf", "report (2).pdf", …
 */
export function uniqueName(desired: string, siblingNames: Iterable<string>): string {
  const taken = new Set([...siblingNames].map((n) => n.toLowerCase()));
  if (!taken.has(desired.toLowerCase())) return desired;
  const dot = desired.lastIndexOf('.');
  const base = dot > 0 ? desired.slice(0, dot) : desired;
  const ext = dot > 0 ? desired.slice(dot) : '';
  for (let i = 1; i < 10_000; i += 1) {
    const candidate = `${base} (${i})${ext}`;
    if (!taken.has(candidate.toLowerCase())) return candidate;
  }
  return `${base} (${Date.now()})${ext}`;
}

export type SortKey = 'name' | 'size' | 'modified' | 'type';
export type SortDirection = 'asc' | 'desc';

export function sortNodes(
  nodes: DecryptedNode[],
  key: SortKey,
  direction: SortDirection,
): DecryptedNode[] {
  const dir = direction === 'asc' ? 1 : -1;
  return [...nodes].sort((a, b) => {
    // Folders always group before files, whatever the sort.
    const aFolder = a.record.kind === 'folder' ? 0 : 1;
    const bFolder = b.record.kind === 'folder' ? 0 : 1;
    if (aFolder !== bFolder) return aFolder - bFolder;
    let cmp = 0;
    switch (key) {
      case 'name':
        cmp = nodeName(a).localeCompare(nodeName(b), undefined, { sensitivity: 'base' });
        break;
      case 'size':
        cmp = (a.meta?.size ?? 0) - (b.meta?.size ?? 0);
        break;
      case 'modified':
        cmp = (a.meta?.modifiedAt ?? '').localeCompare(b.meta?.modifiedAt ?? '');
        break;
      case 'type': {
        const ext = (n: DecryptedNode) => {
          const name = nodeName(n);
          const i = name.lastIndexOf('.');
          return i > 0 ? name.slice(i + 1).toLowerCase() : '';
        };
        cmp = ext(a).localeCompare(ext(b));
        if (cmp === 0) cmp = nodeName(a).localeCompare(nodeName(b), undefined, { sensitivity: 'base' });
        break;
      }
    }
    if (cmp === 0) {
      cmp = nodeName(a).localeCompare(nodeName(b), undefined, { sensitivity: 'base' });
    }
    return cmp * dir;
  });
}
