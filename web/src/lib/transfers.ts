export type TransferStatus = 'queued' | 'active' | 'done' | 'error' | 'cancelled';

export interface Transfer {
  id: string;
  kind: 'upload' | 'download';
  name: string;
  /** Plaintext bytes total. */
  size: number;
  /** Plaintext bytes confirmed transferred so far. */
  doneBytes: number;
  status: TransferStatus;
  error?: string;
  /** Extra context, e.g. "Resuming — 12 of 40 chunks already on the server". */
  note?: string;
}
