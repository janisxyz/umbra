/**
 * Minimal Node.js type shims for vite.config.ts only.
 *
 * The web package deliberately has no @types/node dependency (the app
 * code is browser-only), but the SRI plugin in vite.config.ts runs in
 * Node at build time. These declarations cover exactly the handful of
 * node:crypto / node:fs / node:path functions that plugin uses, so
 * `tsc --noEmit` (which includes vite.config.ts) stays clean without
 * adding a dependency. Do not grow this into a general Node API surface;
 * app code must not use Node APIs.
 */

interface Buffer extends Uint8Array {}

declare const Buffer: {
  from(data: string, encoding: 'utf8'): Buffer;
};

declare module 'node:crypto' {
  export function createHash(algorithm: string): {
    update(data: Uint8Array): { digest(encoding: 'base64'): string };
  };
}

declare module 'node:fs' {
  export function readdirSync(path: string): string[];
  export function readFileSync(path: string): Buffer;
  export function readFileSync(path: string, encoding: 'utf8'): string;
  export function statSync(path: string): { isDirectory(): boolean };
  export function writeFileSync(path: string, data: string): void;
}

declare module 'node:path' {
  export function join(...parts: string[]): string;
  export function relative(from: string, to: string): string;
  export const sep: string;
}
