/// <reference path="./node-shims.d.ts" />
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';

/**
 * Subresource Integrity for the built app shell (MITM hardening).
 *
 * After Vite writes dist/, this plugin hashes the final on-disk bytes of
 * every JS/CSS asset (including public/theme-init.js, copied verbatim)
 * and:
 *   1. injects `integrity="sha384-…"` + `crossorigin="anonymous"` into
 *      dist/index.html for each local <script src> / stylesheet /
 *      modulepreload reference, so the browser refuses a tampered asset;
 *   2. emits dist/integrity.json, a flat { "/path": "sha384-…" } manifest
 *      (same key/value shape the server serves at
 *      /.well-known/umbra-integrity.json) for out-of-band verification,
 *      including the patched index.html itself;
 *   3. fails the build if index.html references an external (http/https/
 *      protocol-relative) script or stylesheet, if a referenced local
 *      asset is missing, or if built CSS pulls an external @import/url().
 *      Umbra must ship zero external resources (no CDN, no webfonts).
 *
 * writeBundle + on-disk hashing is deliberate: hashes cover exactly the
 * bytes that will be served, regardless of plugin/minifier ordering.
 * Honest limit: SRI anchors trust in index.html; whoever can rewrite
 * index.html can rewrite the hashes. It stops asset-only tampering and
 * makes shell tampering detectable against a pinned manifest, it does
 * not create a trust root from nothing.
 */
function sriPlugin(): Plugin {
  const sha384 = (bytes: Buffer): string =>
    `sha384-${createHash('sha384').update(bytes).digest('base64')}`;

  return {
    name: 'umbra-sri',
    apply: 'build',
    enforce: 'post',
    writeBundle(options) {
      const outDir = options.dir;
      if (!outDir) throw new Error('umbra-sri: no output directory');

      const walk = (dir: string): string[] =>
        readdirSync(dir).flatMap((name) => {
          const path = join(dir, name);
          return statSync(path).isDirectory() ? walk(path) : [path];
        });
      const urlPath = (path: string): string =>
        `/${relative(outDir, path).split(sep).join('/')}`;

      // Hash every JS/CSS asset in dist (bundle output + public/ copies).
      const manifest: Record<string, string> = {};
      for (const path of walk(outDir)) {
        if (/\.(?:js|css)$/.test(path)) {
          manifest[urlPath(path)] = sha384(readFileSync(path));
        }
      }

      // External-resource guard for built CSS.
      for (const path of walk(outDir)) {
        if (!path.endsWith('.css')) continue;
        const css = readFileSync(path, 'utf8');
        if (
          /@import\s+(?:url\()?\s*['"]?(?:https?:)?\/\//i.test(css) ||
          /url\(\s*['"]?(?:https?:)?\/\//i.test(css)
        ) {
          throw new Error(`umbra-sri: external resource in ${urlPath(path)}`);
        }
      }

      // Patch index.html: SRI on local script/stylesheet references,
      // hard failure on external ones.
      const indexPath = join(outDir, 'index.html');
      let html = readFileSync(indexPath, 'utf8');
      html = html.replace(/<(script|link)\b[^>]*>/gi, (tag: string, kind: string) => {
        const attr = kind.toLowerCase() === 'script' ? 'src' : 'href';
        const match = new RegExp(`\\b${attr}="([^"]*)"`).exec(tag);
        if (!match) return tag;
        const ref = match[1];
        if (/^(?:https?:)?\/\//i.test(ref)) {
          throw new Error(
            `umbra-sri: external resource referenced in index.html: ${ref}`,
          );
        }
        if (!/\.(?:js|css)(?:\?.*)?$/.test(ref)) return tag; // e.g. data: favicon
        const key = ref.startsWith('/') ? ref : `/${ref.replace(/^\.\//, '')}`;
        const integrity = manifest[key];
        if (!integrity) {
          throw new Error(`umbra-sri: referenced asset missing from dist: ${ref}`);
        }
        // Normalize: Vite emits a bare `crossorigin`; replace any existing
        // integrity/crossorigin so exactly one of each remains.
        const patched = tag
          .replace(/\s+integrity="[^"]*"/i, '')
          .replace(/\s+crossorigin(?:="[^"]*")?/i, '');
        return patched.replace(
          />$/,
          ` crossorigin="anonymous" integrity="${integrity}">`,
        );
      });
      writeFileSync(indexPath, html);
      manifest['/index.html'] = sha384(Buffer.from(html, 'utf8'));

      const sorted = Object.fromEntries(
        Object.entries(manifest).sort(([a], [b]) => a.localeCompare(b)),
      );
      writeFileSync(
        join(outDir, 'integrity.json'),
        `${JSON.stringify(sorted, null, 2)}\n`,
      );
    },
  };
}

// In production the Axum server serves web/dist itself (same origin), so the
// API is always reached with relative /api paths. The proxy below is only for
// `npm run dev`, forwarding API calls to a locally running Umbra server.
export default defineConfig({
  plugins: [react(), sriPlugin()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8080',
        changeOrigin: false,
      },
    },
  },
  preview: {
    host: '127.0.0.1',
    port: 4173,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8080',
        changeOrigin: false,
      },
    },
  },
  build: {
    outDir: 'dist',
    sourcemap: false,
    // Single-page app with hash routing; keep asset names stable and simple.
    assetsInlineLimit: 4096,
  },
});
