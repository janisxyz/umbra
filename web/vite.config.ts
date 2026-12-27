import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// In production the Axum server serves web/dist itself (same origin), so the
// API is always reached with relative /api paths. The proxy below is only for
// `npm run dev`, forwarding API calls to a locally running Umbra server.
export default defineConfig({
  plugins: [react()],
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
