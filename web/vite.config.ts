import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://127.0.0.1:8788',
    },
  },
  build: {
    // Server routes the SPA under /app. Root-absolute asset URLs 404
    // behind the production reverse proxy unless the base is pinned.
    base: '/app/',
    outDir: 'dist',
    sourcemap: false,
  },
});
