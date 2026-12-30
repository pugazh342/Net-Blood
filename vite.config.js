import { defineConfig } from 'vite';

const apiProxy = {
  '/api': {
    target: process.env.AI_NIDS_API_URL || 'http://127.0.0.1:8000',
    changeOrigin: true,
  },
};

export default defineConfig({
  server: {
    host: '0.0.0.0',
    port: 5173,
    allowedHosts: true,
    proxy: apiProxy,
  },
  preview: {
    host: '0.0.0.0',
    port: 4173,
    allowedHosts: true,
    proxy: apiProxy,
  },
});
