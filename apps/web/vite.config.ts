import { defineConfig, type ProxyOptions } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import path from 'node:path';

const HARNESS_TARGET = 'http://127.0.0.1:8000';
const CONTROL_PLANE_TARGET = 'http://127.0.0.1:8080';

function proxyEntry(target: string): ProxyOptions {
  return {
    target,
    changeOrigin: true,
  };
}

// Keep dev proxy routes aligned with deploy/compose/nginx.full.conf.
const DEV_PROXY: Record<string, ProxyOptions> = {
  '/healthz': proxyEntry(HARNESS_TARGET),
  '/api/v1/evals': proxyEntry(HARNESS_TARGET),
  '/api/v1/incidents': proxyEntry(HARNESS_TARGET),
  '/api/v1/investigations': proxyEntry(HARNESS_TARGET),
  '/api/v1/memory': proxyEntry(HARNESS_TARGET),
  '/api/v1/remediation': proxyEntry(HARNESS_TARGET),
  '/api/v1/chatops': proxyEntry(HARNESS_TARGET),
  '/api/v1/guard': proxyEntry(HARNESS_TARGET),
  '/api/v1/topology': proxyEntry(CONTROL_PLANE_TARGET),
  '/api/v1/assets': proxyEntry(CONTROL_PLANE_TARGET),
  '/api/v1/hosts': proxyEntry(CONTROL_PLANE_TARGET),
  '/api/v1/kubernetes': proxyEntry(CONTROL_PLANE_TARGET),
  '/api/v1/k8s': proxyEntry(CONTROL_PLANE_TARGET),
  '/api/v1/databases': proxyEntry(CONTROL_PLANE_TARGET),
  '/api/v1/nginx': proxyEntry(CONTROL_PLANE_TARGET),
  '/api/v1/consoles': proxyEntry(CONTROL_PLANE_TARGET),
  '/api/v1/console': proxyEntry(CONTROL_PLANE_TARGET),
  '/api/v1/plugins': proxyEntry(CONTROL_PLANE_TARGET),
  '/api/v1/compliance': proxyEntry(CONTROL_PLANE_TARGET),
  '/api/v1/iam': proxyEntry(CONTROL_PLANE_TARGET),
  '/api/v1/pki': proxyEntry(CONTROL_PLANE_TARGET),
  '/api/v1/telemetry': proxyEntry(CONTROL_PLANE_TARGET),
  '/api/v1/gateway': proxyEntry(CONTROL_PLANE_TARGET),
  '/api/v1/capabilities': proxyEntry(CONTROL_PLANE_TARGET),
  '/api/v1/workspaces': proxyEntry(CONTROL_PLANE_TARGET),
};

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
  server: {
    port: 5173,
    strictPort: false,
    proxy: DEV_PROXY,
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (!id.includes('node_modules')) return undefined;
          if (id.includes('@xyflow/react') || id.includes('@xyflow/system')) {
            return 'xyflow';
          }
          // Keep @tanstack/react-table inside the lazy evals chunk instead of forcing it into eager boot.
          if (id.includes('@tanstack/react-virtual') || id.includes('@tanstack/virtual-core')) {
            return 'tanstack-virtual';
          }
          if (
            id.includes('/react/') ||
            id.includes('/react-dom/') ||
            id.includes('/scheduler/') ||
            id.includes('\\react\\') ||
            id.includes('\\react-dom\\') ||
            id.includes('\\scheduler\\')
          ) {
            return 'react-vendor';
          }
          if (id.includes('i18next') || id.includes('react-i18next')) {
            return 'i18n';
          }
          if (id.includes('lucide-react')) {
            return 'icons';
          }
          return undefined;
        },
      },
    },
  },
});
