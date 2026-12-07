import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { gzipSync } from 'node:zlib';

const devHub = process.env.KVISIOR_DEV_HUB;
const hubPrefixes = ['/v1/', '/auth/', '/api/', '/sensor/', '/sentry/', '/anomaly/', '/audit/', '/scanner/', '/honey/'];

export default defineConfig({
  css: {
    preprocessorOptions: {
      scss: {
        silenceDeprecations: ['import'],
      },
    },
  },
  plugins: [
    react(),
    {
      name: 'precompress-ui-assets',
      apply: 'build',
      enforce: 'post',
      generateBundle: {
        order: 'post',
        handler(_, bundle) {
          for (const entry of Object.values(bundle)) {
            if (!/\.(js|css)$/.test(entry.fileName)) continue;
            const source = entry.type === 'chunk' ? entry.code : entry.source;
            const gzip = gzipSync(source);
            if (gzip.length < Buffer.byteLength(source)) {
              this.emitFile({ type: 'asset', fileName: entry.fileName + '.gz', source: gzip });
            }
          }
        },
      },
    },
  ],
  build: {
    rollupOptions: {
      output: {
        manualChunks: { vendor: ['react', 'react-dom', 'react-router-dom'] },
      },
    },
  },
  server: {
    proxy: devHub
      ? Object.fromEntries(hubPrefixes.map(p => [p, { target: devHub, changeOrigin: true, secure: false, ws: true }]))
      : {
          '/v1/': {
            target: 'http://localhost:8080',
            changeOrigin: true,
          },
          '/auth/': {
            target: 'http://localhost:8080',
            changeOrigin: true,
          },
          '/api/': {
            target: 'http://tracee-bridge.wolfee-watcher.svc.cluster.local:8081',
            changeOrigin: true,
            rewrite: path => path.replace(/^\/api/, ''),
          },
          '/sensor/': {
            target: 'http://sensor.wolfee-watcher.svc.cluster.local:8080',
            changeOrigin: true,
            rewrite: path => path.replace(/^\/sensor/, ''),
          },
          '/sentry/': {
            target: 'http://sentry-audit.wolfee-watcher.svc.cluster.local:8080',
            changeOrigin: true,
            rewrite: path => path.replace(/^\/sentry/, ''),
          },
          '/anomaly/': {
            target: 'http://anomaly-detector.wolfee-watcher.svc.cluster.local:8080',
            changeOrigin: true,
            rewrite: path => path.replace(/^\/anomaly/, ''),
          },
          '/audit/': {
            target: 'http://audit-runner.wolfee-watcher.svc.cluster.local:8080',
            changeOrigin: true,
            rewrite: path => path.replace(/^\/audit/, ''),
          },
          '/scanner/': {
            target: 'http://scanner-agent.wolfee-watcher.svc.cluster.local:9090',
            changeOrigin: true,
            rewrite: path => path.replace(/^\/scanner/, ''),
          },
          '/honey/': {
            target: 'http://honey-operator.wolfee-watcher.svc.cluster.local:9095',
            changeOrigin: true,
            rewrite: path => path.replace(/^\/honey/, ''),
          },
        },
  },
});
