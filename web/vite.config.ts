import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// The dev server proxies the API (including WebSockets) to a local backend,
// so the browser only ever talks to one origin - the same as in production.
export default defineConfig({
  plugins: [react()],
  build: {
    target: 'es2020',
    chunkSizeWarningLimit: 700,
    rollupOptions: {
      output: {
        manualChunks: {
          react: ['react', 'react-dom'],
        },
      },
    },
  },
  server: {
    proxy: {
      '/api': { target: process.env.RD_BACKEND || 'http://127.0.0.1:8080', ws: true },
    },
  },
})
