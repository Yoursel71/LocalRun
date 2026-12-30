import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  // noVNC uses top-level await.
  build: { target: 'es2022' },
  optimizeDeps: { esbuildOptions: { target: 'es2022' } },
  server: {
    port: 5173,
    proxy: { '/api': { target: process.env.LOCALRUN_API || 'http://127.0.0.1:8000', changeOrigin: true, ws: true } },
  },
})

