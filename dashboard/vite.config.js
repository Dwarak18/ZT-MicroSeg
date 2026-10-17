import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// https://vitejs.dev/config/
const proxy = {
  '/api': {
    target: 'http://localhost:8000',
    changeOrigin: true,
    rewrite: (path) => path.replace(/^\/api/, '')
  },
  '/ws': {
    target: 'ws://localhost:8000',
    ws: true
  }
}

export default defineConfig({
  plugins: [react()],
  server: {
    port: 3000,
    proxy
  },
  preview: {
    port: 3000,
    proxy
  }
})
