import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react()],
  server: {
    // Keeps the dev server on this computer only (not reachable from the network)
    host: 'localhost',
    // Lets the app use the shared styles in the repo's src/styles folder,
    // without opening the rest of the repo to the dev server
    fs: { allow: ['.', '../src/styles'] },
    // Sends /api/... requests to the Python API on port 8000
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8000',
        rewrite: (path) => path.replace(/^\/api/, ''),
      },
    },
  },
})