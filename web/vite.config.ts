import { fileURLToPath, URL } from 'node:url'
import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import tailwindcss from '@tailwindcss/vite'

// La interfaz se compila dentro del paquete Go (internal/webui/static), que
// la embebe en el binario: en producción no hay Node, solo 104Scan.exe.
//
// `pnpm dev` (make web-dev) envía /api a un `104Scan ui` en marcha:
//   UI_TARGET=http://127.0.0.1:8104   por defecto
const uiTarget = process.env.UI_TARGET || 'http://127.0.0.1:8104'

export default defineConfig({
  plugins: [vue(), tailwindcss()],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  build: {
    outDir: fileURLToPath(new URL('../internal/webui/static', import.meta.url)),
    emptyOutDir: true,
  },
  server: {
    proxy: { '/api': { target: uiTarget, changeOrigin: true } },
  },
})
