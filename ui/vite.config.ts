import { readdirSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig, loadEnv } from 'vite'

const FLAGS = join(dirname(createRequire(import.meta.url).resolve('flag-icons/package.json')), 'flags/4x3')

/** La carpeta de `url` en garita.toml */
const PREFIX = '/garita'

const api = (mode: string) => ({
  target: loadEnv(mode, import.meta.dirname, 'WAF_').WAF_API || 'http://127.0.0.1:4510',
  changeOrigin: true,
  rewrite: (path: string) => `${PREFIX}${path}`,
})

/** El build queda en archivos de nombre fijo (el mapa aparte): Rust los mete en el binario (`src/cloud/files.rs`). */
export default defineConfig(({ mode }) => ({
  base: './',
  plugins: [
    react(),
    tailwindcss(),
    {
      name: 'banderas',
      generateBundle() {
        for (const f of readdirSync(FLAGS).filter((f) => /^[a-z]{2}\.svg$/.test(f)))
          this.emitFile({ type: 'asset', fileName: `flags/${f}`, source: readFileSync(join(FLAGS, f)) })
      },
    },
    {
      name: 'nombre-del-proceso',
      apply: 'serve',
      configureServer() {
        process.title = 'waf-panel'
      },
    },
  ],
  // en local, la API es la del cloud de esta máquina o la que diga `WAF_API` en `ui/.env.local`. Con uno real, bloquear es de verdad
  server: { port: 5190, proxy: Object.fromEntries(['/api', '/flags', '/icons'].map((path) => [path, api(mode)])) },
  build: {
    modulePreload: false,
    chunkSizeWarningLimit: 1200,
    rolldownOptions: {
      output: {
        entryFileNames: 'app.js',
        chunkFileNames: '[name].js',
        assetFileNames: (a) => (a.names.some((n) => n.startsWith('sea-')) ? '[name][extname]' : a.names.some((n) => n.startsWith('Globe')) ? 'Globe[extname]' : 'app[extname]'),
      },
    },
  },
}))
