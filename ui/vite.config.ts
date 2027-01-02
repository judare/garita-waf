import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig, loadEnv, type Plugin } from 'vite'
import { bancos } from './src/brechas/bancos'
import { breaches } from './src/brechas/page'
import { phishing } from './src/brechas/phishing'
import { build, links, RIVALS, type Lang } from './src/vs/pages'

const FLAGS = join(dirname(createRequire(import.meta.url).resolve('flag-icons/package.json')), 'flags/4x3')

const api = (mode: string) => ({
  target: loadEnv(mode, import.meta.dirname, 'WAF_').WAF_API || 'http://127.0.0.1:4510',
  changeOrigin: true,
})

/** `vs.html` es el molde: de él sale una página por comparación y por idioma, en `dist/vs`. */
const versus = (): Plugin => ({
  name: 'comparaciones',
  transformIndexHtml: (html) => html.replace('<!--versus-->', links(/<html lang="en"/.test(html) ? 'en' : 'es')),
  configureServer(server) {
    server.middlewares.use(async (req, res, next) => {
      const [, en, id] = /^(\/en)?\/vs\/([a-z0-9-]+)$/.exec(req.url?.split('?')[0] ?? '') ?? []
      if (!RIVALS.some((r) => r.id === id)) return next()
      const page = build(readFileSync('vs.html', 'utf8').replaceAll('="./', '="/'), id!, en ? 'en' : 'es').replaceAll('="./', '="/')
      res.setHeader('content-type', 'text/html').end(await server.transformIndexHtml(req.url!, page))
    })
  },
  writeBundle({ dir }) {
    const shell = readFileSync(join(dir!, 'vs.html'), 'utf8')
    mkdirSync(join(dir!, 'vs'), { recursive: true })
    for (const { id } of RIVALS) for (const lang of ['es', 'en'] satisfies Lang[]) writeFileSync(join(dir!, 'vs', lang === 'en' ? `${id}-en.html` : `${id}.html`), build(shell, id, lang))
  },
})

/** `/brechas` y sus subpáginas: el molde es `brechas.html` y los datos están en `brechas/`, en la raíz del repo. */
const registry = (): Plugin => ({
  name: 'brechas',
  configureServer(server) {
    server.middlewares.use(async (req, res, next) => {
      const path = req.url?.split('?')[0]
      const make = { '/brechas': breaches, '/brechas/bancos': bancos, '/brechas/phishing': phishing }[path ?? '']
      if (!make) return next()
      const page = make(readFileSync('brechas.html', 'utf8'), './src/brechas/colombia.webp').replaceAll('="./', '="/')
      res.setHeader('content-type', 'text/html').end(await server.transformIndexHtml(req.url!, page))
    })
  },
  writeBundle({ dir }) {
    const file = join(dir!, 'brechas.html')
    const shell = readFileSync(file, 'utf8')
    writeFileSync(join(dir!, 'bancos.html'), bancos(shell))
    writeFileSync(join(dir!, 'phishing.html'), phishing(shell))
    writeFileSync(file, breaches(shell))
  },
})

/** El build queda en archivos de nombre fijo (el mapa aparte): Rust los mete en el binario (`src/cloud/files.rs`). */
export default defineConfig(({ mode }) => ({
  base: './',
  plugins: [
    react(),
    tailwindcss(),
    versus(),
    registry(),
    {
      name: 'banderas',
      generateBundle() {
        for (const f of readdirSync(FLAGS).filter((f) => /^[a-z]{2}\.svg$/.test(f)))
          this.emitFile({ type: 'asset', fileName: `flags/${f}`, source: readFileSync(join(FLAGS, f)) })
      },
    },
    {
      // como en garita.run: la presentación en `/` y el panel en `/app`
      name: 'presentacion',
      apply: 'serve',
      configureServer(server) {
        server.middlewares.use((req, _, next) => {
          const [path, query] = (req.url ?? '').split('?'), file = { '/': '/landing.html', '/en': '/landing-en.html' }[path ?? '']
          if (file) req.url = file + (query ? `?${query}` : '')
          next()
        })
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
  // las fichas públicas (`/cve`) las arma el cloud con lo que hay en su base: aquí se ven las de ese cloud
  // las páginas del honeypot se muestran también en el panel (`HoneypotReplay.tsx`)
  server: { port: 5190, fs: { allow: ['.', '../honeypot'] }, proxy: Object.fromEntries(['/api', '/flags', '/icons', '^/(en/)?(cve|cwe|attack)(/|\\.(css|js)|$)'].map((path) => [path, api(mode)])) },
  build: {
    modulePreload: false,
    chunkSizeWarningLimit: 1200,
    rolldownOptions: {
      input: { app: 'index.html', landing: 'landing.html', 'landing-en': 'landing-en.html', vs: 'vs.html', cve: 'cve.html', brechas: 'brechas.html' },
      output: {
        entryFileNames: '[name].js',
        chunkFileNames: '[name].js',
        assetFileNames: '[name][extname]',
      },
    },
  },
}))
