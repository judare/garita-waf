import { readFileSync } from 'node:fs'
import { join } from 'node:path'

/** Lo que comparten `/brechas` y `/brechas/bancos` al compilar: la portada, el `<head>` y los íconos. */
export const FOLDER = join(import.meta.dirname, '../../../brechas')
const LOGO = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2.5 21.5v-10a9.5 9.5 0 0 1 8.2-9.42V21.5z"/><path d="M13.3 14.1h8.2v7.4h-8.2z"/><path d="M13.3 2.08a9.5 9.5 0 0 1 8.2 9.42h-8.2z"/></svg>'
const SITE = 'https://garita.run'

export const safe = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')
export const link = (url: string, text: string) => `<a href="${safe(url)}" target="_blank" rel="noopener">${text}</a>`
export const icon = (name: string) => `data:image/webp;base64,${readFileSync(join(FOLDER, 'iconos', `${name}.webp`)).toString('base64')}`

export const head = (path: string, title: string, about: string) => `<title>${title}</title>
    <meta name="description" content="${about}" />
    <link rel="canonical" href="${SITE}${path}" />
    <meta property="og:type" content="website" />
    <meta property="og:url" content="${SITE}${path}" />
    <meta property="og:title" content="${title}" />
    <meta property="og:description" content="${about}" />
    <meta property="og:image" content="${SITE}/og-es.jpg" />
    <meta name="twitter:card" content="summary_large_image" />`

/** La portada: el cielo, el globo (con lo que vaya encima) y el texto. */
export const cover = (over: string, intro: string) => `<section class="cover"><picture class="sky"><source media="(prefers-color-scheme:dark)" srcset="./src/landing/sky-night.webp"><img src="./src/landing/sky-dusk.webp" alt=""></picture><div class="globe"><img src="./src/brechas/colombia.webp" alt="" width="1700" height="1700">${over}</div>
<header><a class="logo" href="./">${LOGO}Garita</a><nav></nav><a class="in" href="./app">Entrar</a><a class="pill" href="./app?crear">Crear cuenta</a></header>
<div class="w intro">${intro}</div></section>`

/** Llena el molde (`brechas.html`). En el servidor de Vite las imágenes van con su ruta de `src`. */
export function paint(shell: string, top: string, body: string, globeAt: string) {
  const sources = body.replace('./src/brechas/colombia.webp', globeAt).replaceAll('./src/landing/sky-', globeAt.startsWith('./src') ? './src/landing/sky-' : './sky-')
  return shell.replace('<title>Garita</title>', () => top).replace('<!--body-->', () => sources)
}
