import type { Route } from './api'
import { LANG } from './lang'

/** Una carpeta de rutas. `rules` son los ajustes puestos a todo lo que cuelga de ella (`* /v1/auth/*`). */
export type Folder = {
  path: string
  /** Lo que se muestra: varias carpetas sin nada más van juntas (`api/execute`) */
  name: string
  folders: Folder[]
  routes: Route[]
  rules: Route[]
  /** Cuántas rutas tiene, con todo lo de adentro */
  total: number
}

export const pathOf = (route: string) => route.slice(route.indexOf(' ') + 1)
export const methodOf = (route: string) => route.slice(0, route.indexOf(' '))
export const isGroup = (route: string) => route.endsWith('/*')

/** ¿Este trozo es un identificador? Igual que `is_id` en `src/stats.rs`; uno largo llega recortado (`masked`). */
function isId(s: string) {
  if (s.startsWith('{')) return false
  if (s.endsWith('…')) return true
  const digits = s.replace(/\D/g, '').length
  const hyphens = s.split('-').length - 1
  return (
    s.includes('@') ||
    (digits > 0 && digits === s.length) ||
    (digits > 0 && s.length >= 12 && /^[\da-f-]+$/i.test(s)) ||
    (digits >= 2 && s.length >= 16 && hyphens <= 1 && !s.includes('.')) ||
    (s.length >= 40 && hyphens <= 2)
  )
}

/** La ruta de una solicitud, con el nombre que le da el agente: igual que `route_of` en `src/stats.rs`. */
export function routeOf(method: string, url: string) {
  let path = url.split('?')[0]!
  try {
    path = decodeURIComponent(path)
  } catch {
    // mal escrita: se queda como llegó
  }
  const parts = path.replace(/\/+$/, '').split('/').map((s) => (isId(s) ? ':id' : s.slice(0, 80)))
  const file = /\.(m?js|css|map|png|jpe?g|webp|svg|gif|ico|woff2?|mp[34]|wasm)$/.exec(parts.at(-1)!)
  if (file) parts[parts.length - 1] = `*.${file[1]}`
  return `${method === 'HEAD' ? 'GET' : method.toUpperCase()} ${parts.join('/') || '/'}`
}

/** El comienzo fijo de una ruta: lo que tienen en común sus solicitudes. */
export const fixedPart = (route: string) => pathOf(route).split(/:id|\{|\*/)[0]!

const BY_FILE: Record<string, string> = { js: 'js', mjs: 'js', css: 'css', map: 'json', wasm: 'file', woff: 'font', woff2: 'font', mp3: 'media', mp4: 'media' }

/** Qué contesta una ruta. En un sitio estático Garita no ve la respuesta: queda lo que diga la extensión. */
export const formatOf = (r: Route) => {
  const file = /\*\.(\w+)$/.exec(r.route)?.[1]
  return r.sends ?? (file ? (BY_FILE[file] ?? 'image') : undefined)
}

/** Qué contesta una carpeta: lo de casi todas sus rutas. Si hay de todo, nada. */
export function formatIn(f: Folder) {
  const count = new Map<string, number>()
  let total = 0
  for (const r of routesIn(f)) {
    const kind = formatOf(r)
    if (!kind) continue
    total++
    count.set(kind, (count.get(kind) ?? 0) + 1)
  }
  return [...count].find(([, n]) => n >= total * 0.8)?.[0]
}

const empty = (path: string, name: string): Folder => ({
  path,
  name,
  folders: [],
  routes: [],
  rules: [],
  total: 0,
})

/** Todo lo que cuelga de una carpeta. */
export const routesIn = (f: Folder): Route[] => [...f.routes, ...f.folders.flatMap(routesIn)]

export const findFolder = (f: Folder, path: string): Folder | undefined =>
  f.path === path ? f : f.folders.map((x) => findFolder(x, path)).find(Boolean)

/** Las rutas en carpetas, por nombre. Una carpeta con una sola ruta no se abre: la ruta queda en la de arriba. */
export function tree(routes: Route[]): Folder {
  const root = empty('', '')
  const all = new Map([['', root]])
  const folder = (path: string): Folder => {
    const known = all.get(path)
    if (known) return known
    const cut = path.lastIndexOf('/')
    const made = empty(path, path.slice(cut + 1))
    folder(path.slice(0, cut)).folders.push(made)
    all.set(path, made)
    return made
  }
  for (const route of routes) {
    const path = pathOf(route.route)
    const cut = path.lastIndexOf('/')
    const parent = folder(path.slice(0, cut))
    if (isGroup(route.route)) parent.rules.push(route)
    else parent.routes.push(route)
  }
  tidy(root)
  return root
}

function tidy(f: Folder) {
  f.folders.forEach(tidy)
  f.folders = f.folders.flatMap((sub) => {
    if (sub.rules.length || sub.total > 1) return [sub]
    f.routes.push(...sub.routes)
    return []
  })
  f.folders = f.folders.map((sub) => {
    const only = sub.folders[0]
    return only && sub.folders.length === 1 && !sub.routes.length && !sub.rules.length
      ? { ...only, name: `${sub.name}/${only.name}` }
      : sub
  })
  f.folders.sort((a, b) => a.name.localeCompare(b.name, LANG, { numeric: true }))
  f.total = f.routes.length + f.folders.reduce((n, x) => n + x.total, 0)
}
