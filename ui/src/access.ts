import type { Route } from './api'
import { isGroup, methodOf, pathOf } from './routeTree'

/** Todo el proyecto, como una carpeta más */
export const WHOLE = '* /*'

const FILES = /^.*\.(js|mjs|css|map|png|jpg|jpeg|webp|svg|gif|ico|woff|woff2|mp3|mp4|wasm)$/
/** `/login/` → `* /login`, como la guarda el servidor (`route_of` en `src/stats.rs`). `null` si está mal escrita. */
export function routeNamed(line: string): string | null {
  const [, method = '*', path = ''] = /^(?:(\*|[a-z]+)\s+)?(\S+)$/i.exec(line.trim()) ?? []
  if (!path.startsWith('/') || /[?#]/.test(path) || !['*', 'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'].includes(method.toUpperCase())) return null
  const parts = path.replace(/\/+$/, '').split('/').map((p) => (/^\d+$/.test(p) ? ':id' : p))
  parts.push(parts.pop()!.replace(FILES, '*.$1'))
  return `${method.toUpperCase()} ${parts.join('/') || '/'}`
}
/** Como se lee y se escribe: sin el método si son todos. */
export const written = (route: string) => (methodOf(route) === '*' ? pathOf(route) : route)

/** ¿`rule` cubre a `route`? Igual que `special` en `src/engine.rs`. */
export function covers(rule: string, route: string) {
  if (!['*', methodOf(route)].includes(methodOf(rule))) return false
  const [wanted, path] = [pathOf(rule).toLowerCase(), pathOf(route).toLowerCase()]
  return isGroup(rule) ? `${path}/`.startsWith(wanted.slice(0, -1)) : wanted === path
}

/** Las que quedarían por fuera de internet, de la más usada a la menos. */
export const closedBy = (routes: Route[], open: string[]) =>
  routes.filter((r) => !isGroup(r.route) && r.count > 0 && !open.some((o) => covers(o, r.route))).toSorted((a, b) => b.count - a.count)
