import type { Route } from './api'
import { isGroup, methodOf, pathOf } from './routeTree'

/** Todo el proyecto, como una carpeta más */
export const WHOLE = '* /*'

const FILES = /^.*\.(js|mjs|css|map|png|jpg|jpeg|webp|svg|gif|ico|woff|woff2|mp3|mp4|wasm)$/
/** Pegada de un JSON, viene con comillas y comas. */
export const clean = (line: string) => line.trim().replace(/^[["'\s]+|["',\]\s]+$/g, '')

/** `{token}` es un tramo cualquiera; `{token:24+}`, uno de 24 o más letras, números, `-` y `_` (`slot` en `src/engine.rs`). */
const SLOT = /^\{[\w-]+(?::([1-9]\d{0,2})\+)?\}$/
/** `/login/` → `* /login`, como la guarda el servidor (`route_of` en `src/stats.rs`). `null` si está mal escrita. */
export function routeNamed(line: string): string | null {
  const [, method = '*', path = ''] = /^(?:(\*|[a-z]+)\s+)?(\S+)$/i.exec(clean(line)) ?? []
  if (!path.startsWith('/') || /[?#]/.test(path) || !['*', 'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'].includes(method.toUpperCase())) return null
  if (path.split('/').some((p) => /[{}]/.test(p) && !SLOT.test(p))) return null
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
  if (wanted.includes('{')) {
    const want = wanted.replace(/\/\*$/, '').split('/')
    const have = path.split('/')
    // `:id` es un identificador que el servidor ya resumió: no se sabe su largo
    const fits = (w: string, p: string) => {
      const slot = SLOT.exec(w)
      return slot ? !!p && (!slot[1] || p === ':id' || (p.length >= Number(slot[1]) && /^[\w-]+$/.test(p))) : w === p
    }
    return (have.length === want.length || (isGroup(rule) && have.length > want.length)) && want.every((w, i) => fits(w, have[i]!))
  }
  return isGroup(rule) ? `${path}/`.startsWith(wanted.slice(0, -1)) : wanted === path
}

/** Las que quedarían por fuera de internet, de la más usada a la menos. */
export const closedBy = (routes: Route[], open: string[]) =>
  routes.filter((r) => !isGroup(r.route) && r.count > 0 && !open.some((o) => covers(o, r.route))).toSorted((a, b) => b.count - a.count)
