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
