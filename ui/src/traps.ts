/** Lo que busca quien explora una API a ciegas, y que nadie abre por accidente. */
const BAIT = ['admin/backup', 'debug/env', 'internal/config', 'users/dump', 'system/shell', 'private/keys', 'test/console', 'secret/export']
const AT_ROOT = ['/admin-old', '/backup-old', '/old-api', '/dev-console']
const MANY = 6

const parts = (path: string) => path.toLowerCase().split('/').filter(Boolean)
/** De dónde suele colgar una API: ahí es donde se prueba a ciegas. */
const API = /^(?:api|rest|v\d+)(?:\/v\d+)?$/

/** ¿Podría ser de la app? Sí, si ya usa algo en esa carpeta, o si ahí recibe cualquier texto, como `/api/:id/pagos`. */
const taken = (path: string[], folder: string[], routes: string[][]) =>
  routes.some((r) => {
    const any = folder.some((_, i) => /[:*{]/.test(r[i] ?? ''))
    return r.length >= (any ? path.length : folder.length) && folder.every((part, i) => r[i] === part || /[:*{]/.test(r[i]!))
  })

/**
 * Rutas trampa que se parecen a las de verdad y que nadie ha pedido en 30 días, ni siquiera para recibir un error.
 * También se descarta toda la carpeta: si la app usa `/api/admin`, no se propone nada ahí.
 */
export function suggestTraps(seen: { route: string; count: number }[], have: string[]): string[] {
  const routes = seen.map(({ route }) => parts(route.slice(route.indexOf(' ') + 1)))
  const roots = new Map<string, number>()
  seen.forEach(({ count }, i) => {
    for (const depth of [1, 2]) {
      const root = routes[i]!.slice(0, depth).join('/')
      if (routes[i]!.length > depth && API.test(root)) roots.set(root, (roots.get(root) ?? 0) + count)
    }
  })
  // la más usada; entre /api y /api/v1, la más larga si ahí está casi todo
  const best = [...roots].sort(([a, n], [b, m]) => (b.startsWith(`${a}/`) && m > n / 2 ? 1 : a.startsWith(`${b}/`) && n > m / 2 ? -1 : m - n))[0]
  const from = best ? [`/${best[0]}`] : ['']
  const all = [...BAIT.flatMap((bait) => from.map((root) => `${root}/${bait}`)), ...AT_ROOT]
  const mine = have.map((t) => parts(t.replace(/\/\*$/, '')).join('/'))
  const free = all.filter((path) => {
    const p = parts(path)
    const folder = AT_ROOT.includes(path) ? p : p.slice(0, -1)
    return !taken(p, folder, routes) && !mine.some((t) => t === p.join('/') || p.join('/').startsWith(`${t}/`))
  })
  // unas de la API y una o dos de la raíz
  const root = free.filter((p) => AT_ROOT.includes(p)).slice(0, 2)
  return [...free.filter((p) => !AT_ROOT.includes(p)).slice(0, MANY - root.length), ...root]
}
