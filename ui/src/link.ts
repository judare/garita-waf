import { ANYTHING, FIRST, many, type Find, type Search } from './api'

/** Lo que se busca en Auditoría */
export type AuditFind = { q: string; by: string; group: string }
export const NO_AUDIT: AuditFind = { q: '', by: '', group: '' }
/** Los filtros de cada pestaña que los tiene. */
export type Filters = { ataques: Search; stream: Find; auditoria: AuditFind }
/** Como se abre cada una. */
export const START: Filters = { ataques: FIRST, stream: {}, auditoria: NO_AUDIT }
const EMPTY: Filters = { ataques: ANYTHING, stream: {}, auditoria: NO_AUDIT }
const KEYS: { [T in keyof Filters]: readonly (keyof Filters[T] & string)[] } = {
  ataques: ['q', 'rule', 'kind', 'action', 'cc', 'isp', 'net', 'hours', 'at', 'logged'],
  stream: ['q', 'ip', 'cc', 'device', 'customer', 'user', 'route', 'show', 'sign', 'system', 'browser', 'net', 'isp', 'method', 'reply', 'tag', 'kind', 'slow', 'session', 'hide', 'role', 'city', 'asn', 'rule'],
  auditoria: ['q', 'by', 'group'],
}
export const hasFilters = (tab: string): tab is keyof Filters => tab in KEYS

/** Los filtros como van en el enlace: `?cc=CO&cc=MX`. Como abre la pestaña, sin nada. */
export function toQuery<T extends keyof Filters>(tab: T, filters: Filters[T]) {
  const said = (f: Filters[T]) => {
    const all = new URLSearchParams()
    for (const key of KEYS[tab]) for (const v of many(f[key] as string | undefined)) all.append(key, v)
    return all.toString()
  }
  const now = said(filters)
  if (now === said(START[tab])) return ''
  // sin ningún filtro no es lo mismo que como abre: hay que decirlo
  return `?${now || 'todo'}`
}

/** Los filtros que trae un enlace. */
export function fromQuery<T extends keyof Filters>(tab: T, query: string): Filters[T] {
  if (!query) return START[tab]
  const all = new URLSearchParams(query)
  const found = KEYS[tab].map((key) => [key, all.getAll(key).filter(Boolean).join('\n')] as const).filter(([, v]) => v)
  return { ...EMPTY[tab], ...Object.fromEntries(found) }
}
