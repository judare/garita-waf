import type { Origin } from './api'
import { EMPTY, toCode, type Condition, type Conditions } from './ruleCode'
import { tr } from './lang'

/** Una visita al honeypot (`src/honeypot.rs`): lo que hizo una IP hasta que se fue. */
export type Visit = Origin & {
  id: string
  /** Vacía en un proyecto privado */
  ip: string
  agent: string
  start: number
  last: number
  count: number
  /** Cuántas quedaron guardadas */
  kept: number
  /** Por qué se le contestó: el tipo de su bloqueo, o de su primer ataque */
  why: string
  /** Atacó, y no solo estaba bloqueada */
  hostile: boolean
  kinds: Record<string, number>
  goals: Record<string, number>
  logins: string[]
  commands: string[]
  files: string[]
  /** Cuántas llaves señuelo se llevó */
  keys: number
  used: { at: number; app: string; ip: string }[]
  /** Milisegundos que se le hizo esperar */
  wasted: number
  new: number
}
export type Asked = {
  at: number
  method: string
  url: string
  headers: [string, string][]
  body: string | null
  size: number
  kind: string
  rule: string
  sample: string
  reply: string
  status: number
  wait: number
  new: boolean
}
export type Visits = {
  on: boolean
  routes: string[] | null
  total: { visits: number; requests: number; wasted: number; keys: number; used: number; new: number }
  goals: Record<string, number>
  visits: Visit[]
  more: boolean
}
/** Una regla que Garita propone para todos (`src/cloud/lessons.rs`). */
export type Suggestion = { id: string; name: string; about: string; about_en: string; code: string; at: number }
export type Lesson = { method: string; path: string; query: string; body: string; agent: string }

/** Qué buscaba. */
export const GOALS: Record<string, string> = {
  secrets: tr('Claves y secretos', 'Keys and secrets'),
  files: tr('Archivos del servidor', 'Server files'),
  database: tr('La base de datos', 'The database'),
  shell: tr('Correr comandos', 'Running commands'),
  upload: tr('Subir archivos', 'Uploading files'),
  wordpress: tr('Entrar a WordPress', 'Getting into WordPress'),
  admin: tr('Entrar al panel', 'Getting into the admin panel'),
}
export const goalName = (id: string) => GOALS[id] ?? id
/** Lo que más buscó, primero. */
export const goalsOf = (v: Pick<Visit, 'goals'>) => Object.entries(v.goals).sort((a, b) => b[1] - a[1]).map(([id]) => id)

/** Con qué se le contestó (`src/decoy.rs`). */
const REPLIES: Record<string, string> = {
  env: tr('Un .env falso con llaves señuelo', 'A fake .env with decoy keys'),
  git: tr('Un repositorio de Git falso', 'A fake Git repository'),
  aws: tr('Credenciales de AWS falsas', 'Fake AWS credentials'),
  ssh: tr('Una llave SSH falsa', 'A fake SSH key'),
  config: tr('Una configuración falsa con una clave señuelo', 'A fake config with a decoy password'),
  settings: tr('Unos ajustes falsos con llaves señuelo', 'Fake settings with decoy keys'),
  passwd: tr('Un /etc/passwd inventado', 'A made-up /etc/passwd'),
  winini: tr('Un win.ini inventado', 'A made-up win.ini'),
  shell: tr('La salida de un comando que nunca se corrió', 'The output of a command that never ran'),
  sqlerror: tr('Un error de MySQL falso', 'A fake MySQL error'),
  rows: tr('Filas de una base que no existe', 'Rows from a database that does not exist'),
  records: tr('Registros inventados', 'Made-up records'),
  dump: tr('Un respaldo de la base inventado', 'A made-up database backup'),
  phpinfo: tr('Un phpinfo() falso', 'A fake phpinfo()'),
  xmlrpc: tr('Un xmlrpc.php falso', 'A fake xmlrpc.php'),
  users: tr('Usuarios inventados', 'Made-up users'),
  wordpress: tr('La entrada de un WordPress falso', 'A fake WordPress login'),
  phpmyadmin: tr('La entrada de un phpMyAdmin falso', 'A fake phpMyAdmin login'),
  admin: tr('La entrada de un panel falso', 'A fake admin login'),
  inside: tr('Un panel falso, como si hubiera entrado', 'A fake dashboard, as if it got in'),
  listing: tr('Una carpeta falsa con archivos', 'A fake folder with files'),
  upload: tr('Que su archivo quedó subido', 'That its file was uploaded'),
  front: tr('Una portada con un enlace a un panel falso', 'A front page linking to a fake admin panel'),
  robots: tr('Un robots.txt que señala los señuelos', 'A robots.txt pointing at the decoys'),
  error: tr('Un error común', 'An ordinary error'),
  missing: tr('Que no existe', 'That it does not exist'),
  unavailable: tr('Que el sitio no responde', 'That the site is not responding'),
}
export const replyName = (id: string) => REPLIES[id] ?? id

/** `45 s`, `12 min`, `3 h` */
export function lasted(ms: number) {
  const s = Math.round(ms / 1000)
  return s < 60 ? `${s} s` : s < 3600 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(s < 36_000 ? 1 : 0)} h`
}

/** Las que se proponen: nadie normal las pide, y a quien ataca le sirven de anzuelo. */
const LURES = ['/wp-login.php', '/wp-admin/*', '/phpmyadmin/*', '/.env', '/.git/*', '/backup/*', '/admin/login', '/administrator/*', '/server-status', '/old/*']
const path = (route: string) => route.slice(route.indexOf(' ') + 1).toLowerCase().replace(/\/$/, '')
/** Sin las que la app contesta, ni las que ya están. */
export function suggestLures(seen: { route: string }[], have: string[]) {
  const used = seen.map((r) => path(r.route))
  return LURES.filter((lure) => {
    const folder = lure.replace(/\/\*$/, '')
    return !have.includes(lure) && !used.some((u) => u === folder || (u.startsWith(`${folder}/`) && lure !== folder))
  })
}

/** Lo más propio de un texto, para reconocerlo: su pedazo más largo sin espacios. */
const longest = (text: string) =>
  text
    .split(/[\s"'&=,;(){}[\]<>]+/)
    // lo tapado no llega así
    .filter((w) => w.length > 3 && !/[…•·]/.test(w))
    .sort((a, b) => b.length - a.length)[0]
    ?.slice(0, 60) ?? ''

/** Con qué empezar una regla sacada de una solicitud. */
export function conditionsFrom(r: { method: string; url: string; body: string | null }): Conditions {
  const [where = '/', query = ''] = r.url.split('?')
  const list: Condition[] = [{ subject: 'path', name: '', op: 'is', value: where }]
  if (r.method !== 'GET') list.push({ subject: 'method', name: '', op: 'is', value: r.method })
  // la dirección sola podría ser de la app: además, algo de lo que mandó
  const text = longest(r.body ?? '')
  const pair = query.split('&').map((p) => p.split('=')).find(([, v]) => longest(v ?? ''))
  if (text) list.push({ subject: 'body', name: '', op: 'has', value: text })
  else if (pair) list.push({ subject: 'query', name: pair[0]!, op: 'has', value: longest(pair[1]!) })
  return { ...EMPTY, all: true, act: 'ban', list }
}
export const codeFrom = (l: Lesson) => toCode(conditionsFrom({ method: l.method, url: l.query ? `${l.path}?${l.query}` : l.path, body: l.body }))
