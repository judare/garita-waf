import type { Mode, Origin } from './api'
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
  /** En qué señuelos cayó, y cuántas veces */
  decoys?: Record<string, number>
  /** Cuántas llaves señuelo se llevó */
  keys: number
  used: { at: number; app: string; ip: string }[]
  /** Milisegundos que se le hizo esperar */
  wasted: number
  new: number
  /** Siguió lo que se le dejó escrito a una IA: `took` en milisegundos; `right` = hizo bien la cuenta */
  ai?: { at: number; took: number; right: boolean } | null
}
/** Un indicio, no una prueba: quien lo resuelve en un minuto casi seguro no es una persona leyendo el código. */
export const aiName = ({ ai }: Pick<Visit, 'ai'>) => (!ai?.right ? '' : ai.took <= 60_000 ? tr('Parece una IA', 'Looks like an AI') : tr('Quizá una IA', 'Maybe an AI'))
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
  /** El comando que intentó correr */
  command?: string | null
  /** Lo que se le dio, si es texto */
  answer?: string | null
  answer_kind?: string
  answer_size?: number
  status: number
  wait: number
  new: boolean
}
export type Decoy = { id: string; on: boolean; count: number }
export type Lured = 'none' | 'blocked' | 'all'
/** A quiénes de los que rechaza algo contesta el honeypot, y hasta dónde se puede. Las propias son `custom:<id>` */
export type Who = { id: string; to: Lured; most: Lured; name?: string; mode?: Mode }
export type Visits = {
  on: boolean
  routes: string[] | null
  /** Las que nadie abre por accidente y la app no usa (`suggestions` en `src/decoy.rs`) */
  suggested?: string[]
  total: { visits: number; requests: number; wasted: number; keys: number; used: number; new: number; /** Las que parecen una IA */ ai?: number; /** Bloqueadas que no han atacado: los demás totales no las cuentan */ quiet: number; quiet_requests: number }
  /** Un tramo de `step` por fila, desde `from`: visitas, solicitudes, milisegundos y llaves. Sin `step`, días */
  from: number
  step?: number
  /** De lo que sale en la gráfica */
  shown?: { new: number; used: number }
  days: [number, number, number, number][]
  goals: Record<string, number>
  /** Los señuelos: cuáles contestan y en cuántas visitas cayeron */
  decoys?: Decoy[]
  who?: Who[]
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
  api: tr('Conocer la API', 'Mapping the API'),
  ai: tr('Usar tu IA', 'Using your AI'),
}
export const goalName = (id: string) => GOALS[id] ?? id
/** Lo que más buscó, primero. */
export const goalsOf = (v: Pick<Visit, 'goals'>) => Object.entries(v.goals).sort((a, b) => b[1] - a[1]).map(([id]) => id)

/** Con qué se le contestó (`src/decoy.rs`). */
const REPLIES: Record<string, string> = {
  google: tr('Una llave de Google falsa', 'A fake Google key'),
  npmrc: tr('Un .npmrc con un token señuelo', 'An .npmrc with a decoy token'),
  compose: tr('Un docker-compose con claves señuelo', 'A docker-compose with decoy passwords'),
  actuator: tr('Un Spring Actuator falso', 'A fake Spring Actuator'),
  openapi: tr('Una API que no existe', 'An API that does not exist'),
  graphql: tr('Un GraphQL falso con usuarios inventados', 'A fake GraphQL with made-up users'),
  mcp: tr('Un servidor de IA falso', 'A fake AI server'),
  webshell: tr('Una consola que no corre nada', 'A console that runs nothing'),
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
  session: tr('La sesión que se le ofrece a una IA', 'The session offered to an AI'),
  error: tr('Un error común', 'An ordinary error'),
  missing: tr('Que no existe', 'That it does not exist'),
  unavailable: tr('Que el sitio no responde', 'That the site is not responding'),
}
export const replyName = (id: string) => REPLIES[id] ?? id

/** Cada tipo de señuelo (`TYPES` en `src/decoy.rs`): su nombre y qué imita. */
export const DECOYS: Record<string, [string, string]> = {
  env: ['.env', tr('Con llaves que avisan si alguien las usa', 'With keys that warn if anyone uses them')],
  git: ['Git', tr('Un repositorio completo: se puede bajar', 'A whole repository: it can be downloaded')],
  cloud: ['AWS, Google, Firebase', tr('Credenciales falsas', 'Fake credentials')],
  ssh: ['SSH', tr('Una llave privada falsa', 'A fake private key')],
  config: [tr('Configuración', 'Config'), 'wp-config, application.yml, appsettings'],
  deploy: ['npm, Docker', '.npmrc, docker-compose.yml'],
  actuator: ['Spring Actuator', '/actuator/env, heapdump'],
  openapi: ['Swagger', tr('Un mapa que lleva a otros señuelos', 'A map leading to other decoys')],
  graphql: ['GraphQL', tr('Con esquema y usuarios inventados', 'With a made-up schema and users')],
  mcp: [tr('MCP e IA', 'MCP and AI'), tr('Herramientas y modelos falsos', 'Fake tools and models')],
  wordpress: ['WordPress', 'wp-login, xmlrpc'],
  admin: [tr('Panel de administración', 'Admin panel'), tr('Parece que entra tras varias claves', 'Seems to let them in after a few passwords')],
  database: [tr('Base de datos', 'Database'), tr('SQL, phpMyAdmin y filas inventadas', 'SQL, phpMyAdmin and made-up rows')],
  backup: [tr('Respaldos', 'Backups'), tr('Carpetas y copias de la base', 'Folders and database dumps')],
  files: [tr('Archivos del servidor', 'Server files'), '/etc/passwd, phpinfo'],
  shell: [tr('Comandos', 'Commands'), tr('La salida de lo que intentan correr', 'The output of what they try to run')],
  webshell: ['Webshell', tr('La consola que buscan de otro ataque', 'The console they look for from another attack')],
  upload: [tr('Subidas', 'Uploads'), tr('Dice que su archivo quedó', 'Says their file was uploaded')],
}

const plain = (text: string) => {
  try {
    return decodeURIComponent(text.replace(/\+/g, ' '))
  } catch {
    return text
  }
}
const pairs = (text: string): [string, string][] => text.split('&').filter(Boolean).map((p) => { const at = p.indexOf('='); return at < 0 ? [plain(p), ''] : [plain(p.slice(0, at)), plain(p.slice(at + 1))] })
/** La dirección y lo que lleva, para leerlo. */
export function queryOf(url: string) {
  const at = url.indexOf('?')
  return at < 0 ? { path: url, query: [] } : { path: url.slice(0, at), query: pairs(url.slice(at + 1)) }
}
/** Un body o una respuesta para leer: el JSON con sangría, y un formulario por campos. */
export function bodyOf(text: string): { text: string; fields: [string, string][] | null } {
  if (/^\s*[[{]/.test(text)) {
    try {
      return { text: JSON.stringify(JSON.parse(text), null, 2), fields: null }
    } catch {
      // cortado, o con algo tapado
    }
  }
  return { text, fields: /^[\w.[\]%-]{1,60}=[^\n]*$/.test(text) ? pairs(text) : null }
}

/** `45 s`, `12 min`, `3 h` */
export function lasted(ms: number) {
  const s = Math.round(ms / 1000)
  return s < 60 ? `${s} s` : s < 3600 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(s < 36_000 ? 1 : 0)} h`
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
