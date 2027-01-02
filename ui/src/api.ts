import { ROOT } from './path'
import { forget } from './cache'
import { tr } from './lang'
import type { Act, Conditions } from './ruleCode'
import { translate } from './server'

/** La API: lo de la cuenta lo contesta el cloud (`src/cloud/server.rs`); lo demás, el agente que se está mirando
 * (`src/admin.rs`). El token vive en `localStorage`; si ya no sirve, se vuelve a pedir la clave. */
const KEY = 'garita.token'

/** `block` también bloquea la IP y sus cuentas; `deny` solo rechaza */
export type Mode = 'block' | 'deny' | 'monitor' | 'off'
/** ¿Lo que encuentra no pasa? */
export const stops = (mode?: Mode | null) => mode === 'block' || mode === 'deny'
export type Traffic = { requests: number; stopped: number; attacks: number }
export type Count = { name: string; count: number }
export type Overview = {
  from: number
  step: number
  /** El agente busca los ataques de un tramo */
  spans?: boolean
  series: Traffic[]
  total: Traffic
  blocks: number
  kinds: Count[]
  ips: { ip: string; count: number; last: number }[]
  paths: Count[]
  /** El período anterior, para comparar */
  before: Traffic
  /** Países de donde llegó lo rechazado o sospechoso */
  countries: Count[]
  recent: Attack[]
}
/** De dónde es una IP. `null` si no se sabe, o si es un rango */
export type Origin = {
  /** Listas donde está la IP: Tor o VPN */
  nets: ('tor' | 'vpn')[]
  place: Place | null
  /** Quién le da internet */
  isp: string | null
  asn: number | null
  /** De qué VPN es, si se sabe */
  vpn: string | null
}
/** De quién es la sesión, según la app (`src/identity.rs`). */
export type Who = {
  userId: string | null
  userName: string | null
  customerId: string | null
  customerName: string | null
  role: string | null
  staff: boolean
  risk: string | null
  riskReasons: string[]
}
/** Un usuario, o un cliente con toda su gente. */
export type By = 'user' | 'customer'
export type FloodBy = 'ip' | By
export type AccountRow = { id: string; who: Who; users: number; requests: number; stopped: number; ips: number; last: number; blocked: boolean }
type Used = Count & { last: number }
type Named = { id: string; name: string | null; requests: number; last: number }
export type AccountDetail = {
  who: Who
  first: number
  last: number
  requests: number
  stopped: number
  errors: number
  ips: (Origin & { ip: string; count: number; last: number })[]
  routes: Used[]
  devices: Used[]
  countries: Count[]
  attacks: Count[]
  users: Named[]
  customers: Named[]
  trusts: AccountTrust[]
  blocks: { by: By; id: string; note: string; at: number; until: number | null; ips: boolean; hits: number; /** Las IP bloqueadas que la dejaron por fuera */ nets?: string[] }[]
}
export type Attack = Origin & {
  who?: Who
  id: number
  at: number
  app: string
  ip: string
  method: string
  path: string
  agent: string
  rule: string
  kind: string
  where: string
  sample: string
  action: 'blocked' | 'denied' | 'monitored'
  case?: Case
  /** Lo que hizo después en el honeypot (`Visit`) */
  visit?: string
}
/** Lo que el equipo dice de un ataque: no cambia lo que se bloquea. */
export type Case = { closed: boolean; note: string; by: string; at: number }
export type Block = Origin & {
  ip: string
  rule: string
  kind: string
  app: string
  /** Dónde pasó es `app`; con `all`, no entra a ningún proyecto */
  all: boolean
  detail: string
  at: number
  until: number | null
  hits: number
}
export type Group = {
  id: string
  name: string
  /** Entra a todo sin revisión */
  full: boolean
  /** Sirve en todos los proyectos */
  all: boolean
  /** Rutas de este proyecto que lo usan */
  routes: number
  members: { ip: string; note: string }[]
}
/** Un usuario o un cliente que no se revisa ni se bloquea. */
export type AccountTrust = { by: By; id: string; name: string | null; note: string; at: number }
/** Un chat de Telegram, Slack o Discord al que también llegan los avisos (`src/cloud/chat.rs`). */
/** Otro correo que recibe los avisos de un proyecto; sin `on`, aún no acepta */
export type AlertMail = { id: string; email: string; at: number; on: boolean }
export type ChatKind = 'telegram' | 'slack' | 'discord'
export type Chat = { id: string; kind: ChatKind; /** Solo lo dice Telegram */ name: string; /** El último no llegó */ failed: boolean }
/** Los avisos (`src/alerts.rs`): van al correo de la cuenta y a sus chats. */
export type Alerts = { on: boolean; all: boolean; off: string[]; last: { at: number; error: string | null } | null }
export type Trusted = {
  accounts: AccountTrust[]
  groups: Group[]
  trusted: { ip: string; note: string; at: number; all: boolean; /** `null` = hasta que se quite */ until?: number | null; /** La última vez que entró, o desde cuándo se cuenta */ used?: number | null }[]
  /** El agente sabe confiar por un tiempo */
  expires?: boolean
  fixed: string[]
  you: string
}
/** Qué puede un invitado en un proyecto (`src/cloud/team.rs`). */
export type Role = 'view' | 'edit' | 'admin'
/** Lo que dice el enlace de una invitación */
export type Invited = { email: string; by: string; role: Role; project: string; /** Ese correo ya tiene cuenta */ known: boolean }
/** Un servidor con Garita. */
export type Agent = {
  id: string
  name: string
  at: number
  /** La última vez que estuvo conectado; 0 = nunca */
  seen: number
  online: boolean
  version: string | null
  /** Avisar por correo si se apaga */
  watch: boolean
  /** El correo de su dueño; `null` si es de uno */
  owner: string | null
  /** `null` si no contestó */
  apps: Project[] | null
}
export type Home = {
  email: string
  /** ¿Este panel manda correos? */
  mail: boolean
  agents: Agent[]
  /** Cuántos puede tener */
  most: number
  /** La última versión publicada del agente; `null` si no se sabe */
  latest: string | null
}
export type Me = {
  email: string
  /** Publica reglas sugeridas para todos */
  reviewer?: boolean
  at: number
  /** Códigos de respaldo que quedan; `null` = sin verificación en dos pasos */
  mfa: number | null
  sessions: { id: string; at: number; ip: string; agent: string; this: boolean }[]
}
export type Project = {
  id: string
  name: string
  /** Solo en los de otros */
  role?: Role
  /** Cuántos lo ven, con el dueño */
  people?: number
  icon: string | null
  /** La de `icon` la subió alguien al panel */
  photo?: boolean
  hosts: string[]
  proxied: boolean
  /** Tiene prendido el honeypot */
  honeypot: boolean
  /** No guarda la IP ni la ubicación de quien visita */
  private: boolean
  mode: Mode
  body: Mode
  flood_per_minute: number
  /** Por quién se cuentan */
  flood_by: FloodBy
  /** Qué se hace si falla su código o no se sabe de quién es la sesión, y a quién se lleva el bloqueo de una IP. */
  on_failure: 'pass' | 'reject'
  block_reach: 'user' | 'customer'
  /** Tamaño máximo del cuerpo; `null` = sin límite. */
  max_mb: number | null
  /** Cómo va la ruta que dice de quién es cada sesión; `null` si no tiene */
  identity: { asked: number; failed: number; failing: boolean; message: string | null } | null
  /** `hours`: solicitudes en cada una de las 24 */
  day: Traffic & { errors: number; hours: number[] }
}
/** Lo que corre alrededor de cada solicitud. */
export type ProjectCode = { /** Un sitio estático no puede */ fits: boolean; code: { text: string; on: boolean; at: number } | null; failing: (Fault & { count: number; at: number }) | null; secrets: string[] }
export type Shelf = { owner: string; items: { name: string; value: unknown; until: number }[] }
export type Failure = { at: number; ip: string; method: string; url: string; status: number; ms: number }
export type TrafficDetail = {
  from: number
  step: number
  series: { requests: number; errors: number; ms: number | null }[]
  requests: number
  stopped: number
  /** 2xx, 3xx, 4xx, 5xx */
  status: [number, number, number, number]
  ms: number | null
  p50: number | null
  p95: number | null
  unique: number
  ips: Count[]
  countries: Count[]
  clients: Count[]
  routes: { route: string; count: number; bad: number; errors: number; ms: number | null; max: number }[]
  failures: Failure[]
}
export type Tag = 'clean' | 'trusted' | 'attack' | 'blocked' | 'flood' | 'origin' | 'closed' | 'off'
export type Place = { lat: number; lon: number; cc: string; city: string }
export type Live = Origin & {
  who?: Who
  id: number
  at: number
  ip: string
  method: string
  url: string
  agent: string
  status: number | null
  ms: number | null
  tag: Tag
  kind: string
  rule: string
  sample: string
  stopped: boolean
}
export type Spot = Place & { n: number; bad: number }
export type MapData = { server: [number, number]; spots: Spot[] }
/** `all` = como la carpeta de arriba; `open` = todos aunque ella sea solo de unos grupos */
export type Access = 'all' | 'open' | 'trusted'
export type RouteSettings = {
  limit: number | null
  access: Access
  /** Apagada: nadie entra */
  off: boolean
  /** Grupos que entran con `trusted` */
  groups: string[]
  mode: Mode | null
  body: Mode | null
  skip: string[]
  /** Una a la vez */
  single: boolean
  /** Menos las cuentas que la app deja mandar varias */
  parallel?: boolean
  /** Tamaño máximo del cuerpo; sin él, el del proyecto */
  max_mb?: number
}
export type Route = {
  route: string
  count: number
  errors: number
  ms: number | null
  last: number | null
  /** Qué contesta: lo sabe un agente que ve las respuestas (`format_of` en `src/stats.rs`) */
  sends?: string | null
  settings: RouteSettings | null
}
/** Lo que hizo una IP hasta un ataque o un bloqueo (`src/activity.rs`). */
export type Past = {
  total: number
  /** Guardada en disco; si no, aún en memoria */
  kept: boolean
  requests: (Omit<Live, 'nets' | 'isp' | 'asn' | 'vpn'> & { app: string })[]
}
/** Lo que se busca entre las últimas solicitudes (`Find` en `src/stats.rs`). */
export type Find = { q?: string; ip?: string; cc?: string; device?: string; customer?: string; user?: string; route?: string; show?: string } & PanelFind
/** Un filtro puede llevar varias opciones, una por renglón (`among` en `src/stats.rs`): basta con cumplir una. */
export const many = (v?: string) => (v ? v.split('\n') : [])
/** Pone o quita una opción. Sin `several`, la nueva reemplaza a la que estaba. */
export const flip = (v: string | undefined, item: string, several = true) =>
  many(v).includes(item) ? many(v).filter((x) => x !== item).join('\n') : [...(several ? many(v) : []), item].join('\n')

/** Esto lo filtra el panel, no el servidor (`inPanel` en `kit.tsx`). */
export type PanelFind = {
  /** `signature` de `agent.ts` */
  sign?: string
  system?: string
  browser?: string
  /** `none`: ni Tor ni VPN */
  net?: string
  /** Parte del nombre del proveedor o de la VPN */
  isp?: string
  method?: string
  /** `4` = respondió 4xx */
  reply?: string
  /** Etiquetas (`Tag`) */
  tag?: string
  /** Tipo de ataque */
  kind?: string
  /** Milisegundos que tardó, como mínimo */
  slow?: string
  /** `yes` o `no`: con la sesión de alguien */
  session?: string
  /** Rutas que no se muestran */
  hide?: string
  role?: string
  city?: string
  asn?: string
  rule?: string
}
/** Lo que se busca en Ataques: otras pestañas también llevan ahí. */
export type Search = { q: string; /** Id de una regla, o el nombre de una del panel */ rule: string; kind: string; action: string; cc: string; isp: string; net: string; hours: string; /** Un tramo: `desde-hasta`, en milisegundos */ at: string; /** Con lo que solo se registró */ logged: string }
/** Lo que quedó sin filtrar. Ataques abre con `FIRST`. */
export const ANYTHING: Search = { q: '', rule: '', kind: '', action: '', cc: '', isp: '', net: '', hours: '', at: '', logged: '' }
/** Solo lo que causó un bloqueo: los rechazos son muchos. Siete días: hay con qué compararlos. Se quita como cualquier filtro. */
export const FIRST: Search = { ...ANYTHING, action: 'blocked', hours: '168' }
/** Un cambio hecho en Garita (`src/audit.rs`). */
export type Audited = {
  id: number
  at: number
  /** Vale en todos los proyectos */
  all: boolean
  by: string
  /** `panel`, `cli` o `mcp:<nombre de la llave>` */
  via: string
  ip: string
  action: string
  target: string
  changes: { field: string; from: unknown; to: unknown }[]
}
export type Fault = { message: string; line: number | null }
export type Custom = {
  id: string
  name: string
  code: string
  /** `null` si el código se escribió a mano */
  conditions: Conditions | null
  mode: Mode
  /** También para los de confianza */
  trusted: boolean
  count: number
  failing: (Fault & { count: number; at: number }) | null
}
export type Trial = {
  total: number
  count: number
  hits: { at: number; ip: string; method: string; url: string; act: Act; reason: string }[]
  faults: number
  last: Fault | null
}
export type Rules = { rules: Rule[]; custom: Custom[]; countries: string[]; countries_only: boolean; networks: string[]; /** Rutas con una solicitud a la vez */ single: string[]; /** Cómo se turnan */ turns: Turns; /** Minutos que dura un bloqueo según lo grave que fue; 0 = definitivo */ bans: Record<Severity, number>; /** Rutas falsas: quien pida una queda bloqueado */ traps: string[]; /** Las que contesta el honeypot */ honeypot: string[]; /** Ataques dudosos en una hora que bloquean una IP */ strikes: Amount; /** Los que llegan en el cuerpo */ strikes_body: Amount; /** De esos, los inconfundibles */ strikes_sure: Amount; /** Si el servicio responde, y desde cuánto se rechaza o se bloquea */ reputation: { online: boolean; deny: Amount; deny_reports: Amount; block: Amount; block_reports: Amount }; /** Las funciones del código del proyecto; `null` si no tiene o está apagado */ code: Functions | null; /** Nanosegundos que suma cada regla a una solicitud */ costs: { requests: number; since: number | null; ns: Record<string, number> }; /** Datos de la cuenta que manda la app; `null` si no tiene la ruta */ fields: string[] | null }
/** Quién espera a quién, si el turno es uno para todas las rutas, y los segundos que sigue ocupado después de responder */
export type Turns = { by: 'user' | 'customer'; shared: boolean; linger: number }
export type Severity = 'low' | 'medium' | 'high' | 'critical'
export type Functions = { request: boolean; response: boolean }
export type Amount = { value: number; normal: number; min: number; max: number }
export type Rule = {
  id: string
  kind: string
  about: string
  /** Solo las de patrones: a la primera bloquea la IP */
  instant?: boolean
  mode: Mode
  count: number
  /** Solo las que bloquean: qué tan grave es, y de ahí cuánto dura (`bans`) */
  severity?: Severity
  /** Solo el exceso: solicitudes por minuto */
  limit?: number
  /** Las que cuentan algo: desde cuánto actúan */
  amount: Amount | null
  /** Solo las de patrones: del nivel exigente, y qué rutas que la app sí sirve quedarían por fuera */
  strict?: boolean
  uses?: string[]
  /** Solo los bots: qué incluye y si se puede bloquear sin riesgo de equivocarse */
  detail?: string
  sure?: boolean
  /** Solo la red neuronal: ya aprendió */
  learned?: boolean
  /** Solo la de campos nuevos: cuántas rutas ya conoce */
  routes?: number
  /** Solo Tor y VPN: redes en la lista */
  size?: number
}

/** La sesión venció: `App` muestra el inicio de sesión. */
export const expired = new EventTarget()

export const hasSession = () => localStorage.getItem(KEY) !== null

/** El agente que se está mirando: a él le llega lo que se pide. */
let current = ''
export const lookAt = (agent: string, role?: Role) => ((current = agent), (viewer = role === 'view'))
/** ¿Puede cambiar lo que está mirando? Al que no, no se le muestran esos botones; quien lo impide es el cloud. */
let viewer = false
export const canEdit = () => !viewer
export const lookingAt = () => current

/** Cuántas consultas van en camino: arriba se ve que se está actualizando (`Busy`). */
let pending = 0
const listeners = new Set<() => void>()
export const busy = {
  now: () => pending > 0,
  watch: (changed: () => void) => (listeners.add(changed), () => void listeners.delete(changed)),
}
export async function counted<T>(work: Promise<T>): Promise<T> {
  pending++
  listeners.forEach((f) => f())
  try {
    return await work
  } finally {
    pending--
    listeners.forEach((f) => f())
  }
}

/** Sin sesión no se cierra ninguna. */
const OUTSIDE = new Set(['login', 'signup', 'verify', 'forgot', 'reset', 'start', 'invited', 'alert-mail', 'alert-mail-on', 'alert-mail-off'])

export async function api<T = unknown>(action: string, data: object = {}): Promise<T> {
  let res: Response
  try {
    res = await fetch(`${ROOT}api/${action}`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${localStorage.getItem(KEY) ?? ''}`,
        'x-agent': current,
      },
      body: JSON.stringify(data),
    })
  } catch {
    throw new Error(tr('Sin conexión', 'No connection'))
  }
  const body = (await res.text().then((text) => JSON.parse(text, translate)).catch(() => ({}))) as T & { error?: string }
  if (res.status === 401 && !OUTSIDE.has(action)) {
    leave()
    expired.dispatchEvent(new Event('expired'))
  }
  if (!res.ok) throw new Error(body.error ?? `Error ${res.status}`)
  return body
}

function leave() {
  localStorage.removeItem(KEY)
  void forget()
}

export type Entry = { email: string; password?: string; /** El que llega al correo */ code?: string; /** El de la app */ second?: string; /** Lo del enlace con que lo invitaron */ invite?: string }
/** Entrar, en cualquiera de sus formas. Sin `token` falta algo: el código del correo o, con `mfa`, el de la app. */
export async function enter(action: 'login' | 'signup' | 'verify' | 'forgot' | 'reset', entry: Entry) {
  const said = await api<{ token: string | null; mfa: boolean }>(action, entry)
  if (said.token) {
    // lo de otra cuenta no se queda en este navegador
    await forget()
    localStorage.setItem(KEY, said.token)
  }
  return said
}

export async function logout() {
  await api('logout').catch(() => {})
  leave()
}
