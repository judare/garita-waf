import type { Attack, Live, Tag } from './api'
import { LANG, LOCALE, tr } from './lang'

export const KINDS: Record<string, string> = {
  probe: tr('Escaneo de rutas', 'Path scan'),
  sqli: tr('Inyección SQL', 'SQL injection'),
  rce: tr('Ejecución remota', 'Remote execution'),
  traversal: tr('Salir de la carpeta', 'Path traversal'),
  operator: tr('Operadores', 'Operators'),
  xss: 'XSS',
  tool: tr('Herramienta de ataque', 'Attack tool'),
  file: tr('Archivo peligroso', 'Dangerous file'),
  encoded: tr('Número disfrazado', 'Disguised number'),
  mongo: 'MongoDB',
  graphql: 'GraphQL',
  redis: 'Redis',
  elastic: 'Elasticsearch',
  errors: tr('Muchos errores', 'Many errors'),
  behavior: tr('Comportamiento raro', 'Odd behavior'),
  tor: 'Tor',
  vpn: 'VPN',
  flood: tr('Exceso de solicitudes', 'Too many requests'),
  scan: tr('Rutas a ciegas', 'Route guessing'),
  size: tr('Tamaño', 'Size'),
  fields: tr('Campo nuevo', 'New field'),
  country: tr('País', 'Country'),
  network: tr('Proveedor', 'Provider'),
  reputation: tr('Mala reputación', 'Bad reputation'),
  honeypot: 'Honeypot',
  custom: tr('Regla propia', 'Custom rule'),
  identity: tr('Cuenta', 'Account'),
  bot: 'Bot',
  manual: tr('A mano', 'Manual'),
}
/** Por quién se cuentan las solicitudes de un minuto. */
export const FLOOD_BY = [['ip', 'IP'], ['user', tr('Usuario', 'User')], ['customer', tr('Cliente', 'Customer')]] as const
export const floodBy = (by: string = 'ip') => FLOOD_BY.find(([v]) => v === by)?.[1] ?? 'IP'
/** En medio de una frase. */
export const inText = (by?: string) => (by === 'user' || by === 'customer' ? floodBy(by).toLowerCase() : 'IP')
/** El nombre del límite, con quién lo gasta. */
export const floodLimit = (by?: string) =>
  by === 'user' ? tr('Máximo por minuto y usuario', 'Limit per minute and user') : by === 'customer' ? tr('Máximo por minuto y cliente', 'Limit per minute and customer') : tr('Máximo por minuto e IP', 'Limit per minute and IP')

export const kindName = (kind: string) => KINDS[kind] ?? kind

/** La etiqueta de una petición en Stream y en el mapa. */
export const TAGS: Record<Tag, string> = {
  clean: 'Normal',
  trusted: tr('De confianza', 'Trusted'),
  attack: tr('Ataque', 'Attack'),
  blocked: tr('IP bloqueada', 'Blocked IP'),
  flood: tr('Exceso', 'Too many'),
  origin: tr('Tor o VPN', 'Tor or VPN'),
  off: tr('Apagada', 'Off'),
  closed: tr('Sin acceso', 'No access'),
}
/** En todo el panel: verde es protegido; rojo, detenido; amarillo, algo por revisar, como lo que se notó y pasó. */
export const tagLook = (r: Pick<Live, 'tag' | 'stopped'>) =>
  r.stopped
    ? { tone: 'text-bad', dot: 'bg-bad' }
    : r.tag === 'clean'
      ? { tone: 'text-ink-3', dot: 'bg-fill/25' }
      : r.tag === 'trusted'
        ? { tone: 'text-accent', dot: 'bg-accent' }
        : { tone: 'text-warn', dot: 'bg-warn' }
/** Lo que contestó: solo las fallas de la app piden mirarlas. */
export const statusTone = (status?: number | null) => ((status ?? 0) >= 500 ? 'text-warn' : 'text-ink-3')
/** Por qué se detuvo o se registró una cuenta. */
const ACCOUNT_TAGS: Record<string, string> = {
  account: tr('Cuenta bloqueada', 'Blocked account'),
  'account-risk': tr('Riesgo alto', 'High risk'),
  'account-tokens': tr('Prueba tokens', 'Trying tokens'),
  'account-ips': tr('Muchas IP', 'Many IPs'),
  'account-countries': tr('Varios países', 'Several countries'),
  'account-race': tr('Solicitudes a la vez', 'Simultaneous requests'),
  'reputation-deny': tr('Reputación: puntaje para rechazar', 'Reputation: score to reject'),
  'reputation-deny-reports': tr('Reputación: reportes para rechazar', 'Reputation: reports to reject'),
  'reputation-block': tr('Reputación: puntaje para bloquear', 'Reputation: score to block'),
  'reputation-block-reports': tr('Reputación: reportes para bloquear', 'Reputation: reports to block'),
  'honeypot-route': tr('Ruta del honeypot', 'Honeypot route'),
  'honeypot-key': tr('Usó una llave señuelo', 'Used a decoy key'),
  'honeypot-new': tr('Algo nuevo en el honeypot', 'Something new in the honeypot'),
  behavior: tr('Red neuronal', 'Neural network'),
  'behavior-deny': tr('Red neuronal: rechazar desde', 'Neural network: reject from'),
  'behavior-cpu': tr('Red neuronal: CPU máxima', 'Neural network: most CPU'),
  'behavior-ram': tr('Red neuronal: RAM máxima', 'Neural network: most RAM'),
  strikes: tr('Ataques en la URL antes de bloquear la IP', 'Attacks in the URL before blocking the IP'),
  'strikes-body-sure': tr('Lo inconfundible en los datos antes de bloquear la IP', 'The unmistakable in the data before blocking the IP'),
  'strikes-body': tr('Ataques en los datos antes de bloquear la IP', 'Attacks in the data before blocking the IP'),
}
/** Una regla sin su descripción a la mano: la de una cuenta, un tipo, o el nombre que se le puso. */
export const ruleName = (id: string) => ACCOUNT_TAGS[id] ?? kindName(id)
/** Las fallas que todos conocen por su nombre dicen más que su tipo. */
const FAMOUS: Record<string, string> = { 'react-flight': 'React2Shell', jndi: 'Log4Shell', 'text-lookup': 'Text4Shell', shellshock: 'Shellshock' }
/** Qué fue un ataque: el tipo y, si es de una cuenta, por qué. */
export const attackName = (o: { kind: string; rule: string }) => FAMOUS[o.rule] ?? ((['identity', 'honeypot'].includes(o.kind) && ACCOUNT_TAGS[o.rule]) || kindName(o.kind))
export const tagName = (r: Pick<Live, 'tag' | 'kind' | 'rule'>) =>
  r.kind === 'identity' ? (ACCOUNT_TAGS[r.rule] ?? KINDS.identity!) : r.kind === 'behavior' ? KINDS.behavior! : (r.tag === 'attack' || r.tag === 'origin') && r.kind ? (FAMOUS[r.rule] ?? kindName(r.kind)) : TAGS[r.tag]

const NOT_COUNTRIES = 'AC AN BU CP CQ CS DD DG DY EA EU EZ FX HV IC NH NT QO QU RH SU TA TP UK UN VD XA XB XX YD YU ZR ZZ'.split(' ')
const regions = new Intl.DisplayNames(LANG, { type: 'region' })
export const country = (cc: string) => {
  try {
    return regions.of(cc) ?? cc
  } catch {
    return cc
  }
}
/** Todos los países por nombre, para escoger. */
export const COUNTRIES: [string, string][] = Array.from({ length: 676 }, (_, i) => String.fromCharCode(65 + Math.floor(i / 26), 65 + (i % 26)))
  .map((cc): [string, string] => [cc, country(cc)])
  // un código que nadie usa vuelve igual; los demás son grupos o países que ya no existen
  .filter(([cc, name]) => name !== cc && !NOT_COUNTRIES.includes(cc))
  .sort((a, b) => a[1].localeCompare(b[1], LANG))
export const millis = (ms: number | null) =>
  ms === null
    ? '—'
    : ms < 1000
      ? `${ms} ms`
      : `${(ms / 1000).toLocaleString(LOCALE, { maximumFractionDigits: 1 })} s`

export const WHERE: Record<string, string> = {
  path: tr('la ruta', 'the path'),
  query: tr('la consulta', 'the query'),
  agent: tr('el User-Agent', 'the User-Agent'),
  body: tr('los datos enviados', 'the data sent'),
  ip: tr('la IP', 'the IP'),
  code: tr('Reglas', 'Rules'),
  headers: tr('los encabezados', 'the headers'),
  account: tr('la cuenta', 'the account'),
}

export const ACTIONS: Record<Attack['action'], { label: string; tone: string }> = {
  blocked: { label: tr('Bloqueada', 'Blocked'), tone: 'text-bad' },
  denied: { label: tr('Rechazado', 'Rejected'), tone: 'text-bad' },
  monitored: { label: tr('Registrado', 'Logged'), tone: 'text-warn' },
}

const numbers = new Intl.NumberFormat(LOCALE)
export const number = (n: number) => numbers.format(n)
export const plural = (n: number, one: string, many: string) =>
  `${number(n)} ${n === 1 ? one : many}`
export const percent = (part: number, all: number) =>
  `${((all ? part / all : 0) * 100).toLocaleString(LOCALE, { maximumFractionDigits: 2 })}${tr(' %', '%')}`

const FULL = new Intl.DateTimeFormat(LOCALE, { dateStyle: 'medium', timeStyle: 'medium' })
export const fullDate = (at: number) => FULL.format(at)
const LONG_DAY = new Intl.DateTimeFormat(LOCALE, { day: 'numeric', month: 'long', year: 'numeric' })
export const fullDay = (at: number) => LONG_DAY.format(at)

/** Qué tan grave es lo que bloquea una regla. */
export const SEVERITIES = [['low', tr('Leve', 'Low')], ['medium', tr('Media', 'Medium')], ['high', tr('Alta', 'High')], ['critical', tr('Crítica', 'Critical')]] as const
/** Cuánto dura un bloqueo, en minutos; 0 = definitivo. */
export function lapse(m: number) {
  if (!m) return tr('Definitivo', 'Forever')
  if (m % 60) return `${number(m)} min`
  if (m <= 1440 || m % 1440) return plural(m / 60, tr('hora', 'hour'), tr('horas', 'hours'))
  return plural(m / 1440, tr('día', 'day'), tr('días', 'days'))
}

function span(ms: number) {
  const m = Math.max(1, Math.round(ms / 60_000))
  if (m < 60) return `${m} min`
  if (m < 48 * 60) return `${Math.round(m / 60)} h`
  return `${Math.round(m / 1440)} ${tr('días', 'days')}`
}
/** Hace cuánto, sin el «hace»: para donde hay poco espacio. */
export const since = (at: number) => (Date.now() - at < 60_000 ? tr('ahora', 'now') : span(Date.now() - at))
export const ago = (at: number) => (Date.now() - at < 60_000 ? since(at) : tr(`hace ${since(at)}`, `${since(at)} ago`))
/** Para listas que ya van por día: lo reciente, hace cuánto; lo demás, a qué hora. */
export const moment = (at: number) =>
  Date.now() - at < 3_600_000 ? ago(at) : new Date(at).toLocaleTimeString(LOCALE, { hour: '2-digit', minute: '2-digit', hour12: false })
export const remaining = (until: number | null) =>
  until === null ? tr('para siempre', 'forever') : tr(`${span(until - Date.now())} más`, `${span(until - Date.now())} left`)

/** De qué llega una solicitud (`device_of` en `src/stats.rs`). El valor es siempre el mismo: también se usa en las reglas. */
const DEVICES: Record<string, string> = {
  Celular: tr('Celular', 'Phone'),
  Computador: tr('Computador', 'Computer'),
  Programas: tr('Programas', 'Scripts'),
  'Sin User-Agent': tr('Sin User-Agent', 'No User-Agent'),
}
export const deviceName = (device: string) => DEVICES[device] ?? device
