import { tr } from './lang'

/** Lo que ve una regla propia y cómo se pasan las condiciones a código. El otro lado está en `src/scripts.rs`. */

export const FIELDS = [
  { name: 'method', about: 'GET, POST…' },
  { name: 'path', about: tr('la ruta, sin la consulta', 'the path, without the query') },
  { name: 'url', about: tr('la ruta con la consulta', 'the path with the query') },
  { name: 'query', about: tr('la consulta: request.query.id', 'the query: request.query.id') },
  { name: 'headers', about: tr("en minúscula: request.headers['x-llave']", "in lowercase: request.headers['x-key']") },
  { name: 'body', about: tr('el cuerpo como texto, o null', 'the body as text, or null') },
  { name: 'data', about: tr('el cuerpo ya leído: JSON o formulario', 'the parsed body: JSON or form') },
  { name: 'ip', about: tr('de quién la hace', 'of whoever makes it') },
  { name: 'country', about: 'CO, MX, US…' },
  { name: 'city', about: tr('la ciudad', 'the city') },
  { name: 'vpn', about: tr('true si llega por una VPN', 'true if it comes through a VPN') },
  { name: 'tor', about: tr('true si llega por Tor', 'true if it comes through Tor') },
  { name: 'device', about: tr('Celular, Computador, Bots, Programas', 'Celular (phone), Computador (computer), Bots, Programas (scripts)') },
  { name: 'userAgent', about: tr('el navegador que dice usar', 'the browser it claims to use') },
  { name: 'requests', about: tr('cuántas lleva su IP en este minuto', 'how many its IP has made this minute') },
  { name: 'bot', about: tr("'bot-automated', 'bot-program'…, o null", "'bot-automated', 'bot-program'…, or null") },
  { name: 'user', about: tr('la cuenta, si la app la dice: request.user?.customerId', 'the account, if the app tells: request.user?.customerId') },
  { name: 'session', about: tr("'valid', 'invalid', 'unknown', o null sin token", "'valid', 'invalid', 'unknown', or null without a token") },
] as const

/** Lo que trae `request.user`. */
export const USER_FIELDS = [
  { name: 'customerId', about: tr('el cliente, siempre texto', 'the customer, always text') },
  { name: 'customerName', about: tr('su nombre', 'its name') },
  { name: 'userId', about: tr('el usuario, siempre texto', 'the user, always text') },
  { name: 'userName', about: tr('su nombre', 'their name') },
  { name: 'role', about: tr('su rol en la app', 'their role in the app') },
  { name: 'staff', about: tr('true si es del equipo', 'true if they are staff') },
  { name: 'risk', about: "'low', 'medium', 'high'" },
  { name: 'riskReasons', about: tr('por qué, una lista', 'why, a list') },
] as const
/** Los que ya mandó la app, y lo propio del proyecto. */
export const userFields = (fields: string[] | null) => [
  ...USER_FIELDS.filter((f) => fields?.includes(f.name)),
  ...(fields ?? []).filter((f) => f.startsWith('extra.')).map((name) => ({ name, about: tr('propio de este proyecto', 'specific to this project') })),
]

export const TOOLS = [
  { name: 'block', about: tr('la rechaza', 'rejects it') },
  { name: 'ban', about: tr('la rechaza y bloquea la IP', 'rejects it and blocks the IP') },
  { name: 'log', about: tr('pasa y queda en Ataques', 'gets in and shows in Attacks') },
] as const
export type Act = (typeof TOOLS)[number]['name']

/** Cada uno en los dos idiomas. El tipo de aparato (`Programas`) es un valor: no se traduce. */
export const EXAMPLES = [
  [
    tr('Solo desde un país', 'Only from one country'),
    tr(
      "// Al panel solo se entra desde Colombia\nif (request.path.startsWith('/admin') && request.country !== 'CO') {\n  return block('Panel desde ' + request.country)\n}",
      "// The admin panel only opens from the US\nif (request.path.startsWith('/admin') && request.country !== 'US') {\n  return block('Admin from ' + request.country)\n}",
    ),
  ],
  [
    tr('Exigir una llave', 'Require a key'),
    tr(
      "// Sin la llave no se usa la API\nif (request.path.startsWith('/api/') && request.headers['x-api-key'] !== 'mi-llave') {\n  return block('Sin llave')\n}",
      "// No key, no API\nif (request.path.startsWith('/api/') && request.headers['x-api-key'] !== 'my-key') {\n  return block('No key')\n}",
    ),
  ],
  [
    tr('Revisar un dato', 'Check a value'),
    tr(
      "// Un pago con un monto imposible\nif (request.path === '/pagos' && request.data?.monto > 50_000_000) {\n  return block('Monto: ' + request.data.monto)\n}",
      "// A payment with an impossible amount\nif (request.path === '/payments' && request.data?.amount > 50_000) {\n  return block('Amount: ' + request.data.amount)\n}",
    ),
  ],
  [
    tr('Frenar programas', 'Slow down scripts'),
    tr(
      "// Muchas solicitudes seguidas sin navegador\nif (request.device === 'Programas' && request.requests > 60) {\n  return ban('Va por ' + request.requests)\n}",
      "// Many requests in a row without a browser\nif (request.device === 'Programas' && request.requests > 60) {\n  return ban('Already at ' + request.requests)\n}",
    ),
  ],
] as const

type Kind = 'text' | 'country' | 'flag' | 'number' | 'method' | 'device' | 'risk' | 'session' | 'named'
export const SUBJECTS = {
  path: [tr('Ruta', 'Path'), 'text'],
  method: [tr('Método', 'Method'), 'method'],
  country: [tr('País', 'Country'), 'country'],
  city: [tr('Ciudad', 'City'), 'text'],
  ip: ['IP', 'text'],
  vpn: ['VPN', 'flag'],
  tor: ['Tor', 'flag'],
  device: [tr('Dispositivo', 'Device'), 'device'],
  userAgent: [tr('Navegador', 'Browser'), 'text'],
  requests: [tr('Solicitudes por minuto', 'Requests per minute'), 'number'],
  headers: [tr('Encabezado', 'Header'), 'named'],
  query: [tr('Dato en la URL', 'Value in the URL'), 'named'],
  data: [tr('Dato enviado', 'Value sent'), 'named'],
  customerId: [tr('ID del cliente', 'Customer ID'), 'text'],
  userId: [tr('ID del usuario', 'User ID'), 'text'],
  role: [tr('Rol', 'Role'), 'text'],
  risk: [tr('Riesgo', 'Risk'), 'risk'],
  staff: [tr('Es del equipo', 'Is staff'), 'flag'],
  session: [tr('Sesión', 'Session'), 'session'],
  extra: [tr('Otro dato de la cuenta', 'Other account value'), 'named'],
  body: [tr('Todo el cuerpo', 'Whole body'), 'text'],
} as const satisfies Record<string, readonly [string, Kind]>
export type Subject = keyof typeof SUBJECTS
/** Los que salen de lo que dice la app (`docs/identidad.md`): cada uno se ofrece si ya mandó ese dato. */
const FROM_APP: readonly string[] = ['customerId', 'userId', 'role', 'risk', 'staff']
export function offered(subject: Subject, fields: string[] | null) {
  if (subject === 'session') return fields !== null
  if (subject === 'extra') return !!fields?.some((f) => f.startsWith('extra.'))
  return !FROM_APP.includes(subject) || !!fields?.includes(subject)
}
/** Los valores de cada lista. */
export const RISKS: [string, string][] = [['high', tr('Alto', 'High')], ['medium', tr('Medio', 'Medium')], ['low', tr('Bajo', 'Low')]]
export const SESSIONS: [string, string][] = [['valid', tr('Válida', 'Valid')], ['invalid', tr('El token no sirve', 'Token not valid')], ['unknown', tr('No se pudo saber', 'Could not be known')]]
export const kindOf = (s: Subject): Kind => SUBJECTS[s][1]

const TEXT = [['is', tr('es', 'is')], ['not', tr('no es', 'is not')], ['has', tr('contiene', 'contains')], ['hasnt', tr('no contiene', 'does not contain')], ['starts', tr('empieza por', 'starts with')]] as const
const SAME = [['is', tr('es', 'is')], ['not', tr('no es', 'is not')]] as const
export const OPERATORS: Record<Kind, readonly (readonly [string, string])[]> = {
  text: TEXT,
  named: TEXT,
  country: SAME,
  method: SAME,
  device: SAME,
  risk: SAME,
  session: SAME,
  flag: [['is', tr('sí', 'yes')], ['not', 'no']],
  number: [['more', tr('más de', 'more than')], ['less', tr('menos de', 'less than')]],
}

export type Condition = {
  subject: Subject
  /** Cuál encabezado o dato */
  name: string
  op: string
  /** Los países van separados por coma */
  value: string
}
export type Conditions = { all: boolean; list: Condition[]; act: Act }
export const EMPTY: Conditions = { all: true, act: 'block', list: [{ subject: 'path', name: '', op: 'starts', value: '' }] }

/** Para empezar: dejan por llenar lo que es de cada quien. */
export const STARTS: [string, Conditions][] = [
  [tr('Ruta solo desde un país', 'Route only from one country'), { all: true, act: 'block', list: [{ subject: 'path', name: '', op: 'starts', value: '/admin' }, { subject: 'country', name: '', op: 'not', value: '' }] }],
  [tr('Exigir una llave', 'Require a key'), { all: true, act: 'block', list: [{ subject: 'path', name: '', op: 'starts', value: '/api/' }, { subject: 'headers', name: 'x-api-key', op: 'not', value: '' }] }],
  [tr('Frenar programas', 'Slow down scripts'), { all: true, act: 'block', list: [{ subject: 'device', name: '', op: 'is', value: 'Programas' }, { subject: 'requests', name: '', op: 'more', value: '60' }] }],
  [tr('Sin VPN en una ruta', 'No VPN on a route'), { all: true, act: 'block', list: [{ subject: 'path', name: '', op: 'starts', value: '/login' }, { subject: 'vpn', name: '', op: 'is', value: '' }] }],
]

/** Le falta algo por llenar. */
export const incomplete = (c: Condition) =>
  (kindOf(c.subject) !== 'flag' && !c.value.trim()) || (kindOf(c.subject) === 'named' && !c.name.trim())

const quote = (s: string) => `'${s.replaceAll('\\', '\\\\').replaceAll("'", "\\'").replaceAll('\n', '\\n')}'`

function toExpression(c: Condition) {
  const value = quote(c.value.trim())
  switch (kindOf(c.subject)) {
    case 'flag':
      if (c.subject === 'staff') return `${c.op === 'not' ? '!' : ''}request.user?.staff`
      return `${c.op === 'not' ? '!' : ''}request.${c.subject}`
    case 'number':
      return `request.${c.subject} ${c.op === 'less' ? '<' : '>'} ${Number(c.value) || 0}`
    case 'country': {
      const list = c.value.split(',').filter(Boolean).map(quote).join(', ')
      return `${c.op === 'not' ? '!' : ''}[${list}].includes(request.country)`
    }
  }
  const key = c.subject === 'headers' ? c.name.trim().toLowerCase() : c.name.trim()
  const from = FROM_APP.includes(c.subject)
    ? `(request.user?.${c.subject} ?? '')`
    : c.subject === 'extra'
      ? `String(request.user?.extra[${quote(key)}] ?? '')`
      : kindOf(c.subject) === 'named'
      ? `String(request.${c.subject}${c.subject === 'data' ? '?.' : ''}[${quote(key)}] ?? '')`
      : c.subject === 'body' || c.subject === 'city'
        ? `(request.${c.subject} ?? '')`
        : `request.${c.subject}`
  switch (c.op) {
    case 'not':
      return `${from} !== ${value}`
    case 'has':
      return `${from}.includes(${value})`
    case 'hasnt':
      return `!${from}.includes(${value})`
    case 'starts':
      return `${from}.startsWith(${value})`
    default:
      return `${from} === ${value}`
  }
}

/** Para empezar, con lo que manda la app. */
export const ACCOUNT_STARTS: [string, string, Conditions][] = [
  ['risk', tr('Riesgo alto en una ruta', 'High risk on a route'), { all: true, act: 'block', list: [{ subject: 'path', name: '', op: 'starts', value: '' }, { subject: 'risk', name: '', op: 'is', value: 'high' }] }],
  ['staff', tr('Una ruta solo para el equipo', 'A route only for staff'), { all: true, act: 'block', list: [{ subject: 'path', name: '', op: 'starts', value: '/admin' }, { subject: 'session', name: '', op: 'is', value: 'valid' }, { subject: 'staff', name: '', op: 'not', value: '' }] }],
  ['role', tr('Una ruta solo para un rol', 'A route only for one role'), { all: true, act: 'block', list: [{ subject: 'path', name: '', op: 'starts', value: '' }, { subject: 'session', name: '', op: 'is', value: 'valid' }, { subject: 'role', name: '', op: 'not', value: '' }] }],
]

export function toCode({ all, list, act }: Conditions) {
  const parts = list.filter((c) => !incomplete(c)).map(toExpression)
  if (!parts.length) return ''
  const test = parts.length === 1 ? parts[0] : `\n  ${parts.join(all ? ' &&\n  ' : ' ||\n  ')}\n`
  return `if (${test}) {\n  return ${act}()\n}`
}

/** Lo que usa el código de un proyecto (`docs/codigo.md`). */
export const HOOK_TOOLS = [
  { name: 'respond', about: tr('contesta de una vez', 'answers right away') },
  { name: 'memory', about: tr('lo que recuerda entre solicitudes', 'what it remembers between requests') },
  { name: 'bytes', about: tr('un cuerpo', 'a body') },
  { name: 'crypto', about: 'sha256, random, xor' },
  { name: 'secrets', about: tr('los del servidor', "the server's") },
]
