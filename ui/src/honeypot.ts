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
  network: tr('Entrar a tu red', 'Getting into your network'),
}
export const goalName = (id: string) => GOALS[id] ?? id
/** Lo que más buscó, primero. */
export const goalsOf = (v: Pick<Visit, 'goals'>) => Object.entries(v.goals).sort((a, b) => b[1] - a[1]).map(([id]) => id)

/** Con qué se le contestó (`src/decoy.rs`). */
const REPLIES: Record<string, string> = {
  google: tr('Una llave de Google falsa', 'A fake Google key'),
  npmrc: tr('Un .npmrc con un token señuelo', 'An .npmrc with a decoy token'),
  compose: tr('Un docker-compose con claves señuelo', 'A docker-compose with decoy passwords'),
  hosting: tr('Un archivo de despliegue falso', 'A fake deploy file'),
  package: tr('Un package.json inventado', 'A made-up package.json'),
  sftp: tr('Una clave de despliegue señuelo', 'A decoy deploy password'),
  terraform: tr('Un Terraform falso con llaves señuelo', 'A fake Terraform with decoy keys'),
  assistant: tr('Los ajustes de un asistente de IA, con llaves señuelo', 'AI assistant settings with decoy keys'),
  n8n: tr('Un n8n falso', 'A fake n8n'),
  router: tr('La entrada de un router falso', 'A fake router login'),
  device: tr('La ficha de un router falso', 'The details of a fake router'),
  vpn: tr('La entrada de una VPN o un correo falsos', 'A fake VPN or mail login'),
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
  cloud: ['AWS, Google, Terraform', tr('Credenciales falsas', 'Fake credentials')],
  ssh: ['SSH', tr('Una llave privada falsa', 'A fake private key')],
  config: [tr('Configuración', 'Config'), 'wp-config, config.js, appsettings'],
  deploy: ['npm, Docker, Vercel', '.npmrc, docker-compose.yml, vercel.json'],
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
  router: [tr('Routers y cámaras', 'Routers and cameras'), '/boaform, /GponForm, /cgi-bin'],
  vpn: [tr('VPN y correo', 'VPN and mail'), 'Fortinet, Cisco, Outlook'],
  ai: [tr('Asistentes de IA', 'AI assistants'), 'Claude, Codex, Cursor, n8n'],
}

/** Qué hace cada uno, en una o dos frases. */
export const DOES: Record<string, string> = {
  env: tr('Entrega un .env que parece de producción, con llaves que no abren nada. Si alguien usa una, Garita lo bloquea y te avisa.', 'Hands out a .env that looks like production, with keys that open nothing. If anyone uses one, Garita blocks them and alerts you.'),
  git: tr('Hace creer que el repositorio quedó publicado. Se puede bajar completo, y el código es inventado.', 'Makes it look like the repository was left public. It can be downloaded whole, and the code is made up.'),
  cloud: tr('Entrega credenciales de la nube que no sirven. Si alguien las prueba contra tu sitio, queda al descubierto.', 'Hands out cloud credentials that do not work. Anyone who tries them on your site gives themselves away.'),
  ssh: tr('Entrega una llave privada con la forma correcta, pero que no abre ningún servidor.', 'Hands out a private key with the right shape that opens no server.'),
  config: tr('Entrega la configuración de una app que no existe, con la clave de una base inventada.', 'Hands out the config of an app that does not exist, with the password of a made-up database.'),
  deploy: tr('Entrega los archivos con que se publica una app, con llaves señuelo adentro.', 'Hands out the files used to ship an app, with decoy keys inside.'),
  actuator: tr('Imita el diagnóstico de una app en Spring que quedó abierto, con variables y llaves señuelo.', 'Imitates the diagnostics of a Spring app left open, with decoy variables and keys.'),
  openapi: tr('Muestra la documentación de una API falsa. Cada ruta que sale ahí lleva a otro señuelo.', 'Shows the docs of a fake API. Every route in it leads to another decoy.'),
  graphql: tr('Contesta como un GraphQL abierto: deja ver su esquema y pedir usuarios que no existen.', 'Answers like an open GraphQL: it shows its schema and returns users that do not exist.'),
  mcp: tr('Imita un servidor de herramientas para IA. Dice que corre lo que le pidan, y no corre nada.', 'Imitates a tool server for AI. It says it runs whatever is asked, and runs nothing.'),
  wordpress: tr('Muestra la entrada de un WordPress. Deja probar claves hasta que parece que una sirve.', 'Shows a WordPress login. It lets them try passwords until one seems to work.'),
  admin: tr('Muestra la entrada de un panel. Tras varias claves parece que entran, y adentro todo es inventado.', 'Shows an admin login. After a few passwords they seem to get in, and everything inside is made up.'),
  database: tr('Contesta los intentos de SQL con errores y filas inventadas, y muestra un phpMyAdmin falso.', 'Answers SQL attempts with made-up errors and rows, and shows a fake phpMyAdmin.'),
  backup: tr('Muestra una carpeta con copias de la base que se pueden bajar. Los datos son inventados.', 'Shows a folder of database dumps that can be downloaded. The data is made up.'),
  files: tr('Contesta con archivos del sistema inventados a quien intenta salirse de la carpeta del sitio.', 'Answers with made-up system files to anyone trying to break out of the site folder.'),
  shell: tr('Contesta lo que habría salido del comando que intentan correr. No corre nada.', 'Answers what the command they try to run would have printed. Nothing is run.'),
  webshell: tr('Muestra la consola que otro atacante habría dejado. Recibe comandos y no corre ninguno.', 'Shows the console another attacker would have left behind. It takes commands and runs none.'),
  upload: tr('Dice que el archivo quedó subido y da su dirección. No guarda nada.', 'Says the file was uploaded and gives its address. Nothing is kept.'),
  router: tr('Muestra la entrada de un router casero. Tras varias claves parece que entran, y adentro no hay nada de verdad.', 'Shows a home router login. After a few passwords they seem to get in, and nothing inside is real.'),
  vpn: tr('Muestra la entrada de una VPN o de un correo de empresa. Las claves que prueban quedan anotadas y no abren nada.', 'Shows a company VPN or mail login. The passwords they try are noted down and open nothing.'),
  ai: tr('Entrega los ajustes de un asistente de IA, con llaves que no abren nada. Si alguien usa una, Garita lo bloquea y te avisa.', 'Hands out AI assistant settings, with keys that open nothing. If anyone uses one, Garita blocks them and alerts you.'),
}

/** El ataque que atrapa cada uno: lo que se busca con la petición de muestra. */
export const ATTACKS: Record<string, string> = {
  env: tr('Un bot recorre sitios buscando un .env publicado por error, para robar sus llaves.', 'A bot goes site by site looking for a .env left public by mistake, to steal its keys.'),
  git: tr('Busca la carpeta .git publicada por error, para bajarse el código.', 'Looks for a .git folder left public by mistake, to download the code.'),
  cloud: tr('Busca credenciales de la nube guardadas en el servidor.', 'Looks for cloud credentials stored on the server.'),
  ssh: tr('Busca la llave privada con que se entra al servidor.', 'Looks for the private key used to get into the server.'),
  config: tr('Pide la copia que a veces deja un editor, para leer la clave de la base.', 'Asks for the copy an editor sometimes leaves behind, to read the database password.'),
  deploy: tr('Busca los archivos con que se publica la app, que suelen traer claves.', 'Looks for the files used to ship the app, which often hold passwords.'),
  actuator: tr('Pide las variables de la app por un diagnóstico que quedó abierto.', 'Asks for the app variables through diagnostics left open.'),
  openapi: tr('Busca la documentación de la API, para saber qué atacar.', 'Looks for the API docs, to know what to attack.'),
  graphql: tr('Pide todos los usuarios, a ver si la API contesta sin preguntar quién es.', 'Asks for every user, in case the API answers without checking who is asking.'),
  mcp: tr('Pregunta qué herramientas de IA hay, para usarlas sin permiso.', 'Asks which AI tools are there, to use them without permission.'),
  wordpress: tr('Prueba usuarios y claves comunes hasta entrar.', 'Tries common users and passwords until it gets in.'),
  admin: tr('Prueba claves comunes en la entrada del panel.', 'Tries common passwords on the admin login.'),
  database: tr('Mete SQL en un campo para que la base entregue usuarios y claves.', 'Slips SQL into a field so the database hands over users and passwords.'),
  backup: tr('Busca copias de la base olvidadas en una carpeta.', 'Looks for database dumps forgotten in a folder.'),
  files: tr('Se sale de la carpeta del sitio para leer archivos del servidor.', 'Breaks out of the site folder to read files on the server.'),
  shell: tr('Mete un comando en un campo para que el servidor lo corra.', 'Slips a command into a field so the server runs it.'),
  webshell: tr('Busca una consola que otro atacante haya dejado, para entrar por ahí.', 'Looks for a console another attacker left behind, to get in through it.'),
  upload: tr('Sube un archivo PHP que luego le deja correr comandos.', 'Uploads a PHP file that later lets it run commands.'),
  router: tr('Prueba la clave de fábrica de un router, para sumarlo a una red de bots.', 'Tries the factory password of a router, to add it to a botnet.'),
  vpn: tr('Busca la VPN de la empresa, para entrar a la red con una clave robada o una falla vieja.', 'Looks for the company VPN, to get into the network with a stolen password or an old flaw.'),
  ai: tr('Busca los ajustes de un asistente de IA que quedaron publicados, para robar sus llaves.', 'Looks for AI assistant settings left public, to steal their keys.'),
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
