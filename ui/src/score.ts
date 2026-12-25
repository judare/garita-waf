import type { Mode, Project, Rule, Rules } from './api'
import { kindName } from './format'
import { tr } from './lang'

/** Una parte de la calificación. */
export type Check = {
  id: string
  icon: string
  title: string
  /** Qué hay que saber antes de prenderla */
  about: string
  /** Cuánto pesa, y cuánto de eso tiene ya: de 0 a 1 */
  weight: number
  has: number
  /** Las reglas que pasan a Bloquear; vacío = se hace de otra forma */
  rules: string[]
  /** Cómo se llaman, si son parte de un grupo, y de cuántas */
  missing: string[]
  of: number
  /** Lo que registraron sin detener: conviene mirarlo antes */
  logged: number
  /** Subirla es bloquear los ataques de todo el proyecto, los del cuerpo, o escribir rutas */
  how: 'rules' | 'mode' | 'body' | 'traps'
}

/** Registrar avisa, pero no detiene. */
const WORTH: Record<Mode, number> = { block: 1, monitor: 0.4, off: 0 }
/** Los que nadie usa sin mala intención pesan más. */
const KINDS: Record<string, number> = { sqli: 15, rce: 15, probe: 10, traversal: 10, xss: 8, tool: 6, operator: 6 }
/** Hay quien los manda por trabajo: no se piden. */
const BY_CHOICE = ['file-macro', 'file-script', 'file-zip']

/** Qué tan protegido está, de 0 a 100. Países, proveedores y VPN no cuentan: dependen de dónde está su gente. */
export function score(p: Project, { rules, traps }: Rules): { value: number; checks: Check[] } {
  const checks: Check[] = []
  const add = (id: string, icon: string, title: string, about: string, weight: number, list: Rule[]) => {
    if (!list.length) return
    const open = list.filter((r) => r.mode !== 'block')
    checks.push({
      id, icon, title, about, weight,
      has: list.reduce((sum, r) => sum + WORTH[r.mode], 0) / list.length,
      rules: open.map((r) => r.id),
      // sin el ejemplo que sigue a los dos puntos
      missing: list.length > 1 ? open.map((r) => r.about.split(': ')[0]!) : [],
      of: list.length,
      logged: open.reduce((sum, r) => sum + (r.mode === 'monitor' ? r.count : 0), 0),
      how: 'rules',
    })
  }
  const one = (id: string) => rules.filter((r) => r.id === id)
  for (const [kind, weight] of Object.entries(KINDS)) add(kind, kind, kindName(kind), '', weight, rules.filter((r) => r.kind === kind && !r.strict && r.id !== 'trap'))
  if (p.proxied) {
    checks.push({
      id: 'body', icon: 'body', title: tr('Ataques en los datos enviados', 'Attacks in the data sent'),
      about: tr('Formularios y JSON. Si tu app recibe SQL o HTML a propósito, exceptúa esas rutas', 'Forms and JSON. If your app takes SQL or HTML on purpose, make an exception for those routes'),
      weight: 15, has: WORTH[p.body], rules: [], missing: [], of: 1, logged: 0, how: 'body',
    })
    add('file', 'file', tr('Archivos peligrosos', 'Dangerous files'), tr('Programas y código que se suben como si fueran una foto', 'Programs and code uploaded as if they were a photo'), 8, rules.filter((r) => r.kind === 'file' && !BY_CHOICE.includes(r.id)))
    const size = rules.find((r) => r.id === 'size')?.amount?.value
    add('size', 'size', tr('Tamaño máximo', 'Largest body'), tr(`Más de ${size} MB se rechaza. Si una ruta recibe algo más grande, cámbialo en Rutas`, `Over ${size} MB is rejected. If a route takes something larger, change it in Routes`), 4, one('size'))
  }
  add('flood', 'flood', kindName('flood'), tr('Quien pide demasiado queda por fuera 10 minutos', 'Whoever asks for too much is kept out for 10 minutes'), 8, one('flood'))
  add('scan', 'scan', kindName('scan'), tr('Quien prueba rutas que no existen queda por fuera 10 minutos', 'Whoever tries routes that do not exist is kept out for 10 minutes'), 5, one('scan'))
  add('tor', 'tor', tr('Red Tor', 'Tor network'), tr('Casi nadie compra ni trabaja desde Tor', 'Almost no one shops or works from Tor'), 4, one('tor'))
  add('fake', 'bot', tr('Falsos Google y Bing', 'Fake Google and Bing'), tr('Dicen ser un buscador desde una IP que no es suya', 'They claim to be a search engine from an IP that is not theirs'), 3, one('bot-fake'))
  add('tokens', 'identity', tr('Probar tokens', 'Trying tokens'), tr('Quien prueba muchas sesiones que no abren', 'Whoever tries many sessions that do not open'), 4, one('account-tokens'))
  // las que chocan con una ruta que la app usa no se piden
  add('strict', 'probe', tr('Nivel exigente', 'Strict level'), tr('Archivos ocultos, .log, .key, paneles… Tu app no usa ninguna ruta así', 'Hidden files, .log, .key, panels… Your app uses no route like that'), 5, rules.filter((r) => r.strict && !r.uses?.length))
  checks.push({
    id: 'traps', icon: 'probe', title: tr('Rutas trampa', 'Trap paths'),
    about: tr('Inventa rutas que tu app no tiene: quien las pida queda bloqueado', 'Make up paths your app does not have: whoever asks for one is blocked'),
    weight: 3, has: traps.length ? 1 : 0, rules: [], missing: [], of: 1, logged: 0, how: 'traps',
  })

  const all = checks.reduce((sum, c) => sum + c.weight, 0)
  const value = (checks.reduce((sum, c) => sum + c.weight * c.has, 0) / all) * 100
  if (p.mode !== 'block')
    // sin esto nada se rechaza, digan lo que digan las demás
    checks.unshift({
      id: 'mode', icon: 'url', title: tr('Bloquear ataques', 'Block attacks'),
      about: tr('Hoy no se rechaza nada en este proyecto', 'Nothing is rejected on this project today'),
      weight: (all * value * (1 - WORTH[p.mode])) / 100, has: 0, rules: [], missing: [], of: 1, logged: 0, how: 'mode',
    })
  // 100 es todo: con algo pendiente se queda en 99
  const now = value * WORTH[p.mode]
  return { value: checks.some((c) => c.has < 1) ? Math.min(99, Math.round(now)) : 100, checks }
}

/** Cuánto sube la calificación al completar una parte. */
export const gain = (c: Check, checks: Check[], mode: Mode) => {
  const all = checks.reduce((sum, o) => sum + (o.how === 'mode' ? 0 : o.weight), 0)
  return Math.max(1, Math.round(((c.weight * (1 - c.has)) / all) * 100 * (c.how === 'mode' ? 1 : WORTH[mode])))
}
