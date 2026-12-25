import { tr } from './lang'

/** Lo que un programa dice de sí mismo en su `user-agent`. Se puede falsear: es una pista, no una prueba. */
export type Agent = { label: string; name: string; system?: string; device?: string }

/** El primero que aparezca manda: casi todos dicen ser también Chrome y Safari. */
const BROWSERS: [RegExp, string][] = [
  [/\bEdg(?:A|iOS)?\/([\d.]+)/, 'Edge'],
  [/\b(?:OPR|OPiOS|OPT)\/([\d.]+)/, 'Opera'],
  [/\bSamsungBrowser\/([\d.]+)/, 'Samsung Internet'],
  [/\bYaBrowser\/([\d.]+)/, 'Yandex'],
  [/\bVivaldi\/([\d.]+)/, 'Vivaldi'],
  [/\b(?:DuckDuckGo|Ddg)\/([\d.]+)/, 'DuckDuckGo'],
  [/\bInstagram ([\d.]+)/, 'Instagram'],
  [/\bFBAV\/([\d.]+)/, 'Facebook'],
  [/\bGSA\/([\d.]+)/, tr('App de Google', 'Google app')],
  [/\bCriOS\/([\d.]+)/, 'Chrome'],
  [/\bFxiOS\/([\d.]+)/, 'Firefox'],
  [/\bHeadlessChrome\/([\d.]+)/, tr('Chrome sin pantalla', 'Headless Chrome')],
  [/\bFirefox\/([\d.]+)/, 'Firefox'],
  [/; wv\).*\bChrome\/([\d.]+)/, tr('Dentro de una app (Chrome)', 'Inside an app (Chrome)')],
  [/\bChrome\/([\d.]+)/, 'Chrome'],
  [/\bVersion\/([\d.]+).*\bSafari\//, 'Safari'],
  [/\bMSIE ([\d.]+)/, 'Internet Explorer'],
  [/\bTrident\/.*\brv:([\d.]+)/, 'Internet Explorer'],
  [/\b(?:iPhone|iPad).*\bAppleWebKit\/[\d.]+ \(KHTML, like Gecko\)(?: Mobile\/\w+)?$/, tr('Dentro de una app', 'Inside an app')],
]
const WINDOWS: Record<string, string> = { '6.1': 'Windows 7', '6.2': 'Windows 8', '6.3': 'Windows 8.1', '10.0': tr('Windows 10 u 11', 'Windows 10 or 11') }

/** `140.0.0.0` es `140`. */
const short = (version = '') => version.split('.').slice(0, 3).join('.').replace(/(\.0+)+$/, '')
const named = (name: string, version?: string) => [name, short(version)].filter(Boolean).join(' ')

function systemOf(ua: string): Pick<Agent, 'system' | 'device'> {
  const ios = /\b(iPhone|iPad|iPod)\b.*? OS (\d+)[_.](\d+)/.exec(ua)
  if (ios) {
    // desde Safari 26 el sistema se quedó diciendo 18: esa versión ya no es la suya
    const frozen = Number(/\bVersion\/(\d+)/.exec(ua)?.[1]) >= 26 && ios[2] === '18'
    return { system: `${ios[1] === 'iPad' ? 'iPadOS' : 'iOS'}${frozen ? '' : ` ${ios[2]}.${ios[3]}`}`, device: ios[1] }
  }
  const android = /\bAndroid(?: ([\d.]+))?(?:; (?:[a-z]{2}[-_][a-zA-Z]{2}; )?([^;)]+))?/.exec(ua)
  if (android) {
    // Chrome siempre dice `Android 10; K`; Firefox pone `Mobile` donde iría el equipo
    const model = android[2]?.replace(/ Build\/.*/, '').trim()
    if (model === 'K') return { system: 'Android' }
    return { system: named('Android', android[1]), device: model && !/^(Mobile|Tablet|wv|rv:.*)$/.test(model) ? model : undefined }
  }
  const windows = /\bWindows NT ([\d.]+)/.exec(ua)
  if (windows) return { system: WINDOWS[windows[1]!] ?? 'Windows', device: tr('Computador', 'Computer') }
  // los navegadores congelaron la versión en 10.15.7
  if (/\bMacintosh\b/.test(ua)) return { system: 'macOS', device: 'Mac' }
  if (/\bCrOS\b/.test(ua)) return { system: 'ChromeOS', device: 'Chromebook' }
  if (/\bLinux\b/.test(ua)) return { system: 'Linux', device: undefined }
  return {}
}

const known = new Map<string, Agent | null>()

/** `null` si no se entiende: ahí se muestra tal cual. En una lista se repiten mucho: cada uno se lee una vez. */
export function readAgent(ua: string): Agent | null {
  let agent = known.get(ua)
  if (agent === undefined) {
    if (known.size > 5000) known.clear()
    known.set(ua, (agent = read(ua)))
  }
  return agent
}

function read(ua: string): Agent | null {
  // `CUBOT` es una marca de celulares
  const bot = /((?!cubot\b)\b[\w-]*(?:bot|crawler|spider)\b[\w-]*)(?:\/([\d.]+))?/i.exec(ua)
  if (bot) return { label: 'Bot', name: named(bot[1]!, bot[2]) }
  if (!ua.startsWith('Mozilla/') && !ua.startsWith('Opera/')) {
    // `curl/8.4.0`, `python-requests/2.31`, `MiApp/12 CFNetwork/1490 Darwin/23`
    const program = /^([A-Za-z][\w.-]*(?: [A-Za-z][\w.-]*){0,2})\/v?(\d[\d.]*)/.exec(ua)
    return program && { label: tr('Programa', 'Script'), name: named(program[1]!, program[2]), system: /\bDarwin\//.test(ua) ? 'Apple' : systemOf(ua).system }
  }
  for (const [shape, name] of BROWSERS) {
    const found = shape.exec(ua)
    if (found) return { label: tr('Navegador', 'Browser'), name: named(name, found[1]), ...systemOf(ua) }
  }
  return null
}

/** Librerías y programas que manejan otros programas. Las de apps de celular (okhttp, CFNetwork) no: detrás hay una persona. */
const TOOLS = /^(curl|wget|python|aiohttp|httpx|scrapy|go-http-client|node|axios|undici|got|java|apache-httpclient|ruby|php|guzzle|libwww|perl|postman|insomnia|k6|zgrab|masscan|nmap|sqlmap|nikto|ffuf|gobuster|nuclei)\b/i
const DRIVEN = /\b(HeadlessChrome|PhantomJS|Puppeteer|Playwright|Selenium)\b/i

/** Si no lo mueve una persona, qué es. Solo lo que se dice a sí mismo: uno disfrazado no se nota aquí. */
export function automated(ua: string): string | null {
  if (readAgent(ua)?.label === 'Bot') return 'Bot'
  return TOOLS.test(ua) || DRIVEN.test(ua) ? tr('Automatización', 'Automation') : null
}

export type Machine = 'phone' | 'tablet' | 'computer'
export function machineOf({ system = '', device = '' }: Agent): Machine | null {
  if (/^iPad/.test(device)) return 'tablet'
  if (/^(iOS|Android)/.test(system)) return 'phone'
  return /^(Windows|macOS|ChromeOS|Linux)/.test(system) ? 'computer' : null
}

const INSIDE = tr('Dentro de una app', 'Inside an app')
/** Para filtrar: la familia, sin la versión. */
export const SYSTEMS = ['Android', 'iOS', 'Windows', 'macOS', 'Linux', 'ChromeOS']
export const BROWSER_NAMES = ['Chrome', 'Safari', 'Edge', 'Firefox', 'Opera', 'Samsung Internet', INSIDE]
export const systemName = (ua: string) => readAgent(ua)?.system?.replace('iPadOS', 'iOS').split(' ')[0] ?? ''
export function browserName(ua: string) {
  const agent = readAgent(ua)
  if (agent?.label !== tr('Navegador', 'Browser')) return ''
  return agent.name.startsWith(INSIDE) ? INSIDE : agent.name.replace(/ [\d.]+$/, '')
}

/** El mismo `User-Agent` da siempre la misma firma (FNV-1a): sirve para reconocer un programa que cambia de IP. */
export function signature(ua: string) {
  let hash = 0x811c9dc5
  for (const byte of new TextEncoder().encode(ua)) hash = Math.imul(hash ^ byte, 0x01000193)
  return (hash >>> 0).toString(16).padStart(8, '0')
}
