import type { Cve } from './catalog'
import { cveOf } from './cves'
import { EXAMPLES } from './examples'
import { attackName } from './format'
import { tr } from './lang'
import { tacticOf, type Tactic } from './tactics'

/** Qué intentaba una solicitud, dicho para quien no lee código. */
export type Explained = {
  name: string
  /** Qué falla aprovecha */
  how: string
  cve: Cve | null
  /** Sin CVE: la ficha pública de esa debilidad o esa técnica */
  tactic: Tactic | null
  /** De lo más grave a lo menos */
  wanted: string[]
  /** Lo que venía en hex o base64, ya legible. Es de quien ataca: texto y nada más, nunca se corre */
  hidden: string[]
}
export type Sent = { method: string; url: string; headers?: [string, string][]; body?: string | null; command?: string | null; kind: string; rule: string; sample: string }

/** Las que todos conocen por su nombre dicen más que su tipo. */
const FAMOUS = ['React2Shell', 'Log4Shell', 'Text4Shell', 'Shellshock', 'Spring4Shell', 'PHP2Shell']

/** Lo que se busca en todo lo que mandó. Dice qué nombra el ataque, no que lo haya logrado. */
const SIGNS: [string, RegExp][] = [
  [tr('Abrir una consola remota en el servidor', 'Opening a remote shell on the server'), /\/dev\/tcp\/|\bnc(?:at)? [^\n]{0,40}-e\b|\bsocat\b[^\n]{0,60}exec/i],
  [tr('Descargar un programa y correrlo', 'Downloading a program and running it'), /\b(?:curl|wget)\b[^\n|;&]{1,300}(?:\||;|&&)\s{0,5}(?:sudo )?(?:ba|z|da)?sh\b|\b(?:curl|wget)\b[^\n]{1,300}chmod/i],
  [tr('Minar criptomonedas', 'Mining cryptocurrency'), /xmrig|stratum\+|\bcoinhive\b|minerd\b/i],
  [tr('Quedarse adentro: tareas programadas o llaves de acceso', 'Staying inside: scheduled tasks or access keys'), /\bcrontab\b|\/etc\/cron|authorized_keys|systemctl enable/i],
  [tr('Borrar datos', 'Deleting data'), /\brm\s+-[a-z]*r[a-z]*f?\s+\/|\bdrop\s+(?:table|database)\b/i],
  [tr('Llaves de AWS y de la nube', 'AWS and cloud keys'), /\.aws\/|169\.254\.169\.254|metadata\.google|AWS_SECRET|\.config\/gcloud|\.azure\//i],
  [tr('Llaves SSH', 'SSH keys'), /\.ssh\/|\bid_(?:rsa|ed25519|ecdsa)\b/i],
  [tr('Archivos .env con contraseñas', '.env files with passwords'), /(?:^|[\/'"\s=])\.env(?:\b|['"])/im],
  [tr('Variables de entorno de la app', 'The environment variables of the app'), /process\.env|\bprintenv\b|\/proc\/(?:self|\d+)\/environ|\bos\.environ\b|\bgetenv\(/i],
  [tr('Billeteras de criptomonedas', 'Cryptocurrency wallets'), /\bMNEMONIC\b|SEED_PHRASE|\bKEYSTORE\b|wallet\.dat/i],
  [tr('Accesos a GitHub, npm y Docker', 'GitHub, npm and Docker logins'), /\.git-credentials|\.npmrc|\.docker\/config|\.config\/gh\/|\.netrc/i],
  [tr('El acceso a Kubernetes o a Docker', 'Access to Kubernetes or Docker'), /\.kube\/config|kubernetes\.io\/serviceaccount|docker\.sock/i],
  [tr('Datos de la base', 'Database contents'), /\bunion\s+(?:all\s+)?select\b|information_schema|\bmysqldump\b|\bpg_dump\b/i],
  [tr('Los usuarios del servidor', 'The users of the server'), /\/etc\/(?:passwd|shadow)/i],
  [tr('Medir el procesador y la memoria', 'Measuring the processor and memory'), /os\.cpus\(|\/proc\/cpuinfo|\bnproc\b|\blscpu\b|os\.totalmem/i],
  [tr('Dónde puede escribir archivos', 'Where it can write files'), /fs\.constants\.W_OK|find \/[^\n]{0,40}-writable/i],
  [tr('Confirmar si la falla existe', 'Checking whether the flaw exists'), /\boast\.|\binteract\.sh\b|burpcollaborator|\bsleep\(?\s?\d+|(?:^|[;|&"'`(\s])(?:id|whoami|uname -a)(?:$|[;|&"'`)])/im],
]

/** Casi todo son letras: lo demás era una imagen o una casualidad. */
const legible = (text: string) => text.length > 12 && !text.includes('\u0000') && (text.match(/[\n\t\x20-\x7eáéíóúñ]/g)?.length ?? 0) / text.length > 0.95

const fromBytes = (bytes: Uint8Array) => new TextDecoder().decode(bytes)
const fromHex = (hex: string) => fromBytes(Uint8Array.from(hex.match(/../g) ?? [], (b) => parseInt(b, 16)))
function fromBase64(text: string) {
  try {
    return fromBytes(Uint8Array.from(atob(text), (c) => c.charCodeAt(0)))
  } catch {
    return ''
  }
}
const unescaped = (text: string) => {
  try {
    return decodeURIComponent(text.replaceAll('+', ' '))
  } catch {
    return text
  }
}

const MOST = 200_000
/** Lo escondido en hex o base64, y lo que eso traiga adentro: hasta tres capas. */
function unpack(text: string, deep = 3): string[] {
  const found: string[] = []
  for (const [run] of text.slice(0, MOST).matchAll(/[A-Za-z0-9+/]{32,}={0,2}/g)) {
    const plain = /^(?:[0-9a-f]{2})+$/i.test(run) ? fromHex(run) : fromBase64(run)
    if (!legible(plain) || found.includes(plain)) continue
    found.push(plain, ...(deep > 1 ? unpack(plain, deep - 1) : []))
    if (found.length > 8) break
  }
  return found
}

/** Lo que pone el camino y no quien ataca. */
const OURS = /^(?:host|accept|x-amzn|x-forwarded|x-real)/i

const textOf = (r: Sent) =>
  [`${r.method} ${r.url}`, ...(r.headers ?? []).filter(([k]) => !OURS.test(k)).map(([k, v]) => `${k}: ${v}`), r.command, r.body, r.sample].filter(Boolean).join('\n').slice(0, MOST)
const both = (sent: string) => `${sent}\n${unescaped(sent)}`

const PROBES = new Set(['probe', 'tool'])

export function explain(r: Sent): Explained | null {
  const sent = both(textOf(r))
  const cve = cveOf(sent, r.rule)
  const about = EXAMPLES[r.rule]
  const tactic = cve ? null : tacticOf(r.url, r.rule, PROBES.has(r.kind) || !!about)
  // una solicitud normal de una IP bloqueada no intentaba nada
  if (!about && !cve && !tactic && !r.kind) return null
  const hidden = unpack(sent)
  const all = [sent, ...hidden].join('\n')
  const wanted = SIGNS.filter(([, sign]) => sign.test(all)).map(([said]) => said)
  if (!about && !cve && !tactic && !wanted.length && !hidden.length) return null
  return { name: cve && (r.kind === 'probe' || FAMOUS.includes(cve.name)) ? cve.name : tactic?.name || attackName(r), how: (cve?.about ?? tactic?.about) || (about ? `${about.what}.` : ''), cve, tactic, wanted, hidden }
}

/** La que más dice de una visita. */
export function worst<T extends Sent>(list: T[]) {
  let best: { r: T; e: Explained; score: number } | null = null
  for (const r of list) {
    const e = explain(r)
    const score = e ? e.wanted.length * 2 + (e.hidden.length ? 3 : 0) + (e.cve ? 6 : 0) + (e.tactic ? 1 : 0) : 0
    if (e && score > (best?.score ?? 0)) best = { r, e, score }
  }
  return best
}
