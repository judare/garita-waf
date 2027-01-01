import { memo, useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type PointerEvent, type ReactNode } from 'react'
import adminLogin from '../../../honeypot/admin/login.html?raw'
import adminHome from '../../../honeypot/admin/dashboard.html?raw'
import grafana from '../../../honeypot/grafana/login.html?raw'
import jenkins from '../../../honeypot/jenkins/login.html?raw'
import pmaHome from '../../../honeypot/phpmyadmin/home.html?raw'
import pmaLogin from '../../../honeypot/phpmyadmin/login.html?raw'
import cisco from '../../../honeypot/vpn/cisco.html?raw'
import fortinet from '../../../honeypot/vpn/fortinet.html?raw'
import inbox from '../../../honeypot/vpn/inbox.html?raw'
import outlook from '../../../honeypot/vpn/outlook.html?raw'
import portal from '../../../honeypot/vpn/portal.html?raw'
import routerLogin from '../../../honeypot/router/login.html?raw'
import routerHome from '../../../honeypot/router/status.html?raw'
import wpHome from '../../../honeypot/wordpress/dashboard.html?raw'
import wpLogin from '../../../honeypot/wordpress/login.html?raw'
import { plural } from '../format'
import { bodyOf, lasted, queryOf, replyName, type Asked, type Visit } from '../honeypot'
import { Flag } from '../kit'
import { tr } from '../lang'

export type Full = Visit & { requests: Asked[] }

/** Un bloque de la grabación: lo que escribió y lo que se le contestó. */
type Step = {
  r?: Asked
  at: number
  /** Cuánto dura, y cuánto de eso se va en escribir */
  ms: number
  typing: number
  /** Lo que escribe, y qué se le contestó en una frase */
  line: string
  shell?: boolean
  label: string
  key: boolean
  /** La página que vio; `first`: no es la misma del bloque anterior, y se dibuja */
  page?: Page
  first?: boolean
  text?: string
  user?: string
  pass?: string
}
type Page = { html: string; /** De `honeypot/`: se puede llenar. Lo demás puede traer texto del atacante */ ours: boolean }
type Peek = { s: Step; x: number; y: number }

const LOGINS = ['wordpress', 'phpmyadmin', 'admin', 'router', 'vpn']
/** Lo que lleva una llave señuelo */
const TAKEN = ['env', 'aws', 'google', 'npmrc', 'compose', 'config', 'settings', 'ssh', 'sftp', 'terraform', 'assistant']
const SECRET = /key|secret|passw|token/i
const HTML = /^\s*<(!doctype|html)/i
/** Con cientos de solicitudes, todo va más rápido: nadie ve un video de diez minutos */
const LONGEST = 90_000
/** Cuántas líneas de una respuesta se muestran */
const LINES = 16

/** Las claves se guardan tapadas (`ad…(8)`, `hint` en `src/honeypot.rs`): se escriben con puntos. */
const dots = (text: string) => text.replace(/^(.{0,2})…\((\d+)\)$/, (_, start: string, size: string) => start + '•'.repeat(Math.min(24, Math.max(0, +size - start.length))))
const asked = (r: Asked) => {
  const { path, query } = queryOf(r.url)
  return `${r.method} ${path}${query.length ? `?${query.map(([k, x]) => `${k}=${x}`).join('&')}` : ''}`
}
const low = (text: string) => text[0]!.toLowerCase() + text.slice(1)
/** `Recibe filas…` o `Se le dice que no existe` */
const given = (reply: string) => {
  const what = low(replyName(reply))
  return /^(que|that) /.test(what) ? tr(`Se le dice ${what}`, `It is told ${what}`) : tr(`Recibe ${what}`, `Gets ${what}`)
}
const field = (r: Asked, names: RegExp) => bodyOf(r.body ?? '').fields?.find(([name]) => names.test(name))?.[1] ?? ''

const PAGES: [RegExp, string, string][] = [[/jenkins/, jenkins, adminHome], [/grafana/, grafana, adminHome], [/phpmyadmin|pma/, pmaLogin, pmaHome], [/wp-|wordpress/, wpLogin, wpHome],
  // las mismas de `lures::device`
  [/\/(owa|ecp\/|autodiscover|microsoft-server-activesync|exchange|mapi\/)/i, outlook, inbox], [/\/remote\/|\/sslvpn/i, fortinet, portal], [/cscoe|\/dana-|\/global-protect|\/vpn\/js|\/rdweb|\/citrix/i, cisco, portal], [/\/(boaform|gponform|goform|setup\.cgi|cgi-bin|portal\/redlion|webpages\/login|weblogin)/i, routerLogin, routerHome],
  [/./, adminLogin, adminHome]]
/** La página falsa de `honeypot/`, sin código y con el aviso de clave errada listo para salir. */
function pageOf(r: Asked, host: string) {
  const [, login, home] = PAGES.find(([name]) => name.test(r.url))!
  return (r.reply === 'inside' ? home : login)
    .replace(/<script[\s\S]*?<\/script>/g, '')
    .replace(/ (autofocus|onclick="[^"]*")/g, '')
    .replace(/<!--wrong ([\s\S]*?)-->/, '<div data-wrong hidden>$1</div>')
    .replaceAll('www.example.com', host)
}


/** Sin código y sin salir a la red: lo que mandó el atacante puede venir adentro. */
export const LOCKED = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">`

/** La visita, en bloques. Las claves seguidas van cada vez más rápido. */
function stepsOf(v: Full, host: string): Step[] {
  const all = v.requests.filter((r) => LOGINS.includes(r.reply) && r.method === 'POST').length
  let tries = 0
  let same = 0
  let before = ''
  let shown = ''
  const steps = v.requests.map((r): Step => {
    const taken = TAKEN.includes(r.reply)
    same = before === r.reply ? same + 1 : 0
    before = r.reply
    const pace = same > 1 && !taken && !r.command ? 0.45 : 1
    const login = LOGINS.includes(r.reply)
    const s: Step = { r, at: r.at, ms: 0, typing: 0, line: r.command || asked(r), shell: !!r.command, key: taken || r.reply === 'inside' || r.reply === 'session', label: '' }
    if (r.command) s.label = tr('Cree que corre comandos', 'It thinks it is running commands')
    else if (login && r.method === 'POST') {
      s.user = field(r, /^(log|user|username|pma_username|j_username|email)$/)
      s.pass = dots(field(r, /^(pwd|pass|password|pma_password|j_password|psd|credential)$/))
      s.label = tr(`Prueba claves: ${++tries} de ${all}`, `Trying passwords: ${tries} of ${all}`)
    } else if (login) s.label = tr(`Encuentra ${low(replyName(r.reply))}`, `Finds ${low(replyName(r.reply))}`)
    else if (r.reply === 'inside') s.label = tr('Cree que entró', 'It thinks it got in')
    else if (r.reply === 'session') s.label = tr('Resuelve la cuenta: parece una IA', 'Solves the sum: looks like an AI')
    else s.label = taken ? tr(`Se lleva ${low(replyName(r.reply))}`, `Takes ${low(replyName(r.reply))}`) : given(r.reply)

    if (login || r.reply === 'inside') s.page = { html: pageOf(r, host), ours: true }
    else if (!r.command && r.answer && HTML.test(r.answer)) s.page = { html: LOCKED + r.answer, ours: false }
    else s.text = r.answer?.trim() ?? ''
    s.first = !!s.page && s.page.html !== shown
    if (s.page) shown = s.page.html
    s.typing = Math.min(1500, 200 + s.line.length * 26) * pace
    s.ms = s.typing + (s.first ? 2600 : s.text ? 1300 + Math.min(LINES, s.text.split('\n').length) * 70 : 1200) * pace
    return s
  })
  const took = v.requests.findLast((r) => TAKEN.includes(r.reply))
  for (const u of v.used) {
    const minutes = Math.max(1, Math.round((u.at - (took?.at ?? v.last)) / 60_000))
    steps.push({ at: u.at, ms: 3600, typing: 0, key: true, line: u.ip, label: tr(`Usó la llave señuelo ${plural(minutes, 'minuto', 'minutos')} después, y Garita avisó`, `Used the decoy key ${plural(minutes, 'minute', 'minutes')} later, and Garita alerted you`) })
  }
  const fast = Math.min(1, LONGEST / steps.reduce((sum, s) => sum + s.ms, 0))
  return steps.map((s) => ({ ...s, ms: s.ms * fast, typing: s.typing * fast }))
}

const two = (n: number) => String(n).padStart(2, '0')
const clock = (ms: number) => {
  const s = Math.floor(ms / 1000)
  return [Math.floor(s / 3600), Math.floor(s / 60) % 60, s % 60].map(two).join(':')
}
const short = (ms: number) => `${Math.floor(ms / 60_000)}:${two(Math.floor(ms / 1000) % 60)}`
const SPEEDS = [1, 2, 4]

/** La visita, como la grabación de una terminal: cada petición se escribe abajo y queda apilada. Nada de lo que mandó se ejecuta. */
export function HoneypotReplay({ v, host, onClose }: { v: Full; host: string; onClose?: () => void }) {
  const steps = useMemo(() => stepsOf(v, host), [v, host])
  const starts = useMemo(() => steps.reduce<number[]>((list, s) => [...list, list.at(-1)! + s.ms], [0]), [steps])
  const total = starts.at(-1)!
  const still = useMemo(() => matchMedia('(prefers-reduced-motion: reduce)').matches, [])
  // sin movimiento, se ve ya completa
  const [at, setAt] = useState(still ? total : 0)
  const [playing, setPlaying] = useState(!still)
  const [speed, setSpeed] = useState(1)
  const [peek, setPeek] = useState<Peek | null>(null)
  const [away, setAway] = useState(false)
  const box = useRef<HTMLElement>(null)
  const pile = useRef<HTMLDivElement>(null)
  const top = useRef(0)

  const index = Math.max(0, Math.min(steps.length - 1, starts.findLastIndex((start) => start <= at)))
  const step = steps[index]
  const t = at - starts[index]!
  const ended = at >= total
  const typing = !!step && !ended && t < step.typing
  const held = peek !== null

  useEffect(() => {
    // mientras mira una página, la grabación espera
    if (!playing || held) return
    let last = performance.now()
    const id = setInterval(() => {
      const now = performance.now()
      // una pestaña dormida no se salta nada
      const by = Math.min(now - last, 200) * speed
      last = now
      setAt((a) => Math.min(total, a + by))
    }, 40)
    return () => clearInterval(id)
  }, [playing, held, speed, total])
  useEffect(() => {
    if (ended) setPlaying(false)
  }, [ended])
  // lo último siempre a la vista, salvo que haya subido a leer
  useLayoutEffect(() => {
    if (!away) pile.current!.scrollTop = pile.current!.scrollHeight
  }, [at, away])

  const seek = (to: number) => (setPeek(null), setAway(false), setAt(Math.max(0, Math.min(total, to))))
  // al saltar a un bloque, ya sale escrito
  const jump = (by: 1 | -1) => {
    const to = index + (by < 0 && typing ? -1 : by)
    seek(to < 0 ? 0 : to >= steps.length ? total : starts[to]! + steps[to]!.typing)
  }
  const toggle = () => {
    if (ended) seek(0)
    setPlaying(!playing)
  }
  const onKeyDown = (e: KeyboardEvent) => {
    const on = e.target as HTMLElement
    if (e.key === ' ' && on.tagName !== 'BUTTON') (e.preventDefault(), toggle())
    else if ((e.key === 'ArrowLeft' || e.key === 'ArrowRight') && on.tagName !== 'INPUT') (e.preventDefault(), jump(e.key === 'ArrowLeft' ? -1 : 1))
  }

  const waits = steps.reduce((sum, s) => sum + (s.r?.wait ?? 0), 0) || 1
  const waited = steps.slice(0, index).reduce((sum, s) => sum + (s.r?.wait ?? 0), 0) + (step?.r?.wait ?? 0) * Math.min(1, t / (step?.ms || 1))
  const done = steps.slice(0, typing ? index : index + 1)

  return (
    <section
      ref={box}
      tabIndex={-1}
      onKeyDown={onKeyDown}
      aria-label={tr('Reconstrucción de la visita', 'Replay of the visit')}
      className="night relative flex h-[min(calc(100dvh-48px),760px)] flex-col overflow-hidden rounded-[16px] bg-[#0f1016] bg-[radial-gradient(90%_70%_at_85%_0%,#27245a66,transparent),radial-gradient(70%_60%_at_0%_100%,#0f3d4a66,transparent)] text-white outline-none"
    >
      <header className="flex h-[52px] shrink-0 items-center gap-3 border-b border-white/[.08] px-5 text-[13.5px] max-sm:px-4">
        <Flag cc={v.place?.cc ?? ''} className="h-[14px] w-[20px] rounded-[3px]" />
        <h2 className="min-w-0 flex-1 truncate font-semibold">{v.ip || tr('IP oculta', 'Hidden IP')}</h2>
        <p className="shrink-0 text-white/50"><span className="font-semibold tabular-nums text-white">{clock((waited / waits) * v.wasted)}</span> {tr('perdidos', 'wasted')}</p>
        {onClose && <Tap label={tr('Cerrar', 'Close')} onClick={onClose}><path d="m7 7 10 10M17 7 7 17" /></Tap>}
      </header>

      <div className="relative min-h-0 flex-1">
        <div
          ref={pile}
          onWheel={() => setPeek(null)}
          onTouchMove={() => setPeek(null)}
          onScroll={({ currentTarget: el }) => {
            if (el.scrollHeight - el.scrollTop - el.clientHeight < 24) setAway(false)
            else if (el.scrollTop < top.current) setAway(true)
            top.current = el.scrollTop
          }}
          className="absolute inset-0 overflow-y-auto overflow-x-hidden overscroll-contain font-mono text-[13.5px] leading-[21px] [scrollbar-color:#ffffff33_transparent] [scrollbar-width:thin] max-sm:text-[12px] max-sm:leading-[18px]"
        >
          <ol className="flex min-h-full flex-col justify-end">
            {done.map((s, i) => <Block key={i} s={s} t={i === index && !ended ? t - s.typing : Infinity} now={i === index} onPeek={setPeek} />)}
          </ol>
        </div>
        {away && (
          <button type="button" onClick={() => setAway(false)} className="absolute bottom-3 left-1/2 -translate-x-1/2 animate-page rounded-full bg-[#2c2e3b] px-3.5 py-1.5 text-[13px] font-medium shadow-lg transition-colors hover:bg-[#3a3d4d]">
            {tr('Ir a lo último', 'Jump to latest')} ↓
          </button>
        )}
      </div>

      {/* donde escribe: al enviar, pasa a la pila */}
      <div className="min-h-[54px] shrink-0 border-t border-white/[.08] bg-white/[.03] px-5 py-4 font-mono text-[13.5px] leading-[21px] max-sm:px-4 max-sm:text-[12px]">
        {ended ? (
          <p className="text-white/40">{tr('Fin de la visita', 'End of the visit')}</p>
        ) : (
          <p className="line-clamp-3 break-all">
            <Prompt shell={step?.shell} />
            {typing && <Line s={step} upTo={Math.ceil((t / step.typing) * step.line.length)} />}
            <i aria-hidden className="ml-px inline-block h-[1.15em] w-[2px] animate-pulse bg-accent align-[-.22em]" />
          </p>
        )}
      </div>

      <div className="group relative z-10 flex h-4 shrink-0 items-center">
        <span aria-hidden className="h-[3px] w-full bg-white/15 transition-[height] group-hover:h-[5px] group-has-focus-visible:h-[8px]">
          <span className="block h-full bg-accent" style={{ width: `${(at / (total || 1)) * 100}%` }} />
        </span>
        {/* lo clave se ve antes de llegar */}
        {steps.map((s, i) => s.key && <i key={i} aria-hidden className="absolute h-[9px] w-[9px] -translate-x-1/2 rounded-full bg-bad shadow-[0_0_0_2px_#101116]" style={{ left: `max(6px, ${((starts[i]! + s.typing) / total) * 100}%)` }} />)}
        <input type="range" min={0} max={Math.ceil(total)} step={100} value={Math.floor(at)} onChange={(e) => seek(+e.target.value)} aria-label={tr('Momento', 'Moment')} aria-valuetext={step?.label} className="absolute inset-0 w-full cursor-pointer opacity-0" />
      </div>

      <footer className="flex h-[54px] shrink-0 items-center gap-1 px-3 pb-1.5 text-[13px]">
        <Tap label={tr('Petición anterior', 'Previous request')} onClick={() => jump(-1)}><path d="M18 6.500v11L9.500 12zM6.500 6.500v11" fill="currentColor" /></Tap>
        <Tap label={playing ? tr('Pausar', 'Pause') : tr('Seguir', 'Play')} onClick={toggle}>{playing ? <path d="M9 6.500v11M15 6.500v11" /> : <path d="M8.500 6v12l10-6z" fill="currentColor" />}</Tap>
        <Tap label={tr('Petición siguiente', 'Next request')} onClick={() => jump(1)}><path d="M6 6.500v11l8.500-5.500zM17.500 6.500v11" fill="currentColor" /></Tap>
        <span className="whitespace-nowrap pl-2 tabular-nums text-white/50"><span className="text-white">{short(at)}</span> / {short(total)}</span>
        <span className="ml-auto whitespace-nowrap pr-2 tabular-nums text-white/50">{plural(done.filter((s) => s.r).length, tr('petición', 'request'), tr('peticiones', 'requests'))}</span>
        <button type="button" aria-label={tr(`Velocidad: ${speed}×`, `Speed: ${speed}×`)} title={tr('Velocidad', 'Speed')} onClick={() => setSpeed(SPEEDS[(SPEEDS.indexOf(speed) + 1) % SPEEDS.length]!)} className="h-8 w-11 rounded-full bg-white/10 font-semibold tabular-nums transition-colors hover:bg-white/20">{speed}×</button>
      </footer>

      {peek && <Preview peek={peek} host={host} box={box.current!} onClose={() => setPeek(null)} />}
    </section>
  )
}

const Tap = (p: { label: string; onClick: () => void; children: ReactNode }) => (
  <button type="button" aria-label={p.label} title={p.label} onClick={p.onClick} className="grid h-9 w-9 shrink-0 place-items-center rounded-full transition-colors hover:bg-white/15">
    <svg viewBox="0 0 24 24" aria-hidden className="h-5 w-5 fill-none stroke-current stroke-[1.8]" strokeLinecap="round" strokeLinejoin="round">{p.children}</svg>
  </button>
)
const Prompt = ({ shell }: { shell?: boolean }) => <span aria-hidden className={`select-none pr-2 font-semibold ${shell ? 'text-good' : 'text-accent'}`}>{shell ? '$' : '❯'}</span>

/** Lo que escribió: el método aparte, para leer la ruta de una. */
function Line({ s, upTo = Infinity }: { s: Step; upTo?: number }) {
  const line = s.line.slice(0, upTo)
  const cut = s.shell || !s.r ? 0 : s.r.method.length
  return <><span className="text-[#c4a7ff]">{line.slice(0, cut)}</span>{line.slice(cut)}</>
}

/** Una petición con su respuesta. `t`: cuánto hace que la mandó, para que la respuesta vaya saliendo. */
const Block = memo(function Block({ s, t, now, onPeek }: { s: Step; t: number; now: boolean; onPeek: (p: Peek | null) => void }) {
  const lines = s.text ? s.text.split('\n') : []
  const body = s.user === undefined && !s.shell ? s.r?.body?.slice(0, 300) : ''
  return (
    <li className={`relative shrink-0 border-t border-white/[.07] px-5 py-3.5 first:border-t-0 max-sm:px-4 ${s.key ? 'bg-bad/[.08]' : ''} ${now ? 'animate-page' : ''}`}>
      {s.key && <i aria-hidden className="absolute inset-y-0 left-0 w-[3px] bg-bad" />}
      <p className="flex gap-3 font-sans text-[12px] leading-[18px] text-white/40">
        <span className="shrink-0 tabular-nums">{new Date(s.at).toTimeString().slice(0, 8)}{!!s.r?.wait && <> · {tr(`esperó ${lasted(s.r.wait)}`, `waited ${lasted(s.r.wait)}`)}</>}</span>
        <span className={`min-w-0 flex-1 truncate text-right ${s.key ? 'font-medium text-bad' : ''}`}>{s.label}</span>
      </p>
      <p className="break-all pt-0.5 font-semibold"><Prompt shell={s.shell} /><Line s={s} /></p>
      {body && <p className="break-all text-white/55">{body}</p>}
      {s.user !== undefined && (
        <p className="flex flex-wrap gap-x-5 text-white/55">
          <span className="break-all">{tr('usuario', 'user')} <span className="text-white">{s.user || '—'}</span></span>
          <span>{tr('clave', 'password')} <span className="text-white">{s.pass || '—'}</span></span>
        </p>
      )}
      {lines.length > 0 && (
        <div className="pt-1 text-white/65">
          {lines.slice(0, Math.min(LINES, 1 + Math.floor(Math.max(0, t) / 50))).map((line, i) => <Output key={i} line={line} hot={s.key} />)}
          {lines.length > LINES && t > LINES * 50 && <p className="text-white/35">{tr(`… ${plural(lines.length - LINES, 'línea', 'líneas')} más`, `… ${plural(lines.length - LINES, 'more line', 'more lines')}`)}</p>}
        </div>
      )}
      {s.shell && !lines.length && <p className="pt-1 text-white/35">{tr('Sin salida', 'No output')}</p>}
      {s.page && <See s={s} onPeek={onPeek} />}
    </li>
  )
})

/** Una línea de respuesta: el nombre del dato en azul y, si es una llave señuelo, en rojo. */
export function Output({ line, hot }: { line: string; hot: boolean }) {
  const [, name, rest] = /^(\s*(?:"[^"]+"\s*:|[\w.-]+\s*=))(.*)$/.exec(line) ?? []
  return <p className="min-h-[1em] truncate whitespace-pre">{name === undefined ? line : <><span className="text-[#8ab4ff]">{name}</span><span className={hot && SECRET.test(name) ? 'text-bad' : 'text-white/85'}>{rest}</span></>}</p>
}

/** La página que vio: en chico la primera vez; al pasar el cursor (o tocarla), en grande. */
function See({ s, onPeek }: { s: Step; onPeek: (p: Peek | null) => void }) {
  const open = (el: HTMLElement) => {
    const r = el.getBoundingClientRect()
    onPeek({ s, x: r.right, y: r.top + r.height / 2 })
  }
  const mouse = (e: PointerEvent) => e.pointerType === 'mouse'
  return (
    <button
      type="button"
      onPointerEnter={(e) => mouse(e) && open(e.currentTarget)}
      onPointerLeave={(e) => mouse(e) && onPeek(null)}
      onClick={(e) => open(e.currentTarget)}
      onBlur={() => onPeek(null)}
      className="mt-2.5 block w-fit overflow-hidden rounded-[10px] border border-white/15 bg-white/[.06] text-left font-sans transition-colors hover:border-accent"
    >
      {s.first && <span className="relative block h-[168px] w-[270px] overflow-hidden bg-white max-sm:h-[140px] max-sm:w-[224px]"><Site page={s.page!} name={replyName(s.r!.reply)} user={s.user} pass={s.pass} inner={900} /></span>}
      <span className="flex items-center gap-2 px-3 py-1.5 text-[12.5px] leading-5 text-white/80">
        <svg viewBox="0 0 20 20" aria-hidden className="h-4 w-4 fill-none stroke-current stroke-[1.5]" strokeLinejoin="round"><path d="M2 10s3-5.500 8-5.500S18 10 18 10s-3 5.500-8 5.500S2 10 2 10z" /><circle cx="10" cy="10" r="2.300" /></svg>
        {tr('Ver la página', 'See the page')}
      </span>
    </button>
  )
}

/** La página en grande, al lado de donde se señaló y siempre dentro de la terminal. */
function Preview({ peek: { s, x, y }, host, box, onClose }: { peek: Peek; host: string; box: HTMLElement; onClose: () => void }) {
  const r = box.getBoundingClientRect()
  const room = r.right - x - 32
  const beside = room >= 420
  const w = Math.min(760, beside ? room : r.width - 32)
  const h = Math.min(beside ? w * 0.66 : w * 1.05, r.height - 130)
  const up = Math.max(60, Math.min(r.height - h - 70, y - r.top - h / 2))
  return (
    <div onClick={onClose} className="absolute z-20 flex animate-page flex-col overflow-hidden rounded-[14px] border border-white/20 bg-[#1b1c25] shadow-[0_24px_70px_#000c] [@media(hover:hover)]:pointer-events-none" style={{ width: w, height: h, top: up, left: beside ? x - r.left + 16 : 16 }}>
      <p className="shrink-0 truncate px-4 py-2 text-center text-[12.5px] leading-5 text-white/60">{host}{queryOf(s.r!.url).path}</p>
      <div className="relative min-h-0 flex-1 bg-white"><Site page={s.page!} name={replyName(s.r!.reply)} user={s.user} pass={s.pass} inner={w < 420 ? 500 : 1100} /></div>
    </div>
  )
}

/**
 * El panel prohíbe estilos escritos en la página (CSP), y un `srcDoc` hereda esa regla: se sacan de aquí y `dress` los pone
 * desde el código, que sí se permite. Se va además todo lo que correría o saldría a la red.
 */
function undress(html: string) {
  const doc = new DOMParser().parseFromString(html, 'text/html')
  const css = [...doc.querySelectorAll('style')].map((el) => (el.remove(), el.textContent ?? ''))
  for (const el of doc.querySelectorAll('script,link,base,iframe,object,embed,meta[http-equiv=refresh i]')) el.remove()
  for (const el of doc.querySelectorAll('*')) {
    for (const { name, value } of [...el.attributes]) if (/^(on|autofocus|srcset|background|poster|ping)/i.test(name) || (/^(src|data|action|formaction)$/i.test(name) && !/^data:image\//i.test(value))) el.removeAttribute(name)
    const own = el.getAttribute('style')
    if (own === null) continue
    el.removeAttribute('style')
    el.setAttribute('data-style', own)
  }
  return { html: `<!doctype html>${doc.documentElement.outerHTML}`, css }
}
function dress(doc: Document, css: string[]) {
  const { CSSStyleSheet: Sheet } = doc.defaultView as Window & typeof globalThis
  doc.adoptedStyleSheets = css.map((text) => {
    const sheet = new Sheet()
    sheet.replaceSync(text)
    return sheet
  })
  for (const el of doc.querySelectorAll<HTMLElement>('[data-style]')) el.style.cssText = el.dataset.style!
}

/** La página a escala, solo mientras está a la vista. Lo que escribió el atacante entra como valor de un campo: nunca como HTML. */
export function Site({ page, name, inner, user, pass }: { page: Page; name: string; inner: number; user?: string; pass?: string }) {
  const box = useRef<HTMLSpanElement>(null)
  const [size, setSize] = useState({ w: 0, h: 0 })
  const [near, setNear] = useState(false)
  useEffect(() => {
    const el = box.current!
    setSize({ w: el.clientWidth, h: el.clientHeight })
    const watch = new IntersectionObserver(([e]) => setNear(!!e?.isIntersecting))
    watch.observe(el)
    return () => watch.disconnect()
  }, [])
  const { html, css } = useMemo(() => undress(page.html), [page.html])
  const [ready, setReady] = useState(false)
  const fill = (doc: Document | null) => {
    const word = doc?.querySelector<HTMLInputElement>('input[type=password]')
    const who = doc?.querySelector<HTMLInputElement>('form input[type=text],form input:not([type])')
    if (!doc || !word || !who) return
    // la clave se ve: es lo que interesa
    word.type = 'text'
    who.value = user ?? ''
    word.value = pass ?? ''
    const wrong = doc.querySelector<HTMLElement>('[data-wrong]')
    if (wrong) wrong.hidden = user === undefined
    // que el formulario quede a la vista
    const view = doc.scrollingElement!
    view.scrollTop = Math.max(0, word.form!.getBoundingClientRect().bottom + view.scrollTop + 20 - view.clientHeight)
  }
  const scale = size.w / inner
  return (
    <span ref={box} className="absolute inset-0 block overflow-hidden">
      {near && size.w > 0 && <iframe title={name} aria-hidden tabIndex={-1} sandbox="allow-same-origin" srcDoc={html} onLoad={(e) => {
          const doc = e.currentTarget.contentDocument
          if (doc) dress(doc, css)
          if (page.ours) fill(doc)
          setReady(true)
        }} className="pointer-events-none origin-top-left border-0 bg-white" style={{ width: inner, height: size.h / scale, transform: `scale(${scale})`, visibility: ready ? 'visible' : 'hidden' }} />}
    </span>
  )
}
