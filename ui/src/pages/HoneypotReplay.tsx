import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import adminLogin from '../../../honeypot/admin/login.html?raw'
import adminHome from '../../../honeypot/admin/dashboard.html?raw'
import grafana from '../../../honeypot/grafana/login.html?raw'
import jenkins from '../../../honeypot/jenkins/login.html?raw'
import pmaHome from '../../../honeypot/phpmyadmin/home.html?raw'
import pmaLogin from '../../../honeypot/phpmyadmin/login.html?raw'
import wpHome from '../../../honeypot/wordpress/dashboard.html?raw'
import wpLogin from '../../../honeypot/wordpress/login.html?raw'
import { plural } from '../format'
import { bodyOf, queryOf, replyName, type Asked, type Visit } from '../honeypot'
import { Flag, useLight } from '../kit'
import { lensed } from '../landing/glass'
import dusk from '../landing/sky-dusk.webp'
import night from '../landing/sky-night.webp'
import { tr } from '../lang'

export type Full = Visit & { requests: Asked[] }

/** Un momento de la visita: lo que se ve en la pantalla mientras dura. */
type Step = { kind: 'page' | 'login' | 'command' | 'text' | 'used'; r?: Asked; label: string; at: number; ms: number; /** Cuánto de eso se va en escribir */ typing: number; key: boolean; user?: string; pass?: string; failed?: boolean; text?: string }

const LOGINS = ['wordpress', 'phpmyadmin', 'admin']
/** Lo que lleva una llave señuelo */
const TAKEN = ['env', 'aws', 'google', 'npmrc', 'compose', 'config', 'settings', 'ssh']
const SECRET = /key|secret|passw|token/i

/** Las claves se guardan tapadas (`ad…(8)`, `hint` en `src/honeypot.rs`): se escriben con puntos. */
const dots = (text: string) => text.replace(/^(.{0,2})…\((\d+)\)$/, (_, start: string, size: string) => start + '•'.repeat(Math.min(24, Math.max(0, +size - start.length))))
/** Una página entera no se lee como texto */
const readable = (r: Asked) => (r.answer && !/^\s*<(!doctype|html)/i.test(r.answer) ? r.answer : '')
const asked = (r: Asked) => {
  const { path, query } = queryOf(r.url)
  return `${r.method} ${path}${query.length ? `?${query.map(([k, x]) => `${k}=${x}`).join('&')}` : ''}`
}
/** Con cientos de solicitudes, todo va más rápido: nadie ve un video de diez minutos */
const LONGEST = 90_000

const low = (text: string) => text[0]!.toLowerCase() + text.slice(1)
/** `Recibe filas…` o `Se le dice que no existe` */
const given = (reply: string) => {
  const what = low(replyName(reply))
  return /^(que|that) /.test(what) ? tr(`Se le dice ${what}`, `It is told ${what}`) : tr(`Recibe ${what}`, `Gets ${what}`)
}
const field = (r: Asked, names: RegExp) => bodyOf(r.body ?? '').fields?.find(([name]) => names.test(name))?.[1] ?? ''

/** Lo que pidió, en momentos. Las claves seguidas van cada vez más rápido. */
function stepsOf(v: Full): Step[] {
  let tries = 0
  const all = v.requests.filter((r) => LOGINS.includes(r.reply) && r.method === 'POST').length
  let same = 0
  let before = ''
  const steps = v.requests.map((r): Step => {
    const base = { r, at: r.at, key: false, typing: 0 }
    if (r.command) return { ...base, kind: 'command', text: r.command, label: tr('Cree que corre comandos', 'It thinks it is running commands'), typing: Math.min(3000, r.command.length * 36), ms: Math.min(3000, r.command.length * 36) + 1900 }
    if (LOGINS.includes(r.reply) && r.method === 'POST') {
      const [user, pass] = [field(r, /^(log|user|username|pma_username|j_username|email)$/), dots(field(r, /^(pwd|pass|password|pma_password|j_password)$/))]
      tries++
      const pace = tries > 2 ? 0.45 : 1
      return { ...base, kind: 'login', user, pass, failed: tries > 1, label: tr(`Prueba claves: ${tries} de ${all}`, `Trying passwords: ${tries} of ${all}`), ms: ((user.length + pass.length) * 55 + 1100) * pace }
    }
    if (LOGINS.includes(r.reply)) return { ...base, kind: 'page', label: tr(`Encuentra ${low(replyName(r.reply))}`, `Finds ${low(replyName(r.reply))}`), ms: 1800 }
    if (r.reply === 'inside') return { ...base, kind: 'page', key: true, label: tr('Cree que entró', 'It thinks it got in'), ms: 3000 }
    if (r.reply === 'session') return { ...base, kind: 'text', key: true, text: r.answer ?? '', label: tr('Resuelve la cuenta: parece una IA', 'Solves the sum: looks like an AI'), ms: 3400 }
    const taken = TAKEN.includes(r.reply)
    same = before === r.reply ? same + 1 : 0
    before = r.reply
    const pace = same > 1 && !taken ? 0.5 : 1
    const typing = Math.min(1600, asked(r).length * 24) * pace
    return { ...base, kind: 'text', key: taken, typing, text: readable(r), label: taken ? tr(`Se lleva ${low(replyName(r.reply))}`, `Takes ${low(replyName(r.reply))}`) : given(r.reply), ms: typing + 2600 * pace }
  })
  for (const u of v.used) steps.push({ kind: 'used', typing: 0, at: u.at, key: true, label: tr('Alguien usa la llave, y Garita avisa', 'Someone uses the key, and Garita alerts you'), text: u.ip, ms: 4200 })
  const fast = Math.min(1, LONGEST / steps.reduce((sum, s) => sum + s.ms, 0))
  return steps.map((s) => ({ ...s, ms: s.ms * fast, typing: s.typing * fast }))
}

/** Los más interesantes primero. */
const rank = (v: Full) => v.used.length * 8 + (v.ai?.right ? 6 : 0) + (v.commands.length ? 4 : 0) + (v.keys ? 2 : 0) + (v.logins.length ? 1 : 0)
const clock = (ms: number) => {
  const s = Math.floor(ms / 1000)
  return [Math.floor(s / 3600), Math.floor(s / 60) % 60, s % 60].map((n) => String(n).padStart(2, '0')).join(':')
}

/** Lo que hizo cada atacante, vuelto a pasar con lo que quedó guardado. Nada de lo que mandó se ejecuta: solo se escribe. */
export function HoneypotReplay({ visits, host, sample = false, onClose }: { visits: Full[]; host: string; /** Son de mentira: se dice */ sample?: boolean; /** Sola en la pantalla: lleva con qué cerrarla */ onClose?: () => void }) {
  const list = useMemo(() => visits.filter((v) => v.requests.length).sort((a, b) => rank(b) - rank(a)), [visits])
  const light = useLight()
  const [who, setWho] = useState(0)
  const [spot, setSpot] = useState({ step: 0, t: 0 })
  const [playing, setPlaying] = useState(() => !matchMedia('(prefers-reduced-motion: reduce)').matches)
  const [seen, setSeen] = useState(true)
  const box = useRef<HTMLElement>(null)
  const v = list[who % list.length]!
  const steps = useMemo(() => stepsOf(v), [v])
  const step = steps[Math.min(spot.step, steps.length - 1)]!
  // en pausa se ve el momento completo, no a medio escribir
  const t = playing ? spot.t : step.ms
  const alone = list.length === 1
  const ended = alone && spot.step === steps.length - 1 && spot.t >= step.ms
  const go = (to: number) => (setWho((to + list.length) % list.length), setSpot({ step: 0, t: 0 }))

  useEffect(() => {
    const watch = new IntersectionObserver(([e]) => setSeen(e?.isIntersecting ?? true))
    watch.observe(box.current!)
    return () => watch.disconnect()
  }, [])
  useEffect(() => {
    if (!playing || !seen) return
    let last = performance.now()
    const id = setInterval(() => {
      const now = performance.now()
      // una pestaña dormida no se salta nada
      const by = Math.min(now - last, 200)
      last = now
      setSpot((s) => ({ ...s, t: s.t + by }))
    }, 40)
    return () => clearInterval(id)
  }, [playing, seen])
  useEffect(() => {
    if (spot.t < step.ms) return
    if (spot.step + 1 < steps.length) setSpot({ step: spot.step + 1, t: 0 })
    else if (alone) setPlaying(false)
    else go(who + 1)
  }, [spot])

  const waits = steps.reduce((sum, s) => sum + (s.r?.wait ?? 0), 0) || 1
  const waited = steps.slice(0, spot.step).reduce((sum, s) => sum + (s.r?.wait ?? 0), 0) + (step.r?.wait ?? 0) * Math.min(1, t / step.ms)
  const starts = steps.map((_, i) => steps.slice(0, i).reduce((sum, s) => sum + s.ms, 0))
  const total = starts.at(-1)! + steps.at(-1)!.ms
  const at = starts[Math.min(spot.step, steps.length - 1)]! + Math.min(spot.t, step.ms)
  const seek = (to: number) => {
    const i = Math.max(0, starts.findLastIndex((start) => start <= to))
    setSpot({ step: i, t: to - starts[i]! })
  }

  return (
    <section
      ref={box}
      aria-label={tr('Reconstrucción de la visita', 'Replay of the visit')}
      className={`night relative isolate flex flex-col overflow-hidden rounded-[28px] bg-cover bg-bottom px-10 pb-5 pt-6 text-white max-sm:px-4 max-sm:pb-3 max-sm:pt-4 ${onClose ? 'h-[min(calc(100dvh-48px),700px)] max-sm:h-[min(calc(100dvh-48px),560px)]' : 'h-[min(calc(100dvh-200px),660px)] min-h-[480px] max-sm:h-[520px]'}`}
      style={{ backgroundImage: `linear-gradient(rgb(12 16 46 / .28), transparent 30%, transparent 62%, rgb(12 16 46 / .6)), url(${light ? dusk : night})` }}
    >
      <header className="flex h-11 shrink-0 items-center gap-3">
        <Flag cc={v.place?.cc ?? ''} className="h-[18px] w-[25px] rounded-[4px]" />
        <div className="min-w-0 flex-1">
          <h2 className="truncate text-[15px] font-semibold leading-5">{v.ip || tr('IP oculta', 'Hidden IP')}</h2>
          <p className="truncate text-[12.5px] leading-[17px] text-white/75">{sample ? tr('Ejemplo', 'Example') : tr('Reconstrucción', 'Replay')}</p>
        </div>
        <p className="text-right">
          <span className="block text-[17px] font-semibold leading-5 tabular-nums">{clock((waited / waits) * v.wasted)}</span>
          <span className="block text-[12.5px] leading-[17px] text-white/75">{tr('perdidos', 'wasted')}</span>
        </p>
        {onClose && (
          <button ref={lensed} type="button" aria-label={tr('Cerrar', 'Close')} onClick={onClose} className="glass relative ml-3 grid h-9 w-9 shrink-0 place-items-center rounded-full">
            <svg viewBox="0 0 12 12" aria-hidden className="h-3 w-3 stroke-current stroke-[1.6]" strokeLinecap="round"><path d="m2 2 8 8M10 2l-8 8" /></svg>
          </button>
        )}
      </header>

      <div className="mx-auto flex min-h-0 w-full max-w-[880px] flex-1 flex-col pt-5 max-sm:pt-3">
        <Screen v={v} steps={steps} index={Math.min(spot.step, steps.length - 1)} t={t} host={host} />
      </div>

      <p key={step.label.replace(/\d+/g, '')} className="flex h-[72px] shrink-0 animate-page items-center justify-center gap-2.5 text-center text-[19px] font-semibold leading-6 tracking-[-0.01em] [text-shadow:0_1px_8px_rgb(10_14_40/.5)] max-sm:text-[15.5px] max-sm:leading-5">
        {step.key && <i aria-hidden className="h-2 w-2 shrink-0 rounded-full bg-bad" />}
        <span className="line-clamp-2">{step.label}</span>
      </p>

      <div className="mx-auto flex w-full max-w-[880px] shrink-0 items-center gap-2">
        <Tap label={playing ? tr('Pausar', 'Pause') : tr('Seguir', 'Play')} onClick={() => (ended && setSpot({ step: 0, t: 0 }), setPlaying(!playing))}>
          {playing ? <path d="M9 6.500v11M15 6.500v11" /> : <path d="M8.500 6v12l10-6z" fill="currentColor" />}
        </Tap>
        <div className="relative flex h-9 min-w-0 flex-1 items-center rounded-full has-focus-visible:outline-2 has-focus-visible:outline-white">
          <span aria-hidden className="h-[3px] w-full overflow-hidden rounded-full bg-white/30">
            <span className="block h-full rounded-full bg-white" style={{ width: `${(at / total) * 100}%` }} />
          </span>
          {/* lo clave se ve antes de llegar */}
          {steps.map((s, i) => s.key && <i key={i} aria-hidden className="absolute h-[7px] w-[7px] -translate-x-1/2 rounded-full bg-bad" style={{ left: `${(starts[i]! / total) * 100}%` }} />)}
          <input type="range" min={0} max={Math.floor(total)} step={100} value={Math.floor(at)} onChange={(e) => seek(+e.target.value)} aria-label={tr('Momento', 'Moment')} aria-valuetext={step.label} className="absolute inset-0 w-full cursor-pointer opacity-0" />
        </div>
        {!alone && (
          <>
            <Tap label={tr('Atacante anterior', 'Previous attacker')} onClick={() => go(who - 1)}><path d="m14.500 7-5 5 5 5" /></Tap>
            <Tap label={tr('Atacante siguiente', 'Next attacker')} onClick={() => go(who + 1)}><path d="m9.500 7 5 5-5 5" /></Tap>
          </>
        )}
      </div>
    </section>
  )
}

const Tap = (p: { label: string; onClick: () => void; children: ReactNode }) => (
  <button type="button" aria-label={p.label} title={p.label} onClick={p.onClick} className="grid h-9 w-9 shrink-0 place-items-center rounded-full transition-colors hover:bg-white/15">
    <svg viewBox="0 0 24 24" aria-hidden className="h-5 w-5 fill-none stroke-current stroke-2" strokeLinecap="round" strokeLinejoin="round">{p.children}</svg>
  </button>
)

/** La ventana: un navegador o una terminal, según lo que hacía. */
function Screen({ v, steps, index, t, host }: { v: Full; steps: Step[]; index: number; t: number; host: string }) {
  const s = steps[index]!
  const site = s.kind === 'page' || s.kind === 'login'
  return (
    <div className="relative flex min-h-0 flex-1 flex-col overflow-hidden rounded-[16px] bg-[#14151b] shadow-[0_0_0_.5px_rgb(255_255_255/.14),0_30px_70px_-20px_rgb(6_9_30/.7)]">
      <div className="relative flex h-9 shrink-0 items-center gap-[7px] px-3.5">
        {[0, 1, 2].map((i) => <i key={i} aria-hidden className="h-[10px] w-[10px] shrink-0 rounded-full bg-white/20" />)}
        <span className="absolute inset-x-20 truncate text-center text-[12.5px] text-white/60">{s.kind === 'command' ? tr('Consola falsa', 'Fake console') : s.r ? `${host}${s.r.url.split('?')[0]}` : 'Garita'}</span>
      </div>
      <div className={`relative min-h-0 flex-1 ${site ? 'bg-white' : ''}`}>
        {s.kind === 'command' ? <Terminal v={v} steps={steps} index={index} t={t} /> : s.kind === 'text' ? <Text s={s} t={t} /> : s.kind === 'used' ? <Used v={v} s={s} /> : <Site s={s} t={t} host={host} />}
      </div>
    </div>
  )
}

const PAGES: [RegExp, string, string][] = [[/jenkins/, jenkins, adminHome], [/grafana/, grafana, adminHome], [/phpmyadmin|pma/, pmaLogin, pmaHome], [/wp-|wordpress/, wpLogin, wpHome], [/./, adminLogin, adminHome]]
/** La página falsa de `honeypot/`, sin código y con el aviso de clave errada listo para salir. */
function pageOf(r: Asked, host: string) {
  const [, login, home] = PAGES.find(([name]) => name.test(r.url))!
  return (r.reply === 'inside' ? home : login)
    .replace(/<script[\s\S]*?<\/script>/g, '')
    .replace(/ (autofocus|onclick="[^"]*")/g, '')
    .replace(/<!--wrong ([\s\S]*?)-->/, '<div data-wrong hidden>$1</div>')
    .replaceAll('www.example.com', host)
}

/** Nuestra propia página, a escala. Lo que escribió el atacante entra como valor de un campo: nunca como HTML. */
function Site({ s, t, host }: { s: Step; t: number; host: string }) {
  const html = useMemo(() => pageOf(s.r!, host), [s.r!.reply === 'inside', PAGES.findIndex(([name]) => name.test(s.r!.url)), host])
  const frame = useRef<HTMLIFrameElement>(null)
  const box = useRef<HTMLDivElement>(null)
  const [size, setSize] = useState({ w: 0, h: 0 })
  const [ready, setReady] = useState(0)
  useEffect(() => {
    const watch = new ResizeObserver(([e]) => setSize({ w: e!.contentRect.width, h: e!.contentRect.height }))
    watch.observe(box.current!)
    return () => watch.disconnect()
  }, [])
  useEffect(() => {
    const doc = frame.current?.contentDocument
    if (!doc) return
    const pass = doc.querySelector<HTMLInputElement>('input[type=password],input[data-pass]')
    const user = doc.querySelector<HTMLInputElement>('form input[type=text],form input:not([type])')
    const wrong = doc.querySelector<HTMLElement>('[data-wrong]')
    if (!pass || !user) return
    // la clave se ve: es lo que interesa
    pass.dataset.pass = ''
    pass.type = 'text'
    const [name, word] = [s.user ?? '', s.pass ?? '']
    const typed = Math.floor((t / (s.ms * 0.72)) * (name.length + word.length))
    user.value = name.slice(0, typed)
    pass.value = word.slice(0, Math.max(0, typed - name.length))
    if (wrong) wrong.hidden = !(s.failed || (s.kind === 'login' && t > s.ms * 0.85))
    // que el formulario quede a la vista
    const page = doc.scrollingElement!
    page.scrollTop = Math.max(0, pass.form!.getBoundingClientRect().bottom + page.scrollTop + 20 - page.clientHeight)
  }, [t, s, ready])
  const inner = size.w < 560 ? 500 : 1180
  const scale = size.w / inner
  return (
    <div ref={box} className="absolute inset-0 overflow-hidden">
      {size.w > 0 && <iframe ref={frame} title={replyName(s.r!.reply)} aria-hidden tabIndex={-1} sandbox="allow-same-origin" srcDoc={html} onLoad={() => setReady(ready + 1)} className="pointer-events-none origin-top-left border-0" style={{ width: inner, height: size.h / scale, transform: `scale(${scale})` }} />}
    </div>
  )
}

/** Los comandos seguidos, como los fue escribiendo. */
function Terminal({ v, steps, index, t }: { v: Full; steps: Step[]; index: number; t: number }) {
  const end = useRef<HTMLDivElement>(null)
  const ran = steps.slice(0, index + 1).filter((s) => s.kind === 'command')
  const { typing } = steps[index]!
  useEffect(() => {
    const el = end.current!
    el.scrollTop = el.scrollHeight
  }, [index, t > typing, v])
  return (
    <div ref={end} className="night absolute inset-0 overflow-hidden px-7 py-5 font-mono text-[15px] leading-[24px] text-white/90 max-sm:px-4 max-sm:text-[12px] max-sm:leading-[18px]">
      {ran.map((s, i) => {
        const now = i === ran.length - 1
        const done = !now || t > typing * 1.1
        return (
          <div key={i} className="pb-3">
            <p className="break-all"><span className="select-none text-good">$ </span>{now ? s.text!.slice(0, Math.ceil((t / typing) * s.text!.length)) : s.text}{now && <Caret />}</p>
            {done && s.r!.answer && <pre className="whitespace-pre-wrap break-all text-white/60">{s.r!.answer.trim().split('\n').slice(0, 9).join('\n')}</pre>}
          </div>
        )
      })}
    </div>
  )
}
const Caret = () => <i aria-hidden className="ml-px inline-block h-[1.1em] w-[.55em] animate-pulse bg-white/80 align-[-.2em]" />

/** Lo que pidió y lo que se le contestó. En un archivo falso, las llaves quedan marcadas. */
function Text({ s, t }: { s: Step; t: number }) {
  const line = asked(s.r!)
  const body = s.r!.body?.slice(0, 300)
  const lines = (s.text ?? '').trim().split('\n').slice(0, 24)
  const after = t - s.typing
  return (
    <div className="night absolute inset-0 overflow-hidden px-7 py-5 font-mono text-[15px] leading-[25px] text-white/75 max-sm:px-4 max-sm:text-[11.5px] max-sm:leading-[19px]">
      <p className="break-all pb-3 text-white">{s.typing ? line.slice(0, Math.ceil((t / s.typing) * line.length)) : line}{after < 0 && <Caret />}{after > 0 && body && <span className="block text-white/60">{body}</span>}</p>
      {after > 0 && s.text && lines.slice(0, 1 + Math.floor(after / 60)).map((line, i) => (
        <p key={i} className="min-h-[1em] truncate">
          {SECRET.test(line) && s.key ? <span className="text-bad">{line}</span> : line}
        </p>
      ))}
    </div>
  )
}

/** Lo mejor que puede pasar: usaron la llave, y se supo. */
function Used({ v, s }: { v: Full; s: Step }) {
  const took = v.requests.findLast((r) => TAKEN.includes(r.reply))
  const minutes = Math.max(1, Math.round((s.at - (took?.at ?? v.last)) / 60_000))
  return (
    <div className="absolute inset-0 grid place-items-center px-6 text-center">
      <div className="animate-page">
        <svg viewBox="0 0 64 64" aria-hidden className="mx-auto h-16 w-16 fill-none stroke-bad stroke-[3]" strokeLinecap="round" strokeLinejoin="round"><circle cx="22" cy="32" r="12" /><path d="M34 32h22M48 32v9M56 32v7" /></svg>
        <p className="pt-3 text-[24px] font-semibold tracking-[-0.02em] max-sm:text-[20px]">{s.text}</p>
        <p className="pt-1 text-[15px] text-white/65">{tr(`${plural(minutes, 'minuto', 'minutos')} después de llevársela`, `${plural(minutes, 'minute', 'minutes')} after taking it`)}</p>
      </div>
    </div>
  )
}
