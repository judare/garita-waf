import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import adminLogin from '../../../honeypot/admin/login.html?raw'
import adminHome from '../../../honeypot/admin/dashboard.html?raw'
import grafana from '../../../honeypot/grafana/login.html?raw'
import jenkins from '../../../honeypot/jenkins/login.html?raw'
import pmaHome from '../../../honeypot/phpmyadmin/home.html?raw'
import pmaLogin from '../../../honeypot/phpmyadmin/login.html?raw'
import wpHome from '../../../honeypot/wordpress/dashboard.html?raw'
import wpLogin from '../../../honeypot/wordpress/login.html?raw'
import { country, plural } from '../format'
import { bodyOf, goalName, goalsOf, queryOf, replyName, type Asked, type Visit } from '../honeypot'
import { Flag, useLight } from '../kit'
import { lensed } from '../landing/glass'
import dusk from '../landing/sky-dusk.webp'
import night from '../landing/sky-night.webp'
import { tr } from '../lang'

export type Full = Visit & { requests: Asked[] }

/** Un momento de la visita: lo que se ve en la pantalla mientras dura. */
type Step = { kind: 'page' | 'login' | 'command' | 'text' | 'used'; r?: Asked; label: string; at: number; ms: number; /** Cuánto de eso se va en escribir */ typing: number; key: boolean; user?: string; pass?: string; failed?: boolean; text?: string; /** Lo que escribió, tal cual */ mono?: boolean }

const GLASS = 'night glass text-ink [--tint:.5] [--ink-2:rgb(255_255_255/.85)]! [--ink-3:rgb(255_255_255/.78)]! [--ink-4:rgb(255_255_255/.66)]! [text-shadow:0_1px_2px_rgb(10_16_50/.35)]'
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

const field = (r: Asked, names: RegExp) => bodyOf(r.body ?? '').fields?.find(([name]) => names.test(name))?.[1] ?? ''

/** Lo que pidió, en momentos. Las claves seguidas van cada vez más rápido. */
function stepsOf(v: Full): Step[] {
  let tries = 0
  let same = 0
  let before = ''
  const steps = v.requests.map((r): Step => {
    const base = { r, at: r.at, key: false, typing: 0 }
    if (r.command) return { ...base, kind: 'command', mono: true, label: r.command, typing: Math.min(3000, r.command.length * 36), ms: Math.min(3000, r.command.length * 36) + 1900 }
    if (LOGINS.includes(r.reply) && r.method === 'POST') {
      const [user, pass] = [field(r, /^(log|user|username|pma_username|j_username|email)$/), dots(field(r, /^(pwd|pass|password|pma_password|j_password)$/))]
      tries++
      const pace = tries > 2 ? 0.45 : 1
      return { ...base, kind: 'login', user, pass, failed: tries > 1, label: tr(`Probó ${user} / ${pass}`, `Tried ${user} / ${pass}`), ms: ((user.length + pass.length) * 55 + 1100) * pace }
    }
    if (LOGINS.includes(r.reply)) return { ...base, kind: 'page', label: replyName(r.reply), ms: 1500 }
    if (r.reply === 'inside') return { ...base, kind: 'page', key: true, label: tr('Creyó que entró', 'Thought it got in'), ms: 3000 }
    if (r.reply === 'session') return { ...base, kind: 'text', key: true, text: r.answer ?? '', label: tr('Resolvió la cuenta: parece una IA', 'Solved the sum: looks like an AI'), ms: 3400 }
    const taken = TAKEN.includes(r.reply)
    same = before === r.reply ? same + 1 : 0
    before = r.reply
    const pace = same > 1 && !taken ? 0.5 : 1
    const typing = Math.min(1600, asked(r).length * 24) * pace
    return { ...base, kind: 'text', key: taken, typing, text: readable(r), label: taken ? tr(`Se llevó: ${replyName(r.reply)}`, `Took: ${replyName(r.reply)}`) : r.kind ? asked(r) : replyName(r.reply), mono: !taken && !!r.kind, ms: typing + 2600 * pace }
  })
  for (const u of v.used) steps.push({ kind: 'used', typing: 0, at: u.at, key: true, label: tr('Usaron la llave señuelo', 'The decoy key was used'), text: u.ip, ms: 4200 })
  const fast = Math.min(1, LONGEST / steps.reduce((sum, s) => sum + s.ms, 0))
  return steps.map((s) => ({ ...s, ms: s.ms * fast, typing: s.typing * fast }))
}

/** Los más interesantes primero. */
const rank = (v: Full) => v.used.length * 8 + (v.ai?.right ? 6 : 0) + (v.commands.length ? 4 : 0) + (v.keys ? 2 : 0) + (v.logins.length ? 1 : 0)
const clock = (ms: number) => {
  const s = Math.floor(ms / 1000)
  return [Math.floor(s / 3600), Math.floor(s / 60) % 60, s % 60].map((n) => String(n).padStart(2, '0')).join(':')
}
const hour = (at: number) => new Date(at).toLocaleTimeString(undefined, { hour12: false })

/** Lo que hizo cada atacante, vuelto a pasar con lo que quedó guardado. Nada de lo que mandó se ejecuta: solo se escribe. */
export function HoneypotReplay({ visits, host, sample = false, tall = false, onOpen }: { visits: Full[]; host: string; /** Son de mentira: se dice */ sample?: boolean; /** Sola en la pantalla */ tall?: boolean; onOpen?: (id: string) => void }) {
  const list = useMemo(() => visits.filter((v) => v.requests.length).sort((a, b) => rank(b) - rank(a)), [visits])
  const light = useLight()
  const [who, setWho] = useState(0)
  const [spot, setSpot] = useState({ step: 0, t: 0 })
  const [playing, setPlaying] = useState(() => !matchMedia('(prefers-reduced-motion: reduce)').matches)
  const [seen, setSeen] = useState(true)
  const box = useRef<HTMLDivElement>(null)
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
  const wasted = (waited / waits) * v.wasted

  const panel = (
    <>
      <div className="flex items-center gap-3 px-1">
        <Flag cc={v.place?.cc ?? ''} className="h-[22px] w-[30px] rounded-[5px]" />
        <div className="min-w-0 flex-1">
          <h2 className="truncate font-mono text-[16px] font-semibold leading-5">{v.ip || tr('IP oculta', 'Hidden IP')}</h2>
          <p className="truncate text-[12.5px] leading-[18px] text-ink-3">{[v.place && country(v.place.cc), v.isp].filter(Boolean).join(' · ')}</p>
        </div>
        {sample && <span className="rounded-full bg-fill/15 px-2 text-[11px] font-semibold leading-5">{tr('Ejemplo', 'Example')}</span>}
      </div>
      <p className="mt-4 px-1 text-[12px] text-ink-3">{tr('Tiempo que ha perdido', 'Time it has wasted')}</p>
      <p className="px-1 text-[38px] font-semibold leading-[44px] tracking-[-0.03em] tabular-nums">{clock(wasted)}</p>
      <p className="mt-1 truncate px-1 text-[12.5px] text-ink-3">{tr('Buscaba: ', 'After: ')}<span className="text-ink">{goalsOf(v).slice(0, 2).map(goalName).join(', ').toLowerCase()}</span></p>
      <Feed steps={steps} at={spot.step} onPick={(i) => setSpot({ step: i, t: 0 })} />
      {onOpen && <button type="button" onClick={() => onOpen(v.id)} className="mt-3 h-9 shrink-0 rounded-full bg-fill/15 text-[13px] font-medium transition-colors hover:bg-fill/25">
        {tr(`Ver todo lo que hizo (${plural(v.count, 'solicitud', 'solicitudes')})`, `See all it did (${plural(v.count, 'request', 'requests')})`)}
      </button>}
    </>
  )

  return (
    <section aria-label={tr('La pantalla del atacante', "The attacker's screen")}>
      <div
        ref={box}
        className={`relative flex ${tall ? 'h-[min(calc(100dvh-110px),760px)] min-h-[420px]' : 'h-[min(calc(100dvh-230px),640px)] min-h-[500px]'} gap-4 overflow-hidden rounded-[28px] bg-cover bg-bottom p-4 shadow-[inset_0_0_0_.5px_var(--edge)] max-[859px]:h-[440px] max-[859px]:min-h-0 max-[859px]:p-3`}
        style={{ backgroundImage: `url(${light ? dusk : night})` }}
      >
        <div className="flex min-w-0 flex-1 flex-col gap-3">
          <Screen v={v} steps={steps} index={Math.min(spot.step, steps.length - 1)} t={t} host={host} />
          <div ref={lensed} className={`relative flex h-[52px] shrink-0 items-center gap-1 rounded-full pl-2 pr-5 ${GLASS}`}>
            {!alone && <Tap label={tr('Atacante anterior', 'Previous attacker')} onClick={() => go(who - 1)}><path d="M15 6l-6 6 6 6" /></Tap>}
            <Tap label={playing ? tr('Pausar', 'Pause') : tr('Seguir', 'Play')} onClick={() => (ended && setSpot({ step: 0, t: 0 }), setPlaying(!playing))}>{playing ? <path d="M9 6v12M15 6v12" /> : <path d="M8 5.5v13l10.5-6.500z" fill="currentColor" />}</Tap>
            {!alone && <Tap label={tr('Atacante siguiente', 'Next attacker')} onClick={() => go(who + 1)}><path d="M9 6l6 6-6 6" /></Tap>}
            <div className={`ml-2 flex min-w-0 flex-1 items-center ${steps.length > 60 ? '' : 'gap-[3px]'}`}>
              {steps.map((s, i) => (
                <button key={i} type="button" aria-label={s.label} title={s.label} onClick={() => setSpot({ step: i, t: 0 })} style={{ flexGrow: s.ms }} className="group relative flex h-8 min-w-0 basis-0 items-center p-0">
                  <span className="block h-[5px] w-full overflow-hidden rounded-full bg-fill/25 transition-[height] group-hover:h-[9px]">
                    <span className={`block h-full rounded-full ${s.key ? 'bg-bad' : 'bg-white'}`} style={{ width: `${i < spot.step ? 100 : i > spot.step ? 0 : Math.min(100, (t / s.ms) * 100)}%` }} />
                  </span>
                  {/* lo clave se ve antes de llegar */}
                  {s.key && <i aria-hidden className="absolute inset-x-0 bottom-0.5 mx-auto h-1 w-1 rounded-full bg-bad" />}
                </button>
              ))}
            </div>
            <span className="ml-3 text-[12.5px] tabular-nums text-ink-3 max-sm:hidden">{hour(step.at)}</span>
          </div>
        </div>
        <aside ref={lensed} data-frost="9" data-dim=".8" className={`relative flex w-[320px] shrink-0 flex-col rounded-[24px] p-4 max-[859px]:hidden ${GLASS}`}>
          {panel}
        </aside>
      </div>
      <div className="flex h-[400px] flex-col px-1 pt-5 min-[860px]:hidden">{panel}</div>
      <p className="px-1 pt-2.5 text-[12.5px] text-ink-3">{tr('Reconstrucción con lo que quedó guardado. Las páginas, las llaves y las salidas son inventadas.', 'Rebuilt from what was kept. The pages, keys and output are made up.')}</p>
    </section>
  )
}

/** Los momentos que van pasando; el de ahora queda a la vista. */
function Feed({ steps, at, onPick }: { steps: Step[]; at: number; onPick: (i: number) => void }) {
  const list = useRef<HTMLUListElement>(null)
  useEffect(() => {
    const ul = list.current!
    const li = ul.children[at] as HTMLElement | undefined
    // sin `scrollIntoView`: movería la página
    if (li) ul.scrollTo({ top: li.offsetTop - ul.clientHeight / 2 + li.clientHeight / 2, behavior: 'smooth' })
  }, [at, steps])
  return (
    <ul ref={list} className="relative mt-4 min-h-0 flex-1 overflow-y-auto overscroll-contain rounded-[16px] bg-fill/[.08] py-1 [scrollbar-width:none]">
      {steps.map((s, i) => (
        <li key={i}>
          <button type="button" onClick={() => onPick(i)} aria-current={i === at || undefined} className={`flex w-full items-center gap-2.5 px-3 py-[7px] text-left text-[12.5px] leading-[18px] transition-[opacity,background-color] hover:bg-fill/[.08] ${i === at ? 'bg-fill/[.14]' : i > at ? 'opacity-45' : ''}`}>
            <i aria-hidden className={`h-1.5 w-1.5 shrink-0 rounded-full ${s.key ? 'bg-bad' : 'bg-fill/50'}`} />
            <span className={`min-w-0 flex-1 truncate ${s.mono ? 'font-mono text-[12px]' : ''} ${s.key ? 'font-semibold' : ''}`}>{s.label}</span>
          </button>
        </li>
      ))}
    </ul>
  )
}

const Tap = (p: { label: string; onClick: () => void; children: ReactNode }) => (
  <button type="button" aria-label={p.label} title={p.label} onClick={p.onClick} className="grid h-9 w-9 shrink-0 place-items-center rounded-full transition-colors hover:bg-fill/15">
    <svg viewBox="0 0 24 24" aria-hidden className="h-[18px] w-[18px] fill-none stroke-current stroke-2" strokeLinecap="round" strokeLinejoin="round">{p.children}</svg>
  </button>
)

/** La ventana: un navegador o una terminal, según lo que hacía. */
function Screen({ v, steps, index, t, host }: { v: Full; steps: Step[]; index: number; t: number; host: string }) {
  const s = steps[index]!
  const shell = s.kind === 'command'
  const url = s.r ? `${host}${s.r.url}` : ''
  return (
    <div className={`relative flex min-h-0 flex-1 flex-col overflow-hidden rounded-[18px] shadow-[0_0_0_.5px_rgb(0_0_0/.35),0_24px_60px_-12px_rgb(6_9_30/.55)] transition-colors duration-300 ${shell || s.kind === 'text' ? 'bg-[#15161c]' : 'bg-white'}`}>
      <div className="night flex h-10 shrink-0 items-center gap-2 bg-[#23252e] px-4 text-ink">
        {['#ff5f57', '#febc2e', '#28c840'].map((c) => <i key={c} aria-hidden className="h-3 w-3 shrink-0 rounded-full" style={{ background: c }} />)}
        <span className="mx-auto max-w-[70%] truncate rounded-[7px] bg-white/[.08] px-4 font-mono text-[12px] leading-6 text-white/75">{shell ? `www-data@web: ${tr('consola falsa', 'fake console')}` : s.kind === 'used' ? tr('Aviso de Garita', 'Garita alert') : url}</span>
        <span className="w-[52px]" />
      </div>
      <div className="relative min-h-0 flex-1">
        {shell ? <Terminal v={v} steps={steps} index={index} t={t} /> : s.kind === 'text' ? <Text s={s} t={t} /> : s.kind === 'used' ? <Used v={v} s={s} /> : <Site s={s} t={t} host={host} />}
      </div>
      {s.key && s.kind !== 'used' && t > 700 && (
        <div className="night pointer-events-none absolute inset-x-0 bottom-5 flex justify-center px-4">
          <p className="flex animate-island items-center gap-2.5 rounded-full bg-[#d92d27] px-5 py-2.5 text-[14px] font-semibold text-white shadow-[0_10px_30px_-6px_rgb(120_0_0/.6)]">
            <i aria-hidden className="h-2 w-2 shrink-0 animate-pulse rounded-full bg-white" />
            <span className="truncate">{s.label}</span>
          </p>
        </div>
      )}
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
    page.scrollTop = pass.getBoundingClientRect().top + page.scrollTop - page.clientHeight * 0.6
  }, [t, s, ready])
  const inner = size.w < 560 ? 460 : 940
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
    <div ref={end} className="night absolute inset-0 overflow-hidden px-6 py-5 font-mono text-[14px] leading-[22px] text-white/90 max-sm:px-4 max-sm:text-[12px] max-sm:leading-[18px]">
      {ran.map((s, i) => {
        const now = i === ran.length - 1
        const done = !now || t > typing * 1.1
        return (
          <div key={i} className="pb-3">
            <p className="break-all"><span className="select-none text-good">$ </span>{now ? s.label.slice(0, Math.ceil((t / typing) * s.label.length)) : s.label}{now && <Caret />}</p>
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
    <div className="night absolute inset-0 overflow-hidden px-6 py-5 font-mono text-[14px] leading-[24px] text-white/75 max-sm:px-4 max-sm:text-[11.5px] max-sm:leading-[19px]">
      <p className="break-all pb-3 text-white">{s.typing ? line.slice(0, Math.ceil((t / s.typing) * line.length)) : line}{after < 0 && <Caret />}{after > 0 && body && <span className="block text-white/60">{body}</span>}</p>
      {after > 0 && !s.text && <p className="font-sans text-[15px] text-white/75">{tr('Se le contestó: ', 'It was given: ')}<span className="font-medium text-white">{replyName(s.r!.reply)}</span></p>}
      {after > 0 && s.text && lines.slice(0, 1 + Math.floor(after / 60)).map((line, i) => (
        <p key={i} className="min-h-[1em] truncate">
          {SECRET.test(line) && s.key ? <mark className="rounded-[5px] bg-bad/25 px-1.5 py-0.5 text-[#ffb3ae] [margin-left:-6px]">{line}</mark> : line}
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
    <div className="night absolute inset-0 grid place-items-center bg-[radial-gradient(circle_at_50%_40%,#7d1512,#210708)] px-6 text-center text-white">
      <div className="animate-block">
        <svg viewBox="0 0 64 64" aria-hidden className="mx-auto h-[72px] w-[72px] fill-none stroke-white stroke-[3]" strokeLinecap="round" strokeLinejoin="round"><circle cx="22" cy="32" r="12" /><path d="M34 32h22M48 32v9M56 32v7" /></svg>
        <p className="pt-4 text-[28px] font-bold leading-tight tracking-[-0.02em] max-sm:text-[21px]">{tr('Usaron la llave señuelo', 'The decoy key was used')}</p>
        <p className="pt-2 text-[15px] text-white/80">{tr(`Desde ${s.text}, ${plural(minutes, 'minuto', 'minutos')} después de llevársela`, `From ${s.text}, ${plural(minutes, 'minute', 'minutes')} after taking it`)}</p>
      </div>
    </div>
  )
}
