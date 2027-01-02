import { pathOf, routeOf } from './routeTree'
import { ROOT, to } from './path'
import {
  createContext,
  useContext,
  useCallback,
  useEffect,
  useId, useLayoutEffect,
  useRef,
  useState,
  useSyncExternalStore,
  type InputHTMLAttributes,
  type KeyboardEvent,
  type MouseEvent as PointerEvent,
  type ReactNode,
} from 'react'
import { canEdit, many, api, busy, counted, type By, lookingAt, type Find, type PanelFind, type Live, type Mode, type Origin, type Project, type Who } from './api'
import { automated, browserName, machineOf, readAgent, systemName, signature } from './agent'
import { BrandIcon } from './BrandIcon'
import { KindIcon } from './KindIcon'
import { remember, remembered } from './cache'
import { COUNTRIES, country, number } from './format'
import { decided } from './held'
import { LANG, LOCALE, setLang, tr } from './lang'
import { IpScore, ReputationAbout, ScoreChip, useReputation } from './reputation'

/** La marca: el arco de una puerta hecho con bloques de muralla, que al aparecer se arma. De un solo color, el del texto. */
export const Logo = ({ className }: { className?: string }) => (
  <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden className={`overflow-visible ${className ?? ''}`}>
    <path className="animate-block [--from:0_9px]" d="M2.5 21.5v-10a9.5 9.5 0 0 1 8.2-9.42V21.5z" />
    <path className="animate-block [--from:9px_0] [animation-delay:.12s]" d="M13.3 14.1h8.2v7.4h-8.2z" />
    <path className="animate-block [--from:0_-10px] [animation-delay:.26s]" d="M13.3 2.08a9.5 9.5 0 0 1 8.2 9.42h-8.2z" />
  </svg>
)

/** Si solo hay un proyecto: ahí nunca se pregunta ni se dice en cuál. */
export const Solo = createContext(false)
export const useSolo = () => useContext(Solo)

const root = document.documentElement
/** ¿Está en modo claro? Para lo que no se pinta con CSS. */
export const useLight = () =>
  useSyncExternalStore(
    (changed) => {
      const watch = new MutationObserver(changed)
      watch.observe(root, { attributeFilter: ['data-theme'] })
      return () => watch.disconnect()
    },
    () => root.dataset.theme === 'light',
  )

/** Se recuerda en este navegador (`public/theme.js` lo pone antes de pintar). */
function setTheme(theme: 'dark' | 'light') {
  root.dataset.theme = theme
  localStorage.setItem('waf.theme', theme)
}

/** Oscuro o claro, antes de entrar; adentro está en `Account`. */
export function ThemeButton() {
  const light = useLight()
  const label = light ? tr('Modo oscuro', 'Dark mode') : tr('Modo claro', 'Light mode')
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      onClick={() => setTheme(light ? 'dark' : 'light')}
      className="grid h-8 w-8 shrink-0 place-items-center rounded-full text-ink-3 transition-colors hover:bg-fill/[.07] hover:text-ink"
    >
      <svg viewBox="0 0 20 20" aria-hidden className="h-[17px] w-[17px] fill-none stroke-current stroke-[1.6]" strokeLinecap="round" strokeLinejoin="round">
        {light ? (
          <path d="M16.5 11.8A7 7 0 0 1 8.2 3.5a7 7 0 1 0 8.3 8.3z" />
        ) : (
          <>
            <circle cx="10" cy="10" r="3.4" />
            <path d="M10 2.2v1.4M10 16.4v1.4M2.2 10h1.4M16.4 10h1.4M4.5 4.5l1 1M14.5 14.5l1 1M4.5 15.5l1-1M14.5 5.5l1-1" />
          </>
        )}
      </svg>
    </button>
  )
}

const Chevron = ({ className = '' }: { className?: string }) => (
  <svg viewBox="0 0 12 12" aria-hidden className={`h-3 w-3 fill-none stroke-current stroke-[1.6] ${className}`}>
    <path d="m3 4.5 3 3 3-3" strokeLinecap="round" strokeLinejoin="round" />
  </svg>
)

/** Algo se está pidiendo. Solo se ve si demora: lo rápido no parpadea. */
export function Busy() {
  const on = useSyncExternalStore(busy.watch, busy.now)
  const [shown, setShown] = useState(false)
  useEffect(() => {
    // y se queda un momento: varias seguidas son una sola
    const id = setTimeout(() => setShown(on), on ? 180 : 400)
    return () => clearTimeout(id)
  }, [on])
  return (
    <span role="status" aria-label={shown ? tr('Actualizando', 'Updating') : undefined} title={shown ? tr('Actualizando', 'Updating') : undefined} className={`grid h-8 w-6 shrink-0 place-items-center transition-opacity duration-300 ${shown ? '' : 'opacity-0'}`}>
      <svg viewBox="0 0 16 16" aria-hidden className={`h-[13px] w-[13px] fill-none stroke-ink-3 stroke-[1.8] motion-reduce:animate-none ${shown ? 'animate-spin' : ''}`}>
        <path d="M8 1.5A6.5 6.5 0 1 1 1.5 8" strokeLinecap="round" />
      </svg>
    </span>
  )
}

/** Carga una acción de la API y la repite cada 15 s mientras la pestaña se ve. Mientras llega se muestra lo último que
 * se vio aquí mismo (`cache.ts`). */
export function useLoad<T>(action: string, data: object, live = true) {
  const [result, setResult] = useState<{ key: string; value: T } | null>(null)
  const [error, setError] = useState<string | null>(null)
  const key = action + JSON.stringify(data)
  const [agent] = useState(lookingAt)
  const latest = useRef(key)
  latest.current = key
  const reload = useCallback(async () => {
    try {
      const value = await counted(api<T>(action, JSON.parse(key.slice(action.length)) as object))
      void remember(agent + key, value)
      if (latest.current !== key) return
      setResult({ key, value })
      setError(null)
    } catch (e) {
      if (latest.current === key) setError((e as Error).message)
    }
  }, [action, key, agent])
  useEffect(() => {
    void remembered<T>(agent + key).then((value) => {
      // si lo nuevo ya llegó, gana
      if (value && latest.current === key) setResult((now) => (now?.key === key ? now : { key, value }))
    })
  }, [agent, key])
  useEffect(() => {
    void reload()
    if (!live) return
    const id = setInterval(() => !document.hidden && void reload(), 15_000)
    return () => clearInterval(id)
  }, [reload, live])
  // al cambiar un filtro se queda lo anterior hasta que llega lo nuevo: la página no parpadea
  return { value: result?.value ?? null, stale: result?.key !== key, error, reload }
}

const PANEL: Record<keyof PanelFind, (r: Live, wanted: string) => boolean> = {
  sign: (r, v) => signature(r.agent) === v,
  system: (r, v) => systemName(r.agent) === v,
  browser: (r, v) => browserName(r.agent) === v,
  net: (r, v) => (v === 'none' ? !r.nets.length : r.nets.some((n) => n === v)),
  isp: (r, v) => `${r.isp ?? ''} ${r.vpn ?? ''}`.toLowerCase().includes(v.toLowerCase()),
  method: (r, v) => r.method === v,
  reply: (r, v) => String(r.status ?? '').startsWith(v),
  tag: (r, v) => r.tag === v,
  kind: (r, v) => r.kind === v,
  slow: (r, v) => (r.ms ?? 0) >= Number(v),
  session: (r, v) => !!r.who === (v === 'yes'),
  hide: (r, v) => {
    const route = routeOf(r.method, r.url)
    return v !== route && v !== pathOf(route)
  },
  role: (r, v) => r.who?.role === v,
  city: (r, v) => r.place?.city === v,
  asn: (r, v) => String(r.asn ?? '') === v,
  rule: (r, v) => r.rule === v,
}
const panelOnly = (find: Find) => (Object.keys(PANEL) as (keyof PanelFind)[]).filter((key) => find[key])

/** Los filtros que el servidor no hace. */
export const inPanel = (list: Live[], find: Find) => {
  const keys = panelOnly(find)
  return keys.length ? list.filter((r) => keys.every((key) => many(find[key])[key === 'hide' ? 'every' : 'some']((v) => PANEL[key](r, v)))) : list
}

/** Lo que va entrando a un proyecto, cada segundo. `onNew` recibe solo lo nuevo; la primera vez, lo último que hubo. */
export function useStream(app: string, playing: boolean, onNew: (list: Live[], first: boolean) => void, find?: Find) {
  const wanted = JSON.stringify(find ?? {})
  const [error, setError] = useState<string | null>(null)
  const handler = useRef(onNew)
  handler.current = onNew
  const after = useRef(0)
  useEffect(() => {
    after.current = 0
  }, [app, wanted])
  useEffect(() => {
    if (!playing) return
    let alive = true
    let timer: ReturnType<typeof setTimeout>
    const kept = `${lookingAt()}stream${app}${wanted}`
    if (!after.current)
      void remembered<Live[]>(kept).then((list) => {
        if (list && alive && !after.current) handler.current(list, true)
      })
    const ask = async () => {
      if (!document.hidden) {
        try {
          const first = after.current === 0
          const find: Find = JSON.parse(wanted)
          // lo que filtra el panel se busca entre todas: si no, de lo poco común no saldría casi nada
          const asking = api<{ requests: Live[] }>('stream', { app, after: after.current, find, all: first && panelOnly(find).length > 0 })
          // la primera se nota; las de cada segundo no
          const all = (await (first ? counted(asking) : asking)).requests
          const requests = inPanel(all, find)
          if (!alive) return
          if (first) void remember(kept, requests.slice(-200))
          after.current = all.at(-1)?.id ?? Math.max(after.current, 1)
          setError(null)
          if (requests.length || first) handler.current(requests, first)
        } catch (e) {
          if (alive) setError((e as Error).message)
        }
      }
      if (alive) timer = setTimeout(ask, 1000)
    }
    void ask()
    return () => {
      alive = false
      clearTimeout(timer)
    }
  }, [app, playing, wanted])
  return error
}

/** El favicon de un proyecto; si no carga, su inicial. */
export function Icon({ project, className }: { project: Project; className: string }) {
  // cuál falló: si la cambian, se intenta con la nueva
  const [failed, setFailed] = useState<string | null>(null)
  const box = `grid shrink-0 place-items-center overflow-hidden bg-fill/[.09] ${className}`
  return project.icon && failed !== project.icon ? (
    <span className={box}>
      <img src={project.icon.startsWith('icons/') ? ROOT + project.icon : project.icon} alt="" className="h-full w-full object-contain" onError={() => setFailed(project.icon)} />
    </span>
  ) : (
    <span aria-hidden className={`${box} font-semibold`}>
      {project.name[0]}
    </span>
  )
}

// ─── Avisos: una isla negra arriba ────────────────────────────────────────
type Toast = { id: number; text: string; bad: boolean; undo?: () => void }
let show: (t: Toast) => void = () => {}
let ids = 0
export const toast = (text: string, bad = false, undo?: () => void) => show({ id: ++ids, text, bad, undo })

/** Guarda y avisa cómo salió. */
export async function saving(save: () => Promise<unknown>, done: string, undo?: () => void) {
  try {
    await save()
    toast(done, false, undo)
    return true
  } catch (e) {
    toast((e as Error).message, true)
    return false
  }
}
/** Con `undo`, el aviso trae «Deshacer»: para lo que se hace con un solo toque. */
export const act = (action: string, data: object, done: string, undo?: () => void) =>
  saving(async () => {
    await api(action, data)
    decided(action)
  }, done, undo)

export function Toaster() {
  const [current, setCurrent] = useState<Toast | null>(null)
  const box = useRef<HTMLDivElement>(null)
  useEffect(() => {
    show = setCurrent
  }, [])
  useEffect(() => {
    if (!current) return
    // de nuevo encima de todo: un `Sheet` abierto lo taparía
    box.current?.hidePopover()
    box.current?.showPopover()
    const id = setTimeout(() => setCurrent(null), current.undo ? 7000 : 3200)
    return () => clearTimeout(id)
  }, [current])
  return (
    <div
      ref={box}
      popover="manual"
      role="status"
      className="pointer-events-none fixed inset-x-0 bottom-auto top-[max(12px,env(safe-area-inset-top))] m-0 w-full justify-center overflow-visible night bg-transparent px-4 text-ink open:flex"
    >
      {current && (
        <div
          key={current.id}
          className="flex animate-island items-center gap-2.5 rounded-full bg-panel py-2.5 pl-3 pr-5 text-[15px] font-semibold shadow-[0_0_0_.5px_var(--edge),0_18px_50px_var(--shade)]"
        >
          <span
            className={`grid h-6 w-6 shrink-0 place-items-center rounded-full ${current.bad ? 'soft bg-bad/20 text-bad' : 'soft bg-good/20 text-good'}`}
          >
            <svg viewBox="0 0 12 12" aria-hidden className="h-3 w-3 fill-none stroke-current stroke-2">
              <path
                d={current.bad ? 'M6 2v4.5M6 9.5v.01' : 'm2.5 6.3 2.3 2.3 4.7-5'}
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          </span>
          {current.text}
          {current.undo && (
            <button type="button" onClick={() => (setCurrent(null), current.undo!())} className="pointer-events-auto -my-1 -mr-2 rounded-full px-2.5 py-1 text-accent transition-colors hover:bg-accent/[.15]">
              {tr('Deshacer', 'Undo')}
            </button>
          )}
        </div>
      )}
    </div>
  )
}

// ─── Piezas ─────────────────────────────────────────────────────────────────
export function PageTitle({ children, beside, right }: { children: ReactNode; /** Junto al título */ beside?: ReactNode; right?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-3">
      <div className="flex items-center gap-4">
        <h1 className="text-[32px] font-bold leading-tight tracking-[-0.025em]">{children}</h1>
        {beside}
      </div>
      {right}
    </div>
  )
}

export const Summary = ({ children }: { children: ReactNode }) => (
  <p className="mt-1 text-[14px] text-ink-3">{children}</p>
)

export function Segmented<T extends string | number>(p: {
  label: string
  options: readonly (readonly [T, string])[]
  value: T
  onChange: (value: T) => void
  small?: boolean
}) {
  const at = p.options.findIndex(([v]) => v === p.value)
  return (
    <div
      role="group"
      aria-label={p.label}
      className="relative grid shrink-0 auto-cols-fr grid-flow-col rounded-full bg-fill/[.07] p-1 shadow-[inset_0_0_0_.5px_var(--edge)] day:shadow-none"
    >
      <span
        aria-hidden
        className="absolute inset-y-1 left-1 rounded-full bg-thumb shadow-[0_1px_4px_var(--thumb-shade)] transition-transform duration-[380ms] ease-apple"
        style={{
          width: `calc((100% - 8px) / ${p.options.length})`,
          transform: `translateX(${Math.max(0, at) * 100}%)`,
          opacity: at < 0 ? 0 : 1,
        }}
      />
      {p.options.map(([value, label]) => (
        <button
          key={value}
          type="button"
          aria-pressed={value === p.value}
          onClick={() => value !== p.value && p.onChange(value)}
          className={`relative rounded-full transition-colors ${p.small ? `h-7 text-[12.5px] ${p.options.length > 3 ? 'whitespace-nowrap px-1.5' : 'px-3'}` : 'h-8 px-4 text-[13.5px]'} ${value === p.value ? 'font-semibold text-ink' : 'text-ink-2 hover:text-ink'}`}
        >
          {label}
        </button>
      ))}
    </div>
  )
}

export const MODES = [
  ['block', tr('Bloquear', 'Block')],
  ['deny', tr('Rechazar', 'Reject')],
  ['monitor', tr('Solo registrar', 'Log only')],
  ['off', tr('No revisar', 'Do not check')],
] as const satisfies readonly (readonly [Mode, string])[]

/** El color de cada uno. */
export const MODE_TONES: Record<Mode, string> = { block: 'bg-good', deny: 'bg-good/50', monitor: 'bg-warn', off: 'bg-fill/25' }

/** Valor, texto y, si se sabe, cuántos hay. */
export type Option = readonly [value: string, label: string, count?: number]
const MENU = 264

/** Escoger de una lista: texto gris con chevron que abre un panel. Con muchas opciones trae buscador. */
export function TextMenu(p: {
  label: string
  options: readonly Option[]
  value: string
  /** Muestra `label` y no la opción escogida */
  always?: boolean
  /** Una bandera, por ejemplo, antes de cada opción */
  icon?: (value: string) => ReactNode
  /** Con fondo, como un campo de formulario */
  filled?: boolean
  onChange: (value: string) => void
}) {
  const id = useId()
  const button = useRef<HTMLButtonElement>(null)
  const panel = useRef<HTMLDivElement>(null)
  const [open, setOpen] = useState(false)
  const [q, setQ] = useState('')
  const text = (!p.always && p.options.find(([v]) => v === p.value)?.[1]) || p.label
  const long = p.options.length > 12
  const word = q.trim().toLowerCase()
  const shown = p.options.filter(([, label]) => label.toLowerCase().includes(word))

  /** Pegado al botón y siempre dentro de la ventana; va en la capa de encima, también sobre un `Sheet`. */
  const place = () => {
    const at = button.current!.getBoundingClientRect()
    const style = panel.current!.style
    const [below, above] = [innerHeight - at.bottom - 16, at.top - 16]
    const up = below < 260 && above > below
    style.left = `${Math.max(12, at.left + MENU > innerWidth - 12 ? at.right - MENU : at.left)}px`
    style.top = up ? 'auto' : `${at.bottom + 4}px`
    style.bottom = up ? `${innerHeight - at.top + 4}px` : 'auto'
    style.maxHeight = `${Math.min(380, up ? above : below)}px`
  }
  useEffect(() => {
    if (!open) return
    const box = panel.current!
    box.querySelector<HTMLElement>('input, [aria-selected=true], [role=option]')?.focus({ preventScroll: true })
    box.querySelector('[aria-selected=true]')?.scrollIntoView({ block: 'nearest' })
    // está fijo en la ventana: si lo de atrás se mueve, se cierra
    const moved = (e: Event) => !box.contains(e.target as Node) && box.hidePopover()
    addEventListener('scroll', moved, true)
    return () => removeEventListener('scroll', moved, true)
  }, [open])

  const onKeyDown = (e: KeyboardEvent) => {
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key]
    if (!step) return
    e.preventDefault()
    const items = [...panel.current!.querySelectorAll<HTMLElement>('[role=option]')]
    const at = items.indexOf(document.activeElement as HTMLElement)
    items[at < 0 ? (step > 0 ? 0 : items.length - 1) : (at + step + items.length) % items.length]?.focus()
  }

  return (
    <>
      <button
        ref={button}
        type="button"
        popoverTarget={id}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={text === p.label ? p.label : `${p.label}: ${text}`}
        className={`flex min-w-0 shrink-0 items-center text-[13px] font-medium transition-colors ${p.filled ? 'h-9 gap-1.5 rounded-[10px] bg-fill/[.08] px-3 hover:bg-fill/[.13] aria-expanded:bg-fill/[.13]' : 'h-8 gap-1 rounded-md px-2 hover:bg-fill/[.07] aria-expanded:bg-fill/[.1]'} ${p.value ? 'text-ink' : 'text-ink-3'}`}
      >
        <span className="max-w-[190px] truncate">{text}</span>
        <Chevron />
      </button>
      <div
        ref={panel}
        id={id}
        popover="auto"
        onKeyDown={onKeyDown}
        onBeforeToggle={(e) => e.newState === 'open' && (setQ(''), place())}
        onToggle={(e) => setOpen(e.newState === 'open')}
        style={{ width: MENU }}
        className="fixed right-auto m-0 flex-col overflow-hidden rounded-[16px] bg-panel p-0 text-ink shadow-[0_0_0_.5px_var(--edge),0_24px_60px_var(--shade)] open:flex open:animate-menu"
      >
        {long && (
          <div className="shrink-0 border-b border-fill/[.09] px-4">
            <Field type="search" className="w-full !text-[14px]" placeholder={tr('Buscar', 'Search')} value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
        )}
        <div role="listbox" aria-label={p.label} className="min-h-0 overflow-y-auto p-1.5">
          {shown.map(([value, label, count]) => (
            <button
              key={value}
              type="button"
              role="option"
              aria-selected={value === p.value}
              title={label}
              onClick={() => {
                panel.current?.hidePopover()
                if (value !== p.value) p.onChange(value)
              }}
              className={`flex min-h-[34px] w-full items-center gap-2.5 rounded-[10px] px-2.5 text-left text-[13.5px] outline-none transition-colors hover:bg-fill/[.08] focus-visible:bg-fill/[.08] ${value === p.value ? 'font-semibold' : ''}`}
            >
              {value && p.icon?.(value)}
              <span className="min-w-0 flex-1 truncate">{label}</span>
              {count !== undefined && <span className="text-[12.5px] font-normal text-ink-3">{number(count)}</span>}
              <svg viewBox="0 0 12 12" aria-hidden className={`h-3 w-3 shrink-0 fill-none stroke-accent stroke-2 ${value === p.value ? '' : 'invisible'}`} strokeLinecap="round" strokeLinejoin="round">
                <path d="m2 6.4 2.6 2.6L10 3.4" />
              </svg>
            </button>
          ))}
          {!shown.length && <p className="px-2.5 py-2 text-[13px] text-ink-3">{tr('Nada coincide', 'No matches')}</p>}
        </div>
      </div>
    </>
  )
}

export const Field = ({ className = '', ...p }: InputHTMLAttributes<HTMLInputElement>) => (
  <input
    spellCheck={false}
    autoCapitalize="none"
    autoComplete="off"
    {...p}
    aria-label={p['aria-label'] ?? p.placeholder}
    className={`h-9 min-w-0 bg-transparent text-[15px] tracking-[-0.01em] outline-none placeholder:text-ink-4 max-sm:text-[16px] ${className}`}
  />
)

/** El texto, no su fondo, llega al borde de la página cuando es el último del renglón. */
export function TextButton(p: {
  children: ReactNode
  /** Cambia algo del proyecto: quien solo ve no lo tiene */
  edits?: boolean
  onClick?: () => void
  tone?: 'accent' | 'bad' | 'quiet'
  submit?: boolean
  disabled?: boolean
}) {
  const tone = {
    accent: 'text-accent hover:bg-accent/[.12]',
    bad: 'text-bad hover:bg-bad/[.12]',
    quiet: 'text-ink-3 hover:bg-fill/[.07] hover:text-ink',
  }[p.tone ?? 'quiet']
  if (p.edits && !canEdit()) return null
  return (
    <button
      type={p.submit ? 'submit' : 'button'}
      disabled={p.disabled}
      onClick={p.onClick}
      className={`last:-mr-2.5 h-8 shrink-0 whitespace-nowrap rounded-md px-2.5 text-[13px] font-medium transition-colors disabled:opacity-40 ${tone}`}
    >
      {p.children}
    </button>
  )
}

const LANGS = [
  ['es', 'ES'],
  ['en', 'EN'],
] as const

export const Switch = (p: { on: boolean; onChange: (on: boolean) => void; children: ReactNode; className?: string }) => (
  <button type="button" role="switch" aria-checked={p.on} onClick={() => p.onChange(!p.on)} className={p.className ?? 'flex w-full items-center gap-4 text-left text-[14px]'}>
    <span className="min-w-0 flex-1">{p.children}</span>
    <span aria-hidden className={`flex h-[20px] w-[34px] shrink-0 rounded-full p-0.5 transition-colors ${p.on ? 'bg-good' : 'bg-fill/20'}`}>
      <i className={`h-4 w-4 rounded-full bg-white shadow-[0_1px_3px_rgb(0_0_0/.3)] transition-transform duration-200 ease-apple ${p.on ? 'translate-x-3.5' : ''}`} />
    </span>
  </button>
)

/** Un renglón de `DropMenu`. */
export const MENU_ROW = 'flex min-h-9 w-full items-center gap-3 rounded-[10px] px-2.5 text-left text-[13.5px] outline-none transition-colors hover:bg-fill/[.08] focus-visible:bg-fill/[.08]'

/** Un botón con chevron que abre un panel, alineado a su derecha. `children` recibe cómo cerrarlo. */
export function DropMenu({ label, width, button: look, children }: { label: string; width: number; /** Cómo se ve el botón */ button: string; children: (close: () => void) => ReactNode }) {
  const id = useId()
  const button = useRef<HTMLButtonElement>(null)
  const panel = useRef<HTMLDivElement>(null)
  const [open, setOpen] = useState(false)
  const place = () => {
    const at = button.current!.getBoundingClientRect()
    panel.current!.style.top = `${at.bottom + 4}px`
    // `clientWidth` no cuenta la barra de desplazamiento
    panel.current!.style.right = `${Math.max(12, Math.min(root.clientWidth - at.right, root.clientWidth - width - 12))}px`
  }
  useEffect(() => {
    if (!open) return
    // está fijo en la ventana: si lo de atrás se mueve, se cierra
    const close = () => panel.current?.hidePopover()
    addEventListener('scroll', close)
    addEventListener('resize', close)
    return () => (removeEventListener('scroll', close), removeEventListener('resize', close))
  }, [open])
  return (
    <>
      <button ref={button} type="button" popoverTarget={id} aria-expanded={open} className={`flex shrink-0 items-center gap-1 transition-colors ${look}`}>
        {label}
        <Chevron />
      </button>
      <div
        ref={panel}
        id={id}
        popover="auto"
        onBeforeToggle={(e) => e.newState === 'open' && place()}
        onToggle={(e) => setOpen(e.newState === 'open')}
        style={{ width }}
        className="fixed bottom-auto left-auto m-0 rounded-[16px] bg-panel p-1.5 text-ink shadow-[0_0_0_.5px_var(--edge),0_24px_60px_var(--shade)] open:animate-menu"
      >
        {children(() => panel.current?.hidePopover())}
      </div>
    </>
  )
}

/** Arriba a la derecha: la cuenta, el tema, el idioma y cerrar sesión. */
export function Account({ email, onExit }: { email: string; onExit: () => void }) {
  const dark = !useLight()
  return (
    <DropMenu label={tr('Cuenta', 'Account')} width={232} button="-mr-2 h-8 rounded-md px-2 text-[13px] font-medium text-ink-3 hover:bg-fill/[.07] hover:text-ink aria-expanded:bg-fill/[.1] aria-expanded:text-ink">
      {(close) => (
        <>
          <p title={email} className="truncate px-2.5 pb-1.5 pt-1 text-[12.5px] text-ink-3">{email}</p>
          <Switch on={dark} onChange={(on) => setTheme(on ? 'dark' : 'light')} className={MENU_ROW}>
            {tr('Modo oscuro', 'Dark mode')}
          </Switch>
          <div className="flex min-h-10 items-center px-2.5 text-[13.5px]">
            <span className="flex-1">{tr('Idioma', 'Language')}</span>
            <Segmented small label={tr('Idioma', 'Language')} options={LANGS} value={LANG} onChange={setLang} />
          </div>
          <a href={to('cuenta')} onClick={close} className={MENU_ROW}>
            {tr('Administrar cuenta', 'Manage account')}
          </a>
          <button type="button" onClick={() => (close(), onExit())} className={MENU_ROW}>
            {tr('Cerrar sesión', 'Sign out')}
          </button>
        </>
      )}
    </DropMenu>
  )
}

export const Heading = ({ children }: { children: ReactNode }) => (
  <h2 className="text-[13px] font-medium text-ink-3">{children}</h2>
)

const HINT = 300
/** Una "i" con la explicación: sale al pasar el mouse, al enfocarla o al tocarla. */
export function Hint({ label, children }: { label: string; children: ReactNode }) {
  const id = useId()
  const button = useRef<HTMLButtonElement>(null)
  const box = useRef<HTMLDivElement>(null)
  const [open, setOpen] = useState(false)
  useEffect(() => {
    if (!open) return
    // en la capa de encima, también sobre un `Sheet`, y siempre dentro de la ventana
    const el = box.current!
    const at = button.current!.getBoundingClientRect()
    el.showPopover()
    el.style.left = `${Math.max(12, Math.min(at.left + at.width / 2 - el.offsetWidth / 2, innerWidth - el.offsetWidth - 12))}px`
    const below = at.bottom + 2
    el.style.top = `${below + el.offsetHeight > innerHeight - 12 ? at.top - el.offsetHeight - 2 : below}px`
    const close = () => setOpen(false)
    const outside = (e: Event) => !button.current?.contains(e.target as Node) && close()
    const escape = (e: globalThis.KeyboardEvent) => {
      if (e.key !== 'Escape') return
      // solo el aviso: el panel de atrás sigue abierto
      e.preventDefault()
      e.stopPropagation()
      close()
    }
    addEventListener('scroll', close, true)
    addEventListener('pointerdown', outside, true)
    addEventListener('keydown', escape, true)
    return () => {
      removeEventListener('scroll', close, true)
      removeEventListener('pointerdown', outside, true)
      removeEventListener('keydown', escape, true)
      if (el.isConnected) el.hidePopover()
    }
  }, [open])
  return (
    <>
      <button
        ref={button}
        type="button"
        aria-label={tr(`Qué es: ${label}`, `About: ${label}`)}
        aria-describedby={id}
        onPointerEnter={(e) => e.pointerType === 'mouse' && setOpen(true)}
        onPointerLeave={(e) => e.pointerType === 'mouse' && setOpen(false)}
        onFocus={(e) => e.target.matches(':focus-visible') && setOpen(true)}
        onBlur={() => setOpen(false)}
        onClick={() => setOpen(true)}
        className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-full align-top text-ink-4 transition-colors hover:text-ink-2"
      >
        <svg viewBox="0 0 16 16" aria-hidden className="h-3.5 w-3.5 fill-none stroke-current" strokeWidth="1.4" strokeLinecap="round">
          <circle cx="8" cy="8" r="6.6" />
          <path d="M8 7.4v3.7M8 4.9v.01" />
        </svg>
      </button>
      <div
        ref={box}
        id={id}
        role="tooltip"
        popover="manual"
        style={{ maxWidth: HINT }}
        className="pointer-events-none fixed right-auto bottom-auto m-0 w-max whitespace-normal rounded-[12px] bg-panel px-3 py-2 text-[13px] font-normal leading-5 tracking-normal text-ink shadow-[0_0_0_.5px_var(--edge),0_12px_32px_var(--shade)] open:animate-menu"
      >
        {children}
      </div>
    </>
  )
}

export const List = ({ children }: { children: ReactNode }) => (
  <div className="border-t border-fill/[.09]">{children}</div>
)

/** Una fila de documento: sin fondo, separada por una línea fina. */
export const Row = ({ children, className = '' }: { children: ReactNode; className?: string }) => (
  <div className={`flex items-center gap-x-4 gap-y-2 border-b border-fill/[.07] py-3 ${className}`}>
    {children}
  </div>
)

export const Meta = ({ top, bottom, title }: { top: ReactNode; bottom: ReactNode; title?: string }) => (
  <div title={title} className="shrink-0 text-right text-[12.5px] leading-5 text-ink-3">
    <div className="text-ink-2">{top}</div>
    {bottom}
  </div>
)

export const Mono = ({ children }: { children: ReactNode }) => (
  <span className="font-mono text-[.93em] tracking-normal">{children}</span>
)

/** Vacío, cargando o con error. `null` cuando hay algo que mostrar. */
export function Status(p: { loading: boolean; error: string | null; empty: string | null }) {
  const text = p.error ?? (p.loading ? null : p.empty)
  if (!text && !p.loading) return null
  return (
    <div className="grid min-h-44 place-items-center content-center gap-3 text-center text-[15px] text-ink-3">
      {text && <Logo className="h-8 w-8 text-fill/[.13]" />}
      {text}
    </div>
  )
}

export type Bar = { value: number; text: string }

/** Una serie en barras. Cada medida tiene su gráfica y su escala: dos ejes en una engañan. */
export function Bars(p: {
  label: string
  /** Lo que se lee sin tocar nada: el total del período */
  value: string
  bars: Bar[]
  at: number | null
  onAt: (i: number | null) => void
  when: (i: number) => string
  color: string
  height: number
  axis?: boolean
  /** Sin nombre ni cifra: ya se leen encima */
  bare?: boolean
  /** Tocar una barra lleva a lo de ese rato */
  onPick?: (i: number) => void
}) {
  const max = Math.max(1, ...p.bars.map((b) => b.value))
  const now = p.at === null ? null : p.bars[p.at]
  return (
    <figure>
      <figcaption className={p.bare ? 'hidden' : 'flex items-baseline gap-2 text-[13px]'}>
        <span className="text-ink-3">{p.label}</span>
        <b className="font-semibold">{now ? now.text : p.value}</b>
        <span className="ml-auto text-[12.5px] text-ink-3">{p.at === null ? '' : p.when(p.at)}</span>
      </figcaption>
      <div
        className="mt-2 flex gap-[2px] border-b border-fill/[.14]"
        style={{ height: p.height }}
        onPointerLeave={() => p.onAt(null)}
      >
        {p.bars.map((b, i) => (
          <div
            key={i}
            onPointerEnter={() => p.onAt(i)}
            // con el dedo, tocar es leer la cifra
            onClick={p.onPick && b.value ? ({ nativeEvent: e }) => !('pointerType' in e && e.pointerType === 'touch') && p.onPick!(i) : undefined}
            className={`relative h-full min-w-0 flex-1 ${p.onPick && b.value ? 'cursor-pointer' : ''}`}
          >
            <span
              className={`absolute inset-x-0 bottom-0 mx-auto max-w-6 origin-bottom animate-grow-y rounded-t-[4px] transition-opacity ${p.color} ${p.at !== null && p.at !== i ? 'opacity-40' : ''}`}
              style={{ height: b.value ? Math.max(2, (b.value / max) * p.height) : 0 }}
            />
          </div>
        ))}
      </div>
      {p.axis && (
        <div className="mt-2 flex justify-between text-[12.5px] text-ink-4">
          <span>{p.when(0)}</span>
          <span>{tr('ahora', 'now')}</span>
        </div>
      )}
      <table className="sr-only">
        <caption>{p.label}</caption>
        <tbody>
          {p.bars.map((b, i) => (
            <tr key={i}>
              <th>{p.when(i)}</th>
              <td>{b.text}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </figure>
  )
}

/** Cuándo empieza la barra `i`. */
export const barDate = (from: number, step: number) => (i: number) =>
  new Date(from + i * step).toLocaleString(
    LOCALE,
    step >= 86_400_000
      ? { weekday: 'short', day: 'numeric', month: 'short' }
      : step >= 3_600_000
        ? { weekday: 'short', hour: 'numeric', minute: '2-digit' }
        : { hour: 'numeric', minute: '2-digit' },
  )

export const Figure = ({ label, value, tone = '' }: { label: string; value: string; tone?: string }) => (
  <div>
    <dt className="text-[12.5px] text-ink-3">{label}</dt>
    <dd className={`text-[20px] font-semibold tracking-[-0.02em] ${tone}`}>{value}</dd>
  </div>
)

/** El borde de lo que va arriba en Resumen y Tráfico. */
export const CARD = 'overflow-hidden rounded-[20px] shadow-[inset_0_0_0_1px_var(--edge)] day:bg-card day:shadow-none'
/** El título de una parte de la página. */
export const Title = ({ children }: { children: ReactNode }) => <h2 className="text-[20px] font-bold tracking-[-0.02em]">{children}</h2>

export type Metric = { id: string; label: string; value: string; /** Frente al período anterior */ change?: string; detail: string; bars: Bar[]; when: (i: number) => string; color: string; /** Sus barras se pueden tocar */ pick?: boolean }
/** Unas cifras y la gráfica de la que se escoja. */
export function Metrics({ label, list, onPick }: { label: string; list: Metric[]; /** Tocar la barra `i` de una que tenga `pick` */ onPick?: (i: number) => void }) {
  const [id, setId] = useState('')
  const [over, setAt] = useState<number | null>(null)
  const now = list.find((m) => m.id === id) ?? list[0]!
  // al cambiar de período puede haber menos barras
  const at = over !== null && over < now.bars.length ? over : null
  return (
    <section aria-label={label} className={`${CARD} flex min-w-0 flex-col`}>
      <div role="tablist" className={`grid border-b border-fill/[.09] ${{ 1: '', 3: 'grid-cols-2 sm:grid-cols-3' }[list.length] ?? 'grid-cols-2 sm:grid-cols-4'}`}>
        {list.map((m) => {
          const on = m === now
          const bar = on && at !== null ? m.bars[at] : undefined
          return (
            <button
              key={m.id}
              type="button"
              role="tab"
              aria-selected={on}
              onClick={() => (setId(m.id), setAt(null))}
              className={`relative min-w-0 px-5 pb-4 pt-4 text-left transition-colors max-sm:last:odd:col-span-full ${on ? '' : 'hover:bg-fill/[.03]'}`}
            >
              <span className={`block text-[13px] ${on ? 'font-medium text-ink' : 'text-ink-3'}`}>{m.label}</span>
              {/* al pasar por una barra, la cifra es la de esa barra */}
              <span className="flex items-baseline gap-2 overflow-hidden whitespace-nowrap">
                <span className="text-[24px] font-bold leading-9 tracking-[-0.03em]">{bar ? bar.text : m.value}</span>
                {!bar && m.change && <span className="text-[12.5px] text-ink-3">{m.change}</span>}
              </span>
              <span title={m.detail} className="block min-h-5 truncate text-[12.5px] leading-5 text-ink-3">{bar ? m.when(at!) : m.detail}</span>
              {on && list.length > 1 && <i aria-hidden className="absolute inset-x-5 bottom-0 h-0.5 rounded-full bg-ink" />}
            </button>
          )
        })}
      </div>
      <div className="mt-auto px-5 pb-4 pt-6">
        <Bars bare axis key={now.id} label={now.label} value={now.value} bars={now.bars} at={at} onAt={setAt} when={now.when} color={now.color} height={210} onPick={now.pick ? onPick : undefined} />
      </div>
    </section>
  )
}

const TOP = 6
/** Lo que más se repite: la barra de fondo dice cuánto frente al primero. */
export function Tops(p: { title: string; items: { id: string; label: ReactNode; count: number }[]; onPick: (id: string) => void; /** Lo que se puede hacer con cada uno, a la derecha */ action?: (id: string) => ReactNode }) {
  const [all, setAll] = useState(false)
  const max = Math.max(1, ...p.items.map((i) => i.count))
  return (
    <section className="min-w-0">
      <Heading>{p.title}</Heading>
      <ul className="mt-3 space-y-1">
        {(all ? p.items : p.items.slice(0, TOP)).map((i) => (
          <li key={i.id} className="flex items-center gap-1">
            <button type="button" onClick={() => p.onPick(i.id)} className="relative flex h-10 min-w-0 flex-1 items-center gap-3 overflow-hidden rounded-[8px] px-3 text-left text-[14px] transition-colors hover:bg-fill/[.03]">
              <span aria-hidden className="absolute inset-y-0 left-0 rounded-[8px] bg-fill/[.07]" style={{ width: `${(i.count / max) * 100}%` }} />
              <span className="relative min-w-0 flex-1 truncate">{i.label}</span>
              <span className="relative text-[13px] tabular-nums text-ink-3">{number(i.count)}</span>
            </button>
            {p.action?.(i.id)}
          </li>
        ))}
        {!p.items.length && <li className="py-1 text-[14px] text-ink-4">{tr('Nada', 'Nothing')}</li>}
      </ul>
      {p.items.length > TOP && (
        <div className="mt-1">
          <TextButton tone="accent" onClick={() => setAll(!all)}>
            {all ? tr('Ver menos', 'See less') : tr(`Ver ${number(p.items.length - TOP)} más`, `See ${number(p.items.length - TOP)} more`)}
          </TextButton>
        </div>
      )}
    </section>
  )
}

export function Ranking(p: {
  title: string
  items: { id: string; label: ReactNode; count: number }[]
  onPick?: (id: string) => void
}) {
  return (
    <section className="min-w-0">
      <Heading>{p.title}</Heading>
      <ul className="mt-2 border-t border-fill/[.09]">
        {p.items.map((i) => (
          <li key={i.id} className="border-b border-fill/[.07]">
            <button
              type="button"
              disabled={!p.onPick}
              onClick={() => p.onPick?.(i.id)}
              className="flex h-10 w-full items-center gap-3 text-left text-[14px] transition-colors enabled:hover:text-accent"
            >
              <span className="min-w-0 flex-1 truncate">{i.label}</span>
              <span className="text-[13px] text-ink-3">{number(i.count)}</span>
            </button>
          </li>
        ))}
        {!p.items.length && <li className="py-3 text-[14px] text-ink-4">{tr('Nada', 'Nothing')}</li>}
      </ul>
    </section>
  )
}

/** Un interruptor de texto: dentro o fuera de una lista. */
export const Chip = (p: { on: boolean; children: ReactNode; onClick: () => void }) => (
  <button
    type="button"
    aria-pressed={p.on}
    onClick={p.onClick}
    className={`h-7 rounded-full px-3 text-[12.5px] transition-colors ${p.on ? 'bg-accent/20 font-semibold text-accent day:bg-ink day:text-page' : 'bg-fill/[.07] text-ink-2 hover:text-ink'}`}
  >
    {p.children}
  </button>
)

/** Un panel que entra por la derecha (en celular, desde abajo). Cierra con Escape o tocando afuera. */
export function Sheet({ title, onClose, children, footer, wide }: { title: ReactNode; onClose: () => void; children: ReactNode; footer?: ReactNode; /** `mid`: un formulario con aire */ wide?: boolean | 'mid' }) {
  const box = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const el = box.current!
    el.showModal()
    // sin un campo que lo pida, el foco va al panel: el botón de cerrar no aparece marcado
    if (document.activeElement?.matches('[data-close], [data-calm]')) el.focus()
  }, [])
  return (
    <dialog
      ref={box}
      onClose={(e) => {
        // el cierre de uno abierto encima también sube hasta aquí
        if (e.target === e.currentTarget) onClose()
      }}
      onClick={(e) => e.target === e.currentTarget && e.currentTarget.close()}
      tabIndex={-1}
      className={`${wide === 'mid' ? 'w-[min(620px,calc(100vw-24px))]' : wide ? 'w-[min(780px,calc(100vw-24px))]' : 'w-[440px]'} fixed inset-y-3 left-auto right-3 m-0 h-auto max-h-none max-w-none animate-sheet overflow-hidden rounded-[24px] bg-panel text-ink shadow-[0_0_0_.5px_var(--edge),0_30px_80px_var(--shade)] outline-none backdrop:bg-black/55 max-sm:inset-x-0 max-sm:bottom-0 max-sm:top-auto max-sm:max-h-[88dvh] max-sm:w-full max-sm:rounded-b-none`}
    >
      <div className="flex h-full max-h-[inherit] flex-col">
        <header className="flex items-start gap-4 px-6 pb-3 pt-5">
          <div className="min-w-0 flex-1">{title}</div>
          <button
            type="button"
            data-close
            aria-label={tr('Cerrar', 'Close')}
            onClick={() => box.current?.close()}
            className="grid h-8 w-8 shrink-0 place-items-center rounded-full bg-fill/[.1] text-ink-2 transition-colors hover:bg-fill/[.16]"
          >
            <svg viewBox="0 0 12 12" aria-hidden className="h-3 w-3 stroke-current stroke-[1.8]" strokeLinecap="round">
              <path d="m2 2 8 8M10 2l-8 8" />
            </svg>
          </button>
        </header>
        <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-6 pb-7">{children}</div>
        {footer && <footer className="flex items-center gap-2 border-t border-fill/[.09] px-6 py-3.5">{footer}</footer>}
      </div>
    </dialog>
  )
}

/** Escoger países: los elegidos con su bandera y una lista para agregar. */
export function Countries({ value, onChange }: { value: string[]; onChange: (list: string[]) => void }) {
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {value.map((cc) => (
        <button
          key={cc}
          type="button"
          aria-label={tr(`Quitar ${country(cc)}`, `Remove ${country(cc)}`)}
          onClick={() => onChange(value.filter((c) => c !== cc))}
          className="group flex h-7 items-center gap-1.5 rounded-full bg-fill/[.09] pl-2 pr-2.5 text-[12.5px]"
        >
          <Flag cc={cc} className="h-[13px] w-[18px] rounded-[3px]" />
          {country(cc)}
          <span aria-hidden className="text-ink-4 group-hover:text-ink">
            ×
          </span>
        </button>
      ))}
      <TextMenu
        label={tr('Agregar país', 'Add country')}
        value=""
        icon={flagOf}
        onChange={(cc) => onChange([...value, cc])}
        options={COUNTRIES.filter(([cc]) => !value.includes(cc))}
      />
    </div>
  )
}

/** Dónde sale el menú de una fila. Desde el teclado no hay puntero: sale bajo ella. */
export const menuPoint = (e: PointerEvent<HTMLElement>) => {
  e.preventDefault()
  const box = e.currentTarget.getBoundingClientRect()
  const key = e.button !== 2 && !e.clientX
  return { x: key ? box.left + 40 : e.clientX, y: key ? box.bottom : e.clientY }
}
export const copy = (text: string) => void navigator.clipboard.writeText(text).then(() => toast(tr('Copiado', 'Copied')))

export type MenuItem = { label: string; tone?: 'bad' | 'accent'; onPick: () => void } | 'line'
/** El menú del clic derecho: sale en el puntero, siempre dentro de la ventana. */
export function PointMenu({ at, label, items, onClose }: { at: { x: number; y: number }; label: string; items: MenuItem[]; onClose: () => void }) {
  const box = useRef<HTMLDivElement>(null)
  const close = useRef(onClose)
  close.current = onClose
  useLayoutEffect(() => {
    const el = box.current!
    el.showPopover()
    el.querySelector<HTMLElement>('[role=menuitem]')?.focus({ preventScroll: true })
    const moved = () => close.current()
    addEventListener('scroll', moved, true)
    addEventListener('resize', moved)
    return () => {
      removeEventListener('scroll', moved, true)
      removeEventListener('resize', moved)
    }
  }, [at])
  // también cuando le llegan más opciones: no se sale de la pantalla. `offset…` no cuenta la animación con que abre
  useLayoutEffect(() => {
    const el = box.current!
    el.style.left = `${Math.max(12, Math.min(at.x, innerWidth - el.offsetWidth - 12))}px`
    el.style.top = `${Math.max(12, Math.min(at.y, innerHeight - el.offsetHeight - 12))}px`
  })
  const onKeyDown = (e: KeyboardEvent) => {
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key]
    if (!step) return
    e.preventDefault()
    const all = [...box.current!.querySelectorAll<HTMLElement>('[role=menuitem]')]
    all[(all.indexOf(document.activeElement as HTMLElement) + step + all.length) % all.length]?.focus()
  }
  return (
    <div
      ref={box}
      popover="auto"
      role="menu"
      aria-label={label}
      onKeyDown={onKeyDown}
      onContextMenu={(e) => e.preventDefault()}
      onToggle={(e) => e.newState === 'closed' && onClose()}
      className="fixed bottom-auto right-auto m-0 min-w-[210px] rounded-[14px] bg-panel p-1.5 text-ink shadow-[0_0_0_.5px_var(--edge),0_24px_60px_var(--shade)] open:animate-menu"
    >
      {items.map((i, n) =>
        i === 'line' ? (
          <hr key={n} className="mx-2.5 my-1.5 border-fill/[.09]" />
        ) : (
          <button
            key={n}
            type="button"
            role="menuitem"
            onClick={() => (onClose(), i.onPick())}
            className={`flex h-8 w-full items-center whitespace-nowrap rounded-[9px] px-2.5 text-left text-[13.5px] outline-none hover:bg-fill/[.08] focus-visible:bg-fill/[.08] ${i.tone === 'bad' ? 'text-bad' : i.tone === 'accent' ? 'text-accent' : ''}`}
          >
            {i.label}
          </button>
        ),
      )}
    </div>
  )
}

/** Renglones que van juntos en un `Sheet`: un solo fondo y una línea entre ellos. */
export const Box = ({ title, action, hint, children }: { title?: string; /** Al lado del título */ action?: ReactNode; hint?: ReactNode; children: ReactNode }) => (
  <section>
    {(title || action) && (
      <div className="flex min-h-8 items-center justify-between gap-3 pb-1">
        <h3 className="text-[13px] text-ink-3">{title}</h3>
        {action}
      </div>
    )}
    <div className="divide-y divide-fill/[.07] overflow-hidden rounded-[14px] bg-fill/[.055]">{children}</div>
    {hint && <p className="px-1 pt-2 text-[12.5px] leading-[18px] text-ink-3">{hint}</p>}
  </section>
)

/** El botón que termina un formulario, al pie de un `Sheet`. */
export const MainButton = ({ children, disabled, onClick }: { children: ReactNode; disabled?: boolean; onClick: () => void }) =>
  canEdit() ? (
    <button type="button" disabled={disabled} onClick={onClick} className="h-9 rounded-full bg-accent px-5 text-[14px] font-semibold text-white transition-opacity disabled:opacity-35 day:bg-ink">
      {children}
    </button>
  ) : null

/** El nombre de algo, que se escribe en el título de su `Sheet`. */
export const NameInput = ({ label, value, autoFocus, onChange }: { label: string; value: string; autoFocus?: boolean; onChange: (v: string) => void }) => (
  <input
    autoFocus={autoFocus}
    data-calm={autoFocus ? undefined : ''}
    readOnly={!canEdit()}
    aria-label={label}
    placeholder={label}
    value={value}
    onChange={(e) => onChange(e.target.value)}
    className="w-full bg-transparent text-[20px] font-bold leading-8 tracking-[-0.02em] outline-none placeholder:text-ink-4"
  />
)

/** Escoger de una lista larga: lo elegido, con su equis, y un menú para agregar. */
export function PickMany(p: { label: string; add: string; value: string; options: Option[]; icon?: (value: string) => ReactNode; name?: (value: string) => string; onChange: (value: string) => void }) {
  const on = many(p.value)
  const left = p.options.filter(([v]) => !on.includes(v))
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {on.map((v) => (
        <Chip key={v} on onClick={() => p.onChange(on.filter((x) => x !== v).join('\n'))}>
          <span className="flex items-center gap-1.5">
            {p.icon?.(v)}
            {p.name?.(v) ?? v} ×
          </span>
        </Chip>
      ))}
      {left.length > 0 && <TextMenu filled={!on.length} label={on.length ? p.add : p.label} icon={p.icon} value="" options={left} onChange={(v) => p.onChange([...on, v].join('\n'))} />}
    </div>
  )
}

/** Una parte de un formulario en un `Sheet`. */
export const Part = ({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) => (
  <div>
    <p className="pb-2 text-[13px] text-ink-3">
      {label}
      {hint && <span className="text-ink-4"> · {hint}</span>}
    </p>
    {children}
  </div>
)

/** Un dato en el detalle de algo. */
export const Prop = ({ label, children }: { label: string; children: ReactNode }) => (
  <div className="flex gap-4 border-b border-fill/[.07] py-2.5 text-[13.5px] leading-5">
    <dt className="w-[96px] shrink-0 text-ink-3">{label}</dt>
    <dd className="min-w-0 flex-1 break-words">{children}</dd>
  </div>
)

/** En una lista, donde no cabe la palabra. */
export function RobotMark({ agent }: { agent: string }) {
  const kind = automated(agent)
  return (
    kind && (
      <span role="img" aria-label={kind} data-tip={kind} className="tip grid h-[18px] w-[22px] shrink-0 place-items-center rounded-[5px] soft bg-robot/15">
        <KindIcon kind="bot" className="h-[13px] w-[13px] text-robot" />
      </span>
    )
  )
}

const MACHINES = { phone: tr('Celular', 'Phone'), tablet: tr('Tableta', 'Tablet'), computer: tr('Computador', 'Computer') }

/** En una lista: equipo, sistema y navegador, cada uno en su lugar. Apenas se ven; al pasar el cursor dicen cuál. */
export function AgentIcons({ agent }: { agent: string }) {
  const read = readAgent(agent)
  // un bot ya lleva su marca junto a la IP
  if (!read || read.label === 'Bot') return null
  const machine = machineOf(read)
  const look = 'h-[13px] w-[13px]'
  // el margen y el relleno agrandan dónde se pone el cursor
  const slot = (name: string | undefined, icon: ReactNode) =>
    name ? <span role="img" aria-label={name} data-tip={name} className="tip -m-1 p-1 text-ink-4 transition-colors hover:text-ink">{icon}</span> : <span />
  return (
    <span className="grid grid-cols-[13px_13px_13px] gap-x-2">
      {slot(machine ? (read.device ?? MACHINES[machine]) : undefined, machine && <KindIcon kind={machine} className={look} />)}
      {slot(read.system, <BrandIcon name={read.system ?? ''} other="rce" className={look} />)}
      {slot(read.name, <BrandIcon name={read.name} other={agent.startsWith('Mozilla/') ? 'country' : 'rce'} className={look} />)}
    </span>
  )
}

const Branded = ({ name, other }: { name: string; other: string }) => (
  <span className="flex min-w-0 items-center gap-2">
    <BrandIcon name={name} other={other} />
    <span className="min-w-0 break-words">{name}</span>
  </span>
)

/** Con qué entró, por partes si se entiende; lo que mandó tal cual, solo si se pide. */
const DRAWN = {
  block: <><circle cx="10" cy="10" r="7" /><path d="m5.1 5.1 9.8 9.8" /></>,
  trust: <path d="m4 10.6 4 4 8-9" />,
  find: <><circle cx="8.8" cy="8.8" r="5.4" /><path d="m12.9 12.9 4 4" /></>,
}
const Drawn = ({ icon }: { icon: keyof typeof DRAWN }) => (
  <svg viewBox="0 0 20 20" aria-hidden className="h-[17px] w-[17px] shrink-0 fill-none stroke-current stroke-[1.6]" strokeLinecap="round" strokeLinejoin="round">{DRAWN[icon]}</svg>
)

/** Lo que se puede hacer con un dato, a su lado: un dibujo, o su palabra. Sin color: con color es como ya está (`StateButton`). */
export const IconButton = ({ label, icon, word, tone = 'ink', disabled, onClick }: { label: string; icon: keyof typeof DRAWN; word?: string; /** Al pasar el mouse */ tone?: 'bad' | 'good' | 'ink'; disabled?: boolean; onClick: () => void }) => {
  if (icon !== 'find' && !canEdit()) return null
  const over = { bad: 'hover:text-bad hover:bg-bad/[.12]', good: 'hover:text-good hover:bg-good/[.12]', ink: 'hover:text-ink hover:bg-fill/[.08]' }[tone]
  return (
    <button type="button" aria-label={label} data-tip={label} disabled={disabled} onClick={onClick} className={`tip tip-end -my-1.5 flex h-8 shrink-0 items-center justify-center rounded-md transition-colors disabled:opacity-40 ${word ? 'pl-2 pr-1 text-[13px] font-medium text-ink-2' : 'w-8 text-ink-3'} ${over}`}>
      {word ?? <Drawn icon={icon} />}
    </button>
  )
}

/** Cómo está ya algo, dicho con su palabra: «Bloqueada». Al pasar el mouse dice lo que hace tocarlo. */
export const StateButton = ({ state, action, about = action, tone, disabled, onClick }: { state: string; /** Corto: cabe donde `state` */ action: string; about?: string; tone: 'bad' | 'good'; disabled?: boolean; onClick: () => void }) => {
  if (!canEdit()) return null
  const tones = { bad: 'bg-bad/15 text-bad hover:bg-bad/25', good: 'bg-good/15 text-good hover:bg-good/25' }[tone]
  return (
    <button type="button" aria-label={`${state}. ${about}`} disabled={disabled} onClick={onClick} className={`group/state soft -my-1.5 flex h-7 shrink-0 items-center whitespace-nowrap rounded-md px-2 text-[13px] font-medium transition-colors disabled:opacity-40 ${tones}`}>
      {/* los dos ocupan el mismo sitio: así no cambia de ancho bajo el mouse */}
      <span aria-hidden className="grid text-center [&>*]:[grid-area:1/1]">
        <span className="group-hover/state:invisible group-focus-visible/state:invisible">{state}</span>
        <span className="invisible group-hover/state:visible group-focus-visible/state:visible">{action}</span>
      </span>
    </button>
  )
}

/** Quién es el programa, y su firma si hay dónde buscarla. */
export function AgentProps({ agent, onSign }: { agent: string; onSign?: (sign: string) => void }) {
  const sign = signature(agent)
  return (
    <>
      <ProgramProps agent={agent} />
      {onSign && (
        <Prop label={tr('Firma', 'Signature')}>
          <span className="flex items-center gap-1">
            <span className="min-w-0 flex-1" title={tr('La misma para todas las solicitudes con este User-Agent', 'The same for every request with this User-Agent')}>
              <Mono>{sign}</Mono>
            </span>
            <IconButton icon="find" label={tr('Ver las de esta firma', 'See this signature')} onClick={() => onSign(sign)} />
          </span>
        </Prop>
      )}
    </>
  )
}

function ProgramProps({ agent }: { agent: string }) {
  const [raw, setRaw] = useState(false)
  const read = readAgent(agent)
  const robot = automated(agent)
  if (!read) return <Prop label={tr('Navegador', 'Browser')}>{agent || tr('No dice', 'Does not say')}</Prop>
  return (
    <>
      <Prop label={read.label}>
        <span className="flex items-center justify-between gap-3">
          <Branded name={read.name} other={read.label === 'Bot' ? 'bot' : read.system || agent.startsWith('Mozilla/') ? 'country' : 'rce'} />
          {robot && <span className="mr-auto shrink-0 rounded-[5px] soft bg-robot/15 px-1.5 text-[11px] font-semibold leading-[18px] text-robot">{robot}</span>}
          <button type="button" aria-expanded={raw} onClick={() => setRaw(!raw)} className="-my-1 shrink-0 rounded-md px-1.5 py-1 text-[12.5px] leading-4 text-ink-3 transition-colors hover:text-ink aria-expanded:text-ink">
            Raw
          </button>
        </span>
        {raw && <span className="block break-words pt-1 font-mono text-[11px] leading-4 text-ink-3">{agent}</span>}
      </Prop>
      {read.system && (
        <Prop label={tr('Sistema', 'System')}>
          <Branded name={read.system} other="rce" />
        </Prop>
      )}
      {read.device && (
        <Prop label={tr('Equipo', 'Device')}>
          <span className="flex items-center gap-2">
            <KindIcon kind={machineOf(read) ?? 'computer'} className="h-[15px] w-[15px] text-ink-3" />
            {read.device}
          </span>
        </Prop>
      )}
    </>
  )
}

const RISKS: Record<string, string> = { low: tr('Bajo', 'Low'), medium: tr('Medio', 'Medium'), high: tr('Alto', 'High') }

/** Solo lo que pide atención: el riesgo bajo no se marca. */
export const RiskChip = ({ risk }: { risk?: string | null }) =>
  risk === 'high' || risk === 'medium' ? (
    <span className={`shrink-0 rounded-[5px] px-1.5 text-[11px] font-semibold leading-[18px] ${risk === 'high' ? 'soft bg-bad/12 text-bad' : 'soft bg-warn/15 text-warn'}`}>
      {risk === 'high' ? tr('Riesgo alto', 'High risk') : tr('Riesgo medio', 'Medium risk')}
    </span>
  ) : null

/** En una lista: quién es y de qué cliente, en una línea. */
export const whoName = (w?: Who) => (w ? [...new Set([w.userName ?? w.userId, w.customerName ?? w.customerId].filter(Boolean))].join(' · ') : '')

/** Un dato y, a la derecha, lo que se puede hacer con él. */
export const Beside = ({ children, action }: { children: ReactNode; action: ReactNode }) => (
  <span className="flex items-center gap-1">
    <span className="min-w-0 flex-1">{children}</span>
    {action}
  </span>
)

/** De quién es la sesión, si la app lo dijo. */
export function WhoProps({ who: w, action }: { who?: Who; /** Lo que se puede hacer con cada uno, a la derecha */ action?: (by: By) => ReactNode }) {
  if (!w) return null
  const named = (name: string | null, id: string | null, by: By) => (
    <>
      <span className="flex items-center gap-1">
        <span className="min-w-0 flex-1">{name ?? id}</span>
        {id && action?.(by)}
      </span>
      {name && id && <span className="block break-all pt-0.5 font-mono text-[11px] leading-4 text-ink-3">{id}</span>}
    </>
  )
  return (
    <>
      {(w.customerId || w.customerName) && <Prop label={tr('Cliente', 'Customer')}>{named(w.customerName, w.customerId, 'customer')}</Prop>}
      {(w.userId || w.userName) && <Prop label={tr('Usuario', 'User')}>{named(w.userName, w.userId, 'user')}</Prop>}
      {(w.role || w.staff) && <Prop label={tr('Rol', 'Role')}>{[w.role, w.staff && tr('del equipo', 'staff')].filter(Boolean).join(' · ')}</Prop>}
      {w.risk && <Prop label={tr('Riesgo', 'Risk')}>{[RISKS[w.risk] ?? w.risk, ...w.riskReasons].join(' · ')}</Prop>}
    </>
  )
}

const NetChips = ({ nets }: { nets: ('tor' | 'vpn')[] }) => (
  <>
    {nets.map((n) => (
      <span key={n} className="shrink-0 rounded-[5px] soft bg-warn/15 px-1.5 font-sans text-[11px] font-semibold leading-[18px] text-warn">
        {n === 'tor' ? 'Tor' : 'VPN'}
      </span>
    ))}
  </>
)

/** Una IP de título: su país al lado, y a la derecha si es de Tor o de una VPN y qué fama tiene. */
export const IpTitle = ({ ip, o }: { ip: string; o: Origin }) => (
  <span className="flex min-h-8 flex-wrap items-center gap-x-2.5 gap-y-1.5">
    <span className="min-w-0 break-all">{ip}</span>
    {o.place && <span role="img" aria-label={country(o.place.cc)} title={country(o.place.cc)} className="flex"><Flag cc={o.place.cc} className="h-[16px] w-[22px] rounded-[3.5px]" /></span>}
    <span className="flex flex-wrap items-center gap-1.5 tracking-normal sm:ml-auto">
      <NetChips nets={o.nets} />
      <ScoreChip ip={ip} />
    </span>
  </span>
)

/** Una IP y, al lado, su puntaje y si es de una VPN o de Tor. */
export const Ip = ({ ip, nets, agent }: { ip: string; nets: ('tor' | 'vpn')[]; /** Para marcar lo que no mueve una persona */ agent?: string }) => (
  <span className="inline-flex min-w-0 max-w-full items-center gap-2">
    <span className="truncate">
      <Mono>{ip}</Mono>
    </span>
    <IpScore ip={ip} />
    <NetChips nets={nets} />
    {agent && <RobotMark agent={agent} />}
  </span>
)

const Fame = ({ ip }: { ip?: string | null }) => {
  const r = useReputation(ip)
  return r && <Prop label={tr('Reputación', 'Reputation')}><ReputationAbout r={r} /></Prop>
}

/** Qué fama tiene una IP, dónde está y quién le da internet, en el detalle de algo. */
export const FromProps = ({ o, internet }: { o: Origin & { ip?: string | null }; /** Lo que se puede hacer con el proveedor */ internet?: ReactNode }) => (
  <>
    <Fame ip={o.ip} />
    {o.place && (
      <Prop label={tr('Desde', 'From')}>
        <Flag cc={o.place.cc} /> <span className="pl-1">{[o.place.city, country(o.place.cc)].filter(Boolean).join(', ')}</span>
      </Prop>
    )}
    {o.isp && (
      <Prop label="Internet">
        <span className="flex items-center gap-1">
          <span className="min-w-0 flex-1">
            {o.isp} {o.asn && <span className="pl-1 text-ink-3">AS{o.asn}</span>}
          </span>
          {internet}
        </span>
      </Prop>
    )}
    {(o.vpn || o.nets.includes('vpn')) && <Prop label="VPN">{o.vpn ?? <span className="text-ink-3">{tr('No se sabe cuál', 'Unknown which')}</span>}</Prop>}
  </>
)

/** Una lista a un archivo CSV. */
export function Download({ onClick, disabled }: { onClick: () => unknown; disabled?: boolean }) {
  const [busy, setBusy] = useState(false)
  const go = async () => {
    setBusy(true)
    try {
      await onClick()
    } catch (e) {
      toast((e as Error).message, true)
    }
    setBusy(false)
  }
  return (
    <button
      type="button"
      aria-label={tr('Descargar la lista', 'Download the list')}
      title={tr('Descargar la lista (CSV)', 'Download the list (CSV)')}
      disabled={disabled || busy}
      onClick={() => void go()}
      className="grid h-8 w-8 shrink-0 place-items-center rounded-md text-ink-3 transition-colors enabled:hover:bg-fill/[.07] enabled:hover:text-ink disabled:opacity-35"
    >
      <svg viewBox="0 0 16 16" aria-hidden className="h-4 w-4 fill-none stroke-current stroke-[1.5]" strokeLinecap="round" strokeLinejoin="round">
        <path d="M8 2.5v7.6M4.9 7.2 8 10.3l3.1-3.1M2.8 13.3h10.4" />
      </svg>
    </button>
  )
}

/** Opciones de un filtro: la que no filtra, las que hay (con cuántos, si se sabe) y la elegida aunque ya no haya. */
export const choices = (any: string, list: { name: string; count?: number }[], value: string, name = (id: string) => id): Option[] => [
  ['', any],
  ...(value && !list.some((c) => c.name === value) ? [...list, { name: value, count: list[0]?.count === undefined ? undefined : 0 }] : list).map(
    (c): Option => [c.name, name(c.name), c.count],
  ),
]
export const flagOf = (cc: string) => <Flag cc={cc} />

/** La celda que no se mueve en una tabla de `SideScroll`: necesita su propio fondo. */
export const FIXED = 'sticky left-0 z-10 bg-page transition-shadow group-data-[moved]/table:shadow-[1px_0_0_var(--edge)]'
/** Una tabla más ancha que la página. En celular llega al borde de la pantalla: así se nota que sigue. */
export function SideScroll({ className = '', children }: { className?: string; children: ReactNode }) {
  const box = useRef<HTMLDivElement>(null)
  const measure = () => {
    const el = box.current!
    el.toggleAttribute('data-moved', el.scrollLeft > 0)
    el.parentElement!.toggleAttribute('data-more', el.scrollWidth - el.clientWidth - el.scrollLeft > 4)
  }
  useEffect(() => {
    const seen = new ResizeObserver(measure)
    seen.observe(box.current!)
    // las filas cambian de ancho con lo que traen
    for (const el of box.current!.children) seen.observe(el)
    return () => seen.disconnect()
  }, [])
  return (
    // `isolate`: la columna fija queda por debajo de las pestañas de la página
    <div className={`group/side relative isolate max-sm:-mr-5 ${className}`}>
      <div ref={box} className="group/table overflow-x-auto" onScroll={measure}>
        {children}
      </div>
      {/* se desvanece mientras quede algo por ver a la derecha */}
      <i aria-hidden className="pointer-events-none absolute inset-y-0 right-0 z-20 w-14 bg-linear-to-l from-page to-transparent opacity-0 transition-opacity group-data-[more]/side:opacity-100" />
    </div>
  )
}

/** Abre el panel de filtros; dice cuántos hay puestos. */
export const FilterButton = ({ count, onClick }: { count: number; onClick: () => void }) => (
  <button
    type="button"
    onClick={onClick}
    className={`-mx-1 flex h-8 shrink-0 items-center gap-1.5 rounded-md px-2 text-[13px] transition-colors hover:bg-fill/[.07] ${count ? 'font-medium text-accent' : 'text-ink-3 hover:text-ink'}`}
  >
    <svg viewBox="0 0 20 20" aria-hidden className="h-4 w-4 fill-none stroke-current stroke-[1.6]" strokeLinecap="round">
      <path d="M3 5.5h14M5.5 10h9M8.3 14.5h3.4" />
    </svg>
    {tr('Filtros', 'Filters')}
    {count > 0 && ` · ${count}`}
  </button>
)

/** La bandera de `CO`, como en Mapas: un SVG con las esquinas redondeadas. */
export const Flag = ({ cc, className = 'h-[14px] w-[19px] rounded-[3px]' }: { cc: string; className?: string }) => (
  <span
    aria-hidden
    className={`inline-block shrink-0 overflow-hidden bg-fill/10 align-[-2px] shadow-[0_0_0_.5px_var(--edge)] ${className}`}
  >
    {/^[A-Z]{2}$/.test(cc) && (
      <img
        src={`${ROOT}flags/${cc.toLowerCase()}.svg`}
        alt=""
        className="h-full w-full object-cover"
        onError={(e) => (e.currentTarget.hidden = true)}
      />
    )}
  </span>
)

/** Un número que se guarda al salir del campo. */
export function NumberField(p: {
  label: string
  value: number | null
  min: number
  max?: number
  placeholder?: string
  className?: string
  onSave: (n: number | null) => void
}) {
  const [text, setText] = useState(p.value ? String(p.value) : '')
  return (
    <Field
      inputMode="numeric"
      disabled={!canEdit()}
      aria-label={p.label}
      placeholder={p.placeholder}
      className={`w-28 rounded-md px-2 text-right hover:bg-fill/[.07] focus:bg-fill/[.1] ${p.className ?? ''}`}
      value={text}
      onChange={(e) => setText(e.target.value.replace(/\D/g, '').slice(0, 7))}
      onBlur={() => {
        const n = Number(text) || null
        if (n === p.value) return
        // vacío solo vale donde se puede quedar sin número
        if (n === null ? p.placeholder : n >= p.min && n <= (p.max ?? 1_000_000)) p.onSave(n)
        else setText(p.value ? String(p.value) : '')
      }}
      onKeyDown={(e) => e.key === 'Enter' && e.currentTarget.blur()}
    />
  )
}

/** Ajustes que quien solo ve mira sin poder tocarlos. */
export const Locked = ({ children }: { children: ReactNode }) => (
  <fieldset disabled={!canEdit()} className="contents">
    {children}
  </fieldset>
)

export const Setting = ({ label, children }: { label: ReactNode; children: ReactNode }) => (
  <div className="flex min-h-11 flex-wrap items-center justify-between gap-x-4 gap-y-1 py-1 text-[14px]">
    <span className="text-ink-3">{label}</span>
    {children}
  </div>
)
