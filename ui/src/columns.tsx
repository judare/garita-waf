import { useLayoutEffect, useMemo, useRef, useState, type CSSProperties, type KeyboardEvent, type ReactNode } from 'react'
import { flip, many } from './api'
import { number } from './format'
import { Chip, Field } from './kit'
import { LOCALE, tr } from './lang'

/** Un filtro que ya tiene la página: el menú de la columna usa el mismo. */
export type Pick = { on: string; options: { name: string; count?: number }[]; toggle: (name: string) => void; clear: () => void }
/** Lo que se puede hacer desde el encabezado de una columna. */
export type Head<T> = {
  id: string
  label: string
  right?: boolean
  /** Por qué dato se ordena, y cómo se dice el orden. Sin él no se ordena */
  by?: (r: T) => string | number | null | undefined
  order?: 'text' | 'number' | 'time'
  /** A qué opciones pertenece cada fila: por ellas se filtra lo que ya se cargó */
  of?: (r: T) => (string | null | undefined)[]
  /** Las opciones, en su orden. Sin ellas, las que más se repiten primero */
  list?: string[]
  name?: (option: string) => string
  icon?: (option: string) => ReactNode
}

export type Sort = { id: string; up: boolean }
export type View = ReturnType<typeof useView>

/** Cómo se ve una tabla: su orden, lo que se filtra en ella y las columnas ocultas, que se recuerdan en este navegador. `natural` es la columna por la que ya viene ordenada, de mayor a menor. */
export function useView(table: string, natural = '') {
  const kept = `waf.columns.${table}`
  const [sort, setSort] = useState<Sort | null>(null)
  const [only, setOnly] = useState<Record<string, string>>({})
  const [hidden, setHidden] = useState(() => localStorage.getItem(kept) ?? '')
  const hide = (ids: string) => {
    if (ids) localStorage.setItem(kept, ids)
    else localStorage.removeItem(kept)
    setHidden(ids)
  }
  return {
    sort: sort ?? (natural ? { id: natural, up: false } : null),
    /** Está en otro orden que el de siempre */
    sorted: !!sort,
    setSort: (to: Sort | null) => setSort(to && to.id === natural && !to.up ? null : to),
    only,
    setOnly: (id: string, value: string) => setOnly((old) => Object.fromEntries(Object.entries({ ...old, [id]: value }).filter(([, v]) => v))),
    hidden,
    hide,
    /** Hace falta tener todas las filas, no solo las primeras */
    on: !!sort || Object.keys(only).length > 0,
  }
}

const passes = <T,>(h: Head<T>, wanted: string, r: T) => {
  const has = h.of!(r)
  return many(wanted).some((w) => has.includes(w))
}
const filtered = <T,>(rows: T[], heads: Head<T>[], only: Record<string, string>) => {
  const on = heads.filter((h) => h.of && only[h.id])
  return on.length ? rows.filter((r) => on.every((h) => passes(h, only[h.id]!, r))) : rows
}
const words = new Intl.Collator(LOCALE, { numeric: true, sensitivity: 'base' })

/** Las filas con el orden y los filtros de sus encabezados. Lo que no tiene el dato va siempre al final. */
export function arrange<T>(view: Order, heads: Head<T>[], rows: T[]): T[] {
  const list = filtered(rows, heads, view.only)
  const by = view.sorted ? heads.find((h) => h.id === view.sort?.id)?.by : undefined
  if (!by) return list
  const none = (v: unknown) => v === null || v === undefined || v === ''
  const turn = view.sort!.up ? 1 : -1
  const order = (a: unknown, b: unknown) => (typeof a === 'number' && typeof b === 'number' ? a - b : words.compare(String(a), String(b)))
  return list
    .map((r) => ({ r, v: by(r) }))
    .sort((a, b) => (none(a.v) || none(b.v) ? Number(none(a.v)) - Number(none(b.v)) : turn * order(a.v, b.v)))
    .map(({ r }) => r)
}
type Order = { only: Record<string, string>; sorted: boolean; sort: Sort | null }

/** Los filtros puestos desde los encabezados, para quitarlos. */
export const ViewChips = <T,>({ view, heads }: { view: View; heads: Head<T>[] }) =>
  heads.flatMap((h) =>
    many(view.only[h.id]).map((v) => (
      <Chip key={h.id + v} on onClick={() => view.setOnly(h.id, flip(view.only[h.id], v))}>
        {h.label}: {h.name?.(v) ?? v} ×
      </Chip>
    )),
  )

const ORDERS = {
  text: [tr('De la A a la Z', 'A to Z'), tr('De la Z a la A', 'Z to A')],
  number: [tr('De menor a mayor', 'Lowest first'), tr('De mayor a menor', 'Highest first')],
  time: [tr('Lo más antiguo primero', 'Oldest first'), tr('Lo más reciente primero', 'Newest first')],
} as const

/** El encabezado de una columna: al tocarlo se ordena, se filtra o se oculta. */
export function HeadCell<T>({ h, heads, view, rows, pick, stays, className, style, inner = '' }: { h: Head<T>; /** Todas las de la tabla */ heads: Head<T>[]; view: View; /** Sin filtrar: de aquí salen las opciones */ rows: T[]; pick?: Pick; /** No se puede ocultar */ stays?: boolean; className: string; style?: CSSProperties; /** Del texto */ inner?: string }) {
  const [open, setOpen] = useState(false)
  const button = useRef<HTMLButtonElement>(null)
  const was = useRef(false)
  const sorted = view.sort?.id === h.id ? view.sort : null
  const active = !!(pick?.on || view.only[h.id])
  const nothing = !h.by && !h.of && !pick && stays
  return (
    <th scope="col" style={style} aria-sort={sorted ? (sorted.up ? 'ascending' : 'descending') : undefined} className={className}>
      {nothing ? (
        h.label
      ) : (
        <button
          ref={button}
          type="button"
          aria-haspopup="dialog"
          aria-expanded={open}
          // si ya estaba abierto, este mismo clic lo cierra: no se vuelve a abrir
          onPointerDown={() => (was.current = open)}
          onClick={() => (setOpen(!was.current), (was.current = false))}
          className={`group/head relative -my-1 rounded-[6px] py-1 transition-colors hover:text-ink aria-expanded:text-ink ${active ? 'font-medium text-accent' : sorted && view.sorted ? 'font-medium text-ink' : ''} ${inner}`}
        >
          {h.label}
          <svg viewBox="0 0 12 12" aria-hidden className={`pointer-events-none absolute left-full top-1/2 ml-px h-[11px] w-[11px] -translate-y-1/2 fill-none stroke-current stroke-[1.6] transition-opacity ${(sorted && view.sorted) || active || open ? '' : 'opacity-0 group-hover/head:opacity-70 group-focus-visible/head:opacity-70'}`} strokeLinecap="round" strokeLinejoin="round">
            <path d={sorted && view.sorted ? (sorted.up ? 'M6 10V2.500M3 5.300l3-3 3 3' : 'M6 2v7.500M3 6.700l3 3 3-3') : 'm3 4.500 3 3 3-3'} />
          </svg>
        </button>
      )}
      {open && <HeadMenu h={h} heads={heads} view={view} rows={rows} pick={pick} stays={stays} from={button.current!} onClose={() => setOpen(false)} />}
    </th>
  )
}

const Check = ({ on }: { on: boolean }) => (
  <svg viewBox="0 0 12 12" aria-hidden className={`h-3 w-3 shrink-0 fill-none stroke-accent stroke-[1.9] ${on ? '' : 'opacity-0'}`} strokeLinecap="round" strokeLinejoin="round">
    <path d="m2 6.400 2.600 2.600 5.400-6" />
  </svg>
)
const ROW = 'flex min-h-8 w-full items-center gap-2.5 rounded-[9px] px-2.5 text-left text-[13.5px] outline-none hover:bg-fill/[.08] focus-visible:bg-fill/[.08]'
/** Con más opciones sale un buscador. */
const FEW = 8

function HeadMenu<T>({ h, heads, view, rows, pick, stays, from, onClose }: { h: Head<T>; heads: Head<T>[]; view: View; rows: T[]; pick?: Pick; stays?: boolean; from: HTMLElement; onClose: () => void }) {
  const box = useRef<HTMLDivElement>(null)
  const close = useRef(onClose)
  close.current = onClose
  const [q, setQ] = useState('')
  /** Bajo su columna, aunque la tabla se mueva: al filtrar sale la etiqueta arriba o se encoge de lado. */
  const place = () => {
    const el = box.current!
    const at = from.getBoundingClientRect()
    if (at.bottom < 0 || at.top > innerHeight || at.right < 0 || at.left > innerWidth) return close.current()
    el.style.left = `${Math.max(12, Math.min(h.right ? at.right - el.offsetWidth + 10 : at.left - 10, innerWidth - el.offsetWidth - 12))}px`
    el.style.top = `${at.bottom + 6}px`
    // la lista se acorta para caber en la pantalla
    el.style.maxHeight = `${Math.max(220, innerHeight - at.bottom - 18)}px`
  }
  useLayoutEffect(() => {
    const el = box.current!
    el.showPopover()
    el.querySelector<HTMLElement>('button')?.focus({ preventScroll: true })
    const wide = innerWidth
    const moved = (e: Event) => !el.contains(e.target as Node) && place()
    // en celular el teclado cambia el alto: no es motivo para cerrarlo
    const resized = () => innerWidth !== wide && close.current()
    addEventListener('scroll', moved, true)
    addEventListener('resize', resized)
    return () => {
      removeEventListener('scroll', moved, true)
      removeEventListener('resize', resized)
    }
  }, [])
  useLayoutEffect(place)

  const on = pick?.on ?? view.only[h.id] ?? ''
  const options = useMemo(() => {
    if (pick) return pick.options
    if (!h.of) return []
    const count = new Map<string, number>((h.list ?? []).map((name) => [name, 0]))
    // cuántas quedarían con los demás filtros
    for (const r of filtered(rows, heads.filter((x) => x.id !== h.id), view.only)) for (const v of h.of(r)) if (v) count.set(v, (count.get(v) ?? 0) + 1)
    const all = [...count].map(([name, count]) => ({ name, count }))
    return h.list ? all : all.sort((a, b) => b.count - a.count)
  }, [pick, h, heads, rows, view.only])
  const name = (v: string) => h.name?.(v) ?? v
  const all: Pick['options'] = [...options, ...many(on).filter((v) => !options.some((o) => o.name === v)).map((v) => ({ name: v }))]
  const word = q.trim().toLowerCase()
  const shown = word ? all.filter((o) => name(o.name).toLowerCase().includes(word)) : all
  const toggle = (v: string) => (pick ? pick.toggle(v) : view.setOnly(h.id, flip(on, v)))
  const sorted = view.sort?.id === h.id ? view.sort : null
  const hidden = many(view.hidden)
  const line = <hr className="mx-2.5 my-1.5 shrink-0 border-fill/[.09]" />
  const onKeyDown = (e: KeyboardEvent) => {
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key]
    if (!step) return
    e.preventDefault()
    const list = [...box.current!.querySelectorAll<HTMLElement>('button, input')]
    list[(list.indexOf(document.activeElement as HTMLElement) + step + list.length) % list.length]?.focus()
  }
  return (
    <div
      ref={box}
      popover="auto"
      role="dialog"
      aria-label={h.label}
      onKeyDown={onKeyDown}
      onToggle={(e) => e.newState === 'closed' && onClose()}
      className="fixed bottom-auto right-auto m-0 w-[264px] flex-col overflow-hidden whitespace-normal rounded-[14px] bg-panel p-1.5 text-left font-normal text-ink shadow-[0_0_0_.5px_var(--edge),0_24px_60px_var(--shade)] open:flex open:animate-menu"
    >
      {h.by &&
        ((h.order ?? 'text') === 'text' ? [true, false] : [false, true]).map((up) => {
          const mine = !!sorted && sorted.up === up
          return (
            <button key={String(up)} type="button" aria-pressed={mine} onClick={() => (view.setSort(mine ? null : { id: h.id, up }), onClose())} className={`${ROW} shrink-0`}>
              <Check on={mine} />
              {ORDERS[h.order ?? 'text'][up ? 0 : 1]}
            </button>
          )
        })}
      {(h.of || pick) && (
        <>
          {h.by && line}
          {all.length > FEW && (
            <div className="mx-1 mb-1 shrink-0 rounded-[9px] bg-fill/[.06] px-2.5">
              <Field type="search" className="w-full !text-[13.5px]" placeholder={tr('Buscar', 'Search')} value={q} onChange={(e) => setQ(e.target.value)} />
            </div>
          )}
          <div className="max-h-[272px] min-h-0 overflow-y-auto overscroll-contain">
            {shown.map((o) => {
              const mine = many(on).includes(o.name)
              return (
                <button key={o.name} type="button" aria-pressed={mine} onClick={() => toggle(o.name)} className={ROW}>
                  <Check on={mine} />
                  {h.icon?.(o.name)}
                  <span className="min-w-0 flex-1 truncate" title={name(o.name)}>{name(o.name)}</span>
                  {o.count !== undefined && <span className="text-[12.5px] tabular-nums text-ink-4">{number(o.count)}</span>}
                </button>
              )
            })}
            {!shown.length && <p className="px-2.5 py-2 text-[13px] text-ink-4">{tr('Nada por filtrar', 'Nothing to filter')}</p>}
          </div>
          {on && (
            <button type="button" onClick={() => (pick ? pick.clear() : view.setOnly(h.id, ''))} className={`${ROW} shrink-0 text-accent`}>
              <Check on={false} />
              {tr('Quitar filtro', 'Clear filter')}
            </button>
          )}
        </>
      )}
      {(!stays || hidden.length > 0) && (h.by || h.of || pick) && line}
      {!stays && (
        <button type="button" onClick={() => (onClose(), view.setOnly(h.id, ''), view.hide([...hidden, h.id].join('\n')))} className={`${ROW} shrink-0`}>
          <Check on={false} />
          {tr('Ocultar columna', 'Hide column')}
        </button>
      )}
      {hidden.length > 0 && (
        <button type="button" onClick={() => (onClose(), view.hide(''))} className={`${ROW} shrink-0`}>
          <Check on={false} />
          {tr(`Mostrar las ocultas (${hidden.length})`, `Show hidden ones (${hidden.length})`)}
        </button>
      )}
    </div>
  )
}

/** Cuántas filas se dibujan cuando hay que tenerlas todas. */
export const DRAWN = 200
/** Cuántas van: vuelve al principio cuando cambia lo que se busca. */
export function useDrawn(key: string) {
  const [state, set] = useState({ key, n: DRAWN })
  const n = state.key === key ? state.n : DRAWN
  return [n, () => set({ key, n: n + DRAWN })] as const
}
