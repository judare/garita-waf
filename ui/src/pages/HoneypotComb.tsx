import { useEffect, useMemo, useState } from 'react'
import { number, plural } from '../format'
import { DECOYS, type Visit, type Visits } from '../honeypot'
import { TECH } from '../honeypotTech'
import { canEdit } from '../api'
import { CARD, type Metric } from '../kit'
import { tr } from '../lang'

/** Filas del panal: 22 celdas, para los 21 señuelos */
const ROWS = [6, 5, 6, 5]
const [WIDE, TALL] = [104, 90]
const PLACES = ROWS.flatMap((n, row) => Array.from({ length: n }, (_, i) => ({ x: 60 + i * WIDE + (row % 2 ? WIDE / 2 : 0), y: 66 + row * TALL })))
const MIDDLE = { x: 60 + 2.5 * WIDE, y: 66 + 1.5 * TALL }
/** Del centro hacia afuera: lo que más atrapa queda en la mitad */
const INWARD = PLACES.toSorted((a, b) => Math.hypot(a.x - MIDDLE.x, a.y - MIDDLE.y) - Math.hypot(b.x - MIDDLE.x, b.y - MIDDLE.y))
export const HEX = Array.from({ length: 6 }, (_, i) => `${Math.cos((Math.PI / 3) * i + Math.PI / 6) * 48},${Math.sin((Math.PI / 3) * i + Math.PI / 6) * 48}`).join(' ')

/** Cuántos `+` a lo más: con uno basta, varios dicen que hay de dónde */
const MORE = 4

const PERIODS = [[24, tr('Hoy', 'Today')], [168, tr('Semana', 'Week')], [720, tr('Mes', 'Month')]] as const

/** Hoy, semana o mes, sin caja: no compite con el número. */
export const Periods = <T extends string | number>({ options, value, onChange }: { options: readonly (readonly [T, string])[]; /** `null`: otro rato */ value: T | null; onChange: (value: T) => void }) => (
  <div role="group" aria-label={tr('Período', 'Period')} className="-my-1 -mr-2 flex shrink-0">
    {options.map(([n, name]) => (
      <button key={n} type="button" aria-pressed={value === n} onClick={() => onChange(n)} className={`min-h-7 rounded-full px-2 text-[12.5px] transition-colors ${value === n ? 'font-semibold text-ink' : 'text-ink-4 hover:text-ink-2'}`}>{name}</button>
    ))}
  </div>
)

/** Una línea suave por los puntos, sin pasarse de ellos. */
export function curve(ys: number[]) {
  const step = 100 / Math.max(1, ys.length - 1)
  if (ys.length === 1) return `M0 ${ys[0]}L100 ${ys[0]}`
  return ys.map((y, i) => (i ? `C${(i - 0.5) * step} ${ys[i - 1]} ${(i - 0.5) * step} ${y} ${i * step} ${y}` : `M0 ${y}`)).join('')
}

/** Cuántos por día; al pasar por encima, el número grande es el de ese día. */
function Line({ of, at, onAt }: { of: Metric; at: number | null; onAt: (i: number | null) => void }) {
  const max = Math.max(1, ...of.bars.map((b) => b.value))
  const ys = of.bars.map((b) => 96 - (b.value / max) * 90)
  const path = curve(ys)
  const i = at ?? ys.length - 1
  const left = ys.length > 1 ? `${(i / (ys.length - 1)) * 100}%` : '100%'
  return (
    <div>
      <div
        role="img"
        aria-label={`${of.label}: ${of.value}`}
        className="relative h-[150px] touch-pan-y text-bad"
        onPointerMove={(e) => {
          const box = e.currentTarget.getBoundingClientRect()
          onAt(Math.max(0, Math.min(ys.length - 1, Math.round(((e.clientX - box.left) / box.width) * (ys.length - 1)))))
        }}
        onPointerLeave={() => onAt(null)}
      >
        <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden className="absolute inset-0 h-full w-full overflow-visible">
          <defs>
            <linearGradient id="comb-area" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0" stopColor="currentColor" stopOpacity=".16" />
              <stop offset="1" stopColor="currentColor" stopOpacity="0" />
            </linearGradient>
          </defs>
          <path d={`${path}L100 100L0 100Z`} fill="url(#comb-area)" />
          <path d={path} fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
        </svg>
        {at !== null && <i aria-hidden className="absolute inset-y-0 w-px bg-fill/20" style={{ left }} />}
        <i aria-hidden className="absolute h-2 w-2 -translate-x-1/2 -translate-y-1/2 rounded-full bg-bad" style={{ left, top: `${ys[i]}%` }} />
      </div>
      <p className="flex justify-between pt-2 text-[12.5px] leading-5 text-ink-4">
        <span>{of.when(0)}</span>
        <span>{tr('ahora', 'now')}</span>
      </p>
    </div>
  )
}

/** De apagado a encendido, según cuántos cayeron frente al que más atrapa. */
function heat(count: number, most: number) {
  const pct = Math.round(26 + 74 * Math.sqrt(Math.max(0, count - 1) / Math.max(1, most - 1)))
  return { fill: `color-mix(in oklab, var(--heat) ${pct}%, var(--heat-off))`, ink: pct < 60 ? 'var(--heat-ink)' : '#fff' }
}

/** Lo que ha atrapado: cada celda es un señuelo prendido, y se pone más roja mientras más caen en él. En el borde, dónde agregar los apagados. */
export function HoneypotComb({ total, decoys, visits, onPick, onAdd, chart, facts, period, hours, onHours }: Pick<Visits, 'total' | 'visits'> & { decoys: NonNullable<Visits['decoys']>; chart: Metric; facts: Metric[]; period: string; /** Cuántas muestra la gráfica */ hours: number; onHours: (hours: number) => void; /** Abrir un señuelo */ onPick: (id: string) => void; onAdd: () => void }) {
  const cells = useMemo(() => decoys.filter((d) => TECH[d.id] && d.on).sort((a, b) => b.count - a.count).slice(0, INWARD.length), [decoys])
  // caben todos, prendidos y apagados
  const more = canEdit() ? Math.min(MORE, decoys.filter((d) => TECH[d.id] && !d.on).length, INWARD.length - cells.length) : 0
  const [over, setOver] = useState<string | null>(null)
  const recent = useMemo(() => visits.filter((v) => v.hostile && Object.keys(v.decoys ?? {}).some((id) => TECH[id])).sort((a, b) => b.last - a.last).slice(0, 6), [visits])
  const [at, setAt] = useState<number | null>(null)
  const [turn, setTurn] = useState(0)
  useEffect(() => {
    if (recent.length < 2 || over) return
    const id = setInterval(() => !document.hidden && setTurn((n) => n + 1), 4000)
    return () => clearInterval(id)
  }, [recent, over])
  const last = recent[turn % recent.length]
  const fell = last ? soughtBy(last) : []
  const seen = cells.find((c) => c.id === over)
  const bar = at === null ? undefined : chart.bars[at]
  const [label, big, below] = seen
    ? [DECOYS[seen.id]?.[0], number(seen.count), seen.count === 1 ? tr('atacante cayó aquí', 'attacker fell for it') : tr('atacantes cayeron aquí', 'attackers fell for it')]
    : [chart.label, bar ? bar.text : chart.value, bar ? chart.when(at!) : period]

  return (
    <section aria-label={tr('Lo que ha atrapado', 'What it has caught')} className={`${CARD} grid lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]`}>
      <div className="flex min-w-0 flex-col px-7 pb-6 pt-6 max-sm:px-5">
        {/* al señalar una celda o una barra, habla de ella */}
        <div className="flex items-start gap-3">
          <p className="min-w-0 flex-1 truncate text-[14px] font-medium leading-5 text-ink-2">{label}</p>
          <Periods options={PERIODS} value={hours} onChange={onHours} />
        </div>
        <p className="text-[56px] font-bold leading-[64px] tracking-[-0.045em] tabular-nums max-sm:text-[44px] max-sm:leading-[52px]">{big}</p>
        <p className="truncate text-[13.5px] leading-5 text-ink-3">{below}</p>
        <div className="mt-auto pt-6">
          <Line of={chart} at={at} onAt={setAt} />
        </div>
        <dl className="mt-5 flex flex-wrap gap-x-9 gap-y-3 border-t border-fill/[.09] pt-4">
          {facts.map(({ id, label, value, detail }) => (
            <div key={id} className="min-w-0">
              <dt className="text-[12.5px] leading-5 text-ink-3">{label}</dt>
              <dd className="text-[17px] font-semibold leading-6 tracking-[-0.01em] tabular-nums">
                {value}
                {id === 'keys' && total.used > 0 && <span className="pl-2 text-[12.5px] font-medium tracking-normal text-bad">{detail}</span>}
              </dd>
            </div>
          ))}
        </dl>
      </div>

      <div className="flex min-w-0 items-center justify-center px-6 py-7 max-lg:border-t max-lg:border-fill/[.09] lg:border-l lg:border-fill/[.09]">
      <svg viewBox="0 0 640 402" className="w-full max-w-[560px] overflow-visible" onPointerLeave={() => setOver(null)}>
        {cells.map((c, i) => {
          const { x, y } = INWARD[i]!
          const on = c.count > 0
          const { fill, ink } = heat(c.count, cells[0]!.count)
          const name = DECOYS[c.id]?.[0] ?? c.id
          return (
            <g key={c.id} className="transition-transform duration-500 ease-apple" style={{ transform: `translate(${x}px, ${y}px)` }}>
              {/* laten todas las que buscó, no solo una */}
              {fell.includes(c.id) && !over && <polygon key={turn} points={HEX} aria-hidden style={{ fill, stroke: fill }} strokeWidth="14" strokeLinejoin="round" className="animate-caught [transform-box:fill-box] [transform-origin:center]" />}
              <g
                role="button"
                tabIndex={0}
                aria-label={`${name}: ${plural(c.count, tr('atacante', 'attacker'), tr('atacantes', 'attackers'))}`}
                onPointerEnter={(e) => e.pointerType === 'mouse' && setOver(c.id)}
                onClick={() => onPick(c.id)}
                onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), onPick(c.id))}
                onFocus={() => setOver(c.id)}
                onBlur={() => setOver(null)}
                className="animate-cell cursor-pointer outline-none [transform-box:fill-box] [transform-origin:center]"
                style={{ animationDelay: `${i * 35}ms` }}
              >
                <g className={`transition-transform duration-300 ease-apple [transform-box:fill-box] [transform-origin:center] ${over === c.id ? 'scale-[1.09]' : ''}`}>
                  <polygon points={HEX} strokeWidth="14" strokeLinejoin="round" className={on ? '' : 'fill-card stroke-card day:fill-fill day:stroke-fill day:opacity-[.07]'} style={on ? { fill, stroke: fill } : undefined} />
                  <g transform={on ? 'translate(0 -11)' : undefined} className={on ? '' : 'text-ink-4'} style={on ? { color: ink } : undefined}>
                    <Mark id={c.id} />
                  </g>
                  {on && <text y="37" textAnchor="middle" style={{ fill: ink }} className="text-[17px] font-semibold tabular-nums">{number(c.count)}</text>}
                </g>
              </g>
            </g>
          )
        })}
        {INWARD.slice(cells.length, cells.length + more).map(({ x, y }, i) => (
          <g
            key={`${x} ${y}`}
            role="button"
            tabIndex={i ? -1 : 0}
            aria-label={tr('Agregar señuelo', 'Add a decoy')}
            transform={`translate(${x} ${y})`}
            onPointerEnter={() => setOver(null)}
            onClick={onAdd}
            onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), onAdd())}
            className="group cursor-pointer outline-none"
          >
            <polygon points={HEX} strokeWidth="1.5" strokeDasharray="5 6" strokeLinecap="round" strokeLinejoin="round" className="fill-transparent stroke-fill/20 transition-colors group-hover:fill-fill/[.05] group-hover:stroke-fill/40 group-focus-visible:stroke-accent" />
            <path d="M-9 0H9M0-9V9" strokeWidth="2.2" strokeLinecap="round" className="stroke-fill/30 transition-colors group-hover:stroke-accent" />
          </g>
        ))}
      </svg>
      </div>
    </section>
  )
}

/** Los señuelos que buscó, primero en el que más insistió. */
const soughtBy = (v: Visit) => Object.entries(v.decoys ?? {}).filter(([id]) => TECH[id]).sort((a, b) => b[1] - a[1]).map(([id]) => id)

export function Mark({ id }: { id: string }) {
  const { logo, line, text } = TECH[id]!
  if (text) return <text y="8" textAnchor="middle" className="fill-current font-mono text-[24px] font-bold tracking-[-0.04em]">{text}</text>
  return (
    <svg x="-20" y="-20" width="40" height="40" viewBox="0 0 24 24" aria-hidden className={logo ? 'fill-current' : 'fill-none stroke-current stroke-[1.7]'} strokeLinecap="round" strokeLinejoin="round">
      <path d={logo ?? line} />
    </svg>
  )
}
