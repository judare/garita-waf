import { useState } from 'react'
import { flip, many, type Search } from '../api'
import { kindName, number } from '../format'
import { barDate, CARD } from '../kit'
import { tr } from '../lang'
import { curve, Periods } from './HoneypotComb'

/** Lo que pasa los mismos filtros de la lista, por tramos, y lo mismo del período anterior. */
export type Trend = { from: number; step: number; now: number[]; before: number[] | null; kinds: { name: string; count: number; before: number | null }[] }

const PERIODS = [['24', tr('Hoy', 'Today')], ['168', tr('Semana', 'Week')], ['', tr('Mes', 'Month')]] as const
const sum = (list: number[]) => list.reduce((a, b) => a + b, 0)

/** Más ataques, en rojo; menos, en verde. Sin período anterior no se inventa. */
function Change({ now, before, small }: { now: number; before: number | null; small?: boolean }) {
  if (before === null) return null
  const pct = before ? Math.round((now / before - 1) * 100) : null
  const size = small ? 'text-[12px]' : 'text-[15px] font-semibold'
  if (pct === null) return <span className={`${size} text-ink-3`}>{now ? tr('nuevo', 'new') : ''}</span>
  if (!pct) return <span className={`${size} text-ink-3`}>{tr('igual', 'same')}</span>
  return (
    <span className={`${size} whitespace-nowrap tabular-nums ${pct > 0 ? 'text-bad' : 'text-good'}`}>
      {pct > 0 ? '↑' : '↓'} {number(Math.abs(pct))}{tr(' %', '%')}
    </span>
  )
}

/** La línea de ahora y, punteada, la de antes. Un tramo se señala, y al tocarlo se acerca a él. */
function Lines({ trend: t, at, onAt, onZoom, when }: { trend: Trend; at: number | null; onAt: (i: number | null) => void; onZoom: (i: number) => void; when: (i: number) => string }) {
  const max = Math.max(1, ...t.now, ...(t.before ?? []))
  const gaps = Math.max(1, t.now.length - 1)
  const y = (n: number) => 97 - (n / max) * 92
  const path = curve(t.now.map(y))
  const i = at ?? t.now.length - 1
  const left = `${t.now.length > 1 ? (i / gaps) * 100 : 100}%`
  /** Cada tramo ya es de minutos: no hay más adentro */
  const zoom = t.step >= 3_600_000
  return (
    <div className="relative h-[150px] touch-pan-y text-bad" onPointerLeave={() => onAt(null)}>
      <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden className="absolute inset-0 h-full w-full overflow-visible">
        <defs>
          <linearGradient id="attacks-area" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0" stopColor="currentColor" stopOpacity=".18" />
            <stop offset="1" stopColor="currentColor" stopOpacity="0" />
          </linearGradient>
        </defs>
        {t.before && <path d={curve(t.before.map(y))} className="stroke-ink-4" fill="none" strokeWidth="1.5" strokeDasharray="3 4" vectorEffect="non-scaling-stroke" />}
        <path d={`${path}L100 100L0 100Z`} fill="url(#attacks-area)" />
        <path d={path} fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
      </svg>
      {at !== null && <i aria-hidden className="absolute inset-y-0 w-px bg-fill/20" style={{ left }} />}
      <i aria-hidden className="absolute h-2 w-2 -translate-x-1/2 -translate-y-1/2 rounded-full bg-bad" style={{ left, top: `${y(t.now[i] ?? 0)}%` }} />
      <div className="absolute inset-0 overflow-hidden">
        {t.now.map((n, k) => (
          <button
            key={k}
            type="button"
            aria-label={`${when(k)}: ${number(n)}`}
            onPointerEnter={() => onAt(k)}
            onFocus={() => onAt(k)}
            onBlur={() => onAt(null)}
            onClick={() => zoom && n && onZoom(k)}
            className={`absolute inset-y-0 !outline-none ${zoom && n ? '' : 'cursor-default'}`}
            style={{ left: `${((k - 0.5) / gaps) * 100}%`, width: `${100 / gaps}%` }}
          />
        ))}
      </div>
    </div>
  )
}

/** De más a menos, el mismo rojo se va apagando. */
const tone = (i: number) => `color-mix(in oklab, var(--heat) ${Math.max(20, 100 - i * 17)}%, var(--heat-off))`

const TOP = 6
/** Cuántos, cuándo y qué intentaban. Un tipo o un tramo, al tocarlo, filtra la lista. */
export function AttackSummary({ trend: t, search, onSearch }: { trend: Trend; search: Search; onSearch: (s: Partial<Search>) => void }) {
  const [over, setAt] = useState<number | null>(null)
  // al cambiar de período puede haber menos tramos
  const at = over !== null && over < t.now.length ? over : null
  const [all, setAll] = useState(false)
  const before = t.before && sum(t.before)
  const when = barDate(t.from, t.step)
  const end = t.from + t.now.length * t.step
  const now = at === null ? sum(t.now) : t.now[at]!
  const old = at === null ? before : (t.before?.[at] ?? null)
  const kinds = Math.max(1, sum(t.kinds.map((k) => k.count)))
  const share = (n: number) => `${n && n / kinds < 0.01 ? '<1' : Math.round((n / kinds) * 100)}${tr(' %', '%')}`
  const last = (!search.at && { '24': tr('las 24 h anteriores', 'the previous 24 h'), '168': tr('los 7 días anteriores', 'the previous 7 days') }[search.hours]) || tr('el rato anterior', 'the time before')
  const what = search.action === 'blocked' ? tr('causaron un bloqueo', 'caused a block') : tr('ataques', 'attacks')
  return (
    <section aria-label={tr('Resumen', 'Summary')} className={`${CARD} mt-6 grid lg:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)]`}>
      <div className="flex min-w-0 flex-col px-7 pb-5 pt-6 max-sm:px-5">
        <div className="flex items-start gap-3">
          <p className="min-w-0 flex-1 truncate text-[14px] font-medium leading-5 text-ink-2">{at === null ? tr('Ataques', 'Attacks') : when(at)}</p>
          <Periods options={PERIODS} value={search.at ? null : (search.hours as '24')} onChange={(hours) => onSearch({ hours, at: '' })} />
        </div>
        <p className="flex items-baseline gap-3">
          <span className="text-[56px] font-bold leading-[64px] tracking-[-0.045em] tabular-nums max-sm:text-[44px] max-sm:leading-[52px]">{number(now)}</span>
          <Change now={now} before={old} />
        </p>
        <p className="text-[13.5px] leading-5 text-ink-3">
          {old === null ? what : at === null ? tr(`${what}, frente a ${number(old)} en ${last}`, `${what}, against ${number(old)} in ${last}`) : tr(`${what}, antes ${number(old)}`, `${what}, ${number(old)} before`)}
        </p>
        <div className="mt-auto pt-6">
          <Lines trend={t} at={at} onAt={setAt} when={when} onZoom={(i) => (setAt(null), onSearch({ at: `${t.from + i * t.step}-${t.from + (i + 1) * t.step}`, hours: '' }))} />
          <p className="flex justify-between gap-3 pt-2 text-[12.5px] leading-5 text-ink-4">
            <span>{when(0)}</span>
            {t.before && (
              <span className="flex items-center gap-1.5">
                <svg viewBox="0 0 16 2" aria-hidden className="h-0.5 w-4 stroke-current"><path d="M0 1h16" strokeWidth="1.5" strokeDasharray="3 3" /></svg>
                {tr('antes', 'before')}
              </span>
            )}
            <span>{end < Date.now() - t.step ? when(t.now.length) : tr('ahora', 'now')}</span>
          </p>
        </div>
      </div>

      <div className="flex min-w-0 flex-col px-7 pb-5 pt-6 max-lg:border-t max-lg:border-fill/[.09] max-sm:px-5 lg:border-l lg:border-fill/[.09]">
        <h2 className="text-[14px] font-medium leading-5 text-ink-2">{tr('Qué intentaban', 'What they tried')}</h2>
        {!t.kinds.length && <p className="pt-3 text-[13.5px] text-ink-3">{tr('Nada en este período', 'Nothing in this period')}</p>}
        <div aria-hidden className="mt-4 flex h-7 gap-0.5 empty:hidden">
          {t.kinds.map((k, i) => {
            if (!k.count) return null
            // el aviso no se sale de la tarjeta: al final abre hacia la izquierda
            const middle = (sum(t.kinds.slice(0, i).map((b) => b.count)) + k.count / 2) / kinds
            // `before` cubre también el espacio entre dos franjas
            return <i key={k.name} data-tip={`${kindName(k.name)} · ${number(k.count)} · ${share(k.count)}`} className={`tip min-w-[5px] not-italic transition-[filter] before:absolute before:-inset-x-px before:inset-y-0 first:rounded-l-[8px] last:rounded-r-[8px] hover:brightness-125 ${middle > 0.75 ? 'tip-end' : middle < 0.25 ? 'tip-start' : ''}`} style={{ flex: k.count / kinds, background: tone(i) }} />
          })}
        </div>
        <ul className="pt-3">
          {(all ? t.kinds : t.kinds.slice(0, TOP)).map((k, i) => {
            const on = many(search.kind).includes(k.name)
            return (
              <li key={k.name}>
                <button type="button" aria-pressed={on} onClick={() => onSearch({ kind: flip(search.kind, k.name) })} className={`-mx-2.5 flex h-9 w-[calc(100%+20px)] items-center gap-3 rounded-[8px] px-2.5 text-left text-[13.5px] transition-colors ${on ? 'soft bg-accent/15' : 'hover:bg-fill/[.04]'}`}>
                  <i aria-hidden className="h-2.5 w-2.5 shrink-0 rounded-[3px]" style={{ background: tone(i) }} />
                  <span className="min-w-0 flex-1 truncate">{kindName(k.name)}</span>
                  <Change small now={k.count} before={k.before} />
                  <span className="w-10 whitespace-nowrap text-right tabular-nums text-ink-3">{share(k.count)}</span>
                  <span className="min-w-9 text-right font-medium tabular-nums">{number(k.count)}</span>
                </button>
              </li>
            )
          })}
        </ul>
        {t.kinds.length > TOP && <button type="button" onClick={() => setAll(!all)} className="mt-auto self-start pt-2 text-[13px] text-accent">{all ? tr('Ver menos', 'See less') : tr(`Ver ${t.kinds.length - TOP} más`, `See ${t.kinds.length - TOP} more`)}</button>}
      </div>
    </section>
  )
}
