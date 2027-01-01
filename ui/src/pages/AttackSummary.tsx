import { useState } from 'react'
import { flip, many, type Search } from '../api'
import { kindName, number } from '../format'
import { barDate, CARD, Segmented } from '../kit'
import { KindIcon } from '../KindIcon'
import { tr } from '../lang'

/** Lo que pasa los mismos filtros de la lista, por tramos, y lo mismo del período anterior. */
export type Trend = { from: number; step: number; now: number[]; before: number[] | null; kinds: { name: string; count: number; before: number | null }[] }

const PERIODS = [['24', '24 h'], ['168', tr('7 días', '7 days')], ['', tr('30 días', '30 days')]] as const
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

const TOP = 6
export function AttackSummary({ trend: t, search, onSearch }: { trend: Trend; search: Search; onSearch: (s: Partial<Search>) => void }) {
  const [over, setAt] = useState<number | null>(null)
  // al cambiar de período puede haber menos barras
  const at = over !== null && over < t.now.length ? over : null
  const [all, setAll] = useState(false)
  const total = sum(t.now)
  const before = t.before && sum(t.before)
  const max = Math.max(1, ...t.now, ...(t.before ?? []))
  const when = barDate(t.from, t.step)
  const end = t.from + t.now.length * t.step
  const most = Math.max(1, ...t.kinds.map((k) => k.count))
  const last = (!search.at && { '24': tr('las 24 h anteriores', 'the previous 24 h'), '168': tr('los 7 días anteriores', 'the previous 7 days') }[search.hours]) || tr('el rato anterior', 'the time before')
  const what = search.action === 'blocked' ? tr('causaron un bloqueo', 'caused a block') : tr('ataques', 'attacks')
  /** Cada barra ya es de minutos: no hay más adentro */
  const zoom = t.step >= 3_600_000
  return (
    <div className="mt-6 grid gap-5 lg:grid-cols-[minmax(0,1fr)_320px]">
      <section aria-label={tr('Evolución', 'Trend')} className={`${CARD} flex min-w-0 flex-col px-5 pb-4 pt-4`}>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <p className="flex items-baseline gap-2.5">
              <span className="text-[34px] font-bold leading-10 tracking-[-0.03em]">{number(at === null ? total : t.now[at]!)}</span>
              <Change now={at === null ? total : t.now[at]!} before={at === null ? before : (t.before?.[at] ?? null)} />
            </p>
            <p className="text-[13px] leading-5 text-ink-3">
              {at !== null
                ? `${when(at)}${t.before ? tr(` · antes ${number(t.before[at]!)}`, ` · before ${number(t.before[at]!)}`) : ''}`
                : before !== null
                  ? tr(`${what}, frente a ${number(before)} en ${last}`, `${what}, against ${number(before)} in ${last}`)
                  : what}
            </p>
          </div>
          <Segmented small label={tr('Período', 'Period')} options={PERIODS} value={(search.at ? 'at' : search.hours) as '24'} onChange={(hours) => onSearch({ hours, at: '' })} />
        </div>
        <div className="mt-auto flex gap-[3px] border-b border-fill/[.14] pt-6" style={{ height: 204 }} onPointerLeave={() => setAt(null)}>
          {t.now.map((n, i) => {
            const old = t.before?.[i] ?? 0
            return (
              <button
                key={i}
                type="button"
                aria-label={`${when(i)}: ${number(n)}`}
                onPointerEnter={() => setAt(i)}
                onFocus={() => setAt(i)}
                onBlur={() => setAt(null)}
                onClick={() => zoom && n && (setAt(null), onSearch({ at: `${t.from + i * t.step}-${t.from + (i + 1) * t.step}`, hours: '' }))}
                className={`relative h-full min-w-0 flex-1 transition-opacity ${zoom && n ? '' : 'cursor-default'} ${at !== null && at !== i ? 'opacity-40' : ''}`}
              >
                {old > 0 && <i aria-hidden className="absolute inset-x-0 bottom-0 mx-auto max-w-9 rounded-t-[4px] bg-fill/[.13]" style={{ height: `${(old / max) * 100}%` }} />}
                {n > 0 && <i aria-hidden className="absolute inset-x-[22%] bottom-0 mx-auto max-w-5 origin-bottom animate-grow-y rounded-t-[4px] bg-bad" style={{ height: `max(2px, ${(n / max) * 100}%)` }} />}
              </button>
            )
          })}
        </div>
        <div className="mt-2 flex items-center justify-between text-[12.5px] text-ink-4">
          <span>{when(0)}</span>
          {t.before && (
            <span className="flex items-center gap-4 text-ink-3">
              <span className="flex items-center gap-1.5"><i aria-hidden className="h-2 w-2 rounded-[2px] bg-bad" />{tr('Ahora', 'Now')}</span>
              <span className="flex items-center gap-1.5"><i aria-hidden className="h-2 w-2 rounded-[2px] bg-fill/25" />{tr('Antes', 'Before')}</span>
            </span>
          )}
          <span>{end < Date.now() - t.step ? when(t.now.length) : tr('ahora', 'now')}</span>
        </div>
      </section>
      <section aria-label={tr('Tipos de ataque', 'Attack types')} className={`${CARD} flex min-w-0 flex-col`}>
        <h2 className="px-5 pb-3 pt-4 text-[17px] font-semibold leading-6 tracking-[-0.01em]">{tr('Tipos de ataque', 'Attack types')}</h2>
        <ul className="space-y-1 px-3 pb-3">
          {(all ? t.kinds : t.kinds.slice(0, TOP)).map((k) => {
            const on = many(search.kind).includes(k.name)
            return (
              <li key={k.name}>
                <button type="button" aria-pressed={on} onClick={() => onSearch({ kind: flip(search.kind, k.name) })} className="relative flex h-9 w-full items-center gap-2.5 overflow-hidden rounded-[8px] px-2.5 text-left text-[13.5px] transition-colors hover:bg-fill/[.03]">
                  <span aria-hidden className={`absolute inset-y-0 left-0 rounded-[8px] ${on ? 'soft bg-accent/15' : 'bg-fill/[.07]'}`} style={{ width: `${(k.count / most) * 100}%` }} />
                  <KindIcon kind={k.name} className="relative h-4 w-4 shrink-0 text-ink-3" />
                  <span className="relative min-w-0 flex-1 truncate">{kindName(k.name)}</span>
                  <span className="relative"><Change small now={k.count} before={k.before} /></span>
                  <span className="relative min-w-7 text-right text-[13px] tabular-nums text-ink-2">{number(k.count)}</span>
                </button>
              </li>
            )
          })}
        </ul>
        {t.kinds.length > TOP && <button type="button" onClick={() => setAll(!all)} className="mt-auto px-5 pb-4 text-left text-[13px] text-accent">{all ? tr('Ver menos', 'See less') : tr(`Ver ${t.kinds.length - TOP} más`, `See ${t.kinds.length - TOP} more`)}</button>}
      </section>
    </div>
  )
}
