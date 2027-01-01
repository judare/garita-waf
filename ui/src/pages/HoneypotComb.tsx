import { useEffect, useMemo, useState } from 'react'
import { ago, number, plural } from '../format'
import { DECOYS, type Visit, type Visits } from '../honeypot'
import { TECH } from '../honeypotTech'
import { Flag } from '../kit'
import { tr } from '../lang'

/** Filas del panal: 18 celdas, una por señuelo */
const ROWS = [5, 4, 5, 4]
const [WIDE, TALL] = [104, 90]
const PLACES = ROWS.flatMap((n, row) => Array.from({ length: n }, (_, i) => ({ x: 60 + i * WIDE + (row % 2 ? WIDE / 2 : 0), y: 66 + row * TALL })))
const MIDDLE = { x: 60 + 2 * WIDE, y: 66 + 1.5 * TALL }
/** Del centro hacia afuera: lo que más atrapa queda en la mitad */
const INWARD = PLACES.toSorted((a, b) => Math.hypot(a.x - MIDDLE.x, a.y - MIDDLE.y) - Math.hypot(b.x - MIDDLE.x, b.y - MIDDLE.y))
const HEX = Array.from({ length: 6 }, (_, i) => `${Math.cos((Math.PI / 3) * i + Math.PI / 6) * 48},${Math.sin((Math.PI / 3) * i + Math.PI / 6) * 48}`).join(' ')

/** `38 h 12 min`: con un poco más de detalle que `lasted`, que aquí es la cifra grande */
function spent(ms: number): [string, string][] {
  const min = Math.floor(ms / 60_000)
  if (min < 1) return [[String(Math.round(ms / 1000)), 's']]
  return min < 60 ? [[String(min), 'min']] : min < 6000 ? [[String(Math.floor(min / 60)), 'h'], [String(min % 60), 'min']] : [[number(Math.floor(min / 60)), 'h']]
}

/** Lo que ha atrapado: cada celda es una tecnología que imita, y se prende cuando alguien cae en ella. */
export function HoneypotComb({ total, decoys, visits, onOpen }: Pick<Visits, 'total' | 'visits'> & { decoys: NonNullable<Visits['decoys']>; onOpen: (id: string) => void }) {
  const cells = useMemo(() => decoys.filter((d) => TECH[d.id]).sort((a, b) => b.count - a.count).slice(0, INWARD.length), [decoys])
  const [over, setOver] = useState<string | null>(null)
  const recent = useMemo(() => visits.filter((v) => v.hostile && Object.keys(v.decoys ?? {}).some((id) => TECH[id])).sort((a, b) => b.last - a.last).slice(0, 6), [visits])
  const [turn, setTurn] = useState(0)
  useEffect(() => {
    if (recent.length < 2 || over) return
    const id = setInterval(() => !document.hidden && setTurn((n) => n + 1), 4000)
    return () => clearInterval(id)
  }, [recent, over])
  const last = recent[turn % recent.length]
  const fell = last && decoyOf(last)
  const seen = cells.find((c) => c.id === over)
  const facts: [number, string, boolean?][] = [
    [total.keys, total.keys === 1 ? tr('llave señuelo entregada', 'decoy key given') : tr('llaves señuelo entregadas', 'decoy keys given')],
    [total.used, total.used === 1 ? tr('usada después', 'used later') : tr('usadas después', 'used later'), true],
    [total.ai ?? 0, total.ai === 1 ? tr('parece una IA', 'looks like an AI') : tr('parecen IA', 'look like AIs')],
  ]

  return (
    <section aria-label={tr('Lo que ha atrapado', 'What it has caught')} className="grid items-center gap-x-12 gap-y-6 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.15fr)]">
      <div className="min-w-0">
        {/* al señalar una celda, habla de ella */}
        <div key={over ?? ''} className="min-h-[148px] animate-page max-sm:min-h-[120px]">
          {seen ? (
            <>
              <p className="text-[64px] font-bold leading-[72px] tracking-[-0.045em] tabular-nums max-sm:text-[48px] max-sm:leading-[56px]">{number(seen.count)}</p>
              <p className="pt-1 text-[19px] leading-7 text-ink-2 max-sm:text-[16px]">
                {seen.count === 1 ? tr('cayó en ', 'fell for ') : tr('cayeron en ', 'fell for ')}
                <b className="font-semibold text-ink">{DECOYS[seen.id]?.[0]}</b>
              </p>
              <p className="truncate text-[14px] leading-6 text-ink-3">{seen.on ? DECOYS[seen.id]?.[1] : tr('Apagado', 'Off')}</p>
            </>
          ) : !total.visits ? (
            <p className="max-w-[9em] text-[44px] font-bold leading-[50px] tracking-[-0.035em] max-sm:text-[34px] max-sm:leading-10">{tr('Nadie ha caído todavía', 'No one has fallen for it yet')}</p>
          ) : (
            <>
              <p className="whitespace-nowrap text-[64px] font-bold leading-[72px] tracking-[-0.045em] tabular-nums max-sm:text-[48px] max-sm:leading-[56px]">
                {spent(total.wasted).map(([n, unit]) => (
                  <span key={unit} className="mr-3 last:mr-0">{n}<span className="pl-1 text-[.5em] font-semibold tracking-[-0.02em] text-ink-3">{unit}</span></span>
                ))}
              </p>
              <p className="pt-1 text-[19px] leading-7 text-ink-2 max-sm:text-[16px]">
                {tr('les hizo perder a ', 'wasted for ')}<b className="font-semibold text-ink">{plural(total.visits, tr('atacante', 'attacker'), tr('atacantes', 'attackers'))}</b>
              </p>
            </>
          )}
        </div>
        <dl className="mt-6 flex flex-wrap gap-x-9 gap-y-4">
          {facts.filter(([n]) => n > 0).map(([n, label, bad]) => (
            <div key={label} className="flex flex-col-reverse">
              <dt className="text-[13px] leading-5 text-ink-3">{label}</dt>
              <dd className={`text-[24px] font-semibold leading-8 tracking-[-0.02em] tabular-nums ${bad ? 'text-bad' : ''}`}>{number(n)}</dd>
            </div>
          ))}
        </dl>
        {last && (
          <button key={last.id} type="button" onClick={() => onOpen(last.id)} className="-ml-3 mt-7 flex max-w-full animate-page items-center gap-2.5 rounded-full px-3 py-2 text-left text-[14px] leading-5 transition-colors hover:bg-fill/[.06]">
            {last.place && <Flag cc={last.place.cc} className="h-[13px] w-[18px] rounded-[3px]" />}
            <span className="truncate">
              <span className="font-medium">{last.ip || tr('IP oculta', 'Hidden IP')}</span>
              <span className="text-ink-3"> {tr('cayó en', 'fell for')} {DECOYS[fell!]?.[0]} · {ago(last.last)}</span>
            </span>
          </button>
        )}
      </div>

      <svg viewBox="0 0 592 402" className="w-full max-w-[640px] justify-self-end overflow-visible max-lg:justify-self-center" onPointerLeave={() => setOver(null)}>
        <defs>
          <linearGradient id="comb-light" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0" stopColor="#fff" stopOpacity=".26" />
            <stop offset=".55" stopColor="#fff" stopOpacity="0" />
            <stop offset="1" stopColor="#000" stopOpacity=".12" />
          </linearGradient>
        </defs>
        {cells.map((c, i) => {
          const { x, y } = INWARD[i]!
          const on = c.count > 0
          const { color } = TECH[c.id]!
          const name = DECOYS[c.id]?.[0] ?? c.id
          return (
            <g key={c.id} transform={`translate(${x} ${y})`}>
              {/* alguien acaba de caer: la celda late */}
              {fell === c.id && !over && <polygon key={turn} points={HEX} aria-hidden fill={color} stroke={color} strokeWidth="14" strokeLinejoin="round" className="animate-caught [transform-box:fill-box] [transform-origin:center]" />}
              <g
                role="img"
                tabIndex={0}
                aria-label={`${name}: ${plural(c.count, tr('atacante', 'attacker'), tr('atacantes', 'attackers'))}`}
                onPointerEnter={() => setOver(c.id)}
                onPointerDown={() => setOver(c.id)}
                onFocus={() => setOver(c.id)}
                onBlur={() => setOver(null)}
                className="animate-cell outline-none [transform-box:fill-box] [transform-origin:center]"
                style={{ animationDelay: `${i * 35}ms` }}
              >
                <g className={`transition-transform duration-300 ease-apple [transform-box:fill-box] [transform-origin:center] ${over === c.id ? 'scale-[1.09]' : ''}`}>
                  <polygon points={HEX} strokeWidth="14" strokeLinejoin="round" className={on ? '' : 'fill-card stroke-card'} style={on ? { fill: color, stroke: color } : undefined} />
                  {on && <polygon points={HEX} strokeWidth="14" strokeLinejoin="round" fill="url(#comb-light)" stroke="none" transform="scale(1.145)" />}
                  <g transform={on ? 'translate(0 -11)' : undefined} className={on ? 'text-white' : 'text-ink-4'}>
                    <Mark id={c.id} />
                  </g>
                  {on && <text y="37" textAnchor="middle" className="fill-white text-[17px] font-semibold tabular-nums">{number(c.count)}</text>}
                </g>
              </g>
            </g>
          )
        })}
      </svg>
    </section>
  )
}

/** El señuelo en que más insistió. */
const decoyOf = (v: Visit) => Object.entries(v.decoys ?? {}).filter(([id]) => TECH[id]).sort((a, b) => b[1] - a[1])[0]?.[0]

function Mark({ id }: { id: string }) {
  const { logo, line, text } = TECH[id]!
  if (text) return <text y="8" textAnchor="middle" className="fill-current font-mono text-[24px] font-bold tracking-[-0.04em]">{text}</text>
  return (
    <svg x="-20" y="-20" width="40" height="40" viewBox="0 0 24 24" aria-hidden className={logo ? 'fill-current' : 'fill-none stroke-current stroke-[1.7]'} strokeLinecap="round" strokeLinejoin="round">
      <path d={logo ?? line} />
    </svg>
  )
}
