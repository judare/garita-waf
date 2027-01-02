import { useEffect, useMemo, useRef, useState } from 'react'
import { api, lookingAt } from '../api'
import { remember, remembered } from '../cache'
import { book } from '../catalog'
import { number, plural } from '../format'
import type { Asked, Visit } from '../honeypot'
import { impactOf, type Impact } from '../impact'
import { Hint } from '../kit'
import { tr } from '../lang'

/** Del más grave al menos. */
export const LEVELS = [
  { id: 'critical', from: 75, name: tr('Crítico', 'Critical'), color: 'bg-[#ff453a] day:bg-[#d70015]' },
  { id: 'high', from: 50, name: tr('Alto', 'High'), color: 'bg-[#ff9230] day:bg-[#d9650a]' },
  { id: 'medium', from: 25, name: tr('Medio', 'Medium'), color: 'bg-[#ffd60a] day:bg-[#b88a00]' },
  { id: 'low', from: 0, name: tr('Bajo', 'Low'), color: 'bg-[#98989d] day:bg-[#8e8e93]' },
] as const
export const levelOf = (n: number) => LEVELS.find((l) => n >= l.from) ?? LEVELS[3]

/** Cuatro barras que se llenan, el número y la palabra: no depende solo del color. */
export function Score({ n }: { n: number }) {
  const level = levelOf(n)
  const full = 4 - LEVELS.indexOf(level)
  return (
    <span className="inline-flex items-center gap-2.5 align-middle leading-5">
      <span aria-hidden className="flex items-end gap-[3px]">
        {[1, 2, 3, 4].map((k) => <i key={k} className={`w-1 rounded-[1.5px] ${k <= full ? level.color : 'bg-fill/15'}`} style={{ height: 2.5 + k * 3.5 }} />)}
      </span>
      <span className="min-w-[17px] text-right font-semibold tabular-nums text-ink">{n}</span>
      <span className="text-ink-3">{level.name}</span>
    </span>
  )
}

/** En la visita: el score y de dónde sale. */
export function ScoreBox({ v }: { v: Visit & { requests: Asked[] } }) {
  const i = useMemo(() => impactOf(v.requests, v.count), [v])
  const first = i.cves[0]
  const said = [
    first && (first.score === null ? first.name : tr(`${first.name}, de ${first.score.toFixed(1).replace('.', ',')}`, `${first.name}, rated ${first.score.toFixed(1)}`)),
    i.cves.length > 1 && tr(`${number(i.cves.length)} CVE distintos`, `${number(i.cves.length)} different CVEs`),
    i.others > 0 && (i.cves.length ? plural(i.others, tr('otra forma', 'other way'), tr('otras formas', 'other ways')) : plural(i.others, tr('forma de atacar', 'way of attacking'), tr('formas de atacar', 'ways of attacking'))),
    plural(i.count, tr('solicitud', 'request'), tr('solicitudes', 'requests')),
  ]
  return (
    <div className="mb-4 flex flex-wrap items-center gap-x-4 gap-y-1 text-[13.5px]">
      <span className="flex items-center gap-1">
        <Score n={i.score} />
        <Hint label="Score">{tr('Qué tan grave fue lo que hizo, de 0 a 100. Hasta 55 por lo peor que intentó, hasta 25 por cuántas cosas distintas y hasta 20 por cuántas solicitudes. Lo peor es la calificación de su CVE más grave.', 'How serious what it did was, from 0 to 100. Up to 55 for the worst it tried, up to 25 for how many different things and up to 20 for how many requests. The worst is the rating of its most serious CVE.')}</Hint>
      </span>
      <span className="text-ink-3">{said.filter(Boolean).join(' · ')}</span>
    </div>
  )
}

type Known = Record<string, { count: number; impact: Impact }>
/** Cuántas visitas se piden a la vez, y cuántas se recuerdan. */
const AT_ONCE = 6
const KEPT = 5000

/** El impacto de cada visita. La lista no trae qué CVE probó: se pide cada visita una vez y se recuerda en este navegador. */
export function useImpacts(app: string, visits: Visit[]) {
  const kept = `${lookingAt()}impact2${book.version}${app}`
  const known = useRef<{ kept: string; map: Known } | null>(null)
  const gone = useRef(new Set<string>())
  const [, paint] = useState(0)
  const key = visits.map((v) => `${v.id}:${v.count}`).join()
  useEffect(() => {
    let alive = true
    let changed = false
    let drawn = 0
    const draw = (now = false) => {
      if (!alive || (!now && Date.now() - drawn < 250)) return
      drawn = Date.now()
      paint((n) => n + 1)
    }
    const run = async () => {
      if (known.current?.kept !== kept) {
        const map = (await remembered<Known>(kept)) ?? {}
        if (!alive) return
        known.current = { kept, map }
        draw(true)
      }
      const { map } = known.current!
      const left = visits.filter((v) => map[v.id]?.count !== v.count && !gone.current.has(v.id))
      const work = async () => {
        for (let v = left.shift(); v && alive; v = left.shift()) {
          // la que ya no está guardada se queda sin score
          const full = await api<Visit & { requests: Asked[] }>('honeypot-visit', { app, id: v.id }).catch(() => null)
          if (!full) {
            gone.current.add(v.id)
            continue
          }
          map[v.id] = { count: v.count, impact: impactOf(full.requests, v.count) }
          changed = true
          draw()
        }
      }
      await Promise.all(Array.from({ length: AT_ONCE }, work))
      draw(true)
      save()
    }
    const save = () => {
      if (!changed) return
      changed = false
      void remember(kept, Object.fromEntries(Object.entries(known.current!.map).slice(-KEPT)))
    }
    void run()
    return () => {
      alive = false
      save()
    }
  }, [kept, key])
  const map = known.current?.kept === kept ? known.current.map : {}
  return { of: (v: Visit) => map[v.id]?.impact, left: visits.reduce((n, v) => n + (map[v.id] || gone.current.has(v.id) ? 0 : 1), 0) }
}
