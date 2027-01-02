import { createContext, useCallback, useContext, useEffect, useSyncExternalStore } from 'react'
import { api, lookingAt } from './api'
import { ago, kindName, plural } from './format'
import { tr } from './lang'

/** Lo que dice de una IP el servicio de reputación (`src/cloud/reputation.rs`). */
export type Reputation = {
  /** De 0 a 100 */
  score: number
  /** Ataques en otros servidores en 30 días, y de cuántas cuentas de Garita */
  reports: number
  reporters: number
  last: number | null
  kinds: string[]
  /** Listas públicas donde está */
  lists: string[]
  /** Otras de su /24 en las listas */
  neighbors: number
}

/** El proyecto que se está mirando. */
export const App = createContext('')

/** Lo que cabe en una pregunta. */
const MOST = 200
/** Con la regla apagada no se insiste. */
const REST = 30_000
const known = new Map<string, { value: Reputation | null; until: number }>()
const quiet = new Map<string, number>()
const wanted = new Map<string, Set<string>>()
const listeners = new Set<() => void>()
const watch = (changed: () => void) => (listeners.add(changed), () => void listeners.delete(changed))
let timer = 0

/** Una pregunta por todas las que se pintaron juntas. */
async function flush() {
  timer = 0
  const all = [...wanted]
  wanted.clear()
  for (const [app, set] of all) {
    const place = `${lookingAt()}/${app}`
    const ips = [...set]
    for (let i = 0; i < ips.length && (quiet.get(place) ?? 0) < Date.now(); i += MOST) {
      const some = ips.slice(i, i + MOST)
      const said = await api<{ on: boolean; ips: Record<string, Reputation> }>('reputation', { app, ips: some }).catch(() => null)
      if (!said?.on) quiet.set(place, Date.now() + REST)
      else for (const ip of some) known.set(`${place}/${ip}`, { value: said.ips[ip] ?? null, until: Date.now() + (said.ips[ip] ? 600_000 : 20_000) })
    }
  }
  listeners.forEach((f) => f())
}

/** La regla cambió: se pregunta otra vez. */
export function forgetReputation() {
  known.clear()
  quiet.clear()
}

/** `null` = no se sabe, o el proyecto no tiene la regla prendida. */
export function useReputation(ip: string | null | undefined): Reputation | null {
  const app = useContext(App)
  const place = `${lookingAt()}/${app}`
  const key = `${place}/${ip}`
  const value = useSyncExternalStore(watch, useCallback(() => known.get(key)?.value ?? null, [key]))
  useEffect(() => {
    if (!ip || !app || (known.get(key)?.until ?? 0) > Date.now() || (quiet.get(place) ?? 0) > Date.now()) return
    if (!wanted.has(app)) wanted.set(app, new Set())
    wanted.get(app)!.add(ip)
    timer ||= window.setTimeout(() => void flush(), 60)
  }, [ip, app, key, place])
  return value
}

const tone = (score: number) => (score >= 25 ? 'text-warn' : 'text-ink-4')
const word = (score: number) => (score >= 75 ? tr('Mala', 'Bad') : score >= 25 ? tr('Dudosa', 'Doubtful') : score > 0 ? tr('Casi limpia', 'Mostly clean') : tr('Limpia', 'Clean'))
const reports = (r: Reputation) => plural(r.reports, tr('reporte', 'report'), tr('reportes', 'reports'))

/** El puntaje de una IP, chiquito, al lado de ella. Nada si está limpia o no se sabe. */
export function IpScore({ ip, className = '' }: { ip: string | null | undefined; className?: string }) {
  const r = useReputation(ip)
  if (!r?.score) return null
  const about = [tr(`Reputación ${r.score} de 100`, `Reputation ${r.score} of 100`), r.reports > 0 && reports(r), ...r.lists].filter(Boolean).join(' · ')
  return (
    <span role="img" aria-label={about} data-tip={about} title="" className={`tip tip-start shrink-0 font-sans text-[11px] font-semibold leading-[18px] tabular-nums ${tone(r.score)} ${className}`}>
      {r.score}
    </span>
  )
}

/** El puntaje con su nombre, para un encabezado. Nada si no se sabe. */
export function ScoreChip({ ip }: { ip: string | null | undefined }) {
  const r = useReputation(ip)
  if (!r) return null
  return (
    <span className={`shrink-0 rounded-[5px] px-1.5 text-[11px] font-semibold leading-[18px] tabular-nums ${r.score >= 25 ? 'soft bg-warn/15 text-warn' : 'bg-fill/[.09] text-ink-2'}`}>
      {tr('Reputación', 'Reputation')} {r.score} · {word(r.score)}
    </span>
  )
}

/** Todo lo que se sabe, para el detalle. */
export function ReputationAbout({ r }: { r: Reputation }) {
  const facts = [
    r.reports > 0 &&
      [
        tr(`${reports(r)} de ${plural(r.reporters, 'cuenta', 'cuentas')} de Garita`, `${reports(r)} from ${plural(r.reporters, 'Garita account', 'Garita accounts')}`),
        r.last && ago(r.last),
        r.kinds.map(kindName).join(', '),
      ]
        .filter(Boolean)
        .join(' · '),
    r.lists.length > 0 && tr(`En listas públicas: ${r.lists.join(', ')}`, `On public lists: ${r.lists.join(', ')}`),
    r.neighbors > 0 && tr(`${plural(r.neighbors, 'IP vecina también está', 'IP vecinas también están')} en AbuseIPDB`, `${plural(r.neighbors, 'neighboring IP is', 'neighboring IPs are')} on AbuseIPDB too`),
  ].filter(Boolean)
  return (
    <>
      <span className={`font-semibold tabular-nums ${tone(r.score)}`}>{r.score}</span>
      <span className="text-ink-3"> {tr('de', 'of')} 100 · {word(r.score)}</span>
      {facts.map((f) => (
        <span key={String(f)} className="block text-[12.5px] leading-5 text-ink-3">{f}</span>
      ))}
    </>
  )
}
