import { lazy, Suspense, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { stops, type Find, type Live, type MapData, type Project, type Rules, type Search, type Spot } from '../api'
import { since, number, tagLook, tagName } from '../format'
import { Flag, Icon, Mono, Segmented, useLight, useLoad, useStream } from '../kit'
import { CountrySheet } from './CountrySheet'
import type { GlobeApi } from './Globe'
import { RequestSheet } from './Stream'
import { Decide } from '../decide'
import { glass, unglass } from '../landing/glass'
import { tr } from '../lang'
import { IpScore } from '../reputation'

const Globe = lazy(() => import('./Globe'))
const PANEL = 320
const VIEWS = [
  ['all', tr('Todo', 'All')],
  ['good', tr('Tráfico', 'Traffic')],
  ['bad', tr('Ataques', 'Attacks')],
] as const
type View = (typeof VIEWS)[number][0]

/** Solo lo que se está mirando. Con todo, cada lugar lleva dos puntos: así sus ataques no se pierden entre lo normal. */
const only = (spots: Spot[], view: View): Spot[] =>
  view === 'all' ? [...only(spots, 'good'), ...only(spots, 'bad')] : spots.map((s) => (view === 'bad' ? { ...s, n: s.bad } : { ...s, n: s.n - s.bad, bad: 0 })).filter((s) => s.n > 0)

export function LiveMap({ project, onStream, find: findAttacks }: { project: Project; onStream: (f: Find) => void; find: (s: Partial<Search>) => void }) {
  const { value } = useLoad<MapData>('map', { app: project.id })
  const { value: rules, error: noRules, reload } = useLoad<Rules>('rules', { app: project.id })
  // si solo se registra, igual entran: no están cerrados
  const closed =
    rules?.countries.length && stops(rules.rules.find((r) => r.id === 'country')?.mode)
      ? { list: rules.countries, only: rules.countries_only }
      : null
  const light = useLight()
  const globe = useRef<GlobeApi>(null)
  const [picked, setPicked] = useState<string | null>(null)
  const [ready, setReady] = useState(false)
  const [view, setView] = useState<View>('all')
  const find = useMemo(() => ({ show: view }), [view])
  const [recent, setRecent] = useState<Live[]>([])
  // quieta con el cursor encima: si no, la fila se corre justo al hacer clic
  const [still, setStill] = useState<Live[] | null>(null)
  const [open, setOpen] = useState<Live | null>(null)
  const [times, setTimes] = useState<number[]>([])
  const [wide, setWide] = useState(() => matchMedia('(min-width: 860px)').matches)

  useEffect(() => {
    const query = matchMedia('(min-width: 860px)')
    const change = () => setWide(query.matches)
    query.addEventListener('change', change)
    return () => query.removeEventListener('change', change)
  }, [])

  const error = useStream(project.id, true, (news, first) => {
    // al abrir, lo último que hubo también vuela: el mapa no arranca vacío
    globe.current?.play(first ? news.slice(-20) : news)
    setRecent((old) => [...news.toReversed(), ...(first ? [] : old)].slice(0, 40))
    const since = Date.now() - 60_000
    setTimes((old) => [...(first ? [] : old), ...news.map((r) => r.at)].filter((t) => t > since))
  }, find)

  const all = value?.spots ?? []
  const spots = useMemo(() => only(value?.spots ?? [], view), [value, view])
  const countries = new Set(spots.map((s) => s.cc)).size
  // cada vista empieza mirando a los suyos
  useEffect(() => globe.current?.home(), [view])
  const attacks = all.reduce((sum, s) => sum + s.bad, 0)

  const groups = grouped(still ?? recent)

  const panel = (
    <>
      <div className="flex items-center gap-2.5 px-1">
        <Icon project={project} className="h-8 w-8 rounded-[9px] text-[14px]" />
        <h2 className="text-[20px] font-bold tracking-[-0.02em]">{project.name}</h2>
        <i
          aria-label={error ?? tr('En vivo', 'Live')}
          title={error ?? tr('En vivo', 'Live')}
          className={`ml-auto h-2 w-2 rounded-full ${error ? 'bg-bad' : 'animate-pulse bg-good'}`}
        />
      </div>
      <dl className="mt-4 grid grid-cols-3 divide-x divide-fill/[.08] px-1">
        <Stat label={tr('por minuto', 'per minute')} value={number(times.length)} />
        <Stat label={countries === 1 ? tr('país', 'country') : tr('países', 'countries')} value={number(countries)} />
        <Stat label={attacks === 1 ? tr('detenida', 'stopped') : tr('detenidas', 'stopped')} value={number(attacks)} tone={attacks ? 'text-bad' : ''} />
      </dl>
      <div className="mt-4">
        <Segmented small label={tr('Ver', 'View')} options={VIEWS} value={view} onChange={setView} />
      </div>
      <div className="mt-3 min-h-0 flex-1 overflow-y-auto overscroll-contain rounded-[16px] [scrollbar-width:none]">
        {groups.length > 0 && (
          <ul
            onPointerEnter={(e) => e.pointerType === 'mouse' && setStill(recent)}
            onPointerLeave={() => setStill(null)}
            className={`overflow-hidden rounded-[16px] ${light && wide ? 'bg-white/[.08]' : 'bg-raised'}`}
          >
            {groups.map(({ r, times }) => (
              <Line key={r.id} cc={r.place?.cc ?? ''} onClick={() => r.place && globe.current?.go({ ...r.place, zoom: 4 })} onSee={() => (setStill(null), setOpen(r))} actions={<Decide ip={r.ip} />}>
                <span className="flex items-baseline gap-3">
                  <span className="min-w-0 flex-1 truncate text-[12.5px]" title={r.url}>
                    <Mono>{r.url}</Mono>
                  </span>
                  <span className="shrink-0 text-[11.5px] tabular-nums text-ink-4">{since(r.at)}</span>
                </span>
                <span className="block truncate text-[12px] leading-[18px] text-ink-3">
                  {r.place?.city || r.ip} <IpScore ip={r.ip} />
                  {times > 1 && tr(` · ${times} veces`, ` · ${times} times`)}
                  {r.nets.length > 0 && r.tag !== 'origin' && <span className="text-warn"> · {r.nets.includes('tor') ? 'Tor' : 'VPN'}</span>}
                  {/* lo normal no se dice: así lo raro se ve */}
                  {r.tag === 'trusted' && tr(' · De confianza', ' · Trusted')}
                  {!['clean', 'trusted'].includes(r.tag) && <span className={tagLook(r).tone}> · {tagName(r)}</span>}
                </span>
              </Line>
            ))}
          </ul>
        )}
        {value && !recent.length && (
          <p className="px-3 py-6 text-center text-[14px] text-ink-3">{view === 'bad' ? tr('Sin ataques recientes', 'No recent attacks') : tr('Esperando tráfico', 'Waiting for traffic')}</p>
        )}
      </div>
    </>
  )

  return (
    <div>
      <div className="relative h-[min(calc(100dvh-230px),760px)] min-h-[460px] overflow-hidden rounded-[28px] bg-(image:--space) shadow-[inset_0_0_0_.5px_var(--edge)] max-[859px]:h-[48dvh] max-[859px]:min-h-[320px]">
        {value && (rules || noRules) && (
          <Suspense>
            <Globe
              ref={globe}
              light={light}
              closed={closed}
              server={{ lat: value.server[0], lon: value.server[1] }}
              spots={spots}
              right={wide ? PANEL + 20 : 0}
              onReady={() => setReady(true)}
              onPick={setPicked}
            />
          </Suspense>
        )}
        {!ready && (
          <p className="absolute inset-0 grid place-items-center text-[14px] text-ink-3">{tr('Cargando el mapa…', 'Loading the map…')}</p>
        )}
        {wide && (
          <aside
            key={String(light)}
            ref={light ? lens : undefined}
            data-frost="9"
            data-dim=".8"
            className={`absolute bottom-4 right-4 top-4 flex flex-col rounded-[24px] p-3.5 ${light ? 'night glass text-ink [--tint:.5] [--ink-2:rgb(255_255_255/.85)]! [--ink-3:rgb(255_255_255/.78)]! [--ink-4:rgb(255_255_255/.68)]! [text-shadow:0_1px_2px_rgb(10_16_50/.35)]' : 'bg-panel/85 shadow-[0_0_0_.5px_var(--edge),0_8px_28px_var(--float-shade)] backdrop-blur-2xl backdrop-saturate-150'}`}
            style={{ width: PANEL }}
          >
            {panel}
          </aside>
        )}
        <div className="absolute left-4 top-4 flex flex-col gap-2">
          <Round light={light} label={tr('Ver el mundo', 'See the world')} onClick={() => globe.current?.world()}>
            <circle cx="12" cy="12" r="9" />
            <path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18" />
          </Round>
          <Round light={light} label={tr('Acercar', 'Zoom in')} onClick={() => globe.current?.zoom(1)}>
            <path d="M12 5v14M5 12h14" />
          </Round>
          <Round light={light} label={tr('Alejar', 'Zoom out')} onClick={() => globe.current?.zoom(-1)}>
            <path d="M5 12h14" />
          </Round>
        </div>
        <p className="absolute bottom-3 left-5 text-[11px] text-fill/45 day:text-white/80 day:[text-shadow:0_1px_3px_rgb(10_16_50/.6)] max-sm:day:whitespace-nowrap max-sm:day:text-[10px]">
          © OpenFreeMap © OpenStreetMap ·{' '}
          <a href="https://db-ip.com" target="_blank" rel="noreferrer" className="hover:text-fill/80">
            IP Geolocation by DB-IP
          </a>
        </p>
      </div>
      {picked && (
        <CountrySheet
          project={project}
          cc={picked}
          onChange={() => void reload()}
          onStream={(find) => onStream(find ?? { cc: picked })}
          onAttacks={() => findAttacks({ cc: picked })}
          onClose={() => setPicked(null)}
        />
      )}
      {open && <RequestSheet r={open} app={project.id} onWanted={onStream} find={findAttacks} onClose={() => setOpen(null)} />}
      {!wide && <div className="flex h-[400px] flex-col px-2 pt-5">{panel}</div>}
    </div>
  )
}

const Stat = ({ label, value, tone = '' }: { label: string; value: string; tone?: string }) => (
  <div className="flex flex-col-reverse pl-3.5 first:pl-0">
    <dt className="text-[11.5px] text-ink-3">{label}</dt>
    <dd className={`text-[20px] font-semibold tracking-[-0.02em] ${tone}`}>{value}</dd>
  </div>
)

/** La fila mueve el mapa; el ojo abre la solicitud. */
const Line = (p: { cc: string; onClick: () => void; onSee: () => void; /** Salen con el mouse encima */ actions: ReactNode; children: ReactNode }) => (
  <li className="group relative">
    <button type="button" onClick={p.onClick} className="flex w-full items-center gap-3 pl-3 text-left transition-colors hover:bg-fill/[.04]">
      <Flag cc={p.cc} className="h-[17px] w-[23px] rounded-[4px]" />
      <span className="min-w-0 flex-1 border-b border-fill/[.07] py-2 pr-11 group-last:border-0">{p.children}</span>
    </button>
    <span className="absolute right-10 top-1/2 flex -translate-y-1/2 rounded-[8px] bg-raised py-1.5 opacity-0 transition-opacity focus-within:opacity-100 group-hover:opacity-100 [@media(hover:none)]:hidden">{p.actions}</span>
    <button
      type="button"
      aria-label={tr('Ver la solicitud', 'See the request')}
      title={tr('Ver la solicitud', 'See the request')}
      onClick={p.onSee}
      className="absolute right-1.5 top-1/2 grid h-8 w-8 -translate-y-1/2 place-items-center rounded-full text-ink-3 transition-colors hover:bg-fill/[.1] hover:text-ink"
    >
      <svg viewBox="0 0 20 20" aria-hidden className="h-[17px] w-[17px] fill-none stroke-current stroke-[1.5]" strokeLinecap="round" strokeLinejoin="round">
        <path d="M2 10c1.8-3.4 4.6-5.2 8-5.2s6.2 1.8 8 5.2c-1.8 3.4-4.6 5.2-8 5.2S3.800 13.4 2 10z" />
        <circle cx="10" cy="10" r="2.4" />
      </svg>
    </button>
  </li>
)

/** Varias iguales seguidas de la misma IP van en un solo renglón, con la hora de la última. */
function grouped(list: Live[]) {
  const out: { r: Live; times: number }[] = []
  for (const r of list) {
    const last = out.at(-1)
    if (last && last.r.url === r.url && last.r.ip === r.ip && last.r.tag === r.tag) last.times++
    else out.push({ r, times: 1 })
  }
  return out
}

/** La lente del vidrio, mientras el elemento esté */
const lens = (e: HTMLElement | null) => {
  if (!e) return
  glass(e)
  return () => unglass(e)
}

const Round = (p: { light: boolean; label: string; onClick: () => void; children: ReactNode }) => (
  <button
    type="button"
    aria-label={p.label}
    title={p.label}
    onClick={p.onClick}
    key={String(p.light)}
    ref={p.light ? lens : undefined}
    className={`grid h-10 w-10 place-items-center rounded-full ${p.light ? 'glass relative text-white hover:[--tint:.55]' : 'bg-panel/85 shadow-[0_0_0_.5px_var(--edge)] backdrop-blur-xl transition-colors hover:bg-panel'}`}
  >
    <svg viewBox="0 0 24 24" aria-hidden className="h-[18px] w-[18px] fill-none stroke-current stroke-2" strokeLinecap="round">
      {p.children}
    </svg>
  </button>
)
