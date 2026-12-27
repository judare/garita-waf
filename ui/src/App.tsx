import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { ANYTHING, api, canEdit, counted, expired, hasSession, logout, lookAt, type Find, type Home, type Search } from './api'
import { prune, remember, remembered } from './cache'
import { ago } from './format'
import { fromQuery, hasFilters, START, toQuery, type Filters } from './link'
import { Account, Busy, DropMenu, Logo, MENU_ROW, Solo, Status, Toaster, TextButton } from './kit'
import { ProjectMenu } from './ProjectMenu'
import { AccountPage } from './pages/AccountPage'
import { AccountSheet, type AccountId } from './pages/AccountSheet'
import { older, pending, UpdateSheet } from './pages/UpdateSheet'
import { Attacks } from './pages/Attacks'
import { AuditPage } from './pages/AuditPage'
import { Finder } from './pages/Finder'
import { InvitePage } from './pages/InvitePage'
import { Login } from './pages/Login'
import { LiveMap } from './pages/LiveMap'
import { Overview } from './pages/Overview'
import { Pick } from './pages/Pick'
import { Routes } from './pages/Routes'
import { Rules, type RulePlace } from './pages/Rules'
import { SettingsPage } from './pages/SettingsPage'
import { Stream } from './pages/Stream'
import { TrafficPage } from './pages/TrafficPage'
import { TrustedIps } from './pages/TrustedIps'
import { App as App_ } from './reputation'
import { tr } from './lang'

const TABS = [
  ['resumen', tr('Resumen', 'Overview')],
  ['trafico', tr('Tráfico', 'Traffic')],
  ['stream', 'Stream'],
  ['rutas', tr('Rutas', 'Routes')],
  ['ataques', tr('Ataques', 'Attacks')],
  ['confianza', tr('Confianza', 'Trust')],
  ['reglas', tr('Reglas', 'Rules')],
] as const
/** Lo que se mira de vez en cuando: en el menú «Más», a la derecha. */
const MORE = [
  ['auditoria', tr('Auditoría', 'Audit log')],
  ['configuracion', tr('Configuración', 'Settings')],
] as const
export type Tab = (typeof TABS)[number][0] | (typeof MORE)[number][0]

/** `#<servidor>/tienda/stream?cc=CO`, con los filtros de esa pestaña (`link.ts`). Sin proyecto se muestra la lista para escoger; `#cuenta/equipo` es la de uno, y `#invitacion/<llave>`, el enlace de un correo. */
function fromHash(): { agent: string; app: string; tab: Tab; /** La pestaña de Configuración */ part: string; query: string } {
  const [path = '', ...query] = location.hash.slice(1).split('?')
  const [agent = '', app = '', tab, part = ''] = path.split('/')
  return { agent, app, tab: [...TABS, ...MORE].find(([id]) => id === tab)?.[0] ?? 'resumen', part, query: query.join('?') }
}

const invitation = () => /^#invitacion\/(\w+)$/.exec(location.hash)?.[1] ?? null

/** Lo nuevo, con los proyectos que ya se conocían de un servidor que ahora no contesta. */
const merged = (old: Home | null, now: Home): Home => ({
  ...now,
  agents: now.agents.map((a) => ({ ...a, apps: a.apps ?? old?.agents.find((o) => o.id === a.id)?.apps ?? null })),
})

export function App() {
  const [inside, setInside] = useState(hasSession)
  const [invite, setInvite] = useState(invitation)
  useEffect(() => {
    const out = () => setInside(false)
    expired.addEventListener('expired', out)
    const moved = () => setInvite(invitation())
    addEventListener('hashchange', moved)
    return () => (expired.removeEventListener('expired', out), removeEventListener('hashchange', moved))
  }, [])
  return (
    <>
      {invite ? <InvitePage key={invite} token={invite} inside={inside} onIn={setInside} /> : inside ? <Panel onExit={() => setInside(false)} /> : <Login onEnter={() => setInside(true)} />}
      <Toaster />
    </>
  )
}

function Panel({ onExit }: { onExit: () => void }) {
  const [at, setAt] = useState(fromHash)
  /** Los de cada pestaña; los de la que se mira van también en el enlace */
  const [filters, setFilters] = useState<Filters>(() => (hasFilters(at.tab) ? { ...START, [at.tab]: fromQuery(at.tab, at.query) } : START))
  const [setSearch, setWanted, setAudit] = useMemo(() => {
    const set = <T extends keyof Filters>(tab: T) => (f: Filters[T]) => setFilters((all) => ({ ...all, [tab]: f }))
    return [set('ataques'), set('stream'), set('auditoria')] as const
  }, [])
  /** Cambia al llegar a otra parte: la página empieza de nuevo, con los filtros del enlace */
  const [visit, setVisit] = useState(0)
  const seen = useRef(location.hash)
  const [finding, setFinding] = useState(false)
  const [account, setAccount] = useState<AccountId | null>(null)
  /** La que se abre al llegar a Reglas */
  const [rule, setRule] = useState<RulePlace | null>(null)
  /** La que se abre al llegar a Rutas */
  const [route, setRoute] = useState<string | null>(null)
  const [home, setHome] = useState<Home | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [updating, setUpdating] = useState(false)
  const nav = useRef<HTMLElement>(null)
  const agent = home?.agents.find((a) => a.id === at.agent)
  const projects = agent?.apps ?? []
  const project = projects.find((p) => p.id === at.app)
  // lo que vale en todos los proyectos es del dueño del servidor
  const solo = projects.length === 1 || !!agent?.owner
  // lo que pidan las páginas va a este servidor
  lookAt(agent?.id ?? '', project?.role)

  /** Se llegó a otro enlace, por un clic, por «atrás» o porque alguien lo pegó. */
  const arrive = useCallback(() => {
    if (location.hash === seen.current) return
    seen.current = location.hash
    const next = fromHash()
    setAt(next)
    const { tab, query } = next
    if (hasFilters(tab)) setFilters((all) => ({ ...all, [tab]: fromQuery(tab, query) }))
    // las pestañas de Configuración no son otra página
    if (tab !== 'configuracion') setVisit((n) => n + 1)
  }, [])
  // un filtro no es un paso más en «atrás»: se cambia el enlace en su lugar
  useEffect(() => {
    if (!at.app || at.agent === 'cuenta' || !hasFilters(at.tab)) return
    const hash = `#${at.agent}/${at.app}/${at.tab}${toQuery(at.tab, filters[at.tab])}`
    if (hash === location.hash) return
    history.replaceState(history.state, '', hash)
    seen.current = location.hash
  }, [at, filters])
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (!(e.metaKey || e.ctrlKey) || e.shiftKey || e.altKey || e.key.toLowerCase() !== 'k') return
      e.preventDefault()
      // encima de algo a medio escribir, no
      if (!document.querySelector('dialog[open]')) setFinding(true)
    }
    addEventListener('keydown', key)
    return () => removeEventListener('keydown', key)
  }, [])

  const load = useCallback(async () => {
    try {
      const now = await counted(api<Home>('agents'))
      setHome((old) => {
        const all = merged(old, now)
        void remember('home', all)
        return all
      })
      setError(null)
    } catch (e) {
      setError((e as Error).message)
    }
  }, [])
  useEffect(() => {
    void prune()
    // lo de la última vez, mientras los servidores contestan
    void remembered<Home>('home').then((kept) => kept && setHome((now) => (now ? merged(kept, now) : kept)))
    void load()
    const id = setInterval(() => !document.hidden && void load(), 15_000)
    addEventListener('hashchange', arrive)
    return () => (clearInterval(id), removeEventListener('hashchange', arrive))
  }, [load, arrive])
  useEffect(() => {
    nav.current?.querySelector('[aria-current]')?.scrollIntoView({ block: 'nearest', inline: 'center' })
    document.title = project ? `${project.name} · Garita` : 'Garita'
  }, [at.tab, project])

  const open = (agent: string, app: string, tab: Tab, all = filters) => {
    const hash = app ? `#${agent}/${app}/${tab}${hasFilters(tab) ? toQuery(tab, all[tab]) : ''}` : ''
    // ya se está ahí: igual se vuelve a empezar, por si se va a abrir algo
    if (hash === location.hash) setVisit((n) => n + 1)
    else location.hash = hash
    arrive()
    scrollTo(0, 0)
  }
  const exit = () => void logout().then(onExit)

  if (at.agent === 'cuenta') return <AccountPage tab={at.app} home={home} reload={load} onGone={() => ((location.hash = ''), expired.dispatchEvent(new Event('expired')))} />
  if (!home) return <Status loading error={error} empty={null} />
  if (!agent || !project) return <Pick home={home} reload={load} onPick={(agent, app) => open(agent, app, 'resumen')} onExit={exit} />

  const { id } = project
  const go = (app: string, tab: Tab) => open(agent.id, app, tab)
  // se llega a ver algo en particular: si solo se registró, también
  const find = (s: Partial<Search>) => open(agent.id, id, 'ataques', { ...filters, ataques: { ...ANYTHING, logged: '1', ...s } })
  const toStream = (f: Find) => open(agent.id, id, 'stream', { ...filters, stream: f })
  const toRoute = (route: string) => (setRoute(route), go(id, 'rutas'))
  const toRule = (at: RulePlace) => (setRule(at), go(id, 'reglas'))
  // los filtros son de un proyecto
  const other = (server: string, app: string, tab: Tab) => (setFilters(START), open(server, app, tab, START))
  // un agente anterior no entiende un filtro con varias opciones
  const several = !agent.version || !older(agent.version, '1.7.0')
  // de un proyecto privado no se guarda desde dónde llegan
  const hasMap = at.tab === 'trafico' && !project.private
  const nameOf = (other: string) => projects.find((p) => p.id === other)?.name ?? other

  return (
    <Solo value={solo}>
    <App_ value={id}>
    <div className="mx-auto max-w-page px-5 pb-24">
      <header className="flex h-[68px] items-center gap-3">
        <button type="button" aria-label={tr('Todos los proyectos', 'All projects')} onClick={() => go('', 'resumen')}>
          <Logo className="h-[21px] w-[21px]" />
        </button>
        <span aria-hidden className="h-5 w-px rotate-[18deg] bg-fill/20" />
        <ProjectMenu agents={home.agents} agent={agent} current={project} onPick={(server, app) => other(server, app, at.tab)} />
        {!canEdit() && <span className="rounded-[6px] bg-fill/[.09] px-2 text-[12px] font-medium leading-[22px] text-ink-2">{tr('Solo ves', 'View only')}</span>}
        <span className="flex-1" />
        <Busy />
        <button type="button" onClick={() => setFinding(true)} aria-label={tr('Buscar', 'Search')} aria-keyshortcuts="Meta+K Control+K" className="flex h-8 items-center gap-2 rounded-full px-2 text-[13px] text-ink-3 transition-colors hover:text-ink sm:bg-fill/[.06] sm:px-3 sm:hover:bg-fill/[.1]">
          <svg viewBox="0 0 16 16" aria-hidden className="h-4 w-4 fill-none stroke-current stroke-[1.6]">
            <circle cx="7" cy="7" r="4.5" />
            <path d="m10.5 10.5 3 3" strokeLinecap="round" />
          </svg>
          <span className="max-sm:hidden">{tr('Buscar', 'Search')}</span>
          <kbd className="font-sans text-[12px] text-ink-4 max-sm:hidden">{/Mac|iP/.test(navigator.platform) ? '⌘K' : 'Ctrl K'}</kbd>
        </button>
        {pending(agent, home) && (
          // en celular no cabe: ahí está al escoger el proyecto
          <span className="max-sm:hidden">
            <TextButton tone="accent" onClick={() => setUpdating(true)}>
              {tr('Actualizar', 'Update')}
            </TextButton>
          </span>
        )}
        <Account email={home.email} onExit={exit} />
      </header>
      {(!agent.online || error) && (
        <p role="alert" className="mb-2 flex items-center gap-2.5 rounded-[12px] bg-bad/[.1] px-4 py-2.5 text-[13.5px] leading-5">
          <i aria-hidden className="h-2 w-2 shrink-0 rounded-full bg-bad" />
          <span>
            {error ?? (
              <>
                <b className="font-semibold">{tr(`${agent.name} está sin conexión`, `${agent.name} is offline`)}</b>
                {agent.seen > 0 && tr(`, visto ${ago(agent.seen)}`, `, seen ${ago(agent.seen)}`)}. {tr('Ves lo último que guardó este navegador; los cambios no se pueden hacer hasta que vuelva.', 'You are seeing what this browser last saved; changes cannot be made until it is back.')}
              </>
            )}
          </span>
        </p>
      )}
      {/* el fondo, de lado a lado; la línea, del ancho de lo demás */}
      <div className="sticky top-0 z-10 mx-[calc(50%-50vw)] bg-page/80 backdrop-blur-xl">
      <div className="mx-auto max-w-page px-5">
      <div className="flex gap-6 border-b border-fill/[.09]">
      <nav
        ref={nav}
        aria-label={tr('Secciones', 'Sections')}
        className="flex min-w-0 gap-6 overflow-x-auto [scrollbar-width:none]"
      >
        {TABS.map(([tab, label]) => (
          <button
            key={tab}
            type="button"
            aria-current={tab === at.tab ? 'page' : undefined}
            onClick={() => go(id, tab)}
            className={`h-11 shrink-0 border-b-2 text-[14px] transition-colors focus-visible:text-accent focus-visible:outline-none ${tab === at.tab ? 'border-ink font-semibold text-ink' : 'border-transparent text-ink-3 hover:text-ink'}`}
          >
            {label}
          </button>
        ))}
      </nav>
      <DropMenu
        label={MORE.find(([tab]) => tab === at.tab)?.[1] ?? tr('Más', 'More')}
        width={190}
        button={`h-11 border-b-2 text-[14px] focus-visible:text-accent focus-visible:outline-none ${MORE.some(([tab]) => tab === at.tab) ? 'border-ink font-semibold text-ink' : 'border-transparent text-ink-3 hover:text-ink aria-expanded:text-ink'}`}
      >
        {(close) =>
          MORE.map(([tab, label]) => (
            <button key={tab} type="button" aria-current={tab === at.tab ? 'page' : undefined} onClick={() => (close(), go(id, tab))} className={`${MENU_ROW} aria-[current]:font-semibold`}>
              {label}
            </button>
          ))
        }
      </DropMenu>
      </div>
      </div>
      </div>
      <main key={`${agent.id}/${id}/${at.tab}/${visit}`} className={hasMap ? 'pt-5' : 'animate-page pt-9'}>
        {at.tab === 'resumen' && <Overview project={project} reload={load} find={find} onTab={(tab) => go(id, tab)} />}
        {hasMap && (
          <div className="mb-12">
            <LiveMap project={project} onStream={(wanted) => toStream(wanted)} find={find} />
          </div>
        )}
        {at.tab === 'trafico' && <TrafficPage project={project} onFind={(f) => toStream(f)} />}
        {at.tab === 'stream' && <Stream app={id} accounts={!!project.identity} find={find} wanted={filters.stream} onWanted={setWanted} several={several} onRoute={(route) => toRoute(route)} />}
        {at.tab === 'rutas' && <Routes project={project} first={route} onFirst={() => setRoute(null)} find={find} onStream={(f) => toStream(f)} />}
        {at.tab === 'ataques' && <Attacks app={id} search={filters.ataques} setSearch={setSearch} nameOf={nameOf} several={several} />}
        {at.tab === 'confianza' && <TrustedIps app={id} accounts={!!project.identity} onRoute={(route) => toRoute(route)} />}
        {at.tab === 'auditoria' && <AuditPage app={id} old={!!agent.version && older(agent.version, '1.2.0')} several={several} find={filters.auditoria} setFind={setAudit} />}
        {at.tab === 'configuracion' && <SettingsPage part={at.part} agent={agent} project={project} home={home} reload={load} onLeave={() => (go('', 'resumen'), void load())} />}
        {at.tab === 'reglas' && <Rules project={project} reload={load} find={find} onStream={toStream} first={rule} onFirst={() => setRule(null)} />}
      </main>
      {finding && (
        <Finder
          home={home}
          agent={agent.id}
          project={project}
          tabs={[...TABS, ...MORE]}
          onTab={(tab) => go(id, tab)}
          onAttacks={find}
          onStream={toStream}
          onRoute={toRoute}
          onRule={toRule}
          onAccount={setAccount}
          onProject={(server, app) => other(server, app, 'resumen')}
          onClose={() => setFinding(false)}
        />
      )}
      {account && <AccountSheet app={id} account={account} onStream={toStream} onClose={() => setAccount(null)} />}
      {updating && <UpdateSheet agent={agent} home={home} reload={load} onClose={() => setUpdating(false)} />}
    </div>
    </App_>
    </Solo>
  )
}
