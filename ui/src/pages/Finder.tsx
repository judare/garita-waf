import { useEffect, useId, useRef, useState, type KeyboardEvent, type ReactNode } from 'react'
import { api, canEdit, type AccountRow, type Block, type By, type Find, type Home, type Project, type Route, type Rules, type Search, type Trusted } from '../api'
import type { Tab } from '../App'
import { askAllow } from '../decide'
import { act, Icon, Mono, useLoad } from '../kit'
import { KindIcon } from '../KindIcon'
import { tr } from '../lang'
import type { AccountId } from './AccountSheet'
import { findable, type RulePlace } from './Rules'
import { RouteName } from './TrafficPage'

const IP = /^(\d{1,3}(\.\d{1,3}){3}|[\da-f]*:[\da-f:.]+)$/i
const FEW = 5
/** Sin tildes ni mayúsculas. */
const plain = (text: string) => text.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase()

type Hit = { id: string; icon: ReactNode; title: ReactNode; about?: string; go: () => void }
type Group = [title: string, hits: Hit[]]

/** ⌘K: buscar una IP, una persona, una ruta, una regla, una pantalla o un proyecto, y llegar de una. */
export function Finder(p: {
  home: Home
  agent: string
  project: Project
  tabs: readonly (readonly [Tab, string])[]
  onTab: (tab: Tab) => void
  onAttacks: (s: Partial<Search>) => void
  onStream: (f: Find) => void
  onRoute: (route: string) => void
  onRule: (at: RulePlace) => void
  onAccount: (a: AccountId) => void
  onProject: (agent: string, app: string) => void
  onClose: () => void
}) {
  const app = p.project.id
  const box = useRef<HTMLDialogElement>(null)
  const id = useId()
  const [q, setQ] = useState('')
  const [at, setAt] = useState(0)
  const [people, setPeople] = useState<{ q: string; list: { by: By; row: AccountRow }[] }>({ q: '', list: [] })
  const { value: routes } = useLoad<{ routes: Route[] }>('routes', { app }, false)
  const { value: rules } = useLoad<Rules>('rules', { app }, false)
  const { value: held } = useLoad<{ blocks: Block[] }>('blocks', { app }, false)
  const { value: known } = useLoad<Trusted>('trusted', { app }, false)
  const text = q.trim()
  const has = (...words: (string | null | undefined)[]) => words.some((w) => w && plain(w).includes(plain(text)))
  const rank = (title: string) => {
    const at = plain(title).indexOf(plain(text))
    return at < 0 ? 2 : at && 1
  }

  useEffect(() => box.current!.showModal(), [])
  const accounts = !!p.project.identity && !p.project.private
  useEffect(() => {
    if (!accounts || text.length < 2) return
    let gone = false
    // busca al dejar de escribir
    const timer = setTimeout(async () => {
      const ask = (by: By) => api<{ accounts: AccountRow[] }>('accounts', { app, by, q: text }).then((r) => r.accounts.slice(0, FEW).map((row) => ({ by, row })))
      const list = await Promise.all([ask('user'), ask('customer')]).catch(() => [])
      if (!gone) setPeople({ q: text, list: list.flat() })
    }, 200)
    return () => ((gone = true), clearTimeout(timer))
  }, [accounts, app, text])

  const icon = (kind: string) => <KindIcon kind={kind} className="h-[18px] w-[18px] text-ink-3" />
  const screens: Group = [
    tr('Ir a', 'Go to'),
    p.tabs.filter(([, label]) => has(label)).map(([tab, label]) => ({ id: tab, icon: <span aria-hidden className="w-[18px] text-center text-ink-4">›</span>, title: label, go: () => p.onTab(tab) })),
  ]
  const projects: Group = [
    tr('Proyectos', 'Projects'),
    p.home.agents
      .flatMap((agent) => (agent.apps ?? []).map((project) => ({ agent, project })))
      .filter(({ agent, project }) => !(agent.id === p.agent && project.id === app) && has(project.name, ...project.hosts))
      .slice(0, text ? FEW : 8)
      .map(({ agent, project }) => ({ id: `${agent.id}/${project.id}`, icon: <Icon project={project} className="h-[22px] w-[22px] rounded-[6px] text-[11px]" />, title: project.name, about: agent.name, go: () => p.onProject(agent.id, project.id) })),
  ]
  const groups: Group[] = !text ? [screens, projects] : []
  if (text) {
    if (IP.test(text)) {
      const blocked = !!held?.blocks.some((b) => b.ip === text && (b.all || b.app === app))
      const trusted = !!known?.trusted.some((t) => t.ip === text)
      const state = blocked ? tr('Bloqueada ahora', 'Blocked now') : trusted ? tr('De confianza', 'Trusted') : undefined
      const note = tr('Desde el panel', 'From the panel')
      groups.push([
        'IP',
        [
          { id: 'ip-attacks', icon: icon('scan'), title: <>{tr('Ataques de', 'Attacks from')} <Mono>{text}</Mono></>, about: state, go: () => p.onAttacks({ q: text }) },
          { id: 'ip-stream', icon: icon('url'), title: <>{tr('Solicitudes de', 'Requests from')} <Mono>{text}</Mono></>, go: () => p.onStream({ ip: text }) },
          ...(canEdit() && held && known
            ? [
                blocked
                  ? { id: 'ip-unblock', icon: icon('manual'), title: <>{tr('Dejar entrar a', 'Allow')} <Mono>{text}</Mono></>, go: () => askAllow({ name: text, ip: text, go: (reason) => act('unblock', { app, ip: text, reason }, tr(`${text} ya puede entrar`, `${text} can get in now`)) }) }
                  : { id: 'ip-block', icon: icon('manual'), title: <>{tr('Bloquear 7 días', 'Block for 7 days')} <Mono>{text}</Mono></>, go: () => void act('block', { app, ip: text, note, minutes: 10_080 }, tr(`${text} bloqueada 7 días`, `${text} blocked for 7 days`)) },
                trusted
                  ? { id: 'ip-distrust', icon: icon('identity'), title: <>{tr('Quitar la confianza a', 'Stop trusting')} <Mono>{text}</Mono></>, go: () => void act('distrust', { app, ip: text }, tr(`${text} ya no es de confianza`, `${text} is no longer trusted`)) }
                  : { id: 'ip-trust', icon: icon('identity'), title: <>{tr('Confiar en', 'Trust')} <Mono>{text}</Mono></>, go: () => askAllow({ name: text, ip: text, trust: true, go: () => act('trust', { app, ip: text, note }, tr(`${text} es de confianza`, `${text} is trusted`)) }) },
              ]
            : []),
        ],
      ])
    }
    // mientras llegan las de lo último que se escribió, no se muestran las de antes
    if (people.q === text)
      groups.push([
        tr('Usuarios y clientes', 'Users and customers'),
        people.list.map(({ by, row }) => {
          const name = by === 'user' ? row.who.userName : row.who.customerName
          return {
            id: `${by} ${row.id}`,
            icon: icon('identity'),
            title: name ?? row.id,
            about: [by === 'user' ? (row.who.customerName ?? tr('Usuario', 'User')) : tr('Cliente', 'Customer'), row.blocked && tr('No entra', 'Blocked')].filter(Boolean).join(' · '),
            go: () => p.onAccount({ by, id: row.id, name }),
          }
        }),
      ])
    groups.push([
      tr('Rutas', 'Routes'),
      (routes?.routes ?? [])
        .filter((r) => has(r.route))
        .sort((a, b) => b.count - a.count)
        .slice(0, FEW)
        .map((r) => ({ id: r.route, icon: icon('url'), title: <RouteName route={r.route} />, about: tr('Ajustes', 'Settings'), go: () => p.onRoute(r.route) })),
    ])
    groups.push([
      tr('Reglas', 'Rules'),
      (rules ? findable(rules, p.project) : [])
        .filter((r) => has(r.title, r.about))
        // primero las que empiezan así, después las que lo llevan en el nombre
        .sort((a, b) => rank(a.title) - rank(b.title))
        .slice(0, FEW)
        .map((r) => ({ id: `${r.title} ${r.about ?? ''}`, icon: icon(r.icon), title: r.title, about: r.about, go: () => p.onRule(r.at) })),
    ])
    groups.push(screens, projects)
    if (!IP.test(text))
      groups.push([
        tr('Buscar', 'Search'),
        [
          { id: 'attacks', icon: icon('scan'), title: tr(`«${text}» en Ataques`, `“${text}” in Attacks`), go: () => p.onAttacks({ q: text }) },
          { id: 'stream', icon: icon('url'), title: tr(`«${text}» en Stream`, `“${text}” in Stream`), go: () => p.onStream({ q: text }) },
        ],
      ])
  }
  const shown = groups.filter(([, hits]) => hits.length)
  const all = shown.flatMap(([, hits]) => hits)
  const now = Math.min(at, all.length - 1)
  const pick = (hit?: Hit) => {
    if (!hit) return
    p.onClose()
    hit.go()
  }
  const onKeyDown = (e: KeyboardEvent) => {
    if (e.nativeEvent.isComposing) return
    if (e.key === 'Enter') return e.preventDefault(), pick(all[now])
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key]
    if (!step || !all.length) return
    e.preventDefault()
    setAt((now + step + all.length) % all.length)
  }
  useEffect(() => {
    if (at) document.getElementById(`${id}-${now}`)?.scrollIntoView({ block: 'nearest' })
  }, [at, now, id])

  let n = -1
  return (
    <dialog
      ref={box}
      aria-label={tr('Buscar', 'Search')}
      onClose={(e) => e.target === e.currentTarget && p.onClose()}
      onClick={(e) => e.target === e.currentTarget && e.currentTarget.close()}
      className="fixed inset-x-0 bottom-auto top-[12vh] mx-auto my-0 w-[min(600px,calc(100vw-24px))] max-w-none animate-menu overflow-hidden rounded-[20px] bg-panel p-0 text-ink shadow-[0_0_0_.5px_var(--edge),0_30px_80px_var(--shade)] outline-none backdrop:bg-black/55 max-sm:top-3"
    >
      <input
        autoFocus
        role="combobox"
        aria-expanded
        aria-controls={`${id}-list`}
        aria-activedescendant={now >= 0 ? `${id}-${now}` : undefined}
        aria-label={tr('Buscar', 'Search')}
        placeholder={accounts ? tr('IP, persona, ruta, regla o proyecto', 'IP, person, route, rule or project') : tr('IP, ruta, regla o proyecto', 'IP, route, rule or project')}
        spellCheck={false}
        autoCapitalize="none"
        autoComplete="off"
        value={q}
        onChange={(e) => (setQ(e.target.value), setAt(0))}
        onKeyDown={onKeyDown}
        className="h-14 w-full border-b border-fill/[.09] bg-transparent px-5 text-[17px] outline-none placeholder:text-ink-4"
      />
      <div id={`${id}-list`} role="listbox" aria-label={tr('Resultados', 'Results')} className="max-h-[min(440px,64dvh)] overflow-y-auto p-2">
        {shown.map(([title, hits]) => (
          <div key={title} role="group" aria-label={title} className="pb-1.5">
            <p aria-hidden className="px-3 pb-1 pt-2 text-[12px] text-ink-3">{title}</p>
            {hits.map((hit) => {
              const i = ++n
              return (
                <div
                  key={hit.id}
                  id={`${id}-${i}`}
                  role="option"
                  aria-selected={i === now}
                  onPointerMove={() => i !== now && setAt(i)}
                  onClick={() => pick(hit)}
                  className={`flex min-h-10 cursor-pointer items-center gap-3 rounded-[10px] px-3 py-2 text-[14px] ${i === now ? 'bg-fill/[.09]' : ''}`}
                >
                  <span className="grid w-[22px] shrink-0 place-items-center">{hit.icon}</span>
                  <span className="min-w-0 flex-1 truncate">{hit.title}</span>
                  {hit.about && <span className="max-w-[45%] shrink-0 truncate text-[12.5px] text-ink-3">{hit.about}</span>}
                </div>
              )
            })}
          </div>
        ))}
      </div>
    </dialog>
  )
}
