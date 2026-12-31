import { useEffect, useRef, useState } from 'react'
import { canEdit, type By, type Find, type Who } from '../api'
import { ago, number, plural } from '../format'
import { act, copy, Field, Heading, Hint, type MenuItem, menuPoint, Mono, NameInput, type Option, PointMenu, Status, TextButton, TextMenu, useLoad, whoName } from '../kit'
import { Decide, DecideAccount } from '../decide'
import { tr } from '../lang'

type Crowd = { id: string; name: string | null; traits: string[]; count: number; /** En una hora común */ usual: { requests: number; items: number; routes: number; writes: number } }
type Member = { /** `user 12`, `customer 5` o `ip 1.2.3.4` */ id: string; who: Who | null; hours: number; requests: number; hand: boolean; change: { from: string; at: number } | null }
export type CrowdList = { crowds: Crowd[]; /** Los que no están en ninguno */ loose: number }
type Inside = CrowdList & { total: number; /** Todos los que coinciden, no solo los que se ven */ ids: string[]; members: Member[] }

const TRAITS: Record<string, string> = {
  much: tr('piden mucho', 'ask for a lot'),
  little: tr('piden poco', 'ask for little'),
  items: tr('abren muchos datos', 'open many items'),
  routes: tr('usan muchas rutas', 'use many routes'),
  'few-routes': tr('usan pocas rutas', 'use few routes'),
  ips: tr('entran desde varias IP', 'come from several IPs'),
  writes: tr('cambian mucho', 'change a lot'),
  reads: tr('casi solo consultan', 'mostly read'),
  steady: tr('van a ritmo de programa', 'go at a program-like pace'),
  ip: tr('entran sin cuenta', 'come in without an account'),
}

/** El nombre que le pusieron, o en qué se distingue. */
export function crowdName(c: Crowd, all: Crowd[]): string {
  if (c.name) return c.name
  const auto = (x: Crowd) => x.traits.map((t) => TRAITS[t] ?? t).join(tr(' y ', ' and ')) || tr('uso común', 'common use')
  const text = auto(c)
  const same = all.filter((x) => !x.name && auto(x) === text)
  return text[0]!.toUpperCase() + text.slice(1) + (same.length > 1 ? ` ${same.indexOf(c) + 1}` : '')
}
const accountIn = (m: Member) => {
  const [by, ...rest] = m.id.split(' ')
  return { by: by as By, id: rest.join(' '), name: (by === 'user' ? m.who?.userName : m.who?.customerName) ?? null }
}
const people = (n: number) => plural(n, tr('cuenta o IP', 'account or IP'), tr('cuentas o IP', 'accounts or IPs'))
const habits = (c: Crowd) =>
  [
    `${plural(c.usual.requests, tr('solicitud', 'request'), tr('solicitudes', 'requests'))} ${tr('por hora', 'an hour')}`,
    plural(c.usual.items, tr('dato', 'item'), tr('datos', 'items')),
    plural(c.usual.routes, tr('ruta', 'route'), tr('rutas', 'routes')),
    tr(`cambian algo en el ${c.usual.writes} %`, `${c.usual.writes} % change something`),
  ].join(' · ')

/** Los grupos que hizo la red; al tocar uno se ve quién está adentro. */
export function Crowds({ list, onOpen }: { list: CrowdList; onOpen: (id: string) => void }) {
  const rows = [...list.crowds.map((c) => ({ id: c.id, name: crowdName(c, list.crowds), about: c.count ? habits(c) : tr('Nadie por ahora', 'Nobody for now'), count: c.count })), ...(list.loose ? [{ id: '', name: tr('Sin grupo', 'No group'), about: tr('Se comparan con todo el proyecto', 'Compared with the whole project'), count: list.loose }] : [])]
  return (
    <section>
      <div className="flex items-center gap-0.5">
        <Heading>{tr('Grupos', 'Groups')}</Heading>
        <Hint label={tr('Grupos', 'Groups')}>
          {tr('La red junta sola a quienes usan la app parecido y compara a cada uno con los suyos. Los revisa cada día con el uso de los últimos 30 días. Lo que cambies a mano se respeta.', 'The network groups those who use the app alike and compares each one with its own. It reviews them daily with the last 30 days of use. What you change by hand stays.')}
        </Hint>
      </div>
      <ul className="mt-2 border-t border-fill/[.09]">
        {rows.map((r) => (
          <li key={r.id} className="border-b border-fill/[.07]">
            <button type="button" data-crowd={r.id} onClick={() => onOpen(r.id)} className="-mx-2 flex w-[calc(100%+16px)] items-center gap-3 rounded-lg px-2 py-2.5 text-left transition-colors hover:bg-fill/[.05]">
              <span className="min-w-0 flex-1">
                <span className={`block truncate text-[15px] ${r.id ? '' : 'text-ink-2'}`}>{r.name}</span>
                <span className="block text-[13px] leading-5 text-ink-3">{r.about}</span>
              </span>
              <span className="text-[15px] tabular-nums text-ink-2">{number(r.count)}</span>
              <svg viewBox="0 0 8 12" aria-hidden className="h-2.5 w-2 shrink-0 fill-none stroke-ink-4 stroke-[1.8]" strokeLinecap="round" strokeLinejoin="round">
                <path d="m2 1.5 4 4.5-4 4.5" />
              </svg>
            </button>
          </li>
        ))}
        {!list.crowds.length && <li className="py-3 text-[13px] leading-5 text-ink-3">{tr('Todavía no hay grupos: hacen falta al menos 10 cuentas o IP con 8 horas de uso en 2 días.', 'No groups yet: it takes at least 10 accounts or IPs with 8 hours of use over 2 days.')}</li>}
      </ul>
    </section>
  )
}

/** El título del panel mientras se ve un grupo: volver, y su nombre para cambiarlo ahí mismo. */
export function CrowdTitle({ app, id, list, onBack, onChange }: { app: string; id: string; list: CrowdList; onBack: () => void; onChange: () => Promise<unknown> }) {
  const crowd = list.crowds.find((c) => c.id === id)
  const plain = list.crowds.map((c) => (c.id === id ? { ...c, name: null } : c))
  const auto = crowd ? crowdName(plain.find((c) => c.id === id)!, plain) : ''
  const now = crowd?.name ?? auto
  const [name, setName] = useState(now)
  useEffect(() => setName(now), [now])
  const save = async () => {
    const next = name.trim()
    // vacío vuelve al que se le puso solo
    if (!next) setName(auto)
    if (next !== now && (next || crowd?.name) && (await act('set-crowd', { app, id, name: next }, tr('Nombre guardado', 'Name saved')))) await onChange()
  }
  return (
    <>
      <button type="button" onClick={onBack} className="-ml-2 mb-1 flex h-8 items-center gap-1.5 rounded-md px-2 text-[13px] font-medium text-accent hover:bg-accent/[.12]">
        <svg viewBox="0 0 8 12" aria-hidden className="h-2.5 w-2 fill-none stroke-current stroke-[1.8]" strokeLinecap="round" strokeLinejoin="round">
          <path d="m6 1.5-4 4.5 4 4.5" />
        </svg>
        {tr('Red neuronal', 'Neural network')}
      </button>
      {crowd ? (
        // el nombre se guarda al salir del campo o con Enter
        <div className="rounded-lg [&:has(input:not(:read-only):hover)]:bg-fill/[.05] [&:has(input:not(:read-only):focus)]:bg-fill/[.07] -mx-2 flex items-center gap-2 px-2 transition-colors" title={canEdit() ? tr('Cambiar el nombre', 'Rename') : undefined} onBlur={() => void save()} onKeyDown={(e) => e.key === 'Enter' && (e.target as HTMLElement).blur()}>
          <NameInput label={tr('Nombre del grupo', 'Group name')} value={name} onChange={(v) => setName(v.slice(0, 60))} />
          {canEdit() && (
            <svg viewBox="0 0 16 16" aria-hidden className="pointer-events-none h-4 w-4 shrink-0 fill-none stroke-ink-3 stroke-[1.4]" strokeLinecap="round" strokeLinejoin="round">
              <path d="m3 13 .7-2.8 7.2-7.2a1.4 1.4 0 0 1 2 2l-7.2 7.3L3 13Z" />
            </svg>
          )}
        </div>
      ) : (
        <h2 className="text-[20px] font-bold leading-8 tracking-[-0.02em]">{tr('Sin grupo', 'No group')}</h2>
      )}
      <p className="pt-1 text-[13px] leading-5 text-ink-3">{crowd ? (crowd.count ? tr(`Lo común aquí: ${habits(crowd)}`, `Common here: ${habits(crowd)}`) : tr('Nadie por ahora', 'Nobody for now')) : tr('Les falta uso para saber cómo son, o alguien los sacó. Se comparan con todo el proyecto.', 'They need more use to know what they are like, or someone took them out. They are compared with the whole project.')}</p>
    </>
  )
}

/** Quién está en un grupo, y cómo moverlo o sacarlo; `picked` lo tiene el panel, que muestra abajo qué hacer con ellos. */
export function CrowdInside({ app, id, list, onChange, onStream }: { app: string; id: string; list: CrowdList; onChange: () => Promise<unknown>; onStream: (f: Find) => void }) {
  const [q, setQ] = useState('')
  const [word, setWord] = useState('')
  const [picked, setPicked] = useState<string[]>([])
  const [menu, setMenu] = useState<{ m: Member; x: number; y: number } | null>(null)
  const top = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const t = setTimeout(() => setWord(q.trim()), 200)
    return () => clearTimeout(t)
  }, [q])
  useEffect(() => {
    top.current?.parentElement?.scrollTo(0, 0)
  }, [])
  const { value: v, error, reload } = useLoad<Inside>('crowds', { app, id, q: word })
  const nameOf = (c: string) => {
    const found = list.crowds.find((x) => x.id === c)
    return found ? crowdName(found, list.crowds) : tr('otro grupo', 'another group')
  }
  const title = (m: Member) => (m.who && whoName(m.who)) || m.id.slice(m.id.indexOf(' ') + 1)
  const hand = new Set(v?.members.filter((m) => m.hand).map((m) => m.id))
  /** A dónde pueden ir; con `auto` vuelve a decidir la red. */
  const places = (ids: string[]): Option[] => [
    ...list.crowds.filter((c) => c.id !== id).map((c) => [c.id, crowdName(c, list.crowds), c.count] as const),
    ...(id ? ([['none', tr('Sacar del grupo', 'Take out of the group')]] as const) : []),
    ...(ids.some((x) => hand.has(x)) ? ([['auto', tr('Que decida la red', 'Let the network decide')]] as const) : []),
  ]
  const move = async (ids: string[], to: string) => {
    const who = ids.length === 1 && v?.members.find((m) => m.id === ids[0])
    const name = who ? title(who) : people(ids.length)
    const said =
      to === 'auto' ? tr(`${name}: la red decide en menos de un minuto`, `${name}: the network decides in under a minute`)
      : to === 'none' ? tr(`${name}: por fuera del grupo`, `${name}: out of the group`)
      : tr(`${name}: ahora en ${nameOf(to)}`, `${name}: now in ${nameOf(to)}`)
    if (!(await act('move-crowd', { app, ids, to: to === 'auto' ? null : to === 'none' ? '' : to }, said))) return
    setPicked([])
    await Promise.all([reload(), onChange()])
  }
  const toggle = (of: string) => setPicked((p) => (p.includes(of) ? p.filter((x) => x !== of) : [...p, of]))
  const stream = (m: Member) => {
    const at = m.id.indexOf(' ')
    const [kind, value] = [m.id.slice(0, at), m.id.slice(at + 1)]
    onStream(kind === 'ip' ? { ip: value } : kind === 'user' ? { user: value } : { customer: value })
  }
  const items = (m: Member): MenuItem[] => [
    { label: tr('Ver solicitudes', 'See requests'), onPick: () => stream(m) },
    { label: tr('Copiar', 'Copy'), onPick: () => copy(m.id.slice(m.id.indexOf(' ') + 1)) },
    ...(canEdit() ? (['line', ...places([m.id]).map(([to, label]) => ({ label: to === 'none' || to === 'auto' ? label : tr(`Mover a ${label}`, `Move to ${label}`), tone: to === 'none' ? ('bad' as const) : undefined, onPick: () => void move([m.id], to) }))] as MenuItem[]) : []),
  ]
  const all = !!v?.ids.length && v.ids.every((x) => picked.includes(x))
  return (
    <div ref={top}>
      <div className="sticky top-0 z-10 flex min-h-12 items-center gap-2 border-b border-fill/[.09] bg-panel">
        {picked.length ? (
          <>
            <span className="flex-1 text-[14px] font-medium">{tr(`${number(picked.length)} ${picked.length === 1 ? 'elegido' : 'elegidos'}`, `${number(picked.length)} chosen`)}</span>
            {!all && v && <TextButton onClick={() => setPicked(v.ids)}>{tr(`Elegir los ${number(v.ids.length)}`, `Choose all ${number(v.ids.length)}`)}</TextButton>}
            <TextButton onClick={() => setPicked([])}>{tr('Ninguno', 'None')}</TextButton>
            <TextMenu filled always label={tr('Mover a…', 'Move to…')} value="-" options={places(picked)} onChange={(to) => void move(picked, to)} />
          </>
        ) : (
          <>
            <Field type="search" data-calm="" className="flex-1" placeholder={tr('Buscar cuenta, cliente o IP', 'Search account, customer or IP')} value={q} onChange={(e) => setQ(e.target.value)} />
            {v && <span className="text-[13px] text-ink-3">{people(v.total)}</span>}
          </>
        )}
      </div>
      {!v ? (
        <Status loading error={error} empty={null} />
      ) : (
        <ul>
          {v.members.map((m) => {
            const ip = m.id.startsWith('ip ')
            const name = title(m)
            return (
              <li key={m.id} data-member={m.id} onContextMenu={(e) => setMenu({ m, ...menuPoint(e as never) })} className="flex min-h-14 items-center gap-3 border-b border-fill/[.07] py-2">
                <label className="flex min-w-0 flex-1 cursor-pointer items-center gap-3">
                  {canEdit() && <input type="checkbox" aria-label={tr(`Elegir ${name}`, `Choose ${name}`)} checked={picked.includes(m.id)} onChange={() => toggle(m.id)} className="h-4 w-4 shrink-0 accent-accent" />}
                  <span className="min-w-0">
                    <span className="block truncate text-[15px]">{ip ? <Mono>{name}</Mono> : name}</span>
                    <span className="block text-[13px] leading-5 text-ink-3">
                      {plural(m.hours, tr('hora de uso', 'hour of use'), tr('horas de uso', 'hours of use'))} · {tr(`${number(m.requests)} por hora`, `${number(m.requests)} an hour`)}
                      {m.hand && ` · ${id ? tr('puesto a mano', 'put here by hand') : tr('sacado a mano', 'taken out by hand')}`}
                    </span>
                    {m.change && <span className="block text-[13px] leading-5 text-warn">{tr(`Cambió solo ${ago(m.change.at)}: estaba en ${nameOf(m.change.from)}`, `Changed on its own ${ago(m.change.at)}: it was in ${nameOf(m.change.from)}`)}</span>}
                  </span>
                </label>
                {!picked.length && (ip ? <Decide ip={name} /> : <DecideAccount account={accountIn(m)} />)}
                {canEdit() && !picked.length && places([m.id]).length > 0 && <TextMenu always label={tr('Mover', 'Move')} value="-" options={places([m.id])} onChange={(to) => void move([m.id], to)} />}
              </li>
            )
          })}
          {!v.members.length && <li className="py-4 text-[14px] text-ink-4">{word ? tr('Nadie coincide', 'Nobody matches') : tr('Nadie por ahora', 'Nobody for now')}</li>}
          {v.total > v.members.length && <li className="py-3 text-[13px] text-ink-3">{tr(`Se ven los ${v.members.length} que más la usan. Busca para ver otros.`, `These are the ${v.members.length} who use it most. Search to see others.`)}</li>}
        </ul>
      )}
      {menu && <PointMenu at={menu} label={title(menu.m)} items={items(menu.m)} onClose={() => setMenu(null)} />}
    </div>
  )
}
