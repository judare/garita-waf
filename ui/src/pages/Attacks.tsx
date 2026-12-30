import { useEffect, useState, type ReactNode } from 'react'
import { ANYTHING, api, canEdit, flip, many, type Attack, type Block, type Count, type Search } from '../api'
import { download, isoDate } from '../csv'
import { attackName, ACTIONS, ago, country, fullDate, kindName, moment, ruleName, number, plural, remaining, WHERE } from '../format'
import { act, AgentIcons, AgentProps, RobotMark, Chip, Download, Field, FilterButton, FIXED, Flag, flagOf, FromProps, Ip, type MenuItem, menuPoint, Mono, PageTitle, Part, PickMany, PointMenu, Prop, Sheet, SideScroll, Status, Switch, TextButton, toast, useLoad, useSolo, RiskChip, WhoProps } from '../kit'
import { AccountSheet, accountOf } from './AccountSheet'
import { Activity } from './Activity'
import { BlockSheet } from './BlockSheet'
import { Networks } from './Networks'
import { KindIcon } from '../KindIcon'
import { LOCALE, tr } from '../lang'
import { IpScore } from '../reputation'

/** Los filtros que dicen cuántos hay de cada opción. */
type Facet = 'kind' | 'action' | 'cc' | 'isp' | 'net'
type Page = { events: Attack[]; more: boolean; /** El agente guarda notas y casos */ cases?: boolean; counts: Record<Facet, Count[]> }
/** Un renglón: un ataque, un bloqueo, o el ataque que causó un bloqueo que sigue en pie. */
type Item = { key: string; at: number; e?: Attack; b?: Block }

const TIMES = [
  ['', tr('Últimos 30 días', 'Last 30 days')],
  ['1', tr('Última hora', 'Last hour')],
  ['24', tr('Últimas 24 h', 'Last 24 h')],
  ['168', tr('Últimos 7 días', 'Last 7 days')],
] as const
const HOUR = 3_600_000
/** En `Resultado`: no es algo que pasó sino cómo están las IP en este momento. */
const NOW = 'now'
const RESULTS: Record<string, string> = { [NOW]: tr('Bloqueadas ahora', 'Blocked now'), blocked: tr('Causó un bloqueo', 'Caused a block'), denied: tr('Rechazado', 'Rejected'), monitored: tr('Registrado', 'Logged') }
const NET_NAMES: Record<string, string> = { vpn: 'VPN', tor: 'Tor' }

type Picked = Facet | 'rule' | 'hours'
/** Cómo se dice cada filtro puesto. */
const CHIPS: [Picked, (v: string) => string][] = [
  ['kind', kindName],
  ['rule', (v) => tr(`Regla: ${ruleName(v)}`, `Rule: ${ruleName(v)}`)],
  ['action', (v) => (v === 'blocked' ? tr('Solo lo que causó un bloqueo', 'Only what caused a block') : (RESULTS[v] ?? v))],
  ['hours', (v) => TIMES.find(([id]) => id === v)?.[1] ?? v],
  ['cc', country],
  ['isp', (v) => v],
  ['net', (v) => NET_NAMES[v] ?? v],
]

const FACETS: Record<Facet, (b: Block) => string[]> = {
  kind: (b) => [b.kind],
  action: () => ['blocked'],
  cc: (b) => (b.place ? [b.place.cc] : []),
  isp: (b) => (b.isp ? [b.isp] : []),
  net: (b) => b.nets,
}

/** ¿Este ataque fue el que la bloqueó? Se anotan con un instante de diferencia. */
const caused = (e: Attack, b: Block) => e.action === 'blocked' && e.ip === b.ip && e.rule === b.rule && Math.abs(e.at - b.at) < 2000

/** Igual que `among` en `src/stats.rs`. */
const among = (wanted: string, value?: string | null) => !wanted || many(wanted).some((w) => w === value)

/** Los mismos filtros que el servidor aplica a los ataques. */
function fits(b: Block, s: Search) {
  const word = s.q.trim().toLowerCase()
  return (
    (!s.rule || b.rule === s.rule) &&
    among(s.kind, b.kind) &&
    (among(s.action, 'blocked') || s.action === NOW) &&
    among(s.cc, b.place?.cc) &&
    among(s.isp, b.isp) &&
    (!s.net || b.nets.some((n) => among(s.net, n))) &&
    (!s.hours || b.at > Date.now() - Number(s.hours) * HOUR) &&
    [b.ip, b.detail, b.rule].some((t) => t.toLowerCase().includes(word))
  )
}

export function Attacks(p: {
  app: string
  search: Search
  setSearch: (s: Search) => void
  nameOf: (app: string) => string
  /** El agente entiende un filtro con varias opciones */
  several: boolean
  onHoneypot: (visit: string) => void
  /** La app dice de quién es cada sesión: también se bloquean usuarios y clientes */
  accounts: boolean
}) {
  const { app, search, setSearch, nameOf } = p
  const [adding, setAdding] = useState(false)
  const [q, setQ] = useState(search.q)
  const [older, setOlder] = useState<Page | null>(null)
  const [open, setOpen] = useState<Item | null>(null)
  const [menu, setMenu] = useState<{ i: Item; x: number; y: number } | null>(null)
  const [noting, setNoting] = useState<Attack | null>(null)
  const view = search.action === NOW ? 'blocked' : 'all'
  const query = { ...search, app, action: view === 'blocked' ? null : search.action || null, hours: Number(search.hours) || null, stopped: !search.logged }
  // con más páginas o un detalle abierto no se refresca: la lista se movería bajo el dedo
  const { value, stale, error, reload: reloadEvents } = useLoad<Page>('events', query, !older && open === null && !menu && !noting)
  const { value: held, reload } = useLoad<{ blocks: Block[] }>('blocks', { app }, open === null)
  const key = JSON.stringify(query)

  useEffect(() => setQ(search.q), [search.q])
  useEffect(() => {
    setOlder(null)
    setOpen(null)
  }, [key])
  // busca al dejar de escribir
  useEffect(() => {
    if (q === search.q) return
    const id = setTimeout(() => setSearch({ ...search, q }), 300)
    return () => clearTimeout(id)
  }, [q, search, setSearch])

  const filtered = Object.entries(search).some(([key, value]) => key !== 'logged' && value)
  // un agente anterior a la 1.1.0 los manda igual
  const kept = (list: Attack[]) => (search.logged || search.action ? list : list.filter((e) => e.action !== 'monitored'))
  // un bloqueo automático cierra todos los proyectos, pero se lista donde pasó. Al buscar una IP exacta sale
  // aunque venga de otro: es como se averigua por qué alguien no puede entrar, y se le abre
  const blocks = (held?.blocks ?? []).filter((b) => b.app === app || b.ip === search.q.trim())
  const events = value ? [...value.events, ...(older?.events ?? [])] : []
  const more = older ? older.more : (value?.more ?? false)

  /** Ataques y bloqueos juntos. Los bloqueos más viejos que lo cargado esperan a su página. */
  const merge = (list: Attack[], cut: boolean): Item[] => {
    const since = cut ? (list.at(-1)?.at ?? 0) : 0
    const alone = blocks.filter((b) => b.at >= since && fits(b, search) && !list.some((e) => caused(e, b)))
    // lo guardado antes trae la misma cuenta una vez por cada IP: se muestra la primera de cada hora
    const seen = new Set<string>()
    const once = kept(list).filter((e) => {
      if (e.kind !== 'identity' || !e.who?.userId || e.action === 'blocked') return true
      const key = [e.rule, e.action, e.who.userId, Math.floor(e.at / HOUR)].join('\n')
      return !seen.has(key) && seen.add(key)
    })
    return [
      ...once.map((e) => ({ key: `e${e.id}`, at: e.at, e, b: blocks.find((b) => caused(e, b)) })),
      ...alone.map((b) => ({ key: `b${b.ip}/${b.at}`, at: b.at, b })),
    ].sort((x, y) => y.at - x.at)
  }
  const onlyBlocks = (): Item[] =>
    blocks
      .filter((b) => fits(b, search))
      .sort((x, y) => y.at - x.at)
      .map((b) => ({ key: `b${b.ip}/${b.at}`, at: b.at, b, e: events.find((e) => caused(e, b)) }))
  const items = view === 'blocked' ? onlyBlocks() : value ? merge(events, more) : []

  /** Con más páginas cargadas no se vuelve a la primera: se cambia aquí lo mismo que en el servidor. */
  const setCase = async (e: Attack, change: { closed?: boolean; note?: string; same?: boolean }, said: string) => {
    if (!(await act('set-case', { app, id: e.id, ...change }, said))) return false
    if (older)
      setOlder({
        ...older,
        events: older.events.map((x) =>
          x.id === e.id || (change.same && e.ip && x.ip === e.ip) ? { ...x, case: { by: '', ...x.case, at: Date.now(), closed: change.closed ?? x.case?.closed ?? false, note: (x.id === e.id ? change.note : undefined) ?? x.case?.note ?? '' } } : x,
        ),
      })
    await reloadEvents()
    return true
  }
  const caseActions = value?.cases && canEdit() ? { set: setCase, note: setNoting } : null
  const menuOf = ({ e, b }: Item): MenuItem[] => {
    const o = (e ?? b)!
    const change = async (action: string, data: object, said: string) => (await act(action, { app, ip: o.ip, ...data }, said)) && void reload()
    const held = b ?? blocks.find((x) => x.ip === o.ip)
    const closed = !!e?.case?.closed
    const others = e?.ip ? events.filter((x) => x.ip === e.ip && !!x.case?.closed === closed).length : 0
    const about: MenuItem[] = !o.ip
      ? []
      : held
        ? [{ label: tr('Desbloquear IP', 'Unblock IP'), onPick: () => void change('unblock', {}, tr(`${o.ip} ya puede entrar`, `${o.ip} can get in now`)) }]
        : [{ label: tr('Bloquear IP 7 días', 'Block IP for 7 days'), tone: 'bad', onPick: () => void change('block', { note: tr(`Por ${kindName(o.kind)}`, `For ${kindName(o.kind)}`), minutes: 10_080 }, tr(`${o.ip} bloqueada 7 días`, `${o.ip} blocked for 7 days`)) }]
    if (!e || !caseActions) return about
    const [said, one, all] = closed
      ? [tr('Caso abierto otra vez', 'Case reopened'), tr('Abrir otra vez', 'Reopen'), tr('Abrir todos los de esta IP', 'Reopen all from this IP')]
      : [tr('Caso resuelto', 'Case resolved'), tr('Cerrar caso', 'Close case'), tr('Cerrar todos los de esta IP', 'Close all from this IP')]
    return [
      ...about,
      { label: e.case?.note ? tr('Editar nota', 'Edit note') : tr('Dejar nota', 'Leave a note'), onPick: () => setNoting(e) },
      ...(about.length ? (['line'] as const) : []),
      { label: one, tone: 'accent', onPick: () => void setCase(e, { closed: !closed }, said) },
      ...(others > 1 ? [{ label: all, onPick: () => void setCase(e, { closed: !closed, same: true }, said) }] : []),
    ]
  }

  const loadMore = async () => {
    const next = await api<Page>('events', { ...query, before: events.at(-1)?.id }).catch(() => null)
    if (next) setOlder({ ...next, events: [...(older?.events ?? []), ...next.events] })
  }
  const save = async () => {
    const page = view === 'all' ? await api<Page>('events', { ...query, all: true }) : null
    const list = page ? merge(page.events, page.more) : items
    download(
      tr(`${view === 'all' ? 'ataques' : 'bloqueadas'}-${app}`, `${view === 'all' ? 'attacks' : 'blocked'}-${app}`),
      [tr('Fecha', 'Date'), 'IP', tr('País', 'Country'), tr('Ciudad', 'City'), tr('Proveedor', 'Provider'), tr('Red', 'Network'), tr('Tipo', 'Type'), tr('Resultado', 'Result'), tr('Bloqueada hasta', 'Blocked until'), tr('Intentos desde el bloqueo', 'Attempts since the block'), tr('Método', 'Method'), tr('Ruta o motivo', 'Path or reason'), tr('Regla', 'Rule'), tr('Dónde', 'Where'), tr('Coincidió', 'Matched'), tr('Navegador', 'Browser'), tr('Cliente', 'Customer'), tr('Usuario', 'User'), tr('Resuelto', 'Resolved'), tr('Nota', 'Note')],
      list.map(({ at, e, b }) => {
        const o = (e ?? b)!
        return [
          isoDate(at), o.ip, o.place && country(o.place.cc), o.place?.city, o.isp, o.asn && `AS${o.asn}`, o.vpn ?? o.nets.join(' '), kindName(o.kind),
          ACTIONS[e?.action ?? 'blocked'].label, b && (b.until ? isoDate(b.until) : tr('Siempre', 'Forever')), b?.hits,
          e?.method, e?.path ?? b?.detail, o.rule, e && (WHERE[e.where] ?? e.where), e?.sample, e?.agent,
          e?.who && (e.who.customerName ?? e.who.customerId), e?.who && (e.who.userName ?? e.who.userId), e?.case?.closed ? tr('Sí', 'Yes') : '', e?.case?.note,
        ]
      }),
    )
    toast(page?.more ? tr(`Solo los ${number(list.length)} más recientes: filtra para bajar los demás`, `Only the latest ${number(list.length)}: filter to download the rest`) : tr(`${number(list.length)} en el archivo`, `${number(list.length)} in the file`))
  }

  /** De cada opción, cuántos quedarían con los demás filtros puestos. */
  const counted = (facet: Facet): Count[] => {
    const sum = new Map<string, number>()
    const attacks = view === 'all' || facet === 'action'
    if (attacks) for (const c of value?.counts?.[facet] ?? []) sum.set(c.name, c.count)
    for (const b of blocks) {
      // los que vienen de un ataque de aquí ya los contó el servidor
      if (attacks && b.kind !== 'manual' && b.app === app) continue
      if (fits(b, { ...search, [facet]: '' })) for (const id of FACETS[facet](b)) sum.set(id, (sum.get(id) ?? 0) + 1)
    }
    return [...sum].map(([name, count]) => ({ name, count })).sort((x, y) => y.count - x.count)
  }
  const results = [{ name: NOW, count: blocks.filter((b) => fits(b, { ...search, action: '' })).length }, ...counted('action')]
  const logged = results.find((r) => r.name === 'monitored')?.count ?? 0
  const [choosing, setChoosing] = useState(false)
  const chips = CHIPS.filter(([key]) => search[key])
  const pick = (key: Picked, value: string) => setSearch({ ...search, q, [key]: value })
  const [countries, isps, nets] = [counted('cc'), counted('isp'), counted('net')]

  return (
    <>
      <PageTitle
        right={
          <TextButton edits tone="accent" onClick={() => setAdding(true)}>
            {p.accounts ? tr('Bloquear', 'Block') : tr('Bloquear IP', 'Block IP')}
          </TextButton>
        }
      >
        {tr('Ataques', 'Attacks')}
      </PageTitle>
      <div className="mt-5 flex flex-wrap items-center gap-x-3 gap-y-1">
        <label className="flex min-w-[220px] flex-1 items-center gap-2">
          <svg viewBox="0 0 16 16" aria-hidden className="h-4 w-4 shrink-0 fill-none stroke-ink-4 stroke-[1.6]">
            <circle cx="7" cy="7" r="4.5" />
            <path d="m10.5 10.5 3 3" strokeLinecap="round" />
          </svg>
          <Field type="search" className="flex-1" placeholder={tr('Buscar IP, ruta, regla o cuenta', 'Search IP, path, rule or account')} value={q} onChange={(e) => setQ(e.target.value)} />
        </label>
        {!search.action && (
          <Switch className="flex h-9 items-center gap-2 whitespace-nowrap pr-2 text-[13px] text-ink-2" on={!!search.logged} onChange={(on) => setSearch({ ...search, q, logged: on ? '1' : '' })}>
            {tr('Solo registrados', 'Logged only')}
            {logged > 0 && <span className="text-ink-4"> {number(logged)}</span>}
          </Switch>
        )}
        <FilterButton count={chips.length} onClick={() => setChoosing(true)} />
        <Download disabled={!items.length} onClick={save} />
      </div>
      {chips.length > 0 && (
        <div className="mb-2 mt-3 flex flex-wrap items-center gap-1.5">
          {chips.flatMap(([key, label]) =>
            many(search[key]).map((v) => (
              <Chip key={key + v} on onClick={() => pick(key, flip(search[key], v))}>
                {key === 'action' && many(search[key]).length > 1 ? RESULTS[v] : label(v)} ×
              </Chip>
            )),
          )}
        </div>
      )}
      <div className={`transition-opacity ${stale && value && view === 'all' ? 'opacity-50' : ''}`}>
        {items.length > 0 && <Table items={items} more={more && view === 'all'} elsewhere={(b) => (b && b.app !== app ? nameOf(b.app) : null)} onOpen={setOpen} onMenu={canEdit() ? (i, x, y) => setMenu({ i, x, y }) : undefined} />}
        {more && view === 'all' && (
          <div className="mt-4 text-center">
            <TextButton tone="accent" onClick={() => void loadMore()}>
              {tr('Ver más', 'See more')}
            </TextButton>
          </div>
        )}
      </div>
      {!items.length && (
        <Status loading={view === 'all' ? !value : !held} error={error} empty={!search.logged && !search.action && logged > 0 ? tr('Nada detenido: solo hay registrados', 'Nothing stopped: there are only logged ones') : search.action === 'blocked' && JSON.stringify(search) === JSON.stringify({ ...ANYTHING, action: 'blocked' }) ? tr('Ningún bloqueo. Quita el filtro para ver los rechazos', 'No blocks. Remove the filter to see what was rejected') : filtered ? tr('Nada coincide', 'No matches') : tr('Ningún ataque', 'No attacks')} />
      )}
      {open && (
        <Detail
          i={open}
          app={app}
          nameOf={nameOf}
          onSameIp={(ip) => setSearch({ ...ANYTHING, logged: '1', q: ip })}
          onChange={() => void reload()}
          cases={caseActions}
          onHoneypot={p.onHoneypot}
          onClose={() => setOpen(null)}
        />
      )}
      {menu && menuOf(menu.i).length > 0 && <PointMenu at={menu} label={one(menu.i).ip || attackName(one(menu.i))} items={menuOf(menu.i)} onClose={() => setMenu(null)} />}
      {noting && <Note e={noting} onSave={(note) => setCase(noting, { note }, note ? tr('Nota guardada', 'Note saved') : tr('Nota borrada', 'Note deleted'))} onClose={() => setNoting(null)} />}
      {choosing && (
        <Choose
          search={search}
          several={p.several}
          counts={{ kind: counted('kind'), action: results, cc: countries, isp: isps, net: nets }}
          onPick={pick}
          onClear={() => setSearch({ ...ANYTHING, q, logged: search.logged })}
          onClose={() => setChoosing(false)}
        />
      )}
      {adding && <BlockSheet app={app} accounts={p.accounts} onDone={() => void reload()} onClose={() => setAdding(false)} />}
    </>
  )
}

/** Los de un mismo tipo se suman entre sí, y cada tipo le quita a los demás; tocar el que ya está lo quita. Cada opción dice cuántos quedarían. */
function Choose({ search, several, counts, onPick, onClear, onClose }: { search: Search; several: boolean; counts: Record<Facet, Count[]>; onPick: (key: Picked, value: string) => void; onClear: () => void; onClose: () => void }) {
  const chips = (key: Picked, list: { name: string; count?: number }[], label: (id: string) => string, icon?: (id: string) => ReactNode) => (
    <div className="flex flex-wrap gap-1.5">
      {[...list, ...many(search[key]).filter((v) => !list.some((c) => c.name === v)).map((name) => ({ name, count: 0 }))].map(({ name, count }) => (
        <Chip key={name} on={many(search[key]).includes(name)} onClick={() => onPick(key, flip(search[key], name, several && key !== 'hours' && name !== NOW && search[key] !== NOW))}>
          <span className="flex items-center gap-1.5">
            {icon?.(name)}
            {label(name)}
            {count !== undefined && <span className="font-normal opacity-60">{number(count)}</span>}
          </span>
        </Chip>
      ))}
    </div>
  )
  const menu = (key: 'cc' | 'isp', label: string, any: string, name?: (id: string) => string) =>
    // un proyecto privado no guarda la IP: no hay por dónde filtrar
    (counts[key].length > 0 || search[key]) && (
      <Part label={label}>
        <PickMany label={any} add={tr('Agregar', 'Add')} several={several} icon={key === 'cc' ? flagOf : undefined} name={name} value={search[key]} options={counts[key].map((c) => [c.name, name?.(c.name) ?? c.name, c.count])} onChange={(v) => onPick(key, v)} />
      </Part>
    )
  return (
    <Sheet title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">{tr('Filtros', 'Filters')}</h2>} onClose={onClose}>
      <div className="space-y-6">
        {(counts.kind.length > 0 || search.kind) && <Part label={tr('Tipo', 'Type')}>{chips('kind', counts.kind, kindName, (kind) => <KindIcon kind={kind} className="h-[13px] w-[13px]" />)}</Part>}
        {/* solo cuando se llega desde Reglas */}
        {search.rule && <Part label={tr('Regla', 'Rule')}>{chips('rule', [{ name: search.rule }], ruleName)}</Part>}
        <Part label={tr('Resultado', 'Result')}>{chips('action', counts.action, (id) => RESULTS[id] ?? id)}</Part>
        <Part label={tr('Cuándo', 'When')}>{chips('hours', TIMES.filter(([id]) => id).map(([name]) => ({ name })), (id) => TIMES.find(([v]) => v === id)?.[1] ?? id)}</Part>
        {(counts.net.length > 0 || search.net) && <Part label={tr('VPN y Tor', 'VPN and Tor')}>{chips('net', counts.net, (id) => NET_NAMES[id] ?? id)}</Part>}
        {menu('cc', tr('País', 'Country'), tr('Todos los países', 'All countries'), country)}
        {menu('isp', tr('Proveedor de internet', 'Internet provider'), tr('Todos los proveedores', 'All providers'))}
        <div className="-ml-2.5">
          <TextButton onClick={onClear}>{tr('Quitar filtros', 'Clear filters')}</TextButton>
        </div>
      </div>
    </Sheet>
  )
}

type CaseActions = { set: (e: Attack, change: { closed: boolean }, said: string) => Promise<boolean>; note: (e: Attack) => void }

/** Lo que se averiguó o se hizo con un ataque. La ve todo el equipo. */
function Note({ e, onSave, onClose }: { e: Attack; onSave: (note: string) => Promise<boolean>; onClose: () => void }) {
  const [text, setText] = useState(e.case?.note ?? '')
  return (
    <Sheet
      title={
        <>
          <h2 className="text-[20px] font-bold tracking-[-0.02em]">{tr('Nota', 'Note')}</h2>
          <p className="pt-0.5 text-[13px] text-ink-3">{attackName(e)}{e.ip && ` · ${e.ip}`} <IpScore ip={e.ip} className="pl-1" /></p>
        </>
      }
      onClose={onClose}
    >
      <form
        onSubmit={async (ev) => {
          ev.preventDefault()
          if (await onSave(text.trim())) onClose()
        }}
      >
        <textarea
          autoFocus
          aria-label={tr('Nota', 'Note')}
          rows={6}
          maxLength={1000}
          placeholder={tr('Qué se averiguó o qué se hizo', 'What was found or done')}
          value={text}
          onChange={(ev) => setText(ev.target.value)}
          className="block w-full resize-y rounded-[12px] bg-fill/[.06] px-3.5 py-3 text-[14px] leading-6 outline-none placeholder:text-ink-4 focus:bg-fill/[.09]"
        />
        <p className="pt-2 text-[12.5px] text-ink-3">{tr('La ve todo el equipo del proyecto.', 'Everyone on the project team sees it.')}</p>
        <div className="-ml-2.5 pt-2">
          <TextButton edits submit tone="accent" disabled={text.trim() === (e.case?.note ?? '')}>{tr('Guardar', 'Save')}</TextButton>
        </div>
      </form>
    </Sheet>
  )
}

/** Resuelto va en azul, en vez de lo que pasó; si la IP sigue bloqueada, se dicen los dos. */
function Result({ i }: { i: Item }) {
  const c = i.e?.case
  return (
    <span className="inline-flex items-center gap-1.5">
      {c?.closed && <span title={tr('Caso cerrado', 'Case closed')} className="inline-block rounded-[5px] soft bg-accent/15 px-1.5 text-[11px] font-semibold leading-[18px] text-accent">{tr('Resuelto', 'Resolved')}</span>}
      {(!c?.closed || i.b) && <Happened i={i} />}
      {c?.note && (
        <span title={c.note} aria-label={tr(`Nota: ${c.note}`, `Note: ${c.note}`)} role="img" className="text-ink-3">
          <svg viewBox="0 0 16 16" aria-hidden className="h-[13px] w-[13px] fill-none stroke-current stroke-[1.4]" strokeLinejoin="round" strokeLinecap="round">
            <path d="M3 2.8h10v7.4H8.2L5 13v-2.8H3zM5.4 5.4h5.2M5.4 7.6h3.4" />
          </svg>
        </span>
      )}
    </span>
  )
}

/** Lo detenido va en rojo; lo que solo se registró pasó: en amarillo. */
function Happened({ i: { e, b } }: { i: Item }) {
  const chip = 'inline-block rounded-[5px] px-1.5 align-middle text-[11px] font-semibold leading-[18px]'
  const plain = 'text-[12.5px]'
  if (b) return <span className={`${chip} soft bg-bad/15 text-bad`}>{b.until ? tr(`Bloq. por ${remaining(b.until)}`, `Blocked · ${remaining(b.until)}`) : tr('Bloq. para siempre', 'Blocked forever')}</span>
  if (e?.action === 'blocked') return <span className={`${plain} text-bad`}>{tr('Estuvo bloqueada', 'Was blocked')}</span>
  if (e?.action === 'denied') return <span className={`${chip} soft bg-bad/15 text-bad`}>{tr('Rechazado', 'Rejected')}</span>
  return <span className={`${plain} text-warn`}>{tr('Registrado', 'Logged')}</span>
}

/** Vienen de lo último a lo primero: cada día queda junto. */
function byDay(items: Item[]): [string, Item[]][] {
  const days = new Map<string, Item[]>()
  const name = (at: number) => new Date(at).toLocaleDateString(LOCALE, { weekday: 'long', day: 'numeric', month: 'long' })
  const today = new Date()
  const yesterday = new Date(today.getFullYear(), today.getMonth(), today.getDate() - 1)
  for (const i of items) {
    const day = name(i.at)
    const list = days.get(day)
    if (list) list.push(i)
    else days.set(day, [i])
  }
  return [...days].map(([day, list]) => [
    day === name(today.getTime()) ? tr('Hoy', 'Today') : day === name(yesterday.getTime()) ? tr('Ayer', 'Yesterday') : day[0]!.toUpperCase() + day.slice(1),
    list,
  ])
}

type Column = { id: string; label: string; /** Hasta dónde crece; lo demás se corta y sale completo al pasar el cursor */ max: string; cell: (i: Item) => ReactNode; title?: (i: Item) => string | undefined }

const one = ({ e, b }: Item) => (e ?? b)!
const NONE = <span className="text-ink-4">—</span>

/** Un dato por columna y una línea por ataque. Se desplaza de lado; quién y qué fue quedan fijos. */
function Table({ items, more, elsewhere, onOpen, onMenu }: { items: Item[]; /** Faltan por cargar */ more: boolean; elsewhere: (b?: Block) => string | null; onOpen: (i: Item) => void; /** Clic derecho, o la tecla de menú */ onMenu?: (i: Item, x: number, y: number) => void }) {
  const known = items.some((i) => i.e?.who)
  const nets = items.some((i) => one(i).nets.length > 0)
  const all: (Column | false)[] = [
    { id: 'kind', label: tr('Ataque', 'Attack'), max: 'max-w-[190px]', cell: (i) => <span className="font-medium">{attackName(one(i))}</span>, title: (i) => attackName(one(i)) },
    { id: 'result', label: tr('Resultado', 'Result'), max: '', cell: (i) => <Result i={i} /> },
    {
      id: 'when',
      label: tr('Cuándo', 'When'),
      max: '',
      cell: (i) => moment(i.at),
      title: (i) => fullDate(i.at),
    },
    {
      id: 'path',
      label: tr('Ruta o motivo', 'Path or reason'),
      max: 'max-w-[340px]',
      cell: ({ e, b }) => (
        <>
          {elsewhere(b) && <span className="text-ink-3">{tr(`En ${elsewhere(b)} · `, `On ${elsewhere(b)} · `)}</span>}
          {e ? (
            <Mono>
              <span className="text-ink-3">{e.method}</span> {e.path}
            </Mono>
          ) : (
            b?.detail || NONE
          )}
        </>
      ),
      title: ({ e, b }) => (e ? `${e.method} ${e.path}` : b?.detail),
    },
    known && {
      id: 'user',
      label: tr('Usuario', 'User'),
      max: 'max-w-[190px]',
      cell: ({ e }) =>
        e?.who?.userId ? (
          <span className="flex items-center gap-1.5">
            <span className="truncate">{e.who.userName ?? e.who.userId}</span>
            <RiskChip risk={e.who.risk} />
          </span>
        ) : (
          NONE
        ),
      title: ({ e }) => e?.who?.userName ?? e?.who?.userId ?? undefined,
    },
    known && { id: 'customer', label: tr('Cliente', 'Customer'), max: 'max-w-[170px]', cell: ({ e }) => e?.who?.customerName ?? e?.who?.customerId ?? NONE, title: ({ e }) => e?.who?.customerName ?? e?.who?.customerId ?? undefined },
    {
      id: 'country',
      label: tr('País', 'Country'),
      max: 'max-w-[170px]',
      cell: (i) => {
        const { place } = one(i)
        return place ? (
          <>
            <Flag cc={place.cc} className="mr-2 h-[12px] w-[16px] rounded-[2.5px]" />
            {country(place.cc)}
          </>
        ) : (
          NONE
        )
      },
    },
    { id: 'city', label: tr('Ciudad', 'City'), max: 'max-w-[170px]', cell: (i) => one(i).place?.city || NONE, title: (i) => one(i).place?.city },
    { id: 'isp', label: tr('Proveedor', 'Provider'), max: 'max-w-[230px]', cell: (i) => one(i).isp ?? NONE, title: (i) => one(i).isp ?? undefined },
    nets && { id: 'net', label: tr('Red', 'Network'), max: 'max-w-[150px]', cell: (i) => (one(i).nets.length ? <span className="text-warn">{one(i).vpn ?? one(i).nets.map((n) => NET_NAMES[n]).join(', ')}</span> : NONE) },
    {
      id: 'device',
      label: tr('Equipo', 'Device'),
      max: '',
      cell: ({ e }) =>
        e?.agent ? (
          <span className="flex items-center gap-2">
            <AgentIcons agent={e.agent} />
            <RobotMark agent={e.agent} />
          </span>
        ) : (
          NONE
        ),
    },
    { id: 'rule', label: tr('Regla', 'Rule'), max: 'max-w-[200px]', cell: (i) => <span className="text-ink-3">{ruleName(one(i).rule)}</span>, title: (i) => ruleName(one(i).rule) },
  ]
  const columns = all.filter((c) => c !== false)
  const fixed = `${FIXED} pr-4`
  return (
    <SideScroll className="mt-1">
      <table className="w-full border-separate border-spacing-0 whitespace-nowrap text-left text-[13px]">
        <thead className="text-[12.5px] text-ink-3">
          <tr>
            <th scope="col" className={`${fixed} border-b border-fill/[.09] py-2 font-normal`}>IP</th>
            {columns.map((c) => (
              <th key={c.id} scope="col" className="border-b border-fill/[.09] px-4 py-2 font-normal">{c.label}</th>
            ))}
          </tr>
        </thead>
        {byDay(items).map(([day, list]) => (
          <tbody key={day}>
            <tr>
              <th scope="rowgroup" colSpan={columns.length + 1} className="border-b border-fill/[.09] pb-2 pt-5 text-[13px] font-semibold">
                <span className="sticky left-0">
                  {day}
                  <span className="pl-2 font-normal text-ink-3">{number(list.length)}{more && list.at(-1) === items.at(-1) && '+'}</span>
                </span>
              </th>
            </tr>
            {list.map((i) => (
              <tr
                key={i.key}
                onClick={() => onOpen(i)}
                onContextMenu={(ev) => {
                  if (!onMenu) return
                  const { x, y } = menuPoint(ev)
                  onMenu(i, x, y)
                }}
                className="group cursor-pointer">
                <td className={`${fixed} border-b border-fill/[.07] group-hover:bg-[color-mix(in_srgb,var(--color-fill)_4%,var(--color-page))]`}>
                  {/* con el teclado se entra por aquí */}
                  <button type="button" onClick={(e) => (e.stopPropagation(), onOpen(i))} title={one(i).ip} aria-label={`${attackName(one(i))}, ${one(i).ip}`} className="flex h-10 w-[142px] items-center gap-2.5 sm:w-[172px]">
                    <KindIcon kind={one(i).kind} className="h-[17px] w-[17px] text-ink-3" />
                    <span className="truncate">{one(i).ip ? <Mono>{one(i).ip}</Mono> : <span className="text-ink-3">{tr('IP oculta', 'Hidden IP')}</span>}</span>
                    <IpScore ip={one(i).ip} className="max-sm:hidden" />
                  </button>
                </td>
                {columns.map((c) => (
                  <td key={c.id} title={c.title?.(i)} className={`border-b border-fill/[.07] px-4 text-ink-2 group-hover:bg-fill/[.04] ${c.max} ${c.id === 'device' ? '' : 'truncate'}`}>
                    {c.cell(i)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        ))}
      </table>
    </SideScroll>
  )
}

function Detail(p: { /** `null` = no puede, o el agente no los guarda */ cases: CaseActions | null; i: Item; app: string; nameOf: (app: string) => string; onHoneypot: (visit: string) => void; onSameIp: (ip: string) => void; onChange: () => void; onClose: () => void }) {
  const { i, app, onClose } = p
  const solo = useSolo()
  const [network, setNetwork] = useState(false)
  const [seeing, setSeeing] = useState(false)
  const { e, b } = i
  const o = (e ?? b)!
  const account = e?.who ? accountOf(e.who) : null
  const change = async (action: string, data: object, done: string) => {
    if (!(await act(action, { app, ip: o.ip, ...data }, done))) return
    p.onChange()
    onClose()
  }
  return (
    <Sheet
      wide
      title={
        <>
          <Result i={i} />
          <h2 className="pt-1 text-[20px] font-bold tracking-[-0.02em]">{attackName(o)}</h2>
        </>
      }
      onClose={onClose}
    >
      <dl className="border-t border-fill/[.09]">
        <Prop label="IP">{o.ip ? <Ip ip={o.ip} nets={o.nets} /> : tr('No se guarda en este proyecto', 'Not kept on this project')}</Prop>
        <FromProps o={o} />
        <WhoProps who={e?.who} />
        <Prop label={tr('Fecha', 'Date')}>{`${fullDate(i.at)} (${ago(i.at)})`}</Prop>
        {e && (
          <>
            <Prop label={tr('Ruta', 'Path')}>
              <Mono>
                {e.method} {e.path}
              </Mono>
            </Prop>
            {e.sample && (
              <Prop label={tr('Coincidió', 'Matched')}>
                <Mono>{e.sample}</Mono>
              </Prop>
            )}
            <Prop label={tr('Regla', 'Rule')}>
              <Mono>{e.rule}</Mono>{tr(' en ', ' in ')}{WHERE[e.where] ?? e.where}
            </Prop>
            {e.ip && <AgentProps agent={e.agent} />}
          </>
        )}
        {b && (
          <>
            {!e && b.detail && <Prop label={tr('Detalle', 'Detail')}>{b.detail}</Prop>}
            {!solo && b.app !== app && <Prop label={tr('Pasó en', 'Happened on')}>{p.nameOf(b.app)}</Prop>}
            {!solo && <Prop label={tr('No entra a', 'Kept out of')}>{b.all ? tr('Ningún proyecto', 'Any project') : tr('Este proyecto', 'This project')}</Prop>}
            <Prop label={tr('Hasta', 'Until')}>{b.until ? `${fullDate(b.until)} (${remaining(b.until)})` : tr('Que la quites', 'You remove it')}</Prop>
            <Prop label={tr('Intentos', 'Attempts')}>{plural(b.hits, tr('vez desde entonces', 'time since then'), tr('veces desde entonces', 'times since then'))}</Prop>
          </>
        )}
        {e?.case?.note && (
          <Prop label={tr('Nota', 'Note')}>
            <span className="whitespace-pre-wrap">{e.case.note}</span>
          </Prop>
        )}
        {e?.case && <Prop label={tr('Caso', 'Case')}>{`${e.case.closed ? tr('Resuelto', 'Resolved') : tr('Abierto', 'Open')} · ${[e.case.by, ago(e.case.at)].filter(Boolean).join(', ')}`}</Prop>}
      </dl>
      {e?.visit && (
        <button type="button" onClick={() => p.onHoneypot(e.visit!)} className="mt-4 flex w-full items-center gap-3 rounded-[12px] soft bg-accent/[.1] px-4 py-3 text-left transition-colors hover:bg-accent/[.15]">
          <KindIcon kind="honeypot" className="h-[20px] w-[20px] shrink-0 text-accent" />
          <span className="min-w-0 flex-1">
            <span className="block text-[14px] font-semibold leading-5">{tr('Siguió en el honeypot', 'It went on in the honeypot')}</span>
            <span className="block text-[12.5px] leading-5 text-ink-3">{tr('Mira qué buscaba y todo lo que mandó', 'See what it was after and everything it sent')}</span>
          </span>
          <span aria-hidden className="text-[15px] text-accent">→</span>
        </button>
      )}
      {e && p.cases && (
        <div className="-ml-2.5 mt-4 flex flex-wrap gap-1">
          <TextButton
            tone="accent"
            onClick={async () => {
              const closed = !e.case?.closed
              if (await p.cases!.set(e, { closed }, closed ? tr('Caso resuelto', 'Case resolved') : tr('Caso abierto otra vez', 'Case reopened'))) onClose()
            }}
          >
            {e.case?.closed ? tr('Abrir otra vez', 'Reopen') : tr('Cerrar caso', 'Close case')}
          </TextButton>
          <TextButton onClick={() => (onClose(), p.cases!.note(e))}>{e.case?.note ? tr('Editar nota', 'Edit note') : tr('Dejar nota', 'Leave a note')}</TextButton>
        </div>
      )}
      {o.ip && (
        <>
          <div className="-ml-2.5 mt-4 flex flex-wrap gap-1">
            {b && (
              <TextButton edits tone="accent" onClick={() => void change('unblock', {}, tr(`${o.ip} ya puede entrar`, `${o.ip} can get in now`))}>
                {tr('Dejar entrar', 'Allow')}
              </TextButton>
            )}
            <TextButton tone={b ? 'quiet' : 'accent'} onClick={() => (p.onSameIp(o.ip), onClose())}>
              {tr('Todos sus ataques', 'All its attacks')}
            </TextButton>
            {e && (
              <TextButton edits onClick={() => void change('trust', { note: tr(`Falso positivo de ${e.rule}`, `False positive of ${e.rule}`) }, tr(`${o.ip} es de confianza`, `${o.ip} is trusted`))}>{tr('Es de confianza', 'Trust it')}</TextButton>
            )}
            {!b && (
              <TextButton edits tone="bad" onClick={() => void change('block', { note: tr(`Por ${kindName(o.kind)}`, `For ${kindName(o.kind)}`), minutes: 10_080 }, tr(`${o.ip} bloqueada 7 días`, `${o.ip} blocked for 7 days`))}>
                {tr('Bloquear 7 días', 'Block 7 days')}
              </TextButton>
            )}
            {account && (
              <TextButton onClick={() => setSeeing(true)}>
                {tr('Ver o bloquear la cuenta', 'See or block the account')}
              </TextButton>
            )}
            {(o.isp || o.vpn) && (
              <TextButton edits tone="bad" onClick={() => setNetwork(true)}>
                {o.vpn ? tr('Bloquear VPN o proveedor', 'Block VPN or provider') : tr('Bloquear proveedor', 'Block provider')}
              </TextButton>
            )}
          </div>
          <Activity app={app} ip={o.ip} at={i.at} nameOf={p.nameOf} />
          {seeing && account && <AccountSheet app={app} account={account} onChange={p.onChange} onClose={() => setSeeing(false)} />}
          {network && <Networks app={app} ip={o.ip} onClose={() => setNetwork(false)} />}
        </>
      )}
    </Sheet>
  )
}
