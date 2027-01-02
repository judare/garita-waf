import { useEffect, useState, type ReactNode } from 'react'
import { ANYTHING, FIRST, api, canEdit, flip, many, type Attack, type Block, type Count, type Search } from '../api'
import { systemName } from '../agent'
import { arrange, HeadCell, useDrawn, useView, ViewChips, type Head, type Pick, type View } from '../columns'
import { download, isoDate } from '../csv'
import { attackName, ACTIONS, ago, country, fullDate, kindName, moment, ruleName, number, plural, remaining, WHERE } from '../format'
import { act, AgentIcons, Beside, AgentProps, RobotMark, Chip, Download, Field, FilterButton, FIXED, Flag, flagOf, FromProps, Ip, type MenuItem, menuPoint, Mono, PageTitle, Part, PickMany, PointMenu, Prop, Sheet, SideScroll, Status, Switch, TextButton, toast, useLoad, useSolo, RiskChip, WhoProps } from '../kit'
import { askAllow, customerOf, Decide, DecideAccount, DecideProvider, oneOf, OnHover, userOf, withActions } from '../decide'
import { decided, useDecided, useIpState } from '../held'
import { AttackSummary, type Trend } from './AttackSummary'
import { Activity } from './Activity'
import { BlockSheet } from './BlockSheet'
import type { Cve } from '../catalog'
import { explain } from '../explain'
import { CveMark, Explain } from './Explain'
import { KindIcon } from '../KindIcon'
import { LOCALE, tr } from '../lang'
import { IpScore } from '../reputation'
import type { Tactic } from '../tactics'

/** La falla que probaba cada ataque. Se busca una vez: la tabla se dibuja a cada rato. */
const FLAWS = new WeakMap<Attack, Cve | Tactic | null>()
const flawOf = ({ e }: { e?: Attack }) => {
  if (!e) return null
  const known = FLAWS.get(e)
  if (known !== undefined) return known
  const told = explain({ ...e, url: e.path })
  const flaw = told?.cve ?? told?.tactic ?? null
  FLAWS.set(e, flaw)
  return flaw
}

/** Los filtros que dicen cuántos hay de cada opción. */
type Facet = 'kind' | 'action' | 'cc' | 'isp' | 'net'
type Page = { trend?: Trend; events: Attack[]; more: boolean; /** El agente guarda notas y casos */ cases?: boolean; counts: Record<Facet, Count[]> }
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

type Picked = Facet | 'rule' | 'hours' | 'at'
/** `desde-hasta` → los dos. */
const ends = (at: string) => at.split('-').map(Number) as [number, number]
/** «jue 31, 10:00 – 11:00», o los días si es de días. */
const spanName = (at: string) => {
  const [from, to] = ends(at)
  const day = (t: number) => new Date(t).toLocaleDateString(LOCALE, { weekday: 'short', day: 'numeric' })
  const time = (t: number) => new Date(t).toLocaleTimeString(LOCALE, { hour: '2-digit', minute: '2-digit', hour12: false })
  // el final no entra: se dice el último día u hora que sí
  return day(from) === day(to - 1) ? `${day(from)}, ${time(from)} – ${time(to)}` : `${day(from)}, ${time(from)} – ${day(to)}, ${time(to)}`
}
/** Cómo se dice cada filtro puesto. */
const CHIPS: [Picked, (v: string) => string][] = [
  ['kind', kindName],
  ['rule', (v) => tr(`Regla: ${ruleName(v)}`, `Rule: ${ruleName(v)}`)],
  ['action', (v) => (v === 'blocked' ? tr('Solo lo que causó un bloqueo', 'Only what caused a block') : (RESULTS[v] ?? v))],
  ['hours', (v) => TIMES.find(([id]) => id === v)?.[1] ?? v],
  ['at', spanName],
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
    (!s.at || (b.at >= ends(s.at)[0] && b.at < ends(s.at)[1])) &&
    [b.ip, b.detail, b.rule].some((t) => t.toLowerCase().includes(word))
  )
}

export function Attacks(p: {
  app: string
  search: Search
  setSearch: (s: Search) => void
  nameOf: (app: string) => string
  /** El agente entiende un filtro con varias opciones */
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
  const [picked, setPicked] = useState<ReadonlySet<string>>(new Set())
  const [from, to] = search.at ? ends(search.at) : []
  const query = { ...search, from, to, app, action: view === 'blocked' ? null : search.action || null, hours: Number(search.hours) || null, stopped: !search.logged }
  // con más páginas o un detalle abierto no se refresca: la lista se movería bajo el dedo
  const { value, stale, error, reload: reloadEvents } = useLoad<Page>('events', query, !older && open === null && !menu && !noting && !picked.size)
  const { value: held, reload } = useLoad<{ blocks: Block[] }>('blocks', { app }, open === null)
  useDecided(reload)
  const key = JSON.stringify(query)
  const table = useView('attacks', 'when')

  useEffect(() => setQ(search.q), [search.q])
  useEffect(() => {
    setOlder(null)
    setOpen(null)
    setPicked(new Set())
  }, [key])
  // para ordenar o filtrar desde un encabezado hacen falta todos, no solo la primera página
  const all = table.on && view === 'all'
  useEffect(() => {
    if (!all) return setOlder(null)
    if (!value || stale || !value.more) return
    let alive = true
    void api<Page>('events', { ...query, all: true }).then(
      (page) => {
        const have = new Set(value.events.map((e) => e.id))
        if (alive) setOlder({ ...page, events: page.events.filter((e) => !have.has(e.id)) })
      },
      (e: Error) => alive && toast(e.message, true),
    )
    return () => void (alive = false)
  }, [all, key, !value || stale])
  const [drawn, drawMore] = useDrawn(key + JSON.stringify([table.sort, table.only]))
  // busca al dejar de escribir
  useEffect(() => {
    if (q === search.q) return
    const id = setTimeout(() => setSearch({ ...search, q }), 300)
    return () => clearTimeout(id)
  }, [q, search, setSearch])

  const filtered = Object.entries(search).some(([key, value]) => key !== 'logged' && value)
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
    const once = list.filter((e) => {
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
  const raw = view === 'blocked' ? onlyBlocks() : value ? merge(events, more) : []
  const heads = attackColumns(raw, (b) => (b && b.app !== app ? nameOf(b.app) : null))
  const found = arrange(table, heads, raw)
  const items = table.on ? found.slice(0, drawn) : found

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
  const toggle = (i: Item) =>
    setPicked((old) => {
      const now = new Set(old)
      if (!now.delete(i.key)) now.add(i.key)
      return now
    })
  const chosen = items.filter((i) => picked.has(i.key))
  const openOnes = value?.cases ? chosen.flatMap(({ e }) => (e && !e.case?.closed ? [e] : [])) : []
  const chosenIps = [...new Set(chosen.map((i) => one(i).ip))].filter(Boolean)
  const freeIps = chosenIps.filter((ip) => !blocks.some((b) => b.ip === ip))
  const heldIps = chosenIps.length - freeIps.length
  const [busy, setBusy] = useState(false)
  /** Lo mismo con varios, uno por uno. Dice con cuáles se pudo. */
  const each = async <T,>(list: T[], run: (x: T) => Promise<unknown>) => {
    const done: T[] = []
    let failed = ''
    for (const x of list)
      try {
        await run(x)
        done.push(x)
      } catch (e) {
        failed = (e as Error).message
      }
    return { done, failed }
  }
  const closeMany = async (list: Attack[], closed: boolean) => {
    setBusy(true)
    const { done, failed } = await each(list, (e) => api('set-case', { app, id: e.id, closed }))
    const ids = new Set(done.map((e) => e.id))
    setOlder((old) => old && { ...old, events: old.events.map((x) => (ids.has(x.id) ? { ...x, case: { by: '', note: '', ...x.case, at: Date.now(), closed } } : x)) })
    setPicked(new Set())
    setBusy(false)
    await reloadEvents()
    const said = closed ? tr(`${plural(done.length, 'caso cerrado', 'casos cerrados')}`, `${plural(done.length, 'case closed', 'cases closed')}`) : tr(`${plural(done.length, 'caso abierto', 'casos abiertos')} otra vez`, `${plural(done.length, 'case', 'cases')} reopened`)
    toast(failed ? `${said}. ${failed}` : said, !!failed, closed && done.length ? () => void closeMany(done, false) : undefined)
  }
  const blockMany = async (ips: string[]) => {
    setBusy(true)
    const { done, failed } = await each(ips, (ip) => api('block', { app, ip, note: tr('Elegida en Ataques', 'Picked in Attacks'), minutes: 10_080 }))
    const undo = async () => {
      const { done: freed, failed } = await each(done, (ip) => api('unblock', { app, ip }))
      decided('unblock')
      toast(failed || tr(`${plural(freed.length, 'IP ya puede', 'IP ya pueden')} entrar`, `${plural(freed.length, 'IP', 'IPs')} can get in now`), !!failed)
    }
    decided('block')
    setPicked(new Set())
    setBusy(false)
    const said = tr(`${plural(done.length, 'IP bloqueada', 'IP bloqueadas')} 7 días`, `${plural(done.length, 'IP', 'IPs')} blocked for 7 days`)
    toast(failed ? `${said}. ${failed}` : said, !!failed, done.length ? () => void undo() : undefined)
  }
  const caseActions = value?.cases && canEdit() ? { set: setCase, note: setNoting } : null
  const menuOf = (i: Item): MenuItem[] => {
    const { e, b } = i
    const o = (e ?? b)!
    const change = async (action: string, data: object, said: string) => (await act(action, { app, ip: o.ip, ...data }, said)) && void reload()
    const held = b ?? blocks.find((x) => x.ip === o.ip)
    const closed = !!e?.case?.closed
    const others = e?.ip ? events.filter((x) => x.ip === e.ip && !!x.case?.closed === closed).length : 0
    const about: MenuItem[] = !o.ip
      ? []
      : held
        ? [{ label: tr('Desbloquear IP', 'Unblock IP'), onPick: () => askAllow({ name: o.ip, ip: o.ip, go: (reason) => change('unblock', { reason }, tr(`${o.ip} ya puede entrar`, `${o.ip} can get in now`)) }) }]
        : [{ label: tr('Bloquear IP 7 días', 'Block IP for 7 days'), tone: 'bad', onPick: () => void change('block', { note: tr(`Por ${kindName(o.kind)}`, `For ${kindName(o.kind)}`), minutes: 10_080 }, tr(`${o.ip} bloqueada 7 días`, `${o.ip} blocked for 7 days`)) }]
    const select: MenuItem = { label: picked.has(i.key) ? tr('Quitar de lo elegido', 'Unselect') : tr('Elegir', 'Select'), onPick: () => toggle(i) }
    if (!e || !caseActions) return [select, ...(about.length ? (['line'] as const) : []), ...about]
    const [said, one, all] = closed
      ? [tr('Caso abierto otra vez', 'Case reopened'), tr('Abrir otra vez', 'Reopen'), tr('Abrir todos los de esta IP', 'Reopen all from this IP')]
      : [tr('Caso resuelto', 'Case resolved'), tr('Cerrar caso', 'Close case'), tr('Cerrar todos los de esta IP', 'Close all from this IP')]
    return [
      select,
      'line',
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
    const list = arrange(table, heads, page ? merge(page.events, page.more) : raw)
    download(
      tr(`${view === 'all' ? 'ataques' : 'bloqueadas'}-${app}`, `${view === 'all' ? 'attacks' : 'blocked'}-${app}`),
      [tr('Fecha', 'Date'), 'IP', tr('País', 'Country'), tr('Ciudad', 'City'), tr('Proveedor', 'Provider'), tr('Red', 'Network'), tr('Tipo', 'Type'), 'CVE / CWE', 'CVSS', tr('Resultado', 'Result'), tr('Bloqueada hasta', 'Blocked until'), tr('Intentos desde el bloqueo', 'Attempts since the block'), tr('Método', 'Method'), tr('Ruta o motivo', 'Path or reason'), tr('Regla', 'Rule'), tr('Dónde', 'Where'), tr('Coincidió', 'Matched'), tr('Navegador', 'Browser'), tr('Cliente', 'Customer'), tr('Usuario', 'User'), tr('Resuelto', 'Resolved'), tr('Nota', 'Note')],
      list.map(({ at, e, b }) => {
        const o = (e ?? b)!
        return [
          isoDate(at), o.ip, o.place && country(o.place.cc), o.place?.city, o.isp, o.asn && `AS${o.asn}`, o.vpn ?? o.nets.join(' '), kindName(o.kind), flawOf({ e })?.id, flawOf({ e })?.score,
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
  const pick = (key: Picked, value: string) => setSearch({ ...search, q, ...(key === 'hours' ? { at: '' } : key === 'at' ? { hours: FIRST.hours } : {}), [key]: value })
  const [countries, isps, nets] = [counted('cc'), counted('isp'), counted('net')]
  /** Los filtros de la página, puestos en la columna de cada uno. */
  const pickOf = (id: string): Pick | undefined => {
    const by = ({ kind: 'kind', result: 'action', when: 'hours', country: 'cc', isp: 'isp', net: 'net' } as const)[id]
    if (!by) return
    const options = { kind: () => counted('kind'), action: () => results, hours: () => TIMES.filter(([v]) => v).map(([name]) => ({ name })), cc: () => countries, isp: () => isps, net: () => nets }[by]()
    return { on: search[by], options, toggle: (v) => pick(by, flip(search[by], v, by !== 'hours' && v !== NOW && search[by] !== NOW)), clear: () => pick(by, '') }
  }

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
      {value?.trend && view === 'all' && <AttackSummary trend={value.trend} search={search} onSearch={(change) => setSearch({ ...search, q, ...change })} />}
      <div className="mt-8 flex flex-wrap items-center gap-x-3 gap-y-1">
        <label className="flex min-w-[220px] flex-1 items-center gap-2 transition-colors day:rounded-full day:bg-card day:px-3.5 day:focus-within:bg-fill/[.1]">
          <svg viewBox="0 0 16 16" aria-hidden className="h-4 w-4 shrink-0 fill-none stroke-ink-4 stroke-[1.6]">
            <circle cx="7" cy="7" r="4.5" />
            <path d="m10.5 10.5 3 3" strokeLinecap="round" />
          </svg>
          <Field type="search" className="flex-1" placeholder={tr('Buscar IP, ruta, regla o cuenta', 'Search IP, path, rule or account')} value={q} onChange={(e) => setQ(e.target.value)} />
        </label>
        {!search.action && (
          <Switch className="flex h-9 items-center gap-2 whitespace-nowrap pr-2 text-[13px] text-ink-2" on={!!search.logged} onChange={(on) => setSearch({ ...search, q, logged: on ? '1' : '' })}>
            {tr('Incluir registrados', 'Include logged')}
            {logged > 0 && <span className="text-ink-4"> {number(logged)}</span>}
          </Switch>
        )}
        <FilterButton count={chips.length} onClick={() => setChoosing(true)} />
        <Download disabled={!items.length} onClick={save} />
      </div>
      {(chips.length > 0 || Object.keys(table.only).length > 0) && (
        <div className="mb-2 mt-3 flex flex-wrap items-center gap-1.5">
          <ViewChips view={table} heads={heads} />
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
        {raw.length > 0 && <Table items={items} heads={heads} view={table} raw={raw} pickOf={pickOf} more={table.on ? found.length > drawn : more && view === 'all'} onOpen={setOpen} onMenu={canEdit() ? (i, x, y) => setMenu({ i, x, y }) : undefined} picked={picked} onPick={canEdit() ? toggle : undefined} />}
        {(table.on ? found.length > drawn : more && view === 'all') && (
          <div className="mt-4 text-center">
            <TextButton tone="accent" onClick={() => (table.on ? drawMore() : void loadMore())}>
              {tr('Ver más', 'See more')}
            </TextButton>
          </div>
        )}
      </div>
      {chosen.length > 0 && (
        // solo mientras hay algo elegido
        <div className="pointer-events-none fixed inset-x-0 bottom-[max(20px,env(safe-area-inset-bottom))] z-30 flex justify-center px-4">
          <div role="toolbar" aria-label={tr('Con lo elegido', 'With the selection')} className="night pointer-events-auto flex max-w-full animate-menu items-center gap-1.5 rounded-full bg-panel p-1.5 text-[13.5px] font-semibold text-ink shadow-[0_0_0_.5px_var(--edge),0_8px_24px_rgb(0_0_0/.2)]">
            <button type="button" disabled={busy} aria-label={tr('Cancelar', 'Cancel')} title={tr('Cancelar', 'Cancel')} onClick={() => setPicked(new Set())} className="grid h-9 w-9 shrink-0 place-items-center rounded-full text-ink-2 transition-colors hover:bg-fill/[.12] hover:text-ink disabled:opacity-40">
              <svg viewBox="0 0 12 12" aria-hidden className="h-3 w-3 fill-none stroke-current stroke-[1.6]" strokeLinecap="round"><path d="m2 2 8 8M10 2l-8 8" /></svg>
            </button>
            <span aria-live="polite" className="whitespace-nowrap pr-3 tabular-nums">
              {number(chosen.length)} <span className="max-sm:sr-only">{tr(chosen.length === 1 ? 'elegido' : 'elegidos', 'selected')}</span>
              {/* si no, «Bloquear 1 IP» con dos elegidas parece un error */}
              {heldIps > 0 && <span className="font-normal text-ink-2 max-sm:sr-only"> · {tr(plural(heldIps, 'IP ya bloqueada', 'IP ya bloqueadas'), `${plural(heldIps, 'IP', 'IPs')} already blocked`)}</span>}
            </span>
            {openOnes.length > 0 && <button type="button" disabled={busy} onClick={() => void closeMany(openOnes, true)} className="h-9 whitespace-nowrap rounded-full bg-fill/[.12] px-4 transition-colors hover:bg-fill/[.2] disabled:opacity-40">{tr('Cerrar casos', 'Close cases')}</button>}
            {freeIps.length > 0 && <button type="button" disabled={busy} onClick={() => void blockMany(freeIps)} className="h-9 whitespace-nowrap rounded-full bg-bad/20 px-4 text-bad transition-colors hover:bg-bad/30 disabled:opacity-40">{tr(`Bloquear ${number(freeIps.length)} IP`, `Block ${plural(freeIps.length, 'IP', 'IPs')}`)}</button>}
          </div>
        </div>
      )}
      {!items.length && (
        <Status loading={view === 'all' ? !value : !held} error={error} empty={raw.length ? tr('Nada coincide', 'No matches') : !search.logged && !search.action && logged > 0 ? tr('Nada detenido: solo hay registrados', 'Nothing stopped: there are only logged ones') : search.action === 'blocked' && JSON.stringify(search) === JSON.stringify(FIRST) ? tr('Ningún bloqueo. Quita el filtro para ver los rechazos', 'No blocks. Remove the filter to see what was rejected') : filtered ? tr('Nada coincide', 'No matches') : tr('Ningún ataque', 'No attacks')} />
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
function Choose({ search, counts, onPick, onClear, onClose }: { search: Search; counts: Record<Facet, Count[]>; onPick: (key: Picked, value: string) => void; onClear: () => void; onClose: () => void }) {
  const chips = (key: Picked, list: { name: string; count?: number }[], label: (id: string) => string, icon?: (id: string) => ReactNode) => (
    <div className="flex flex-wrap gap-1.5">
      {[...list, ...many(search[key]).filter((v) => !list.some((c) => c.name === v)).map((name) => ({ name, count: 0 }))].map(({ name, count }) => (
        <Chip key={name} on={many(search[key]).includes(name)} onClick={() => onPick(key, flip(search[key], name, key !== 'hours' && name !== NOW && search[key] !== NOW))}>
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
        <PickMany label={any} add={tr('Agregar', 'Add')} icon={key === 'cc' ? flagOf : undefined} name={name} value={search[key]} options={counts[key].map((c) => [c.name, name?.(c.name) ?? c.name, c.count])} onChange={(v) => onPick(key, v)} />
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

/** De día, un punto del color y el texto en negro, sin etiqueta. */
const POINT = "day:!bg-transparent day:px-0 day:text-[13px] day:font-medium day:text-ink day:before:mr-2 day:before:inline-block day:before:h-1.5 day:before:w-1.5 day:before:rounded-full day:before:align-middle day:before:content-['']"

/** Resuelto va en azul, en vez de lo que pasó; si la IP sigue bloqueada, se dicen los dos. */
function Result({ i }: { i: Item }) {
  const c = i.e?.case
  return (
    <span className="inline-flex items-center gap-1.5">
      {c?.closed && <span title={tr('Caso cerrado', 'Case closed')} className={`inline-block rounded-[5px] soft bg-accent/15 px-1.5 text-[11px] font-semibold leading-[18px] text-accent ${POINT} day:!text-ink-3 day:before:bg-fill/40`}>{tr('Resuelto', 'Resolved')}</span>}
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
  const chip = `inline-block rounded-[5px] px-1.5 align-middle text-[11px] font-semibold leading-[18px] ${POINT}`
  const plain = `text-[12.5px] ${POINT}`
  if (b) return <span className={`${chip} soft bg-bad/15 text-bad day:before:bg-bad`}>{b.until ? tr(`Bloq. por ${remaining(b.until)}`, `Blocked · ${remaining(b.until)}`) : tr('Bloq. para siempre', 'Blocked forever')}</span>
  if (e?.action === 'blocked') return <span className={`${plain} text-bad day:before:bg-bad`}>{tr('Estuvo bloqueada', 'Was blocked')}</span>
  if (e?.action === 'denied') return <span className={`${chip} soft bg-bad/15 text-bad day:before:bg-bad`}>{tr('Rechazado', 'Rejected')}</span>
  return <span className={`${plain} text-warn day:before:bg-warn`}>{tr('Registrado', 'Logged')}</span>
}

/** Vienen de lo último a lo primero: cada día queda junto. */
export function byDay<T>(items: T[], at: (i: T) => number): [string, T[]][] {
  const days = new Map<string, T[]>()
  const name = (at: number) => new Date(at).toLocaleDateString(LOCALE, { weekday: 'long', day: 'numeric', month: 'long' })
  const today = new Date()
  const yesterday = new Date(today.getFullYear(), today.getMonth(), today.getDate() - 1)
  for (const i of items) {
    const day = name(at(i))
    const list = days.get(day)
    if (list) list.push(i)
    else days.set(day, [i])
  }
  return [...days].map(([day, list]) => [
    day === name(today.getTime()) ? tr('Hoy', 'Today') : day === name(yesterday.getTime()) ? tr('Ayer', 'Yesterday') : day[0]!.toUpperCase() + day.slice(1),
    list,
  ])
}

type Column = Head<Item> & { /** Hasta dónde crece; lo demás se corta y sale completo al pasar el cursor */ max: string; cell: (i: Item) => ReactNode; title?: (i: Item) => string | undefined }

const one = ({ e, b }: Item) => (e ?? b)!
const NONE = <span className="text-ink-4">—</span>

/** De día, una fila elegida queda en gris: lo azul es su casilla. */
const CHOSEN = 'day:!bg-card'

const IP_HEAD: Head<Item> = { id: 'ip', label: 'IP', by: (i) => one(i).ip }
const flawName = (i: Item) => { const f = flawOf(i); return f && (f.name ? `${f.id} · ${f.name}` : f.id) }

/** Las columnas de la tabla: la IP va primero. */
function attackColumns(items: Item[], elsewhere: (b?: Block) => string | null): Head<Item>[] {
  const known = items.some((i) => i.e?.who)
  const nets = items.some((i) => one(i).nets.length > 0)
  const flaws = items.some(flawOf)
  const all: (Column | false)[] = [
    { id: 'kind', label: tr('Ataque', 'Attack'), by: (i) => attackName(one(i)), name: kindName, icon: (kind) => <KindIcon kind={kind} className="h-[13px] w-[13px] shrink-0" />, max: 'max-w-[190px]', cell: (i) => <span className="font-medium day:text-ink">{attackName(one(i))}</span>, title: (i) => attackName(one(i)) },
    flaws && { id: 'cve', label: tr('Ficha', 'Reference'), by: (i) => flawOf(i)?.score, order: 'number', of: (i) => [flawName(i)], max: '', cell: (i) => { const cve = flawOf(i); return cve && <CveMark cve={cve} /> }, title: (i) => flawOf(i)?.about ?? '' },
    { id: 'result', label: tr('Resultado', 'Result'), by: (i) => (i.b ? RESULTS[NOW] : RESULTS[i.e!.action]), name: (id) => RESULTS[id] ?? id, max: '', cell: (i) => <Result i={i} /> },
    {
      id: 'when',
      label: tr('Cuándo', 'When'),
      by: (i) => i.at,
      order: 'time',
      name: (id) => TIMES.find(([v]) => v === id)?.[1] ?? id,
      max: '',
      cell: (i) => moment(i.at),
      title: (i) => fullDate(i.at),
    },
    {
      id: 'path',
      label: tr('Ruta o motivo', 'Path or reason'),
      by: ({ e, b }) => e?.path ?? b?.detail,
      of: ({ e }) => [e?.method],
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
      by: ({ e }) => e?.who?.userName ?? e?.who?.userId,
      of: ({ e }) => [e?.who?.userName ?? e?.who?.userId],
      max: 'max-w-[190px]',
      cell: ({ e }) =>
        e?.who?.userId ? (
          <OnHover actions={<DecideAccount account={userOf(e.who)} />}>
            <span className="flex items-center gap-1.5">
              <span className="truncate">{e.who.userName ?? e.who.userId}</span>
              <RiskChip risk={e.who.risk} />
            </span>
          </OnHover>
        ) : (
          NONE
        ),
      title: ({ e }) => e?.who?.userName ?? e?.who?.userId ?? undefined,
    },
    known && { id: 'customer', label: tr('Cliente', 'Customer'), by: ({ e }) => e?.who?.customerName ?? e?.who?.customerId, of: ({ e }) => [e?.who?.customerName ?? e?.who?.customerId], max: 'max-w-[170px]', cell: ({ e }) => withActions(e?.who?.customerName ?? e?.who?.customerId, <DecideAccount account={customerOf(e?.who)} />), title: ({ e }) => e?.who?.customerName ?? e?.who?.customerId ?? undefined },
    {
      id: 'country',
      label: tr('País', 'Country'),
      by: (i) => one(i).place && country(one(i).place!.cc),
      name: country,
      icon: flagOf,
      max: 'max-w-[170px]',
      cell: (i) => {
        const { place } = one(i)
        return place ? (
          <>
            {/* en celular no cabe junto a la IP */}
            <Flag cc={place.cc} className="mr-2 h-[12px] w-[16px] rounded-[2.5px] sm:!hidden" />
            {country(place.cc)}
          </>
        ) : (
          NONE
        )
      },
    },
    { id: 'city', label: tr('Ciudad', 'City'), by: (i) => one(i).place?.city, of: (i) => [one(i).place?.city], max: 'max-w-[170px]', cell: (i) => one(i).place?.city || NONE, title: (i) => one(i).place?.city },
    { id: 'isp', label: tr('Proveedor', 'Provider'), by: (i) => one(i).isp, max: 'max-w-[230px]', cell: (i) => withActions(one(i).isp, <DecideProvider ip={one(i).ip} o={one(i)} />), title: (i) => one(i).isp ?? undefined },
    nets && { id: 'net', label: tr('Red', 'Network'), name: (id) => NET_NAMES[id] ?? id, max: 'max-w-[150px]', cell: (i) => (one(i).nets.length ? <span className="text-warn day:text-ink-2">{one(i).vpn ?? one(i).nets.map((n) => NET_NAMES[n]).join(', ')}</span> : NONE) },
    {
      id: 'device',
      label: tr('Equipo', 'Device'),
      of: ({ e }) => [e?.agent && (systemName(e.agent) || tr('Otros', 'Others'))],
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
    { id: 'rule', label: tr('Regla', 'Rule'), by: (i) => ruleName(one(i).rule), of: (i) => [one(i).rule], name: ruleName, max: 'max-w-[200px]', cell: (i) => <span className="text-ink-3">{ruleName(one(i).rule)}</span>, title: (i) => ruleName(one(i).rule) },
  ]
  return [IP_HEAD, ...all.filter((c) => c !== false)]
}

/** Un dato por columna y una línea por ataque. Se desplaza de lado; quién y qué fue quedan fijos. */
function Table({ items, heads, view, raw, pickOf, more, onOpen, onMenu, picked, onPick }: { heads: Head<Item>[]; view: View; /** Sin los filtros de los encabezados */ raw: Item[]; /** Los filtros de la página */ pickOf: (id: string) => Pick | undefined; picked: ReadonlySet<string>; /** Sin ella no se puede elegir */ onPick?: (i: Item) => void; items: Item[]; /** Faltan por cargar */ more: boolean; onOpen: (i: Item) => void; /** Clic derecho, o la tecla de menú */ onMenu?: (i: Item, x: number, y: number) => void }) {
  const columns = heads.slice(1).filter((c) => !many(view.hidden).includes(c.id)) as Column[]
  const cell = { heads, view, rows: raw }
  const fixed = `${FIXED} pr-4 day:pl-3`
  return (
    <SideScroll className="mt-1 day:-ml-3 day:mt-3">
      <table className="w-full border-separate border-spacing-0 whitespace-nowrap text-left text-[13px]">
        <thead className="text-[12.5px] text-ink-3">
          <tr>
            <HeadCell {...cell} h={IP_HEAD} stays className={`${fixed} border-b border-fill/[.09] py-2 font-normal`} />
            {columns.map((c) => (
              <HeadCell key={c.id} {...cell} h={c} pick={pickOf(c.id)} className="border-b border-fill/[.09] px-4 py-2 font-normal" />
            ))}
          </tr>
        </thead>
        {(view.sort?.id === 'when' ? byDay(items, (i) => i.at) : [['', items] as const]).map(([day, list]) => (
          <tbody key={day}>
            {day && <tr>
              <th scope="rowgroup" colSpan={columns.length + 1} className="border-b border-fill/[.09] pb-2 pt-5 text-[13px] font-semibold day:border-0 day:text-[14px]">
                <span className="sticky left-0 day:left-3">
                  {day}
                  <span className="pl-2 font-normal text-ink-3">{number(list.length)}{more && list.at(-1) === items.at(-1) && '+'}</span>
                </span>
              </th>
            </tr>}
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
                <td className={`${fixed} border-b border-fill/[.07] group-hover:bg-[color-mix(in_srgb,var(--color-fill)_4%,var(--color-page))] day:rounded-l-[12px] day:border-transparent ${picked.has(i.key) ? CHOSEN : 'day:group-hover:bg-card'}`}>
                  {onPick && (
                    // ocupa el lugar del dibujo al pasar el mouse, o en todas si ya hay una elegida
                    <button
                      type="button"
                      role="checkbox"
                      aria-checked={picked.has(i.key)}
                      aria-label={tr(`Elegir ${attackName(one(i))}, ${one(i).ip}`, `Select ${attackName(one(i))}, ${one(i).ip}`)}
                      onClick={(e) => (e.stopPropagation(), onPick(i))}
                      className={`absolute inset-y-0 -left-1.5 z-10 grid w-[30px] day:left-1.5 place-items-center !outline-none focus-visible:[&>span]:outline-2 focus-visible:[&>span]:-outline-offset-2 focus-visible:[&>span]:outline-accent ${picked.size ? '' : 'opacity-0 focus-visible:opacity-100 group-hover:opacity-100 max-sm:hidden'}`}
                    >
                      <span className={`grid h-4 w-4 place-items-center rounded-[5px] ${picked.has(i.key) ? 'bg-accent text-white' : 'shadow-[inset_0_0_0_1.5px_var(--color-ink-4)]'}`}>
                        {picked.has(i.key) && <svg viewBox="0 0 12 12" aria-hidden className="h-2.5 w-2.5 fill-none stroke-current stroke-2" strokeLinecap="round" strokeLinejoin="round"><path d="m2.5 6.3 2.3 2.3 4.7-5" /></svg>}
                      </span>
                    </button>
                  )}
                  {/* con el teclado se entra por aquí */}
                  <OnHover actions={<Decide ip={one(i).ip} note={tr(`Por ${kindName(one(i).kind)}`, `For ${kindName(one(i).kind)}`)} />}>
                  <button type="button" onClick={(e) => (e.stopPropagation(), onOpen(i))} title={one(i).ip} aria-label={`${attackName(one(i))}, ${one(i).ip}`} className="flex h-10 w-[142px] items-center gap-2.5 sm:w-[236px]">
                    <KindIcon kind={one(i).kind} className={`h-[17px] w-[17px] text-ink-3 ${!onPick ? '' : picked.size ? 'opacity-0' : 'sm:group-hover:opacity-0'}`} />
                    {one(i).place && (
                      <span title={country(one(i).place!.cc)} className="flex shrink-0 max-sm:hidden">
                        <Flag cc={one(i).place!.cc} className="h-[12px] w-[16px] rounded-[2.5px]" />
                      </span>
                    )}
                    <span className="truncate">{one(i).ip ? <Mono>{one(i).ip}</Mono> : <span className="text-ink-3">{tr('IP oculta', 'Hidden IP')}</span>}</span>
                    <IpScore ip={one(i).ip} className="max-sm:hidden day:text-ink-3" />
                  </button>
                  </OnHover>
                </td>
                {columns.map((c) => (
                  <td key={c.id} title={c.title?.(i)} className={`border-b border-fill/[.07] px-4 text-ink-2 group-hover:bg-fill/[.04] day:border-transparent day:last:rounded-r-[12px] ${picked.has(i.key) ? CHOSEN : 'day:group-hover:bg-card'} ${c.max} ${['device', 'user', 'customer', 'isp'].includes(c.id) ? '' : 'truncate'}`}>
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
  const { e, b } = i
  const o = (e ?? b)!
  const { blocked } = useIpState(app, o.ip)
  const told = e && explain({ ...e, url: e.path })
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
      {told && <div className="mb-4"><Explain titled={attackName(o)} e={told} kind={o.kind} /></div>}
      <dl className="border-t border-fill/[.09]">
        <Prop label="IP">{o.ip ? <Beside action={<Decide ip={o.ip} note={tr(`Por ${kindName(o.kind)}`, `For ${kindName(o.kind)}`)} />}><Ip ip={o.ip} nets={o.nets} /></Beside> : tr('No se guarda en este proyecto', 'Not kept on this project')}</Prop>
        <FromProps o={o} internet={<DecideProvider ip={o.ip} o={o} />} />
        <WhoProps who={e?.who} action={(by) => <DecideAccount account={oneOf(e?.who, by)} />} />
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
            {b && blocked && (
              <TextButton edits tone="accent" onClick={() => askAllow({ name: o.ip, ip: o.ip, go: (reason) => change('unblock', { reason }, tr(`${o.ip} ya puede entrar`, `${o.ip} can get in now`)) })}>
                {tr('Dejar entrar', 'Allow')}
              </TextButton>
            )}
            <TextButton tone={b ? 'quiet' : 'accent'} onClick={() => (p.onSameIp(o.ip), onClose())}>
              {tr('Todos sus ataques', 'All its attacks')}
            </TextButton>
          </div>
          <Activity app={app} ip={o.ip} at={i.at} nameOf={p.nameOf} />
        </>
      )}
    </Sheet>
  )
}
