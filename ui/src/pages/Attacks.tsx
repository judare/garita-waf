import { useEffect, useState } from 'react'
import { ANYTHING, api, type Attack, type Block, type Count, type Search } from '../api'
import { download, isoDate } from '../csv'
import { attackName, ACTIONS, ago, country, fullDate, kindName, ruleName, number, plural, remaining, WHERE } from '../format'
import { act, AgentProps, choices, Download, Filters, Flag, flagOf, FromProps, Ip, Mono, PageTitle, Prop, Sheet, Status, Switch, TextButton, toast, useLoad, useSolo, RiskChip, whoName, WhoProps } from '../kit'
import { AccountSheet, accountOf } from './AccountSheet'
import { Activity } from './Activity'
import { BlockSheet } from './BlockSheet'
import { Networks } from './Networks'
import { KindIcon } from '../KindIcon'
import { LOCALE, tr } from '../lang'

/** Los filtros que dicen cuántos hay de cada opción. */
type Facet = 'kind' | 'action' | 'cc' | 'isp' | 'net'
type Page = { events: Attack[]; more: boolean; counts: Record<Facet, Count[]> }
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

const FACETS: Record<Facet, (b: Block) => string[]> = {
  kind: (b) => [b.kind],
  action: () => ['blocked'],
  cc: (b) => (b.place ? [b.place.cc] : []),
  isp: (b) => (b.isp ? [b.isp] : []),
  net: (b) => b.nets,
}

/** ¿Este ataque fue el que la bloqueó? Se anotan con un instante de diferencia. */
const caused = (e: Attack, b: Block) => e.action === 'blocked' && e.ip === b.ip && e.rule === b.rule && Math.abs(e.at - b.at) < 2000

/** Los mismos filtros que el servidor aplica a los ataques. */
function fits(b: Block, s: Search) {
  const word = s.q.trim().toLowerCase()
  return (
    (!s.rule || b.rule === s.rule) &&
    (!s.kind || b.kind === s.kind) &&
    (!s.action || s.action === 'blocked' || s.action === NOW) &&
    (!s.cc || b.place?.cc === s.cc) &&
    (!s.isp || b.isp === s.isp) &&
    (!s.net || b.nets.some((n) => n === s.net)) &&
    (!s.hours || b.at > Date.now() - Number(s.hours) * HOUR) &&
    [b.ip, b.detail, b.rule].some((t) => t.toLowerCase().includes(word))
  )
}

export function Attacks(p: {
  app: string
  search: Search
  setSearch: (s: Search) => void
  nameOf: (app: string) => string
}) {
  const { app, search, setSearch, nameOf } = p
  const [adding, setAdding] = useState(false)
  const [q, setQ] = useState(search.q)
  const [older, setOlder] = useState<Page | null>(null)
  const [open, setOpen] = useState<Item | null>(null)
  const view = search.action === NOW ? 'blocked' : 'all'
  const query = { ...search, app, action: view === 'blocked' ? null : search.action || null, hours: Number(search.hours) || null, stopped: !search.logged }
  // con más páginas o un detalle abierto no se refresca: la lista se movería bajo el dedo
  const { value, stale, error } = useLoad<Page>('events', query, !older && open === null)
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

  const loadMore = async () => {
    const next = await api<Page>('events', { ...query, before: events.at(-1)?.id }).catch(() => null)
    if (next) setOlder({ ...next, events: [...(older?.events ?? []), ...next.events] })
  }
  const save = async () => {
    const page = view === 'all' ? await api<Page>('events', { ...query, all: true }) : null
    const list = page ? merge(page.events, page.more) : items
    download(
      tr(`${view === 'all' ? 'ataques' : 'bloqueadas'}-${app}`, `${view === 'all' ? 'attacks' : 'blocked'}-${app}`),
      [tr('Fecha', 'Date'), 'IP', tr('País', 'Country'), tr('Ciudad', 'City'), tr('Proveedor', 'Provider'), tr('Red', 'Network'), tr('Tipo', 'Type'), tr('Resultado', 'Result'), tr('Bloqueada hasta', 'Blocked until'), tr('Intentos desde el bloqueo', 'Attempts since the block'), tr('Método', 'Method'), tr('Ruta o motivo', 'Path or reason'), tr('Regla', 'Rule'), tr('Dónde', 'Where'), tr('Coincidió', 'Matched'), tr('Navegador', 'Browser'), tr('Cliente', 'Customer'), tr('Usuario', 'User')],
      list.map(({ at, e, b }) => {
        const o = (e ?? b)!
        return [
          isoDate(at), o.ip, o.place && country(o.place.cc), o.place?.city, o.isp, o.asn && `AS${o.asn}`, o.vpn ?? o.nets.join(' '), kindName(o.kind),
          ACTIONS[e?.action ?? 'blocked'].label, b && (b.until ? isoDate(b.until) : tr('Siempre', 'Forever')), b?.hits,
          e?.method, e?.path ?? b?.detail, o.rule, e && (WHERE[e.where] ?? e.where), e?.sample, e?.agent,
          e?.who && (e.who.customerName ?? e.who.customerId), e?.who && (e.who.userName ?? e.who.userId),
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
  const [countries, isps, nets] = [counted('cc'), counted('isp'), counted('net')]

  return (
    <>
      <PageTitle
        right={
          <TextButton tone="accent" onClick={() => setAdding(true)}>
            {tr('Bloquear IP', 'Block IP')}
          </TextButton>
        }
      >
        {tr('Ataques', 'Attacks')}
      </PageTitle>
      <div className="mt-6">
      <Filters
        placeholder={tr('Buscar IP, ruta, regla o cuenta', 'Search IP, path, rule or account')}
        q={q}
        onQ={setQ}
        onPick={(key, value) => setSearch({ ...search, q, [key]: value })}
        onClear={() => (setQ(''), setSearch({ ...ANYTHING, logged: search.logged }))}
        menus={[
          { key: 'kind', label: tr('Tipo', 'Type'), value: search.kind, icon: (kind: string) => <KindIcon kind={kind} />, options: choices(tr('Todos los tipos', 'All types'), counted('kind'), search.kind, kindName) },
          // solo cuando se llega desde Reglas
          ...(search.rule ? [{ key: 'rule' as const, label: tr('Regla', 'Rule'), value: search.rule, options: [['', tr('Todas las reglas', 'All rules')], [search.rule, ruleName(search.rule)]] as const }] : []),
          { key: 'action', label: tr('Resultado', 'Result'), value: search.action, options: choices(tr('Cualquier resultado', 'Any result'), results, search.action, (id) => RESULTS[id] ?? id) },
          // un proyecto privado no guarda la IP: no hay por dónde filtrar
          ...(countries.length || search.cc
            ? [{ key: 'cc' as const, label: tr('País', 'Country'), value: search.cc, icon: flagOf, options: choices(tr('Todos los países', 'All countries'), countries, search.cc, country) }]
            : []),
          ...(isps.length || search.isp
            ? [{ key: 'isp' as const, label: tr('Proveedor', 'Provider'), value: search.isp, options: choices(tr('Todos los proveedores', 'All providers'), isps, search.isp) }]
            : []),
          ...(nets.length || search.net
            ? [{ key: 'net' as const, label: tr('Red', 'Network'), value: search.net, options: choices(tr('Cualquier red', 'Any network'), nets, search.net, (id) => NET_NAMES[id] ?? id) }]
            : []),
          { key: 'hours', label: tr('Cuándo', 'When'), value: search.hours, options: TIMES },
        ]}
      >
        {!search.action && (
          <Switch className="flex h-9 items-center gap-2 whitespace-nowrap px-2.5 text-[13px] text-ink-2" on={!!search.logged} onChange={(on) => setSearch({ ...search, q, logged: on ? '1' : '' })}>
            {tr('Solo registrados', 'Logged only')}
            {logged > 0 && <span className="text-ink-4"> {number(logged)}</span>}
          </Switch>
        )}
        <Download disabled={!items.length} onClick={save} />
      </Filters>
      </div>
      <div className={`transition-opacity ${stale && value && view === 'all' ? 'opacity-50' : ''}`}>
        {items.length > 0 && (
          <div aria-hidden className={`${COLUMNS} border-b border-fill/[.09] pb-2 pt-3 text-[12.5px] text-ink-3 max-md:hidden`}>
            <span>{tr('Ataque', 'Attack')}</span>
            <span>{tr('Quién', 'Who')}</span>
            <span>{tr('Cuándo', 'When')}</span>
            <span className="text-right">{tr('Resultado', 'Result')}</span>
          </div>
        )}
        {byDay(items).map(([day, list]) => (
          <section key={day}>
            <h2 className="border-b border-fill/[.09] pb-2 pt-6 text-[13px] font-semibold">
              {day}
              <span className="pl-2 font-normal text-ink-3">{number(list.length)}{more && view === 'all' && list.at(-1) === items.at(-1) && '+'}</span>
            </h2>
            {list.map((i) => (
              <Line key={i.key} i={i} elsewhere={i.b && i.b.app !== app ? nameOf(i.b.app) : null} onOpen={() => setOpen(i)} />
            ))}
          </section>
        ))}
        {more && view === 'all' && (
          <div className="mt-4 text-center">
            <TextButton tone="accent" onClick={() => void loadMore()}>
              {tr('Ver más', 'See more')}
            </TextButton>
          </div>
        )}
      </div>
      {!items.length && (
        <Status loading={view === 'all' ? !value : !held} error={error} empty={!search.logged && !search.action && logged > 0 ? tr('Nada detenido: solo hay registrados', 'Nothing stopped: there are only logged ones') : filtered ? tr('Nada coincide', 'No matches') : tr('Ningún ataque', 'No attacks')} />
      )}
      {open && (
        <Detail
          i={open}
          app={app}
          nameOf={nameOf}
          onSameIp={(ip) => setSearch({ ...ANYTHING, logged: '1', q: ip })}
          onChange={() => void reload()}
          onClose={() => setOpen(null)}
        />
      )}
      {adding && <BlockSheet app={app} onDone={() => void reload()} onClose={() => setAdding(false)} />}
    </>
  )
}

/** Lo que sigue bloqueado lleva etiqueta roja; lo que solo se registró, apenas se ve. */
function Result({ i: { e, b } }: { i: Item }) {
  const chip = 'my-0.5 inline-block rounded-[5px] px-1.5 align-top text-[11px] font-semibold leading-[18px]'
  const plain = 'inline-block align-top text-[12.5px] leading-[22px]'
  if (b) return <span className={`${chip} bg-bad/15 text-bad`}>{b.until ? tr(`Bloq. por ${remaining(b.until)}`, `Blocked · ${remaining(b.until)}`) : tr('Bloq. para siempre', 'Blocked forever')}</span>
  if (e?.action === 'blocked') return <span className={`${plain} text-bad`}>{tr('Estuvo bloqueada', 'Was blocked')}</span>
  if (e?.action === 'denied') return <span className={`${chip} bg-warn/15 text-warn`}>{tr('Rechazado', 'Rejected')}</span>
  return <span className={`${plain} text-ink-3`}>{tr('Registrado', 'Logged')}</span>
}

/** Las columnas de la lista. En celular quedan dos: el ataque y su resultado, y debajo quién y cuándo. */
const COLUMNS = 'grid grid-cols-[minmax(0,1fr)_auto] gap-x-5 md:grid-cols-[minmax(0,1fr)_minmax(0,300px)_84px_128px]'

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

function Line({ i, elsewhere, onOpen }: { i: Item; elsewhere: string | null; onOpen: () => void }) {
  const { e, b } = i
  const o = (e ?? b)!
  const from = [o.place && (o.place.city || country(o.place.cc)), o.isp].filter(Boolean).join(' · ')
  const small = 'block truncate text-[12.5px] leading-5 text-ink-3'
  return (
    <button
      type="button"
      onClick={onOpen}
      className={`${COLUMNS} w-full items-start gap-y-1.5 border-b border-fill/[.07] py-3 text-left transition-colors hover:bg-fill/[.025] focus-visible:outline-offset-[-2px]`}
    >
      <span className="flex min-w-0 items-center gap-3">
        <KindIcon kind={o.kind} className="h-[19px] w-[19px] text-ink-3" />
        <span className="min-w-0">
          <span className="block truncate text-[14px] font-medium leading-[22px]">{attackName(o)}</span>
          <span className={small} title={e ? e.path : b?.detail}>
            {elsewhere && tr(`En ${elsewhere} · `, `On ${elsewhere} · `)}
            {e ? <Mono>{`${e.method} ${e.path}`}</Mono> : b?.detail}
          </span>
        </span>
      </span>
      <span className="min-w-0 max-md:order-3">
        <span className="flex items-center gap-2 text-[13.5px] leading-[22px]">
          {o.place && (
            <span title={country(o.place.cc)} className="flex shrink-0">
              <Flag cc={o.place.cc} className="h-[12px] w-[16px] rounded-[2.5px]" />
            </span>
          )}
          {o.ip ? <Ip ip={o.ip} nets={o.nets} agent={e?.agent} /> : <span className="text-ink-3">{tr('IP oculta', 'Hidden IP')}</span>}
        </span>
        {e?.who && (
          <span className="flex items-center gap-1.5 text-[12.5px] leading-5">
            <span className="truncate font-medium text-ink-2" title={whoName(e.who)}>{whoName(e.who)}</span>
            <RiskChip risk={e.who.risk} />
          </span>
        )}
        {from && (
          <span className={small} title={[o.place?.city, o.place && country(o.place.cc), o.isp].filter(Boolean).join(' · ')}>
            {from}
          </span>
        )}
      </span>
      <span className="whitespace-nowrap max-md:order-4 max-md:text-right" title={fullDate(i.at)}>
        <span className="block text-[13px] leading-[22px] text-ink-2">{ago(i.at)}</span>
        <span className={small}>{new Date(i.at).toLocaleTimeString(LOCALE, { hour: '2-digit', minute: '2-digit', hour12: false })}</span>
      </span>
      <span className="whitespace-nowrap text-right max-md:order-2">
        <Result i={i} />
      </span>
    </button>
  )
}

function Detail(p: { i: Item; app: string; nameOf: (app: string) => string; onSameIp: (ip: string) => void; onChange: () => void; onClose: () => void }) {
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
      </dl>
      {o.ip && (
        <>
          <div className="-ml-2.5 mt-4 flex flex-wrap gap-1">
            {b && (
              <TextButton tone="accent" onClick={() => void change('unblock', {}, tr(`${o.ip} ya puede entrar`, `${o.ip} can get in now`))}>
                {tr('Dejar entrar', 'Allow')}
              </TextButton>
            )}
            <TextButton tone={b ? 'quiet' : 'accent'} onClick={() => (p.onSameIp(o.ip), onClose())}>
              {tr('Todos sus ataques', 'All its attacks')}
            </TextButton>
            {e && (
              <TextButton onClick={() => void change('trust', { note: tr(`Falso positivo de ${e.rule}`, `False positive of ${e.rule}`) }, tr(`${o.ip} es de confianza`, `${o.ip} is trusted`))}>{tr('Es de confianza', 'Trust it')}</TextButton>
            )}
            {!b && (
              <TextButton tone="bad" onClick={() => void change('block', { note: tr(`Por ${kindName(o.kind)}`, `For ${kindName(o.kind)}`), minutes: 10_080 }, tr(`${o.ip} bloqueada 7 días`, `${o.ip} blocked for 7 days`))}>
                {tr('Bloquear 7 días', 'Block 7 days')}
              </TextButton>
            )}
            {account && (
              <TextButton onClick={() => setSeeing(true)}>
                {tr('Ver o bloquear la cuenta', 'See or block the account')}
              </TextButton>
            )}
            {(o.isp || o.vpn) && (
              <TextButton tone="bad" onClick={() => setNetwork(true)}>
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
