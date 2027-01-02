import { memo, useCallback, useEffect, useMemo, useRef, useState, type MouseEvent, type ReactNode } from 'react'
import { api, canEdit, flip, many, type AccountRow, type Count, type Find, type Live, type Search, type Tag, type TrafficDetail } from '../api'
import { arrange, HeadCell, useView, type Head, type Pick } from '../columns'
import { download, isoDate } from '../csv'
import { deviceName, country, fullDate, kindName, millis, number, ruleName, TAGS, statusTone, tagLook, tagName } from '../format'
import { BROWSER_NAMES, SYSTEMS } from '../agent'
import { BrandIcon } from '../BrandIcon'
import { KindIcon } from '../KindIcon'
import { AgentIcons, AgentProps, inPanel, Chip, copy, Download, Field, FilterButton, FIXED, Flag, flagOf, FromProps, Ip, type MenuItem, menuPoint, Mono, PageTitle, Part, PickMany, PointMenu, RiskChip, RobotMark, WhoProps, Prop, Segmented, Sheet, SideScroll, Status, TextButton, toast, useLoad, useStream } from '../kit'
import { askBlock, customerOf, Decide, DecideAccount, DecideProvider, oneOf, OnHover, useIp, userOf, withActions } from '../decide'
import { AccountSheet, type AccountId } from './AccountSheet'
import { RouteName } from './TrafficPage'
import { pathOf, routeOf } from '../routeTree'
import { LOCALE, tr } from '../lang'
import { IpScore } from '../reputation'

/** Las que se guardan aquí, y las que se dibujan: con más, el navegador se atrasa. El archivo las trae todas. */
const KEEP = 1000
const DRAWN = 100
const SHOW = [
  ['all', tr('Todo', 'All')],
  ['bad', tr('Ataques', 'Attacks')],
  ['errors', tr('Errores', 'Errors')],
] as const
type Show = (typeof SHOW)[number][0]

const NETS = [['tor', 'Tor'], ['vpn', 'VPN'], ['none', tr('Sin VPN ni Tor', 'No VPN or Tor')]] as const
const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD']
const REPLIES = [['2', '2xx'], ['3', '3xx'], ['4', '4xx'], ['5', '5xx']] as const
const CODES = [['401', tr('sin sesión', 'no session')], ['403', tr('prohibido', 'forbidden')], ['404', tr('no existe', 'not found')], ['429', tr('límite', 'limit')], ['500', tr('falla', 'failure')], ['502', tr('app caída', 'app down')], ['504', tr('no alcanzó', 'timed out')]] as const
const RESULTS = [['clean', 'bg-fill/25'], ['trusted', 'bg-accent'], ['attack', 'bg-bad'], ['blocked', 'bg-bad'], ['flood', 'bg-bad'], ['closed', 'bg-bad'], ['off', 'bg-bad'], ['origin', 'bg-warn']] as const
const KIND_LIST = ['probe', 'sqli', 'rce', 'traversal', 'xss', 'tool', 'file', 'reputation']
const SLOW = [['500', '500 ms'], ['1000', '1 s'], ['3000', '3 s'], ['10000', '10 s']] as const
const SESSION = [['yes', tr('Con sesión', 'Signed in')], ['no', tr('Sin sesión', 'Not signed in')]] as const

const FILTERS = [
  ['ip', (v: string) => v],
  ['customer', (v: string) => tr(`Cliente ${v}`, `Customer ${v}`)],
  ['user', (v: string) => tr(`Usuario ${v}`, `User ${v}`)],
  ['route', (v: string) => v],
  ['cc', country],
  ['device', deviceName],
  ['sign', (v: string) => tr(`Firma ${v}`, `Signature ${v}`)],
  ['system', (v: string) => v],
  ['browser', (v: string) => v],
  ['net', (v: string) => NETS.find(([id]) => id === v)?.[1] ?? v],
  ['isp', (v: string) => tr(`Proveedor: ${v}`, `Provider: ${v}`)],
  ['method', (v: string) => v],
  ['reply', (v: string) => (v.length > 1 ? tr(`Respuesta ${v}`, `Status ${v}`) : tr(`Respuesta ${v}xx`, `Status ${v}xx`))],
  ['tag', (v: string) => TAGS[v as Tag]],
  ['kind', kindName],
  ['slow', (v: string) => tr(`Más de ${SLOW.find(([id]) => id === v)?.[1]}`, `Over ${SLOW.find(([id]) => id === v)?.[1]}`)],
  ['session', (v: string) => SESSION.find(([id]) => id === v)?.[1] ?? v],
  ['hide', (v: string) => tr(`Sin ${v}`, `Without ${v}`)],
  ['role', (v: string) => tr(`Rol: ${v}`, `Role: ${v}`)],
  ['city', (v: string) => v],
  ['asn', (v: string) => `AS${v}`],
  ['rule', (v: string) => tr(`Regla: ${ruleName(v)}`, `Rule: ${ruleName(v)}`)],
] as const

/** Los de `device_of`, con su dibujo. */
const DEVICES = [['Celular', 'phone'], ['Computador', 'computer'], ['Bots', 'bot'], ['Programas', 'rce'], ['Sin User-Agent', 'scan']] as const

/** Ni normal ni de confianza; una VPN que solo se registra es normal. */
const isBad = (r: Live) => r.stopped || !['clean', 'trusted', 'origin'].includes(r.tag)

/** Sin la cifra: es la del día, no la de lo que se busca aquí. */
const names = (list?: Count[]) => list?.map(({ name }) => ({ name })) ?? []

/** Cada solicitud apenas termina, con su etiqueta. */
export function Stream({ app, accounts, find, wanted, onWanted, onRoute }: {
  app: string
  /** La app dice de quién es cada sesión */
  accounts: boolean
  find: (s: Partial<Search>) => void
  wanted: Find
  onWanted: (f: Find) => void
  /** Abre los ajustes de una ruta */
  onRoute: (route: string) => void
  /** El agente entiende un filtro con varias opciones */
}) {
  const [playing, setPlaying] = useState(true)
  const [list, setList] = useState<Live[] | null>(null)
  /** Las que acaban de entrar: cuántas, y desde cuál */
  const [fresh, setFresh] = useState({ count: 0, id: 0 })
  const [q, setQ] = useState(wanted.q ?? '')
  const show = (wanted.show ?? 'all') as Show
  // busca al dejar de escribir
  useEffect(() => {
    if (q === (wanted.q ?? '')) return
    const id = setTimeout(() => onWanted({ ...wanted, q }), 300)
    return () => clearTimeout(id)
  }, [q, wanted, onWanted])
  // guarda la solicitud misma: sigue abierta aunque ya no esté entre las que se ven
  const [open, setOpen] = useState<Live | null>(null)
  const [times, setTimes] = useState<number[]>([])
  const [menu, setMenu] = useState<Pointed | null>(null)
  const onMenu = useCallback((r: Live, e: MouseEvent<HTMLElement>) => setMenu({ r, ...menuPoint(e) }), [])
  /** Lo que se abrió desde el menú */
  const [account, setAccount] = useState<AccountId | null>(null)
  /** El puntero está sobre los botones de una fila */
  const [aiming, setAiming] = useState(false)

  // con el menú abierto o a punto de tocar un botón no entra nada: la fila se movería debajo, y sería otra IP
  const error = useStream(app, playing && !menu && !aiming, (news, first) => {
    setFresh({ count: first ? 0 : news.length, id: news[0]?.id ?? 0 })
    setList((old) => [...news.toReversed(), ...(first ? [] : (old ?? []))].slice(0, KEEP))
    const since = Date.now() - 60_000
    setTimes((old) => [...(first ? [] : old), ...news.map((r) => r.at)].filter((t) => t > since))
  }, wanted)
  const view = useView('stream', 'at')
  const shown = useMemo(() => arrange(view, HEADS, list ?? []), [list, view.sort?.id, view.sort?.up])
  // lo que ha pasado por aquí: con un filtro puesto, lo demás ya no está para escogerlo
  const seen = useRef<{ app: string; by: Record<string, Map<string, string>> }>({ app, by: {} })
  if (seen.current.app !== app) seen.current = { app, by: {} }
  for (const r of list ?? []) {
    if (SEEN.has(r)) break
    SEEN.add(r)
    for (const [id, of] of Object.entries(OPTIONS)) {
      const [value, name] = of(r)
      if (value) (seen.current.by[id] ??= new Map()).set(String(value), name ?? String(value))
    }
  }
  const [drawn, setDrawn] = useState(DRAWN)
  useEffect(() => setDrawn(DRAWN), [wanted])
  // para escoger: lo más común del día
  const { value: day } = useLoad<TrafficDetail>('traffic', { app, hours: 24 }, false)
  const save = async () => {
    // lo que hay en pantalla son las últimas; el archivo trae todo lo que coincide
    const requests = inPanel((await api<{ requests: Live[] }>('stream', { app, after: 0, find: wanted, all: true })).requests, wanted)
    download(
      tr(`solicitudes-${app}`, `requests-${app}`),
      [tr('Fecha', 'Date'), 'IP', tr('País', 'Country'), tr('Ciudad', 'City'), tr('Proveedor', 'Provider'), tr('Red', 'Network'), tr('Método', 'Method'), 'URL', tr('Respuesta', 'Response'), tr('Milisegundos', 'Milliseconds'), tr('Etiqueta', 'Tag'), tr('Regla', 'Rule'), tr('Coincidió', 'Matched'), tr('Rechazada', 'Rejected'), tr('Navegador', 'Browser'), tr('Cliente', 'Customer'), tr('Usuario', 'User')],
      requests.toReversed().map((r) => [
        isoDate(r.at), r.ip, r.place && country(r.place.cc), r.place?.city, r.isp, r.nets.join(' '), r.method, r.url, r.status, r.ms,
        tagName(r), r.rule, r.sample, r.stopped ? tr('Sí', 'Yes') : 'No', r.agent,
        r.who && (r.who.customerName ?? r.who.customerId), r.who && (r.who.userName ?? r.who.userId),
      ]),
    )
    toast(tr(`${number(requests.length)} en el archivo`, `${number(requests.length)} in the file`))
  }
  const chips = FILTERS.filter(([key]) => wanted[key])
  const filtered = chips.length > 0
  const [choosing, setChoosing] = useState(false)
  const columns = useMemo(() => (accounts ? COLUMNS : NO_ACCOUNTS).filter((c) => !many(view.hidden).includes(c.id)), [accounts, view.hidden])
  /** Los filtros de la página, puestos en la columna de cada uno. */
  const pickOf = (id: string): Pick | undefined => {
    const by = COLUMN_FILTERS[id]
    if (!by) return
    const options = FIXED_OPTIONS[id] ?? [...(seen.current.by[id]?.keys() ?? [])]
    return { on: wanted[by] ?? '', options: options.map((name) => ({ name })), toggle: (v) => onWanted({ ...wanted, [by]: flip(wanted[by], v, by !== 'slow') }), clear: () => onWanted({ ...wanted, [by]: '' }) }
  }
  const head = { heads: HEADS, view, rows: shown }
  const named = (h: Head<Live>): Head<Live> => (['user', 'customer'].includes(h.id) ? { ...h, name: (v) => seen.current.by[h.id]?.get(v) ?? v } : h)
  const width = columns.reduce((sum, c) => sum + c.width, IP_WIDTH)

  return (
    <>
      <PageTitle right={<Segmented label={tr('Mostrar', 'Show')} options={SHOW} value={show} onChange={(show) => onWanted({ ...wanted, show })} />}>Stream</PageTitle>
      <div className="mt-4 flex flex-wrap items-center gap-3">
        <button
          type="button"
          onClick={() => setPlaying(!playing)}
          className="flex h-8 items-center gap-2 whitespace-nowrap rounded-full bg-fill/[.09] px-3.5 text-[13px] font-medium transition-colors hover:bg-fill/[.14]"
        >
          <i
            aria-hidden
            className={`h-2 w-2 rounded-full ${error ? 'bg-bad' : playing ? 'animate-pulse bg-good' : 'bg-warn'}`}
          />
          {error ?? (playing ? tr('En vivo', 'Live') : tr('En pausa', 'Paused'))}
        </button>
        <span className="whitespace-nowrap text-[13px] text-ink-3">{number(times.length)}{tr(' por minuto', ' per minute')}</span>
        <Field
          type="search"
          className="ml-auto w-52 text-right max-sm:order-last max-sm:w-full max-sm:text-left day:w-60 day:rounded-full day:bg-card day:px-4 day:text-left day:max-sm:w-full"
          placeholder={tr('Buscar IP, URL o cuenta', 'Search IP, URL or account')}
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
        <FilterButton count={chips.length} onClick={() => setChoosing(true)} />
        <Download disabled={!shown.length} onClick={save} />
      </div>
      {filtered && (
        <div className="mt-3 flex flex-wrap items-center gap-1.5">
          {chips.flatMap(([key, label]) =>
            many(wanted[key]).map((v) => (
              <Chip key={key + v} on onClick={() => onWanted({ ...wanted, [key]: flip(wanted[key], v) })}>
                {label(v)} ×
              </Chip>
            )),
          )}
          <span className="pl-1.5 text-[13px] text-ink-3">{tr('En la última media hora o más', 'In the last half hour or more')}</span>
        </div>
      )}
      {shown.length > 0 && (
        <SideScroll className="mt-2">
          <div className="relative" style={{ width }}>
          {/* con anchos fijos: lo que va entrando no mueve las columnas */}
          <table className="w-full table-fixed border-separate border-spacing-0 whitespace-nowrap text-left text-[13px]">
            <thead className="text-[12.5px] text-ink-3">
              <tr style={{ height: ROW }}>
                <HeadCell {...head} h={IP_HEAD} pick={pickOf('ip')} stays style={{ width: IP_WIDTH }} className={`${FIXED} border-b border-fill/[.09] px-2 py-2 font-normal`} />
                {columns.map((c) => (
                  <HeadCell key={c.id} {...head} h={named(c)} pick={pickOf(c.id)} style={{ width: c.width }} className={`border-b border-fill/[.09] px-3 py-2 font-normal ${c.right ? 'text-right' : ''}`} />
                ))}
              </tr>
            </thead>
            <tbody onPointerOver={(e) => setAiming(!!(e.target as Element).closest('[data-actions]'))} onPointerLeave={() => setAiming(false)}>
              {shown.slice(0, drawn).map((r) => (
                <Item key={r.id} r={r} columns={columns} onOpen={setOpen} onMenu={onMenu} />
              ))}
            </tbody>
          </table>
          {/* un solo velo, y solo su opacidad: animar el fondo de cada fila ocupaba el navegador entero */}
          {fresh.count > 0 && !view.sorted && <i key={fresh.id} aria-hidden className="pointer-events-none absolute inset-x-0 z-10 animate-fresh bg-fill/[.13] opacity-0" style={{ top: ROW, height: ROW * Math.min(fresh.count, drawn, shown.length) }} />}
          </div>
        </SideScroll>
      )}
      {shown.length > drawn && (
        <div className="mt-4 text-center">
          <TextButton tone="accent" onClick={() => setDrawn(drawn + 2 * DRAWN)}>{tr('Ver más', 'See more')}</TextButton>
        </div>
      )}
      {shown.length === KEEP && drawn >= KEEP && (
        <p className="py-5 text-center text-[13px] text-ink-3">{tr(`Las últimas ${number(KEEP)}. El archivo trae todas.`, `The last ${number(KEEP)}. The file has them all.`)}</p>
      )}
      {!shown.length && (
        <Status loading={!list} error={null} empty={q || filtered || show !== 'all' ? tr('Nada coincide', 'No matches') : tr('Esperando solicitudes', 'Waiting for requests')} />
      )}
      {choosing && <Choose app={app} accounts={accounts} wanted={wanted} countries={names(day?.countries)} kinds={shown.flatMap((r) => r.kind || [])} onWanted={onWanted} onClose={() => setChoosing(false)} />}
      {open && <RequestSheet r={open} app={app} onWanted={onWanted} find={find} onClose={() => setOpen(null)} />}
      {menu && <RowMenu key={menu.r.id} at={menu} wanted={wanted} onWanted={onWanted} find={find} onOpen={setOpen} onRoute={onRoute} onAccount={setAccount} onClose={() => setMenu(null)} />}
      {account && <AccountSheet app={app} account={account} onStream={(f) => (onWanted(f), setAccount(null))} onClose={() => setAccount(null)} />}
    </>
  )
}

type Pointed = { r: Live; x: number; y: number }

/** El clic derecho en una solicitud: ver más de lo mismo, copiarla o decidir sobre su IP, su usuario y su ruta. */
function RowMenu(p: {
  at: Pointed
  wanted: Find
  onWanted: (f: Find) => void
  find: (s: Partial<Search>) => void
  onOpen: (r: Live) => void
  onRoute: (route: string) => void
  onAccount: (a: AccountId) => void
  onClose: () => void
}) {
  const { r } = p.at
  const ip = useIp(r.ip)
  const route = routeOf(r.method, r.url)
  const who = userOf(r.who)
  const name = who && short(who.name ?? who.id)
  const only = (change: Find) => p.onWanted({ ...p.wanted, ...change })
  const items: MenuItem[] = [
    { label: tr('Ver detalle', 'See details'), onPick: () => p.onOpen(r) },
    ...(who ? [{ label: tr(`Ver a ${name}`, `See ${name}`), onPick: () => p.onAccount(who) }] : []),
    ...(r.ip ? [{ label: tr('Ver ataques de esta IP', 'See attacks from this IP'), onPick: () => p.find({ q: r.ip }) }] : []),
    'line',
    ...(r.ip && p.wanted.ip !== r.ip ? [{ label: tr('Solo esta IP', 'Only this IP'), onPick: () => only({ ip: r.ip }) }] : []),
    ...(p.wanted.route !== route ? [{ label: tr('Solo esta ruta', 'Only this route'), onPick: () => only({ route }) }] : []),
    { label: tr('Ocultar esta ruta', 'Hide this route'), onPick: () => only({ hide: flip(p.wanted.hide, route) }) },
    ...(who && p.wanted.user !== who.id ? [{ label: tr('Solo este usuario', 'Only this user'), onPick: () => only({ user: who.id }) }] : []),
    'line',
    ...(r.ip ? [{ label: tr('Copiar IP', 'Copy IP'), onPick: () => copy(r.ip) }] : []),
    { label: tr('Copiar dirección', 'Copy URL'), onPick: () => copy(r.url) },
    'line',
    { label: tr('Ajustes de la ruta', 'Route settings'), onPick: () => p.onRoute(route) },
    ...(canEdit() && r.ip
      ? [
          { label: ip.trusted ? tr('Quitar la confianza a la IP', 'Stop trusting this IP') : tr('Confiar en esta IP', 'Trust this IP'), onPick: () => void ip.trust() },
          { label: ip.blocked ? tr('Desbloquear IP', 'Unblock IP') : tr('Bloquear IP 7 días', 'Block IP for 7 days'), tone: ip.blocked ? undefined : ('bad' as const), onPick: () => void ip.block() },
        ]
      : []),
    ...(canEdit() && who ? [{ label: tr('Bloquear usuario…', 'Block user…'), tone: 'bad' as const, onPick: () => askBlock(who) }] : []),
  ]
  // todo lo de filtrar puede estar ya puesto: no quedan dos líneas seguidas
  return <PointMenu at={p.at} label={r.ip || pathOf(route)} items={items.filter((i, n) => i !== 'line' || items[n - 1] !== 'line')} onClose={p.onClose} />
}

const short = (name: string) => (name.length > 26 ? `${name.slice(0, 25)}…` : name)

/** Los de un mismo tipo se suman entre sí, y cada tipo le quita a los demás; tocar el que ya está lo quita. Lo de atrás cambia de una vez. */
function Choose({ app, accounts, wanted, countries, kinds, onWanted, onClose }: { app: string; accounts: boolean; wanted: Find; countries: { name: string }[]; /** Los de lo que está en pantalla */ kinds: string[]; onWanted: (f: Find) => void; onClose: () => void }) {
  const chip = (key: 'device' | 'system' | 'browser' | 'net' | 'method' | 'reply' | 'tag' | 'kind' | 'slow' | 'session', value: string, icon: ReactNode, label = value) => (
    <Chip key={value} on={many(wanted[key]).includes(value)} onClick={() => onWanted({ ...wanted, [key]: flip(wanted[key], value, key !== 'slow') })}>
      <span className="flex items-center gap-1.5">
        {icon}
        {label}
      </span>
    </Chip>
  )
  const look = 'h-[13px] w-[13px]'
  return (
    <Sheet title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">{tr('Filtros', 'Filters')}</h2>} onClose={onClose}>
      <div className="space-y-6">
        <Part label={tr('Resultado', 'Result')}>
          <div className="flex flex-wrap gap-1.5">{RESULTS.map(([id, dot]) => chip('tag', id, <i aria-hidden className={`h-2 w-2 rounded-full ${dot}`} />, TAGS[id]))}</div>
        </Part>
        <Part label={tr('Tipo de ataque', 'Attack type')}>
          <div className="flex flex-wrap gap-1.5">{[...new Set([...KIND_LIST, ...kinds, ...many(wanted.kind)])].map((id) => chip('kind', id, <KindIcon kind={id} className={look} />, kindName(id)))}</div>
        </Part>
        <Part label={tr('Respuesta', 'Response')}>
          <div className="flex flex-wrap gap-1.5">{REPLIES.map(([id, label]) => chip('reply', id, null, label))}</div>
          <div className="mt-1.5 flex flex-wrap gap-1.5">{CODES.map(([id, said]) => chip('reply', id, null, `${id} ${said}`))}</div>
        </Part>
        <Part label={tr('Tardó más de', 'Took over')}>
          <div className="flex flex-wrap gap-1.5">{SLOW.map(([id, label]) => chip('slow', id, null, label))}</div>
        </Part>
        {accounts && (
          <Part label={tr('Sesión', 'Session')}>
            <div className="flex flex-wrap gap-1.5">{SESSION.map(([id, label]) => chip('session', id, null, label))}</div>
          </Part>
        )}
        <Part label={tr('Ocultar una ruta', 'Hide a route')}>
          <Typed key={`hide ${wanted.hide}`} label={tr('Ocultar una ruta', 'Hide a route')} placeholder={tr('Como GET /api/health', 'Like GET /api/health')} onDone={(hide) => hide && onWanted({ ...wanted, hide: flip(wanted.hide, hide) })} />
        </Part>
        <Part label="IP">
          <Typed key={`ip ${wanted.ip}`} label="IP" placeholder={tr('Completa, como 203.0.113.7', 'In full, like 203.0.113.7')} value={wanted.ip} onDone={(ip) => onWanted({ ...wanted, ip })} />
        </Part>
        {accounts && <PickUser app={app} value={wanted.user ?? ''} onPick={(user) => onWanted({ ...wanted, user })} />}
        <Part label={tr('VPN y Tor', 'VPN and Tor')}>
          <div className="flex flex-wrap gap-1.5">{NETS.map(([id, label]) => chip('net', id, null, label))}</div>
        </Part>
        <Part label={tr('Proveedor de internet', 'Internet provider')}>
          <Typed key={`isp ${wanted.isp}`} label={tr('Proveedor de internet', 'Internet provider')} placeholder={tr('Parte del nombre, o de la VPN', 'Part of its name, or of the VPN')} value={wanted.isp} onDone={(isp) => onWanted({ ...wanted, isp })} />
        </Part>
        <Part label={tr('Equipo', 'Device')}>
          <div className="flex flex-wrap gap-1.5">{DEVICES.map(([id, icon]) => chip('device', id, <KindIcon kind={icon} className={look} />, deviceName(id)))}</div>
        </Part>
        <Part label={tr('Sistema', 'System')}>
          <div className="flex flex-wrap gap-1.5">{SYSTEMS.map((name) => chip('system', name, <BrandIcon name={name} other="rce" className={look} />))}</div>
        </Part>
        <Part label={tr('Navegador', 'Browser')}>
          <div className="flex flex-wrap gap-1.5">{BROWSER_NAMES.map((name) => chip('browser', name, <BrandIcon name={name} other="country" className={look} />))}</div>
        </Part>
        {(countries.length > 0 || wanted.cc) && (
          <Part label={tr('País', 'Country')}>
            <PickMany
              label={tr('Todos los países', 'All countries')}
              add={tr('Agregar', 'Add')}
              icon={flagOf}
              name={country}
              value={wanted.cc ?? ''}
              options={countries.map(({ name }) => [name, country(name)])}
              onChange={(cc) => onWanted({ ...wanted, cc })}
            />
          </Part>
        )}
        <Part label={tr('Método', 'Method')}>
          <div className="flex flex-wrap gap-1.5">{METHODS.map((name) => chip('method', name, null))}</div>
        </Part>
        <div className="-ml-2.5">
          <TextButton onClick={() => onWanted({ q: wanted.q, show: wanted.show })}>{tr('Quitar filtros', 'Clear filters')}</TextButton>
        </div>
      </div>
    </Sheet>
  )
}

/** Se aplica con Enter o al salir del campo: a medio escribir no coincidiría nada. */
function Typed({ label, placeholder, value = '', onDone }: { label: string; placeholder: string; value?: string; onDone: (value: string) => void }) {
  const [text, setText] = useState(value)
  const done = () => text.trim() !== value && onDone(text.trim())
  return (
    <form onSubmit={(e) => (e.preventDefault(), done())}>
      <Field type="search" className="w-full border-b border-fill/[.14] !text-[14px]" aria-label={label} placeholder={placeholder} value={text} onChange={(e) => setText(e.target.value)} onBlur={done} />
    </form>
  )
}

/** Los de más actividad en 30 días; los demás, buscándolos. */
function PickUser({ app, value, onPick }: { app: string; value: string; onPick: (ids: string) => void }) {
  const [q, setQ] = useState('')
  const { value: v } = useLoad<{ accounts: AccountRow[] }>('accounts', { app, by: 'user', q }, false)
  const top = v?.accounts.slice(0, 8) ?? []
  const list = top.map((r) => ({ id: r.id, name: r.who.userName ?? r.id }))
  for (const id of many(value)) if (!list.some((u) => u.id === id)) list.unshift({ id, name: v?.accounts.find((r) => r.id === id)?.who.userName ?? id })
  return (
    <Part label={tr('Usuario', 'User')}>
      <Field type="search" className="w-full border-b border-fill/[.14] !text-[14px]" placeholder={tr('Buscar nombre, ID o IP', 'Search name, ID or IP')} value={q} onChange={(e) => setQ(e.target.value)} />
      <div className="flex flex-wrap gap-1.5 pt-2.5">
        {list.map((u) => (
          <Chip key={u.id} on={many(value).includes(u.id)} onClick={() => onPick(flip(value, u.id))}>
            {u.name}
          </Chip>
        ))}
        {v && !list.length && <span className="text-[13px] text-ink-4">{q ? tr('Nada coincide', 'No matches') : tr('Aún no hay', 'None yet')}</span>}
      </div>
    </Part>
  )
}

type Column = Head<Live> & { width: number; cell: (r: Live) => ReactNode; title?: (r: Live) => string | null | undefined }
const IP_WIDTH = 240
/** El alto de una fila, con su línea */
const ROW = 37
// armarlo en cada fila cuesta más que la fila
const CLOCK = new Intl.DateTimeFormat(LOCALE, { hour: 'numeric', minute: '2-digit', second: '2-digit', hourCycle: 'h23' })
const NONE = <span className="text-ink-4">—</span>

/** Las que llevan botones: lo que no cabe lo recorta el texto, no la celda. */
const ACTIVE = ['user', 'customer', 'isp']

/** Un dato por columna. Lo primero cabe sin desplazarse: qué pidió y cómo le fue. */
const COLUMNS: Column[] = [
  { id: 'at', label: tr('Hora', 'Time'), by: (r) => r.at, order: 'time', width: 84, cell: (r) => <span className="text-ink-3">{CLOCK.format(r.at)}</span>, title: (r) => fullDate(r.at) },
  { id: 'route', label: tr('Solicitud', 'Request'), by: (r) => r.url, width: 310, cell: (r) => <span className="day:text-ink"><RouteName route={`${r.method} ${r.url}`} /></span>, title: (r) => `${r.method} ${r.url}` },
  {
    id: 'status',
    label: tr('Resp.', 'Status'),
    by: (r) => r.status,
    order: 'number',
    name: (v) => (v.length > 1 ? `${v} ${CODES.find(([id]) => id === v)?.[1] ?? ''}` : `${v}xx`),
    width: 66,
    right: true,
    cell: ({ status }) => <span className={statusTone(status)}>{status ?? '—'}</span>,
  },
  { id: 'ms', label: tr('Tardó', 'Took'), by: (r) => r.ms, order: 'number', name: (v) => tr(`Más de ${SLOW.find(([id]) => id === v)?.[1]}`, `Over ${SLOW.find(([id]) => id === v)?.[1]}`), width: 80, right: true, cell: (r) => <span className="text-ink-3">{millis(r.ms)}</span> },
  {
    id: 'tag',
    label: tr('Resultado', 'Result'),
    by: (r) => tagName(r),
    name: (v) => TAGS[v as Tag] ?? v,
    icon: (v) => <i aria-hidden className={`h-2 w-2 shrink-0 rounded-full ${RESULTS.find(([id]) => id === v)?.[1]}`} />,
    width: 150,
    cell: (r) => {
      // Tor o VPN ya lo dice su columna: aquí, qué pasó
      const marked = r.tag === 'origin' && !!r.ip && r.nets.length > 0
      // lo normal no se dice: así resalta lo demás
      if (!r.stopped && (marked || r.tag === 'clean')) return null
      const { tone, dot } = tagLook(r)
      return (
        <span className={`flex items-center gap-1.5 ${tone} ${isBad(r) ? 'font-semibold day:font-medium' : ''} day:text-ink`}>
          <i aria-hidden className={`h-1.5 w-1.5 shrink-0 rounded-full ${dot}`} />
          <span className="truncate">{marked ? tr('Rechazada', 'Rejected') : tagName(r)}</span>
        </span>
      )
    },
  },
  {
    id: 'user',
    label: tr('Usuario', 'User'),
    by: ({ who }) => who?.userName ?? who?.userId,
    width: 190,
    cell: ({ who }) =>
      who?.userId ? (
        <OnHover actions={<DecideAccount account={userOf(who)} />}>
          <span className="flex items-center gap-1.5">
            <span className="truncate text-ink">{who.userName ?? who.userId}</span>
            <RiskChip risk={who.risk} />
          </span>
        </OnHover>
      ) : (
        NONE
      ),
    title: ({ who }) => who?.userName ?? who?.userId,
  },
  { id: 'customer', label: tr('Cliente', 'Customer'), by: ({ who }) => who?.customerName ?? who?.customerId, width: 160, cell: ({ who }) => withActions(who?.customerName ?? who?.customerId, <DecideAccount account={customerOf(who)} />), title: ({ who }) => who?.customerName ?? who?.customerId },
  { id: 'role', label: tr('Rol', 'Role'), by: ({ who }) => who?.role, width: 120, cell: ({ who }) => who?.role ?? NONE, title: ({ who }) => who?.role },
  { id: 'device', label: tr('Equipo', 'Device'), name: deviceName, icon: (v) => <KindIcon kind={DEVICES.find(([id]) => id === v)?.[1] ?? 'scan'} className="h-[13px] w-[13px] shrink-0" />, width: 88, cell: (r) => <AgentIcons agent={r.agent} /> },
  { id: 'city', label: tr('Ciudad', 'City'), by: (r) => r.place?.city, width: 160, cell: (r) => r.place?.city || NONE, title: (r) => r.place?.city },
  { id: 'isp', label: tr('Proveedor', 'Provider'), by: (r) => r.isp, width: 210, cell: (r) => withActions(r.isp, <DecideProvider ip={r.ip} o={r} />), title: (r) => r.isp },
  { id: 'asn', label: 'ASN', by: (r) => r.asn, order: 'number', name: (v) => `AS${v}`, width: 96, cell: (r) => (r.asn ? <span className="text-ink-3">AS{r.asn}</span> : NONE) },
  { id: 'net', label: tr('Red', 'Network'), name: (v) => NETS.find(([id]) => id === v)?.[1] ?? v, width: 120, cell: (r) => (r.nets.length ? <span className="text-warn day:text-ink-2">{r.vpn ?? r.nets.map((n) => (n === 'tor' ? 'Tor' : 'VPN')).join(', ')}</span> : NONE), title: (r) => r.vpn },
  { id: 'rule', label: tr('Regla', 'Rule'), by: (r) => r.rule && ruleName(r.rule), name: ruleName, width: 160, cell: (r) => (r.rule ? ruleName(r.rule) : NONE), title: (r) => r.rule && ruleName(r.rule) },
  { id: 'sample', label: tr('Coincidió', 'Matched'), by: (r) => r.sample, width: 200, cell: (r) => (r.sample ? <Mono>{r.sample}</Mono> : NONE), title: (r) => r.sample },
]
const IP_HEAD: Head<Live> = { id: 'ip', label: 'IP', by: (r) => r.ip, name: country, icon: flagOf }
const HEADS: Head<Live>[] = [IP_HEAD, ...COLUMNS]
/** Con qué filtro de la página se filtra cada columna. */
const COLUMN_FILTERS: Record<string, keyof Find> = { ip: 'cc', route: 'method', status: 'reply', ms: 'slow', tag: 'tag', user: 'user', customer: 'customer', role: 'role', device: 'device', city: 'city', isp: 'isp', asn: 'asn', net: 'net', rule: 'rule' }
const FIXED_OPTIONS: Record<string, readonly string[]> = { route: METHODS, status: [...REPLIES, ...CODES].map(([id]) => id), ms: SLOW.map(([id]) => id), tag: RESULTS.map(([id]) => id), device: DEVICES.map(([id]) => id), net: NETS.map(([id]) => id) }
/** Las demás opciones salen de lo que va pasando: el valor, y cómo se llama. */
const OPTIONS: Record<string, (r: Live) => [string | number | null | undefined, string?]> = {
  ip: (r) => [r.place?.cc],
  user: ({ who }) => [who?.userId, who?.userName ?? undefined],
  customer: ({ who }) => [who?.customerId, who?.customerName ?? undefined],
  role: ({ who }) => [who?.role],
  city: (r) => [r.place?.city],
  isp: (r) => [r.isp],
  asn: (r) => [r.asn],
  rule: (r) => [r.rule],
}
const SEEN = new WeakSet<Live>()
const NO_ACCOUNTS = COLUMNS.filter((c) => !['user', 'customer', 'role'].includes(c.id))

const Item = memo(function Item({ r, columns, onOpen, onMenu }: { r: Live; columns: Column[]; onOpen: (r: Live) => void; onMenu: (r: Live, e: MouseEvent<HTMLElement>) => void }) {
  const bad = isBad(r)
  // la celda fija tapa el fondo del renglón: lleva encima el mismo
  // de día el renglón queda blanco: el color ya lo dice el resultado
  const plain = 'day:bg-transparent day:hover:bg-transparent day:group-hover:bg-transparent'
  const look = r.stopped ? `bg-bad/[.06] hover:bg-bad/[.1] group-hover:bg-bad/[.1] ${plain}` : bad ? `bg-warn/[.06] hover:bg-warn/[.1] group-hover:bg-warn/[.1] ${plain}` : `hover:bg-fill/[.04] group-hover:bg-fill/[.04] ${plain}`
  return (
    <tr onClick={() => onOpen(r)} onContextMenu={(e) => onMenu(r, e)} className={`group cursor-pointer ${look}`}>
      <td className={`${FIXED} border-b border-fill/[.06] day:rounded-l-[12px] day:border-transparent day:group-hover:bg-card`}>
        {/* con el teclado se entra por aquí */}
        <OnHover actions={<Decide ip={r.ip} />}>
        <button type="button" onClick={(e) => (e.stopPropagation(), onOpen(r))} className={`flex h-9 w-full items-center gap-2 px-2 text-left focus-visible:outline-offset-[-2px] ${look}`}>
          {/* sin país conocido queda el espacio: las IP siguen parejas */}
          {r.place ? (
            <span role="img" aria-label={country(r.place.cc)} data-tip={country(r.place.cc)} className="tip tip-start -m-1 flex shrink-0 p-1">
              <Flag cc={r.place.cc} className="h-[12px] w-[16px] rounded-[2.5px]" />
            </span>
          ) : (
            <span className="w-4 shrink-0" />
          )}
          <span className="truncate" title={r.ip}>{r.ip ? <Mono>{r.ip}</Mono> : <span className="text-ink-3">{tr('IP oculta', 'Hidden IP')}</span>}</span>
          <IpScore ip={r.ip} className="day:text-ink-3" />
          <RobotMark agent={r.agent} />
        </button>
        </OnHover>
      </td>
      {columns.map((c) => (
        <td key={c.id} title={c.title?.(r) ?? undefined} className={`border-b border-fill/[.06] px-3 text-ink-2 day:border-transparent day:last:rounded-r-[12px] day:group-hover:bg-card ${c.right ? 'text-right' : ''} ${c.id === 'device' || ACTIVE.includes(c.id) ? '' : 'truncate'}`}>
          {c.cell(r)}
        </td>
      ))}
    </tr>
  )
})

/** Todo lo que se sabe de una solicitud; también se abre desde el mapa. */
export function RequestSheet(p: { r: Live; app: string; onWanted: (f: Find) => void; find: (s: Partial<Search>) => void; onClose: () => void }) {
  const { r } = p
  const tag = tagLook(r)
  return (
    <Sheet
      title={
        <>
          <span className={`flex items-center gap-2 text-[13px] font-medium ${tag.tone}`}>
            <i aria-hidden className={`h-1.5 w-1.5 rounded-full ${tag.dot}`} />
            {tagName(r)}
          </span>
          <h2 className="break-all pt-1 text-[15px] font-semibold leading-6">
            <RouteName route={`${r.method} ${r.url}`} />
          </h2>
        </>
      }
      onClose={p.onClose}
    >
      <dl className="border-t border-fill/[.09]">
        <Prop label={tr('Hora', 'Time')}>{fullDate(r.at)}</Prop>
        <Prop label={tr('Respuesta', 'Response')}>{r.status ?? tr('La da nginx: el WAF no la ve', 'Given by nginx: the WAF does not see it')}</Prop>
        {r.ms !== null && <Prop label={tr('Tiempo', 'Time')}>{millis(r.ms)}</Prop>}
        <Prop label="IP">
          {r.ip ? (
            <span className="flex items-center gap-1">
              <span className="min-w-0 flex-1">
                <Ip ip={r.ip} nets={r.nets} />
              </span>
              <Decide ip={r.ip} />
            </span>
          ) : (
            tr('No se guarda en este proyecto', 'Not kept on this project')
          )}
        </Prop>
        <FromProps o={r} internet={<DecideProvider ip={r.ip} o={r} />} />
        <WhoProps who={r.who} action={(by) => <DecideAccount account={oneOf(r.who, by)} />} />
        {r.ip && <AgentProps agent={r.agent} onSign={(sign) => (p.onWanted({ sign }), p.onClose())} />}
        {r.rule && (
          <Prop label={tr('Regla', 'Rule')}>
            <Mono>{r.rule}</Mono>
          </Prop>
        )}
        {r.sample && (
          <Prop label={tr('Coincidió', 'Matched')}>
            <Mono>{r.sample}</Mono>
          </Prop>
        )}
        <Prop label={tr('El WAF', 'The WAF')}>{r.stopped ? tr('La rechazó', 'Rejected it') : r.rule ? tr('La dejó pasar y la registró', 'Let it in and logged it') : tr('La dejó pasar', 'Let it in')}</Prop>
      </dl>
      {r.ip && (
        <div className="-ml-2.5 mt-4 flex flex-wrap gap-1">
          <TextButton tone="accent" onClick={() => (p.onWanted({ ip: r.ip }), p.onClose())}>
            {tr('Todas las suyas', 'All its requests')}
          </TextButton>
          <TextButton onClick={() => p.find({ q: r.ip })}>
            {tr('Sus ataques', 'Its attacks')}
          </TextButton>
        </div>
      )}
    </Sheet>
  )
}
