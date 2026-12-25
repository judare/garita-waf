import { memo, useEffect, useState, type ReactNode } from 'react'
import { api, type AccountRow, type Count, type Find, type Live, type Search, type TrafficDetail } from '../api'
import { download, isoDate } from '../csv'
import { deviceName, country, fullDate, millis, number, TAGS, tagName } from '../format'
import { BROWSER_NAMES, SYSTEMS } from '../agent'
import { BrandIcon } from '../BrandIcon'
import { KindIcon } from '../KindIcon'
import { AgentIcons, AgentProps, inPanel, act, Chip, choices, Download, Field, Flag, flagOf, FromProps, Ip, Mono, PageTitle, Part, RiskChip, whoName, WhoProps, Prop, Segmented, Sheet, Status, TextButton, TextMenu, toast, useLoad, useStream } from '../kit'
import { AccountSheet, accountOf } from './AccountSheet'
import { RouteName } from './TrafficPage'
import { LOCALE, tr } from '../lang'

/** Las que se ven; el archivo las trae todas. */
const KEEP = 1000
const SHOW = [
  ['all', tr('Todo', 'All')],
  ['bad', tr('Ataques', 'Attacks')],
  ['errors', tr('Errores', 'Errors')],
] as const
type Show = (typeof SHOW)[number][0]

const NETS = [['tor', 'Tor'], ['vpn', 'VPN'], ['none', tr('Sin VPN ni Tor', 'No VPN or Tor')]] as const
const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD']
const REPLIES = [['2', '2xx'], ['3', '3xx'], ['4', '4xx'], ['5', '5xx']] as const

const FILTERS = [
  ['ip', (v: string) => v],
  ['customer', (v: string) => tr(`Cliente ${v}`, `Customer ${v}`)],
  ['user', (v: string) => tr(`Usuario ${v}`, `User ${v}`)],
  ['route', (v: string) => v],
  ['cc', country],
  ['device', deviceName],
  ['system', (v: string) => v],
  ['browser', (v: string) => v],
  ['net', (v: string) => NETS.find(([id]) => id === v)?.[1] ?? v],
  ['isp', (v: string) => tr(`Proveedor: ${v}`, `Provider: ${v}`)],
  ['method', (v: string) => v],
  ['reply', (v: string) => tr(`Respuesta ${v}xx`, `Status ${v}xx`)],
] as const

/** Los de `device_of`, con su dibujo. */
const DEVICES = [['Celular', 'phone'], ['Computador', 'computer'], ['Bots', 'bot'], ['Programas', 'rce'], ['Sin User-Agent', 'scan']] as const

/** Ni normal ni de confianza; una VPN que solo se registra es normal. */
const isBad = (r: Live) => r.stopped || !['clean', 'trusted', 'origin'].includes(r.tag)

/** Sin la cifra: es la del día, no la de lo que se busca aquí. */
const names = (list?: Count[]) => list?.map(({ name }) => ({ name })) ?? []

/** Cada solicitud apenas termina, con su etiqueta. */
export function Stream({ app, accounts, find, wanted, onWanted }: {
  app: string
  /** La app dice de quién es cada sesión */
  accounts: boolean
  find: (s: Partial<Search>) => void
  wanted: Find
  onWanted: (f: Find) => void
}) {
  const [playing, setPlaying] = useState(true)
  const [list, setList] = useState<Live[] | null>(null)
  const [fresh, setFresh] = useState(0)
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

  const error = useStream(app, playing, (news, first) => {
    setFresh(first ? Infinity : (news[0]?.id ?? Infinity))
    setList((old) => [...news.toReversed(), ...(first ? [] : (old ?? []))].slice(0, KEEP))
    const since = Date.now() - 60_000
    setTimes((old) => [...(first ? [] : old), ...news.map((r) => r.at)].filter((t) => t > since))
  }, wanted)
  const shown = list ?? []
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

  return (
    <>
      <PageTitle right={<Segmented label={tr('Mostrar', 'Show')} options={SHOW} value={show} onChange={(show) => onWanted({ ...wanted, show })} />}>Stream</PageTitle>
      <div className="mt-4 flex items-center gap-3">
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
          className="ml-auto w-52 text-right"
          placeholder={tr('Buscar IP, URL o cuenta', 'Search IP, URL or account')}
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
        <button
          type="button"
          onClick={() => setChoosing(true)}
          className={`-mx-1 flex h-8 shrink-0 items-center gap-1.5 rounded-md px-2 text-[13px] transition-colors hover:bg-fill/[.07] ${filtered ? 'font-medium text-accent' : 'text-ink-3 hover:text-ink'}`}
        >
          <svg viewBox="0 0 20 20" aria-hidden className="h-4 w-4 fill-none stroke-current stroke-[1.6]" strokeLinecap="round">
            <path d="M3 5.5h14M5.5 10h9M8.3 14.5h3.4" />
          </svg>
          {tr('Filtros', 'Filters')}
          {filtered && ` · ${chips.length}`}
        </button>
        <Download disabled={!shown.length} onClick={save} />
      </div>
      {filtered && (
        <div className="mt-3 flex flex-wrap items-center gap-1.5">
          {chips.map(([key, label]) => (
            <Chip key={key} on onClick={() => onWanted({ ...wanted, [key]: '' })}>
              {label(wanted[key] ?? '')} ×
            </Chip>
          ))}
          <span className="pl-1.5 text-[13px] text-ink-3">{tr('En la última media hora o más', 'In the last half hour or more')}</span>
        </div>
      )}
      <div className="mt-3 border-t border-fill/[.09]">
        {shown.map((r) => (
          <Item key={r.id} r={r} fresh={r.id >= fresh} onOpen={setOpen} />
        ))}
      </div>
      {shown.length === KEEP && (
        <p className="py-5 text-center text-[13px] text-ink-3">{tr(`Las últimas ${number(KEEP)}. El archivo trae todas.`, `The last ${number(KEEP)}. The file has them all.`)}</p>
      )}
      {!shown.length && (
        <Status loading={!list} error={null} empty={q || filtered || show !== 'all' ? tr('Nada coincide', 'No matches') : tr('Esperando solicitudes', 'Waiting for requests')} />
      )}
      {choosing && <Choose app={app} accounts={accounts} wanted={wanted} countries={names(day?.countries)} onWanted={onWanted} onClose={() => setChoosing(false)} />}
      {open && <RequestSheet r={open} app={app} onWanted={onWanted} find={find} onClose={() => setOpen(null)} />}
    </>
  )
}

/** Los filtros se suman; tocar el que ya está lo quita. Lo de atrás cambia de una vez. */
function Choose({ app, accounts, wanted, countries, onWanted, onClose }: { app: string; accounts: boolean; wanted: Find; countries: { name: string }[]; onWanted: (f: Find) => void; onClose: () => void }) {
  const chip = (key: 'device' | 'system' | 'browser' | 'net' | 'method' | 'reply', value: string, icon: ReactNode, label = value) => (
    <Chip key={value} on={wanted[key] === value} onClick={() => onWanted({ ...wanted, [key]: wanted[key] === value ? '' : value })}>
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
            <TextMenu
              filled
              label={tr('País', 'Country')}
              icon={flagOf}
              value={wanted.cc ?? ''}
              options={choices(tr('Todos los países', 'All countries'), countries, wanted.cc ?? '', country)}
              onChange={(cc) => onWanted({ ...wanted, cc })}
            />
          </Part>
        )}
        <Part label={tr('Método', 'Method')}>
          <div className="flex flex-wrap gap-1.5">{METHODS.map((name) => chip('method', name, null))}</div>
        </Part>
        <Part label={tr('Respuesta', 'Response')}>
          <div className="flex flex-wrap gap-1.5">{REPLIES.map(([id, label]) => chip('reply', id, null, label))}</div>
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
function PickUser({ app, value, onPick }: { app: string; value: string; onPick: (id: string) => void }) {
  const [q, setQ] = useState('')
  const { value: v } = useLoad<{ accounts: AccountRow[] }>('accounts', { app, by: 'user', q }, false)
  const top = v?.accounts.slice(0, 8) ?? []
  const list = top.map((r) => ({ id: r.id, name: r.who.userName ?? r.id }))
  if (value && !list.some((u) => u.id === value)) list.unshift({ id: value, name: v?.accounts.find((r) => r.id === value)?.who.userName ?? value })
  return (
    <Part label={tr('Usuario', 'User')}>
      <Field type="search" className="w-full border-b border-fill/[.14] !text-[14px]" placeholder={tr('Buscar nombre, ID o IP', 'Search name, ID or IP')} value={q} onChange={(e) => setQ(e.target.value)} />
      <div className="flex flex-wrap gap-1.5 pt-2.5">
        {list.map((u) => (
          <Chip key={u.id} on={u.id === value} onClick={() => onPick(u.id === value ? '' : u.id)}>
            {u.name}
          </Chip>
        ))}
        {v && !list.length && <span className="text-[13px] text-ink-4">{q ? tr('Nada coincide', 'No matches') : tr('Aún no hay', 'None yet')}</span>}
      </div>
    </Part>
  )
}

const Item = memo(function Item(p: {
  r: Live
  fresh: boolean
  onOpen: (r: Live) => void
}) {
  const { r } = p
  const tag = TAGS[r.tag]
  const status = r.status ?? null
  const bad = isBad(r)
  const marked = r.tag === 'origin' && !!r.ip && r.nets.length > 0
  return (
    <div className={`border-b border-fill/[.06] ${p.fresh ? 'animate-fresh' : ''} ${bad ? 'bg-bad/[.06]' : ''}`}>
      <button
        type="button"
        onClick={() => p.onOpen(r)}
        className="grid w-full grid-cols-[64px_minmax(0,1fr)_auto] items-center gap-x-4 px-2 py-2 text-left text-[13px] hover:bg-fill/[.03] focus-visible:outline-offset-[-2px] sm:grid-cols-[64px_minmax(0,1fr)_40px_60px_210px_116px] md:grid-cols-[64px_minmax(0,1fr)_40px_60px_56px_210px_116px]"
      >
        <span className="text-ink-4">{new Date(r.at).toLocaleTimeString(LOCALE, { hour12: false })}</span>
        <span className="truncate" title={r.url}>
          <RouteName route={`${r.method} ${r.url}`} />
        </span>
        <span
          className={`text-right max-sm:hidden ${(status ?? 0) >= 500 ? 'text-bad' : (status ?? 0) >= 400 ? 'text-warn' : 'text-ink-3'}`}
        >
          {status ?? '—'}
        </span>
        <span className="text-right text-ink-3 max-sm:hidden">{millis(r.ms)}</span>
        <span className="max-md:hidden">
          <AgentIcons agent={r.agent} />
        </span>
        <span className="flex min-w-0 items-center gap-1.5 text-ink-2 max-sm:hidden" title={r.place ? country(r.place.cc) : undefined}>
          {r.place && <Flag cc={r.place.cc} />}
          <span className="min-w-0 flex-1">
            {r.who && (
              <span className="flex items-center gap-1.5">
                <span className="truncate font-medium text-ink" title={whoName(r.who)}>{whoName(r.who)}</span>
                <RiskChip risk={r.who.risk} />
              </span>
            )}
            {r.ip ? <Ip ip={r.ip} nets={r.nets} agent={r.agent} /> : tr('IP oculta', 'Hidden IP')}
          </span>
        </span>
        {/* Tor o VPN ya lo dice el chip de la IP: aquí, qué pasó. En celular no está la IP */}
        {marked && <Tagged tone={r.stopped ? tag : TAGS.clean} bad={bad} className="max-sm:hidden">{r.stopped ? tr('Rechazada', 'Rejected') : TAGS.clean.label}</Tagged>}
        <Tagged tone={tag} bad={bad} className={marked ? 'sm:hidden' : ''}>{tagName(r)}</Tagged>
      </button>
    </div>
  )
})

const Tagged = (p: { tone: { tone: string; dot: string }; bad: boolean; className: string; children: string }) => (
  <span className={`flex min-w-0 items-center gap-1.5 ${p.tone.tone} ${p.bad ? 'font-semibold' : ''} ${p.className}`}>
    <i aria-hidden className={`h-1.5 w-1.5 shrink-0 rounded-full ${p.tone.dot}`} />
    <span className="truncate">{p.children}</span>
  </span>
)

/** Todo lo que se sabe de una solicitud; también se abre desde el mapa. */
export function RequestSheet(p: { r: Live; app: string; onWanted: (f: Find) => void; find: (s: Partial<Search>) => void; onClose: () => void }) {
  const { r } = p
  const tag = TAGS[r.tag]
  const [open, setAccount] = useState(false)
  const account = r.who ? accountOf(r.who) : null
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
        <Prop label="IP">{r.ip ? <Ip ip={r.ip} nets={r.nets} /> : tr('No se guarda en este proyecto', 'Not kept on this project')}</Prop>
        <FromProps o={r} />
        <WhoProps who={r.who} />
        {r.ip && <AgentProps agent={r.agent} />}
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
          {account && (
            <TextButton tone="accent" onClick={() => setAccount(true)}>
              {tr('Ver o bloquear la cuenta', 'See or block the account')}
            </TextButton>
          )}
          <TextButton onClick={() => p.find({ q: r.ip })}>
            {tr('Sus ataques', 'Its attacks')}
          </TextButton>
          <TextButton
            onClick={() => void act('trust', { app: p.app, ip: r.ip, note: tr('Desde Stream', 'From Stream') }, tr(`${r.ip} es de confianza`, `${r.ip} is trusted`))}
          >
            {tr('Es de confianza', 'Trust it')}
          </TextButton>
          <TextButton
            tone="bad"
            onClick={() =>
              void act('block', { app: p.app, ip: r.ip, note: tr('Desde Stream', 'From Stream'), minutes: 10_080 }, tr(`${r.ip} bloqueada 7 días`, `${r.ip} blocked for 7 days`))
            }
          >
            {tr('Bloquear 7 días', 'Block 7 days')}
          </TextButton>
        </div>
      )}
      {open && account && (
        <AccountSheet app={p.app} account={account} onStream={(f) => (p.onWanted(f), p.onClose())} onClose={() => setAccount(false)} />
      )}
    </Sheet>
  )
}
