import { useState, type MouseEvent } from 'react'
import { WHOLE, written } from '../access'
import { canEdit, type AccountRow, type AccountTrust, type By, type Find, type Group, type Route, type Search, type Trusted } from '../api'
import { download } from '../csv'
import { fullDate, plural, remaining, since } from '../format'
import { AccountSheet, type AccountId } from './AccountSheet'
import { act, Beside, Box, copy, Download, Field, Locked, MainButton, type MenuItem, menuPoint, Mono, NameInput, PageTitle, Part, PointMenu, Prop, Segmented, Sheet, Status, Summary, TextButton, TextMenu, useLoad, useSolo } from '../kit'
import { askBlock, Decide, DecideAccount } from '../decide'
import { useDecided } from '../held'
import { isGroup, pathOf } from '../routeTree'
import { tr } from '../lang'
import { IpScore } from '../reputation'
import { Where } from './Routes'

type Loose = Trusted['trusted'][number]

const LONG = [
  ['always', tr('Hasta que la quites', 'Until you remove it')],
  ['1440', tr('1 día', '1 day')],
  ['10080', tr('7 días', '7 days')],
  ['43200', tr('30 días', '30 days')],
  ['129600', tr('90 días', '90 days')],
] as const
const IDLE = 30 * 86_400_000
/** Solo lo que pide atención: que se vence, o que hace mucho no entra. */
const stateOf = (t: Loose): { text: string; old?: boolean } | undefined =>
  t.used && Date.now() - t.used > IDLE
    ? { text: tr(`Sin entrar hace ${since(t.used)}`, `Not seen for ${since(t.used)}`), old: true }
    : t.until
      ? { text: remaining(t.until) }
      : undefined

/** Quién entra sin que lo revisen, o a qué rutas: una sola lista, sean grupos o IP sueltas. */
export function TrustedIps({ app, accounts, onRoute, find, onStream }: { app: string; find: (s: Partial<Search>) => void; onStream: (f: Find) => void; /** La app dice de quién es cada sesión */ accounts: boolean; /** Abre los ajustes de una ruta */ onRoute: (route: string) => void }) {
  const { value: seen30 } = useLoad<{ routes: Route[] }>('routes', { app }, false)
  const routes = seen30?.routes ?? null
  const { value, error, reload } = useLoad<Trusted>('trusted', { app })
  useDecided(reload)
  const solo = useSolo()
  const [menu, setMenu] = useState<{ x: number; y: number; label: string; items: MenuItem[] } | null>(null)
  const [editing, setEditing] = useState<Group | 'new' | 'me' | null>(null)
  const [open, setOpen] = useState<Loose | null>(null)
  const [adding, setAdding] = useState(false)
  const [seeing, setSeeing] = useState<AccountId | null>(null)
  const server = value?.fixed.filter((a) => !/^(127|::)/.test(a)) ?? []
  const known = !value || value.trusted.some((t) => t.ip === value.you) || value.groups.some((g) => g.members.some((m) => m.ip === value.you))
  const empty = value && !value.groups.length && !value.trusted.length && !value.accounts.length

  const where = (all: boolean) => (solo ? [] : [all ? tr('Todos los proyectos', 'All projects') : tr('Este proyecto', 'This project')])

  const remove = async (ip: string) => {
    if (!(await act('distrust', { app, ip }, tr(`${ip} se revisa de nuevo`, `${ip} is checked again`)))) return
    setOpen(null)
    return true
  }
  const setLong = async (t: Loose, minutes: number | null) => {
    if (!(await act('trust', { app, ip: t.ip, note: t.note, all: t.all, minutes }, tr('Guardado', 'Saved')))) return
    setOpen({ ...t, until: minutes && Date.now() + minutes * 60_000 })
  }
  /** Lo de confianza no se puede bloquear: primero deja de serlo. */
  const turnOver = async (ip: string) => {
    if (await remove(ip)) await act('block', { app, ip, note: tr('Era de confianza', 'It used to be trusted'), minutes: 10_080 }, tr(`${ip} bloqueada 7 días`, `${ip} blocked for 7 days`))
  }
  const point = (label: string, items: MenuItem[]) => (e: MouseEvent<HTMLElement>) => setMenu({ ...menuPoint(e as never), label, items })
  /** Ver lo suyo: solo de una IP, no de un rango. */
  const seeing1 = (ip: string): MenuItem[] =>
    ip.includes('/')
      ? []
      : [
          { label: tr('Ver sus solicitudes', 'See its requests'), onPick: () => onStream({ ip }) },
          { label: tr('Ver sus ataques', 'See its attacks'), onPick: () => find({ q: ip }) },
        ]
  const ofIp = (t: Loose): MenuItem[] => [
    { label: tr('Ver detalle', 'See details'), onPick: () => setOpen(t) },
    ...seeing1(t.ip),
    'line',
    { label: tr('Copiar IP', 'Copy IP'), onPick: () => copy(t.ip) },
    ...(canEdit()
      ? ([
          'line',
          { label: tr('Quitar la confianza', 'Stop trusting it'), onPick: () => void remove(t.ip) },
          { label: tr('Quitarla y bloquear 7 días', 'Stop trusting and block for 7 days'), tone: 'bad', onPick: () => void turnOver(t.ip) },
        ] as MenuItem[])
      : []),
  ]
  const ofGroup = (g: Group): MenuItem[] => {
    const [one, ...rest] = g.members
    const mine = routes ? routesOf(routes, g.id) : []
    return [
      { label: canEdit() ? tr('Editar grupo', 'Edit group') : tr('Ver grupo', 'See group'), onPick: () => setEditing(g) },
      ...(one && !rest.length ? seeing1(one.ip) : []),
      ...(!g.full && mine.length === 1 ? [{ label: tr('Ajustes de su ruta', 'Settings of its route'), onPick: () => onRoute(mine[0]!.route) }] : []),
      ...(one ? (['line', { label: rest.length ? tr(`Copiar sus ${g.members.length} IP`, `Copy its ${g.members.length} IPs`) : tr('Copiar IP', 'Copy IP'), onPick: () => copy(g.members.map((m) => m.ip).join('\n')) }] as MenuItem[]) : []),
      ...(canEdit() ? (['line', { label: tr('Eliminar grupo', 'Delete group'), tone: 'bad', onPick: () => void removeGroup(app, g, mine.length || g.routes) }] as MenuItem[]) : []),
    ]
  }
  const ofAccount = (a: AccountTrust): MenuItem[] => {
    const name = a.name ?? a.id
    return [
      { label: tr('Ver detalle', 'See details'), onPick: () => setSeeing({ by: a.by, id: a.id, name: a.name }) },
      { label: tr('Ver sus solicitudes', 'See its requests'), onPick: () => onStream(a.by === 'user' ? { user: a.id } : { customer: a.id }) },
      'line',
      { label: tr('Copiar ID', 'Copy ID'), onPick: () => copy(a.id) },
      ...(canEdit()
        ? ([
            'line',
            { label: tr('Quitar la confianza', 'Stop trusting it'), onPick: () => void act('distrust-account', { app, by: a.by, id: a.id, name: a.name }, tr(`${name} se revisa de nuevo`, `${name} is checked again`)) },
            { label: a.by === 'user' ? tr('Bloquear usuario…', 'Block user…') : tr('Bloquear cliente…', 'Block customer…'), tone: 'bad', onPick: () => askBlock({ by: a.by, id: a.id, name: a.name }) },
          ] as MenuItem[])
        : []),
    ]
  }
  return (
    <>
      <PageTitle
        right={
          <span className="flex items-center">
            <Download
              disabled={!value || !!empty}
              onClick={() =>
                download(
                  tr(`confianza-${app}`, `trust-${app}`),
                  [tr('IP o cuenta', 'IP or account'), tr('Nota', 'Note'), tr('Grupo', 'Group'), tr('Entra a', 'Access to'), ...(solo ? [] : [tr('Sirve en', 'Valid on')])],
                  [
                    ...value!.groups.flatMap((g) => g.members.map((m) => [m.ip, m.note, g.name, g.full ? tr('Todo, sin revisión', 'Everything, unchecked') : routes ? routesOf(routes, g.id).map((r) => written(r.route)).join(' ') : tr('Rutas que lo piden', 'Routes that ask for it'), ...where(g.all)])),
                    ...value!.trusted.map((t) => [t.ip, t.note, '', tr('Todo, sin revisión', 'Everything, unchecked'), ...where(t.all)]),
                    ...value!.accounts.map((a) => [a.id, a.name, byName(a.by), tr('Sin revisión', 'Unchecked'), ...where(false)]),
                  ],
                )
              }
            />
            {accounts && (
              <TextButton edits tone="accent" onClick={() => setAdding(true)}>
                {tr('Agregar cliente', 'Add customer')}
              </TextButton>
            )}
            <TextButton edits tone="accent" onClick={() => setEditing('new')}>
              {accounts ? tr('Agregar IP', 'Add IP') : tr('Agregar', 'Add')}
            </TextButton>
          </span>
        }
      >
        {tr('Confianza', 'Trust')}
      </PageTitle>
      <Summary>{tr('Quién entra sin revisión, o a las rutas que le abras', 'Who gets in unchecked, or into the routes you open for them')}</Summary>

      {value && (
        <div className="mt-8 border-t border-fill/[.09] day:mt-6 day:border-0">
          {value.groups.map((g) => (
            <Who
              key={g.id}
              name={g.name}
              ips={g.members.map((m) => m.ip)}
              full={g.full}
              solo={solo}
              routes={g.routes}
              where={routes ? routesOf(routes, g.id).map((r) => (r.route === WHOLE ? tr('Todo el proyecto', 'The whole project') : written(r.route))) : []}
              all={g.all}
              onOpen={() => setEditing(g)}
              onMenu={point(g.name, ofGroup(g))}
            />
          ))}
          {value.trusted.map((t) => (
            <Who key={t.ip} lone={t.ip} name={t.note || t.ip} ips={[t.ip]} full state={stateOf(t)} solo={solo} routes={0} all={t.all} onOpen={() => setOpen(t)} onMenu={point(t.note || t.ip, ofIp(t))} />
          ))}
          {value.accounts.map((a) => (
            <TrustedAccount key={`${a.by} ${a.id}`} account={a} solo={solo} onOpen={() => setSeeing({ by: a.by, id: a.id, name: a.name })} onMenu={point(a.name ?? a.id, ofAccount(a))} />
          ))}
          {empty && <p className="py-3.5 text-[14px] text-ink-3 day:rounded-[18px] day:bg-card day:px-5 day:py-5">{tr('Nadie todavía. Agrega tu oficina, un proveedor o tu propia IP.', 'No one yet. Add your office, a supplier or your own IP.')}</p>}
        </div>
      )}
      {value && (
        <p className="mt-4 flex flex-wrap items-center gap-x-1 text-[13px] text-ink-3">
          {!known && (
            <>
              {tr('Tu IP es ', 'Your IP is ')}<Mono>{value.you}</Mono>
              <TextButton edits tone="accent" onClick={() => setEditing('me')}>
                {tr('Agregarla', 'Add it')}
              </TextButton>
            </>
          )}
          {known && server.length > 0 && tr(`El propio servidor (${server.join(', ')}) siempre entra.`, `The server itself (${server.join(', ')}) always gets in.`)}
        </p>
      )}
      {!value && <Status loading error={error} empty={null} />}

      {open && (
        <Sheet title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">{open.note || open.ip}</h2>} onClose={() => setOpen(null)}>
          <dl className="border-t border-fill/[.09]">
            <Prop label="IP">
              <Beside action={<Decide ip={open.ip} />}><Mono>{open.ip}</Mono> <IpScore ip={open.ip} className="pl-1" /></Beside>
            </Prop>
            <Prop label={tr('Entra a', 'Access to')}>{tr('Todo, sin revisión', 'Everything, unchecked')}</Prop>
            {!solo && <Prop label={tr('Sirve en', 'Valid on')}>{open.all ? tr('Todos los proyectos', 'All projects') : tr('Este proyecto', 'This project')}</Prop>}
            <Prop label={tr('Desde', 'Since')}>{fullDate(open.at)}</Prop>
            {value?.expires && (
              <Prop label={tr('Hasta', 'Until')}>
                {canEdit() ? (
                  <span className="-my-1.5 -ml-2 inline-flex align-middle">
                    <TextMenu label={tr('Hasta', 'Until')} options={open.until ? [['', remaining(open.until)], ...LONG] : LONG} value={open.until ? '' : 'always'} onChange={(v) => v && void setLong(open, v === 'always' ? null : Number(v))} />
                  </span>
                ) : open.until ? remaining(open.until) : LONG[0][1]}
              </Prop>
            )}
            {stateOf(open)?.old && <Prop label={tr('Uso', 'Use')}>{stateOf(open)!.text}</Prop>}
          </dl>
          <div className="-ml-2.5 mt-4">
            <TextButton edits tone="bad" onClick={() => void remove(open.ip)}>
              {tr('Quitar la confianza', 'Stop trusting it')}
            </TextButton>
          </div>
        </Sheet>
      )}
      {menu && <PointMenu at={menu} label={menu.label} items={menu.items} onClose={() => setMenu(null)} />}
      {adding && <AddAccount app={app} trusted={value?.accounts ?? []} onDone={() => void reload()} onClose={() => setAdding(false)} />}
      {seeing && <AccountSheet app={app} account={seeing} onChange={() => void reload()} onClose={() => setSeeing(null)} />}
      {editing && (
        <GroupSheet
          app={app}
          group={typeof editing === 'string' ? null : editing}
          start={editing === 'me' ? value?.you : undefined}
          you={value?.you}
          routes={routes}
          onRoute={onRoute}
          onDone={() => void reload()}
          onClose={() => setEditing(null)}
        />
      )}
    </>
  )
}

const byName = (by: By) => (by === 'user' ? tr('Usuario', 'User') : tr('Cliente', 'Customer'))

const TrustedAccount = ({ account: a, solo, onOpen, onMenu }: { account: AccountTrust; solo: boolean; onOpen: () => void; onMenu: OnMenu }) => (
  <div onContextMenu={onMenu} className="flex items-center gap-3 border-b border-fill/[.07] transition-colors hover:bg-fill/[.025] day:-mx-3 day:rounded-[14px] day:border-0 day:px-3 day:hover:bg-card">
  <button type="button" onClick={onOpen} className="flex min-w-0 flex-1 items-center gap-4 py-3.5 text-left">
    <span aria-hidden className="grid h-9 w-9 shrink-0 place-items-center rounded-full soft bg-accent/12 text-[15px] font-semibold uppercase text-accent day:text-ink-2">{(a.name ?? a.id)[0]}</span>
    <span className="min-w-0 flex-1">
      <span className="block truncate text-[15px] font-medium leading-6 tracking-[-0.01em]">{a.name ?? a.id}</span>
      <span className="block truncate text-[13px] leading-5 text-ink-3">
        {byName(a.by)} <Mono>{a.id}</Mono>
      </span>
    </span>
    <span className="shrink-0 text-right text-[13px] leading-5">
      <span className="block text-good">{tr('Sin revisión', 'Unchecked')}</span>
      {!solo && <span className="block text-ink-3">{tr('Este proyecto', 'This project')}</span>}
    </span>
  </button>
  <DecideAccount see={false} account={{ by: a.by, id: a.id, name: a.name }} />
  </div>
)

/** Escoger un cliente o un usuario de los que han entrado, o escribir su ID. */
function AddAccount({ app, trusted, onDone, onClose }: { app: string; trusted: AccountTrust[]; onDone: () => void; onClose: () => void }) {
  const [by, setBy] = useState<By>('customer')
  const [q, setQ] = useState('')
  const { value } = useLoad<{ total: number; accounts: AccountRow[] }>('accounts', { app, by, q }, false)
  const list = (value?.accounts ?? []).filter((r) => !trusted.some((t) => t.by === by && t.id === r.id))
  const id = q.trim()
  const nameOf = (r: AccountRow) => (by === 'user' ? r.who.userName : r.who.customerName)
  const add = async (id: string, name: string | null) => {
    if (!(await act('trust-account', { app, by, id, name }, tr(`${name ?? id} ya no se revisa`, `${name ?? id} is no longer checked`)))) return
    onDone()
    onClose()
  }
  const row = 'flex w-full items-center gap-3 border-b border-fill/[.07] py-2.5 text-left text-[14px] transition-colors hover:bg-fill/[.03] day:-mx-3 day:w-[calc(100%+24px)] day:rounded-[14px] day:border-0 day:px-3 day:hover:bg-card'
  return (
    <Sheet title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">{tr('Agregar a confianza', 'Add to trust')}</h2>} onClose={onClose}>
      <div className="space-y-5">
        <p className="text-[13px] leading-5 text-ink-3">
          {tr('No se revisa ni se bloquea, use la IP que use. No abre las rutas que son solo de unos grupos. Si le roban la sesión, tampoco se revisa a quien la use.', 'Never checked or blocked, whatever IP it uses. It does not open routes reserved for groups. If its session is stolen, whoever uses it is not checked either.')}
        </p>
        <Segmented small label={tr('Qué es', 'What it is')} options={[['customer', tr('Cliente', 'Customer')], ['user', tr('Usuario', 'User')]]} value={by} onChange={setBy} />
        <Field autoFocus type="search" className="w-full border-b border-fill/[.14] day:rounded-full day:border-0 day:bg-card day:px-4" placeholder={tr('Buscar nombre o ID', 'Search name or ID')} value={q} onChange={(e) => setQ(e.target.value)} />
        <div>
          {list.map((r) => (
            <button key={r.id} type="button" onClick={() => void add(r.id, nameOf(r))} className={row}>
              <span className="min-w-0 flex-1">
                <span className="block truncate font-medium">{nameOf(r) ?? r.id}</span>
                <span className="block truncate text-[12.5px] text-ink-3">
                  <Mono>{r.id}</Mono>
                  {by === 'user' && r.who.customerName && ` · ${r.who.customerName}`}
                </span>
              </span>
              <span className="text-[13px] font-medium text-accent">{tr('Agregar', 'Add')}</span>
            </button>
          ))}
          {id && value && !list.some((r) => r.id === id) && (
            <button type="button" onClick={() => void add(id, null)} className={row}>
              <span className="min-w-0 flex-1 truncate">
                {tr('Usar el ID', 'Use the ID')} <Mono>{id}</Mono>
              </span>
              <span className="text-[13px] font-medium text-accent">{tr('Agregar', 'Add')}</span>
            </button>
          )}
          {value && !list.length && !id && <p className="py-3 text-[14px] text-ink-4">{tr('Aún no ha entrado nadie con sesión. Escribe su ID.', 'No one has come in with a session yet. Type the ID.')}</p>}
        </div>
      </div>
    </Sheet>
  )
}

type OnMenu = (e: MouseEvent<HTMLElement>) => void
const Who = (p: { /** Una IP suelta */ lone?: string; onMenu: OnMenu; name: string; ips: string[]; full: boolean; /** Lo que pide atención */ state?: { text: string; old?: boolean }; routes: number; /** A cuáles, por su nombre */ where?: string[]; all: boolean; solo: boolean; onOpen: () => void }) => (
  <div onContextMenu={p.onMenu} className="flex items-center gap-3 border-b border-fill/[.07] transition-colors hover:bg-fill/[.025] day:-mx-3 day:rounded-[14px] day:border-0 day:px-3 day:hover:bg-card">
  <button type="button" onClick={p.onOpen} className="flex min-w-0 flex-1 items-center gap-4 py-3.5 text-left">
    <span aria-hidden className="grid h-9 w-9 shrink-0 place-items-center rounded-full bg-fill/[.09] text-[15px] text-ink-2 font-semibold uppercase">
      {/^[\d:]/.test(p.name) ? '#' : p.name[0]}
    </span>
    <span className="min-w-0 flex-1">
      <span className="block truncate text-[15px] font-medium leading-6 tracking-[-0.01em]">{p.name}</span>
      <span className="block truncate text-[13px] leading-5 text-ink-3">
        {p.ips.slice(0, 3).map((ip) => (
          <span key={ip} className="pr-3">
            <Mono>{ip}</Mono> <IpScore ip={ip} />
          </span>
        ))}
        {!p.ips.length && tr('Sin IP', 'No IPs')}
        {p.ips.length > 3 && tr(` y ${p.ips.length - 3} más`, ` and ${p.ips.length - 3} more`)}
      </span>
      {!p.full && !!p.where?.length && (
        <span className="block truncate text-[13px] leading-5 text-ink-2" title={p.where.join('\n')}>
          {tr('Entra a ', 'Gets into ')}
          {p.where.slice(0, 3).join(' · ')}
          {p.where.length > 3 && tr(` y ${p.where.length - 3} más`, ` and ${p.where.length - 3} more`)}
        </span>
      )}
    </span>
    <span className="shrink-0 text-right text-[13px] leading-5">
      <span className={`block ${p.full ? 'text-good' : p.routes ? 'text-ink' : 'text-ink-3'}`}>
        {p.full ? tr('Entra a todo', 'Full access') : p.routes ? plural(p.routes, tr('ruta', 'route'), tr('rutas', 'routes')) : tr('Sin rutas', 'No routes')}
      </span>
      {p.state && <span className={`block ${p.state.old ? 'text-warn' : 'text-ink-3'}`}>{p.state.text}</span>}
      {!p.solo && <span className="block text-ink-3">{p.all ? tr('Todos los proyectos', 'All projects') : tr('Este proyecto', 'This project')}</span>}
    </span>
  </button>
  {/* un grupo se cambia entero, en su hoja */}
  {p.lone && <Decide ip={p.lone} />}
  </div>
)

type Member = { ip: string; note: string }
/** `190.1.2.3 Oficina` por línea, como se pega de otra parte. */
const toMembers = (text: string): Member[] =>
  text
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => ({ ip: l.split(/[\s,;]+/)[0] ?? '', note: l.replace(/^\S+\s*/, '') }))
const BLANK: Member = { ip: '', note: '' }

/** Las rutas que son solo de unos grupos y donde entra este. */
const routesOf = (routes: Route[], group: string) =>
  routes.filter((r) => r.settings?.access === 'trusted' && r.settings.groups.includes(group)).sort((a, b) => pathOf(a.route).localeCompare(pathOf(b.route)))

/** A qué entra un grupo que no es de confianza total. */
function Access({ routes, group, onRoute }: { routes: Route[]; group: string; onRoute?: (route: string) => void }) {
  const mine = routesOf(routes, group)
  const whole = mine.some((r) => r.route === WHOLE)
  const closed = routes.find((r) => r.route === WHOLE)?.settings?.access === 'trusted'
  const count = (fits: (r: Route) => boolean | undefined) => routes.filter((r) => r.route !== WHOLE && r.settings && fits(r)).length
  const others = count((r) => r.settings!.access === 'trusted' && !r.settings!.groups.includes(group))
  const open = count((r) => r.settings!.access === 'open')
  const except = others ? tr(`, menos ${plural(others, 'que es solo de otros grupos', 'que son solo de otros grupos')}`, `, except ${plural(others, 'reserved for other groups', 'reserved for other groups')}`) : ''
  return (
    <Box
      hint={
        whole
          ? tr(`Entra a todo el proyecto${except}. Se le sigue revisando.`, `Gets into the whole project${except}. Still checked.`)
          : closed
            ? open
              ? tr(`Además, ${plural(open, 'ruta abierta', 'rutas abiertas')} a todo internet. A lo demás no entra.`, `Also ${plural(open, 'route', 'routes')} open to the whole internet. Nothing else.`)
              : tr('A lo demás no entra.', 'Nothing else.')
            : tr(`Además, lo que está abierto para todos${except}. Se le sigue revisando.`, `Also whatever is open to everyone${except}. Still checked.`)
      }
    >
      {mine.map((r) => {
        const text = (
          <>
            <span className="min-w-0 flex-1 text-[13.5px]">
              {r.route === WHOLE ? tr('Todo el proyecto', 'The whole project') : <Where route={r.route} />}
              {isGroup(r.route) && r.route !== WHOLE && <span className="block text-[12.5px] text-ink-3">{tr('Con todo lo de adentro', 'With everything inside')}</span>}
            </span>
            {r.settings!.off && <span className="text-[12.5px] text-bad">{tr('Apagada', 'Off')}</span>}
          </>
        )
        const look = 'flex min-h-11 w-full items-center gap-3 px-4 py-2 text-left'
        return onRoute ? (
          <button key={r.route} type="button" onClick={() => onRoute(r.route)} className={`${look} transition-colors hover:bg-fill/[.05]`}>
            {text}
            <span aria-hidden className="text-ink-4">›</span>
          </button>
        ) : (
          <div key={r.route} className={look}>{text}</div>
        )
      })}
      {!mine.length && <p className="px-4 py-3 text-[13.5px] leading-5 text-ink-3">{tr('Todavía a ninguna en especial. En Rutas, abre una y elige este grupo en «Quién entra».', 'None in particular yet. In Routes, open one and pick this group under “Who gets in”.')}</p>}
    </Box>
  )
}

/** Si le abre rutas a alguien, pregunta antes. */
async function removeGroup(app: string, g: Group, used: number) {
  if (used && !confirm(tr(`¿Eliminar ${g.name}? Su gente deja de entrar a ${plural(used, 'ruta', 'rutas')}.`, `Delete ${g.name}? Its people lose access to ${plural(used, 'route', 'routes')}.`))) return false
  return act('remove-group', { app, id: g.id }, tr(`${g.name} eliminado`, `${g.name} deleted`))
}

/** Crear o cambiar un grupo. También se abre encima de los ajustes de una ruta. */
export function GroupSheet(p: {
  app: string
  group: Group | null
  you?: string
  /** IP con la que empieza uno nuevo */
  start?: string
  /** Las del proyecto, para decir a cuáles entra */
  routes?: Route[] | null
  onRoute?: (route: string) => void
  onDone: () => void
  onClose: () => void
}) {
  const { group } = p
  const solo = useSolo()
  const [name, setName] = useState(group?.name ?? '')
  // siempre queda un renglón vacío para escribir el siguiente
  const [members, setMembers] = useState<Member[]>([...(group?.members ?? (p.start ? [{ ip: p.start, note: tr('Yo', 'Me') }] : [])), BLANK])
  const [full, setFull] = useState(group?.full ?? !!p.start)
  const [all, setAll] = useState(group?.all ?? false)
  const [busy, setBusy] = useState(false)
  const filled = members.map((m) => ({ ip: m.ip.trim(), note: m.note.trim() })).filter((m) => m.ip)
  const mine = p.you && canEdit() && !filled.some((m) => m.ip === p.you) ? p.you : null
  const used = group && p.routes ? routesOf(p.routes, group.id).length : (group?.routes ?? 0)

  const put = (list: Member[]) => setMembers([...list.filter((m) => m.ip || m.note), BLANK])
  const change = (i: number, m: Partial<Member>) => {
    const list = members.map((x, at) => (at === i ? { ...x, ...m } : x))
    setMembers(i === list.length - 1 ? [...list, BLANK] : list)
  }
  const [before] = useState(() => JSON.stringify([group?.name ?? '', members, full, all]))
  const leave = (route: string) => {
    if (JSON.stringify([name, members, full, all]) !== before && !confirm(tr('Hay cambios sin guardar. ¿Salir sin guardarlos?', 'There are unsaved changes. Leave without saving?'))) return
    p.onRoute?.(route)
  }
  const finish = (ok: boolean) => {
    if (!ok) return
    p.onDone()
    p.onClose()
  }
  const save = async () => {
    if (busy || !name.trim() || !canEdit()) return
    setBusy(true)
    finish(await act('set-group', { app: p.app, id: group?.id, name: name.trim(), full, all, members: filled }, tr('Grupo guardado', 'Group saved')))
    setBusy(false)
  }
  const remove = async () => {
    finish(await removeGroup(p.app, group!, used))
  }
  const input = 'h-11 min-w-0 bg-transparent outline-none placeholder:text-ink-4'
  return (
    <Sheet
      title={<NameInput autoFocus={!group} label={tr('Nombre del grupo', 'Group name')} value={name} onChange={setName} />}
      onClose={p.onClose}
      footer={
        canEdit() && (
          <>
            <MainButton disabled={busy || !name.trim()} onClick={() => void save()}>
              {tr('Guardar', 'Save')}
            </MainButton>
            {!name.trim() && <span className="pl-1 text-[12.5px] text-ink-3">{tr('Ponle un nombre', 'Give it a name')}</span>}
            <span className="flex-1" />
            {group && (
              <TextButton edits tone="bad" onClick={() => void remove()}>
                {tr('Eliminar', 'Delete')}
              </TextButton>
            )}
          </>
        )
      }
    >
      <form onSubmit={(e) => (e.preventDefault(), void save())} className="space-y-7 pt-1">
        <Box title={tr('IP o rangos, y de quién son', 'IPs or ranges, and whose they are')}>
          {members.map((m, i) => (
            <div key={i} className="flex items-center gap-3 pl-4 pr-1.5 focus-within:bg-fill/[.03]">
              <input
                readOnly={!canEdit()}
                spellCheck={false}
                autoCapitalize="none"
                autoComplete="off"
                aria-label={tr('IP o rango', 'IP or range')}
                placeholder={i ? tr('Otra IP', 'Another IP') : '190.1.2.3'}
                title={m.ip || undefined}
                value={m.ip}
                onChange={(e) => change(i, { ip: e.target.value })}
                onPaste={(e) => {
                  // una lista, o una IP con su nombre: cada cosa en su lugar
                  const list = toMembers(e.clipboardData.getData('text'))
                  if (list.length < 2 && !list[0]?.note) return
                  e.preventDefault()
                  put([...members.slice(0, i), ...list, ...members.slice(i + 1)])
                }}
                className={`${input} w-[150px] shrink-0 font-mono text-[13px]`}
              />
              <input
                readOnly={!canEdit()}
                aria-label={tr('De quién es', 'Whose it is')}
                placeholder={m.ip ? tr('De quién es', 'Whose it is') : ''}
                value={m.note}
                onChange={(e) => change(i, { note: e.target.value })}
                className={`${input} flex-1 text-[14px] text-ink-2`}
              />
              {canEdit() && (m.ip || m.note) && (
                <button type="button" aria-label={tr(`Quitar ${m.ip}`, `Remove ${m.ip}`)} onClick={() => put(members.filter((_, at) => at !== i))} className="grid h-8 w-8 shrink-0 place-items-center rounded-full text-ink-4 transition-colors hover:bg-fill/[.08] hover:text-ink">
                  <svg viewBox="0 0 12 12" aria-hidden className="h-2.5 w-2.5 stroke-current stroke-[1.8]" strokeLinecap="round">
                    <path d="m2 2 8 8M10 2l-8 8" />
                  </svg>
                </button>
              )}
            </div>
          ))}
          {mine && (
            <button type="button" onClick={() => put([...members, { ip: mine, note: tr('Yo', 'Me') }])} className="flex h-11 w-full items-center gap-2 px-4 text-left text-[13.5px] font-medium text-accent transition-colors hover:bg-fill/[.05]">
              {tr('Agregar la mía', 'Add mine')} <span className="truncate font-mono text-[12.5px] font-normal text-ink-3">{mine}</span>
            </button>
          )}
        </Box>
        <Locked>
          <div className="space-y-3">
            <h3 className="text-[13px] text-ink-3">{tr('A qué entra', 'What it can access')}</h3>
            <Segmented
              small
              label={tr('A qué entra', 'What it can access')}
              options={[
                ['some', tr('Rutas que elija', 'Routes I choose')],
                ['full', tr('Todo, sin revisión', 'Everything, unchecked')],
              ]}
              value={full ? 'full' : 'some'}
              onChange={(v) => setFull(v === 'full')}
            />
            {full && <p className="px-1 text-[12.5px] leading-[18px] text-ink-3">{tr('Nunca se revisa ni se bloquea. Úsalo solo con quien controles.', 'Never checked or blocked. Use it only for people you control.')}</p>}
            {!full && !group && <p className="px-1 text-[12.5px] leading-[18px] text-ink-3">{tr('Las eliges en Rutas, en «Quién entra». Se le sigue revisando.', 'You choose them in Routes, under “Who gets in”. Still checked.')}</p>}
          </div>
        </Locked>
        {!full && group && p.routes && (
          <div className="!mt-3">
            <Access routes={p.routes} group={group.id} onRoute={p.onRoute && leave} />
          </div>
        )}
        {!solo && (
          <Locked>
            <Part label={tr('Dónde sirve', 'Where it is valid')}>
              <Segmented
                small
                label={tr('Dónde sirve', 'Where it is valid')}
                options={[
                  ['one', tr('Este proyecto', 'This project')],
                  ['all', tr('Todos los proyectos', 'All projects')],
                ]}
                value={all ? 'all' : 'one'}
                onChange={(v) => setAll(v === 'all')}
              />
            </Part>
          </Locked>
        )}
        {/* Enter en cualquier campo guarda */}
        <button type="submit" hidden />
      </form>
    </Sheet>
  )
}
