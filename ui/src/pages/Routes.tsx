import { arrange, HeadCell, useView, ViewChips, type Head } from '../columns'
import { useEffect, useMemo, useState, type FormEvent, type MouseEvent, type ReactNode } from 'react'
import { canEdit, many } from '../api'
import type { Access, Find, Group, Mode, Project, Route, RouteSettings, Search, Trusted } from '../api'
import { download, isoDate } from '../csv'
import { ago, floodLimit, KINDS, kindName, millis, number, plural } from '../format'
import { act, Chip, copy, Download, Field, Heading, Locked, type MenuItem, menuPoint, Mono, NumberField, PageTitle, Part, PointMenu, Segmented, Sheet, Status, Summary, TextButton, TextMenu, useLoad } from '../kit'
import { GroupSheet } from './TrustedIps'
import { FormatIcon, formatName } from '../FormatIcon'
import { findFolder, fixedPart, formatIn, formatOf, isGroup, methodOf, pathOf, routesIn, tree, type Folder } from '../routeTree'
import { tr } from '../lang'
import { WHOLE } from '../access'
import { AccessSheet } from './AccessSheet'

export const NORMAL: RouteSettings = { limit: null, access: 'all', off: false, groups: [], mode: null, body: null, skip: [], single: false }
const ACCESS = [
  ['all', tr('Todos', 'Everyone')],
  ['trusted', tr('Solo grupos', 'Groups only')],
] as const satisfies readonly (readonly [Access, string])[]
const OPEN = ['open', tr('Todo internet', 'Everyone')] as const
const MODES = [
  ['', 'Normal'],
  ['block', tr('Bloquear', 'Block')],
  ['deny', tr('Rechazar', 'Reject')],
  ['monitor', tr('Registrar', 'Log')],
  ['off', tr('Ignorar', 'Ignore')],
] as const satisfies readonly (readonly [Mode | '', string])[]
/** Lo que se puede dejar de revisar en una ruta */
const SKIPPABLE = Object.keys(KINDS).filter((k) => k !== 'manual')
const SHOWN = 100

/** Lo especial de una ruta en una línea. */
const special = (s: RouteSettings, groups: Group[]) =>
  [
    s.off && tr('Apagada', 'Off'),
    s.access === 'open' && tr('Abierta a todo internet', 'Open to the whole internet'),
    s.access === 'trusted' && tr(`Solo entra ${groups.filter((g) => s.groups.includes(g.id)).map((g) => g.name).join(', ') || 'confianza total'}`, `Only ${groups.filter((g) => s.groups.includes(g.id)).map((g) => g.name).join(', ') || 'fully trusted'}`),
    s.single && (s.parallel ? tr('Una a la vez, menos integraciones', 'One at a time, except integrations') : tr('Una a la vez', 'One at a time')),
    s.limit && tr(`${number(s.limit)} por minuto`, `${number(s.limit)} per minute`),
    s.max_mb && tr(`Hasta ${number(s.max_mb)} MB`, `Up to ${number(s.max_mb)} MB`),
    s.mode && tr(`Dirección: ${MODES.find(([m]) => m === s.mode)?.[1].toLowerCase()}`, `URL: ${MODES.find(([m]) => m === s.mode)?.[1].toLowerCase()}`),
    s.body && tr(`Datos: ${MODES.find(([m]) => m === s.body)?.[1].toLowerCase()}`, `Data: ${MODES.find(([m]) => m === s.body)?.[1].toLowerCase()}`),
    s.skip.length > 0 && tr(`No revisa ${s.skip.map(kindName).join(', ')}`, `Skips ${s.skip.map(kindName).join(', ')}`),
  ]
    .filter(Boolean)
    .join(' · ')

const unused = (route: string): Route => ({ route, count: 0, errors: 0, ms: null, last: null, settings: null })

/** Carpetas a la izquierda, sus rutas a la derecha y los ajustes en un panel aparte: cada cosa en su sitio. */
export function Routes({ project, first, onFirst, find, onStream }: {
  project: Project
  /** La que se pidió ver desde otra pestaña */
  first: string | null
  onFirst: () => void
  find: (s: Partial<Search>) => void
  onStream: (f: Find) => void
}) {
  const { value, error, reload } = useLoad<{ routes: Route[] }>('routes', { app: project.id })
  const trust = useLoad<Trusted>('trusted', { app: project.id })
  const people = trust.value?.groups ?? []
  const [view, setView] = useState<'all' | 'special'>('all')
  const [path, setPath] = useState('')
  const [q, setQ] = useState('')
  const [editing, setEditing] = useState<string | null>(first)
  const [menu, setMenu] = useState<{ route: string; x: number; y: number } | null>(null)
  const [adding, setAdding] = useState(false)
  const [choosing, setChoosing] = useState(false)

  // al volver a esta pestaña no se abre otra vez
  useEffect(onFirst, [])

  const all = value?.routes ?? []
  const root = useMemo(() => tree(value?.routes ?? []), [value])
  const folder = findFolder(root, path) ?? root
  const marked = all.filter((r) => r.settings)
  const whole = all.find((r) => r.route === WHOLE)?.settings
  const opened = marked.filter((r) => r.settings!.access === 'open').length
  const word = q.trim().toLowerCase()
  const has = (r: Route) => r.route.toLowerCase().includes(word)

  const save = async (route: string, settings: RouteSettings) => {
    const normal = JSON.stringify(settings) === JSON.stringify(NORMAL)
    await act('set-route', { app: project.id, route, settings: normal ? null : settings }, normal ? tr('Sin ajustes', 'No settings') : tr('Guardado', 'Saved'))
    await reload()
  }
  const onMenu: OnMenu = (route, e) => setMenu({ route, ...menuPoint(e) })
  const menuOf = (route: string): MenuItem[] => {
    const s = all.find((r) => r.route === route)?.settings
    const [method, group] = [methodOf(route), isGroup(route)]
    const start = fixedPart(route)
    const change = (change: Partial<RouteSettings>) => void save(route, { ...NORMAL, ...s, ...change })
    const where = route === WHOLE ? tr(`todo ${project.name}`, `all of ${project.name}`) : group ? tr(`todo ${start}`, `everything in ${start}`) : route
    const sure = (text: string, go: () => void) => () => confirm(text) && go()
    return [
      { label: tr('Ver en Stream', 'See in Stream'), onPick: () => onStream(!group && method !== '*' ? (route.includes('{') ? { q: start, method } : { route }) : { ...(start !== '/' && { q: start }), ...(method !== '*' && { method }) }) },
      { label: tr('Ver sus ataques', 'See its attacks'), onPick: () => find(start === '/' ? {} : { q: start }) },
      { label: tr('Copiar ruta', 'Copy route'), onPick: () => copy(group ? start : pathOf(route)) },
      'line',
      { label: tr('Ajustes', 'Settings'), tone: 'accent', onPick: () => setEditing(route) },
      ...(!canEdit()
        ? []
        : ([
            ...(route !== WHOLE && whole?.access === 'trusted' && s?.access !== 'open'
              ? [{ label: tr('Abrir a todo internet', 'Open to the whole internet'), onPick: sure(tr(`¿Abrir ${where} a todo internet? Entrará cualquiera, no solo tus grupos.`, `Open ${where} to the whole internet? Anyone will get in, not only your groups.`), () => change({ access: 'open', groups: [] })) }]
              : []),
            ...(s?.access === 'open' ? [{ label: tr('Dejar de abrirla a todo internet', 'Stop opening it to the whole internet'), onPick: () => change({ access: 'all' }) }] : []),
            s?.off
              ? { label: tr('Encender', 'Turn on'), onPick: () => change({ off: false }) }
              : { label: tr('Apagar', 'Turn off'), tone: 'bad', onPick: sure(tr(`¿Apagar ${where}? Responderá 503 a todos hasta que lo enciendas.`, `Turn off ${where}? It will answer 503 to everyone until you turn it back on.`), () => change({ off: true })) },
            ...(s ? [{ label: tr('Quitar los ajustes', 'Remove the settings'), tone: 'bad', onPick: sure(tr(`¿Quitar los ajustes de ${where}?`, `Remove the settings of ${where}?`), () => void save(route, NORMAL)) }] : []),
          ] as MenuItem[])),
    ]
  }
  const add = (route: string) => {
    setAdding(false)
    setEditing(route)
  }

  return (
    <>
      <PageTitle
        right={
          <Segmented
            label={tr('Mostrar', 'Show')}
            options={[
              ['all', tr('Todas', 'All')],
              ['special', tr('Con ajustes', 'With settings')],
            ]}
            value={view}
            onChange={setView}
          />
        }
      >
        {tr('Rutas', 'Routes')}
      </PageTitle>
      {value && (
        <Summary>
          {plural(root.total, tr('ruta conocida', 'known route'), tr('rutas conocidas', 'known routes'))}
          {marked.length > 0 && tr(` · ${number(marked.length)} con ajustes`, ` · ${number(marked.length)} with settings`)}
        </Summary>
      )}
      {value && (
        <div className="mt-5 flex items-center justify-between gap-4 rounded-[14px] py-2.5 pl-4 pr-2 shadow-[inset_0_0_0_1px_var(--edge)] day:bg-card day:shadow-none">
          <p className="min-w-0 text-[14px]">
            {tr('Quién entra', 'Who gets in')}
            <span className="block text-[13px] text-ink-3">
              {whole?.access === 'trusted' ? special({ ...NORMAL, access: 'trusted', groups: whole.groups }, people) + (opened ? tr(` · ${plural(opened, 'abierta', 'abiertas')} a todo internet`, ` · ${number(opened)} open to the whole internet`) : '') : tr('Todo internet', 'Everyone')}
            </span>
          </p>
          <TextButton edits tone="accent" onClick={() => setChoosing(true)}>{tr('Cambiar', 'Change')}</TextButton>
        </div>
      )}
      <div className="mt-5 flex items-center border-b border-fill/[.09] pb-1">
        <Field type="search" className="flex-1" placeholder={tr('Buscar', 'Search')} value={q} onChange={(e) => setQ(e.target.value)} />
        <Download
          disabled={!all.length}
          onClick={() =>
            download(
              tr(`rutas-${project.id}`, `routes-${project.id}`),
              [tr('Método', 'Method'), tr('Ruta', 'Route'), tr('Solicitudes', 'Requests'), tr('Errores', 'Errors'), tr('Promedio ms', 'Average ms'), tr('Responde', 'Answers'), tr('Última vez', 'Last seen'), tr('Ajustes', 'Settings')],
              (view === 'special' ? marked : all)
                .filter(has)
                .map((r) => [methodOf(r.route), pathOf(r.route), r.count, r.errors, r.ms, formatName(formatOf(r)) ?? '', isoDate(r.last), r.settings && special(r.settings, people)]),
            )
          }
        />
        <TextButton edits tone="accent" onClick={() => setAdding(true)}>
          {tr('Agregar', 'Add')}
        </TextButton>
      </div>

      {!all.length ? (
        <Status loading={!value} error={error} empty={tr('Las rutas aparecen al usarse', 'Routes show up as they are used')} />
      ) : view === 'special' ? (
        <SettingsTable people={people} routes={marked.filter(has)} onPick={setEditing} onMenu={onMenu} />
      ) : (
        <div className="mt-6 grid gap-x-10 gap-y-7 md:grid-cols-[208px_minmax(0,1fr)]">
          {/* buscando se mira en todas: la carpeta no filtra */}
          <Folders root={root} current={word ? null : folder.path} onPick={(p) => (setPath(p), setQ(''))} onMenu={onMenu} />
          <section className="min-w-0">
            {word ? (
              <Heading>{tr('Resultados', 'Results')}</Heading>
            ) : (
              <FolderHead people={people} folder={folder} onEdit={setEditing} />
            )}
            <Table
              people={people}
              key={word || folder.path}
              routes={(word ? all.filter((r) => !isGroup(r.route) && has(r)) : routesIn(folder)).toSorted((a, b) => b.count - a.count)}
              inside={word ? '' : folder.path}
              onPick={setEditing}
              onMenu={onMenu}
            />
          </section>
        </div>
      )}

      {choosing && <AccessSheet project={project} routes={all} people={people} you={trust.value?.you} onPeople={() => void trust.reload()} onDone={reload} onClose={() => setChoosing(false)} />}
      {adding && <Add onAdd={add} onClose={() => setAdding(false)} />}
      {menu && value && <PointMenu at={menu} label={menu.route} items={menuOf(menu.route)} onClose={() => setMenu(null)} />}
      {editing && value && (
        <Editor
          r={all.find((r) => r.route === editing) ?? unused(editing)}
          groups={marked.filter((r) => isGroup(r.route))}
          project={project}
          people={people}
          you={trust.value?.you}
          onPeople={() => void trust.reload()}
          onSave={(s) => void save(editing, s)}
          onClose={() => setEditing(null)}
        />
      )}
    </>
  )
}

type OnMenu = (route: string, e: MouseEvent<HTMLElement>) => void

const FolderIcon = () => (
  <svg viewBox="0 0 16 16" aria-hidden className="h-4 w-4 shrink-0 fill-folder">
    <path d="M1.5 4.2c0-.94.76-1.7 1.7-1.7h2.5c.45 0 .88.18 1.2.5l.7.7h5.2c.94 0 1.7.76 1.7 1.7v6.4c0 .94-.76 1.7-1.7 1.7H3.2a1.7 1.7 0 0 1-1.7-1.7z" />
  </svg>
)

function Folders({ root, current, onPick, onMenu }: { root: Folder; current: string | null; onPick: (path: string) => void; onMenu: OnMenu }) {
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set(root.folders.length === 1 ? [root.folders[0]!.path] : []))
  /** En celular la lista se esconde hasta que se pide */
  const [shown, setShown] = useState(false)
  const toggle = (path: string) => {
    const next = new Set(open)
    if (!next.delete(path)) next.add(path)
    setOpen(next)
  }
  const row = (path: string, name: ReactNode, depth: number, sub?: Folder[], kind?: string) => (
    <div
      onContextMenu={(e) => onMenu(`* ${path}/*`, e)}
      className={`flex h-8 items-center rounded-[9px] transition-colors ${current === path ? 'bg-picked' : 'hover:bg-fill/[.04]'}`}
      style={{ paddingLeft: depth * 14 }}
    >
      {sub?.length ? (
        <button
          type="button"
          aria-label={open.has(path) ? tr('Cerrar carpeta', 'Close folder') : tr('Abrir carpeta', 'Open folder')}
          aria-expanded={open.has(path)}
          onClick={() => toggle(path)}
          className="grid h-8 w-6 shrink-0 place-items-center"
        >
          <svg
            viewBox="0 0 12 12"
            aria-hidden
            className={`h-2.5 w-2.5 fill-none stroke-ink-3 stroke-[1.8] transition-transform ${open.has(path) ? 'rotate-90' : ''}`}
          >
            <path d="m4 2 4 4-4 4" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        </button>
      ) : (
        <span className="w-6 shrink-0" />
      )}
      <button
        type="button"
        aria-current={current === path}
        title={[path, formatName(kind)].filter(Boolean).join(' · ') || undefined}
        onClick={() => {
          onPick(path)
          setShown(false)
          if (sub?.length && !open.has(path)) toggle(path)
        }}
        className="flex h-8 min-w-0 flex-1 items-center gap-2 pr-2 text-left text-[13.5px]"
      >
        {formatName(kind) ? <FormatIcon kind={kind!} className="stroke-folder" /> : <FolderIcon />}
        <span className="truncate">{name}</span>
      </button>
    </div>
  )
  const list = (folders: Folder[], depth: number): ReactNode =>
    folders.map((f) => (
      <div key={f.path}>
        {row(f.path, f.name, depth, f.folders, formatIn(f))}
        {open.has(f.path) && list(f.folders, depth + 1)}
      </div>
    ))
  return (
    <nav aria-label={tr('Carpetas', 'Folders')} className="-ml-1.5">
      <div className="md:hidden">
        <TextButton tone="accent" onClick={() => setShown(!shown)}>
          {shown ? tr('Ocultar carpetas', 'Hide folders') : tr('Ver carpetas', 'Show folders')}
        </TextButton>
      </div>
      <div className={shown ? '' : 'max-md:hidden'}>
        {row('', tr('Todas', 'All'), 0)}
        {list(root.folders, 0)}
      </div>
    </nav>
  )
}

/** El nombre de la carpeta, lo que tiene puesto y cómo cambiarlo. */
function FolderHead({ people, folder, onEdit }: { people: Group[]; folder: Folder; onEdit: (route: string) => void }) {
  const rules = folder.rules.filter((r) => r.settings)
  return (
    <header className="flex items-start gap-4">
      <div className="min-w-0 flex-1">
        <h2 className="truncate text-[17px] font-semibold leading-8 tracking-[-0.01em]" title={folder.path}>
          {folder.path || tr('Todas', 'All')}
        </h2>
        {rules.map((r) => (
          <p key={r.route} className="text-[13px] leading-5 text-ink-3">
            {methodOf(r.route) !== '*' && `${methodOf(r.route)}: `}
            {special(r.settings!, people)}
          </p>
        ))}
      </div>
      <TextButton tone="accent" onClick={() => onEdit(`* ${folder.path}/*`)}>
        {folder.path ? tr('Ajustes de la carpeta', 'Folder settings') : tr('Ajustes de todas', 'Settings for all')}
      </TextButton>
    </header>
  )
}

const HEAD = 'text-[12.5px] text-ink-3 [&>th]:border-b [&>th]:border-fill/[.09] [&>th]:py-2 [&>th]:font-normal'
const LINE =
  'cursor-pointer transition-colors hover:bg-fill/[.04] focus-visible:outline-offset-[-2px] [&>td]:border-b [&>td]:border-fill/[.06] [&>td]:py-2.5'
/** Una fila que se abre con clic o con el teclado */
const pressable = (go: () => void) => ({
  tabIndex: 0,
  onClick: go,
  onKeyDown: (e: { key: string }) => e.key === 'Enter' && go(),
})

const ROUTE_HEADS: Head<Route>[] = [
  { id: 'method', label: tr('Método', 'Method'), by: (r) => methodOf(r.route), of: (r) => [methodOf(r.route)], name: (m) => (m === '*' ? tr('Todos', 'All') : m) },
  { id: 'route', label: tr('Ruta', 'Route'), by: (r) => pathOf(r.route), of: (r) => [r.settings ? 'set' : 'plain'], list: ['set', 'plain'], name: (id) => (id === 'set' ? tr('Con ajustes', 'With settings') : tr('Sin ajustes', 'Without settings')) },
  { id: 'count', label: tr('Solicitudes', 'Requests'), right: true, by: (r) => r.count, order: 'number' },
  { id: 'errors', label: tr('Errores', 'Errors'), right: true, by: (r) => r.errors, order: 'number', of: (r) => [r.errors ? 'yes' : 'no'], list: ['yes', 'no'], name: (id) => (id === 'yes' ? tr('Con errores', 'With errors') : tr('Sin errores', 'No errors')) },
  { id: 'ms', label: tr('Tiempo', 'Time'), right: true, by: (r) => r.ms, order: 'number' },
  { id: 'last', label: tr('Última vez', 'Last seen'), right: true, by: (r) => r.last, order: 'time' },
]
const ROUTE_WIDTHS: Record<string, string> = { method: 'w-[76px] text-left', route: 'text-left', count: 'w-[96px] text-right', errors: 'w-[78px] text-right max-sm:hidden', ms: 'w-[78px] text-right max-sm:hidden', last: 'w-[100px] text-right max-sm:hidden' }
const WHERE_HEADS: Head<Route>[] = [
  { id: 'where', label: tr('Dónde', 'Where'), by: (r) => pathOf(r.route), of: (r) => [isGroup(r.route) ? 'folder' : 'route'], list: ['folder', 'route'], name: (id) => (id === 'folder' ? tr('Carpetas', 'Folders') : tr('Rutas', 'Routes')) },
  { id: 'settings', label: tr('Ajustes', 'Settings') },
]

function Table({ people, routes, inside, onPick, onMenu }: { people: Group[]; routes: Route[]; inside: string; onPick: (route: string) => void; onMenu: OnMenu }) {
  const [limit, setLimit] = useState(SHOWN)
  const view = useView('routes', 'count')
  const hidden = many(view.hidden)
  const found = arrange(view, ROUTE_HEADS, routes)
  if (!routes.length) return <p className="py-6 text-[14px] text-ink-4">{tr('Sin rutas todavía', 'No routes yet')}</p>
  return (
    <>
      {Object.keys(view.only).length > 0 && <div className="mt-3 flex flex-wrap items-center gap-1.5"><ViewChips view={view} heads={ROUTE_HEADS} /></div>}
      <table className="mt-3 w-full table-fixed border-separate border-spacing-0 text-[13px]">
        <thead>
          <tr className={HEAD}>
            {ROUTE_HEADS.filter((h) => !hidden.includes(h.id)).map((h) => <HeadCell key={h.id} h={h} heads={ROUTE_HEADS} view={view} rows={routes} stays={h.id === 'route'} className={ROUTE_WIDTHS[h.id]!} />)}
          </tr>
        </thead>
        <tbody>
          {found.slice(0, limit).map((r) => (
            <tr key={r.route} className={LINE} {...pressable(() => onPick(r.route))} onContextMenu={(e) => onMenu(r.route, e)}>
              {!hidden.includes('method') && <td className="text-[12px] text-ink-3">{methodOf(r.route) === '*' ? tr('Todos', 'All') : methodOf(r.route)}</td>}
              <td className="truncate" title={[pathOf(r.route), formatName(formatOf(r))].filter(Boolean).join(' · ')}>
                {formatName(formatOf(r)) && <FormatIcon kind={formatOf(r)!} className="mr-2.5 inline-block stroke-ink-4 align-[-3px]" />}
                <Mono>{pathOf(r.route).slice(inside.length)}</Mono>
                {r.settings?.off ? (
                  <span className="ml-2.5 rounded-[5px] soft bg-bad/15 px-1.5 font-sans text-[11px] font-semibold leading-[18px] text-bad">{tr('Apagada', 'Off')}</span>
                ) : r.settings && (
                  <i
                    title={special(r.settings, people)}
                    aria-label={tr('Con ajustes', 'With settings')}
                    className="ml-2 inline-block h-1.5 w-1.5 rounded-full bg-accent align-middle"
                  />
                )}
              </td>
              {!hidden.includes('count') && <td className="text-right">{number(r.count)}</td>}
              {!hidden.includes('errors') && <td className={`text-right max-sm:hidden ${r.errors ? 'text-warn' : 'text-ink-4'}`}>{r.errors ? number(r.errors) : '—'}</td>}
              {!hidden.includes('ms') && <td className="text-right text-ink-2 max-sm:hidden">{millis(r.ms)}</td>}
              {!hidden.includes('last') && <td className="text-right text-ink-3 max-sm:hidden">{r.last ? ago(r.last) : '—'}</td>}
            </tr>
          ))}
        </tbody>
      </table>
      {!found.length && <p className="py-6 text-[14px] text-ink-4">{tr('Nada coincide', 'No matches')}</p>}
      {found.length > limit && (
        <div className="mt-3 text-center">
          <TextButton tone="accent" onClick={() => setLimit(limit + 200)}>
            {tr('Ver más', 'See more')}
          </TextButton>
        </div>
      )}
    </>
  )
}

/** Solo lo que tiene ajustes: dónde y cuáles. */
function SettingsTable({ people, routes, onPick, onMenu }: { people: Group[]; routes: Route[]; onPick: (route: string) => void; onMenu: OnMenu }) {
  const view = useView('settings')
  if (!routes.length) return <p className="py-6 text-[14px] text-ink-4">{tr('Nada con ajustes propios', 'Nothing with its own settings')}</p>
  return (
    <table className="mt-4 w-full table-fixed border-separate border-spacing-0 text-[13px]">
      <thead>
        <tr className={HEAD}>
          <HeadCell h={WHERE_HEADS[0]!} heads={WHERE_HEADS} view={view} rows={routes} stays className="w-[34%] text-left" />
          <th className="text-left">{WHERE_HEADS[1]!.label}</th>
        </tr>
      </thead>
      <tbody>
        {arrange(view, WHERE_HEADS, routes.toSorted((a, b) => pathOf(a.route).localeCompare(pathOf(b.route))))
          .map((r) => (
            <tr key={r.route} className={`${LINE} align-top`} {...pressable(() => onPick(r.route))} onContextMenu={(e) => onMenu(r.route, e)}>
              <td className="break-words pr-6">
                <Where route={r.route} />
              </td>
              <td className="leading-5 text-ink-2">{special(r.settings!, people)}</td>
            </tr>
          ))}
      </tbody>
    </table>
  )
}

/** `POST /v1/auth` o, si es una carpeta, su ícono y su nombre. */
export const Where = ({ route }: { route: string }) => (
  <span className="inline-flex max-w-full items-center gap-2 align-bottom">
    {isGroup(route) && <FolderIcon />}
    {methodOf(route) !== '*' && <span className="text-[12px] text-ink-3">{methodOf(route)}</span>}
    <span className="min-w-0 break-all">
      <Mono>{(isGroup(route) ? pathOf(route).slice(0, -2) : pathOf(route)) || tr('Todas', 'All')}</Mono>
    </span>
  </span>
)

function Add({ onAdd, onClose }: { onAdd: (route: string) => void; onClose: () => void }) {
  const [text, setText] = useState('')
  const [whole, setWhole] = useState<'route' | 'folder'>('folder')
  const [method, setMethod] = useState('*')
  const path = `/${text.trim().replace(/^\/+|[/*]+$/g, '')}`
  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (path === '/' || /[\s?#]/.test(path)) return
    onAdd(`${method} ${path}${whole === 'folder' ? '/*' : ''}`)
  }
  return (
    <Sheet title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">{tr('Agregar', 'Add')}</h2>} onClose={onClose}>
      <form onSubmit={submit} className="space-y-5">
        <Part label={tr('Qué es', 'What it is')}>
          <Segmented
            small
            label={tr('Qué es', 'What it is')}
            options={[
              ['folder', tr('Carpeta', 'Folder')],
              ['route', tr('Ruta', 'Route')],
            ]}
            value={whole}
            onChange={setWhole}
          />
        </Part>
        <Part label={tr('Dirección', 'Path')}>
          <Field autoFocus className="w-full border-b border-fill/[.14]" placeholder="/v1/auth" value={text} onChange={(e) => setText(e.target.value)} />
        </Part>
        <Part label={tr('Método', 'Method')}>
          <span className="flex flex-wrap gap-1.5">
            {['*', 'GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => (
              <Chip key={m} on={method === m} onClick={() => setMethod(m)}>
                {m === '*' ? tr('Todos', 'All') : m}
              </Chip>
            ))}
          </span>
        </Part>
        <div className="-ml-2.5">
          <TextButton submit tone="accent">
            {tr('Continuar', 'Continue')}
          </TextButton>
        </div>
      </form>
    </Sheet>
  )
}

/** Un ajuste: su nombre y, a la derecha, cómo está. */
const Row = ({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) => (
  <div className="flex min-h-[52px] items-center justify-between gap-3 border-b border-fill/[.07] py-2">
    <span className="min-w-0 text-[14px]">
      {label}
      {hint && <span className="block text-[13px] text-ink-3">{hint}</span>}
    </span>
    {children}
  </div>
)

/** Lo que se abre debajo de un ajuste. */
const Under = ({ children }: { children: ReactNode }) => <div className="animate-page border-b border-fill/[.07] py-3.5">{children}</div>

const toggle = (list: string[], item: string) => (list.includes(item) ? list.filter((x) => x !== item) : [...list, item])

const Switch = ({ label, on, onChange }: { label: string; on: boolean; onChange: (on: boolean) => void }) => (
  <button
    type="button"
    role="switch"
    aria-checked={on}
    aria-label={label}
    onClick={() => onChange(!on)}
    className={`relative h-[26px] w-[44px] shrink-0 rounded-full transition-colors duration-300 ${on ? 'bg-good' : 'bg-fill/20'}`}
  >
    <i
      aria-hidden
      className={`absolute left-[2px] top-[2px] h-[22px] w-[22px] rounded-full bg-white shadow-[0_2px_5px_rgba(0,0,0,.35)] transition-transform duration-300 ease-apple ${on ? 'translate-x-[18px]' : ''}`}
    />
  </button>
)

function Editor(p: {
  r: Route
  /** Carpetas con ajustes: lo que no diga la ruta lo toma de ellas */
  groups: Route[]
  project: Project
  people: Group[]
  you?: string
  onPeople: () => void
  onSave: (s: RouteSettings) => void
  onClose: () => void
}) {
  const { r } = p
  const [creating, setCreating] = useState(false)
  const [listing, setListing] = useState(false)
  // los de confianza total entran siempre: no hay que elegirlos
  const choices = p.people.filter((g) => !g.full)
  const s = r.settings ?? NORMAL
  const set = (change: Partial<RouteSettings>) => p.onSave({ ...s, ...change })
  const path = `${pathOf(r.route)}/`.toLowerCase()
  // de la más cercana a la más general, como manda el WAF (`special` en `src/engine.rs`)
  const above = p.groups
    .filter(
      (g) =>
        g.route !== r.route &&
        ['*', methodOf(r.route)].includes(methodOf(g.route)) &&
        path.startsWith(pathOf(g.route).slice(0, -1).toLowerCase()),
    )
    .sort((a, b) => pathOf(b.route).length - pathOf(a.route).length || Number(methodOf(a.route) === '*') - Number(methodOf(b.route) === '*'))
  /** La carpeta que decide lo que esta ruta no dice. */
  const from = (says: (s: RouteSettings) => unknown) => above.find((g) => says(g.settings!))
  const nameOf = (g: Route) => pathOf(g.route).slice(0, -2) || tr('todas', 'all')
  const [sizeAbove, offAbove, singleAbove, accessAbove, limitAbove] = [from((s) => s.max_mb), from((s) => s.off), from((s) => s.single), from((s) => s.access !== 'all'), from((s) => s.limit)]
  const access = accessAbove
    ? accessAbove.settings!.access === 'open'
      ? ([['all', tr(`Como ${nameOf(accessAbove)}: todo internet`, `Like ${nameOf(accessAbove)}: everyone`)], ACCESS[1]] as const)
      : ([['all', tr(`Como ${nameOf(accessAbove)}: solo grupos`, `Like ${nameOf(accessAbove)}: groups only`)], OPEN, ACCESS[1]] as const)
    : s.access === 'open'
      ? [OPEN, ACCESS[1]]
      : ACCESS
  const modes = (key: 'mode' | 'body') => {
    const g = from((s) => s[key])
    const says = g && MODES.find(([m]) => m === g.settings![key])?.[1]
    return g ? [['', tr(`Como ${nameOf(g)}: ${says?.toLowerCase()}`, `Like ${nameOf(g)}: ${says?.toLowerCase()}`)] as const, ...MODES.slice(1)] : MODES
  }
  const folder = r.route.endsWith('/*')
  const inherited = SKIPPABLE.filter((k) => above.some((g) => g.settings?.skip.includes(k)))
  const skipped = SKIPPABLE.filter((k) => s.skip.includes(k) || inherited.includes(k))
  return (
    <Sheet
      title={
        <h2 className="text-[16px] font-semibold leading-8">
          <Where route={r.route} />
        </h2>
      }
      onClose={p.onClose}
    >
      <Locked><div className="space-y-6">
        <div className="border-t border-fill/[.09]">
          <Row label={tr(`${folder ? 'Carpeta' : 'Ruta'} ${s.off ? 'apagada' : 'encendida'}`, `${folder ? 'Folder' : 'Route'} ${s.off ? 'off' : 'on'}`)} hint={s.off ? tr('Responde 503 a todos', 'Answers 503 to everyone') : offAbove && tr(`Pero ${nameOf(offAbove)} está apagada: nadie entra`, `But ${nameOf(offAbove)} is off: no one gets in`)}>
            <Switch
              label={folder ? tr('Carpeta encendida', 'Folder on') : tr('Ruta encendida', 'Route on')}
              on={!s.off}
              onChange={(on) => {
                const all = pathOf(r.route) === '/*'
                if (!on && all && !confirm(tr(`¿Apagar todo ${p.project.name}? Nadie podrá usarlo hasta que lo enciendas.`, `Turn off all of ${p.project.name}? No one will be able to use it until you turn it back on.`))) return
                set({ off: !on })
              }}
            />
          </Row>
          {!s.off && (
            <>
              <Row label={tr('Quién entra', 'Who gets in')}>
                <TextMenu label={tr('Quién entra', 'Who gets in')} options={access} value={s.access} onChange={(v) => set({ access: v as Access, groups: v === 'trusted' ? s.groups : [] })} />
              </Row>
              {s.access === 'trusted' && (
                <Under>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {choices.map((g) => (
                      <Chip key={g.id} on={s.groups.includes(g.id)} onClick={() => set({ groups: toggle(s.groups, g.id) })}>
                        {g.name}
                      </Chip>
                    ))}
                    <span className={choices.length ? '' : '-ml-2.5'}>
                      <TextButton edits tone="accent" onClick={() => setCreating(true)}>
                        {tr('Crear grupo', 'New group')}
                      </TextButton>
                    </span>
                  </div>
                  {!s.groups.length && <p className="pt-2 text-[13px] text-ink-3">{tr('Por ahora solo entra quien tenga confianza total.', 'For now only fully trusted people get in.')}</p>}
                </Under>
              )}
              <Row label={floodLimit(p.project.flood_by)} hint={!s.limit && limitAbove ? tr(`El de ${nameOf(limitAbove)}`, `From ${nameOf(limitAbove)}`) : undefined}>
                <NumberField key={s.limit} label={floodLimit(p.project.flood_by)} value={s.limit} min={1} placeholder={limitAbove ? number(limitAbove.settings!.limit!) : tr('Sin límite', 'No limit')} onSave={(limit) => set({ limit })} />
              </Row>
              {p.project.proxied && !['GET', 'HEAD', 'OPTIONS'].includes(methodOf(r.route)) && (
                <Row
                  label={tr('Tamaño máximo, en MB', 'Largest body, in MB')}
                  hint={s.max_mb ? tr('Lo más grande se rechaza', 'Anything larger is rejected') : sizeAbove ? tr(`El de ${nameOf(sizeAbove)}`, `From ${nameOf(sizeAbove)}`) : tr('El de Reglas', 'From Rules')}
                >
                  <NumberField
                    key={s.max_mb}
                    label={tr('Tamaño máximo, en MB', 'Largest body, in MB')}
                    value={s.max_mb ?? null}
                    min={1}
                    max={10_000}
                    placeholder={sizeAbove ? number(sizeAbove.settings!.max_mb!) : p.project.max_mb ? number(p.project.max_mb) : tr('Sin límite', 'No limit')}
                    onSave={(n) => set({ max_mb: n ?? undefined })}
                  />
                </Row>
              )}
              {p.project.identity && methodOf(r.route) !== 'GET' && (
                <Row
                  label={tr('Una a la vez', 'One at a time')}
                  hint={!s.single && singleAbove ? tr(`Ya lo exige ${nameOf(singleAbove)}`, `Already enforced by ${nameOf(singleAbove)}`) : tr('Como diga Reglas › Solicitudes a la vez', 'As set in Rules › Simultaneous requests')}
                >
                  <Switch label={tr('Una a la vez', 'One at a time')} on={s.single} onChange={(single) => set({ single })} />
                </Row>
              )}
              <Row label={tr('Ataques en la dirección', 'Attacks in the URL')}>
                <TextMenu label={tr('Ataques en la dirección', 'Attacks in the URL')} options={modes('mode')} value={s.mode ?? ''} onChange={(m) => set({ mode: (m || null) as Mode | null })} />
              </Row>
              {p.project.proxied && (
                <Row label={tr('Ataques en los datos', 'Attacks in the data')}>
                  <TextMenu label={tr('Ataques en los datos', 'Attacks in the data')} options={modes('body')} value={s.body ?? ''} onChange={(m) => set({ body: (m || null) as Mode | null })} />
                </Row>
              )}
              <Row label={tr('Excepciones', 'Exceptions')}>
                <button
                  type="button"
                  aria-expanded={listing}
                  onClick={() => setListing(!listing)}
                  className="flex h-8 min-w-0 items-center gap-1.5 rounded-md px-2 text-[13px] font-medium hover:bg-fill/[.07]"
                >
                  <span className="truncate">{skipped.length ? skipped.slice(0, 2).map(kindName).join(', ') + (skipped.length > 2 ? tr(` y ${skipped.length - 2} más`, ` and ${skipped.length - 2} more`) : '') : tr('Ninguna', 'None')}</span>
                  <svg viewBox="0 0 10 6" aria-hidden className={`h-1.5 w-2.5 shrink-0 fill-none stroke-current stroke-[1.8] transition-transform ${listing ? 'rotate-180' : ''}`} strokeLinecap="round" strokeLinejoin="round">
                    <path d="m1 1 4 4 4-4" />
                  </svg>
                </button>
              </Row>
              {(listing || !canEdit()) && (
                <Under>
                  <p className="pb-2.5 text-[13px] text-ink-3">{tr('Lo que marques no se revisa aquí', 'Whatever you mark is not checked here')}</p>
                  <div className="flex flex-wrap gap-1.5">
                    {SKIPPABLE.map((k) =>
                      inherited.includes(k) ? (
                        <span
                          key={k}
                          title={tr(`Ya no se revisa en ${nameOf(from((s) => s.skip.includes(k))!)}`, `Already skipped in ${nameOf(from((s) => s.skip.includes(k))!)}`)}
                          className="flex h-7 items-center rounded-full px-3 text-[12.5px] text-ink-4 shadow-[inset_0_0_0_1px_var(--edge)]"
                        >
                          {kindName(k)}
                        </span>
                      ) : (
                        <Chip key={k} on={s.skip.includes(k)} onClick={() => set({ skip: toggle(s.skip, k) })}>
                          {kindName(k)}
                        </Chip>
                      ),
                    )}
                  </div>
                </Under>
              )}
            </>
          )}
        </div>
        {r.settings && (
          <div className="-ml-2.5">
            <TextButton edits tone="bad" onClick={() => p.onSave(NORMAL)}>
              {tr('Quitar los ajustes', 'Remove the settings')}
            </TextButton>
          </div>
        )}
      </div></Locked>
      {creating && (
        <GroupSheet app={p.project.id} group={null} you={p.you} onDone={p.onPeople} onClose={() => setCreating(false)} />
      )}
    </Sheet>
  )
}
