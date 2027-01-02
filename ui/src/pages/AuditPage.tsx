import { useEffect, useState } from 'react'
import { api, flip, many, type Audited, type Mode, type Rules } from '../api'
import { arrange, HeadCell, useDrawn, useView, ViewChips, type Head, type Pick, type View } from '../columns'
import { download, isoDate } from '../csv'
import { country, floodBy, fullDate, kindName, lapse, moment, number, ruleName, SEVERITIES } from '../format'
import { Beside, Chip, Download, Field, FilterButton, FIXED, MODES, Mono, PageTitle, Part, Prop, Sheet, SideScroll, Status, Summary, TextButton, toast, useLoad } from '../kit'
import { Decide, OnHover } from '../decide'
import { NO_AUDIT, type AuditFind } from '../link'
import { LOCALE, tr } from '../lang'
import { DECOYS } from '../honeypot'
import { REASONS } from './HoneypotWho'
import { REASONS_IN } from './Allow'
import { IpScore } from '../reputation'

type Page = { entries: Audited[]; more: boolean; people: string[] }

/** Los filtros por tipo de cambio: qué acciones de `src/admin.rs` son de cada uno. */
const GROUPS: [string, string, string[]][] = [
  ['rules', tr('Reglas', 'Rules'), ['set-rule', 'set-amount', 'set-normal', 'set-crowd', 'move-crowd', 'set-custom', 'remove-custom', 'set-traps', 'set-turns', 'set-bans', 'set-honeypot', 'set-decoy', 'set-lured', 'clear-honeypot', 'set-country', 'set-network']],
  ['blocks', tr('Bloqueos', 'Blocks'), ['block', 'unblock', 'block-account', 'unblock-account', 'import']],
  ['trust', tr('Confianza', 'Trust'), ['trust', 'distrust', 'trust-account', 'distrust-account', 'set-group', 'remove-group']],
  ['cases', tr('Casos', 'Cases'), ['set-case']],
  ['routes', tr('Rutas', 'Routes'), ['set-route']],
  ['settings', tr('Ajustes', 'Settings'), ['set-app', 'set-alerts', 'set-code', 'set-secret', 'forget']],
]

const FIELDS: Record<string, string> = {
  ...Object.fromEntries(SEVERITIES),
  blocked: tr('Bloqueado', 'Blocked'),
  trusted: tr('De confianza', 'Trusted'),
  for_trusted: tr('También a los de confianza', 'Trusted ones too'),
  until: tr('Hasta', 'Until'),
  rule: tr('Motivo', 'Reason'),
  note: tr('Nota', 'Note'),
  reason: tr('Por qué se dejó entrar', 'Why it was let in'),
  blocks: tr('Bloqueos', 'Blocks'),
  trusts: tr('De confianza', 'Trusted'),
  ips: tr('También sus IP', 'Its IPs too'),
  name: tr('Nombre', 'Name'),
  full: tr('Entra a todo', 'Full access'),
  members: 'IP',
  mode: tr('Modo', 'Mode'),
  body: tr('Datos enviados', 'Request bodies'),
  flood_per_minute: tr('Límite por minuto', 'Limit per minute'),
  flood_by: tr('El límite se cuenta por', 'The limit is counted by'),
  on_failure: tr('Si algo falla', 'If something fails'),
  block_reach: tr('El bloqueo se lleva a', 'A block takes'),
  on: tr('Prendido', 'On'),
  set: tr('Puesto', 'Set'),
  at: tr('Cambió', 'Changed'),
  items: tr('Tenía', 'It had'),
  countries: tr('Países', 'Countries'),
  countries_only: tr('Solo entran esos', 'Only those get in'),
  out: tr('Por fuera', 'Left out'),
  code: tr('Código', 'Code'),
  amount: tr('Desde cuánto', 'Threshold'),
  normal: tr('Siempre es así', 'Always like that'),
  crowd: tr('Grupo', 'Group'),
  traps: tr('Rutas trampa', 'Trap paths'),
  routes: tr('Rutas', 'Routes'),
  visits: tr('Visitas guardadas', 'Visits kept'),
  lured: tr('Entra', 'Goes in'),
  limit: tr('Límite por minuto', 'Limit per minute'),
  max_mb: tr('Tamaño máximo, en MB', 'Largest body, in MB'),
  access: tr('Quién entra', 'Who gets in'),
  off: tr('Apagada', 'Off'),
  groups: tr('Grupos', 'Groups'),
  skip: tr('No revisa', 'Skips'),
  single: tr('Una a la vez', 'One at a time'),
  parallel: tr('Menos integraciones', 'Except integrations'),
  turn_by: tr('Un turno por', 'One turn per'),
  shared: tr('El mismo en todas las rutas', 'The same on every route'),
  linger: tr('Segundos después de responder', 'Seconds after the answer'),
  closed: tr('Resuelto', 'Resolved'),
  cases: tr('Resueltos de esa IP', 'Resolved from that IP'),
}
/** En los avisos quieren decir otra cosa. */
const ALERTS: Record<string, string> = { on: tr('Prendidos', 'On'), all: tr('También escaneos', 'Scans too'), off: tr('Proyectos sin avisos', 'Projects without alerts') }
const fieldName = (e: Audited, field: string) => (e.action === 'set-alerts' ? ALERTS[field] : field === 'all' ? tr('En todos los proyectos', 'On every project') : FIELDS[field]) ?? field

function show(field: string, v: unknown): string {
  if (v === true) return tr('Sí', 'Yes')
  if (v === false) return 'No'
  if (v === null || v === undefined || v === '') return field === 'limit' ? tr('El del proyecto', "The project's") : '—'
  if (Array.isArray(v)) return v.length ? v.map((x) => (field === 'countries' ? country(String(x)) : field === 'skip' ? kindName(String(x)) : String(x))).join(', ') : tr('Ninguno', 'None')
  if (field === 'lured') return v === 'all' ? tr('Siempre', 'Always') : v === 'blocked' ? tr('Si queda bloqueada', 'If it gets blocked') : tr('Nunca', 'Never')
  if (field === 'turn_by') return v === 'customer' ? tr('Cliente', 'Customer') : tr('Usuario', 'User')
  if (field === 'flood_by') return floodBy(String(v))
  if (field === 'on_failure') return v === 'reject' ? tr('No pasa', 'Rejected') : tr('Pasa', 'Gets in')
  if (field === 'block_reach') return v === 'customer' ? tr('El cliente completo', 'The whole customer') : tr('Los usuarios de esa IP', 'The users on that IP')
  if (SEVERITIES.some(([s]) => s === field)) return lapse(Number(v))
  if (field === 'at') return fullDate(Number(v))
  if (field === 'until') return v === 'forever' ? tr('Para siempre', 'Forever') : fullDate(Number(v))
  if (field === 'mode' || field === 'body') return MODES.find(([m]) => m === (v as Mode))?.[1] ?? String(v)
  if (field === 'access') return v === 'open' ? tr('Todo internet', 'The whole internet') : v === 'all' ? tr('Todos', 'Everyone') : tr('Solo de confianza', 'Trusted only')
  if (field === 'reason') return REASONS_IN[String(v)] ?? String(v)
  if (field === 'rule') return ruleName(String(v))
  if (typeof v === 'number') return number(v)
  return String(v)
}

/** Qué se hizo, en pasado; lo que cambió va aparte. */
function done(e: Audited): string {
  const now = (field: string) => e.changes.find((c) => c.field === field)?.to
  const isNew = (field: string) => e.changes.some((c) => c.field === field && c.from === null)
  switch (e.action) {
    case 'block':
    case 'block-account':
      return now('blocked') ? tr('Bloqueó', 'Blocked') : tr('Cambió el bloqueo de', 'Changed the block on')
    case 'unblock':
    case 'unblock-account':
      return tr('Desbloqueó', 'Unblocked')
    case 'trust':
    case 'trust-account':
      return now('trusted') ? tr('Confió en', 'Trusted') : tr('Cambió la confianza en', 'Changed the trust in')
    case 'distrust':
    case 'distrust-account':
      return tr('Dejó de confiar en', 'Stopped trusting')
    case 'set-group':
      return isNew('name') ? tr('Creó el grupo', 'Created the group') : tr('Cambió el grupo', 'Changed the group')
    case 'remove-group':
      return tr('Borró el grupo', 'Deleted the group')
    case 'set-custom':
      return isNew('code') ? tr('Creó la regla', 'Created the rule') : tr('Cambió la regla', 'Changed the rule')
    case 'remove-custom':
      return tr('Borró la regla', 'Deleted the rule')
    case 'set-rule':
    case 'set-amount':
      return tr('Cambió la regla', 'Changed the rule')
    case 'set-normal':
      return now('normal') ? tr('Marcó como normal a', 'Marked as normal') : tr('Ya no da por normal a', 'No longer takes as normal')
    case 'set-crowd':
      return tr('Cambió el nombre del grupo', 'Renamed the group')
    case 'move-crowd':
      return now('crowd') === '' ? tr('Sacó de su grupo a', 'Took out of its group') : now('crowd') ? tr('Movió de grupo a', 'Moved to another group') : tr('Dejó que la red decida el grupo de', 'Let the network decide the group of')
    case 'set-case':
      return now('closed') === true || Number(now('cases')) > 0 ? tr('Cerró el caso', 'Closed the case') : now('closed') === false || now('cases') === 0 ? tr('Abrió otra vez el caso', 'Reopened the case') : tr('Dejó una nota en', 'Left a note on')
    case 'set-turns':
      return tr('Cambió cómo se turnan', 'Changed how they take turns')
    case 'set-bans':
      return tr('Cambió cuánto dura un bloqueo', 'Changed how long a block lasts')
    case 'set-traps':
      return tr('Cambió las rutas trampa', 'Changed the trap paths')
    case 'set-honeypot':
      return tr('Cambió las rutas del honeypot', 'Changed the honeypot routes')
    case 'set-decoy':
      return now('on') ? tr('Prendió un señuelo:', 'Turned on a decoy:') : tr('Apagó un señuelo:', 'Turned off a decoy:')
    case 'set-lured':
      return tr('Cambió quién entra al honeypot:', 'Changed who goes into the honeypot:')
    case 'clear-honeypot':
      return tr('Borró lo guardado del honeypot', 'Deleted what the honeypot kept')
    case 'set-country':
      return tr('Cambió el acceso de', 'Changed access for')
    case 'set-network':
      return now('out') ? tr('Dejó por fuera a', 'Left out') : tr('Dejó entrar a', 'Let in')
    case 'set-route':
      return tr('Cambió la ruta', 'Changed the route')
    case 'set-code':
      return tr('Cambió el código del proyecto', "Changed the project's code")
    case 'set-secret':
      return now('set') === false ? tr('Quitó el secreto', 'Removed the secret') : tr('Puso el secreto', 'Set the secret')
    case 'forget':
      return tr('Olvidó lo de', 'Forgot')
    case 'import':
      return tr('Trajo de otro WAF bloqueos y confianza', 'Brought blocks and trust from another WAF')
    case 'set-alerts':
      return tr('Cambió los avisos', 'Changed the alerts')
    default:
      return tr('Cambió el proyecto', 'Changed the project')
  }
}
type Change = Audited['changes'][number]
type Move = 'add' | 'remove' | 'change'

/** Lo que cuenta como que no había nada: también una regla apagada. */
const nothing = (c: Change, v: unknown) => v === null || v === undefined || v === '' || v === false || (Array.isArray(v) && !v.length) || ((c.field === 'mode' || c.field === 'body') && v === 'off')
const listed = (c: Change) => (Array.isArray(c.from) || Array.isArray(c.to) ? { from: (c.from ?? []) as unknown[], to: (c.to ?? []) as unknown[] } : null)
/** ¿Se puso, se quitó o pasó de un valor a otro? `null` = no dice nada. */
function moveOf(c: Change): Move | null {
  const list = listed(c)
  if (list) {
    const [plus, less] = [list.to.some((x) => !list.from.includes(x)), list.from.some((x) => !list.to.includes(x))]
    return plus && less ? 'change' : plus ? 'add' : less ? 'remove' : null
  }
  const [a, b] = [nothing(c, c.from), nothing(c, c.to)]
  return a && b ? null : a ? 'add' : b ? 'remove' : 'change'
}
/** El de todo el cambio: si hay de varios, se movió. */
function moveOfAll(e: Audited): Move {
  const all = new Set(e.changes.filter((c) => c.field !== 'reason').map(moveOf).filter((m) => m !== null))
  return all.size === 1 ? [...all][0]! : 'change'
}

const MOVES: Record<Move, { label: string; tone: string; path: string }> = {
  add: { label: tr('Se puso', 'Added'), tone: 'soft bg-good/15 text-good', path: 'M8 4.2v7.6M4.2 8h7.6' },
  remove: { label: tr('Se quitó', 'Removed'), tone: 'soft bg-bad/15 text-bad', path: 'M4.2 8h7.6' },
  change: { label: tr('Cambió', 'Changed'), tone: 'soft bg-accent/15 text-accent', path: 'M4 6.1h7.6M9.7 4.1l2 2-2 2M12 10.1H4.4M6.3 8.1l-2 2 2 2' },
}
const Mark = ({ move, className = 'h-6 w-6' }: { move: Move; className?: string }) => (
  <span title={MOVES[move].label} className={`grid shrink-0 place-items-center rounded-full ${MOVES[move].tone} ${className}`}>
    <svg viewBox="0 0 16 16" aria-hidden className="h-[70%] w-[70%] fill-none stroke-current stroke-[1.6]" strokeLinecap="round" strokeLinejoin="round">
      <path d={MOVES[move].path} />
    </svg>
    <span className="sr-only">{MOVES[move].label}</span>
  </span>
)

const DOTS: Record<string, string> = { block: 'bg-good', deny: 'bg-good/50', monitor: 'bg-warn', off: 'bg-fill/30' }
/** Un valor; los modos llevan su punto de siempre. */
const Value = ({ c, v, old }: { c: Change; v: unknown; old?: boolean }) => (
  <span className={old ? 'text-ink-4 line-through decoration-ink-4/60' : 'font-medium text-ink-2'}>
    {(c.field === 'mode' || c.field === 'body') && DOTS[String(v)] && <i aria-hidden className={`mr-1.5 inline-block h-1.5 w-1.5 rounded-full align-middle ${DOTS[String(v)]}`} />}
    {show(c.field, v)}
  </span>
)
/** De un número se ve si subió o bajó. */
const arrow = (c: Change) => (typeof c.from === 'number' && typeof c.to === 'number' && c.field !== 'until' ? (c.to > c.from ? '↑' : '↓') : '→')

/** Lo que la frase ya dice. */
const SAID = new Set(['blocked', 'trusted', 'out', 'rule'])
const NEW = new Set(['code', 'name'])
const NONE = <span className="text-ink-4">—</span>
function Changes({ e }: { e: Audited }) {
  const why = e.changes.find((c) => c.field === 'reason')?.to
  if (why) return <span className="block truncate" title={show('reason', why)}>{show('reason', why)}</span>
  if (/^(unblock|distrust|remove)/.test(e.action)) return NONE
  const created = e.changes.every((c) => c.from === null)
  const list = e.changes.filter((c) => !SAID.has(c.field) && !(created && NEW.has(c.field)) && moveOf(c))
  if (!list.length) return NONE
  return (
    <span className="flex gap-x-4 text-ink-3">
      {list.map((c) => {
        const lists = listed(c)
        const [plus, less] = lists ? [lists.to.filter((x) => !lists.from.includes(x)), lists.from.filter((x) => !lists.to.includes(x))] : [[], []]
        return (
          <span key={c.field} className="max-w-[340px] shrink-0 truncate">
            {fieldName(e, c.field)}
            {/* un código no cabe en un renglón */}
            {c.field !== 'code' && (
              <>
                {'  '}
                {lists ? (
                  <>
                    {plus.length > 0 && <span className="pl-1 font-medium text-good">+ {show(c.field, plus)}</span>}
                    {less.length > 0 && <span className="pl-1.5 text-bad line-through decoration-bad/50">{show(c.field, less)}</span>}
                  </>
                ) : (
                  <>
                    {!created && c.from !== null && (
                      <>
                        <Value c={c} v={c.from} old /> <span aria-hidden className="px-0.5">{arrow(c)}</span>{' '}
                      </>
                    )}
                    <Value c={c} v={c.to} />
                  </>
                )}
              </>
            )}
          </span>
        )
      })}
    </span>
  )
}

const via = (e: Audited) => (e.via === 'panel' ? tr('Panel', 'Panel') : e.via === 'cli' ? tr('Terminal del servidor', 'Server terminal') : e.via.startsWith('mcp:') ? tr(`Asistente «${e.via.slice(4)}»`, `Assistant “${e.via.slice(4)}”`) : '')
const who = (e: Audited) => e.by || tr('No se sabe', 'Unknown')
const dayOf = (at: number) => {
  const day = new Date(at).toLocaleDateString(LOCALE, { weekday: 'long', day: 'numeric', month: 'long' })
  return day[0]!.toUpperCase() + day.slice(1)
}

/** Quién cambió qué en Garita. Lo guarda el agente. */
export function AuditPage({ app, find, setFind }: { app: string; find: AuditFind; setFind: (f: AuditFind) => void }) {
  return (
    <>
      <PageTitle>{tr('Auditoría', 'Audit log')}</PageTitle>
      <Summary>{tr('Los cambios que hizo una persona o un asistente. Lo que Garita bloquea sola está en Ataques.', 'Changes made by a person or an assistant. What Garita blocks on its own is in Attacks.')}</Summary>
      <Entries app={app} find={find} setFind={setFind} />
    </>
  )
}

function Entries({ app, find, setFind }: { app: string; find: AuditFind; setFind: (f: AuditFind) => void }) {
  const [choosing, setChoosing] = useState(false)
  const [q, setQ] = useState(find.q)
  const [older, setOlder] = useState<Page | null>(null)
  const [open, setOpen] = useState<Audited | null>(null)
  const query = { app, q: find.q, by: find.by, actions: GROUPS.filter(([id]) => many(find.group).includes(id)).flatMap(([, , actions]) => actions) }
  const { value, stale, error } = useLoad<Page>('audit', query, !older && !open)
  const { value: rules } = useLoad<Rules>('rules', { app }, false)
  const key = JSON.stringify(query)
  useEffect(() => setOlder(null), [key])
  const view = useView('audit', 'when')
  // para ordenar o filtrar desde un encabezado hacen falta todos, no solo la primera página
  useEffect(() => {
    if (!view.on) return setOlder(null)
    if (!value || stale || !value.more) return
    let alive = true
    void api<Page>('audit', { ...query, all: true }).then(
      (page) => {
        const have = new Set(value.entries.map((e) => e.id))
        if (alive) setOlder({ ...page, entries: page.entries.filter((e) => !have.has(e.id)) })
      },
      (e: Error) => alive && toast(e.message, true),
    )
    return () => void (alive = false)
  }, [view.on, key, !value || stale])
  const [drawn, drawMore] = useDrawn(key + JSON.stringify([view.sort, view.only]))
  // busca al dejar de escribir
  useEffect(() => {
    if (q === find.q) return
    const id = setTimeout(() => setFind({ ...find, q }), 300)
    return () => clearTimeout(id)
  }, [q, find, setFind])

  const raw = value ? [...value.entries, ...(older?.entries ?? [])] : []
  /** Una regla de fábrica se guarda por su id. */
  const target = (e: Audited) => {
    if (e.action === 'set-country') return country(e.target)
    if (e.action === 'set-network') return e.target.replace(/^isp:/, '')
    if (e.action === 'set-decoy') return DECOYS[e.target]?.[0] ?? e.target
    if (e.action === 'set-lured') return REASONS[e.target] ?? tr('una regla propia', 'a custom rule')
    if (!['set-rule', 'set-amount', 'set-turns'].includes(e.action)) return e.target
    const rule = rules?.rules.find((r) => r.id === e.target)
    return rule && rule.kind !== e.target ? (kindName(rule.kind) === rule.kind ? rule.about : `${kindName(rule.kind)}: ${rule.about}`) : ruleName(e.target)
  }
  const heads = auditHeads(target)
  const found = arrange(view, heads, raw)
  const entries = view.on ? found.slice(0, drawn) : found
  const more = view.on ? found.length > drawn : ((older ?? value)?.more ?? false)
  const loadMore = async () => {
    try {
      const next = await api<Page>('audit', { ...query, before: raw.at(-1)?.id })
      setOlder({ ...next, entries: [...(older?.entries ?? []), ...next.entries] })
    } catch (e) {
      toast((e as Error).message, true)
    }
  }
  const save = async () => {
    const entries = arrange(view, heads, (await api<Page>('audit', { ...query, all: true })).entries)
    download(
      tr(`auditoria-${app}`, `audit-${app}`),
      [tr('Fecha', 'Date'), tr('Quién', 'Who'), tr('Desde', 'From'), 'IP', tr('Qué hizo', 'What'), tr('A qué', 'To what'), tr('Campo', 'Field'), tr('Antes', 'Before'), tr('Después', 'After')],
      entries.flatMap((e) => e.changes.map((c) => [isoDate(e.at), who(e), via(e), e.ip, done(e), target(e), fieldName(e, c.field), show(c.field, c.from), show(c.field, c.to)])),
    )
  }
  const days = new Map<string, Audited[]>()
  const dayed = view.sort?.id === 'when'
  for (const e of entries) {
    const day = dayed ? dayOf(e.at) : ''
    const list = days.get(day)
    if (list) list.push(e)
    else days.set(day, [e])
  }
  const chips = [
    ...many(find.group).map((id) => ({ id, label: GROUPS.find(([g]) => g === id)?.[1] ?? id, off: () => setFind({ ...find, q, group: flip(find.group, id) }) })),
    ...many(find.by).map((id) => ({ id, label: id, off: () => setFind({ ...find, q, by: flip(find.by, id) }) })),
  ]
  const people = [...new Set([...(value?.people ?? []).filter(Boolean), ...many(find.by)])]
  /** Los filtros de la página, puestos en la columna de cada uno. */
  const pickOf = (id: string): Pick | undefined => {
    const by = ({ what: 'group', who: 'by' } as const)[id]
    if (!by) return
    const options = (by === 'group' ? GROUPS.map(([id]) => id) : people).map((name) => ({ name }))
    return { on: find[by], options, toggle: (v) => setFind({ ...find, q, [by]: flip(find[by], v) }), clear: () => setFind({ ...find, q, [by]: '' }) }
  }

  return (
    <>
      <div className="mt-5 flex flex-wrap items-center gap-x-3 gap-y-1">
        <label className="flex min-w-[220px] flex-1 items-center gap-2 max-sm:w-full max-sm:flex-none">
          <svg viewBox="0 0 16 16" aria-hidden className="h-4 w-4 shrink-0 fill-none stroke-ink-4 stroke-[1.6]">
            <circle cx="7" cy="7" r="4.5" />
            <path d="m10.5 10.5 3 3" strokeLinecap="round" />
          </svg>
          <Field type="search" className="flex-1" placeholder={tr('Buscar IP, regla, ruta o persona', 'Search IP, rule, route or person')} value={q} onChange={(e) => setQ(e.target.value)} />
        </label>
        <FilterButton count={chips.length} onClick={() => setChoosing(true)} />
        <Download disabled={!entries.length} onClick={save} />
      </div>
      {(chips.length > 0 || Object.keys(view.only).length > 0) && (
        <div className="mb-2 mt-3 flex flex-wrap items-center gap-1.5">
          <ViewChips view={view} heads={heads} />
          {chips.map((c) => (
            <Chip key={c.id} on onClick={c.off}>
              {c.label} ×
            </Chip>
          ))}
        </div>
      )}
      <div className={`transition-opacity ${stale && value ? 'opacity-50' : ''}`}>
        {raw.length > 0 && <Table days={[...days]} heads={heads} view={view} raw={raw} pickOf={pickOf} target={target} onOpen={setOpen} />}
        {more && (
          <div className="mt-4 text-center">
            <TextButton tone="accent" onClick={() => (view.on ? drawMore() : void loadMore())}>
              {tr('Ver más', 'See more')}
            </TextButton>
          </div>
        )}
      </div>
      {!entries.length && <Status loading={!value} error={error} empty={find.q || chips.length || raw.length ? tr('Nada coincide', 'No matches') : tr('Aún no hay cambios', 'No changes yet')} />}
      {choosing && (
        <Sheet title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">{tr('Filtros', 'Filters')}</h2>} onClose={() => setChoosing(false)}>
          <div className="space-y-6">
            <Part label={tr('Qué cambió', 'What changed')}>
              <div className="flex flex-wrap gap-1.5">
                {GROUPS.map(([id, label]) => (
                  <Chip key={id} on={many(find.group).includes(id)} onClick={() => setFind({ ...find, q, group: flip(find.group, id) })}>
                    {label}
                  </Chip>
                ))}
              </div>
            </Part>
            {people.length > 0 && (
              <Part label={tr('Quién', 'Who')}>
                <div className="flex flex-wrap gap-1.5">
                  {people.map((name) => (
                    <Chip key={name} on={many(find.by).includes(name)} onClick={() => setFind({ ...find, q, by: flip(find.by, name) })}>
                      {name}
                    </Chip>
                  ))}
                </div>
              </Part>
            )}
            <div className="-ml-2.5">
              <TextButton onClick={() => setFind({ ...NO_AUDIT, q })}>{tr('Quitar filtros', 'Clear filters')}</TextButton>
            </div>
          </div>
        </Sheet>
      )}
      {open && <Detail e={open} target={target(open)} onClose={() => setOpen(null)} />}
    </>
  )
}

const auditHeads = (target: (e: Audited) => string): Head<Audited>[] => [
  { id: 'what', label: tr('Qué hizo', 'What'), by: done, name: (id) => GROUPS.find(([g]) => g === id)?.[1] ?? id },
  { id: 'target', label: tr('A qué', 'To what'), by: target, of: (e) => [target(e)] },
  { id: 'change', label: tr('Cambio', 'Change'), of: (e) => e.changes.map((c) => fieldName(e, c.field)) },
  { id: 'who', label: tr('Quién', 'Who'), by: who },
  { id: 'when', label: tr('Cuándo', 'When'), by: (e) => e.at, order: 'time' },
  { id: 'via', label: tr('Desde', 'From'), by: via, of: (e) => [via(e)] },
  { id: 'ip', label: 'IP', by: (e) => (e.via === 'cli' ? '' : e.ip), of: (e) => [e.via === 'cli' ? '' : e.ip] },
]
/** Una línea por cambio, como en Ataques; qué se hizo queda fijo. */
function Table({ days, heads, view, raw, pickOf, target, onOpen }: { days: [string, Audited[]][]; heads: Head<Audited>[]; view: View; /** Sin los filtros de los encabezados */ raw: Audited[]; /** Los filtros de la página */ pickOf: (id: string) => Pick | undefined; target: (e: Audited) => string; onOpen: (e: Audited) => void }) {
  const hidden = many(view.hidden)
  const [first, ...rest] = heads
  const columns = rest.filter((h) => !hidden.includes(h.id))
  const head = { heads, view, rows: raw }
  const cell = 'border-b border-fill/[.07] px-3 text-ink-2 group-hover:bg-fill/[.04] truncate'
  return (
    <SideScroll className="mt-1">
      <table className="w-full border-separate border-spacing-0 whitespace-nowrap text-left text-[13px]">
        <thead className="text-[12.5px] text-ink-3">
          <tr>
            <HeadCell {...head} h={first!} pick={pickOf('what')} stays className={`${FIXED} border-b border-fill/[.09] py-2 pr-4 font-normal`} />
            {columns.map((h) => (
              <HeadCell key={h.id} {...head} h={h} pick={pickOf(h.id)} className="border-b border-fill/[.09] px-3 py-2 font-normal" />
            ))}
          </tr>
        </thead>
        {days.map(([day, list]) => (
          <tbody key={day}>
            {day && <tr>
              <th scope="rowgroup" colSpan={columns.length + 1} className="border-b border-fill/[.09] pb-2 pt-5 text-[13px] font-semibold">
                <span className="sticky left-0">{day}</span>
              </th>
            </tr>}
            {list.map((e) => (
              <tr key={e.id} onClick={() => onOpen(e)} className="group cursor-pointer">
                <td className={`${FIXED} border-b border-fill/[.07] pr-4 group-hover:bg-[color-mix(in_srgb,var(--color-fill)_4%,var(--color-page))]`}>
                  {/* con el teclado se entra por aquí */}
                  <button type="button" onClick={(ev) => (ev.stopPropagation(), onOpen(e))} title={done(e)} aria-label={`${done(e)} ${target(e)}`} className="flex h-10 w-[150px] items-center gap-2.5 sm:w-[180px]">
                    <Mark move={moveOfAll(e)} className="h-[18px] w-[18px]" />
                    <span className="truncate">{done(e)}</span>
                  </button>
                </td>
                {!hidden.includes('target') && <td title={target(e)} className={`${cell} max-w-[220px] !text-ink font-medium`}>{target(e) || NONE}</td>}
                {!hidden.includes('change') && <td className={`${cell} max-w-[340px]`}><Changes e={e} /></td>}
                {!hidden.includes('who') && <td title={who(e)} className={`${cell} max-w-[180px]`}>{who(e)}</td>}
                {!hidden.includes('when') && <td title={fullDate(e.at)} className={cell}>
                  {moment(e.at)}
                </td>}
                {!hidden.includes('via') && <td title={via(e)} className={`${cell} max-w-[200px]`}>{via(e) || NONE}</td>}
                {!hidden.includes('ip') && <td className={cell}>{e.ip && e.via !== 'cli' ? <OnHover className="min-w-[150px]" actions={<Decide ip={e.ip} />}><Mono>{e.ip}</Mono> <IpScore ip={e.ip} className="pl-1" /></OnHover> : NONE}</td>}
              </tr>
            ))}
          </tbody>
        ))}
      </table>
    </SideScroll>
  )
}

function Detail({ e, target, onClose }: { e: Audited; target: string; onClose: () => void }) {
  const text = (field: string, v: unknown) =>
    field === 'code' && v ? <pre className="overflow-x-auto whitespace-pre-wrap break-words font-mono text-[12px] leading-[18px]">{String(v)}</pre> : show(field, v)
  return (
    <Sheet
      onClose={onClose}
      title={
        <h2 className="break-words text-[20px] font-bold leading-6 tracking-[-0.02em]">
          {done(e)} {target}
        </h2>
      }
    >
      <dl>
        <Prop label={tr('Quién', 'Who')}>{who(e)}</Prop>
        <Prop label={tr('Cuándo', 'When')}>{fullDate(e.at)}</Prop>
        {via(e) && <Prop label={tr('Desde', 'From')}>{via(e)}</Prop>}
        {e.ip && e.via !== 'cli' && <Prop label="IP"><Beside action={<Decide ip={e.ip} />}><Mono>{e.ip}</Mono> <IpScore ip={e.ip} className="pl-1" /></Beside></Prop>}
        {['block', 'unblock', 'trust', 'distrust'].includes(e.action) && <Prop label={tr('A qué', 'To what')}><Beside action={<Decide ip={e.target} />}><Mono>{e.target}</Mono> <IpScore ip={e.target} className="pl-1" /></Beside></Prop>}
        {e.all && <Prop label={tr('Dónde', 'Where')}>{tr('Todos los proyectos', 'Every project')}</Prop>}
      </dl>
      <div className="mt-6 space-y-5">
        {e.changes.map((c) => (
          <Part key={c.field} label={fieldName(e, c.field)} hint={moveOf(c) ? MOVES[moveOf(c)!].label.toLowerCase() : undefined}>
            <div className="space-y-1.5 text-[13.5px] leading-5">
              {c.from !== null && !(c.field === 'code' && c.from === '') && (
                <div className="flex gap-2.5 rounded-[10px] soft bg-bad/[.08] px-3 py-2">
                  <span className="sr-only">{tr('Antes', 'Before')}: </span>
                  <span aria-hidden className="font-semibold text-bad">−</span>
                  <div className="min-w-0 flex-1 break-words text-ink-2">{text(c.field, c.from)}</div>
                </div>
              )}
              {c.to !== null && !(c.field === 'code' && c.to === '') && (
                <div className="flex gap-2.5 rounded-[10px] soft bg-good/[.1] px-3 py-2">
                  <span className="sr-only">{tr('Después', 'After')}: </span>
                  <span aria-hidden className="font-semibold text-good">+</span>
                  <div className="min-w-0 flex-1 break-words">{text(c.field, c.to)}</div>
                </div>
              )}
            </div>
          </Part>
        ))}
      </div>
    </Sheet>
  )
}
