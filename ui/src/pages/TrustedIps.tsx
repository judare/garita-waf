import { useState, type FormEvent } from 'react'
import type { AccountRow, AccountTrust, By, Group, Trusted } from '../api'
import { download } from '../csv'
import { fullDate, plural } from '../format'
import { AccountSheet, type AccountId } from './AccountSheet'
import { act, Download, Field, Mono, PageTitle, Part, Prop, Segmented, Sheet, Status, Summary, TextButton, useLoad, useSolo } from '../kit'
import { tr } from '../lang'

type Loose = Trusted['trusted'][number]

/** Quién entra sin que lo revisen, o a qué rutas: una sola lista, sean grupos o IP sueltas. */
export function TrustedIps({ app, accounts }: { app: string; /** La app dice de quién es cada sesión */ accounts: boolean }) {
  const { value, error, reload } = useLoad<Trusted>('trusted', { app })
  const solo = useSolo()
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
    void reload()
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
                    ...value!.groups.flatMap((g) => g.members.map((m) => [m.ip, m.note, g.name, g.full ? tr('Todo, sin revisión', 'Everything, unchecked') : tr('Rutas que lo piden', 'Routes that ask for it'), ...where(g.all)])),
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
        <div className="mt-8 border-t border-fill/[.09]">
          {value.groups.map((g) => (
            <Who
              key={g.id}
              name={g.name}
              ips={g.members.map((m) => m.ip)}
              full={g.full}
              solo={solo}
              routes={g.routes}
              all={g.all}
              onOpen={() => setEditing(g)}
            />
          ))}
          {value.trusted.map((t) => (
            <Who key={t.ip} name={t.note || t.ip} ips={[t.ip]} full solo={solo} routes={0} all={t.all} onOpen={() => setOpen(t)} />
          ))}
          {value.accounts.map((a) => (
            <TrustedAccount key={`${a.by} ${a.id}`} account={a} solo={solo} onOpen={() => setSeeing({ by: a.by, id: a.id, name: a.name })} />
          ))}
          {empty && <p className="py-3.5 text-[14px] text-ink-3">{tr('Nadie todavía. Agrega tu oficina, un proveedor o tu propia IP.', 'No one yet. Add your office, a supplier or your own IP.')}</p>}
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
              <Mono>{open.ip}</Mono>
            </Prop>
            <Prop label={tr('Entra a', 'Access to')}>{tr('Todo, sin revisión', 'Everything, unchecked')}</Prop>
            {!solo && <Prop label={tr('Sirve en', 'Valid on')}>{open.all ? tr('Todos los proyectos', 'All projects') : tr('Este proyecto', 'This project')}</Prop>}
            <Prop label={tr('Desde', 'Since')}>{fullDate(open.at)}</Prop>
          </dl>
          <div className="-ml-2.5 mt-4">
            <TextButton edits tone="bad" onClick={() => void remove(open.ip)}>
              {tr('Quitar la confianza', 'Stop trusting it')}
            </TextButton>
          </div>
        </Sheet>
      )}
      {adding && <AddAccount app={app} trusted={value?.accounts ?? []} onDone={() => void reload()} onClose={() => setAdding(false)} />}
      {seeing && <AccountSheet app={app} account={seeing} onChange={() => void reload()} onClose={() => setSeeing(null)} />}
      {editing && (
        <GroupSheet
          app={app}
          group={typeof editing === 'string' ? null : editing}
          start={editing === 'me' ? value?.you : undefined}
          you={value?.you}
          onDone={() => void reload()}
          onClose={() => setEditing(null)}
        />
      )}
    </>
  )
}

const byName = (by: By) => (by === 'user' ? tr('Usuario', 'User') : tr('Cliente', 'Customer'))

const TrustedAccount = ({ account: a, solo, onOpen }: { account: AccountTrust; solo: boolean; onOpen: () => void }) => (
  <button type="button" onClick={onOpen} className="flex w-full items-center gap-4 border-b border-fill/[.07] py-3.5 text-left transition-colors hover:bg-fill/[.025]">
    <span aria-hidden className="grid h-9 w-9 shrink-0 place-items-center rounded-full bg-accent/12 text-[15px] font-semibold uppercase text-accent">{(a.name ?? a.id)[0]}</span>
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
  const row = 'flex w-full items-center gap-3 border-b border-fill/[.07] py-2.5 text-left text-[14px] transition-colors hover:bg-fill/[.03]'
  return (
    <Sheet title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">{tr('Agregar a confianza', 'Add to trust')}</h2>} onClose={onClose}>
      <div className="space-y-5">
        <p className="text-[13px] leading-5 text-ink-3">
          {tr('No se revisa ni se bloquea, use la IP que use. No abre las rutas que son solo de unos grupos. Si le roban la sesión, tampoco se revisa a quien la use.', 'Never checked or blocked, whatever IP it uses. It does not open routes reserved for groups. If its session is stolen, whoever uses it is not checked either.')}
        </p>
        <Segmented small label={tr('Qué es', 'What it is')} options={[['customer', tr('Cliente', 'Customer')], ['user', tr('Usuario', 'User')]]} value={by} onChange={setBy} />
        <Field autoFocus type="search" className="w-full border-b border-fill/[.14]" placeholder={tr('Buscar nombre o ID', 'Search name or ID')} value={q} onChange={(e) => setQ(e.target.value)} />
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

const Who = (p: { name: string; ips: string[]; full: boolean; routes: number; all: boolean; solo: boolean; onOpen: () => void }) => (
  <button
    type="button"
    onClick={p.onOpen}
    className="flex w-full items-center gap-4 border-b border-fill/[.07] py-3.5 text-left transition-colors hover:bg-fill/[.025]"
  >
    <span aria-hidden className="grid h-9 w-9 shrink-0 place-items-center rounded-full bg-fill/[.09] text-[15px] text-ink-2 font-semibold uppercase">
      {/^[\d:]/.test(p.name) ? '#' : p.name[0]}
    </span>
    <span className="min-w-0 flex-1">
      <span className="block truncate text-[15px] font-medium leading-6 tracking-[-0.01em]">{p.name}</span>
      <span className="block truncate text-[13px] leading-5 text-ink-3">
        <Mono>{p.ips.slice(0, 3).join('  ') || tr('Sin IP', 'No IPs')}</Mono>
        {p.ips.length > 3 && tr(` y ${p.ips.length - 3} más`, ` and ${p.ips.length - 3} more`)}
      </span>
    </span>
    <span className="shrink-0 text-right text-[13px] leading-5">
      <span className={`block ${p.full ? 'text-good' : p.routes ? 'text-ink' : 'text-ink-3'}`}>
        {p.full ? tr('Entra a todo', 'Full access') : p.routes ? plural(p.routes, tr('ruta', 'route'), tr('rutas', 'routes')) : tr('Sin rutas', 'No routes')}
      </span>
      {!p.solo && <span className="block text-ink-3">{p.all ? tr('Todos los proyectos', 'All projects') : tr('Este proyecto', 'This project')}</span>}
    </span>
  </button>
)

/** `190.1.2.3 Oficina` por línea. */
const toText = (g: Group | null) => g?.members.map((m) => `${m.ip} ${m.note}`.trim()).join('\n') ?? ''
const toMembers = (text: string) =>
  text
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => ({ ip: l.split(/[\s,;]+/)[0] ?? '', note: l.replace(/^\S+\s*/, '') }))

/** Crear o cambiar un grupo. También se abre encima de los ajustes de una ruta. */
export function GroupSheet(p: {
  app: string
  group: Group | null
  you?: string
  /** IP con la que empieza uno nuevo */
  start?: string
  onDone: () => void
  onClose: () => void
}) {
  const { group } = p
  const solo = useSolo()
  const [name, setName] = useState(group?.name ?? '')
  const [text, setText] = useState(p.start ?? toText(group))
  const [full, setFull] = useState(group?.full ?? !!p.start)
  const [all, setAll] = useState(group?.all ?? false)
  const mine = p.you && !toMembers(text).some((m) => m.ip === p.you) ? p.you : null

  const finish = (ok: boolean) => {
    if (!ok) return
    p.onDone()
    p.onClose()
  }
  const save = async (e: FormEvent) => {
    e.preventDefault()
    finish(await act('set-group', { app: p.app, id: group?.id, name, full, all, members: toMembers(text) }, tr('Grupo guardado', 'Group saved')))
  }
  return (
    <Sheet
      title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">{group ? group.name : tr('Grupo nuevo', 'New group')}</h2>}
      onClose={p.onClose}
    >
      <form onSubmit={save} className="space-y-6">
        <Part label={tr('Nombre', 'Name')}>
          <Field
            autoFocus={!group}
            className="w-full border-b border-fill/[.14]"
            placeholder={tr('Oficina', 'Office')}
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </Part>
        <Part label={tr('IP o rangos', 'IPs or ranges')} hint={tr('uno por línea; después, de quién es', 'one per line, followed by whose it is')}>
          <textarea
            aria-label={tr('IP o rangos', 'IPs or ranges')}
            rows={6}
            spellCheck={false}
            placeholder={tr('190.1.2.3 Ana\n10.20.0.0/16 Oficina', '190.1.2.3 Ana\n10.20.0.0/16 Office')}
            value={text}
            onChange={(e) => setText(e.target.value)}
            className="block w-full resize-y rounded-[12px] bg-fill/[.06] px-3.5 py-3 font-mono text-[13px] leading-6 outline-none placeholder:text-ink-4 focus:bg-fill/[.09]"
          />
          {mine && (
            <div className="-ml-2.5 pt-1">
              <TextButton edits tone="accent" onClick={() => setText(tr(`${text.trimEnd()}${text.trim() ? '\n' : ''}${mine} Yo`, `${text.trimEnd()}${text.trim() ? '\n' : ''}${mine} Me`))}>
                {tr('Agregar la mía', 'Add mine')}
              </TextButton>
            </div>
          )}
        </Part>
        <Part label={tr('Cuánta confianza', 'How much trust')}>
          <Segmented
            small
            label={tr('Cuánta confianza', 'How much trust')}
            options={[
              ['some', tr('Rutas que elija', 'Routes I choose')],
              ['full', tr('Total', 'Full')],
            ]}
            value={full ? 'full' : 'some'}
            onChange={(v) => setFull(v === 'full')}
          />
          <p className="pt-2 text-[13px] leading-5 text-ink-3">
            {full
              ? tr('Entra a todo. Nunca se revisa ni se bloquea.', 'Gets in everywhere. Never checked or blocked.')
              : tr('Entra a las rutas donde pongas este grupo. Se le sigue revisando todo.', 'Gets into the routes where you add this group. Everything is still checked.')}
          </p>
        </Part>
        {!solo && (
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
        )}
        <div className="-ml-2.5 flex flex-wrap items-center gap-1">
          <TextButton edits submit tone="accent">
            {tr('Guardar', 'Save')}
          </TextButton>
          {group && (
            <TextButton
              edits
              tone="bad"
              onClick={() => void act('remove-group', { app: p.app, id: group.id }, tr(`${group.name} eliminado`, `${group.name} deleted`)).then(finish)}
            >
              {tr('Eliminar', 'Delete')}
            </TextButton>
          )}
        </div>
        {group && group.routes > 0 && (
          <p className="text-[13px] leading-5 text-ink-3">
            {tr(
              `Lo ${group.routes === 1 ? 'usa' : 'usan'} ${plural(group.routes, 'ruta', 'rutas')}. Si lo eliminas, su gente deja de entrar ahí.`,
              `Used by ${plural(group.routes, 'route', 'routes')}. If you delete it, its people lose access there.`,
            )}
          </p>
        )}
      </form>
    </Sheet>
  )
}
