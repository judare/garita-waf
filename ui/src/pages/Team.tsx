import { useState, type FormEvent } from 'react'
import { api, type Agent, type Home, type Project, type Role } from '../api'
import { ago, plural, remaining } from '../format'
import { act, Field, Heading, Icon, List, Part, Row, Sheet, Status, TextButton, TextMenu, toast, useLoad } from '../kit'
import { tr } from '../lang'
import { Snippet } from './AddProject'

type Person = { id: string; email: string; role: Role; by: string; at: number; you: boolean }
type Invite = { id: string; email: string; role: Role; by: string; at: number; until: number }
type Team = { owner: string; /** Quien pregunta puede cambiarlo */ manages: boolean; people: Person[]; invites: Invite[] }

export const ROLES = [
  ['view', tr('Solo ve', 'View only'), tr('Tráfico, ataques y reglas, sin cambiar nada', 'Traffic, attacks and rules, without changing anything')],
  ['edit', tr('Ve y cambia', 'Can edit'), tr('También bloquea, confía y cambia las reglas', 'Can also block, trust and change the rules')],
  ['admin', tr('Administra', 'Admin'), tr('También invita y saca gente del equipo', 'Can also invite and remove people')],
] as const satisfies readonly (readonly [Role, string, string])[]
export const roleName = (role: Role) => ROLES.find(([r]) => r === role)![1]
const OPTIONS = ROLES.map(([role, name]) => [role, name] as const)

/** En la cuenta: cada proyecto y cuánta gente lo ve. Al tocar uno, su equipo. */
export function Teams({ home, reload }: { home: Home; reload: () => Promise<void> }) {
  const [open, setOpen] = useState<{ agent: Agent; project: Project } | null>(null)
  const all = home.agents.flatMap((agent) => (agent.apps ?? []).map((project) => ({ agent, project })))
  if (!all.length) return <Status loading={false} error={null} empty={tr('Aún no hay proyectos', 'No projects yet')} />
  return (
    <section>
      <p className="pb-4 pt-1.5 text-[13.5px] leading-5 text-ink-3">{tr('Invita a otros a un proyecto y elige qué pueden hacer. No ven los demás.', 'Invite others to a project and choose what they can do. They do not see the rest.')}</p>
      <div className="border-t border-fill/[.09]">
        {all.map(({ agent, project }) => (
          <button key={`${agent.id}/${project.id}`} type="button" onClick={() => setOpen({ agent, project })} className="flex w-full items-center gap-3 border-b border-fill/[.07] py-2.5 text-left transition-colors hover:bg-fill/[.025]">
            <Icon project={project} className="h-8 w-8 rounded-[9px] text-[14px]" />
            <span className="min-w-0 flex-1">
              <span className="block truncate text-[14.5px] font-medium leading-5">{project.name}</span>
              <span className="block truncate text-[12.5px] leading-5 text-ink-3">{agent.owner ? tr(`De ${agent.owner}`, `Owned by ${agent.owner}`) : agent.name}</span>
            </span>
            <span className="shrink-0 text-[13px] text-ink-3">{project.role && project.role !== 'admin' ? roleName(project.role) : (project.people ?? 1) > 1 ? plural(project.people!, tr('persona', 'person'), tr('personas', 'people')) : tr('Solo tú', 'Only you')}</span>
            <span aria-hidden className="text-ink-4">›</span>
          </button>
        ))}
      </div>
      {open && <TeamSheet {...open} home={home} reload={reload} onClose={() => setOpen(null)} />}
    </section>
  )
}

/** Quién lo ve, y con qué se invita a otros. */
export function TeamList({ agent, project, home, reload, onLeave }: { agent: Agent; project: Project; home: Home; reload: () => Promise<void>; onLeave?: () => void }) {
  const at = { agent: agent.id, app: project.id }
  const { value: team, error, reload: again } = useLoad<Team>('team', at, false)
  const [asking, setAsking] = useState<string | null>(null)
  const [inviting, setInviting] = useState(false)
  const change = async (action: string, data: object, done: string) => {
    const ok = await act(action, { ...at, ...data }, done)
    setAsking(null)
    if (ok) await Promise.all([again(), reload()])
    return ok
  }
  const leave = async () => {
    if (!(await act('team-remove', { ...at, id: team!.people.find((p) => p.you)!.id }, tr(`Saliste de ${project.name}`, `You left ${project.name}`)))) return
    onLeave?.()
    await reload()
  }
  const sure = (id: string, word: string, yes: () => void) =>
    asking === id ? (
      <span className="flex">
        <TextButton tone="bad" onClick={yes}>{tr(`Sí, ${word.toLowerCase()}`, `Yes, ${word.toLowerCase()}`)}</TextButton>
        <TextButton onClick={() => setAsking(null)}>{tr('No', 'No')}</TextButton>
      </span>
    ) : (
      <TextButton onClick={() => setAsking(id)}>{word}</TextButton>
    )
  if (!team) return <Status loading error={error} empty={null} />
  return (
    <div className="space-y-8">
      <section>
        <div className="flex min-h-8 items-center justify-between gap-3">
          <Heading>{tr('Quién lo ve', 'Who can see it')}</Heading>
          {team.manages && <TextButton tone="accent" onClick={() => setInviting(true)}>{tr('Invitar', 'Invite')}</TextButton>}
        </div>
        <div className="mt-2">
          <List>
            <Row>
              <Email email={team.owner} you={team.owner === home.email} />
              <span className="text-[13px] text-ink-3">{tr('Dueño', 'Owner')}</span>
            </Row>
            {team.people.map((p) => (
              <Row key={p.id}>
                <Email email={p.email} you={p.you} about={tr(`Entró ${ago(p.at)}, lo invitó ${p.by}`, `Joined ${ago(p.at)}, invited by ${p.by}`)} />
                {p.you ? (
                  <>
                    {asking !== p.id && <span className="text-[13px] text-ink-3">{roleName(p.role)}</span>}
                    {sure(p.id, tr('Salir', 'Leave'), () => void leave())}
                  </>
                ) : team.manages ? (
                  <>
                    {asking !== p.id && <TextMenu label={tr(`Permiso de ${p.email}`, `Access for ${p.email}`)} options={OPTIONS} value={p.role} onChange={(role) => void change('team-role', { id: p.id, role }, tr('Permiso cambiado', 'Access changed'))} />}
                    {sure(p.id, tr('Quitar', 'Remove'), () => void change('team-remove', { id: p.id }, tr(`${p.email} ya no lo ve`, `${p.email} can no longer see it`)))}
                  </>
                ) : (
                  <span className="text-[13px] text-ink-3">{roleName(p.role)}</span>
                )}
              </Row>
            ))}
          </List>
        </div>
      </section>
      {team.invites.length > 0 && (
        <section>
          <Heading>{tr('Sin aceptar', 'Pending')}</Heading>
          <div className="mt-2">
            <List>
              {team.invites.map((i) => (
                <Row key={i.id}>
                  <Email email={i.email} about={`${roleName(i.role)} · ${remaining(i.until)}`} />
                  {sure(i.id, tr('Cancelar', 'Cancel'), () => void change('team-cancel', { id: i.id }, tr('Esa invitación ya no sirve', 'That invitation no longer works')))}
                </Row>
              ))}
            </List>
          </div>
          <p className="pt-2 text-[12.5px] leading-5 text-ink-3">{tr('Para mandarla otra vez, invita al mismo correo: la anterior deja de servir.', 'To send it again, invite the same email: the previous one stops working.')}</p>
        </section>
      )}
      {inviting && <InviteSheet project={project} at={at} mail={home.mail} onDone={() => Promise.all([again(), reload()])} onClose={() => setInviting(false)} />}
    </div>
  )
}

export const TeamSheet = ({ onClose, ...p }: { agent: Agent; project: Project; home: Home; reload: () => Promise<void>; onClose: () => void }) => (
  <Sheet
    title={
      <>
        <h2 className="truncate text-[20px] font-bold tracking-[-0.02em]">{tr('Equipo', 'Team')}</h2>
        <p className="truncate pt-0.5 text-[13px] text-ink-3">{p.project.name}</p>
      </>
    }
    onClose={onClose}
  >
    <TeamList {...p} onLeave={onClose} />
  </Sheet>
)

const Email = ({ email, about, you }: { email: string; about?: string; you?: boolean }) => (
  <span className="min-w-0 flex-1">
    <span title={email} className="block truncate text-[14px]">
      {email}
      {you && <span className="text-ink-3"> · {tr('tú', 'you')}</span>}
    </span>
    {about && <span title={about} className="block truncate text-[12.5px] text-ink-3">{about}</span>}
  </span>
)

function InviteSheet({ project, at, mail, onDone, onClose }: { project: Project; at: { agent: string; app: string }; mail: boolean; onDone: () => Promise<unknown>; onClose: () => void }) {
  const [email, setEmail] = useState('')
  const [role, setRole] = useState<Role>('view')
  const [link, setLink] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const send = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    try {
      const said = await api<{ link?: string }>('team-invite', { ...at, email, role })
      setLink(said.link ?? null)
      toast(said.link ? tr('Invitación creada', 'Invitation created') : tr(`Le mandamos un correo a ${email.trim()}`, `We emailed ${email.trim()}`))
      setEmail('')
      await onDone()
      // el enlace hay que copiarlo; un correo ya salió
      if (!said.link) return onClose()
    } catch (err) {
      toast((err as Error).message, true)
    }
    setBusy(false)
  }
  return (
    <Sheet
      title={
        <>
          <h2 className="truncate text-[20px] font-bold tracking-[-0.02em]">{tr('Invitar', 'Invite')}</h2>
          <p className="truncate pt-0.5 text-[13px] text-ink-3">{project.name}</p>
        </>
      }
      onClose={onClose}
    >
      <form onSubmit={(e) => void send(e)} className="space-y-5">
        <Part label={tr('A quién', 'Who')}>
          <Field autoFocus type="email" aria-label={tr('Correo', 'Email')} placeholder={tr('correo@empresa.com', 'email@company.com')} value={email} onChange={(e) => setEmail(e.target.value)} className="w-full border-b border-fill/[.14]" />
        </Part>
        <div role="radiogroup" aria-label={tr('Qué puede hacer', 'What they can do')} className="grid gap-2">
          {ROLES.map(([id, name, about]) => (
            <button
              key={id}
              type="button"
              role="radio"
              aria-checked={role === id}
              onClick={() => setRole(id)}
              className={`rounded-[14px] px-4 py-2.5 text-left transition-[background-color,box-shadow] ${role === id ? 'soft bg-accent/10 shadow-[inset_0_0_0_1.5px_var(--accent)]' : 'bg-fill/[.035] shadow-[inset_0_0_0_.5px_var(--edge)] hover:bg-fill/[.07]'}`}
            >
              <span className="block text-[14px] font-medium leading-5">{name}</span>
              <span className="block text-[12.5px] leading-[18px] text-ink-3">{about}</span>
            </button>
          ))}
        </div>
        <div className="-ml-2.5">
          <TextButton submit tone="accent" disabled={busy || !email.trim()}>{busy ? tr('Un momento…', 'One moment…') : mail ? tr('Mandar invitación', 'Send invitation') : tr('Crear invitación', 'Create invitation')}</TextButton>
        </div>
        {link && (
          <div>
            <p className="text-[13px] leading-5 text-ink-2">{tr('Este panel no manda correos: pásale este enlace. Vence en 7 días.', 'This panel does not send emails: share this link. It expires in 7 days.')}</p>
            <Snippet label={tr('Enlace', 'Link')} lang="shell" text={link} />
          </div>
        )}
      </form>
    </Sheet>
  )
}
