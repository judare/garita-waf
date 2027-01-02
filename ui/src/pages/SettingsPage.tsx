import { useRef, useState, type ReactNode } from 'react'
import { canEdit, type Agent, type Home, type Project } from '../api'
import { act, Hint, Icon, Locked, PageTitle, Prop, Segmented, Setting, TextButton, toast } from '../kit'
import { tr } from '../lang'
import { to } from '../path'
import { AlertMails, AlertsForm } from './Alerts'
import { TeamList } from './Team'
import { CodeForm, MemoryList } from './ProjectCode'

const TABS = [
  ['proyecto', tr('Proyecto', 'Project')],
  ['equipo', tr('Equipo', 'Team')],
  ['avisos', tr('Avisos', 'Alerts')],
  ['codigo', tr('Código', 'Code')],
  ['memoria', tr('Memoria', 'Memory')],
] as const

/** Lo del proyecto que no es de seguridad, por pestañas: cómo se ve, quién lo ve y de qué avisa. */
export function SettingsPage({ part, agent, project, home, reload, onLeave }: { /** `/app/<servidor>/tienda/configuracion/<pestaña>` */ part: string; agent: Agent; project: Project; home: Home; reload: () => Promise<void>; onLeave: () => void }) {
  // los avisos son del servidor, y los maneja su dueño
  // el código ve cada solicitud en claro: también es solo de su dueño
  const fits = (id: string) => (id === 'avisos' ? !agent.owner : id === 'codigo' ? !agent.owner && project.proxied : id === 'memoria' ? canEdit() : true)
  const tabs = TABS.filter(([id]) => fits(id))
  const tab = tabs.find(([id]) => id === part)?.[0] ?? 'proyecto'
  return (
    <div className="max-w-[620px]">
      <PageTitle>{tr('Configuración', 'Settings')}</PageTitle>
      <nav aria-label={tr('Configuración', 'Settings')} className="mt-5 flex gap-6 overflow-x-auto overflow-y-hidden border-b border-fill/[.1] text-[14px] [scrollbar-width:none]">
        {tabs.map(([id, label]) => (
          <a key={id} href={to(`${agent.id}/${project.id}/configuracion/${id}`)} aria-current={id === tab ? 'page' : undefined} className={`-mb-px shrink-0 border-b-2 py-3 transition-colors focus-visible:text-accent focus-visible:outline-none ${id === tab ? 'border-ink font-semibold text-ink' : 'border-transparent text-ink-3 hover:text-ink'}`}>
            {label}
          </a>
        ))}
      </nav>
      <div key={tab} className="pt-6">
        {tab === 'proyecto' && (
          <>
            <Photo agent={agent} project={project} reload={reload} />
            <dl className="mt-6 border-t border-fill/[.09]">
              <Prop label={tr('Nombre', 'Name')}>{project.name}</Prop>
              <Prop label={tr('Dominios', 'Domains')}>{project.hosts.join(', ')}</Prop>
              <Prop label={tr('Servidor', 'Server')}>
                {agent.name}
                {agent.owner && <span className="text-ink-3"> · {tr(`de ${agent.owner}`, `owned by ${agent.owner}`)}</span>}
              </Prop>
            </dl>
            <p className="pt-2.5 text-[12.5px] leading-5 text-ink-3">{tr('El nombre y los dominios se cambian en el archivo del proyecto, en su servidor.', "The name and domains are changed in the project's file, on its server.")}</p>
            {project.proxied && <Decides project={project} reload={reload} />}
          </>
        )}
        {tab === 'equipo' && (
          <>
            <About>{tr('Quién ve este proyecto y qué puede hacer. No ven los demás.', 'Who sees this project and what they can do. They do not see the rest.')}</About>
            <TeamList agent={agent} project={project} home={home} reload={reload} onLeave={onLeave} />
          </>
        )}
        {tab === 'codigo' && <CodeForm app={project.id} />}
        {tab === 'memoria' && <MemoryList app={project.id} />}
        {tab === 'avisos' && (
          <>
            {home.mail && <AlertMails agent={agent.id} project={project} />}
            <About>{tr(`Lo de abajo vale para todo el servidor ${agent.name}.`, `What follows applies to the whole ${agent.name} server.`)}</About>
            <AlertsForm home={home} projects={agent.apps ?? []} />
          </>
        )}
      </div>
    </div>
  )
}

/** Qué hace cuando no puede decidir bien. */
function Decides({ project: p, reload }: { project: Project; reload: () => Promise<void> }) {
  const set = async (change: Partial<Pick<Project, 'on_failure' | 'block_reach'>>) => {
    if (await act('set-app', { id: p.id, ...change }, tr('Guardado', 'Saved'))) await reload()
  }
  const FAILS = [['pass', tr('Pasa', 'Gets in')], ['reject', tr('No pasa', 'Rejected')]] as const
  const REACH = [['user', tr('Usuarios', 'Users')], ['customer', tr('Cliente', 'Customer')]] as const
  return (
    <div className="mt-6 border-t border-fill/[.09] pt-2">
      <Locked>
        <Setting
          label={
            <>
              {tr('Si algo falla', 'If something fails')}
              <Hint label={tr('Si algo falla', 'If something fails')}>{tr('Cuando el código del proyecto falla, o tu app no contesta de quién es la sesión. «No pasa» responde 503.', "When the project's code fails, or your app does not say whose session it is. “Rejected” answers 503.")}</Hint>
            </>
          }
        >
          <Segmented small label={tr('Si algo falla', 'If something fails')} options={FAILS} value={p.on_failure} onChange={(on_failure) => void set({ on_failure })} />
        </Setting>
        {p.identity && (
          <Setting
            label={
              <>
                {tr('Al bloquear una IP, también a', 'When an IP is blocked, also')}
                <Hint label={tr('A quién se lleva el bloqueo', 'Who the block takes')}>{tr('Usuarios: los que se vieron en esa IP. Cliente: todos los del cliente que la usó de último, desde cualquier IP.', 'Users: those seen on that IP. Customer: everyone from the customer who used it last, from any IP.')}</Hint>
              </>
            }
          >
            <Segmented small label={tr('A quién se lleva el bloqueo', 'Who the block takes')} options={REACH} value={p.block_reach} onChange={(block_reach) => void set({ block_reach })} />
          </Setting>
        )}
      </Locked>
    </div>
  )
}

const About = ({ children }: { children: ReactNode }) => <p className="pb-6 text-[13.5px] leading-5 text-ink-3">{children}</p>

/** Se ve chica: con esto sobra, también en pantallas densas. */
const SIDE = 192

/** Cualquier imagen que abra el navegador, reducida y en base64: lo que se sube nunca es el archivo original. */
async function shrink(file: File): Promise<string> {
  const url = URL.createObjectURL(file)
  try {
    const img = new Image()
    img.src = url
    await img.decode()
    // un SVG puede no decir cuánto mide
    const [w, h] = [img.naturalWidth || SIDE, img.naturalHeight || SIDE]
    const scale = Math.min(1, SIDE / Math.max(w, h))
    const canvas = document.createElement('canvas')
    canvas.width = Math.max(1, Math.round(w * scale))
    canvas.height = Math.max(1, Math.round(h * scale))
    canvas.getContext('2d')!.drawImage(img, 0, 0, canvas.width, canvas.height)
    // Safari no hace WebP y entrega PNG; una foto en PNG puede pesar de más
    const first = canvas.toDataURL('image/webp', 0.88)
    const data = first.length < 50_000 ? first : canvas.toDataURL('image/jpeg', 0.85)
    return data.slice(data.indexOf(',') + 1)
  } finally {
    URL.revokeObjectURL(url)
  }
}

/** Con qué se reconoce en el panel. Vive en el cloud: el servidor no se entera. */
function Photo({ agent, project, reload }: { agent: Agent; project: Project; reload: () => Promise<void> }) {
  const input = useRef<HTMLInputElement>(null)
  const [busy, setBusy] = useState(false)
  const save = async (image: string | null, done: string) => {
    if (await act('set-icon', { agent: agent.id, app: project.id, image }, done)) await reload()
  }
  const pick = async (file?: File) => {
    if (!file || busy || !canEdit()) return
    setBusy(true)
    const image = await shrink(file).catch(() => null)
    if (image) await save(image, tr('Foto cambiada', 'Photo changed'))
    else toast(tr('Ese archivo no es una imagen que se pueda abrir', 'That file is not an image that can be opened'), true)
    setBusy(false)
  }
  return (
    <div className="flex items-center gap-5" onDragOver={(e) => e.preventDefault()} onDrop={(e) => (e.preventDefault(), void pick(e.dataTransfer.files[0]))}>
      <Icon project={project} className="h-[72px] w-[72px] rounded-[18px] text-[28px]" />
      <div className="min-w-0">
        <p className="text-[14px] font-medium leading-5">{tr('Foto', 'Photo')}</p>
        <p className="text-[12.5px] leading-5 text-ink-3">{project.photo ? tr('La ven todos los de este proyecto.', 'Everyone on this project sees it.') : canEdit() ? tr('La de su sitio, si tiene. Puedes poner otra.', "Its site's icon, if it has one. You can set another.") : tr('La de su sitio, si tiene.', "Its site's icon, if it has one.")}</p>
        <input ref={input} type="file" accept="image/*" hidden onChange={(e) => (void pick(e.target.files?.[0]), (e.target.value = ''))} />
        <div className="-ml-2.5 flex gap-1">
          <TextButton edits tone="accent" disabled={busy} onClick={() => input.current?.click()}>{busy ? tr('Un momento…', 'One moment…') : project.photo ? tr('Cambiar', 'Change') : tr('Subir foto', 'Upload photo')}</TextButton>
          {project.photo && <TextButton edits disabled={busy} onClick={() => void save(null, tr('Volvió la de siempre', 'Back to the original'))}>{tr('Quitar', 'Remove')}</TextButton>}
        </div>
      </div>
    </div>
  )
}
