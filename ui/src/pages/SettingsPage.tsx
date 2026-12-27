import { useRef, useState, type ReactNode } from 'react'
import { canEdit, type Agent, type Home, type Project } from '../api'
import { act, Icon, PageTitle, Prop, TextButton, toast } from '../kit'
import { tr } from '../lang'
import { AlertsForm } from './Alerts'
import { TeamList } from './Team'

const TABS = [
  ['proyecto', tr('Proyecto', 'Project')],
  ['equipo', tr('Equipo', 'Team')],
  ['avisos', tr('Avisos', 'Alerts')],
] as const

/** Lo del proyecto que no es de seguridad, por pestañas: cómo se ve, quién lo ve y de qué avisa. */
export function SettingsPage({ part, agent, project, home, reload, onLeave }: { /** `/app/<servidor>/tienda/configuracion/<pestaña>` */ part: string; agent: Agent; project: Project; home: Home; reload: () => Promise<void>; onLeave: () => void }) {
  // los avisos son del servidor, y los maneja su dueño
  const tabs = TABS.filter(([id]) => id !== 'avisos' || !agent.owner)
  const tab = tabs.find(([id]) => id === part)?.[0] ?? 'proyecto'
  return (
    <div className="max-w-[620px]">
      <PageTitle>{tr('Configuración', 'Settings')}</PageTitle>
      <nav aria-label={tr('Configuración', 'Settings')} className="mt-5 flex gap-6 overflow-x-auto overflow-y-hidden border-b border-fill/[.1] text-[14px] [scrollbar-width:none]">
        {tabs.map(([id, label]) => (
          <a key={id} href={`#${agent.id}/${project.id}/configuracion/${id}`} aria-current={id === tab ? 'page' : undefined} className={`-mb-px shrink-0 border-b-2 py-3 transition-colors focus-visible:text-accent focus-visible:outline-none ${id === tab ? 'border-ink font-semibold text-ink' : 'border-transparent text-ink-3 hover:text-ink'}`}>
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
          </>
        )}
        {tab === 'equipo' && (
          <>
            <About>{tr('Quién ve este proyecto y qué puede hacer. No ven los demás.', 'Who sees this project and what they can do. They do not see the rest.')}</About>
            <TeamList agent={agent} project={project} home={home} reload={reload} onLeave={onLeave} />
          </>
        )}
        {tab === 'avisos' && (
          <>
            <About>{tr(`Llegan por correo y valen para todo el servidor ${agent.name}.`, `They arrive by email and apply to the whole ${agent.name} server.`)}</About>
            <AlertsForm home={home} projects={agent.apps ?? []} />
          </>
        )}
      </div>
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
