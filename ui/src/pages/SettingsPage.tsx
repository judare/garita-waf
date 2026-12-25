import { useRef, useState, type ReactNode } from 'react'
import { canEdit, type Agent, type Home, type Project } from '../api'
import { act, Icon, PageTitle, Prop, TextButton, toast } from '../kit'
import { tr } from '../lang'
import { AlertsForm } from './Alerts'
import { TeamList } from './Team'

/** Lo del proyecto que no es de seguridad: cómo se ve, quién lo ve y de qué avisa. */
export function SettingsPage({ agent, project, home, reload, onLeave }: { agent: Agent; project: Project; home: Home; reload: () => Promise<void>; onLeave: () => void }) {
  return (
    <>
      <PageTitle>{tr('Configuración', 'Settings')}</PageTitle>
      <div className="mt-6">
        <Section title={tr('Proyecto', 'Project')}>
          <Photo agent={agent} project={project} reload={reload} />
          <dl className="mt-5 border-t border-fill/[.09]">
            <Prop label={tr('Nombre', 'Name')}>{project.name}</Prop>
            <Prop label={tr('Dominios', 'Domains')}>{project.hosts.join(', ')}</Prop>
            <Prop label={tr('Servidor', 'Server')}>
              {agent.name}
              {agent.owner && <span className="text-ink-3"> · {tr(`de ${agent.owner}`, `owned by ${agent.owner}`)}</span>}
            </Prop>
          </dl>
          <p className="pt-2.5 text-[12.5px] leading-5 text-ink-3">{tr('El nombre y los dominios se cambian en el archivo del proyecto, en su servidor.', "The name and domains are changed in the project's file, on its server.")}</p>
        </Section>
        <Section title={tr('Equipo', 'Team')} about={tr('Quién ve este proyecto y qué puede hacer. No ven los demás.', 'Who sees this project and what they can do. They do not see the rest.')}>
          <TeamList agent={agent} project={project} home={home} reload={reload} onLeave={onLeave} />
        </Section>
        {/* son del servidor, y los maneja su dueño */}
        {!agent.owner && (
          <Section title={tr('Avisos por correo', 'Email alerts')} about={tr(`Valen para todo el servidor ${agent.name}.`, `They apply to the whole ${agent.name} server.`)}>
            <AlertsForm home={home} projects={agent.apps ?? []} />
          </Section>
        )}
      </div>
    </>
  )
}

/** El título a un lado y lo suyo al otro; en el celular, uno debajo del otro. */
const Section = ({ title, about, children }: { title: string; about?: string; children: ReactNode }) => (
  <section aria-label={title} className="grid gap-x-12 gap-y-5 border-t border-fill/[.09] py-9 md:grid-cols-[230px_minmax(0,560px)]">
    <div>
      <h2 className="text-[17px] font-semibold tracking-[-0.02em]">{title}</h2>
      {about && <p className="pt-1 text-[13px] leading-5 text-ink-3">{about}</p>}
    </div>
    <div className="min-w-0">{children}</div>
  </section>
)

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
