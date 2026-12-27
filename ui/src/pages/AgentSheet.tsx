import { useEffect, useState } from 'react'
import { api, lookAt, type Agent, type Home } from '../api'
import { ago } from '../format'
import { act, Field, Part, Prop, Sheet, Switch, TextButton, toast } from '../kit'
import { INSTALLER, ROOT } from '../path'
import { tr } from '../lang'
import { Snippet } from './AddProject'
import { AlertsSheet } from './Alerts'
import { pending, UpdateSheet } from './UpdateSheet'

/** Conectado, o desde cuándo no. Sin conexión no es desprotegido: el WAF sigue solo. */
export const stateOf = (a: Agent) =>
  a.online ? tr('Conectado', 'Connected') : a.seen ? tr(`Sin conexión, visto ${ago(a.seen)}`, `Offline, seen ${ago(a.seen)}`) : tr('Falta instalarlo', 'Not installed yet')

export const Dot = ({ agent }: { agent: Agent }) => (
  <i aria-hidden className={`h-2 w-2 shrink-0 rounded-full ${agent.online ? 'bg-good' : agent.seen ? 'bg-bad' : 'bg-fill/25'}`} />
)

const title = (text: string) => <h2 className="truncate text-[20px] font-bold tracking-[-0.02em]">{text}</h2>
/** La dirección de este panel, sin la barra: es a donde se conecta. */
const HERE = (location.origin + ROOT).replace(/\/$/, '')

/** Lo que se corre en el servidor. La llave no se vuelve a mostrar. */
function Install({ keyText, agent }: { keyText: string; agent?: Agent }) {
  return (
    <div className="space-y-4">
      <div>
        <p className="text-[13.5px] leading-5 text-ink-2">{tr('Córrelo en tu servidor (Linux con systemd). Instala Garita o la actualiza, y la conecta aquí. La llave no se vuelve a mostrar.', 'Run it on your server (Linux with systemd). It installs or updates Garita and connects it here. The key will not be shown again.')}</p>
        <Snippet label={tr('Terminal', 'Terminal')} lang="shell" text={`curl -fsSL ${INSTALLER} \\\n  | sudo bash -s -- --url ${HERE} \\\n    --key ${keyText}`} />
      </div>
      <p className="text-[12.5px] leading-5 text-ink-3">{tr('El servidor se conecta hacia acá: no abre puertos. Tus datos se quedan en él; aquí solo pasan cuando los miras.', 'The server connects out to here: it opens no ports. Your data stays on it and only passes through here while you look at it.')}</p>
      <p role="status" className="flex items-center gap-2.5 text-[14px] font-medium">
        {agent?.online ? (
          <>
            <Dot agent={agent} /> {tr('Conectado', 'Connected')}
          </>
        ) : (
          <>
            <i aria-hidden className="h-2 w-2 animate-pulse rounded-full bg-warn" /> {tr('Esperando a que se conecte…', 'Waiting for it to connect…')}
          </>
        )}
      </p>
    </div>
  )
}

/** Mientras se espera algo del servidor, la lista se refresca seguido. */
function useSoon(on: boolean, reload: () => Promise<void>) {
  useEffect(() => {
    if (!on) return
    const id = setInterval(() => void reload(), 2500)
    return () => clearInterval(id)
  }, [on, reload])
}

export function AddAgent({ home, reload, onProject, onClose }: { home: Home; reload: () => Promise<void>; /** Ya conectado, a ponerle su primer proyecto */ onProject: (id: string) => void; onClose: () => void }) {
  const [name, setName] = useState('')
  const [made, setMade] = useState<{ id: string; key: string } | null>(null)
  const agent = home.agents.find((a) => a.id === made?.id)
  useSoon(!!made && !agent?.online, reload)
  const create = async () => {
    try {
      setMade(await api<{ id: string; key: string }>('add-agent', { name }))
      await reload()
    } catch (e) {
      toast((e as Error).message, true)
    }
  }
  return (
    <Sheet title={title(made ? name.trim() : tr('Agregar servidor', 'Add server'))} onClose={onClose}>
      {made ? (
        <>
          <Install keyText={made.key} agent={agent} />
          {agent?.online && (
            <div className="-ml-2.5 pt-2">
              <TextButton tone="accent" onClick={() => onProject(agent.id)}>{tr('Agregar su primer proyecto', 'Add its first project')}</TextButton>
            </div>
          )}
        </>
      ) : (
        <form onSubmit={(e) => (e.preventDefault(), void create())} className="space-y-6">
          <Part label={tr('Nombre', 'Name')}>
            <Field autoFocus maxLength={60} aria-label={tr('Nombre', 'Name')} placeholder={tr('Producción', 'Production')} value={name} onChange={(e) => setName(e.target.value)} className="w-full border-b border-fill/[.14]" />
          </Part>
          <p className="text-[13px] leading-5 text-ink-3">{tr('Uno por cada máquina donde instales Garita. Adentro puede cuidar varios proyectos.', 'One for each machine where you install Garita. Each can protect several projects.')}</p>
          <div className="-ml-2.5">
            <TextButton submit tone="accent" disabled={!name.trim()}>{tr('Crear su llave', 'Create its key')}</TextButton>
          </div>
        </form>
      )}
    </Sheet>
  )
}

export function AgentSheet({ agent, home, reload, onClose }: { agent: Agent; home: Home; reload: () => Promise<void>; onClose: () => void }) {
  const [name, setName] = useState(agent.name)
  const [key, setKey] = useState<string | null>(null)
  const [asking, setAsking] = useState<'key' | 'remove' | null>(null)
  const [alerts, setAlerts] = useState(false)
  const [updating, setUpdating] = useState(false)
  const next = pending(agent, home)
  useSoon(key !== null && !agent.online, reload)
  const { id } = agent
  const save = async (action: string, data: object, done: string) => {
    if (await act(action, { id, ...data }, done)) await reload()
  }
  const newKey = async () => {
    try {
      setKey((await api<{ key: string }>('new-key', { id })).key)
      await reload()
    } catch (e) {
      toast((e as Error).message, true)
    }
  }
  if (key) {
    return (
      <Sheet title={title(agent.name)} onClose={onClose}>
        <Install keyText={key} agent={agent} />
      </Sheet>
    )
  }
  return (
    <Sheet
      title={title(agent.name)}
      onClose={onClose}
      footer={
        <span className="-ml-2.5 flex flex-wrap gap-1">
          {asking === 'remove' ? (
            <>
              <TextButton tone="bad" onClick={() => void save('remove-agent', {}, tr('Servidor quitado', 'Server removed')).then(onClose)}>{tr('Sí, quitar', 'Yes, remove')}</TextButton>
              <TextButton onClick={() => setAsking(null)}>{tr('No', 'No')}</TextButton>
            </>
          ) : (
            <TextButton tone="bad" onClick={() => setAsking('remove')}>{tr('Quitar servidor', 'Remove server')}</TextButton>
          )}
        </span>
      }
    >
      <div className="space-y-7">
        <div>
          <Prop label={tr('Estado', 'Status')}>
            <span className="inline-flex items-center gap-2">
              <Dot agent={agent} /> {stateOf(agent)}
            </span>
          </Prop>
          {agent.version && (
            <Prop label={tr('Versión', 'Version')}>
              <span className="flex items-center justify-between gap-3">
                <span>
                  {agent.version}
                  {next ? <span className="text-warn"> · {tr(`salió la ${next}`, `${next} is out`)}</span> : home.latest && <span className="text-ink-3"> · {tr('la última', 'the latest')}</span>}
                </span>
                {next && <span className="-my-2 -mr-2.5"><TextButton tone="accent" onClick={() => setUpdating(true)}>{tr('Actualizar', 'Update')}</TextButton></span>}
              </span>
            </Prop>
          )}
        </div>
        {!agent.online && agent.seen > 0 && (
          <div>
            <p className="text-[13.5px] leading-5 text-ink-2">{tr('Tus proyectos siguen protegidos si el WAF está prendido: esto es solo su conexión con el panel. Míralo en el servidor:', 'Your projects stay protected if the WAF is running: this is only its connection to the panel. Check it on the server:')}</p>
            <Snippet label={tr('Terminal', 'Terminal')} lang="shell" text={'sudo systemctl status waf waf-cloud\nsudo journalctl -u waf-cloud -n 20'} />
          </div>
        )}
        <form onSubmit={(e) => (e.preventDefault(), void save('rename-agent', { name }, tr('Nombre cambiado', 'Name changed')))}>
          <Part label={tr('Nombre', 'Name')}>
            <span className="flex items-center gap-2 border-b border-fill/[.14]">
              <Field maxLength={60} aria-label={tr('Nombre', 'Name')} value={name} onChange={(e) => setName(e.target.value)} className="flex-1" />
              {name.trim() && name.trim() !== agent.name && <TextButton submit tone="accent">{tr('Guardar', 'Save')}</TextButton>}
            </span>
          </Part>
        </form>
        {home.mail && (
          <div className="space-y-3">
            <Switch on={agent.watch} onChange={(watch) => void save('watch-agent', { watch }, watch ? tr('Te avisamos si se desconecta', 'We will tell you if it goes offline') : tr('Sin ese aviso', 'That alert is off'))}>
              {tr('Avisarme si se desconecta', 'Tell me if it goes offline')}
              <span className="block text-[12.5px] text-ink-3">{tr('Un correo si pasa 5 minutos sin conectarse', 'An email after 5 minutes without a connection')}</span>
            </Switch>
            {agent.online && (
              <div className="-ml-2.5">
                <TextButton tone="accent" onClick={() => (lookAt(id), setAlerts(true))}>{tr('Avisos de ataques', 'Attack alerts')}</TextButton>
              </div>
            )}
          </div>
        )}
        <Part label={tr('Llave', 'Key')}>
          <p className="text-[13px] leading-5 text-ink-3">{tr('Si se filtró o cambias de máquina, saca otra. La de ahora deja de servir al instante, y hay que correr el instalador con la nueva.', 'If it leaked or you are moving to another machine, get a new one. The current one stops working right away, and the installer must be run with the new one.')}</p>
          <div className="-ml-2.5 pt-1">
            {asking === 'key' ? (
              <>
                <TextButton tone="bad" onClick={() => void newKey()}>{tr('Sí, cambiarla', 'Yes, replace it')}</TextButton>
                <TextButton onClick={() => setAsking(null)}>{tr('No', 'No')}</TextButton>
              </>
            ) : (
              <TextButton tone="accent" onClick={() => setAsking('key')}>{tr('Sacar otra llave', 'Get a new key')}</TextButton>
            )}
          </div>
        </Part>
        {asking === 'remove' && <p className="text-[13px] leading-5 text-ink-2">{tr('Deja de verse aquí y su llave deja de servir. En el servidor, Garita sigue protegiendo con los ajustes que tiene.', 'It disappears from here and its key stops working. On the server, Garita keeps protecting with its current settings.')}</p>}
      </div>
      {updating && <UpdateSheet agent={agent} home={home} reload={reload} onClose={() => setUpdating(false)} />}
      {alerts && <AlertsSheet home={home} projects={agent.apps ?? []} onClose={() => setAlerts(false)} />}
    </Sheet>
  )
}
