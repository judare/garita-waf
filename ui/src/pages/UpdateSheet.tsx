import { useEffect } from 'react'
import type { Agent, Home } from '../api'
import { Sheet } from '../kit'
import { tr } from '../lang'
import { INSTALLER } from '../path'
import { Snippet } from './AddProject'

const NOTES = INSTALLER.replace('/download/install.sh', '')

/** ¿`a` es anterior a `b`? `1.9.0` lo es de `1.10.0`. */
const older = (a: string, b: string) => {
  const [x, y] = [a, b].map((v) => v.split('.').map(Number))
  const i = y!.findIndex((n, k) => n !== (x![k] ?? 0))
  return i >= 0 && (x![i] ?? 0) < y![i]!
}

/** La versión que le falta a un servidor; `null` si está al día, no se sabe o es de otro. */
export const pending = (agent: Agent, { latest }: Home) => (latest && !agent.owner && agent.version && older(agent.version, latest) ? latest : null)

/** Cómo se actualiza: lo corre quien administra el servidor. El panel no puede instalar nada allá. */
export function UpdateSheet({ agent, home, reload, onClose }: { agent: Agent; home: Home; reload: () => Promise<void>; onClose: () => void }) {
  const next = pending(agent, home)
  // al reiniciar se desconecta un momento: ahí tampoco se sabe su versión
  const done = agent.online && !!agent.version && !next
  useEffect(() => {
    if (done) return
    const id = setInterval(() => void reload(), 2500)
    return () => clearInterval(id)
  }, [done, reload])
  return (
    <Sheet
      title={
        <>
          <h2 className="truncate text-[20px] font-bold tracking-[-0.02em]">{tr(`Actualizar ${agent.name}`, `Update ${agent.name}`)}</h2>
          {next && (
            <p className="pt-1 text-[13px] leading-5 text-ink-3">
              {tr(`De la ${agent.version} a la ${next}`, `From ${agent.version} to ${next}`)} ·{' '}
              <a href={NOTES} target="_blank" rel="noreferrer" className="text-accent hover:underline">
                {tr('Qué trae', "What's new")}
              </a>
            </p>
          )}
        </>
      }
      onClose={onClose}
    >
      <div className="space-y-5 text-[13.5px] leading-5 text-ink-2">
        <div>
          <p>{tr('Entra a ese servidor por SSH y corre:', 'Connect to that server over SSH and run:')}</p>
          <Snippet label={tr('Terminal', 'Terminal')} lang="shell" text="sudo garita update" />
        </div>
        <ul className="list-disc space-y-1.5 pl-4 marker:text-ink-4">
          <li>{tr('Tus ajustes, reglas, bloqueos e historial se quedan como están.', 'Your settings, rules, blocks and history stay as they are.')}</li>
          <li>{tr('No corta a nadie: el nuevo recibe los puertos del que está corriendo. Lo que llegue en ese momento espera uno o dos segundos.', 'It cuts nobody off: the new one takes over the ports of the one running. What arrives at that moment waits a second or two.')}</li>
          <li>{tr('Si la nueva no arranca, vuelve sola la anterior.', 'If the new one does not start, the previous one comes back on its own.')}</li>
        </ul>
        <p role="status" className="flex items-center gap-2.5 text-[14px] font-medium text-ink">
          <i aria-hidden className={`h-2 w-2 shrink-0 rounded-full ${done ? 'bg-good' : 'animate-pulse bg-warn'}`} />
          {done ? tr(`Listo: ya tiene la ${agent.version}`, `Done: it now has ${agent.version}`) : tr('Esperando a que se conecte con la nueva…', 'Waiting for it to connect with the new one…')}
        </p>
      </div>
    </Sheet>
  )
}
