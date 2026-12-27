import { useState } from 'react'
import { stops, type Agent, type Home, type Project } from '../api'
import { number, plural } from '../format'
import { Account, Busy, Icon, Logo, TextButton } from '../kit'
import { tr } from '../lang'
import { AddProject, Plus } from './AddProject'
import { AddAgent, AgentSheet, Dot, stateOf } from './AgentSheet'
import { pending, UpdateSheet } from './UpdateSheet'

const ROW = 'flex w-full items-center gap-4 py-4 text-left focus-visible:outline-offset-[-2px]'

/** Lo primero al entrar: los servidores, y los proyectos que cuida cada uno. */
export function Pick(p: { home: Home; reload: () => Promise<void>; onPick: (agent: string, app: string) => void; onExit: () => void }) {
  const [adding, setAdding] = useState<'agent' | { server: string } | null>(null)
  const [open, setOpen] = useState<string | null>(null)
  const { agents } = p.home
  const [updating, setUpdating] = useState<string | null>(null)
  const agent = agents.find((a) => a.id === open)
  const outdated = agents.find((a) => a.id === updating)
  return (
    <main className="mx-auto max-w-[620px] animate-page px-5 pb-24">
      <header className="flex h-[68px] items-center">
        <Logo className="h-[21px] w-[21px]" />
        <span className="pl-2 text-[16px] font-bold tracking-[-0.025em]">Garita</span>
        <span className="flex-1" />
        <Busy />
        <Account email={p.home.email} onExit={p.onExit} />
      </header>
      <h1 className="mt-[6vh] text-[32px] font-bold leading-tight tracking-[-0.025em]">{agents.length ? tr('Escoge un proyecto', 'Choose a project') : tr('Conecta tu primer servidor', 'Connect your first server')}</h1>
      {agents.length > 0 && <p className="pt-1.5 text-[13px] text-ink-3">{tr('Últimas 24 horas', 'Last 24 hours')}</p>}
      {!agents.length && (
        <p className="pt-3 text-[15px] leading-6 text-ink-2">
          {tr('Garita se instala en tu servidor, delante de tus apps. Desde aquí ves quién entra y la ajustas; los datos se quedan allá.', 'Garita is installed on your server, in front of your apps. From here you see who gets in and tune it; the data stays there.')}
        </p>
      )}
      {agents.map((a) => (
        <section key={a.id} aria-label={a.name} className="mt-9">
          <div className="flex items-center gap-2.5 border-b border-fill/[.09] pb-1.5">
            <Dot agent={a} />
            <h2 className="min-w-0 truncate text-[14px] font-semibold">{a.name}</h2>
            <span className={`shrink-0 text-[12.5px] ${!a.online && a.seen ? 'text-bad' : 'text-ink-3'}`}>
              {stateOf(a)}
            </span>
            {a.owner && <span className="min-w-0 truncate text-[12.5px] text-ink-3">· {tr(`de ${a.owner}`, `owned by ${a.owner}`)}</span>}
            <span className="flex-1" />
            {pending(a, p.home) && <TextButton tone="accent" onClick={() => setUpdating(a.id)}>{tr('Actualizar', 'Update')}</TextButton>}
            {!a.owner && <TextButton onClick={() => setOpen(a.id)}>{tr('Administrar', 'Manage')}</TextButton>}
          </div>
          <Projects agent={a} onPick={(app) => p.onPick(a.id, app)} onAdd={() => setAdding({ server: a.id })} />
        </section>
      ))}
      <div className={agents.length ? 'mt-9 border-t border-fill/[.09]' : 'mt-6'}>
        <button type="button" onClick={() => setAdding('agent')} className={`${ROW} text-[17px] font-semibold tracking-[-0.02em]`}>
          <Plus className="h-11 w-11 rounded-[12px]" />
          {tr('Agregar servidor', 'Add server')}
        </button>
      </div>
      {adding && adding !== 'agent' && <AddProject home={p.home} reload={p.reload} server={adding.server} onClose={() => setAdding(null)} />}
      {adding === 'agent' && <AddAgent home={p.home} reload={p.reload} onProject={(server) => setAdding({ server })} onClose={() => setAdding(null)} />}
      {outdated && <UpdateSheet agent={outdated} home={p.home} reload={p.reload} onClose={() => setUpdating(null)} />}
      {agent && <AgentSheet key={agent.id} agent={agent} home={p.home} reload={p.reload} onClose={() => setOpen(null)} />}
    </main>
  )
}

/** Cómo le fue en el día, sin la hora de ahora: va a medias y siempre parecería una caída. */
function Pulse({ hours }: { hours?: number[] }) {
  const all = hours?.slice(0, -1) ?? []
  const top = Math.max(...all)
  if (!(top > 0)) return null
  const line = all.map((n, i) => `${i ? 'L' : 'M'}${((i * 88) / (all.length - 1)).toFixed(1)} ${(25 - (n / top) * 22).toFixed(1)}`).join('')
  return (
    <svg viewBox="0 0 88 28" aria-hidden className="h-7 w-[88px] shrink-0 max-sm:hidden">
      <path d={`${line}V28H0Z`} className="fill-accent/10" />
      <path d={line} className="fill-none stroke-accent" strokeWidth="1.5" strokeLinejoin="round" strokeLinecap="round" />
    </svg>
  )
}

function Projects({ agent, onPick, onAdd }: { agent: Agent; onPick: (app: string) => void; onAdd: () => void }) {
  return (
    <ul className={agent.online ? '' : 'opacity-60'}>
      {agent.apps?.map((project: Project) => (
        <li key={project.id} className="border-b border-fill/[.07]">
          <button type="button" onClick={() => onPick(project.id)} className={`group ${ROW}`}>
            <Icon project={project} className="h-11 w-11 rounded-[12px] text-[18px]" />
            <span className="min-w-0 flex-1">
              <span className="block text-[17px] font-semibold tracking-[-0.02em]">{project.name}</span>
              <span className="block truncate text-[13px] text-ink-3">
                {!stops(project.mode) && <span className="text-warn">{project.mode === 'off' ? tr('Sin protección', 'Unprotected') : tr('Solo registra', 'Only logs')} · </span>}
                {project.hosts.join(', ')}
              </span>
            </span>
            <Pulse hours={project.day.hours} />
            <span className="min-w-[74px] text-right text-[12.5px] leading-5 tabular-nums">
              <span className="block text-[15px] font-medium">{number(project.day.requests)}</span>
              {project.day.attacks > 0 && <span className="text-bad">{plural(project.day.attacks, tr('ataque', 'attack'), tr('ataques', 'attacks'))}</span>}
            </span>
            <svg viewBox="0 0 8 13" aria-hidden className="h-3 w-2 fill-none stroke-ink-4 stroke-2 transition-transform group-hover:translate-x-0.5">
              <path d="m1.5 1.5 5 5-5 5" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </button>
        </li>
      ))}
      {agent.online && !agent.apps && <li className="py-4 text-[13.5px] text-ink-3">{tr('El WAF de este servidor no contesta.', "This server's WAF is not answering.")}</li>}
      {agent.online && !agent.owner && (
        <li>
          <button type="button" onClick={onAdd} className="flex w-full items-center gap-4 py-3 text-left text-[14px] text-ink-2 transition-colors hover:text-ink focus-visible:outline-offset-[-2px]">
            <Plus className="ml-1.5 mr-1.5 h-8 w-8 rounded-[9px]" />
            {tr('Agregar proyecto', 'Add project')}
          </button>
        </li>
      )}
    </ul>
  )
}
