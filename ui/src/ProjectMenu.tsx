import { useEffect, useRef, useState, type KeyboardEvent } from 'react'
import type { Agent, Home, Project } from './api'
import { Icon } from './kit'
import { AddProject, Plus } from './pages/AddProject'
import { Dot } from './pages/AgentSheet'
import { tr } from './lang'

/** El proyecto que se administra: su favicon y su nombre abren la lista de todos, por servidor. */
export function ProjectMenu(p: { home: Home; reload: () => Promise<void>; agent: Agent; current: Project; onPick: (agent: string, app: string) => void }) {
  // de uno que no contesta, y del que no se sabe nada, no hay qué listar
  const agents = p.home.agents.filter((a) => a.apps?.length)
  const here = (a: Agent, project: Project) => a.id === p.agent.id && project.id === p.current.id
  const [open, setOpen] = useState(false)
  const [adding, setAdding] = useState(false)
  const box = useRef<HTMLDivElement>(null)
  const trigger = useRef<HTMLButtonElement>(null)

  useEffect(() => {
    if (!open) return
    box.current?.querySelector<HTMLElement>('[aria-checked=true]')?.focus()
    const outside = (e: PointerEvent) => !box.current?.contains(e.target as Node) && setOpen(false)
    addEventListener('pointerdown', outside)
    return () => removeEventListener('pointerdown', outside)
  }, [open])

  const close = () => {
    setOpen(false)
    trigger.current?.focus()
  }
  const onKeyDown = (e: KeyboardEvent) => {
    if (!open) return
    if (e.key === 'Escape') close()
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key]
    if (!step) return
    e.preventDefault()
    const items = [...(box.current?.querySelectorAll<HTMLElement>('[role^=menuitem]') ?? [])]
    const at = items.indexOf(document.activeElement as HTMLElement)
    items[(at + step + items.length) % items.length]?.focus()
  }

  return (
    <>
    <div ref={box} className="relative" onKeyDown={onKeyDown}>
      <button
        ref={trigger}
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        className="-ml-1 flex h-10 items-center gap-2.5 rounded-[11px] pl-1.5 pr-2.5 transition-colors hover:bg-fill/[.07] aria-expanded:bg-fill/[.09]"
      >
        <Icon project={p.current} className="h-7 w-7 rounded-[8px] text-[13px]" />
        <span className="text-[17px] font-semibold tracking-[-0.02em]">{p.current.name}</span>
        <svg viewBox="0 0 12 12" aria-hidden className="h-3 w-3 fill-none stroke-ink-3 stroke-[1.6]">
          <path d="m3 4.5 3 3 3-3" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      </button>
      {open && (
        <div
          role="menu"
          aria-label={tr('Proyecto', 'Project')}
          className="absolute left-0 top-12 z-30 w-[290px] origin-top-left animate-menu rounded-[18px] bg-panel p-1.5 shadow-[0_0_0_.5px_var(--edge),0_24px_60px_var(--shade)]"
        >
          <div className="max-h-[min(560px,calc(100dvh-170px))] overflow-y-auto overscroll-contain">
            {agents.map((a, i) => (
              <div key={a.id} role="group" aria-label={a.name} className={i ? 'mt-1.5 border-t border-fill/[.09] pt-1.5' : ''}>
                {agents.length > 1 && (
                  <div className="flex items-center gap-2 px-2.5 pb-1 pt-1.5 text-[12.5px] text-ink-3">
                    <Dot agent={a} />
                    <span className="min-w-0 truncate font-semibold">{a.name}</span>
                    {!a.online && <span className="shrink-0">{tr('sin conexión', 'offline')}</span>}
                  </div>
                )}
                {a.apps?.map((project) => (
                  <button
                    key={project.id}
                    type="button"
                    role="menuitemradio"
                    aria-checked={here(a, project)}
                    onClick={() => {
                      close()
                      p.onPick(a.id, project.id)
                    }}
                    className="flex w-full items-center gap-3 rounded-[13px] px-2.5 py-2 text-left outline-none transition-colors hover:bg-fill/[.08] focus-visible:bg-fill/[.08]"
                  >
                    <Icon project={project} className="h-8 w-8 rounded-[9px] text-[14px]" />
                    <span className="min-w-0 flex-1">
                      <span className="block text-[15px] font-medium leading-5">{project.name}</span>
                      <span className="block truncate text-[12.5px] text-ink-3">{project.hosts[0]}</span>
                    </span>
                    {here(a, project) && (
                      <svg viewBox="0 0 12 12" aria-hidden className="h-3.5 w-3.5 fill-none stroke-accent stroke-2">
                        <path d="m2 6.3 2.7 2.7L10 3.3" strokeLinecap="round" strokeLinejoin="round" />
                      </svg>
                    )}
                  </button>
                ))}
              </div>
            ))}
          </div>
          {p.home.agents.some((a) => !a.owner) && <>
          <div className="mx-2.5 my-1.5 border-t border-fill/[.09]" />
          <button
            type="button"
            role="menuitem"
            onClick={() => {
              close()
              setAdding(true)
            }}
            className="flex w-full items-center gap-3 rounded-[13px] px-2.5 py-2 text-left text-[15px] font-medium outline-none transition-colors hover:bg-fill/[.08] focus-visible:bg-fill/[.08]"
          >
            <Plus className="h-8 w-8 rounded-[9px]" />
            {tr('Agregar proyecto', 'Add project')}
          </button>
          </>}
        </div>
      )}
    </div>
    {adding && <AddProject home={p.home} reload={p.reload} onClose={() => setAdding(false)} />}
    </>
  )
}
