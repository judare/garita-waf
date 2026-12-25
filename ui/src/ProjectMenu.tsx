import { useEffect, useRef, useState, type KeyboardEvent } from 'react'
import type { Project } from './api'
import { Icon } from './kit'
import { AddProject, Plus } from './pages/AddProject'
import { tr } from './lang'

/** El proyecto que se administra: su favicon y su nombre abren la lista de los demás. */
export function ProjectMenu(p: { /** El servidor es suyo */ own: boolean; projects: Project[]; current: Project; onPick: (id: string) => void }) {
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
          {p.projects.map((project) => (
            <button
              key={project.id}
              type="button"
              role="menuitemradio"
              aria-checked={project.id === p.current.id}
              onClick={() => {
                close()
                p.onPick(project.id)
              }}
              className="flex w-full items-center gap-3 rounded-[13px] px-2.5 py-2 text-left outline-none transition-colors hover:bg-fill/[.08] focus-visible:bg-fill/[.08]"
            >
              <Icon project={project} className="h-8 w-8 rounded-[9px] text-[14px]" />
              <span className="min-w-0 flex-1">
                <span className="block text-[15px] font-medium leading-5">{project.name}</span>
                <span className="block truncate text-[12.5px] text-ink-3">{project.hosts[0]}</span>
              </span>
              {project.id === p.current.id && (
                <svg viewBox="0 0 12 12" aria-hidden className="h-3.5 w-3.5 fill-none stroke-accent stroke-2">
                  <path d="m2 6.3 2.7 2.7L10 3.3" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
              )}
            </button>
          ))}
          {p.own && <>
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
    {adding && <AddProject onClose={() => setAdding(false)} />}
    </>
  )
}
