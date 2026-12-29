import { all, one } from './dom'

/** La hoja de un caso, como las del panel. Cada uno tiene su dirección: `/brechas#addi`. `reveal` quita los filtros que lo esconden. */
export function sheet<Case extends { e: HTMLElement }>(cases: Case[], reveal: (c: Case) => void) {
  const box = one<HTMLDialogElement>('.side'), copy = one('.copy', box), body = one('.inside', box)
  let at: Case | undefined
  const near = (by: number) => { const list = cases.filter((c) => !c.e.hidden), i = list.indexOf(at!); return i < 0 ? undefined : list[i + by] }
  function show(c: Case) {
    at = c
    one('.face', box).replaceChildren(one('.fav', c.e).cloneNode(true))
    one('h2', box).textContent = one('.firm b', c.e).textContent
    one('header p', box).textContent = one('.firm small', c.e).textContent
    body.replaceChildren(...[...one('.more', c.e).children].map((n) => n.cloneNode(true)))
    body.scrollTop = 0
    copy.textContent = 'Copiar enlace'
    all<HTMLButtonElement>('.step', box).forEach((b) => (b.disabled = !near(+b.dataset.by!)))
    history.replaceState(null, '', `#${c.e.id}`)
    if (!box.open) { box.showModal(); box.focus() }
  }
  for (const c of cases) one('.row', c.e).addEventListener('click', () => show(c))
  all<HTMLButtonElement>('.step', box).forEach((b) => b.addEventListener('click', () => { const c = near(+b.dataset.by!); if (c) { show(c); c.e.scrollIntoView({ block: 'nearest' }) } }))
  one('.x', box).addEventListener('click', () => box.close())
  box.addEventListener('click', (e) => e.target === box && box.close())
  box.addEventListener('close', () => { history.replaceState(null, '', location.pathname); one('.row', at!.e).focus({ preventScroll: true }) })
  copy.addEventListener('click', () => navigator.clipboard.writeText(location.href).then(() => (copy.textContent = 'Copiado'), () => (copy.textContent = 'No se pudo copiar')))

  function open() {
    const c = cases.find(({ e }) => e.id === location.hash.slice(1))
    if (!c) return
    if (c.e.hidden) reveal(c)
    show(c)
  }
  addEventListener('hashchange', open)
  open()
  return show
}
