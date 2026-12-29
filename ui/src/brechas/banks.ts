import { all, one } from './dom'

/** `/brechas/bancos`: resaltar una entidad, pasar por los delitos del mapa y contar desde que se abrió. */
export function banks() {
  const box = one('.claims'), list = all('.banks button', box), drawn = all('.line', box)
  const pick = (id: string) => {
    list.forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.bank === id)))
    drawn.forEach((g) => { g.classList.toggle('off', id !== '' && g.dataset.bank !== id); g.classList.toggle('on', g.dataset.bank === id) })
    const b = list.find((o) => o.dataset.bank === id)!
    one('.who-now', box).textContent = `${id ? one('span', b).textContent : 'Cada entidad'}, por mes`
    one('.note-now', box).textContent = b.dataset.note!
  }
  // La que ya está resaltada, al tocarla otra vez, las devuelve todas
  list.forEach((b) => b.addEventListener('click', () => pick(b.ariaPressed === 'true' ? '' : b.dataset.bank!)))

  // Cada tanto enciende los puntos de otro delito; se detiene al escoger uno o si el equipo pide menos movimiento
  const map = one('.crimes'), kinds = all('.kinds button', map), dots = all<SVGCircleElement>('.dot', map)
  const show = (kind: string) => {
    kinds.forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.kind === kind)))
    let turn = 0
    for (const d of dots) {
      const lit = d.dataset.kind === kind
      d.style.transitionDelay = d.style.animationDelay = lit ? `${turn++ * 14}ms` : '0ms'
      d.classList.toggle('lit', lit)
    }
  }
  let at = 0
  const play = !matchMedia('(prefers-reduced-motion:reduce)').matches && setInterval(() => { if (!document.hidden) show(kinds[(at = (at + 1) % kinds.length)]!.dataset.kind!) }, 4000)
  map.classList.toggle('cycle', !!play)
  kinds.forEach((b) => b.addEventListener('click', () => {
    if (play) clearInterval(play)
    map.classList.remove('cycle')
    show(b.dataset.kind!)
  }))

  const since = one('.since'), start = Date.now()
  setInterval(() => (since.textContent = String(Math.floor((Date.now() - start) / 1000 / +since.dataset.pace!))), 1000)
}
