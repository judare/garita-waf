import { all, one } from './dom'

/** `/brechas/bancos`: resaltar una entidad y contar desde que se abrió. */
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

  const since = one('.since'), start = Date.now()
  setInterval(() => (since.textContent = String(Math.floor((Date.now() - start) / 1000 / +since.dataset.pace!))), 1000)
}
