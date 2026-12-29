import { all, one, plain } from './dom'
import { sheet } from './sheet'

/** Cuántas salen antes de «Ver todas» */
const FIRST = 20

/** `/brechas/phishing`: los mensajes de la portada, el juego y la lista. */
export function phish() {
  lures()
  duel()
  const cases = all('.rows > li').map((e) => ({ e, text: plain(`${e.dataset.brand} ${one('.firm small', e).textContent} ${one('.what', e).textContent} ${one('.via', e).textContent}`) }))
  const input = one<HTMLInputElement>('.find input'), clear = one('.clear'), rest = one('.rest'), marks = all('.marks button')
  const now = { group: '*', brand: '', full: false }
  function filter() {
    // Quien pega un enlace lo trae con `https://`, `www.` y la ruta
    const words = plain(input.value).trim().replace(/^https?:\/\//, '').replace(/^www\./, '').replace(/\/.*$/, '').replaceAll('[.]', '.').split(/\s+/).filter(Boolean)
    const list = cases.filter((c) => (now.group === '*' || c.e.dataset.group === now.group) && (!now.brand || c.e.dataset.brand === now.brand) && words.every((w) => c.text.replaceAll('[.]', '.').includes(w)))
    const shown = new Set(now.full ? list : list.slice(0, FIRST))
    for (const c of cases) c.e.hidden = !shown.has(c)
    one('.count').textContent = String(list.length)
    one('.none').hidden = list.length > 0
    rest.hidden = shown.size === list.length
    rest.textContent = `Ver las ${list.length}`
    clear.hidden = !now.brand
    clear.textContent = `${now.brand} ✕`
    all('.tabs button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.group === now.group)))
    for (const b of marks) { b.hidden = now.group !== '*' && b.dataset.group !== now.group; b.setAttribute('aria-pressed', String(b.dataset.brand === now.brand)) }
  }
  const reset = () => { now.group = '*'; now.brand = ''; now.full = true; input.value = ''; filter() }
  input.addEventListener('input', () => { now.full = false; filter() })
  all('.tabs button').forEach((b) => b.addEventListener('click', () => { now.group = b.dataset.group!; now.brand = ''; now.full = false; filter() }))
  marks.forEach((b) => b.addEventListener('click', () => { now.brand = now.brand === b.dataset.brand ? '' : b.dataset.brand!; now.full = false; filter() }))
  clear.addEventListener('click', () => { now.brand = ''; filter() })
  rest.addEventListener('click', () => { now.full = true; filter() })
  one('.none button').addEventListener('click', reset)
  filter()
  sheet(cases, reset)
}

/** Cada tanto llega otro mensaje; se detiene al escoger uno o si el equipo pide menos movimiento */
function lures() {
  const box = one('.phone'), list = all('.lure', box), dots = all('.pick button', box)
  let at = 0
  const show = (i: number) => { at = i; list.forEach((e, n) => e.classList.toggle('now', n === i)); dots.forEach((b, n) => b.setAttribute('aria-pressed', String(n === i))) }
  const timer = !matchMedia('(prefers-reduced-motion:reduce)').matches && setInterval(() => { if (!document.hidden) show((at + 1) % list.length) }, 6500)
  box.classList.toggle('cycle', !!timer)
  dots.forEach((b, i) => b.addEventListener('click', () => { if (timer) clearInterval(timer); box.classList.remove('cycle'); show(i) }))
}

function duel() {
  const box = one('.duel'), rounds = JSON.parse(box.dataset.rounds!) as { ask: string; real: string; fake: string; why: string }[]
  const pair = all<HTMLButtonElement>('.pair button', box), told = one('.told p', box), next = one('.told button', box)
  let at = 0, hits = 0
  function ask() {
    const r = rounds[at]!, names = [r.real, r.fake.replaceAll('[.]', '.')]
    if (Math.random() < 0.5) names.reverse()
    pair.forEach((b, i) => { b.hidden = false; b.textContent = names[i]!; b.className = ''; b.disabled = false })
    one('.turn', box).textContent = `${at + 1} de ${rounds.length}`
    one('h2', box).textContent = '¿Cuál es la verdadera?'
    one('.ask-now', box).textContent = r.ask
    told.textContent = ''
    next.hidden = true
  }
  pair.forEach((b) => b.addEventListener('click', () => {
    const r = rounds[at]!, right = b.textContent === r.real
    if (right) hits++
    for (const o of pair) { o.disabled = true; o.className = o.textContent === r.real ? 'good' : 'bad' }
    told.replaceChildren(Object.assign(document.createElement('b'), { textContent: right ? 'Sí. ' : 'Esa era la falsa. ' }), r.why)
    next.textContent = at + 1 < rounds.length ? 'Siguiente' : 'Ver resultado'
    next.hidden = false
    next.focus({ preventScroll: true })
  }))
  next.addEventListener('click', () => {
    if (at >= rounds.length) { at = hits = 0; return ask() }
    if (++at < rounds.length) return ask()
    one('.turn', box).textContent = 'Resultado'
    one('h2', box).textContent = `${hits} de ${rounds.length}`
    one('.ask-now', box).textContent = hits === rounds.length ? 'Las reconociste todas.' : 'Con una basta para perder la plata.'
    pair.forEach((b) => (b.hidden = true))
    told.textContent = 'Lo más seguro es no abrir el enlace: escribe tú la dirección o usa la aplicación.'
    next.textContent = 'Jugar otra vez'
  })
  ask()
}
