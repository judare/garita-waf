import { all, one, plain } from './dom'
import { sheet } from './sheet'

/** Cuántas salen antes de «Ver todas» */
const FIRST = 20

/** `/brechas/phishing`: los mensajes de la portada, el juego y la lista. */
export function phish() {
  lures()
  duel()
  const cases = all('.rows > li').map((e) => ({ e, brand: e.dataset.brand!, site: one('.what b', e).textContent!, text: plain(`${e.dataset.brand} ${one('.firm small', e).textContent} ${one('.what', e).textContent} ${one('.via', e).textContent}`).replaceAll('[.]', '.') }))
  type Case = (typeof cases)[number]
  const input = one<HTMLInputElement>('.seek input'), clear = one('.clear'), rest = one('.rest')
  const now = { group: '*', brand: '', full: false }
  const inGroup = () => cases.filter((c) => now.group === '*' || c.e.dataset.group === now.group)
  // Quien pega un enlace lo trae con `https://`, `www.` y la ruta
  const words = () => plain(input.value).trim().replace(/^https?:\/\//, '').replace(/^www\./, '').replace(/\/.*$/, '').replaceAll('[.]', '.').split(/\s+/).filter(Boolean)
  function filter() {
    const w = words(), list = inGroup().filter((c) => (now.brand ? c.brand === now.brand : w.every((x) => c.text.includes(x))))
    const shown = new Set(now.full ? list : list.slice(0, FIRST))
    for (const c of cases) c.e.hidden = !shown.has(c)
    one('.count').textContent = String(list.length)
    one('.none').hidden = list.length > 0
    rest.hidden = shown.size === list.length
    rest.textContent = `Ver las ${list.length}`
    clear.hidden = !now.brand
    clear.textContent = `${now.brand} ✕`
    all('.tabs button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.group === now.group)))
  }
  const reset = () => { now.group = '*'; now.brand = ''; now.full = true; input.value = ''; filter() }
  all('.tabs button').forEach((b) => b.addEventListener('click', () => { now.group = b.dataset.group!; now.brand = ''; now.full = false; input.value = ''; filter() }))
  clear.addEventListener('click', () => { now.brand = ''; input.value = ''; now.full = false; filter() })
  rest.addEventListener('click', () => { now.full = true; filter() })
  one('.none button').addEventListener('click', reset)
  filter()
  const open = sheet(cases, reset)

  // Las opciones: marcas y direcciones que van coincidiendo. Sin escribir nada, las marcas más copiadas
  const ideas = one('#ideas')
  let on = -1
  const close = () => { ideas.hidden = true; on = -1; input.setAttribute('aria-expanded', 'false'); input.removeAttribute('aria-activedescendant') }
  function idea(from: Case, title: string, small: string, choose: () => void) {
    const li = document.createElement('li'), name = document.createElement('span')
    li.role = 'option'
    li.id = `idea-${ideas.children.length}`
    li.append(one('.fav', from.e).cloneNode(true), name, Object.assign(document.createElement('small'), { textContent: small }))
    name.textContent = title
    // Antes del `blur`, que cierra la lista
    li.addEventListener('pointerdown', (e) => e.preventDefault())
    li.addEventListener('click', () => { close(); choose() })
    ideas.append(li)
  }
  function suggest() {
    const w = words(), list = inGroup(), brands = new Map<string, Case[]>()
    for (const c of list) if (c.brand !== 'Sin marca') brands.set(c.brand, [...(brands.get(c.brand) ?? []), c])
    ideas.replaceChildren()
    const named = [...brands].filter(([b]) => w.every((x) => plain(b).includes(x))).sort((a, b) => b[1].length - a[1].length).slice(0, w.length ? 4 : 7)
    for (const [b, l] of named) idea(l[0]!, b, `${l.length} ${l.length === 1 ? 'página falsa' : 'páginas falsas'}`, () => { now.brand = b; now.full = false; input.value = b; filter(); one('.bar').scrollIntoView({ block: 'start' }) })
    if (w.length) for (const c of list.filter((c) => w.every((x) => plain(c.site).replaceAll('[.]', '.').includes(x))).slice(0, 4)) idea(c, c.site, c.brand, () => open(c))
    if (!ideas.children.length) ideas.append(Object.assign(document.createElement('li'), { className: 'nope', textContent: 'No la tenemos. Eso no quiere decir que sea segura.' }))
    on = -1
    ideas.hidden = false
    input.setAttribute('aria-expanded', 'true')
    input.removeAttribute('aria-activedescendant')
  }
  input.addEventListener('input', () => { now.brand = ''; now.full = false; filter(); suggest() })
  input.addEventListener('focus', suggest)
  input.addEventListener('click', () => ideas.hidden && suggest())
  input.addEventListener('blur', close)
  input.addEventListener('keydown', (e) => {
    const items = all('[role=option]', ideas)
    if (e.key === 'Escape' && !ideas.hidden) { e.preventDefault(); return close() }
    if (e.key === 'Enter') { e.preventDefault(); if (!ideas.hidden) (items[on] ?? (words().length ? items[0] : undefined))?.click(); return }
    if ((e.key !== 'ArrowDown' && e.key !== 'ArrowUp') || !items.length) return
    e.preventDefault()
    if (ideas.hidden) return suggest()
    on = (on + (e.key === 'ArrowDown' ? 1 : on < 0 ? 0 : -1) + items.length) % items.length
    items.forEach((li, i) => li.setAttribute('aria-selected', String(i === on)))
    items[on]!.scrollIntoView({ block: 'nearest' })
    input.setAttribute('aria-activedescendant', items[on]!.id)
  })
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
