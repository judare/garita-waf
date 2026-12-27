import { LANG, tr } from '../lang'
import { glass } from './glass'
import { flag, GOOD, KINDS, label, PASS, TOOLS, type Kind } from './kinds'

// El panel en pequeño: lo que llega, en vivo, y al lado la historia de la que se escoja. Las IP son de documentación.

type Row = { ip: string; cc: string; city: string; kind: Kind; at: number; before: string; more: number; li: HTMLLIElement }
const FROM: [string, string][] = [['nl', 'Amsterdam'], ['us', 'Ashburn'], ['de', 'Frankfurt'], ['mx', 'Monterrey'], ['ru', 'Moscú|Moscow'], ['br', 'São Paulo'], ['in', 'Mumbai'], ['es', 'Madrid'], ['ng', 'Lagos'], ['fr', 'París|Paris'], ['cn', 'Shanghái|Shanghai'], ['gb', 'Londres|London']]
const ALL = [TOOLS[0]!, KINDS[1]!, KINDS[0]!, null, TOOLS[1]!, KINDS[2]!, TOOLS[2]!, null, KINDS[3]!, TOOLS[4]!, TOOLS[5]!, null, TOOLS[3]!]
const names = new Intl.DisplayNames(LANG, { type: 'region' })
const MAX = 6
const ago = (at: number) => { const s = Math.round((Date.now() - at) / 1000); return s < 4 ? tr('ahora', 'now') : s < 60 ? `${s} s` : `${Math.floor(s / 60)} min` }

export function panel(box: HTMLElement) {
  box.innerHTML = `<div class="feed"><p class="live"><i></i>${tr('En vivo', 'Live')}</p><ul></ul></div><div class="who" aria-live="off"></div>`
  glass(box)
  const list = box.querySelector('ul')!, who = box.querySelector<HTMLElement>('.who')!
  const rows: Row[] = []
  let n = 0, open: Row | undefined, held = false

  const show = (r: Row) => {
    open = r
    for (const x of rows) x.li.firstElementChild!.setAttribute('aria-pressed', String(x === r))
    const bad = !!r.kind.why, clock = new Date(r.at).toLocaleTimeString(LANG, { hour: 'numeric', minute: '2-digit', second: '2-digit' })
    who.innerHTML = `<h3>${flag(r.cc)}${names.of(r.cc.toUpperCase())}</h3><p class="at">${r.city} · <code>${r.ip}</code></p>
      <p class="end ${bad ? 'no' : 'ok'}">${bad ? tr('Bloqueada', 'Blocked') : tr('Pasó', 'Let in')}<small>${bad ? (!r.kind.out ? tr('solo esa solicitud', 'just that request') : /\d/.test(r.kind.out) ? tr('por ', 'for ') + r.kind.out : r.kind.out) : tr('sin notarlo', 'without noticing')}</small></p>
      <ol><li><code>${r.before}</code><b>200</b></li><li class="${bad ? 'no' : 'ok'}"><code class="sent"></code><b>${bad ? 403 : 200}</b></li>${r.kind.out ? `<li class="off"><span>${tr(`${r.more} intentos más`, `${r.more} more tries`)}</span><b>${tr('ni llegaron', 'never arrived')}</b></li>` : ''}</ol>
      <p class="rule">${bad ? `${r.kind.why} · <code>${r.kind.rule}</code>` : ''}<span>${clock}</span></p>`
    who.querySelector('.sent')!.textContent = r.kind.code
  }
  const add = (at: number) => {
    const [cc, place] = FROM[n % FROM.length]!, kind = ALL[n % ALL.length] ?? { name: '', code: GOOD[n % GOOD.length]!, say: '' }
    const li = document.createElement('li'), city = place.split('|'), r: Row = { ip: `${['203.0.113', '198.51.100', '192.0.2'][n % 3]}.${11 + ((n * 37) % 230)}`, cc, city: (LANG === 'en' && city[1]) || city[0]!, kind, at, before: ['GET /', 'GET /robots.txt', 'GET /login'][n % 3]!, more: 3 + ((n * 7) % 40), li }
    n++
    li.innerHTML = `<button>${flag(cc)}${label(kind)}<b class="${kind.why ? 'no' : 'ok'}">${kind.why ?? PASS}</b><time></time></button>`
    li.firstElementChild!.addEventListener('click', () => { held = true; show(r) })
    rows.unshift(r)
    list.prepend(li)
    const last = rows[MAX]
    // la que se está mirando no se va
    if (last) { const gone = last === open && held ? rows[MAX - 1]! : last; rows.splice(rows.indexOf(gone), 1); gone.li.remove() }
    if (!held) show(r)
    for (const x of rows) x.li.querySelector('time')!.textContent = ago(x.at)
  }
  for (let i = MAX; i--; ) add(Date.now() - i * 9000 - 2000)

  if (matchMedia('(prefers-reduced-motion:reduce)').matches) return
  let timer = 0, over = false
  box.addEventListener('pointerenter', (e) => (over = e.pointerType === 'mouse'))
  box.addEventListener('pointerleave', () => (over = false))
  new IntersectionObserver(([e]) => {
    clearInterval(timer)
    if (e!.isIntersecting) timer = window.setInterval(() => { if (!over && !document.hidden) { add(Date.now()); list.classList.remove('in'); void list.offsetWidth; list.classList.add('in') } }, 2600)
  }).observe(box)
}
