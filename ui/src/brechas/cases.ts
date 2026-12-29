import { ALL, chart, columns, heights, RECENT, SINCE, within } from './cols'
import { all, one } from './dom'

const plain = (s: string) => s.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase()

/** La lista de `/brechas`: sus filtros, la gráfica y la hoja de cada caso. */
export function incidents() {
  const cases = all('.rows > li').map((e) => ({ e, text: plain(e.textContent!), risk: e.dataset.risk!, date: e.dataset.date!, sure: e.dataset.sure === '1' }))
  const input = one<HTMLInputElement>('.find input'), none = one('.none'), clear = one('.clear')
  const now = { years: RECENT, risk: '*', month: '*', sure: '*' }
  type Case = (typeof cases)[number]
  const press = (q: string, key: keyof typeof now) => all(q).forEach((b) => b.setAttribute('aria-pressed', String(b.dataset[key] === now[key])))

  const year = one('.year')
  /** Los años cambian las columnas; los demás filtros solo las mueven. */
  function build() {
    const dates = cases.filter((c) => within(now.years, c.date)).map((c) => c.date)
    year.innerHTML = chart(now.years, [], dates)
    all('button', year).forEach((b) => b.addEventListener('click', () => { now.month = now.month === b.dataset.month ? '*' : b.dataset.month!; filter() }))
  }
  function draw(list: Case[]) {
    const cols = all<HTMLButtonElement>('button', year), max = Math.max(...cols.map((b) => list.filter((c) => c.date.startsWith(b.dataset.month!)).length))
    for (const col of cols) {
      const h = heights(col.dataset.month!, list, max)
      for (const kind of ['sure', 'open'] as const) { const r = one<SVGRectElement>(`.${kind}`, col); r.style.y = `${h[kind].y}px`; r.style.height = `${h[kind].height}px` }
      const label = one('b', col)
      label.textContent = h.n ? String(h.n) : ''
      label.style.bottom = `${h.label}px`
      col.disabled = !h.n
      col.setAttribute('aria-label', col.ariaLabel!.replace(/\d+$/, String(h.n)))
    }
  }
  function filter() {
    const words = plain(input.value).split(/\s+/).filter(Boolean)
    const period = cases.filter((c) => within(now.years, c.date))
    const base = period.filter((c) => (now.risk === '*' || c.risk === now.risk) && (now.sure === '*' || c.sure === (now.sure === '1')) && words.every((w) => c.text.includes(w)))
    const shown = new Set(base.filter((c) => now.month === '*' || c.date.startsWith(now.month)))
    for (const c of cases) c.e.hidden = !shown.has(c)
    all('.tabs button').forEach((b) => {
      const any = b.dataset.risk === '*', n = any ? period.length : period.filter((c) => c.risk === b.dataset.risk).length
      one('b', b).textContent = String(n)
      one('small', b).textContent = any ? `${period.filter((c) => c.sure).length} confirmados` : `${Math.round((n / period.length) * 100)} %`
    })
    none.hidden = shown.size > 0
    one('button', none).textContent = now.years === ALL ? 'Ver todos' : 'Buscar en todos los años'
    one('.count').textContent = String(shown.size)
    clear.hidden = now.month === '*'
    if (now.month !== '*') clear.textContent = `${columns(now.years, period.map((c) => c.date)).find((c) => c.id === now.month)!.full} ✕`
    press('.years button', 'years'), press('.tabs button', 'risk'), press('.year button', 'month'), press('.state-seg button', 'sure')
    year.classList.toggle('picked', now.month !== '*')
    one('.nums').dataset.risk = now.risk
    one('.past').hidden = now.years === RECENT
    draw(base)
  }
  const go = (years: string) => { now.years = years; now.month = '*'; build(); filter() }
  const reset = (years: string) => { now.risk = now.sure = '*'; input.value = ''; go(years) }
  input.addEventListener('input', filter)
  all('.tabs button').forEach((b) => b.addEventListener('click', () => { now.risk = b.dataset.risk!; now.month = '*'; filter() }))
  all('.years button').forEach((b) => b.addEventListener('click', () => go(b.dataset.years!)))
  all('.state-seg button').forEach((b) => b.addEventListener('click', () => { now.sure = b.dataset.sure!; now.month = '*'; filter() }))
  clear.addEventListener('click', () => { now.month = '*'; filter() })
  one('button', none).addEventListener('click', () => (now.years === ALL ? reset(ALL) : go(ALL)))
  go(RECENT)

  // La hoja de un caso, como las del panel. Cada uno tiene su dirección: `/brechas#addi`
  const sheet = one<HTMLDialogElement>('.side'), copy = one('.copy', sheet), body = one('.inside', sheet)
  let at: Case | undefined
  const near = (by: number) => { const list = cases.filter((c) => !c.e.hidden), i = list.indexOf(at!); return i < 0 ? undefined : list[i + by] }
  function show(c: Case) {
    at = c
    one('.face', sheet).replaceChildren(one('.fav', c.e).cloneNode(true))
    one('h2', sheet).textContent = one('.firm b', c.e).textContent
    one('header p', sheet).textContent = one('.firm small', c.e).textContent
    body.replaceChildren(...[...one('.more', c.e).children].map((n) => n.cloneNode(true)))
    body.scrollTop = 0
    copy.textContent = 'Copiar enlace'
    all<HTMLButtonElement>('.step', sheet).forEach((b) => (b.disabled = !near(+b.dataset.by!)))
    history.replaceState(null, '', `#${c.e.id}`)
    if (!sheet.open) { sheet.showModal(); sheet.focus() }
  }
  for (const c of cases) one('.row', c.e).addEventListener('click', () => show(c))
  all<HTMLButtonElement>('.step', sheet).forEach((b) => b.addEventListener('click', () => { const c = near(+b.dataset.by!); if (c) { show(c); c.e.scrollIntoView({ block: 'nearest' }) } }))
  one('.x', sheet).addEventListener('click', () => sheet.close())
  sheet.addEventListener('click', (e) => e.target === sheet && sheet.close())
  sheet.addEventListener('close', () => { history.replaceState(null, '', location.pathname); one('.row', at!.e).focus({ preventScroll: true }) })
  copy.addEventListener('click', () => navigator.clipboard.writeText(location.href).then(() => (copy.textContent = 'Copiado'), () => (copy.textContent = 'No se pudo copiar')))

  function open() {
    const c = cases.find(({ e }) => e.id === location.hash.slice(1))
    if (!c) return
    if (c.e.hidden) reset(+c.date.slice(0, 4) < SINCE ? c.date.slice(0, 4) : RECENT)
    show(c)
  }
  all('.tag').forEach((a) => a.addEventListener('click', (e) => { e.preventDefault(); const c = cases.find(({ e }) => `#${e.id}` === a.getAttribute('href')); if (c) show(c) }))
  addEventListener('hashchange', open)
  open()
}
