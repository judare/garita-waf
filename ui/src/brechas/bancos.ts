import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { count, lines } from './claims'
import { FULL, MONTHS } from './cols'
import { crimes } from './crimes'
import { baits } from './phishing'
import { cover, FOLDER, head, icon, link, paint } from './shell'

/** `/brechas/bancos`: lo que la gente les reclama a los bancos. Los datos los baja `brechas/quejas.mjs`. */
type Series = { nombre: string; icono: string | null; quejas: (number | null)[] }
type Data = { meses: string[]; dias: number; entidades: Series[]; productos: { nombre: string; quejas: number }[]; fallas: Series[]; mapa: Record<string, number> }
const read = () => JSON.parse(readFileSync(join(FOLDER, 'quejas.json'), 'utf8')) as Data
const SOURCE = 'https://www.datos.gov.co/d/xyy7-rn7p'

const inYear = (d: Data, l: (number | null)[]) => l.reduce<number>((n, v, i) => (d.meses[i]!.startsWith(d.meses.at(-1)!.slice(0, 4)) ? n + (v ?? 0) : n), 0)
/** Cada cuántos segundos llega una queja por una transacción no reconocida, en promedio en lo que va del año */
const pace = (d: Data) => Math.round((d.dias * 86_400) / inYear(d, d.entidades[0]!.quejas))

const hint = (why: string) => `<button type="button" class="hint" data-tip="${why}" aria-label="${why}">i</button>`
const until = (d: Data) => `a ${FULL[+d.meses.at(-1)!.slice(5) - 1]} de ${d.meses.at(-1)!.slice(0, 4)}`
const missing = (d: Data) => {
  const gone = d.meses.filter((_, i) => d.entidades[0]!.quejas[i] === null).map((m) => `${FULL[+m.slice(5) - 1]} de ${m.slice(0, 4)}`)
  return gone.length ? `Sin datos de ${gone.join(' ni de ')}.` : ''
}

/** Lo que explica un cambio brusco en la serie de una entidad */
const NOTES: Record<string, string> = {
  Bancolombia: 'Desde septiembre de 2026, Nequi reporta aparte.',
  Nequi: 'Antes de septiembre de 2026 reportaba dentro de Bancolombia.',
  'Banco de Bogotá': 'Antes de mayo de 2025 casi no reportaba quejas con este motivo.',
}
function claimed(d: Data) {
  const why = 'Quejas que recibieron las entidades, sus defensores y la Superfinanciera. Un banco con más clientes recibe más, y una queja no es una brecha.'
  const scale = `Cada marca de la escala vale unas tres veces la de abajo. ${missing(d)}`
  const drawn = d.entidades.filter((b) => b.icono), last = d.entidades.at(-1)!
  const total = (b: Series) => `<b>${count(inYear(d, b.quejas))}</b>`
  const bank = (b: Series, i: number) => `<button type="button" class="s${i}" data-bank="${i}" aria-pressed="false" aria-label="${b.nombre}" data-note="${NOTES[b.nombre] ?? scale}"><img src="${icon(b.icono!)}" alt=""><span>${b.nombre}</span>${total(b)}</button>`
  return `<section class="card claims"><div class="hd"><div><h2>Transacciones no reconocidas ${hint(why)}</h2><p class="who-now">Cada entidad, por mes</p></div><p>Quejas en ${d.meses.at(-1)!.slice(0, 4)}</p></div>
<div class="plot"><div class="draw">${lines(d.meses, drawn.map((b) => ({ name: b.nombre, values: b.quejas })))}</div><div class="banks" role="group" aria-label="Resaltar una entidad"><button type="button" data-bank="" aria-pressed="true" data-note="${scale}"><span>Todas</span>${total(d.entidades[0]!)}</button>${drawn.map(bank).join('')}<p><span>${last.nombre}</span>${total(last)}</p></div></div>
<p class="from"><span class="note-now">${scale}</span>${link(SOURCE, `Superfinanciera, ${until(d)}`)}</p></section>`
}

/** De qué producto salió la plata: una sola barra partida */
function products(d: Data) {
  const all = inYear(d, d.entidades[0]!.quejas), rest = all - d.productos.reduce((n, p) => n + p.quejas, 0)
  const parts = [...d.productos, { nombre: 'Otros', quejas: rest }]
  // «Otros» es lo que falta para 100, para que el redondeo no sume 101
  const whole = d.productos.map((p) => Math.round((p.quejas / all) * 100)), pct = [...whole, 100 - whole.reduce((n, v) => n + v, 0)]
  return `<section class="card used"><h2>De qué producto</h2><svg width="100%" height="14" aria-hidden="true">${parts.map((p, i) => { const x = parts.slice(0, i).reduce((n, q) => n + q.quejas, 0); return `<rect class="p${i}" x="${(x / all) * 100}%" width="${(p.quejas / all) * 100}%" height="14"/>` }).join('')}</svg>
<ul>${parts.map((p, i) => `<li><b>${pct[i]} %</b><span><i class="p${i}"></i>${p.nombre}</span><small>${count(p.quejas)} quejas</small></li>`).join('')}</ul></section>`
}

/** El color es la cantidad de quejas del mes; el globo dice además si ese mes se salió de lo normal de ese banco (su mediana) */
const AMOUNTS = [100, 500, 1000, 2000]
/** Un mes sin dato en el que sí se supo de fallas: `<nombre> <mes>` */
const KNOWN: Record<string, string> = { 'Bancolombia 2026-02': 'Ese mes tuvo fallas varios días.' }
function outages(d: Data) {
  const why = 'Quejas porque un canal del banco no funcionaba, como la app. Un banco con más clientes recibe más.'
  const row = (b: Series) => {
    const l = b.quejas.filter((v) => v !== null).sort((a, z) => a - z), usual = l[l.length >> 1]!
    const cells = b.quejas.map((v, i) => {
      const when = `${MONTHS[+d.meses[i]!.slice(5) - 1]} ${d.meses[i]!.slice(0, 4)}`, times = (v ?? 0) / usual
      return `<i class="${v === null ? 'gap' : `k${AMOUNTS.filter((t) => v >= t).length}`}" data-tip="${b.nombre}, ${when}: ${v === null ? `sin dato. ${KNOWN[`${b.nombre} ${d.meses[i]}`] ?? ''}`.trim() : `${count(v)}${times >= 1.5 ? `, ${times.toFixed(times < 10 ? 1 : 0).replace('.', ',')} veces lo normal` : ''}`}"></i>`
    })
    return `<li><img src="${icon(b.icono!)}" alt=""><span>${b.nombre}</span><div>${cells.join('')}</div><b>${count(inYear(d, b.quejas))}</b></li>`
  }
  const when = d.meses.map((m) => `<span${+m.slice(5) % 6 === 4 ? ' class="mid"' : ''}>${+m.slice(5) % 3 === 1 ? `${MONTHS[+m.slice(5) - 1]}${m.endsWith('-01') ? ` ${m.slice(2, 4)}` : ''}` : ''}</span>`)
  return `<section class="card down"><h2>¿Se cayó el banco? ${hint(why)}</h2><div class="sum"><p>Quejas por fallas de los canales de atención, por mes</p><p>En ${d.meses.at(-1)!.slice(0, 4)}</p></div><ul>${d.fallas.toSorted((a, z) => inYear(d, z.quejas) - inYear(d, a.quejas)).map(row).join('')}<li class="axis-x" aria-hidden="true"><img alt=""><span></span><div>${when.join('')}</div><b></b></li></ul>
<p class="from"><span class="ramp">Menos de 100<i class="k0"></i><i class="k1"></i><i class="k2"></i><i class="k3"></i><i class="k4"></i>2.000 o más</span>${link(SOURCE, `Superfinanciera, ${until(d)}`)}</p></section>`
}

/** Solo Nequi: los demás anotan casi todo donde queda su sede */
const STEPS = [100, 150, 200, 300]
function map(d: Data) {
  const why = 'Solo las billeteras de Nequi. Los demás bancos registran casi todas sus quejas en la ciudad de su sede, y el mapa mostraría sus oficinas y no a la gente.'
  const land = JSON.parse(readFileSync(join(FOLDER, 'departamentos.json'), 'utf8')) as Record<string, { gente: number; d: string }>
  const list = Object.entries(land).map(([name, { gente, d: shape }]) => ({ name, shape, n: d.mapa[name]!, rate: Math.round((d.mapa[name]! / gente) * 100_000) })).sort((a, b) => b.rate - a.rate)
  const say = (p: (typeof list)[number]) => `${p.name}: ${count(p.rate)} por cada 100.000 habitantes (${count(p.n)} quejas)`
  const top = list.slice(0, 10)
  return `<section class="card where"><div><h2>Dónde reclaman más ${hint(why)}</h2><p>Quejas de Nequi por cada 100.000 habitantes en ${d.meses.at(-1)!.slice(0, 4)}</p><ol>${top.map((p) => `<li><span>${p.name}</span><svg width="100%" height="8" aria-hidden="true"><rect width="${(p.rate / top[0]!.rate) * 100}%" height="8" rx="4"/></svg><b>${count(p.rate)}</b></li>`).join('')}</ol>
<p class="from">${link(SOURCE, `Superfinanciera, ${until(d)}`)}${link('https://es.wikipedia.org/wiki/Anexo:Departamentos_de_Colombia_por_población', 'Población 2025: DANE, en Wikipedia')}</p></div>
<div class="land"><svg viewBox="0 0 376 512" role="img" aria-label="Mapa de Colombia por departamento">${list.map((p) => `<path class="m${STEPS.filter((t) => p.rate >= t).length}" d="${p.shape}" data-tip="${say(p)}"/>`).join('')}</svg>
<p class="ramp">Menos de 100<i class="m0"></i><i class="m1"></i><i class="m2"></i><i class="m3"></i><i class="m4"></i>300 o más</p></div></section>`
}

/** En `/brechas`, la entrada a esta página */
export function teaser() {
  const d = read()
  return `<a class="card ask" href="./brechas/bancos"><span class="pile" aria-hidden="true">${d.entidades.filter((b) => b.icono).slice(0, 6).map((b) => `<img src="${icon(b.icono!)}" alt="">`).join('')}</span><div><h2>Posibles fraudes en los bancos</h2><p>Cada ${pace(d)} segundos alguien reclama una transacción que no reconoce. Míralo por banco, mes y departamento.</p></div><span class="cta">Ver datos bancarios</span></a>`
}

export function bancos(shell: string, globeAt = './colombia.webp') {
  const d = read(), secs = pace(d), year = d.meses.at(-1)!.slice(0, 4), total = count(inYear(d, d.entidades[0]!.quejas))
  const title = 'Reclamos a los bancos en Colombia'
  const about = `Cada ${secs} segundos alguien en Colombia reclama una transacción que no reconoce. Por banco, por mes, por producto y por departamento.`
  const body = `${cover(crimes(), `<p class="back"><a href="./brechas">‹ Brechas en Colombia</a></p><h1>Cada ${secs} segundos.</h1><p class="sub">Alguien en Colombia reclama una transacción que no reconoce.</p>
<p class="by"><b class="since" data-pace="${secs}">0</b> desde que entraste, al ritmo de ${year}</p>`)}
<main><div class="w">${products(d)}
${claimed(d)}
${outages(d)}
${map(d)}
${baits()}
<div class="note"><p>Son ${total} quejas en ${d.dias} días de ${year}, ${until(d)}. ${missing(d)}</p><p>Una queja no prueba un fraude ni una brecha. ¿Hay un error? ${link('https://github.com/judare/garita-waf/issues', 'Escríbenos')}.</p></div></div></main>
<footer class="w"><div><a href="./">Inicio</a><a href="./brechas">Brechas</a><a href="./brechas/phishing">Phishing</a><a href="https://github.com/judare/garita-waf">GitHub</a></div><p>Los nombres y logos son de sus dueños. Mapa: Natural Earth.</p></footer>`
  return paint(shell, head('/brechas/bancos', title, about), body, globeAt)
}
