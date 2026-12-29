import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { FULL, MONTHS } from './cols'
import { cover, FOLDER, head, icon, link, paint, safe, SHEET } from './shell'

/** `/brechas/phishing`: páginas falsas para engañar a gente en Colombia. Los casos salen de `brechas/phishing.json` (`node brechas/phishing.mjs`). */
type Case = {
  id: string; fecha: string; marca: string; icono: string | null; grupo: string
  /** Siempre con los puntos entre corchetes: ninguna dirección falsa se puede abrir ni copiar */
  sitio: string
  canal: string | null; gancho: string | null; texto: string | null; pide: string[] | null; estado: string; fuentes: [string, string][]
}
const GROUPS: [string, string][] = [['banco', 'Bancos y pagos'], ['recibo', 'Recibos'], ['gobierno', 'Gobierno'], ['noticia', 'Noticias falsas'], ['otro', 'Otros']]
/** Primero las que cuentan un engaño distinto, luego los que se repiten en muchas y al final las que solo tienen la dirección */
function read() {
  const all = JSON.parse(readFileSync(join(FOLDER, 'phishing.json'), 'utf8')) as Case[]
  const rank = (c: Case) => (!c.gancho || c.gancho.startsWith('Se titula') ? 2 : +(all.filter((o) => o.gancho === c.gancho).length > 6))
  return all.map((c) => ({ c, at: rank(c) })).sort((a, b) => a.at - b.at).map((x) => x.c)
}
const need = (all: Case[], sitio: string) => all.find((c) => c.sitio === sitio) ?? (() => { throw new Error(`brechas/phishing.json no tiene ${sitio}`) })()

/** Los mensajes de la portada: los cuenta la fuente, y aquí se vuelven a escribir. `[dirección]` es la falsa y `mark`, lo que la delata */
const LURES: { by: string; text: string; site: string; mark: string; clue: string }[] = [
  { by: 'Mensaje de texto', text: 'Bancolombia: se activó tu PLAN CARDIF por $109.990. Para cancelar el cobro entra a', site: 'virtualsucursaldemonitoreo[.]ru', mark: '[.]ru', clue: 'Termina en .ru, de Rusia. La del banco es bancolombia.com.' },
  { by: 'WhatsApp', text: 'Ya salió el bono mujer de $850.000. Inscríbete aquí:', site: 'bonomujergov[.]co', mark: 'gov[.]co', clue: 'Le falta un punto: las páginas del Gobierno terminan en .gov.co.' },
  { by: 'Anuncio en Google', text: 'Recarga Nequi por PSE', site: 'negui[.]com[.]co', mark: 'negui', clue: 'Dice negui, con g.' },
  { by: 'Mensaje de texto', text: 'Tu paquete está en su último tramo. Paga el impuesto para recibirlo:', site: 'pagatuimpuesto472[.]com', mark: 'pagatuimpuesto', clue: 'La de 4-72 es 4-72.com.co, sin promesas ni órdenes en el nombre.' },
  { by: 'Mensaje de texto', text: 'Claro: evita la suspensión de tu línea postpago. Paga hoy con 50 % de descuento:', site: 'tuspromosmarzo[.]com', mark: 'tuspromosmarzo', clue: 'No dice Claro. Una persona perdió $340.000 con este enlace.' },
]
function phone(all: Case[]) {
  const one = LURES.map(({ by, text, site, mark, clue }, i) => {
    const [source, url] = need(all, site).fuentes[0]!
    const [before, after] = site.split(mark)
    return `<article class="lure${i ? '' : ' now'}"><p class="by-whom">${by}</p><p class="bubble">${text} <b>${before}<mark>${mark}</mark>${after}</b></p><p class="clue"><b>La pista</b>${clue}</p><p class="origin">${link(url, source.replace(/ \(.*/, ''))}</p></article>`
  })
  return `<div class="lures w"><div class="phone">${one.join('')}<div class="pick" role="group" aria-label="Mensajes">${LURES.map((_, i) => `<button type="button" aria-label="Mensaje ${i + 1}" aria-pressed="${!i}"><i></i></button>`).join('')}</div></div></div>`
}

/** Las falsas van con corchetes hasta en el HTML; `phish.ts` los quita solo para jugar, y nunca son enlaces */
const ROUNDS: { ask: string; real: string; fake: string; why: string }[] = [
  { ask: 'Quieres pagar el agua en Bogotá', real: 'acueducto.com.co', fake: 'acueductobogota[.]com', why: 'La falsa salía como anuncio en los buscadores.' },
  { ask: 'Vas a hacer un trámite en la DIAN', real: 'dian.gov.co', fake: 'diancolombia[.]co', why: 'Las del Gobierno terminan en .gov.co. La falsa ofrecía remates de carros que no existían.' },
  { ask: 'Buscas un televisor en Ktronix', real: 'ktronix.com', fake: 'ktronixcolombia[.]com', why: 'La falsa era una copia de la tienda, con descuentos enormes.' },
  { ask: 'Necesitas el pasaporte', real: 'cancilleria.gov.co', fake: 'micancilleria[.]com', why: 'La falsa estafó a más de 200 personas, según Noticias RCN.' },
  { ask: 'Te llegó el recibo de EPM', real: 'epm.com.co', fake: 'epmfactura[.]st', why: 'La falsa cobraba recibos. Desconfía de las que terminan en .st, .top o .online.' },
]
function duel(all: Case[]) {
  ROUNDS.forEach((r) => need(all, r.fake))
  return `<section class="card duel" data-rounds="${safe(JSON.stringify(ROUNDS))}"><p class="turn">1 de ${ROUNDS.length}</p><h2>¿Cuál es la verdadera?</h2><p class="ask-now">${ROUNDS[0]!.ask}</p><div class="pair"><button type="button"></button><button type="button"></button></div><div class="told" aria-live="polite"><p></p><button type="button" class="cta" hidden>Siguiente</button></div></section>`
}

const face = (c: Pick<Case, 'marca' | 'icono'>) => `<span class="fav">${c.icono ? `<svg viewBox="0 0 26 26" aria-hidden="true"><use href="#i-${c.icono}"/></svg>` : c.marca[0]}</span>`
const STATES: Record<string, string> = { reported: 'Reportada', confirmed: 'Confirmada', down: 'Ya no funciona' }

function row(c: Case) {
  const [y, m, d] = c.fecha.split('-') as [string, string, string], group = GROUPS.find(([g]) => g === c.grupo)![1]
  const facts: [string, string | null][] = [['Dirección falsa', c.sitio], ['Cómo llegaba', c.canal], ['Pedía', c.pide?.join(', ') ?? null], ['Se reportó', `${+d} de ${FULL[+m - 1]} de ${y}`], ['Estado', STATES[c.estado] ?? c.estado]]
  return `<li id="${c.id}" data-group="${c.grupo}" data-brand="${c.marca}"><button type="button" class="row" aria-haspopup="dialog"><time datetime="${c.fecha}">${+d} ${MONTHS[+m - 1]}<small>${y}</small></time>${face(c)}
<span class="firm"><b>${c.marca}</b><small>${group}</small></span><span class="what"><b>${c.sitio}</b><small>${safe(c.gancho ?? 'Copia de su página')}</small></span><span class="via">${c.canal ?? ''}</span><svg class="ch" viewBox="0 0 24 24" aria-hidden="true"><path d="m9 6 6 6-6 6"/></svg></button>
<div class="more" hidden><p class="tale">${safe(c.gancho ?? 'Una página que se hace pasar por la verdadera.')}</p><dl>${facts.map(([k, v]) => (v ? `<div><dt>${k}</dt><dd>${v}</dd></div>` : '')).join('')}</dl>${c.texto ? `<h3>Qué dice la fuente</h3><p class="said">${safe(c.texto)}</p>` : ''}
<h3>Fuentes</h3><ul class="src">${c.fuentes.map(([name, url]) => `<li><a href="${safe(url)}" target="_blank" rel="noopener nofollow"><b>${safe(name)}</b><small>${new URL(url).hostname.replace(/^www\./, '')}</small><span aria-hidden="true">↗</span></a></li>`).join('')}</ul></div></li>`
}

function copied(all: Case[]) {
  const count = new Map<string, Case[]>()
  for (const c of all) if (c.marca !== 'Sin marca') count.set(c.marca, [...(count.get(c.marca) ?? []), c])
  const brands = [...count.values()].sort((a, b) => b.length - a.length)
  const tab = (id: string, label: string, n: number) => `<button type="button" data-group="${id}" aria-pressed="${id === '*'}"><span>${label}</span><b>${n}</b><small>${id === '*' ? `${brands.length} marcas` : `${Math.round((n / all.length) * 100)} %`}</small></button>`
  const why = 'Son los casos que encontramos, no todos los que existen. A las marcas con más clientes las copian más.'
  return `<section class="card copied"><div class="hd"><div><h2>A quién copian <button type="button" class="hint" data-tip="${why}" aria-label="${why}">i</button></h2></div></div><div class="tabs">${tab('*', 'Todas', all.length)}${GROUPS.map(([id, label]) => tab(id, label, all.filter((c) => c.grupo === id).length)).join('')}</div>
<div class="seek"><label><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="10.5" cy="10.5" r="6.5"/><path d="m20 20-4.8-4.8"/></svg><input type="search" role="combobox" aria-expanded="false" aria-controls="ideas" aria-autocomplete="list" placeholder="Busca marca o enlace" aria-label="Busca una marca o pega un enlace" autocomplete="off" autocapitalize="off" spellcheck="false"></label><ul id="ideas" role="listbox" aria-label="Sugerencias" hidden></ul></div></section>`
}

const AFTER = `<section class="crit after"><h2>Si ya diste tus datos</h2><ul>
<li><p class="lvl">1. Llama a tu banco</p><p>Al número que está detrás de la tarjeta. Pide bloquear la cuenta y anota el número del reporte.</p></li>
<li><p class="lvl">2. Cambia las claves</p><p>Desde la aplicación oficial, nunca desde el mensaje. También donde uses la misma clave.</p></li>
<li><p class="lvl">3. Reclama</p><p>Primero a tu banco, por escrito. Si no responde bien, a la ${link('https://www.superfinanciera.gov.co', 'Superfinanciera')}.</p></li>
<li><p class="lvl">4. Denuncia</p><p>En el ${link('https://caivirtual.policia.gov.co', 'CAI Virtual')} de la Policía. Guarda el mensaje y los pantallazos.</p></li></ul>`

/** La entrada a esta página, en `/brechas` y en `/brechas/bancos` */
export function baits() {
  const all = read()
  const faces = ['bancolombia', 'davivienda', 'nequi', 'dian', 'epm', 'claro']
  return `<a class="card ask" href="./brechas/phishing"><span class="pile" aria-hidden="true">${faces.map((f) => `<img src="${icon(f)}" alt="">`).join('')}</span><div><h2>Páginas falsas</h2><p>${all.length} direcciones que copian a bancos, recibos y entidades del Gobierno. ¿Sabrías cuál es la verdadera?</p></div><span class="cta">Ver phishing</span></a>`
}

export function phishing(shell: string, globeAt = './colombia.webp') {
  const all = read(), icons = [...new Set(all.map((c) => c.icono).filter((i) => i !== null))]
  const title = 'Phishing en Colombia'
  const about = `${all.length} páginas falsas que copian a bancos, servicios públicos y entidades en Colombia: qué dicen, cómo reconocerlas y qué hacer si caíste.`
  const body = `<svg class="sprite" width="0" height="0" aria-hidden="true">${icons.map((i) => `<symbol id="i-${i}" viewBox="0 0 26 26"><image href="${icon(i)}" width="26" height="26"/></symbol>`).join('')}</svg>
${cover(phone(all), `<p class="back"><a href="./brechas">‹ Brechas en Colombia</a></p><h1>No era tu banco.</h1><p class="sub">${all.length} páginas falsas para engañar a gente en Colombia, con sus fuentes.</p><p class="by">Mensajes recreados de casos reales</p>`)}
<main><div class="w">${duel(all)}
${copied(all)}
<div class="bar"><h2>Páginas falsas</h2><span class="count" aria-live="polite">${all.length}</span><button type="button" class="clear" hidden></button></div>
<ul class="rows sites">${all.map(row).join('\n')}</ul><p class="none" hidden>No la tenemos. Eso no quiere decir que sea segura. <button type="button">Ver todas</button></p><button type="button" class="rest">Ver todas</button>
${AFTER}
<div class="note"><p>Reportada: una fuente pública la señala y no la hemos comprobado. Confirmada: lo dijo la entidad o una autoridad. Muchas ya no funcionan. Las direcciones van con corchetes para que nadie las abra.</p><p>La mayoría de los casos son de ${link('https://github.com/proyecto-condor/condor-datos', 'Proyecto Cóndor')}, una base abierta. ¿Falta una o hay un error? ${link('https://github.com/judare/garita-waf/issues', 'Escríbenos')}.</p></div></section></div></main>
<footer class="w"><div><a href="./">Inicio</a><a href="./brechas">Brechas</a><a href="./brechas/bancos">Bancos</a><a href="https://github.com/judare/garita-waf">GitHub</a></div><p>Los nombres y logos son de sus dueños: a ellos también los suplantan.</p></footer>
${SHEET}`
  return paint(shell, head('/brechas/phishing', title, about), body, globeAt)
}
