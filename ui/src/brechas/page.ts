import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { teaser } from './bancos'
import { ALL, chart, FULL, MONTHS, RECENT, SINCE, within } from './cols'
import { cover, FOLDER, head, icon, link, paint, safe } from './shell'

/** Un caso de `brechas/<año>.json`. Cómo se llena: `docs/brechas.md`. */
type Breach = {
  id: string
  /** Cuándo se hizo público, no cuándo ocurrió */
  fecha: string
  empresa: string
  icono: string | null
  sector: string
  ciudad: string
  datos: string
  /** Lo que se afectó, cuando no se sabe qué datos salieron: es lo que sale en la lista */
  sistema?: string
  ataque: string
  riesgo: Risk
  /** El riesgo lo estimamos sin que esté confirmado qué salió */
  porConfirmar?: boolean
  estado: 'confirmado' | 'en investigación' | 'sin confirmar' | 'lo niega la entidad'
  texto: string
  /** Una cifra y de qué es: `["190.000", "personas en tres países"]` */
  alcance?: [string, string]
  quien?: string
  ocurrio?: string
  fuentes: [string, string][]
}
type Risk = 'muy alto' | 'alto' | 'medio' | 'bajo'

const RISKS: [Risk, string][] = [
  ['muy alto', 'Datos de salud, o de tarjetas que permiten pagos fraudulentos.'],
  ['alto', 'Cédula, datos bancarios, facturas o claves, que sirven para suplantar a alguien. También si se robaron dinero.'],
  ['medio', 'Datos de contacto o de perfil. También cuando no se sabe qué salió.'],
  ['bajo', 'Solo el correo, o un ataque del que no se reportan datos.'],
]
/** Dónde queda cada ciudad en `colombia.webp`, en porcentaje: salen de `map.project` al dibujarlo */
const PLACES: Record<string, [number, number]> = {
  Bogotá: [30.06, 34.30], Medellín: [28.65, 32.75], Envigado: [28.65, 32.75], Cali: [27.48, 35.85], Montería: [28.57, 30.18], Pasto: [26.61, 38.36], Bucaramanga: [31.23, 31.58], Popayán: [27.35, 36.94],
  Barranquilla: [29.86, 27.66], Valledupar: [31.42, 28.02], Barrancabermeja: [30.48, 31.73], 'Puerto Salgar': [29.53, 33.52],
}

const upper = (s: string) => s[0]!.toUpperCase() + s.slice(1)
const month = (b: Breach) => +b.fecha.slice(5, 7) - 1
const day = (b: Breach) => +b.fecha.slice(8)
const year = (b: Breach) => +b.fecha.slice(0, 4)

function read(): Breach[] {
  const seen = new Set<string>()
  const files = readdirSync(FOLDER).filter((f) => /^\d{4}\.json$/.test(f))
  return files.flatMap((file) => {
    const list = JSON.parse(readFileSync(join(FOLDER, file), 'utf8')) as Breach[]
    for (const b of list) {
      const wrong = (what: string) => { throw new Error(`brechas/${file}, «${b.id}»: ${what}`) }
      if (!/^[a-z0-9-]+$/.test(b.id) || seen.has(b.id)) wrong('el id se repite o no sirve en una dirección')
      seen.add(b.id)
      if (!new RegExp(`^${file.slice(0, 4)}-(0[1-9]|1[0-2])-(0[1-9]|[12]\\d|3[01])$`).test(b.fecha)) wrong('la fecha no es de este año')
      if (!b.fuentes.length || b.fuentes.some(([, url]) => !url.startsWith('https://'))) wrong('necesita al menos una fuente con https')
      if (!RISKS.some(([r]) => r === b.riesgo)) wrong('ese riesgo no existe')
      if (b.estado !== 'confirmado' && !b.porConfirmar) wrong('si no está confirmado, lleva `porConfirmar`')
      if (b.icono && !existsSync(join(FOLDER, 'iconos', `${b.icono}.webp`))) wrong('falta su icono')
    }
    return list
  }).sort((a, b) => b.fecha.localeCompare(a.fecha))
}

const face = (b: Breach) => `<span class="fav">${b.icono ? `<img src="${icon(b.icono)}" alt="">` : safe(b.empresa[0]!)}</span>`

/** Como la señal del celular: cuántas barras, con el color de su riesgo. */
function level(risk: Risk) {
  const at = RISKS.findIndex(([r]) => r === risk)
  const bars = [0, 1, 2, 3].map((i) => `<rect x="${i * 4.5}" y="${9.5 - i * 3}" width="3" height="${4.5 + i * 3}" rx="1"${i < 4 - at ? ' class="on"' : ''}/>`)
  return `<svg class="sig r${at}" viewBox="0 0 17 14" aria-hidden="true">${bars.join('')}</svg>${upper(risk)}`
}
const doubt = (b: Breach) =>
  b.estado === 'confirmado' ? 'Por confirmar: no se sabe con certeza qué datos salieron'
  : b.estado === 'lo niega la entidad' ? 'Por confirmar: la entidad lo niega'
  : b.estado === 'en investigación' ? 'Por confirmar: la entidad investiga'
  : 'Por confirmar: la entidad no lo ha reconocido'
const dot = (b: Breach) => (b.porConfirmar ? `<i class="maybe" role="img" data-tip="${doubt(b)}" aria-label="${doubt(b)}"></i>` : '')

function row(b: Breach) {
  const attack = b.ataque === 'Sin precisar' ? '' : safe(b.ataque)
  const small = [attack, b.estado === 'confirmado' ? '' : upper(b.estado)].filter(Boolean).join(' · ') || 'Confirmado'
  const facts: [string, string | undefined][] = [
    ['Datos expuestos', b.datos],
    ['Se afectó', b.sistema],
    ['Alcance', b.alcance ? b.alcance.join(' ') : 'Sin dato'],
    ['Ataque', b.ataque],
    ['Se lo atribuye', b.quien],
    ['Ocurrió', b.ocurrio],
    ['Se hizo público', `${day(b)} de ${FULL[month(b)]} de ${year(b)}`],
    ['Estado', upper(b.estado)],
  ]
  return `<li id="${b.id}" data-risk="${b.riesgo}" data-date="${b.fecha}" data-sure="${b.estado === 'confirmado' ? 1 : 0}"${year(b) < SINCE ? ' hidden' : ''}><button type="button" class="row" aria-haspopup="dialog">
<time datetime="${b.fecha}">${day(b)} ${MONTHS[month(b)]}${year(b) === SINCE ? '' : `<small>${year(b)}</small>`}</time>${face(b)}
<span class="firm"><b>${safe(b.empresa)}</b><small>${safe(b.sector)} · ${safe(b.ciudad)}</small></span>
<span class="what"><b>${safe(b.sistema ?? b.datos)}</b><small>${small}</small></span>
<span class="lvl">${level(b.riesgo)}${dot(b)}</span>
<svg class="ch" viewBox="0 0 24 24" aria-hidden="true"><path d="m9 6 6 6-6 6"/></svg></button>
<div class="more" hidden><p class="lvl big">${level(b.riesgo)}</p>${b.porConfirmar ? `<p class="doubt"><i class="maybe"></i>${doubt(b)}</p>` : ''}
<p class="tale">${safe(b.texto)}</p>
<dl>${facts.map(([k, v]) => (v ? `<div><dt>${k}</dt><dd>${safe(v)}</dd></div>` : '')).join('')}</dl>
<h3>Fuentes</h3><ul class="src">${b.fuentes.map(([name, url]) => `<li><a href="${safe(url)}" target="_blank" rel="noopener nofollow"><b>${safe(name)}</b><small>${new URL(url).hostname.replace(/^www\./, '')}</small><span aria-hidden="true">↗</span></a></li>`).join('')}</ul></div></li>`
}

/** El globo con un punto por ciudad y los últimos casos, como en la presentación. */
function globe(all: Breach[]) {
  const count = new Map<string, number>()
  for (const b of all) {
    const at = PLACES[b.ciudad]
    if (at) count.set(at.join(), (count.get(at.join()) ?? 0) + 1)
  }
  const dots = [...count].map(([at, n]) => {
    const [x, y] = at.split(',')
    return `<circle class="wave" cx="${x}" cy="${y}" r="${(0.75 + Math.sqrt(n) * 0.13).toFixed(2)}"/><circle class="spot" cx="${x}" cy="${y}" r="${(0.42 + Math.sqrt(n) * 0.09).toFixed(2)}"/>`
  })
  const seats: [number, number][] = [[43, 20], [45, 31], [45.5, 43]]
  const last = all.filter((b) => b.icono && PLACES[b.ciudad]).slice(0, 3)
  const ways = last.map((b, i) => {
    const [x, y] = PLACES[b.ciudad]!, [a, c] = seats[i]!
    return `<path pathLength="1" d="M${a} ${c}Q${(a + x) / 2} ${Math.min(c, y) - 5} ${x} ${y}"/>`
  })
  const tags = last.map((b, i) => `<a class="tag t${i}" href="#${b.id}"><img src="${icon(b.icono!)}" alt="">${safe(b.empresa.split(' y ')[0]!)}<small>${day(b)} ${MONTHS[month(b)]}</small></a>`)
  return `<svg viewBox="0 0 100 100" aria-hidden="true">${ways.join('')}${dots.join('')}</svg>${tags.join('')}`
}

/** `brechas.html` es el molde; los casos salen de `brechas/`, un archivo por año. */
export function breaches(shell: string, globeAt = './colombia.webp') {
  const every = read(), all = every.filter((b) => within(RECENT, b.fecha))
  const last = every[0]!, old = [...new Set(every.map(year))].filter((y) => y < SINCE).map(String)
  const sure = all.filter((b) => b.estado === 'confirmado').length
  const title = 'Brechas en Colombia'
  const about = `${every.length} incidentes de seguridad que se han hecho públicos en Colombia desde ${old.at(-1)}: a quién, qué datos y qué tan grave, con sus fuentes.`
  const credit = link('https://brechas.es/', 'brechas.es')
  const tab = (id: string, label: string, n: number, on = false) => `<button type="button" data-risk="${id}" aria-pressed="${on}"><span>${label}</span><b>${n}</b><small>${id === '*' ? `${sure} confirmados` : `${Math.round((n / all.length) * 100)} %`}</small></button>`
  const body = `${cover(globe(all), `<h1>Brechas en Colombia.</h1><p class="sub">Los incidentes de seguridad que se han hecho públicos en ${RECENT}.</p>
<p class="by">Inspirado en ${credit}, de <a href="https://www.youtube.com/@midudev" target="_blank" rel="noopener"><img src="${icon('midudev')}" alt="" width="22" height="22">midudev</a></p>`)}
<main><div class="w"><div class="seg years" role="group" aria-label="Años">${[RECENT, ...old, ALL].map((p, i) => `<button type="button" data-years="${p}" aria-pressed="${!i}">${p}</button>`).join('')}</div>
<div class="top"><section class="card nums" aria-label="Casos por mes"><div class="tabs">${tab('*', 'Casos', all.length, true)}${RISKS.map(([r]) => tab(r, `Riesgo ${r}`, all.filter((b) => b.riesgo === r).length)).join('')}</div>
<div class="year">${chart(RECENT, all.map((b) => ({ date: b.fecha, sure: b.estado === 'confirmado' })))}</div><p class="legend"><i class="sure"></i>Confirmado<i class="open"></i>Por confirmar<span class="past" hidden>De antes de ${SINCE}, solo los más conocidos</span></p></section>
<section class="card state"><h2>Cifras oficiales</h2><p>De 2026. No dicen a quién le pasó.</p><dl><div><dt>Incidentes que atendió ColCERT</dt><dd>677</dd></div><div><dt>Con acceso a información sin permiso</dt><dd>117</dd></div><div><dt>Denuncias por entrar a un sistema sin permiso</dt><dd>17.086</dd></div><div><dt>Denuncias por violación de datos personales</dt><dd>10.217</dd></div></dl><p class="from">${link('https://www.datos.gov.co/d/agi2-ekag', 'ColCERT, al 3 dic')}${link('https://www.datos.gov.co/d/4v6r-wu98', 'MinDefensa, al 30 nov')}</p></section></div>
${teaser()}
<div class="bar"><h2>Casos</h2><span class="count" aria-live="polite">${all.length}</span><button type="button" class="clear" hidden></button><label class="find"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="10.5" cy="10.5" r="6.5"/><path d="m20 20-4.8-4.8"/></svg><input type="search" placeholder="Buscar" aria-label="Buscar empresa, sector o dato" autocomplete="off"></label>
<div class="seg state-seg" role="group" aria-label="Estado"><button type="button" data-sure="*" aria-pressed="true">Todos</button><button type="button" data-sure="1" aria-pressed="false">Confirmados</button><button type="button" data-sure="0" aria-pressed="false">Por confirmar</button></div></div>
<ul class="rows">${every.map(row).join('\n')}</ul><p class="none" hidden>Nada con ese filtro. <button type="button"></button></p>
<section class="crit"><h2>Cómo estimamos el riesgo</h2><ul>${RISKS.map(([r, why]) => `<li><p class="lvl">${level(r)}</p><p>${why}</p></li>`).join('')}<li><p class="lvl"><i class="maybe"></i>Por confirmar</p><p>El nivel es nuestro cálculo: la entidad no lo ha reconocido o no se sabe qué salió.</p></li></ul>
<div class="note"><p>Es una orientación nuestra, no una valoración oficial. La idea y los criterios de riesgo son de ${credit}.</p><p>Lo confirmado lo reconoce la entidad o una autoridad. Lo demás lo contó al menos un medio que revisó una muestra, y puede resultar falso. En Colombia también existe ${link('https://brechas.co/', 'brechas.co')}, que usamos para cotejar.</p><p>¿Falta un caso, hay un error o eres la entidad? ${link('https://github.com/judare/garita-waf/issues', 'Escríbenos')}.</p></div></section></div></main>
<footer class="w"><div><a href="./">Inicio</a><a href="https://github.com/judare/garita-waf">GitHub</a><span>Último caso: ${day(last)} de ${FULL[month(last)]} de ${year(last)}</span></div><p>Los nombres y logos son de sus dueños y solo identifican cada caso. Mapa: © OpenFreeMap © OpenStreetMap.</p></footer>
<dialog class="side" tabindex="-1" aria-labelledby="quien"><header><span class="face"></span><div><h2 id="quien"></h2><p></p></div><button type="button" class="x" aria-label="Cerrar"><svg viewBox="0 0 12 12" aria-hidden="true"><path d="m2 2 8 8M10 2l-8 8"/></svg></button></header><div class="inside"></div><footer><button type="button" class="copy">Copiar enlace</button><button type="button" class="step" data-by="-1" aria-label="Caso anterior"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="m6 15 6-6 6 6"/></svg></button><button type="button" class="step" data-by="1" aria-label="Caso siguiente"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg></button></footer></dialog>`
  return paint(shell, head('/brechas', title, about), body, globeAt)
}
