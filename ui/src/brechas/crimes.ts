import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { count } from './claims'
import { FULL } from './cols'
import { FOLDER, link } from './shell'

/** El mapa de la portada de `/brechas/bancos`: cien puntos, uno por cada 1 % de los delitos informáticos denunciados. `banks.ts` los va encendiendo por delito. */
type Data = { hasta: string; total: number; delitos: { nombre: string; total: number; donde: Record<string, number> }[] }
type Dot = { x: number; y: number; ax: number; ay: number; kind: number }

/** Reparte `seats` según el peso de cada uno, sin que el redondeo sobre ni falte */
function share(weights: number[], seats: number) {
  const all = weights.reduce((n, w) => n + w, 0), exact = weights.map((w) => (w / all) * seats), out = exact.map(Math.floor)
  const order = exact.map((v, i) => [v % 1, i] as const).sort((a, b) => b[0] - a[0])
  for (let i = 0, left = seats - out.reduce((n, v) => n + v, 0); i < left; i++) out[order[i]![1]]!++
  return out
}

/** Cada punto busca su ciudad y se aparta de los demás; siempre queda igual */
const APART = 9.4
function settle(dots: Dot[]) {
  for (let step = 0; step < 400; step++) {
    for (const d of dots) { d.x += (d.ax - d.x) * 0.02; d.y += (d.ay - d.y) * 0.02 }
    for (const [i, a] of dots.entries()) for (const b of dots.slice(i + 1)) {
      const dx = b.x - a.x, dy = b.y - a.y, far = Math.hypot(dx, dy) || 0.01
      if (far >= APART) continue
      const push = (APART - far) / 2 / far
      a.x -= dx * push; a.y -= dy * push; b.x += dx * push; b.y += dy * push
    }
  }
}

export function crimes() {
  const { hasta, total, delitos } = JSON.parse(readFileSync(join(FOLDER, 'delitos.json'), 'utf8')) as Data
  const land = JSON.parse(readFileSync(join(FOLDER, 'departamentos.json'), 'utf8')) as Record<string, { centro: [number, number]; d: string }>
  const pct = delitos.map((t) => Math.round((t.total / total) * 100))
  const dots = delitos.flatMap((t, kind) => {
    const where = Object.entries(t.donde), seats = share(where.map((w) => w[1]), pct[kind]!)
    return where.flatMap(([name], i) => Array.from({ length: seats[i]! }, (_, j): Dot => {
      const [ax, ay] = land[name]!.centro, turn = (j + kind * 7) * 2.4
      return { ax, ay, x: ax + Math.cos(turn) * (2 + j), y: ay + Math.sin(turn) * (2 + j), kind }
    }))
  })
  settle(dots)
  const year = hasta.slice(0, 4)
  const row = (t: Data['delitos'][number], i: number) => `<button type="button" data-kind="${i}" aria-pressed="${!i}"><b>${pct[i]} %</b><span>${t.nombre}</span><small>${count(t.total)} denuncias</small><i></i></button>`
  return `<div class="crimes w"><svg viewBox="-6 -4 386 520" role="img" aria-label="Mapa de Colombia: cada punto es una de cada cien denuncias">${Object.values(land).map((l) => `<path d="${l.d}"/>`).join('')}${dots.map((d) => `<circle class="dot${d.kind ? '' : ' lit'}" data-kind="${d.kind}" cx="${d.x.toFixed(1)}" cy="${d.y.toFixed(1)}" r="3.9"/>`).join('')}</svg>
<div class="kinds" role="group" aria-label="Tipo de fraude o ataque"><p>Fraudes y ataques digitales denunciados en ${year}</p>${delitos.map(row).join('')}<p class="each">Cada punto es 1 de cada 100. ${link('https://www.datos.gov.co/d/4v6r-wu98', `MinDefensa, a ${FULL[+hasta.slice(5) - 1]}`)}</p></div></div>`
}
