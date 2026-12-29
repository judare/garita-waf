import { MONTHS } from './cols'

export const count = (n: number) => n.toLocaleString('de-DE')

/** Una línea por entidad, y cada una llega a su fila de la lista de la derecha (`.banks`): por eso las medidas son las mismas de `brechas.css`. La escala es logarítmica: el que más recibe tiene cien veces lo del que menos. */
const TOP = 14, FLOOR = 312, ROW = 34, GUTTER = 30
const MARKS = [100, 300, 1000, 3000, 10_000, 30_000, 100_000, 300_000, 1_000_000]
export type Bank = { name: string; values: (number | null)[] }
export function lines(months: string[], banks: Bank[]) {
  // Con menos de 100 al mes casi no reportaba: su línea empieza después
  const seen = banks.map((b) => b.values.map((v) => (v !== null && v >= 100 ? v : null)))
  const flat = seen.flat().filter((v) => v !== null)
  const from = MARKS.findLastIndex((m) => m <= Math.min(...flat)), to = MARKS.findIndex((m) => m >= Math.max(...flat))
  const lo = Math.log(MARKS[from]!), k = (FLOOR - TOP) / (Math.log(MARKS[to]!) - lo), at = (v: number) => +(FLOOR - (Math.log(v) - lo) * k).toFixed(1)
  const slot = 100 / months.length, N = months.length
  const grid = MARKS.slice(from, to + 1).map((m, i) => `<line class="${i ? 'grid' : 'base'}" x1="0" x2="100%" y1="${at(m)}" y2="${at(m)}"/><text class="axis" x="-10" y="${at(m) + 4}">${count(m)}</text>`)
  const drawn = seen.map((l, i) => {
    const path = l.map((v, m) => (v === null ? '' : `${l[m - 1] ? 'L' : 'M'}${m + 0.5} ${at(v)}`)).join('')
    // La primera fila de la lista es «Todas»
    const y = at(l.at(-1) ?? MARKS[from]!), row = ROW * (i + 1.5)
    return `<g class="line s${i}" data-bank="${i}"><svg width="100%" height="${FLOOR}" viewBox="0 0 ${N} ${FLOOR}" preserveAspectRatio="none"><path d="${path}"/><path class="lead" d="M${N - 0.5} ${y}H${N}"/></svg><svg x="100%"><path class="lead" d="M0 ${y}C${GUTTER / 2} ${y} ${GUTTER / 2} ${row} ${GUTTER + 6} ${row}"/></svg></g>`
  })
  const cols = months.map((id, i) => {
    const m = +id.slice(5) - 1, x = i * slot
    const list = banks.map((b) => [b.values[i] ?? null, b.name] as const).filter((r) => r[0]).sort((a, b) => b[0]! - a[0]!)
    const wide = Math.max(0, ...list.map((r) => count(r[0]!).length))
    // Los espacios miden lo que un número, para que las cifras queden alineadas
    const say = [`${MONTHS[m]} ${id.slice(0, 4)}${list.length ? '' : ': sin dato'}`, ...list.map(([v, name]) => `${count(v!).padStart(wide, '\u2007')}  ${name}`)].join('\n')
    return `<g data-tip="${say}" data-side><rect class="hit" x="${x}%" y="0" width="${slot}%" height="${FLOOR}"/>${list.length ? `<line class="cross" x1="${x + slot / 2}%" x2="${x + slot / 2}%" y1="${TOP}" y2="${FLOOR}"/>` : `<rect class="gap" x="${x + slot * 0.17}%" y="${TOP}" width="${slot * 0.66}%" height="${FLOOR - TOP}" rx="4"/>`}${m % 3 ? '' : `<text class="when${m % 6 ? ' mid' : ''}" x="${x + slot / 2}%" y="${FLOOR + 22}">${MONTHS[m]}${m ? '' : ` ${id.slice(2, 4)}`}</text>`}</g>`
  })
  return `<svg class="lines" width="100%" height="${FLOOR + 28}" role="img" aria-label="Quejas por mes de cada entidad">${grid.join('')}${cols.join('')}${drawn.join('')}</svg>`
}
