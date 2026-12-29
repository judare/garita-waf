/** Las columnas de la gráfica: las usan `page.ts`, al compilar, y `main.ts`, al cambiar de años. */
export const MONTHS = ['ene', 'feb', 'mar', 'abr', 'may', 'jun', 'jul', 'ago', 'sep', 'oct', 'nov', 'dic']
export const FULL = ['enero', 'febrero', 'marzo', 'abril', 'mayo', 'junio', 'julio', 'agosto', 'septiembre', 'octubre', 'noviembre', 'diciembre']
/** Lo primero que se ve: los casos de este año y del siguiente */
export const SINCE = 2026
export const RECENT = `${SINCE} y ${SINCE + 1}`
export const ALL = 'Todos'
export type Dot = { date: string; sure: boolean }

export const within = (period: string, date: string) => period === ALL || (period === RECENT ? +date.slice(0, 4) >= SINCE : date.startsWith(period))
const TALL = 190

/** Una columna por mes, o por año si se ven todos: abajo lo confirmado, encima lo demás. `list` son los casos de esos años que pasan los filtros. */
export function columns(period: string, dates: string[]) {
  const last = [...dates].sort().at(-1)!
  if (period === ALL) {
    const first = +[...dates].sort()[0]!.slice(0, 4)
    return Array.from({ length: +last.slice(0, 4) - first + 1 }, (_, i) => ({ id: String(first + i), name: String(first + i), full: String(first + i) }))
  }
  const from = period === RECENT ? SINCE : +period, end = period === RECENT && +last.slice(0, 4) > SINCE ? +last.slice(5, 7) : 0
  return Array.from({ length: 12 + end }, (_, i) => {
    const year = from + Math.floor(i / 12), m = i % 12
    return { id: `${year}-${String(m + 1).padStart(2, '0')}`, name: MONTHS[m]! + (i > 11 && !m ? ` ${year % 100}` : ''), full: `${FULL[m]} de ${year}` }
  })
}
export function heights(id: string, list: Dot[], max: number) {
  const own = list.filter((c) => c.date.startsWith(id)), sure = own.filter((c) => c.sure).length, k = (TALL - 26) / Math.max(4, max)
  const a = sure * k, b = (own.length - sure) * k, gap = a && b ? 2 : 0
  return { n: own.length, sure: { y: TALL - a, height: a }, open: { y: TALL - a - b - gap, height: b }, label: a + b + gap + 36 }
}
export function chart(period: string, list: Dot[], dates = list.map((c) => c.date)) {
  const cols = columns(period, dates), max = Math.max(...cols.map((c) => list.filter((d) => d.date.startsWith(c.id)).length))
  return cols
    .map((c) => {
      const h = heights(c.id, list, max)
      const bar = (kind: 'sure' | 'open') => `<rect class="${kind}" x="50%" y="${h[kind].y}" width="22" height="${h[kind].height}" rx="4"/>`
      return `<button type="button" data-month="${c.id}" aria-pressed="false" aria-label="${c.full}: ${h.n}"><svg aria-hidden="true">${bar('sure')}${bar('open')}</svg><b>${h.n || ''}</b><span>${c.name}</span></button>`
    })
    .join('')
}
