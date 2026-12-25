type Cell = string | number | null | undefined

/** Los textos vienen de quien ataca: uno que empiece como fórmula se ejecutaría al abrir el archivo en Excel. */
function cell(value: Cell) {
  if (typeof value === 'number') return String(value)
  const text = value ?? ''
  const safe = /^\s*[=+\-@]|^[\t\r]/.test(text) ? `'${text}` : text
  return /[",\r\n]/.test(safe) ? `"${safe.replaceAll('"', '""')}"` : safe
}

export const isoDate = (at: number | null) => (at === null ? '' : new Date(at).toISOString())

/** Baja una lista como CSV: `ataques-tienda-2026-01-31.csv`. */
export function download(name: string, head: string[], rows: Cell[][]) {
  const text = [head, ...rows].map((row) => row.map(cell).join(',')).join('\r\n')
  // con la marca del principio, Excel lee bien las tildes
  const url = URL.createObjectURL(new Blob(['\uFEFF', text], { type: 'text/csv;charset=utf-8' }))
  const link = document.createElement('a')
  link.href = url
  link.download = `${name}-${new Date().toLocaleDateString('sv')}.csv`
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 10_000)
}
