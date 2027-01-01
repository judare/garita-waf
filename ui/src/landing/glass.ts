// Vidrio líquido: el borde dobla lo que hay detrás, como una lente. Chrome lo dibuja con un filtro SVG; los demás
// navegadores no lo aceptan en `backdrop-filter` y se quedan con el vidrio esmerilado del CSS.

const NS = 'http://www.w3.org/2000/svg'
const LENS = /Chrome\//.test(navigator.userAgent) && !matchMedia('(prefers-reduced-transparency:reduce)').matches
const BEND = 46
let defs: SVGElement | undefined
const made = new Map<string, string>()

const node = (name: string, at: Record<string, string | number>) => {
  const e = document.createElementNS(NS, name)
  for (const k in at) e.setAttribute(k, String(at[k]))
  return e
}

/** Cuánto se corre cada punto: nada en el centro, y cada vez más hacia el borde. Rojo es de lado; verde, de arriba abajo. */
function lens(w: number, h: number, r: number): string {
  const c = document.createElement('canvas')
  c.width = w
  c.height = h
  const g = c.getContext('2d')!, im = g.createImageData(w, h), edge = Math.min(h / 2, 22)
  for (let y = 0; y < h; y++)
    for (let x = 0; x < w; x++) {
      const px = x + 0.5 - w / 2, py = y + 0.5 - h / 2, qx = Math.abs(px) - (w / 2 - r), qy = Math.abs(py) - (h / 2 - r)
      const ax = Math.max(qx, 0), ay = Math.max(qy, 0), far = Math.hypot(ax, ay)
      const inside = r - far - Math.min(Math.max(qx, qy), 0)
      const t = Math.max(0, 1 - inside / edge), k = 1 - Math.sqrt(Math.max(0, 1 - t * t))
      const nx = far > 0 ? ax / far : qx > qy ? 1 : 0, ny = far > 0 ? ay / far : qx > qy ? 0 : 1, i = (y * w + x) * 4
      im.data[i] = 128 - Math.sign(px) * nx * k * 127
      im.data[i + 1] = 128 - Math.sign(py) * ny * k * 127
      im.data[i + 2] = 128
      im.data[i + 3] = 255
    }
  g.putImageData(im, 0, 0)
  return c.toDataURL()
}

function filter(w: number, h: number, r: number): string {
  const key = `${w}x${h}x${r}`, old = made.get(key)
  if (old) return old
  if (!defs) {
    const svg = node('svg', { width: 0, height: 0, 'aria-hidden': 'true', class: 'lens' }) as SVGElement
    document.body.append(svg)
    defs = svg
  }
  const id = `lens-${made.size}`, box = { x: 0, y: 0, width: w, height: h }
  const f = node('filter', { id, ...box, filterUnits: 'userSpaceOnUse', primitiveUnits: 'userSpaceOnUse', 'color-interpolation-filters': 'sRGB' })
  f.append(
    node('feImage', { href: lens(w, h, r), ...box, preserveAspectRatio: 'none', result: 'map' }),
    node('feDisplacementMap', { in: 'SourceGraphic', in2: 'map', scale: BEND, xChannelSelector: 'R', yChannelSelector: 'G' }),
  )
  defs.append(f)
  made.set(key, id)
  return id
}

const fit = (e: HTMLElement) => {
  const w = e.offsetWidth, h = e.offsetHeight
  if (!w || !h) return
  const r = Math.min(parseFloat(getComputedStyle(e).borderTopLeftRadius) || 0, w / 2, h / 2)
  e.style.backdropFilter = `blur(${e.dataset.frost ?? 2}px) url(#${filter(w, h, r)}) saturate(1.7) brightness(${e.dataset.dim ?? 0.92})`
}
const sizes = LENS ? new ResizeObserver((all) => all.forEach((e) => fit(e.target as HTMLElement))) : undefined

export function glass(e: HTMLElement) {
  e.classList.add('glass')
  sizes?.observe(e)
  return e
}
export const unglass = (e: Element) => sizes?.unobserve(e)
/** Lo mismo como `ref` de React: la lente, mientras el elemento esté. */
export const lensed = (e: HTMLElement | null) => {
  if (!e) return
  glass(e)
  return () => unglass(e)
}
