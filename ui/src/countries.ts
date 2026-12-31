import { feature } from 'topojson-client'
import atlas from 'world-atlas/countries-50m.json?raw'

type Atlas = Parameters<typeof feature>[0]

/** Los que el atlas trae sin número. */
const UNNUMBERED: Record<string, string> = { Kosovo: 'XK', Somaliland: 'SO', 'N. Cyprus': 'CY', 'Indian Ocean Ter.': 'AU' }

/** Un borde que pasa del meridiano 180 al -180 le daría la vuelta al mundo (Rusia, Fiyi): se sigue de largo, a 181. */
function unwrap(ring: number[][]) {
  let turn = 0
  const out = ring.map(([lon = 0, lat = 0], i) => {
    const before = ring[i - 1]?.[0] ?? lon
    if (lon - before > 180) turn -= 360
    if (before - lon > 180) turn += 360
    return [lon + turn, lat]
  })
  // la Antártida sí rodea el polo: no cierra, se deja como viene
  return turn ? ring : out
}

/** `parts`: cada pedazo de tierra con sus huecos y la caja donde cabe, para no mirar bordes de más. */
type Shape = { cc: string; f: GeoJSON.Feature; parts: { rings: number[][][]; box: [number, number, number, number] }[] }
let world: Shape[] | undefined

/** Todos los países, de Natural Earth. Pesa: se baja solo si hace falta. */
function countries() {
  if (world) return world
  const topology = JSON.parse(atlas) as Atlas
  const all = feature(topology, topology.objects.countries!)
  world = []
  for (const f of 'features' in all ? all.features : [all]) {
    // el atlas usa el número ISO y el WAF las dos letras: `170` es `CO`
    const cc = f.id ? new Intl.Locale(`und-${f.id}`).region : UNNUMBERED[String((f.properties as { name?: string } | null)?.name)]
    if (!cc) continue
    const g = f.geometry
    const land = g.type === 'Polygon' ? [g.coordinates] : g.type === 'MultiPolygon' ? g.coordinates : []
    const parts = land.map((part) => {
      const rings = part.map(unwrap)
      const [xs, ys] = [0, 1].map((k) => rings[0]!.map((p) => p[k] ?? 0)) as [number[], number[]]
      return { rings, box: [Math.min(...xs), Math.min(...ys), Math.max(...xs), Math.max(...ys)] as [number, number, number, number] }
    })
    world.push({ cc, f: { type: 'Feature', properties: { cc }, geometry: { type: 'MultiPolygon', coordinates: parts.map((p) => p.rings) } }, parts })
  }
  return world
}

/** La silueta de los países que no entran. */
export const shapesOf = (isClosed: (cc: string) => boolean) => ({
  type: 'FeatureCollection' as const,
  features: countries().filter((c) => isClosed(c.cc)).map((c) => c.f),
})

/** ¿Cuántas veces cruza un borde quien sale de aquí hacia el este? Impar: está adentro. */
function crosses(ring: number[][], lon: number, lat: number) {
  let odd = false
  for (let i = 0, j = ring.length - 1; i < ring.length; j = i++) {
    const [ax = 0, ay = 0] = ring[i]!
    const [bx = 0, by = 0] = ring[j]!
    if (ay > lat !== by > lat && lon < ((bx - ax) * (lat - ay)) / (by - ay) + ax) odd = !odd
  }
  return odd
}

/** El país de un punto; `null` en el mar. */
export function countryAt(lon: number, lat: number) {
  // los que cruzan el meridiano 180 siguen de largo: también se busca una vuelta más allá
  const around = [lon - 360, lon, lon + 360]
  const inside = ({ rings, box: [w, s, e, n] }: Shape['parts'][number]) =>
    lat >= s && lat <= n && around.some((x) => x >= w && x <= e && rings.reduce((odd, ring) => odd !== crosses(ring, x, lat), false))
  return countries().find((c) => c.parts.some(inside))?.cc ?? null
}

/** El centro de su pedazo de tierra más grande. */
export function centerOf(cc: string) {
  const boxes = countries().find((c) => c.cc === cc)?.parts.map((p) => p.box) ?? []
  const size = ([w, s, e, n]: (typeof boxes)[number]) => (e - w) * (n - s)
  const [w, s, e, n] = boxes.sort((a, b) => size(b) - size(a))[0] ?? [0, 0, 0, 0]
  const lon = (w + e) / 2
  return { lat: (s + n) / 2, lon: lon > 180 ? lon - 360 : lon < -180 ? lon + 360 : lon }
}
