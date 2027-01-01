import maplibregl, { type Map as MapLibre, type StyleSpecification } from 'maplibre-gl'
import 'maplibre-gl/dist/maplibre-gl.css'
import { useEffect, useImperativeHandle, useRef, type Ref } from 'react'
import type { Live, Place, Spot } from '../api'
import { DAY, NIGHT, paintWith, STYLE } from '../mapStyle'

/**
 * Un globo como el de Mapas de Apple, de noche o de día según el modo: teselas de OpenFreeMap con el relieve apagado. Encima, en un lienzo, cada
 * solicitud vuela desde donde salió hasta el servidor.
 */
export type GlobeApi = {
  play: (requests: Live[]) => void
  go: (to: { lat: number; lon: number; zoom: number }) => void
  /** De cerca, donde está lo que se mira */
  home: () => void
  world: () => void
  zoom: (by: number) => void
}

const FLIGHT = 1500
const RIPPLE = 700
const MAX_FLIGHTS = 150
const STEPS = 40

/** Los países que no entran, en gris: sobre la tierra y debajo del agua, las vías y los nombres. */
function mute(style: StyleSpecification, color: string, shapes: Shapes): StyleSpecification {
  const layers = [...style.layers]
  const at = layers.findIndex((l) => /^water/.test(l.id))
  layers.splice(at < 0 ? layers.length : at, 0, {
    id: 'closed',
    type: 'fill',
    source: 'closed',
    // sin suavizar el borde: donde el mapa corta un país en pedazos se vería una línea
    paint: { 'fill-antialias': false, 'fill-color': color, 'fill-opacity': ['interpolate', ['linear'], ['zoom'], 1, 0.93, 5, 0.86, 8, 0.4] },
  })
  return { ...style, layers, sources: { ...style.sources, closed: { type: 'geojson', data: shapes } } }
}

/** Todos los países, invisibles hasta que el mouse pasa por encima. */
function addHover(m: MapLibre, [color, opacity, edge]: (typeof NIGHT)['hover'], shapes: Shapes) {
  const over = ['boolean', ['feature-state', 'over'], false]
  const under = m.getStyle().layers.find((l) => /^water/.test(l.id))?.id
  m.addSource('world', { type: 'geojson', data: shapes, promoteId: 'cc' })
  m.addLayer(
    { id: 'over', type: 'fill', source: 'world', paint: { 'fill-antialias': false, 'fill-color': color, 'fill-opacity': ['case', over, opacity, 0] as never } },
    under,
  )
  m.addLayer(
    { id: 'over-edge', type: 'line', source: 'world', paint: { 'line-color': edge, 'line-width': ['case', over, 1.4, 0] as never } },
    under,
  )
}

/** Sin las teselas: un globo liso donde igual se ve el tráfico. */
const plain = (c: typeof NIGHT): StyleSpecification => ({
  version: 8,
  sources: {},
  layers: [{ id: 'background', type: 'background', paint: { 'background-color': c.plain } }],
  projection: { type: c.projection },
})

type Shapes = ReturnType<typeof import('../countries').shapesOf>
/** Los países de la lista o, con `only`, todos menos esos. */
export type Closed = { list: string[]; only: boolean }
type Flight = { start: number; path: [number, number][]; far: number; bad: boolean }

/** El camino más corto sobre la esfera, y qué tan largo es (0 a 1 = media vuelta). */
function greatCircle(a: Place | Spot, b: { lat: number; lon: number }) {
  const rad = Math.PI / 180
  const vector = (lat: number, lon: number) => {
    const c = Math.cos(lat * rad)
    return [c * Math.cos(lon * rad), c * Math.sin(lon * rad), Math.sin(lat * rad)] as const
  }
  const [p, q] = [vector(a.lat, a.lon), vector(b.lat, b.lon)]
  const angle = Math.acos(Math.min(1, Math.max(-1, p[0] * q[0] + p[1] * q[1] + p[2] * q[2])))
  const path: [number, number][] = []
  for (let i = 0; i <= STEPS; i++) {
    const t = i / STEPS
    const [u, v] =
      angle < 1e-4 ? [1 - t, t] : [Math.sin((1 - t) * angle) / Math.sin(angle), Math.sin(t * angle) / Math.sin(angle)]
    const [x, y, z] = [u * p[0] + v * q[0], u * p[1] + v * q[1], u * p[2] + v * q[2]]
    path.push([Math.atan2(y, x) / rad, Math.atan2(z, Math.hypot(x, y)) / rad])
  }
  return { path, far: angle / Math.PI }
}

export default function Globe(p: {
  ref: Ref<GlobeApi>
  server: { lat: number; lon: number }
  spots: Spot[]
  light: boolean
  closed: Closed | null
  /** Lo que tapa el panel a la derecha */
  right: number
  onReady: () => void
  /** Tocaron un país, o un punto que está en él */
  onPick: (cc: string) => void
}) {
  const box = useRef<HTMLDivElement>(null)
  const canvas = useRef<HTMLCanvasElement>(null)
  const map = useRef<MapLibre | null>(null)
  const flights = useRef<Flight[]>([])
  const waiting = useRef(new Set<ReturnType<typeof setTimeout>>())
  const props = useRef(p)
  const original = useRef<StyleSpecification | null>(null)
  const shapes = useRef<Shapes | null>(null)
  const styled = (light: boolean) => {
    const colors = light ? DAY : NIGHT
    const style = original.current ? paintWith(colors, original.current) : plain(colors)
    return shapes.current ? mute(style, colors.closed, shapes.current) : style
  }
  props.current = p
  const closed = JSON.stringify(p.closed)

  useImperativeHandle(p.ref, () => ({
    play(requests) {
      if (document.hidden || !map.current) return
      const placed = requests.filter((r) => r.place).slice(-MAX_FLIGHTS)
      placed.forEach((r, i) => {
        // repartidas en el segundo que falta para las siguientes
        const timer = setTimeout(
          () => {
            waiting.current.delete(timer)
            if (flights.current.length >= MAX_FLIGHTS) return
            const bad = r.stopped
            flights.current.push({ start: performance.now(), bad, ...greatCircle(r.place!, props.current.server) })
          },
          (i / placed.length) * 1000,
        )
        waiting.current.add(timer)
      })
    },
    go({ lat, lon, zoom }) {
      map.current?.flyTo({ center: [lon, lat], zoom, duration: 1800, essential: true })
    },
    home() {
      map.current?.flyTo({ ...opening(box.current!, props.current), duration: 1600 })
    },
    world() {
      const { spots, server, right, light } = props.current
      map.current?.flyTo({ center: middleOf(spots, server), zoom: (light ? whole : fit)(box.current!, right), duration: 1600 })
    },
    zoom(by) {
      map.current?.easeTo({ zoom: map.current.getZoom() + by, duration: 300 })
    },
  }))

  useEffect(() => {
    const el = box.current!
    const surface = canvas.current!
    const ctx = surface.getContext('2d')!
    const timers = waiting.current
    let alive = true
    let frame = 0
    let size: ResizeObserver
    let onScreen: IntersectionObserver | undefined
    void (async () => {
      original.current = await fetch(STYLE)
        .then((r) => (r.ok ? (r.json() as Promise<StyleSpecification>) : Promise.reject(new Error())))
        .catch(() => null)
      if (!alive) return
      const m = new maplibregl.Map({
        container: el,
        style: styled(props.current.light),
        ...opening(el, props.current),
        attributionControl: false,
        dragRotate: false,
        touchPitch: false,
        pitchWithRotate: false,
        maxZoom: 11,
      })
      map.current = m
      m.touchZoomRotate.disableRotation()
      // la página sigue debajo: la rueda y un dedo la mueven a ella; pellizcar (o Ctrl y la rueda) acerca el mapa
      m.on('wheel', (e) => {
        const { ctrlKey, deltaX, deltaY } = e.originalEvent
        if (ctrlKey) return
        e.preventDefault()
        // el plano se repite: de lado se recorre sin fin
        if (!props.current.light || Math.abs(deltaX) <= Math.abs(deltaY)) return
        e.originalEvent.preventDefault()
        m.panBy([deltaX, 0], { duration: 0 })
      })
      let finger: number | null = null
      m.on('touchstart', (e) => (finger = e.points.length === 1 ? e.point.x : null))
      m.on('touchmove', (e) => {
        if (finger === null || e.points.length > 1 || !props.current.light || m.dragPan.isEnabled()) return
        m.panBy([finger - e.point.x, 0], { duration: 0 })
        finger = e.point.x
      })
      if (matchMedia('(pointer: coarse)').matches) m.dragPan.disable()
      m.setPadding({ top: 0, bottom: 0, left: 0, right: props.current.right })
      m.on('click', (e) => {
        const near = props.current.spots
          // en el plano, el de la copia que se tocó
          .map((s) => ({ s, d: visible(m, s.lon, s.lat) ? m.project([props.current.light ? e.lngLat.lng + turn(e.lngLat.lng, s.lon) : s.lon, s.lat]).dist(e.point) : Infinity }))
          .sort((a, b) => a.d - b.d)[0]
        if (near && near.d < 16) return props.current.onPick(near.s.cc)
        import('../countries').then((c) => {
          const cc = under(c, e)
          if (alive && cc) props.current.onPick(cc)
        }, () => {})
      })
      // por fuera del globo da el borde más cercano: ahí no hay nada
      const under = (c: typeof import('../countries'), e: maplibregl.MapMouseEvent) => {
        if (m.project(e.lngLat).dist(e.point) > 4) return null
        const { lng, lat } = e.lngLat.wrap()
        return c.countryAt(lng, lat)
      }
      let over: string | null = null
      const lit = (cc: string | null) => {
        if (m.getSource('world')) {
          if (over && over !== cc) m.setFeatureState({ source: 'world', id: over }, { over: false })
          if (cc) m.setFeatureState({ source: 'world', id: cc }, { over: true })
        }
        over = cc
        m.getCanvas().style.cursor = cc ? 'pointer' : ''
      }
      let lately: maplibregl.MapMouseEvent | null = null
      if (matchMedia('(hover: hover)').matches) {
        m.on('mousemove', (e) => {
          // el mouse avisa más veces de las que se dibuja: solo cuenta la última
          const idle = !lately
          lately = e
          if (!idle) return
          const wait = import('../countries')
          requestAnimationFrame(() =>
            wait.then((c) => {
              const last = lately!
              lately = null
              if (!alive || !m.getLayer('background')) return
              // cambiar de modo o de países rehace el mapa, y esto se va con él
              if (!m.getSource('world')) addHover(m, (props.current.light ? DAY : NIGHT).hover, c.shapesOf(() => true))
              lit(under(c, last))
            }, () => (lately = null)),
          )
        })
        m.on('mouseout', () => lit(null))
        m.on('dragstart', () => lit(null))
      }
      m.once('load', () => props.current.onReady())
      size = new ResizeObserver(() => {
        const ratio = Math.min(devicePixelRatio, 2)
        surface.width = el.clientWidth * ratio
        surface.height = el.clientHeight * ratio
        ctx.setTransform(ratio, 0, 0, ratio, 0, 0)
        m.resize()
      })
      size.observe(el)
      // fuera de la pantalla no se dibuja
      let seen = true
      onScreen = new IntersectionObserver(([entry]) => (seen = entry?.isIntersecting ?? true))
      onScreen.observe(el)
      let last = 0
      const tick = (time: number) => {
        frame = requestAnimationFrame(tick)
        if (time - last < 15 || !seen) return
        last = time
        flights.current = flights.current.filter((f) => time - f.start < FLIGHT + RIPPLE)
        draw(ctx, m, props.current, flights.current, time)
      }
      frame = requestAnimationFrame(tick)
    })()
    return () => {
      alive = false
      cancelAnimationFrame(frame)
      timers.forEach(clearTimeout)
      size?.disconnect()
      onScreen?.disconnect()
      map.current?.remove()
      map.current = null
    }
  }, [])

  useEffect(() => {
    map.current?.easeTo({ padding: { top: 0, bottom: 0, left: 0, right: p.right }, duration: 300 })
  }, [p.right])

  useEffect(() => {
    if (!map.current) return
    map.current.setStyle(styled(p.light), { diff: false })
    // del globo al plano cambia lo que cabe
    map.current.jumpTo(opening(box.current!, props.current))
  }, [p.light])

  useEffect(() => {
    let alive = true
    const show = (found: Shapes | null) => {
      if (!alive || found === shapes.current) return
      shapes.current = found
      map.current?.setStyle(styled(props.current.light), { diff: false })
    }
    const { list, only } = (JSON.parse(closed) as Closed | null) ?? { list: [], only: false }
    if (!list.length) show(null)
    // sin las siluetas el mapa sigue sirviendo
    else import('../countries').then((m) => show(m.shapesOf((cc) => list.includes(cc) !== only)), () => {})
    return () => {
      alive = false
    }
  }, [closed])

  return (
    <>
      <div ref={box} className="!absolute inset-0 day:touch-pan-y" />
      <canvas ref={canvas} aria-hidden className="pointer-events-none absolute inset-0 h-full w-full" />
    </>
  )
}

/** Donde está la gente: ahí abre el mapa. Con la raíz, una ciudad enorme no se lo lleva todo. */
function middleOf(spots: Spot[], server: { lat: number; lon: number }): [number, number] {
  const rad = Math.PI / 180
  let [x, y, z] = [0, 0, 0]
  for (const s of spots.length ? spots : [{ ...server, n: 1 }]) {
    const w = Math.sqrt(s.n)
    x += w * Math.cos(s.lat * rad) * Math.cos(s.lon * rad)
    y += w * Math.cos(s.lat * rad) * Math.sin(s.lon * rad)
    z += w * Math.sin(s.lat * rad)
  }
  return [Math.atan2(y, x) / rad, Math.atan2(z, Math.hypot(x, y)) / rad]
}

/** Cuánto mide el mundo plano, en píxeles */
const worldOf = (zoom: number) => 512 * 2 ** zoom
/** La altura de una latitud en el mapa plano, de 0 a 1 */
const flatY = (lat: number) => 0.5 - Math.asinh(Math.tan((lat * Math.PI) / 180)) / (2 * Math.PI)
/** De una longitud a otra por el lado corto */
const turn = (from: number, to: number) => ((((to - from + 180) % 360) + 360) % 360) - 180

type View = { spots: Spot[]; server: { lat: number; lon: number }; right: number; light: boolean }
/** Como abre el mapa. De día es plano: se acerca hasta donde caben la gente y el servidor. */
function opening(el: HTMLElement, { spots, server, right, light }: View): { center: [number, number]; zoom: number } {
  const center = middleOf(spots, server)
  if (!light) return { center, zoom: fit(el, right) + 0.9 }
  const east = turn(center[0], server.lon)
  const [from, to] = [flatY(center[1]), flatY(server.lat)]
  const zoom = Math.log2(Math.min((el.clientWidth - right) / (Math.abs(east) / 360), el.clientHeight / Math.abs(to - from)) * 0.47 / 512)
  const middle = Math.atan(Math.sinh(Math.PI * (1 - (from + to)))) / (Math.PI / 180)
  return { center: [center[0] + east / 2, middle], zoom: Math.max(whole(el, right), Math.min(4.5, zoom)) }
}
/** El zoom con el que el mundo plano llena el recuadro. */
const whole = (el: HTMLElement, right: number) => Math.log2(Math.max(el.clientWidth - right, el.clientHeight) / 512)

/** El zoom con el que el globo cabe entero. */
function fit(el: HTMLElement, right: number) {
  const free = Math.min(el.clientWidth - right, el.clientHeight) * 0.86
  return Math.log2((free * Math.PI) / 512)
}

function visible(m: MapLibre, lon: number, lat: number) {
  return !(m.transform as unknown as { isLocationOccluded(at: maplibregl.LngLat): boolean }).isLocationOccluded(
    new maplibregl.LngLat(lon, lat),
  )
}

/** El camino de un vuelo en el plano: una curva suave, seguida aunque cruce el borde del mapa. */
function bowed(m: MapLibre, f: Flight) {
  const [[lon, lat], [toLon, toLat]] = [f.path[0]!, f.path[STEPS]!]
  const [a, b] = [m.project([lon, lat]), m.project([lon + turn(lon, toLon), toLat])]
  // hacia arriba; las que van casi derechas se abren en abanico
  const side = b.x < a.x ? 1 : -1
  const [nx, ny] = [(a.y - b.y) * side * 0.18, (b.x - a.x) * side * 0.18]
  return f.path.map((_, i) => {
    const t = i / STEPS
    const up = Math.sin(Math.PI * t)
    return { x: a.x + (b.x - a.x) * t + nx * up, y: a.y + (b.y - a.y) * t + ny * up, seen: true }
  })
}

function draw(
  ctx: CanvasRenderingContext2D,
  m: MapLibre,
  { server, spots, right, light }: { server: { lat: number; lon: number }; spots: Spot[]; right: number; light: boolean },
  flights: Flight[],
  time: number,
) {
  const { clientWidth: width, clientHeight: height } = ctx.canvas
  ctx.clearRect(0, 0, width, height)
  const colors = light ? DAY : NIGHT
  const zoom = m.getZoom()
  const middle = { x: (width - right) / 2, y: height / 2 }
  const world = worldOf(zoom)
  /** Cuánto hay que correr algo para verlo en cada copia del plano */
  const copies = (from: number, to = from) => {
    if (!light) return [0]
    const out: number[] = []
    for (let k = Math.ceil((-20 - to) / world); from + k * world < width + 20; k++) out.push(k * world)
    return out
  }
  const dot = (x: number, y: number, r: number, color: string) => {
    ctx.fillStyle = color
    ctx.beginPath()
    ctx.arc(x, y, r, 0, Math.PI * 2)
    ctx.fill()
  }

  // de dónde llega el tráfico del día
  const most = Math.max(1, ...spots.map((s) => s.n))
  // de día cada círculo es de un solo color: los ataques van al lado de lo normal del mismo lugar, no encima
  const taken = new Map<string, number>()
  // los grandes abajo: los chicos no se pierden
  const dots = spots
    .toSorted((a, b) => b.n - a.n)
    .filter((s) => visible(m, s.lon, s.lat))
    .flatMap((s) => {
      const at = m.project([s.lon, s.lat])
      const r = 2 + 7 * Math.sqrt(s.n / most)
      const place = `${s.lat},${s.lon}`
      const beside = light ? taken.get(place) : undefined
      taken.set(place, r)
      const x = at.x + (beside === undefined ? 0 : beside + r + 1)
      return copies(x).map((dx) => ({ x: x + dx, y: at.y, r, color: s.bad * 2 > s.n ? colors.bad : colors.good }))
    })
  const glow = (d: (typeof dots)[number]) => dot(d.x, d.y, d.r + 3, `rgba(${d.color},${colors.glow})`)
  // y ningún resplandor tiñe a un vecino
  if (light) dots.forEach(glow)
  for (const d of dots) {
    if (!light) glow(d)
    dot(d.x, d.y, d.r, `rgba(${d.color},${colors.rest})`)
  }

  // levantar una curva es alejarla del centro del globo; de cerca el mapa es plano y ya no se levanta
  const lift = Math.max(0, Math.min(1, (5 - zoom) / 2))
  ctx.lineCap = 'round'
  for (const f of flights) {
    const color = f.bad ? colors.bad : colors.good
    const t = Math.max(0, Math.min(1, (time - f.start) / FLIGHT))
    const gone = Math.max(0, (time - f.start - FLIGHT) / RIPPLE)
    const head = (1 - (1 - t) ** 2) * STEPS
    const points = light ? bowed(m, f) : f.path.map(([lon, lat], i) => {
      const at = m.project([lon, lat])
      const up = 1 + Math.sin((Math.PI * i) / STEPS) * f.far * 0.55 * lift
      return {
        x: middle.x + (at.x - middle.x) * up,
        y: middle.y + (at.y - middle.y) * up,
        // lo que va por detrás del globo no se dibuja
        seen: visible(m, lon, lat),
      }
    })
    const line = (from: number, to: number, w: number, alpha: number) => {
      ctx.strokeStyle = `rgba(${color},${alpha})`
      ctx.lineWidth = w
      ctx.beginPath()
      let pen = false
      for (let i = Math.max(0, Math.floor(from)); i <= Math.min(STEPS, Math.ceil(to)); i++) {
        const at = points[i]!
        if (!at.seen) pen = false
        else if (pen) ctx.lineTo(at.x, at.y)
        else {
          ctx.moveTo(at.x, at.y)
          pen = true
        }
      }
      ctx.stroke()
    }
    const xs = points.map((at) => at.x)
    for (const dx of copies(Math.min(...xs), Math.max(...xs))) {
      ctx.save()
      ctx.translate(dx, 0)
      line(0, head, 1.2, colors.path * (1 - gone))
      if (t < 1) {
        line(head - 9, head, 2.4, 0.9)
        const [i, part] = [Math.floor(head), head % 1]
        const [a, b] = [points[i]!, points[Math.min(STEPS, i + 1)]!]
        if (a.seen) {
          const [x, y] = [a.x + (b.x - a.x) * part, a.y + (b.y - a.y) * part]
          dot(x, y, 7, `rgba(${color},.22)`)
          dot(x, y, colors.tip ? 2.6 : 3.2, colors.tip || `rgb(${color})`)
        }
      } else if (points[STEPS]!.seen) {
        ctx.strokeStyle = `rgba(${color},${0.8 * (1 - gone)})`
        ctx.lineWidth = 1.5
        ctx.beginPath()
        ctx.arc(points[STEPS]!.x, points[STEPS]!.y, 6 + gone * 20, 0, Math.PI * 2)
        ctx.stroke()
      }
      ctx.restore()
    }
  }

  if (visible(m, server.lon, server.lat)) {
    const at = m.project([server.lon, server.lat])
    for (const dx of copies(at.x)) {
      dot(at.x + dx, at.y, 9, colors.halo)
      dot(at.x + dx, at.y, 5, colors.spark)
    }
  }
}
