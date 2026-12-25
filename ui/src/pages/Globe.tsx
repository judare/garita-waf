import maplibregl, { type LayerSpecification, type Map as MapLibre, type StyleSpecification } from 'maplibre-gl'
import 'maplibre-gl/dist/maplibre-gl.css'
import { useEffect, useImperativeHandle, useRef, type Ref } from 'react'
import type { Live, Place, Spot } from '../api'
import seaDark from './sea-dark.webp'
import seaLight from './sea-light.webp'
import { LANG } from '../lang'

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

const STYLE = 'https://tiles.openfreemap.org/styles/liberty'
const FLIGHT = 1500
const RIPPLE = 700
const MAX_FLIGHTS = 150
const STEPS = 40

/** Los colores del mapa y de lo que vuela encima. */
const NIGHT = {
  good: '64,169,255',
  bad: '255,84,76',
  spark: '#fff',
  /** De día los puntos son nítidos con borde blanco, como los pines de Mapas; de noche brillan */
  ring: '',
  halo: 'rgba(255,255,255,.2)',
  land: '#1f3322',
  water: '#233584',
  river: '#2b3f94',
  border: '#6b6b75',
  green: '#23452a',
  area: '#26282a',
  highway: '#4a4538',
  road: '#34363a',
  country: '#c7c7cc',
  city: '#98989f',
  sea: '#5b78dc',
  outline: 'rgba(10,12,14,.85)',
  outlineWidth: 1.2,
  /** Los países que no entran */
  closed: '#2c2c2f',
  /** El que está bajo el mouse */
  hover: ['#ffffff', 0.2, 'rgba(255,255,255,.75)'] as [string, number, string],
  relief: {
    'raster-opacity': ['interpolate', ['linear'], ['zoom'], 0, 0.95, 5, 0.8, 8, 0.2],
    'raster-brightness-max': 0.52,
    'raster-saturation': 0.5,
    'raster-contrast': 0.12,
  } as Record<string, unknown>,
  /** Capas con color propio, por encima de lo general */
  own: [] as [RegExp, Record<string, unknown>][],
  /** Oscurece el mar donde es hondo (`ui/sea.py`) */
  deep: seaDark,
  sky: '#000000',
  horizon: '#2b3f94',
  plain: '#141f4a',
}
const DAY: typeof NIGHT = {
  good: '0,122,255',
  bad: '255,59,48',
  spark: '#1d1d1f',
  ring: '#fff',
  halo: 'rgba(0,0,0,.14)',
  land: '#eaf3cf',
  water: '#9ed8f8',
  river: '#8fd0f5',
  border: '#b7aec6',
  green: '#c9ecaa',
  area: '#ece9e3',
  highway: '#fde9a6',
  road: '#ffffff',
  country: '#3a3a3c',
  city: '#55555a',
  sea: '#2f72b8',
  outline: 'rgba(255,255,255,.92)',
  outlineWidth: 1.4,
  closed: '#cfcfd4',
  hover: ['#ffffff', 0.45, 'rgba(60,60,67,.6)'],
  // bosques, pastos y desiertos en verdes y arena suaves
  relief: {
    'raster-opacity': ['interpolate', ['linear'], ['zoom'], 0, 1, 5, 1, 8, 0.35],
    'raster-brightness-min': 0.12,
    'raster-saturation': 0.4,
    'raster-contrast': 0.05,
  },
  own: [
    [/^boundary/, { 'line-opacity': 1 }],
    [/^park$/, { 'fill-color': '#c4ea9f', 'fill-opacity': 1 }],
    [/^landcover_wood/, { 'fill-color': '#bfe79a', 'fill-opacity': 0.8 }],
    [/^landcover_grass/, { 'fill-opacity': 0.8 }],
    [/^landcover_sand/, { 'fill-color': '#f6efcf' }],
    [/^landuse_residential/, { 'fill-opacity': 0.7 }],
    [/^landuse_(hospital|school|cemetery|pitch|track)/, { 'fill-color': '#e8e5ee' }],
    [/^aeroway_fill/, { 'fill-color': '#e4e2ea' }],
    [/^(road|bridge|tunnel)_(?!.*rail).*casing/, { 'line-color': '#dcd7ce' }],
    [/trunk_primary.*casing/, { 'line-color': '#e5cf86' }],
    [/motorway(?!.*casing)/, { 'line-color': '#fbd36b' }],
    [/motorway.*casing/, { 'line-color': '#e2bd55' }],
  ],
  deep: seaLight,
  sky: '#ffffff',
  horizon: '#ffffff',
  plain: '#5fabec',
}

/** Desde qué zoom se lee cada nombre. */
const LABELS: [RegExp, number][] = [
  [/country_2/, 3.8],
  [/country_3/, 4.4],
  [/water/, 5],
  [/state/, 5],
  [/city|town/, 4.6],
]

/** El estilo "liberty" con los colores de Mapas de Apple. */
function paintWith(c: typeof NIGHT, original: StyleSpecification): StyleSpecification {
  const style = structuredClone(original)
  const drop =
    /^(building-3d|road_area_pattern|poi_|road_one_way|highway-shield|road_shield|airport|label_(other|village))/
  const layers = style.layers.filter((l) => !drop.test(l.id)) as LayerSpecification[]
  for (const layer of layers) {
    const { id, type } = layer
    const paint = ((layer as { paint?: Record<string, unknown> }).paint ??= {})
    const layout = ((layer as { layout?: Record<string, unknown> }).layout ??= {})
    if (id === 'background') paint['background-color'] = c.land
    else if (id === 'natural_earth') {
      layer.maxzoom = 9
      Object.assign(paint, c.relief)
    } else if (id === 'water') paint['fill-color'] = c.water
    else if (id.startsWith('waterway') && type === 'line') paint['line-color'] = c.river
    else if (/^boundary/.test(id)) Object.assign(paint, { 'line-color': c.border, 'line-opacity': 0.55 })
    else if (type === 'fill') {
      delete paint['fill-pattern']
      delete paint['fill-outline-color']
      const green = /park|wood|grass/.test(id)
      Object.assign(paint, { 'fill-color': green ? c.green : c.area, 'fill-opacity': 0.6 })
    } else if (type === 'line') {
      paint['line-color'] = /motorway|trunk|primary/.test(id) ? c.highway : c.road
      delete paint['line-pattern']
    }
    for (const [name, own] of c.own) if (name.test(id)) Object.assign(paint, own)
    if (type === 'symbol') {
      // de lejos, solo los países más grandes; lo demás aparece al acercarse
      const from = LABELS.find(([name]) => name.test(id))?.[1]
      if (from) layer.minzoom = Math.max(layer.minzoom ?? 0, from)
      if (layout['text-field'])
        layout['text-field'] = ['coalesce', ['get', `name:${LANG}`], ['get', 'name:latin'], ['get', 'name']]
      Object.assign(paint, {
        'text-color': /water/.test(id) ? c.sea : /country/.test(id) ? c.country : c.city,
        'text-halo-color': c.outline,
        'text-halo-width': c.outlineWidth,
      })
    }
  }
  const sources = { ...style.sources }
  // el mundo entero en Mercator, como las teselas
  const [w, n, e, s] = [-180, 85.0511, 180, -85.0511]
  sources.sea = { type: 'image', url: new URL(c.deep, location.href).href, coordinates: [[w, n], [e, n], [e, s], [w, s]] }
  layers.splice(layers.findIndex((l) => l.id === 'water') + 1, 0, {
    id: 'sea',
    type: 'raster',
    source: 'sea',
    paint: { 'raster-fade-duration': 0 },
  })
  return {
    ...style,
    sources,
    layers,
    projection: { type: 'globe' },
    sky: {
      'sky-color': c.sky,
      'horizon-color': c.horizon,
      'fog-color': c.sky,
      'atmosphere-blend': ['interpolate', ['linear'], ['zoom'], 0, 0.55, 4, 0.3, 6, 0],
    },
  } as StyleSpecification
}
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
  projection: { type: 'globe' },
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
            const bad = r.stopped || !['clean', 'trusted', 'origin'].includes(r.tag)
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
      map.current?.flyTo({
        center: middleOf(props.current.spots, props.current.server),
        zoom: fit(box.current!, props.current.right) + 0.9,
        duration: 1600,
      })
    },
    world() {
      map.current?.flyTo({ center: middleOf(props.current.spots, props.current.server), zoom: fit(box.current!, props.current.right), duration: 1600 })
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
        center: middleOf(props.current.spots, props.current.server),
        zoom: fit(el, props.current.right) + 0.9,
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
        if (!e.originalEvent.ctrlKey) e.preventDefault()
      })
      if (matchMedia('(pointer: coarse)').matches) m.dragPan.disable()
      m.setPadding({ top: 0, bottom: 0, left: 0, right: props.current.right })
      m.on('click', (e) => {
        const near = props.current.spots
          .map((s) => ({ s, d: visible(m, s.lon, s.lat) ? m.project([s.lon, s.lat]).dist(e.point) : Infinity }))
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
    map.current?.setStyle(styled(p.light), { diff: false })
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
      <div ref={box} className="!absolute inset-0" />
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
  const dot = (x: number, y: number, r: number, color: string) => {
    ctx.fillStyle = color
    ctx.beginPath()
    ctx.arc(x, y, r, 0, Math.PI * 2)
    ctx.fill()
  }

  // de dónde llega el tráfico del día
  const most = Math.max(1, ...spots.map((s) => s.n))
  // los grandes abajo: los chicos no se pierden
  for (const s of spots.toSorted((a, b) => b.n - a.n)) {
    if (!visible(m, s.lon, s.lat)) continue
    const at = m.project([s.lon, s.lat])
    const color = s.bad * 2 > s.n ? colors.bad : colors.good
    const r = 2 + 7 * Math.sqrt(s.n / most)
    if (colors.ring) {
      dot(at.x, at.y, r + 1.4, colors.ring)
      dot(at.x, at.y, r, `rgb(${color})`)
    } else {
      dot(at.x, at.y, r + 3, `rgba(${color},.28)`)
      dot(at.x, at.y, r, `rgba(${color},.95)`)
    }
  }

  // levantar una curva es alejarla del centro del globo; de cerca el mapa es plano y ya no se levanta
  const lift = Math.max(0, Math.min(1, (5 - zoom) / 2))
  ctx.lineCap = 'round'
  for (const f of flights) {
    const color = f.bad ? colors.bad : colors.good
    const t = Math.max(0, Math.min(1, (time - f.start) / FLIGHT))
    const gone = Math.max(0, (time - f.start - FLIGHT) / RIPPLE)
    const head = (1 - (1 - t) ** 2) * STEPS
    const points = f.path.map(([lon, lat], i) => {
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
    line(0, head, 1.2, 0.3 * (1 - gone))
    if (t < 1) {
      line(head - 9, head, 2.4, 0.9)
      const [i, part] = [Math.floor(head), head % 1]
      const [a, b] = [points[i]!, points[Math.min(STEPS, i + 1)]!]
      if (a.seen) {
        const [x, y] = [a.x + (b.x - a.x) * part, a.y + (b.y - a.y) * part]
        dot(x, y, 7, `rgba(${color},.22)`)
        if (colors.ring) dot(x, y, 4.4, colors.ring)
        dot(x, y, 2.6, colors.ring ? `rgb(${color})` : colors.spark)
      }
    } else if (points[STEPS]!.seen) {
      ctx.strokeStyle = `rgba(${color},${0.8 * (1 - gone)})`
      ctx.lineWidth = 1.5
      ctx.beginPath()
      ctx.arc(points[STEPS]!.x, points[STEPS]!.y, 6 + gone * 20, 0, Math.PI * 2)
      ctx.stroke()
    }
  }

  if (visible(m, server.lon, server.lat)) {
    const at = m.project([server.lon, server.lat])
    dot(at.x, at.y, 9, colors.halo)
    if (colors.ring) dot(at.x, at.y, 6.6, colors.ring)
    dot(at.x, at.y, 5, colors.spark)
  }
}
