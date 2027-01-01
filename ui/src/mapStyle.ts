import type { LayerSpecification, StyleSpecification } from 'maplibre-gl'
import seaDark from './pages/sea-dark.webp'
import seaLight from './pages/sea-light.webp'
import { LANG } from './lang'

export const STYLE = 'https://tiles.openfreemap.org/styles/liberty'

/** Los colores del mapa y de lo que vuela encima. */
export const NIGHT = {
  good: '64,169,255',
  bad: '255,84,76',
  spark: '#fff',
  /** Qué tanto se ve el resplandor de un punto, y el camino de un vuelo */
  glow: 0.28,
  path: 0.3,
  /** Los puntos de lo que ya llegó */
  rest: 0.95,
  /** La punta de un vuelo */
  tip: '#fff',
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
  /** Cuánto lo oscurece */
  depth: 1,
  sky: '#000000',
  horizon: '#2b3f94',
  plain: '#141f4a',
  /** Plano, lleno hasta los bordes; la portada sí es un globo */
  projection: 'mercator' as 'globe' | 'mercator',
}
/** El del panel de día: los colores de la noche, más vivos. */
export const DAY: typeof NIGHT = {
  ...NIGHT,
  water: '#2f5be0',
  river: '#3f6df0',
  country: '#ffffff',
  border: '#dfe6f5',
  closed: '#7585b5',
  relief: { ...NIGHT.relief, 'raster-opacity': ['interpolate', ['linear'], ['zoom'], 0, 1, 5, 0.9, 8, 0.3], 'raster-brightness-max': 0.82, 'raster-saturation': 0.65 },
  land: '#4f8a4a',
  green: '#4f9a4c',
  depth: 0.5,
}
/** El de la portada, claro. */
export const COVER: typeof NIGHT = {
  ...NIGHT,
  projection: 'globe',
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
export function paintWith(c: typeof NIGHT, original: StyleSpecification): StyleSpecification {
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
  sources.sea = { type: 'image', url: new URL(c.deep, document.baseURI).href, coordinates: [[w, n], [e, n], [e, s], [w, s]] }
  layers.splice(layers.findIndex((l) => l.id === 'water') + 1, 0, {
    id: 'sea',
    type: 'raster',
    source: 'sea',
    paint: { 'raster-fade-duration': 0, 'raster-opacity': c.depth },
  })
  return {
    ...style,
    sources,
    layers,
    projection: { type: c.projection },
    sky: {
      'sky-color': c.sky,
      'horizon-color': c.horizon,
      'fog-color': c.sky,
      'atmosphere-blend': ['interpolate', ['linear'], ['zoom'], 0, 0.55, 4, 0.3, 6, 0],
    },
  } as StyleSpecification
}
