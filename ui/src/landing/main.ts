import maplibregl from 'maplibre-gl'
import 'maplibre-gl/dist/maplibre-gl.css'
import type { StyleSpecification } from 'maplibre-gl'
import { countryAt, shapesOf } from '../countries'
import { LANG, tr } from '../lang'
import { COVER, paintWith, STYLE } from '../mapStyle'
import { glass, unglass } from './glass'
import { flag, GOOD, KINDS, label, PASS, SHOES, SHOP, TOOLS, type Kind } from './kinds'
import { panel } from './panel'
import './landing.css'

// Los enlaces de cuando el panel vivía aquí, con `#`
if (/^#(cuenta|invitacion|[0-9a-f]{12})(\/|$)/.test(location.hash)) location.replace(`app/${location.hash.slice(1)}`)
const $ = (q: string) => document.querySelector(q) as any
const LOGO = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2.5 21.5v-10a9.5 9.5 0 0 1 8.2-9.42V21.5z"/><path d="M13.3 14.1h8.2v7.4h-8.2z"/><path d="M13.3 2.08a9.5 9.5 0 0 1 8.2 9.42h-8.2z"/></svg>'
document.querySelectorAll('.logo').forEach((e) => e.insertAdjacentHTML('afterbegin', LOGO))
if (localStorage.getItem('garita.token')) $('.in').textContent = tr('Ir al panel', 'Open the panel')
const CMD = 'curl -fsSL https://github.com/judare/garita-waf/releases/latest/download/install.sh \\\n  | sudo bash -s -- --url https://garita.run --key gk_…'
$('.cmd').innerHTML = CMD.replace(/(https:\S+)|(gk_…)|\b(curl|sudo|bash)\b|(--?[a-zA-Z]+)|(--|[|\\])/g, (t, url, key, run, flag) => `<span class="${url ? 'url' : key ? 'key-' : run ? 'run' : flag ? 'arg' : 'sign'}">${t}</span>`)
const still = matchMedia('(prefers-reduced-motion:reduce)').matches, touch = matchMedia('(pointer:coarse)').matches
// el servidor, en el país de quien abre la página; Bogotá si no se sabe
const SERVER = { lat: 4.65, lon: -74.1 }, SHIELD = 8.5, STEPS = 60, RAD = Math.PI / 180
const names = new Intl.DisplayNames(LANG, { type: 'region' })
// las que más se conocen van primero: es lo que se ve al abrir
const ATTACKS = [TOOLS[0]!, TOOLS[1]!, KINDS[1]!, TOOLS[2]!, TOOLS[4]!, KINDS[0]!, TOOLS[0]!, TOOLS[3]!, KINDS[2]!, TOOLS[5]!, TOOLS[1]!, KINDS[3]!]
const plain = (code: string): Kind => ({ name: '', code, say: '' })
let FROM_BAD: [string, number, number][] = [['de', 50.1, 8.7], ['nl', 52.4, 4.9], ['us', 39, -77.5], ['br', -23.5, -46.6], ['ru', 55.7, 37.6], ['cn', 31.2, 121.5], ['ng', 6.5, 3.4], ['gb', 51.5, -0.1], ['za', -26.2, 28], ['ca', 45.5, -73.6], ['fr', 48.8, 2.3], ['in', 19, 72.8]]
let FROM_OK: [string, number, number][] = [['es', 40.4, -3.7], ['mx', 19.4, -99.1], ['ar', -34.6, -58.4], ['us', 34, -118.2], ['cl', -33.4, -70.6], ['br', -8, -34.9], ['pt', 38.7, -9.1], ['pe', -12, -77]]

type Flight = { start: number; ms: number; stop: number; path: [number, number][]; far: number; bad: boolean; cc: string; kind: Kind; tag?: HTMLElement; w: number; h: number; done?: boolean; mine?: boolean; side?: number; up?: number; seen?: number; hit?: number; bits: number[][] }
const flights: Flight[] = [], count: Record<string, [number, number]> = {}
type Point = [number, number, number]
function arc(lat: number, lon: number) {
  const v = (a: number, o: number): Point => [Math.cos(a * RAD) * Math.cos(o * RAD), Math.cos(a * RAD) * Math.sin(o * RAD), Math.sin(a * RAD)]
  const p = v(lat, lon), q = v(SERVER.lat, SERVER.lon), g = Math.acos(Math.max(-1, Math.min(1, p[0] * q[0] + p[1] * q[1] + p[2] * q[2]))) || 1e-4
  const path = Array.from({ length: STEPS + 1 }, (_, i) => { const t = i / STEPS, a = g < 1e-3 ? 1 - t : Math.sin((1 - t) * g) / Math.sin(g), b = g < 1e-3 ? t : Math.sin(t * g) / Math.sin(g), x = a * p[0] + b * q[0], y = a * p[1] + b * q[1], z = a * p[2] + b * q[2]; return [Math.atan2(y, x) / RAD, Math.atan2(z, Math.hypot(x, y)) / RAD] as [number, number] })
  return { path, far: g / Math.PI, stop: Math.max(0.25, 1 - SHIELD * RAD / g) }
}
function launch(cc: string, lat: number, lon: number, kind: Kind, named: boolean, mine = false, delay = 0) {
  const a = arc(lat, lon); let tag: HTMLElement | undefined
  if (named) { tag = document.createElement('div'); tag.className = 'tag'; tag.innerHTML = `${flag(cc)}${label(kind)}<b>${kind.why ? (kind.stars ? kind.name : kind.why) + tr(' · bloqueada', ' · blocked') : PASS}</b>`; tag.style.opacity = '0'; $('#tags').append(tag) }
  flights.push({ ...a, start: performance.now() + delay, ms: 1500 + a.far * 3600, bad: !!kind.why, cc, kind, tag, mine, w: tag?.offsetWidth ?? 0, h: tag?.offsetHeight ?? 0, bits: Array.from({ length: named ? 26 : 8 }, () => [Math.random() * 2 - 1, Math.random(), 1 + Math.random() * 1.8]) })
}
const log = $('#log'); const small = () => innerWidth <= 700
function note(cc: string, kind: Kind) {
  const li = document.createElement('li'); li.className = kind.why ? 'no' : 'ok'; li.innerHTML = `${flag(cc)}${label(kind)}<b>${kind.why ?? PASS}</b>`; glass(li)
  li.style.cssText = 'transform:translateY(-34px) scale(.96)'; li.style.setProperty('--o', '0'); log.prepend(li); void li.offsetWidth
  const max = small() ? 3 : 5, gap = small() ? 62 : 68; [...log.children].forEach((e: any, i) => { e.style.transform = `translateY(${i * gap}px)`; e.style.setProperty('--o', i < max ? 1 : 0); if (i > max + 1) { unglass(e); e.remove() } })
}
note('mx', plain(SHOP))
note('de', KINDS[0]!)
note('es', plain(SHOES))
note('nl', TOOLS[1]!)
note('us', TOOLS[0]!)
function landed(f: Flight) {
  const c = (count[f.cc] ??= [0, 0]); c[0]++; if (f.bad) c[1]++
  if (f.tag) { f.tag.classList.add(f.bad ? 'no' : 'ok'); f.w = f.tag.offsetWidth; note(f.cc, f.kind) }
  if (f.mine) $('.res').innerHTML = `<b class="${f.bad ? 'no' : 'ok'}">${f.bad ? tr('No llegó.', 'It never got there.') : tr('Pasa.', 'It gets in.')}</b>${f.kind.say}`
  if (tipOn) showTip()
}

let base = { lon: -46, lat: 14, r: 460, x: 0.73, y: 0.54 }
let off = { lon: 0, lat: 0, z: 0 }, W = innerWidth, H = innerHeight, page = -1, dirty = true
const ez = (x: number) => (x < 0 ? 0 : x > 1 ? 1 : x * x * (3 - 2 * x)), mix = (a: any, b: any, t: number) => Object.fromEntries(Object.keys(a).map((k) => [k, k === 'r' ? a.r * (b.r / a.r) ** t : a[k] + (b[k] - a[k]) * t])) as typeof base
const story = $('.story'), end = $('.end'), hud = $('#hud'), [t1, t2] = document.querySelectorAll('.t h2') as any
function shots() {
  const m = small()
  // el servidor queda a la izquierda del globo, y el resto del mundo a la derecha
  const at = (lon: number, up: number) => ({ lon: SERVER.lon + lon, lat: SERVER.lat * 0.72 + up * (1 - Math.abs(SERVER.lat) / 70) })
  return m ? [{ ...at(22, 7), r: W * 0.72, x: 0.5, y: 0.75 }, { ...SERVER, r: H * 0.75, x: 0.5, y: 0.47 }, { ...at(16, 7), r: W * 0.72, x: 0.5, y: 0.72 }, { ...at(12, -7), r: W * 0.98, x: 0.5, y: 0.86 }]
    : [{ ...at(30, 12), r: Math.min(H * 0.62, W * 0.39), x: 0.75, y: 0.55 }, { ...SERVER, r: H * 1.25, x: 0.7, y: 0.52 }, { ...at(34, 11), r: Math.min(H * 0.8, W * 0.5), x: 0.7, y: 0.53 }, { ...at(22, 3), r: Math.min(H * 1.1, W * 0.7), x: 0.82, y: 0.6 }]
}
let map: maplibregl.Map
let moving = false
function camera() {
  const s = scrollY, S = shots(), a = story.offsetTop, z = story.offsetHeight - H
  const p = (s - a) / z, q = ez((s - (a + z)) / H), e = ez((s - end.offsetTop + H) / H)
  let c = mix(S[0], S[1], ez((p + 0.12) / 0.55)); c = mix(c, S[2], q); if (e > 0) c = mix(S[2], S[3], e); base = c
  if (page !== s) { if (page >= 0) { const k = Math.exp(-Math.abs(s - page) / 160); off = { lon: off.lon * k, lat: off.lat * k, z: off.z * k } } page = s; dirty = true }
  const h = ez((p - 0.36) / 0.12), k = ez((p - 0.46) / 0.12); t1.style.opacity = (1 - h) * ez((p + 0.35) / 0.3); t1.style.transform = `translateY(${-30 * h}px)`; t2.style.opacity = k; t2.style.transform = `translateY(${30 * (1 - k)}px)`
  $('#veil').style.opacity = ez((p + 0.35) / 0.3) * (1 - ez(q * 1.6)); $('#hint').classList.toggle('hide', s > H * 0.25 || played)
  log.style.setProperty('--a', String(ez((p - 0.3) / 0.2))); log.style.transform = `translateY(${40 * (1 - ez((p - 0.3) / 0.2))}px)`
  // junto al panel el globo se va: solo queda el cielo
  const over = $('.over').getBoundingClientRect(), shown = Math.max(1 - ez((H * 0.95 - over.top) / (H * 0.45)), ez((H * 0.75 - over.bottom) / (H * 0.45)))
  $('#globe').style.opacity = shown; hud.classList.toggle('hide', shown < 0.6 || (small() && ((p > -0.4 && q < 0.6) || e > 0.5))); covered = shown === 0
  $('.night').style.opacity = ez((s - a - z * 0.35) / (H * 1.7))
  if (dirty && map) { dirty = false; moving = true
    const lat = Math.max(-75, Math.min(75, base.lat + off.lat)), px = base.x * W, py = base.y * H
    map.jumpTo({ center: [base.lon + off.lon, lat], zoom: Math.log2((base.r * 2 * Math.PI) / 512 * Math.cos(lat * RAD)) + off.z, padding: { left: Math.max(0, 2 * px - W), right: Math.max(0, W - 2 * px), top: Math.max(0, 2 * py - H), bottom: Math.max(0, H - 2 * py) } }); moving = false }
}
let covered = false, played = false
const kept = () => { const c = map.getCenter(), lat = c.lat; off.lon = ((c.lng - base.lon + 540) % 360) - 180; off.lat = lat - base.lat; off.z = map.getZoom() - Math.log2((base.r * 2 * Math.PI) / 512 * Math.cos(lat * RAD)) }

const seen = (lon: number, lat: number) => !(map.transform as any).isLocationOccluded(new maplibregl.LngLat(lon, lat))
const fx = $('#fx') as HTMLCanvasElement, g = fx.getContext('2d')!
function size() { W = innerWidth; H = $('#globe').clientHeight; const d = Math.min(2, devicePixelRatio); fx.width = W * d; fx.height = H * d; g.setTransform(d, 0, 0, d, 0, 0); moving = true; map?.resize(); moving = false; dirty = true }
const NO = '255,59,48', OK = '0,122,255'
const dot = (x: number, y: number, r: number, c: string) => { g.fillStyle = c; g.beginPath(); g.arc(x, y, r, 0, 7); g.fill() }
let pulse: { t: number; bad: boolean }[] = []
/** El aire alrededor del globo: donde deja de verse la tierra empieza el brillo. */
function halo() {
  const c = map.getCenter(), mid = map.project(c)
  let near = 0, far = 90
  for (let i = 0; i < 12; i++) { const t = (near + far) / 2; if (seen(c.lng, c.lat - t)) near = t; else far = t }
  const r = map.project([c.lng, c.lat - near]).dist(mid), wide = r * 0.09, air = g.createRadialGradient(mid.x, mid.y, r - 2, mid.x, mid.y, r + wide)
  air.addColorStop(0, 'rgba(214,234,255,.9)'); air.addColorStop(0.06, 'rgba(180,214,255,.5)'); air.addColorStop(0.35, 'rgba(150,195,255,.16)'); air.addColorStop(1, 'rgba(150,195,255,0)')
  g.fillStyle = air; g.beginPath(); g.arc(mid.x, mid.y, r + wide, 0, Math.PI * 2); g.moveTo(mid.x + r - 2, mid.y); g.arc(mid.x, mid.y, r - 2, 0, Math.PI * 2, true); g.fill()
}
let drawn = 0
/** Lo que dura el golpe contra el muro */
const BLOW = 1100
function draw(now: number) {
  g.clearRect(0, 0, W, H)
  halo()
  const o = { x: base.x * W, y: base.y * H }, on = seen(SERVER.lon, SERVER.lat), sv = map.project([SERVER.lon, SERVER.lat]), sEl = $('#server')
  const ring = Array.from({ length: 73 }, (_, i) => { const b = i * 5 * RAD, la = Math.asin(Math.sin(SERVER.lat * RAD) * Math.cos(SHIELD * RAD) + Math.cos(SERVER.lat * RAD) * Math.sin(SHIELD * RAD) * Math.cos(b)), lo = SERVER.lon * RAD + Math.atan2(Math.sin(b) * Math.sin(SHIELD * RAD) * Math.cos(SERVER.lat * RAD), Math.cos(SHIELD * RAD) - Math.sin(SERVER.lat * RAD) * Math.sin(la)); return map.project([lo / RAD, la / RAD]) })
  // el muro se hunde donde le pegan, y vuelve
  const flat = ring.map((p) => ({ x: p.x, y: p.y }))
  for (const f of flights) if (f.done && f.bad) {
    const k = (now - f.start - f.ms) / BLOW; if (k >= 1) continue
    if (f.hit === undefined) { const [lo, la] = f.path[Math.round(f.stop * STEPS)]!, p = map.project([lo, la]); let far = 1e9; flat.forEach((q, i) => { const d = Math.hypot(q.x - p.x, q.y - p.y); if (i < 72 && d < far) { far = d; f.hit = i } }) }
    const deep = (f.tag ? 0.2 : 0.07) * Math.exp(-4 * k) * Math.cos(k * 15)
    ring.forEach((p, i) => { const d = Math.abs(((i - f.hit! + 108) % 72) - 36), near = Math.exp(-(d * d) / 22) * deep; p.x += (sv.x - flat[i]!.x) * near; p.y += (sv.y - flat[i]!.y) * near })
  }
  const R = Math.max(...flat.map((p) => Math.hypot(p.x - sv.x, p.y - sv.y)))
  pulse = pulse.filter((p) => now - p.t < 900)
  if (on) {
    g.beginPath(); ring.forEach((p, i) => (i ? g.lineTo(p.x, p.y) : g.moveTo(p.x, p.y))); g.closePath()
    const gr = g.createRadialGradient(sv.x, sv.y, R * 0.2, sv.x, sv.y, R); gr.addColorStop(0, 'rgba(255,255,255,.12)'); gr.addColorStop(0.75, 'rgba(255,255,255,.3)'); gr.addColorStop(1, 'rgba(255,255,255,.72)'); g.fillStyle = gr; g.fill()
    g.strokeStyle = 'rgba(29,29,31,.88)'; g.lineWidth = 2.2; g.stroke()
    const b = (now % 3200) / 3200; if (!still) { g.save(); g.globalAlpha = 0.28 * (1 - b); g.lineWidth = 1.4; g.translate(sv.x, sv.y); g.scale(1 + b * 0.22, 1 + b * 0.22); g.translate(-sv.x, -sv.y); g.stroke(); g.restore() }
    for (const p of pulse) if (!p.bad) { const k = (now - p.t) / 900; g.strokeStyle = `rgba(${OK},${1 - k})`; g.lineWidth = 2; g.beginPath(); g.arc(sv.x, sv.y, 7 + k * R * 0.6, 0, 7); g.stroke() }
    dot(sv.x, sv.y, 8.5, '#fff'); dot(sv.x, sv.y, 6, '#1d1d1f')
  }
  sEl.style.opacity = on ? 1 : 0; sEl.style.transform = `translate(${sv.x - sEl.offsetWidth / 2}px,${sv.y + R + 12}px)`
  const chips: { f: Flight; x: number; y: number; on: boolean; end: number; in: number }[] = [], step = Math.min(60, now - drawn); drawn = now
  const placed: number[][] = on ? [[sv.x - 62, sv.y + R + 10, 124, 40]] : []; g.lineCap = 'round'
  for (let n = flights.length; n--;) {
    const f = flights[n]!, t = (now - f.start) / f.ms; if (t < 0) continue
    // el ataque muere en el escudo; lo demás sigue hasta el servidor
    const goal = f.bad ? f.stop : 1, u = Math.min(1, t) * goal, gone = Math.max(0, (now - f.start - f.ms) / (f.tag ? 1700 : BLOW))
    if (gone >= 1) { f.tag?.remove(); flights.splice(n, 1); continue }
    const at = (v: number) => { const x = v * STEPS, i = Math.min(STEPS - 1, Math.floor(x)), k = x - i, a = map.project(f.path[i]!), b = map.project(f.path[i + 1]!), up = 1 + Math.sin(Math.PI * Math.min(1, v / f.stop)) * f.far * 0.5; const px = a.x + (b.x - a.x) * k, py = a.y + (b.y - a.y) * k, q = f.path[Math.round(x)]!; return { x: o.x + (px - o.x) * up, y: o.y + (py - o.y) * up, seen: seen(q[0], q[1]) } }
    if (t >= 1 && !f.done) { f.done = true; pulse.push({ t: now, bad: f.bad }); landed(f) }
    const c = f.bad ? NO : OK, fade = f.done ? Math.max(0, 1 - gone * 1.6) : 1, N = 34, pts = Array.from({ length: N + 1 }, (_, i) => at((u * i) / N))
    g.lineWidth = 1.5; for (let i = 1; i <= N; i++) { const a = pts[i - 1]!, b = pts[i]!; if (!a.seen || !b.seen) continue; const near = i / N; g.strokeStyle = `rgba(${c},${fade * (0.16 + 0.75 * near ** 3)})`; g.lineWidth = 1.2 + 1.9 * near ** 4; g.beginPath(); g.moveTo(a.x, a.y); g.lineTo(b.x, b.y); g.stroke() }
    const h = pts[N]!
    if (!f.done && h.seen) { dot(h.x, h.y, 9, `rgba(${c},.18)`); dot(h.x, h.y, 5.4, '#fff'); dot(h.x, h.y, 3.6, `rgb(${c})`) }
    if (f.done && f.bad && on) {
      const k = (now - f.start - f.ms) / BLOW, big = f.tag ? 1 : 0.45
      if (k < 1 && f.hit !== undefined) {
        const p = ring[f.hit]!, q = flat[f.hit]!, ang = Math.atan2(q.y - sv.y, q.x - sv.x), out = 1 - (1 - k) ** 3
        // el pedazo de muro que recibe el golpe: brilla y se riega hacia los lados
        const wall = (half: number, w: number, c: string) => { g.strokeStyle = c; g.lineWidth = w; g.beginPath(); for (let i = -half; i <= half; i++) { const e = ring[(f.hit! + i + 72) % 72]!; i === -half ? g.moveTo(e.x, e.y) : g.lineTo(e.x, e.y) } g.stroke() }
        const wide = Math.round((4 + 6 * out) * (f.tag ? 1 : 0.6)); wall(wide, 30 * big * (1 - k), `rgba(${NO},${0.34 * (1 - k)})`); wall(wide, 3 + 11 * big * (1 - k) ** 1.5, `rgba(${NO},${1 - k * k})`)
        if (k < 0.3) wall(Math.max(2, wide >> 1), 4 * big, `rgba(255,255,255,${1 - k / 0.3})`)
        // el destello, y la onda que devuelve hacia afuera
        const glow = 78 * big * (0.5 + out / 2), light = g.createRadialGradient(p.x, p.y, 0, p.x, p.y, glow); light.addColorStop(0, `rgba(255,225,215,${0.95 * (1 - k) ** 3})`); light.addColorStop(0.3, `rgba(${NO},${0.6 * (1 - k) ** 2})`); light.addColorStop(1, `rgba(${NO},0)`); dot(p.x, p.y, glow, light as any)
        for (const late of f.tag ? [0, 0.16] : [0]) { const w = (k - late) / (1 - late); if (w <= 0) continue; g.strokeStyle = `rgba(${NO},${0.75 * (1 - w) ** 1.5})`; g.lineWidth = 3.2 * big * (1 - w) + 0.5; g.beginPath(); g.arc(q.x, q.y, 8 + 74 * big * (1 - (1 - w) ** 3), ang - 1.25, ang + 1.25); g.stroke() }
        for (const [a, v, r] of f.bits) { const d = (16 + 92 * v!) * big * out, z = ang + a! * 1.2; dot(q.x + Math.cos(z) * d, q.y + Math.sin(z) * d + 16 * k * k, r! * (1 - k) * 1.7, `rgba(${NO},${1 - k * k})`) }
      }
    }
    if (f.tag) chips.push({ f, x: h.x, y: h.y, on: h.seen, end: at(goal).x, in: Math.min(1, t * 8) * Math.min(1, (1 - gone) * 5) })
  }
  // la más vieja no se mueve; la que llega se acomoda encima, sin saltos
  for (const { f, x: hx, y: hy, on, end, in: life } of chips.reverse()) {
    const tag = f.tag!; f.side ??= end + f.w + 24 > W ? -1 : 1
    const x = Math.max(8, Math.min(f.side > 0 ? hx + 12 : hx - f.w - 12, W - f.w - 8)); let y = hy - f.h - 8
    for (let i = 0; i < 6; i++) { const hit = placed.find((p) => x < p[0]! + p[2]! + 4 && x + f.w + 4 > p[0]! && y < p[1]! + p[3]! + 4 && y + f.h + 4 > p[1]!); if (!hit) break; y = hit[1]! - f.h - 5 }
    const ease = 1 - Math.exp(-step / 110), up = y - hy; f.up = f.up === undefined ? up : f.up + (up - f.up) * ease
    const at = hy + f.up, left = W > 700 && x < Math.max(24, (W - 1180) / 2 + 24) + 470, show = on && at > 60 && !left && !(small() && scrollY < 100 && at < H * 0.45)
    if (show) placed.push([x, y, f.w, f.h])
    f.seen = (f.seen ?? 0) + ((show ? 1 : 0) - (f.seen ?? 0)) * ease
    tag.style.opacity = String(f.seen * life); tag.style.transform = `translate(${x.toFixed(1)}px,${at.toFixed(1)}px)`
  }
}

let nextTag = 0, nextDot = 0, nb = 0, no = 0, ng = 0
function traffic(now: number) {
  if (still || document.hidden || covered) return
  const quiet = performance.now() < hold
  if (now > nextTag && !quiet) { nextTag = now + (small() ? 2100 : 1250); if (nb++ % 3 !== 2) { const [cc, la, lo] = FROM_BAD[no % FROM_BAD.length]!, k = ATTACKS[no % ATTACKS.length]!; no++; launch(cc, la, lo, k, true) } else { const [cc, la, lo] = FROM_OK[ng % FROM_OK.length]!; launch(cc, la, lo, plain(GOOD[ng++ % GOOD.length]!), true) } }
  if (now > nextDot) { nextDot = now + 520; const evil = Math.random() < 0.35, l = evil ? FROM_BAD : FROM_OK, [cc, la, lo] = l[Math.floor(Math.random() * l.length)]!; launch(cc, la + Math.random() * 6 - 3, lo + Math.random() * 6 - 3, evil ? KINDS[0]! : plain(''), false) }
}
let hold = 0

// jugar: pasar por un país lo prende; tocarlo ataca desde ahí
let picked = TOOLS[0]!, tipOn = false, tipCc = '', mx = 0, my = 0
const tip = $('#tip')
const options: HTMLElement[] = []
for (const [box, kinds] of [['#tools', TOOLS], ['#moves', KINDS]] as const) for (const k of kinds) {
  const b = document.createElement('button'); b.innerHTML = k.stars ? label(k) : k.name; b.setAttribute('aria-pressed', String(k === picked)); glass(b); options.push(b); $(box).append(b)
  b.onclick = () => { picked = k; for (const x of options) x.setAttribute('aria-pressed', String(x === b)); const [cc, la, lo] = FROM_BAD[Math.floor(Math.random() * 4)]!; attack(cc, la, lo) }
}
document.querySelectorAll<HTMLElement>('#hud > span:not(#hint), pre').forEach(glass)
panel($('.sheet'))
function showTip() {
  const c = count[tipCc.toLowerCase()]; tip.innerHTML = `<strong><img class="fl" src="flags/${tipCc.toLowerCase()}.svg" alt="">${names.of(tipCc)}</strong><span>${c ? `${c[0]} ${c[0] === 1 ? tr('solicitud', 'request') : tr('solicitudes', 'requests')} · ${c[1]} ${c[1] === 1 ? tr('bloqueada', 'blocked') : tr('bloqueadas', 'blocked')}` : tr('Nada desde aquí todavía', 'Nothing from here yet')}</span><span><em>${picked.why ? tr('Clic para atacar desde aquí', 'Click to attack from here') : tr('Clic para visitar desde aquí', 'Click to visit from here')}</em></span>`
  tip.hidden = false; const w = tip.offsetWidth, h = tip.offsetHeight; tip.style.transform = `translate(${mx + 20 + w > W ? mx - w - 16 : mx + 20}px,${my + 22 + h > H ? my - h - 14 : my + 22}px)`
}
function attack(cc: string, la: number, lo: number) {
  played = true; hold = performance.now() + 2600; cc = cc.toLowerCase(); launch(cc, la, lo, picked, true, true)
  if (still) { const f = flights.at(-1)!; f.start -= f.ms }
  else if (picked.why) for (let i = 1; i < 5; i++) launch(cc, la + Math.random() * 5 - 2.5, lo + Math.random() * 5 - 2.5, picked, false, false, i * 130)
}
type Here = { cc: string; lat: number; lon: number } | null
const here = Promise.race([fetch('here').then((r) => (r.ok ? (r.json() as Promise<Here>) : null)).catch(() => null), new Promise<null>((r) => setTimeout(r, 1500, null))])
void (async () => {
  const style = await fetch(STYLE).then((r) => r.json()).then((s) => paintWith(COVER, s as StyleSpecification)).catch(() => ({ version: 8, sources: {}, layers: [{ id: 'background', type: 'background', paint: { 'background-color': COVER.plain } }], projection: { type: 'globe' } }) as any)
  const mine = await here
  if (mine) { SERVER.lat = Math.max(-60, Math.min(66, mine.lat)); SERVER.lon = mine.lon }
  // desde tan cerca no se alcanza a ver el viaje
  const away = (l: typeof FROM_BAD) => l.filter(([, la, lo]) => arc(la, lo).far * 180 > SHIELD * 2.4); FROM_BAD = away(FROM_BAD); FROM_OK = away(FROM_OK)
  base = shots()[0]!
  // el mapa va sin nombres: los dice el aviso al pasar el mouse
  style.layers = style.layers.filter((l: { type: string }) => l.type !== 'symbol')
  map = new maplibregl.Map({ container: 'map', style, center: [base.lon, base.lat], zoom: 2, attributionControl: false, dragRotate: false, touchPitch: false, pitchWithRotate: false, maxZoom: 9, doubleClickZoom: false, keyboard: false })
  map.touchZoomRotate.disableRotation(); map.on('wheel', (e) => { if (!e.originalEvent.ctrlKey) e.preventDefault() })
  map.on('move', () => { if (!moving) kept() })
  // con un dedo: de lado gira el globo; hacia arriba o abajo sigue la página
  if (touch) { map.dragPan.disable(); let px: number | null = null; const el = $('#map'); el.addEventListener('pointerdown', (e: PointerEvent) => (px = e.clientX)); el.addEventListener('pointermove', (e: PointerEvent) => { if (px === null) return; off.lon -= ((e.clientX - px) / base.r) * 57; px = e.clientX; dirty = true }); for (const n of ['pointerup', 'pointercancel']) el.addEventListener(n, () => (px = null)) }
  const under = (e: maplibregl.MapMouseEvent) => { if (map.project(e.lngLat).dist(e.point) > 4) return null; const { lng, lat } = e.lngLat.wrap(); return countryAt(lng, lat) }
  let over: string | null = null
  const lit = (cc: string | null) => { if (cc !== over && map.getSource('world')) { if (over) map.setFeatureState({ source: 'world', id: over }, { over: false }); if (cc) map.setFeatureState({ source: 'world', id: cc }, { over: true }) } over = cc; tipCc = cc ?? ''; tipOn = !!cc; map.getCanvas().style.cursor = cc ? 'pointer' : 'grab'; if (cc) showTip(); else tip.hidden = true }
  map.on('load', () => { const first = map.getStyle().layers.find((l) => /^water/.test(l.id))?.id, on: any = ['boolean', ['feature-state', 'over'], false]
    map.addSource('world', { type: 'geojson', data: shapesOf(() => true) as any, promoteId: 'cc' })
    map.addLayer({ id: 'over', type: 'fill', source: 'world', paint: { 'fill-antialias': false, 'fill-color': '#ffd60a', 'fill-opacity': ['case', on, 0.5, 0] } }, first)
    map.addLayer({ id: 'over-edge', type: 'line', source: 'world', paint: { 'line-color': '#1d1d1f', 'line-width': ['case', on, 1.6, 0] } }, first) })
  if (!touch) { map.on('mousemove', (e) => { mx = e.originalEvent.clientX; my = e.originalEvent.clientY; lit(under(e)) }); map.on('mouseout', () => lit(null)); map.on('dragstart', () => lit(null)) }
  addEventListener('scroll', () => { if (over) lit(null) }, { passive: true })
  map.on('click', (e) => { const cc = under(e); if (cc) attack(cc, e.lngLat.lat, e.lngLat.wrap().lng) })
  document.querySelectorAll('[data-z]').forEach((b: any) => (b.onclick = () => map.easeTo({ zoom: map.getZoom() + Number(b.dataset.z) * 0.6, duration: 300 })))
  addEventListener('resize', size); size()
  const loop = (now: number) => { requestAnimationFrame(loop); if (!map.isMoving() || page !== scrollY) camera(); if (!covered) { traffic(now); draw(now) } }
  requestAnimationFrame(loop)
})()
