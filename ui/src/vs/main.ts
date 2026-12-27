import '../landing/landing.css'
import './vs.css'

const all = <T extends Element>(q: string, from: ParentNode = document) => [...from.querySelectorAll<T>(q)]
const EN = document.documentElement.lang === 'en'
const still = matchMedia('(prefers-reduced-motion:reduce)').matches
// un solo color: el de lo que falla
const RED = '#ff453a', WHITE = '#f5f5f7', TURN = Math.PI * 2
const number = (n: number) => Math.round(n).toLocaleString(EN ? 'en-US' : 'es-CO')
if (localStorage.getItem('garita.token')) all('.in').forEach((e) => (e.textContent = EN ? 'Open the panel' : 'Ir al panel'))

/** El lienzo del tamaño de su caja, nítido en cualquier pantalla. */
function fit(c: HTMLCanvasElement) {
  const k = Math.min(devicePixelRatio || 1, 2), w = c.clientWidth, h = c.clientHeight
  if (c.width !== Math.round(w * k) || c.height !== Math.round(h * k)) { c.width = Math.round(w * k); c.height = Math.round(h * k) }
  const g = c.getContext('2d')!
  g.setTransform(k, 0, 0, k, 0, 0)
  return { g, w, h }
}
/** Corre solo mientras se ve. */
function whenSeen(e: Element, frame: (now: number) => boolean | void, margin = '0px') {
  let on = false, id = 0
  const loop = (now: number) => { if (on && frame(now) !== false) id = requestAnimationFrame(loop) }
  new IntersectionObserver(([x]) => {
    cancelAnimationFrame(id)
    on = x!.isIntersecting
    if (on) id = requestAnimationFrame(loop)
  }, { rootMargin: margin }).observe(e)
}

// --- El duelo: cada solicitud sale hacia los dos escudos a la vez
const duel = document.querySelector<HTMLElement>('.duel')!
{
  const canvas = duel.querySelector('canvas')!
  const rates = (s: string) => s.split(',').map((x) => +x / 100) as [number, number]
  type Side = { name: string; stops: number; hurts: number; mine: boolean; in: number; out: number; flash: { at: number; angle: number; bad: boolean }[]; beat: number; owe: [number, number] }
  const side = (name: string, s: string, mine: boolean): Side => { const [stops, hurts] = rates(s); return { name, stops, hurts, mine, in: 0, out: 0, flash: [], beat: -9e9, owe: [0.5, 0.5] } }
  const sides = [side('Garita', duel.dataset.garita!, true), side(duel.dataset.name!, duel.dataset.rival!, false)]
  type Shot = { start: number; ms: number; angle: number; bend: number; bad: boolean; stopped: [boolean, boolean]; met: [boolean, boolean]; done: [boolean, boolean] }
  type Bit = { x: number; y: number; vx: number; vy: number; at: number; life: number; color: string; r: number }
  let shots: Shot[] = [], bits: Bit[] = [], next = 0
  /** Reparte los que fallan de forma pareja, para que lo que se ve cuadre con lo medido desde el comienzo. */
  const owes = (s: Side, bad: boolean) => { const i = bad ? 0 : 1; s.owe[i] += bad ? 1 - s.stops : s.hurts; if (s.owe[i] >= 1) { s.owe[i]--; return true } return false }
  const logo = new Path2D('M2.5 21.5v-10a9.5 9.5 0 0 1 8.2-9.42V21.5zM13.3 14.1h8.2v7.4h-8.2zM13.3 2.08a9.5 9.5 0 0 1 8.2 9.42h-8.2z')
  function launch(now: number) {
    const bad = Math.random() < 0.72, wrong = sides.map((s) => owes(s, bad))
    // un ataque que falla, entra; un cliente que falla, se queda afuera
    const stopped = wrong.map((w) => w !== bad) as [boolean, boolean]
    shots.push({ start: now, ms: 1500 + Math.random() * 900, angle: -Math.PI * (0.17 + Math.random() * 0.66), bend: (Math.random() - 0.5) * 0.7, bad, stopped, met: [false, false], done: [false, false] })
  }
  const places = (w: number, h: number) => {
    if (w < 700) { const r = Math.min(w * 0.17, 74); return [{ x: w * 0.27, y: h * 0.7, r }, { x: w * 0.73, y: h * 0.7, r }] }
    const r = Math.min(w * 0.088, h * 0.17, 142)
    return [{ x: w * 0.595, y: h * 0.56, r }, { x: w * 0.845, y: h * 0.56, r }]
  }
  const draw = (now: number) => {
    const { g, w, h } = fit(canvas), at = places(w, h), small = w < 700
    g.clearRect(0, 0, w, h)
    while (now >= next) { launch(now); next = Math.max(next + 95, now - 200) }
    sides.forEach((s, i) => {
      const { x, y, r } = at[i]!
      const glow = g.createRadialGradient(x, y, r * 0.2, x, y, r * 1.9)
      glow.addColorStop(0, s.mine ? 'rgb(255 255 255/.13)' : 'rgb(255 255 255/.06)'); glow.addColorStop(1, 'rgb(255 255 255/0)')
      g.fillStyle = glow; g.beginPath(); g.arc(x, y, r * 1.9, 0, TURN); g.fill()
      const dome = g.createRadialGradient(x - r * 0.35, y - r * 0.5, r * 0.1, x, y, r)
      dome.addColorStop(0, 'rgb(255 255 255/.1)'); dome.addColorStop(0.6, 'rgb(255 255 255/.015)'); dome.addColorStop(1, 'rgb(255 255 255/.06)')
      g.fillStyle = dome; g.beginPath(); g.arc(x, y, r, 0, TURN); g.fill()
      g.lineWidth = 1.6; g.strokeStyle = s.mine ? 'rgb(255 255 255/.8)' : 'rgb(255 255 255/.36)'; g.stroke()
      // donde le pegan, prende
      s.flash = s.flash.filter((f) => now - f.at < 620)
      g.lineCap = 'round'
      for (const f of s.flash) {
        const t = (now - f.at) / 620, half = 0.13 + t * 0.2
        g.globalAlpha = (1 - t) ** 1.5; g.strokeStyle = f.bad ? RED : WHITE
        g.lineWidth = 15; g.globalAlpha *= 0.28; g.beginPath(); g.arc(x, y, r, f.angle - half, f.angle + half); g.stroke()
        g.lineWidth = 4.5; g.globalAlpha = (1 - t) ** 1.5; g.beginPath(); g.arc(x, y, r, f.angle - half, f.angle + half); g.stroke()
      }
      g.globalAlpha = 1
      const beat = (now - s.beat) / 700
      if (beat < 1) { g.globalAlpha = 1 - beat; g.strokeStyle = RED; g.lineWidth = 2.5; g.beginPath(); g.arc(x, y, 14 + beat * r * 0.75, 0, TURN); g.stroke(); g.globalAlpha = 1 }
      g.fillStyle = beat < 1 ? RED : '#fff'; g.shadowColor = beat < 1 ? RED : 'transparent'; g.shadowBlur = beat < 1 ? 26 : 12
      g.beginPath(); g.roundRect(x - 13, y - 13, 26, 26, 8); g.fill(); g.shadowBlur = 0
      g.fillStyle = beat < 1 ? '#fff' : '#14172a'
      for (const dy of [-5, 0, 5]) { g.beginPath(); g.roundRect(x - 7, y + dy - 1, 14, 2, 1); g.fill() }
    })
    shots = shots.filter((s) => !(s.done[0] && s.done[1]))
    for (const s of shots) {
      const p = (now - s.start) / s.ms
      at.forEach(({ x, y, r }, i) => {
        if (s.done[i]) return
        const far = small ? h * 0.24 : Math.max(h * 0.62, r * 3.4), bend = (d: number) => s.angle + s.bend * Math.max(0, (d - r) / far)
        const dist = (t: number) => (far + r) * (1 - t), d = dist(p)
        const spot = (d: number) => [x + Math.cos(bend(d)) * d, y + Math.sin(bend(d)) * d] as const
        const side = sides[i]!
        if (!s.met[i] && d <= r) {
          s.met[i] = true
          if (s.stopped[i]) {
            s.done[i] = true
            side.flash.push({ at: now, angle: s.angle, bad: s.bad })
            if (s.bad) side.out++
            const [bx, by] = spot(r)
            for (let k = 0; k < 9; k++) { const a = s.angle + (Math.random() - 0.5) * 2.1, v = 40 + Math.random() * 130; bits.push({ x: bx, y: by, vx: Math.cos(a) * v, vy: Math.sin(a) * v, at: now, life: 380 + Math.random() * 420, color: s.bad ? RED : WHITE, r: 0.9 + Math.random() * 1.5 }) }
            return
          }
        }
        if (d <= 13) { s.done[i] = true; if (s.bad) { side.in++; side.beat = now } return }
        const [px, py] = spot(d), tail = Math.min(far + r, d + (small ? 34 : 68)), [tx, ty] = spot(tail)
        const color = s.bad ? RED : WHITE, fade = Math.min(1, p * 5), line = g.createLinearGradient(px, py, tx, ty)
        line.addColorStop(0, color); line.addColorStop(1, 'rgb(255 255 255/0)')
        g.globalAlpha = fade; g.strokeStyle = line; g.lineWidth = 2; g.beginPath(); g.moveTo(px, py); g.lineTo(tx, ty); g.stroke()
        g.fillStyle = '#fff'; g.beginPath(); g.arc(px, py, small ? 3 : 4.2, 0, TURN); g.fill()
        g.fillStyle = color; g.beginPath(); g.arc(px, py, small ? 2 : 2.9, 0, TURN); g.fill(); g.globalAlpha = 1
      })
    }
    bits = bits.filter((b) => now - b.at < b.life)
    for (const b of bits) { const t = (now - b.at) / 1000; g.globalAlpha = 1 - (now - b.at) / b.life; g.fillStyle = b.color; g.beginPath(); g.arc(b.x + b.vx * t, b.y + b.vy * t + 60 * t * t, b.r, 0, TURN); g.fill() }
    g.globalAlpha = 1; g.textAlign = 'center'; g.textBaseline = 'middle'
    sides.forEach((s, i) => {
      const { x, y, r } = at[i]!, font = (weight: number, size: number) => `${weight} ${size}px -apple-system,"SF Pro Display",Inter,sans-serif`, ty = y + r + (small ? 26 : 38)
      g.fillStyle = '#fff'; g.font = font(650, small ? 15 : 19)
      const wide = g.measureText(s.name).width
      if (s.mine) { g.save(); g.translate(x - wide / 2 - 14, ty - 9); g.scale(0.74, 0.74); g.fill(logo); g.restore() }
      g.fillText(s.name, x + (s.mine ? 12 : 0), ty)
      g.font = font(500, small ? 13 : 15.5); g.fillStyle = '#8e8e93'
      g.fillText(EN ? `${number(s.in)} of ${number(s.in + s.out)} got in` : `Entraron ${number(s.in)} de ${number(s.in + s.out)}`, x, ty + (small ? 21 : 26))
      g.shadowBlur = 0
    })
  }
  if (still) {
    // sin movimiento: un instante de la misma escena
    const t = performance.now()
    next = t + 9e9
    for (let i = 0; i < 26; i++) launch(t - Math.random() * 1500)
    const once = () => draw(t)
    once(); addEventListener('resize', once)
  } else {
    // al abrir ya hay luces en camino
    for (let t = performance.now(), i = 0; i < 12; i++) launch(t - i * 95)
    next = performance.now()
    whenSeen(duel, draw)
  }
}

// --- Mil luces: las que fallan prenden en rojo y caen
for (const field of all<HTMLElement>('.field')) {
  const canvas = field.querySelector('canvas')!, count = field.querySelector<HTMLElement>('[data-to]')!, bad = +field.dataset.bad!, TOTAL = 1000
  // cuáles fallan: siempre las mismas, regadas
  const order = Array.from({ length: TOTAL }, (_, i) => i)
  for (let i = TOTAL - 1, seed = 41; i > 0; i--) { seed = (seed * 48271) % 2147483647; const j = seed % (i + 1); [order[i], order[j]] = [order[j]!, order[i]!] }
  const rank = new Map(order.slice(0, bad).map((i, k) => [i, k]))
  let start = 0
  const draw = (now: number) => {
    if (!start) start = now
    const t = still ? 9e9 : now - start, { g, w, h } = fit(canvas), cols = w < 420 ? 40 : 50, rows = TOTAL / cols, step = Math.min(w / cols, h / rows), r = step * 0.27, left = (w - step * cols) / 2
    g.clearRect(0, 0, w, h)
    const spread = 1500
    for (let i = 0; i < TOTAL; i++) {
      const c = i % cols, row = Math.floor(i / cols), x = left + (c + 0.5) * step, y = (row + 0.5) * step
      const born = Math.min(1, Math.max(0, (t - (c + row) * 9) / 420)), k = rank.get(i)
      if (!born) continue
      const lit = k === undefined ? 0 : Math.min(1, Math.max(0, (t - 850 - (k / Math.max(bad, 1)) * spread) / 380))
      g.globalAlpha = born * (lit ? 1 : 0.26)
      if (lit) {
        const pulse = still ? 0 : Math.sin(now / 520 + i) * 0.1
        g.fillStyle = RED; g.globalAlpha = 0.26 * lit; g.beginPath(); g.arc(x, y, r * (2.1 + pulse * 3), 0, TURN); g.fill()
        g.globalAlpha = 1; g.beginPath(); g.arc(x, y, r * (1.2 + (1 - lit) * 1.8 + pulse), 0, TURN); g.fill()
      } else { g.fillStyle = '#fff'; g.beginPath(); g.arc(x, y, r * born, 0, TURN); g.fill() }
    }
    g.globalAlpha = 1
    const p = Math.min(1, Math.max(0, (t - 850) / spread))
    count.textContent = number(bad * (bad < 5 ? Math.ceil(p) : p))
    return !still
  }
  if (still) { draw(1); addEventListener('resize', () => draw(1)) } else { count.textContent = '0'; whenSeen(canvas, draw, '-12% 0px') }
}
