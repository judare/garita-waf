import { flushSync } from 'react-dom'
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type PointerEvent, type ReactNode } from 'react'
import { stops, type Mode, type Project, type Rule, type Rules } from '../api'
import { country, inText, kindName, number, plural } from '../format'
import { KindIcon, KindShape } from '../KindIcon'
import { TextMenu } from '../kit'
import { tr } from '../lang'

/** Una regla, o un tipo con las suyas adentro. */
type Chip = { name: string; mode: Mode; icon?: string; inside?: { name: string; mode: Mode }[] }
type Node = {
  icon: string
  title: string
  /** Lo que se lee en el nodo; sin él, cuántas reglas tiene */
  sub?: string
  about: string
  chips?: Chip[]
  /** Es una sola regla y ya la dice el título: no se repite */
  alone?: boolean
  /** Con qué responde si no la deja seguir */
  code?: string
  /** Lo que hace, si no depende de una regla */
  mode?: Mode
  /** A quién le pregunta por fuera de este servidor */
  asks?: { icon: 'cloud' | 'identity'; title: string; sub: string; about: string }
  /** Se salta lo que sigue */
  skips?: string
}
type Stage = { title: string; nodes: Node[] }

const HARD: Mode[] = ['off', 'monitor', 'deny', 'block']
const softer = (a: Mode, b: Mode) => (HARD.indexOf(a) < HARD.indexOf(b) ? a : b)
const strongest = (list: Mode[]) => list.reduce((a, b) => (HARD.indexOf(b) > HARD.indexOf(a) ? b : a), 'off')
const DOES: Record<Mode, string> = {
  block: tr('Bloquea', 'Blocks'),
  deny: tr('Rechaza', 'Rejects'),
  monitor: tr('Solo registra', 'Only logs'),
  off: '',
}

const onRequest = ({ code }: Rules): Node[] =>
  code?.request
    ? [{
        icon: 'custom',
        title: 'onRequest',
        sub: tr('El código del proyecto', "The project's code"),
        about: tr('Tu código ve la solicitud antes de revisar qué pide: puede abrir lo que viene cifrado, cambiarla o contestarla. También la de quien es de confianza.', 'Your code sees the request before what it asks for is checked: it can open what comes encrypted, change it or answer it. Trusted ones too.'),
      }]
    : []

/** El mismo orden de `Engine::check` y de `src/proxy.rs`: si allá cambia, aquí también. */
function stagesOf(p: Project, value: Rules): Stage[] {
  // en «Solo registrar» el proyecto no detiene nada, diga lo que diga cada regla
  const real = (mode: Mode): Mode => (mode === 'off' || stops(p.mode) ? mode : 'monitor')
  const active = value.rules.filter((r) => r.mode !== 'off')
  const pick = (test: (r: Rule) => boolean) => active.filter(test)
  const chips = (list: Rule[]): Chip[] => list.map((r) => ({ name: r.about, mode: real(r.mode) }))
  const ruled = (list: Rule[], node: Omit<Node, 'chips'>): Node[] => (list.length ? [{ ...node, chips: chips(list) }] : [])
  const id = (...ids: string[]) => pick((r) => ids.includes(r.id))
  const kind = (...kinds: string[]) => pick((r) => kinds.includes(r.kind))

  const known = ['flood', 'scan', 'size', 'fields', 'country', 'network', 'reputation', 'origin', 'identity', 'behavior', 'bot', 'errors', 'file', 'honeypot']
  const patterns = pick((r) => !known.includes(r.kind) && (r.id !== 'trap' || value.traps.length > 0))
  /** Un botón por tipo, con sus reglas adentro. */
  const byKind = (list: Rule[], top: Mode): Chip[] =>
    [...new Set(list.map((r) => r.kind))].map((k) => {
      const inside = list.filter((r) => r.kind === k).map((r) => ({ name: r.about, mode: softer(r.mode, top) }))
      return { name: kindName(k), icon: k, mode: strongest(inside.map((r) => r.mode)), inside }
    })
  const own = value.custom.filter((c) => c.mode !== 'off')
  const mine = (body: boolean): Node[] => {
    // como `Scripts::set`: las que miran el cuerpo esperan a que llegue
    const list = p.proxied ? own.filter((c) => /\b(?:body|data)\b/.test(c.code) === body) : body ? [] : own
    if (!list.length) return []
    return [{
      icon: 'custom',
      title: body ? tr('Tus reglas: datos', 'Your rules: data') : tr('Tus reglas', 'Your rules'),
      about: tr('Tu código decide con todo lo de la solicitud. Si falla o se demora, pasa.', 'Your code decides with everything in the request. If it fails or takes too long, the request passes.'),
      chips: list.map((c) => ({ name: c.name, mode: real(c.mode) })),
      code: '403',
    }]
  }
  const fame = value.reputation
  const code = onRequest(value)
  const few = (list: string[]) => list.slice(0, 3).join(', ') + (list.length > 3 ? tr(` y ${list.length - 3} más`, ` and ${list.length - 3} more`) : '')
  const places = few(value.countries.map(country))

  const stages: Stage[] = [
    {
      title: tr('¿Quién llega?', 'Who is it?'),
      nodes: [
        ...(p.identity && p.proxied
          ? [{
              icon: 'identity',
              title: tr('Sesión', 'Session'),
              sub: tr('¿De quién es?', 'Whose is it?'),
              about: tr('Con el token averigua el usuario, su cliente y su riesgo. Recuerda la respuesta para no preguntar cada vez.', 'With the token it finds the user, their customer and their risk. It remembers the answer so as not to ask every time.'),
              asks: { icon: 'identity' as const, title: tr('Identidad', 'Identity'), sub: tr('¿De quién es el token?', 'Whose token is it?'), about: tr('La ruta de tu app que dice de quién es cada sesión.', 'The route in your app that says whose each session is.') },
            }]
          : []),
        ...(id('reputation').length
          ? [{
              icon: 'reputation',
              title: tr('Reputación', 'Reputation'),
              sub: tr('Hasta 300 ms', 'Up to 300 ms'),
              about: fame?.online === false
                ? tr('El servicio no responde: por ahora todas pasan.', 'The service is not answering: for now, everyone gets in.')
                : tr('Solo pregunta por una IP que no conoce, y espera hasta 300 ms. Sin respuesta, pasa.', 'It only asks about an IP it does not know, and waits up to 300 ms. With no answer, it gets in.'),
              asks: { icon: 'cloud' as const, title: tr('Nube de Garita', "Garita's cloud"), sub: tr('¿Qué fama tiene la IP?', 'Is this IP known?'), about: tr('Por internet: listas públicas y reportes de otros servidores.', 'Over the internet: public lists and reports from other servers.') },
            }]
          : []),
        {
          icon: 'trusted',
          title: tr('Confianza', 'Trust'),
          sub: tr('Pasa directo', 'Straight through'),
          about: tr('Las IP, los grupos y las cuentas que pusiste en Confianza.', 'The IPs, groups and accounts you put in Trust.'),
          skips: tr('Directo a tu app, sin revisar', 'Straight to your app, unchecked'),
        },
      ],
    },
    {
      title: tr('¿Puede entrar?', 'Can it come in?'),
      nodes: [
        {
          icon: 'manual',
          title: tr('Bloqueados', 'Blocked'),
          sub: tr('IP y cuentas', 'IPs and accounts'),
          about: tr('Quien ya cayó, o a quien bloqueaste a mano, no pasa de aquí. Tampoco a una ruta cerrada para esa persona.', 'Whoever already fell, or you blocked by hand, stops here. So does anyone on a route closed to them.'),
          mode: real('deny'),
          code: '403',
        },
        ...ruled(kind('origin'), { icon: 'vpn', title: tr('Tor y VPN', 'Tor and VPN'), about: tr('Busca la IP en listas que se descargan cada 6 horas: no sale a internet en cada solicitud.', 'Looks the IP up in lists downloaded every 6 hours: it does not go online for each request.'), code: '403' }),
        ...ruled(value.countries.length ? id('country') : [], { alone: true, icon: 'country', title: tr('País', 'Country'), sub: places, about: value.countries_only ? tr(`Solo entran: ${places}.`, `Only allowed: ${places}.`) : tr(`No entran: ${places}.`, `Blocked: ${places}.`), code: '403' }),
        ...ruled(value.networks.length ? id('network') : [], { alone: true, icon: 'network', title: tr('Proveedor', 'Provider'), sub: tr(plural(value.networks.length, 'elegido', 'elegidos'), `${value.networks.length} chosen`), about: tr(`${plural(value.networks.length, 'elegido', 'elegidos')} por proveedor, ASN o VPN.`, `${number(value.networks.length)} chosen by provider, ASN or VPN.`), code: '403' }),
        ...ruled(id('reputation'), {
          alone: true,
          icon: 'reputation',
          title: tr('Puntaje de la IP', 'IP score'),
          sub: fame && tr(`Desde ${fame.deny.value}`, `From ${fame.deny.value}`),
          about: fame ? tr(`De 0 a 100. Actúa desde ${fame.deny.value}${id('reputation')[0]?.mode === 'block' ? ` y bloquea desde ${fame.block.value}` : ''}.`, `From 0 to 100. Acts from ${fame.deny.value}${id('reputation')[0]?.mode === 'block' ? ` and blocks from ${fame.block.value}` : ''}.`) : '',
          code: '403',
        }),
        ...ruled(kind('bot'), { icon: 'bot', title: 'Bots', about: tr('Mira el navegador y sus encabezados, y si Google o Bing son los de verdad.', 'Looks at the browser and its headers, and whether Google or Bing are the real ones.'), code: '403' }),
      ],
    },
    {
      title: tr('¿Se comporta bien?', 'Is it behaving?'),
      nodes: [
        ...ruled(kind('flood'), { alone: true, icon: 'flood', title: tr('Exceso', 'Flooding'), sub: `${number(p.flood_per_minute)} / min`, about: tr(`Hasta ${number(p.flood_per_minute)} por ${inText(p.flood_by)}, y el límite de cada ruta que tenga uno.`, `Up to ${number(p.flood_per_minute)} per ${inText(p.flood_by)}, plus the limit of any route that has one.`), code: '429' }),
        ...ruled(pick((r) => r.kind === 'identity' && r.id !== 'account-race'), { icon: 'identity', title: tr('Cuenta', 'Account'), about: tr('Lo que pide tu app para ella, y si se usa desde demasiados lugares.', 'What your app asks for it, and whether it is used from too many places.'), code: '403' }),
        ...ruled(id('behavior'), { alone: true, icon: 'behavior', title: tr('Red neuronal', 'Neural network'), sub: tr('Lo raro', 'What is odd'), about: tr('Compara lo que lleva en esta hora con lo normal de tu app. Corre en tu servidor.', "Compares what it has done this hour with what is normal for your app. It runs on your server."), code: '429' }),
      ],
    },
    {
      title: tr('¿Qué está pidiendo?', 'What is it asking for?'),
      nodes: [
        ...code,
        ...mine(false),
        ...(patterns.length ? [{
          icon: 'url',
          title: tr('Ataques en la URL', 'Attacks in the URL'),
          about: tr('En este orden: rutas trampa, navegador, ruta, consulta y encabezados.', 'In this order: trap routes, browser, path, query and headers.'),
          chips: byKind(patterns, p.mode),
          code: '403',
        }] : []),
      ],
    },
  ]
  if (p.proxied) {
    const files = kind('file')
    const top = stops(p.mode) ? p.body : softer(p.body, 'monitor')
    // de la ruta y de herramientas: en un cuerpo no se buscan
    const inBody = patterns.filter((r) => r.kind !== 'tool' && r.kind !== 'probe')
    stages.push({
      title: tr('¿Qué trae adentro?', 'What is inside?'),
      nodes: [
        ...ruled(id('size'), { alone: true, icon: 'size', title: tr('Tamaño', 'Size'), sub: p.max_mb ? tr(`Hasta ${number(p.max_mb)} MB`, `Up to ${number(p.max_mb)} MB`) : undefined, about: p.max_mb ? tr(`Hasta ${number(p.max_mb)} MB, o lo que diga la ruta.`, `Up to ${number(p.max_mb)} MB, or what the route says.`) : tr('Lo que pesa lo que envía.', 'How big what it sends is.'), code: '413' }),
        ...(p.body !== 'off' && inBody.length ? [{ icon: 'body', title: tr('Ataques en datos', 'Attacks in data'), about: tr('Formularios, JSON y texto, hasta 1 MB. Solo si trae algo.', 'Forms, JSON and text, up to 1 MB. Only when it brings something.'), chips: byKind(inBody, top), code: '403' }] : []),
        ...ruled(files, { icon: 'file', title: tr('Archivos', 'Files'), about: tr('Mira el nombre y el comienzo de cada uno mientras sube.', 'Looks at the name and the start of each one while it uploads.'), code: '403' }),
        ...mine(true),
        ...ruled(value.single.length ? id('account-race') : [], { alone: true, icon: 'identity', title: tr('Una a la vez', 'One at a time'), sub: plural(value.single.length, tr('ruta', 'route'), tr('rutas', 'routes')), about: tr(`En ${plural(value.single.length, 'ruta', 'rutas')}: no entra otra ${value.turns?.by === 'customer' ? 'del mismo cliente' : 'del mismo usuario'} hasta que termine la anterior.`, `On ${plural(value.single.length, 'route', 'routes')}: no other one from the same ${value.turns?.by === 'customer' ? 'customer' : 'user'} gets in until the previous one finishes.`), code: '429' }),
      ],
    })
  }
  return stages.filter((s) => s.nodes.length)
}

const W = 158
const H = 42
const GAP = 20
const PAD = 12
const HEAD = 26
const LANE = 44
/** Lo que respira un contenedor alrededor de lo suyo */
const ROOM = 26
/** El color de cada modo, el mismo de Reglas. */
const COLOR: Record<Mode, string> = { block: 'var(--good)', deny: 'var(--good)', monitor: 'var(--warn)', off: 'var(--ink-4)' }

type Spot = { x: number; y: number }
type Box = Spot & { id: string; node: Node; mode: Mode; look?: 'outside' | 'good' | 'bad' }
type Edge = { d: string; tone: string; dashed?: boolean; arrow?: boolean }
type Frame = Spot & { w: number; h: number; title: string }
type Note = Spot & { text: string }
/** Un tramo del recorrido: por dónde va y a qué nodo llega. `rev`: la línea se dibujó al revés */
type Leg = { d: string; to: string; rev?: boolean }
/** Una solicitud para simular. `at`: el nodo que la nota, y lo que hace con ella */
type Case = { id: string; label: string; at?: string; mode?: Mode }
/** `step`: cuántos tramos ya recorrió. `run`: sigue sola; `one`: solo hasta el siguiente nodo. `away`: ya salió del nodo. `on`: hay algo que mostrar, aunque esté en pausa */
type Sim = { id: string; step: number; mode: 'run' | 'one' | null; away: boolean; on: boolean }

const modeOf = (n: Node): Mode => n.mode ?? strongest((n.chips ?? []).map((c) => c.mode))
const count = (n: Node) => (n.chips ?? []).reduce((sum, c) => sum + (c.inside?.length ?? 1), 0)
const clip = (text: string, most: number) => (text.length > most ? `${text.slice(0, most - 1).trimEnd()}…` : text)

/** Una línea de tramos rectos con las esquinas redondas. */
function elbow(...points: [number, number][]) {
  let d = `M${points[0]!.join(' ')}`
  for (let i = 1; i < points.length - 1; i++) {
    const [a, b, c] = [points[i - 1]!, points[i]!, points[i + 1]!]
    const [before, next] = [Math.hypot(b[0] - a[0], b[1] - a[1]), Math.hypot(c[0] - b[0], c[1] - b[1])]
    const r = Math.min(12, before / 2, next / 2)
    if (!r) continue
    const near = (to: [number, number], far: number) => `${b[0] + ((to[0] - b[0]) * r) / far} ${b[1] + ((to[1] - b[1]) * r) / far}`
    d += `L${near(a, before)}Q${b.join(' ')} ${near(c, next)}`
  }
  return `${d}L${points.at(-1)!.join(' ')}`
}

/** Dónde va cada nodo si nadie lo ha movido: internet arriba, nginx a la izquierda, Garita en el centro con una columna por pregunta, y la app a la derecha. */
function place(stages: Stage[], p: Project, late: Rule[], lures: boolean, answers: boolean) {
  const boxes: Box[] = []
  const put = (id: string, node: Node, x: number, y: number, look?: Box['look']) => boxes.push({ id, node, mode: modeOf(node), x, y, look })
  const lane = (i: number) => i * (W + PAD * 2 + LANE)
  const end = lane(stages.length) + 40
  const door = lane(-1) - 30
  const above = -196
  put('start', { icon: 'country', title: 'Internet', sub: tr('Quien visita', 'Your visitors'), about: p.hosts.join(' · ') }, door, above, 'outside')
  put('nginx', p.proxied
    ? { icon: 'nginx', title: 'nginx', sub: tr('Recibe y reparte', 'Receives and routes'), about: tr('Recibe lo que llega a tu dominio, con su HTTPS, y se lo pasa a Garita. Si Garita no responde, va directo a tu app: pierdes la protección, no el servicio.', 'Receives what comes to your domain, with its HTTPS, and hands it to Garita. If Garita does not answer, it goes straight to your app: you lose the protection, not the service.') }
    : { icon: 'nginx', title: 'nginx', sub: tr('Pregunta y entrega', 'Asks and delivers'), about: tr('Recibe lo que llega a tu dominio, con su HTTPS. Antes de entregar un archivo le pregunta a Garita. Si Garita no responde, lo entrega: pierdes la protección, no el servicio.', 'Receives what comes to your domain, with its HTTPS. Before delivering a file it asks Garita. If Garita does not answer, it delivers it: you lose the protection, not the service.') }, door, 0)
  const columns = stages.map((s, i) =>
    s.nodes.map((n, j) => {
      const id = `${i}:${n.title}`
      put(id, n, lane(i), j * (H + GAP))
      if (n.asks?.icon === 'cloud') put('cloud', n.asks, lane(0), above, 'outside')
      if (n.asks?.icon === 'identity') put('identity', n.asks, end, -H - GAP)
      return id
    }),
  )
  put('app', p.proxied
    ? { icon: 'network', title: tr('Aplicación', 'Application'), sub: p.name, about: tr('Es la aplicación del cliente: la que atiende la solicitud y responde. Aquí solo llega lo que pasó por todo lo anterior, o es de confianza.', "The client's application: it handles the request and answers. Only what made it through everything before, or is trusted, gets here.") }
    : { icon: 'body', title: tr('Archivos', 'Files'), sub: tr('Los entrega nginx', 'nginx delivers them'), about: tr('Los de tu sitio. nginx los entrega si Garita dice que sí.', "Your site's. nginx delivers them if Garita says yes.") }, end, 0, 'good')
  // la vuelta: por debajo de las preguntas, de derecha a izquierda
  const row = Math.max(...stages.map((s) => s.nodes.length)) * (H + GAP) - GAP + PAD + 46
  const back: string[] = []
  if (answers) {
    put('on-response', { icon: 'custom', title: 'onResponse', sub: tr('El código del proyecto', "The project's code"), about: tr('Tu código ve cada respuesta antes de que salga y puede cambiarla. También los rechazos de Garita: ahí les pones tu forma.', "Your code sees every response before it goes out and can change it. Garita's rejections too: that is where you give them your format.") }, lane(stages.length - 1), row)
    back.push('on-response')
  }
  if (late.length) {
    put('late', { icon: 'errors', title: tr('Respuesta', 'Answer'), about: tr('Cuenta los errores y las rutas que no existen, y nota si llegó un campo nuevo. Esa respuesta ya salió: el bloqueo es para las que siguen.', 'Counts errors and routes that do not exist, and notes when a new field arrives. That answer is already out: the block is for the next ones.'), chips: late.map((r) => ({ name: r.about, mode: stops(p.mode) ? r.mode : 'monitor' })) }, lane(stages.length - 1 - back.length), row)
    back.push('late')
  }
  put('log', { icon: 'body', title: tr('Registro', 'Record'), sub: tr('Stream y Tráfico', 'Stream and Traffic'), about: tr('Toda solicitud queda en Stream y Tráfico; si algo la señaló, también en Ataques.', 'Every request stays in Stream and Traffic; if something flagged it, in Attacks too.') }, lane(stages.length - 1 - back.length), row)
  back.push('log')
  // debajo de la vuelta: lo que se detiene arriba baja hasta aquí
  if (lures) put('honeypot', { icon: 'honeypot', title: 'Honeypot', sub: tr('Respuestas inventadas', 'Made-up answers'), about: tr('A las IP bloqueadas y a quien ataca les contesta con respuestas inventadas. A tu app no le llega nada.', 'Blocked IPs and attackers get made-up answers. Nothing reaches your app.') }, lane(0), row + H + 34, 'bad')
  return { boxes, columns, back }
}

/** Lo que encierra a varios nodos. */
const around = (all: (Spot & { w?: number; h?: number })[], pad: number, title: string): Frame => {
  const [x, y] = [Math.min(...all.map((b) => b.x)) - pad, Math.min(...all.map((b) => b.y)) - pad - HEAD]
  return { x, y, w: Math.max(...all.map((b) => b.x + (b.w ?? W))) + pad - x, h: Math.max(...all.map((b) => b.y + (b.h ?? H))) + pad - y, title }
}

/** Las líneas y los contenedores salen de donde esté cada nodo: al moverlo, lo siguen. */
function connect({ columns, back }: ReturnType<typeof place>, at: Map<string, Box>, titles: string[], p: Project) {
  const side = (a: Box, b: Box) => {
    const [x1, y1, x2, y2] = [a.x + W, a.y + H / 2, b.x, b.y + H / 2]
    const bend = Math.max(24, Math.abs(x2 - x1) / 2)
    return `M${x1} ${y1}C${x1 + bend} ${y1} ${x2 - bend} ${y2} ${x2} ${y2}`
  }
  const down = (a: Box, b: Box) => {
    const [x1, y1, x2, y2] = [a.x + W / 2, a.y + H, b.x + W / 2, b.y]
    const bend = Math.max(8, Math.abs(y2 - y1) / 2)
    return `M${x1} ${y1}C${x1} ${y1 + bend} ${x2} ${y2 - bend} ${x2} ${y2}`
  }
  const get = (id: string) => at.get(id)!
  const [nginx, app, log] = [get('nginx'), get('app'), get('log')]
  const frames = columns.map((ids, i) => around(ids.map(get), PAD, titles[i]!))
  const main: Leg[] = [{ d: down(get('start'), nginx), to: 'nginx' }]
  const extra: Record<'fame' | 'session' | 'trust' | 'direct' | 'lie', string> = { fame: '', session: '', trust: '', direct: '', lie: '' }
  const edges: Edge[] = []
  let last = nginx
  columns.forEach((ids) =>
    ids.forEach((id, j) => {
      main.push({ d: j ? down(last, get(id)) : side(last, get(id)), to: id })
      last = get(id)
    }),
  )
  const honeypot = at.get('honeypot')
  const inside = [...frames, ...back.map(get), ...(honeypot ? [honeypot] : [])]

  // lo que pregunta por fuera: a la nube, por la izquierda; a la app, por encima
  const asks = (icon: string) => [...at.values()].find((b) => b.node.asks?.icon === icon)
  const [fame, session, cloud, identity] = [asks('cloud'), asks('identity'), at.get('cloud'), at.get('identity')]
  if (fame && cloud) {
    const x = frames[0]!.x - 12
    extra.fame = elbow([cloud.x, cloud.y + H / 2], [x, cloud.y + H / 2], [x, fame.y + H / 2], [fame.x, fame.y + H / 2])
    edges.push({ d: extra.fame, tone: 'var(--accent)', dashed: true })
  }
  if (session && identity) {
    const y = Math.min(...inside.map((b) => b.y)) - 20
    const x = session.x + W - 26
    const to = identity.x - 28
    inside.push({ x, y, w: 0, h: 0 } as Frame)
    extra.session = elbow([x, session.y], [x, y], [to, y], [to, identity.y + H / 2], [identity.x, identity.y + H / 2])
    edges.push({ d: extra.session, tone: 'var(--accent)', dashed: true })
  }
  const garita = around(inside, ROOM, 'Garita · WAF')
  const client = around([app, ...(identity ? [identity] : [])], 24, p.proxied ? tr('Aplicación del cliente', "Client's application") : tr('Sitio del cliente', "Client's site"))
  // de confianza: por debajo de las preguntas
  const trust = [...at.values()].find((b) => b.node.skips)
  const rail = Math.max(...frames.map((f) => f.y + f.h)) + 22
  if (trust) {
    const x = trust.x + W / 2
    const to = client.x - 14
    extra.trust = p.proxied ? elbow([x, trust.y + H], [x, rail], [to, rail], [to, app.y + H - 9], [app.x, app.y + H - 9]) : elbow([x, trust.y + H], [x, rail], [log.x + 40, rail], [log.x + 40, log.y])
    edges.push({ d: extra.trust, tone: 'var(--good)', arrow: true })
  }
  // la vuelta hasta nginx, y lo que nginx hace sin pasar por Garita
  const fake: Leg[] = []
  if (honeypot) {
    const y = honeypot.y + H / 2
    // cada pregunta que detiene baja por su borde derecho, sin tocar lo de la vuelta
    columns.forEach((ids, i) => {
      if (!ids.some((id) => get(id).node.code)) return
      const f = frames[i]!
      edges.push({ d: elbow([f.x + f.w - 8, f.y + f.h], [f.x + f.w - 8, y], [honeypot.x + W, y]), tone: 'var(--bad)', dashed: true, arrow: true })
      for (const id of ids) {
        const b = get(id)
        fake.push({ d: elbow([b.x + W, b.y + H / 2], [f.x + f.w - 8, b.y + H / 2], [f.x + f.w - 8, y], [honeypot.x + W, y]), to: id })
      }
    })
    const x = nginx.x + W - 18
    extra.lie = elbow([honeypot.x, y], [x, y], [x, nginx.y + H])
    edges.push({ d: extra.lie, tone: 'var(--bad)', dashed: true, arrow: true })
  }
  const ret: Leg[] = []
  let from = last
  if (p.proxied) {
    main.push({ d: side(last, app), to: 'app' })
    from = app
  }
  back.map(get).forEach((b) => {
    const d = from === app
      ? elbow([app.x + W / 2 - 24, app.y + H], [app.x + W / 2 - 24, b.y + H / 2], [b.x + W, b.y + H / 2])
      : from === last
        ? down(from, b)
        : elbow([from.x, from.y + H / 2], [(from.x + b.x + W) / 2, from.y + H / 2], [(from.x + b.x + W) / 2, b.y + H / 2], [b.x + W, b.y + H / 2])
    ret.push({ d, to: b.id })
    from = b
  })
  ret.push({ d: elbow([log.x, log.y + H / 2], [nginx.x + W - 40, log.y + H / 2], [nginx.x + W - 40, nginx.y + H]), to: 'nginx' })
  const under = Math.max(garita.y + garita.h, client.y + client.h) + 28
  extra.direct = elbow([nginx.x + 40, nginx.y + H], [nginx.x + 40, under], [app.x + W / 2 + 24, under], [app.x + W / 2 + 24, app.y + H])
  edges.push({ d: extra.direct, tone: p.proxied ? 'var(--ink-3)' : 'var(--good)', dashed: p.proxied, arrow: true })
  const notes: Note[] = [
    { x: garita.x + garita.w / 2, y: under - 8, text: p.proxied ? tr('Si Garita no responde, nginx va directo', 'If Garita does not answer, nginx goes straight') : tr('Si Garita dice que sí, nginx entrega el archivo', 'If Garita says yes, nginx delivers the file') },
    { x: (garita.x + ROOM + log.x) / 2, y: log.y + H / 2 - 8, text: p.proxied ? tr('La respuesta vuelve', 'The answer goes back') : tr('Sí o no', 'Yes or no') },
  ]
  return { main, ret, edges, frames, garita, client, notes, extra, fake }
}

/** Lo que se puede simular con las reglas que este proyecto tiene activas. */
function casesOf(p: Project, value: Rules, boxes: Box[]): Case[] {
  const at = (icon: string) => boxes.find((b) => b.node.icon === icon && b.node.code)?.id
  const real = (mode: Mode, top: Mode = p.mode) => (stops(top) ? mode : softer(mode, 'monitor'))
  const rule = (test: (r: Rule) => boolean) => value.rules.find((r) => r.mode !== 'off' && test(r))
  const by = (id: string, label: string, icon: string, test: (r: Rule) => boolean, body = false): Case[] => {
    const [found, box] = [rule(test), at(icon)]
    if (!found || !box) return []
    return [{ id, label, at: box, mode: body ? softer(real(found.mode), p.body) : real(found.mode) }]
  }
  const is = (id: string) => (r: Rule) => r.id === id
  const manual = at('manual')
  const wrong = rule(is('errors-401'))
  return [
    { id: 'normal', label: tr('Visita normal', 'Normal visit') },
    ...(boxes.some((b) => b.node.skips) ? [{ id: 'trusted', label: tr('IP de confianza', 'Trusted IP') }] : []),
    ...(manual ? [{ id: 'blocked', label: tr('IP ya bloqueada', 'IP already blocked'), at: manual, mode: real('deny') }] : []),
    ...by('url', tr('Inyección SQL en la URL', 'SQL injection in the URL'), 'url', is('union-select')),
    ...by('probe', tr('Busca archivos como /.env', 'Looks for files like /.env'), 'url', is('dotfile')),
    ...by('body', tr('Inyección SQL en un formulario', 'SQL injection in a form'), 'body', is('union-select'), true),
    ...by('file', tr('Sube un programa', 'Uploads a program'), 'file', is('file-program')),
    ...by('size', tr('Envía algo muy pesado', 'Sends something too big'), 'size', is('size')),
    ...by('flood', tr('Demasiadas solicitudes', 'Too many requests'), 'flood', is('flood')),
    ...by('fame', tr('IP con mala fama', 'IP with a bad reputation'), 'reputation', is('reputation')),
    ...by('tor', tr('Entra por Tor', 'Comes through Tor'), 'vpn', is('tor')),
    ...by('vpn', tr('Entra por una VPN', 'Comes through a VPN'), 'vpn', is('vpn')),
    ...by('country', tr('País que no puede entrar', 'Country not allowed'), 'country', is('country')),
    ...by('bot', tr('Navegador automático', 'Automated browser'), 'bot', is('bot-automated')),
    ...by('behavior', tr('Comportamiento raro', 'Odd behavior'), 'behavior', is('behavior')),
    ...(wrong && boxes.some((b) => b.id === 'late') ? [{ id: 'errors', label: tr('Prueba muchas claves', 'Tries many passwords'), at: 'late', mode: real(wrong.mode) }] : []),
    { id: 'down', label: tr('Garita no responde', 'Garita is not answering') },
  ]
}

/** ¿La contesta el honeypot? Como `Engine::lure`: un ataque claro, la mala fama y toda IP que quede bloqueada. */
const lured = (c: Case, boxes: Box[]) =>
  boxes.some((b) => b.id === 'honeypot') && c.at !== 'late' && !!c.mode && stops(c.mode) && (c.mode === 'block' || ['blocked', 'url', 'probe', 'body', 'file', 'fame'].includes(c.id))

/** Por dónde pasa esa solicitud, tramo a tramo. */
function routeOf(c: Case, { main, ret, extra, fake }: ReturnType<typeof connect>, boxes: Box[], p: Project): Leg[] {
  const home: Leg = { d: main[0]!.d, to: 'start', rev: true }
  const files: Leg[] = p.proxied ? [] : [{ d: extra.direct, to: 'app' }, { d: extra.direct, to: 'nginx', rev: true }]
  if (c.id === 'down') return [main[0]!, { d: extra.direct, to: 'app' }, { d: extra.direct, to: 'nginx', rev: true }, home]
  const legs: Leg[] = []
  for (const leg of main) {
    legs.push(leg)
    const node = boxes.find((b) => b.id === leg.to)?.node
    if (c.id === 'normal' && node?.asks?.icon === 'identity') legs.push({ d: extra.session, to: 'identity' }, { d: extra.session, to: leg.to, rev: true })
    if (c.id === 'fame' && node?.asks?.icon === 'cloud') legs.push({ d: extra.fame, to: 'cloud', rev: true }, { d: extra.fame, to: leg.to })
    if (c.id === 'trusted' && node?.skips) {
      legs.push({ d: extra.trust, to: p.proxied ? 'app' : 'log' })
      break
    }
    // no sigue: se queda en el nodo que la detuvo
    if (c.at === leg.to && stops(c.mode!)) {
      const fall = lured(c, boxes) && fake.find((f) => f.to === c.at)
      return fall ? [...legs, { d: fall.d, to: 'honeypot' }, { d: extra.lie, to: 'nginx' }, home] : legs
    }
  }
  // en un sitio, la de confianza ya llegó al registro
  return [...legs, ...(c.id === 'trusted' && !p.proxied ? ret.slice(1) : ret), ...files, home]
}

/** Lo que se pregunta cada nodo, según su icono. */
const DOING: Record<string, string> = {
  vpn: tr('¿Viene de Tor o de una VPN?', 'Is it from Tor or a VPN?'),
  country: tr('¿De qué país llega?', 'Which country is it from?'),
  network: tr('¿Qué proveedor usa?', 'Which provider does it use?'),
  reputation: tr('¿Qué puntaje tiene su IP?', 'What does its IP score?'),
  bot: tr('¿Es una persona o un bot?', 'Is it a person or a bot?'),
  flood: tr('¿Cuántas lleva este minuto?', 'How many this minute?'),
  identity: tr('¿Esa cuenta se usa bien?', 'Is that account used well?'),
  behavior: tr('¿Se parece a lo normal?', 'Does it look normal?'),
  custom: tr('Corre tu código', 'Runs your code'),
  url: tr('¿Trae un ataque en la dirección?', 'Is there an attack in the URL?'),
  size: tr('¿Cuánto pesa?', 'How big is it?'),
  body: tr('¿Trae un ataque en los datos?', 'Is there an attack in the data?'),
  file: tr('¿Qué archivo sube?', 'What file does it upload?'),
  manual: tr('¿Ya estaba bloqueada?', 'Was it already blocked?'),
}

/** Qué pasa al llegar al final de ese tramo, en pocas palabras: cabe en el espacio entre dos nodos. */
function doing(c: Case, legs: Leg[], i: number, boxes: Box[], p: Project): string {
  const { to, rev } = legs[i]!
  const node = boxes.find((b) => b.id === to)?.node
  if (to === 'start') return lured(c, boxes) ? tr('Cree que le funcionó', 'Thinks it worked') : tr('Recibe la respuesta', 'Gets the answer')
  if (to === 'honeypot') return tr('Le inventa una respuesta', 'Makes up an answer')
  if (to === 'nginx') {
    if (i === 0) return c.id === 'down' ? tr('Garita no responde: sigue directo', 'Garita is down: goes straight on') : p.proxied ? tr('Se la pasa a Garita', 'Hands it to Garita') : tr('Le pregunta a Garita', 'Asks Garita')
    if (legs[i - 1]?.to === 'honeypot') return tr('Entrega lo inventado', 'Delivers the made-up answer')
    return !p.proxied && !rev ? tr('Garita dijo que sí', 'Garita said yes') : tr('Devuelve la respuesta', 'Returns the answer')
  }
  if (to === 'app') return p.proxied ? tr('La atiende y responde', 'Handles it and answers') : tr('nginx toma el archivo', 'nginx takes the file')
  if (to === 'log') return tr('Queda anotada', 'It is written down')
  if (to === 'identity') return tr('Dice de quién es el token', 'Says whose token it is')
  if (to === 'cloud') return tr('Busca la IP en sus listas', 'Looks the IP up in its lists')
  if (to === c.at) return stops(c.mode!)
    ? to === 'late' ? (c.mode === 'block' ? tr('Van muchos errores: la bloquea', 'Too many errors: blocks it') : tr('Van muchos errores: lo anota', 'Too many errors: logs it')) : tr('¡Aquí la detiene!', 'Stopped right here!')
    : tr('Lo nota, pero la deja seguir', 'Notices, but lets it through')
  if (to === 'on-response') return tr('Tu código la ajusta', 'Your code adjusts it')
  if (to === 'late') return tr('¿La app respondió con error?', 'Did the app answer an error?')
  if (node?.skips) return c.id === 'trusted' ? tr('Sí: pasa directo a la app', 'Yes: straight to the app') : tr('¿Está en tu lista?', 'Is it on your list?')
  const back = legs[i - 1]?.to
  if (node?.asks?.icon === 'identity') return back === 'identity' ? tr('Ya sabe quién es', 'Now it knows who it is') : tr('¿De quién es la sesión?', 'Whose session is it?')
  if (node?.asks?.icon === 'cloud') return back === 'cloud' ? tr('Ya tiene su puntaje', 'Now it has its score') : tr('¿Conoce esta IP?', 'Does it know this IP?')
  return DOING[node?.icon ?? ''] ?? tr('Pasa sin revisar', 'Passes unchecked')
}

/** Cómo terminó, en una frase. */
function endOf(c: Case, boxes: Box[], p: Project): { text: string; tone: string } {
  const node = boxes.find((b) => b.id === c.at)?.node
  if (c.id === 'down') return { tone: 'var(--warn)', text: tr('nginx siguió directo: hay servicio, pero sin protección', 'nginx went straight on: there is service, but no protection') }
  if (p.mode === 'off') return { tone: 'var(--warn)', text: tr('Llegó sin revisar: la protección está apagada', 'It got in unchecked: the protection is off') }
  if (c.id === 'trusted') return { tone: 'var(--good)', text: tr('Pasó directo, sin revisar', 'It went straight through, unchecked') }
  if (!node) return { tone: 'var(--good)', text: tr('Pasó todo y volvió con su respuesta', 'It passed everything and came back with its answer') }
  if (c.at === 'late') return c.mode === 'block'
    ? { tone: 'var(--bad)', text: tr('Esa respuesta sale, pero su IP queda bloqueada', 'That answer goes out, but its IP is now blocked') }
    : { tone: 'var(--warn)', text: tr('Quedó registrada, pero no la detiene', 'It was logged, but not stopped') }
  if (!stops(c.mode!)) return { tone: 'var(--warn)', text: tr(`Llegó: «${node.title}» solo la registra`, `It got in: “${node.title}” only logs it`) }
  if (lured(c, boxes)) return { tone: 'var(--bad)', text: tr(`Detenida en «${node.title}»: le contesta el honeypot`, `Stopped at “${node.title}”: the honeypot answers`) + (c.mode === 'block' ? tr('. Su IP queda bloqueada', '. Its IP is now blocked') : '') }
  return { tone: 'var(--bad)', text: tr(`Rechazada en «${node.title}» · ${node.code}`, `Rejected at “${node.title}” · ${node.code}`) + (c.mode === 'block' ? tr('. Su IP queda bloqueada', '. Its IP is now blocked') : '') }
}

const FONT = "-apple-system, BlinkMacSystemFont, 'SF Pro Text', Inter, 'Segoe UI', Roboto, sans-serif"

function NodeShape({ box: b, picked, mark }: { box: Box; picked: boolean; /** El color de la solicitud simulada que ya pasó por aquí */ mark?: string }) {
  const n = b.node
  const line = picked ? 'var(--accent)' : mark ? mark : b.look === 'good' ? 'var(--good)' : b.look === 'bad' ? 'var(--bad)' : 'var(--fill)'
  const ink = b.look === 'good' ? 'var(--good)' : b.look === 'bad' ? 'var(--bad)' : b.look === 'outside' ? 'var(--accent)' : 'var(--ink-2)'
  const rules = count(n)
  const sub = n.sub ?? (rules ? tr(plural(rules, 'regla', 'reglas'), plural(rules, 'rule', 'rules')) : '')
  return (
    <>
      <rect width={W} height={H} rx={9} fill="var(--panel)" />
      <rect width={W} height={H} rx={9} fill={mark ?? (b.look === 'good' ? 'var(--good)' : b.look === 'bad' ? 'var(--bad)' : 'var(--fill)')} fillOpacity={mark || b.look === 'good' || b.look === 'bad' ? 0.13 : 0.035} stroke={line} strokeOpacity={picked || mark ? 1 : b.look && b.look !== 'outside' ? 0.65 : 0.17} strokeWidth={picked || mark ? 1.5 : 1} strokeDasharray={b.look === 'outside' && !picked && !mark ? '3 3' : undefined} />
      <g transform="translate(11 13) scale(.8)" fill="none" stroke={ink} strokeWidth={1.6} strokeLinecap="round" strokeLinejoin="round"><KindShape kind={n.icon} /></g>
      <text x={36} y={18} fontSize={11.5} fontWeight={600} fill="var(--ink)">{clip(n.title, 20)}</text>
      <text x={36} y={32} fontSize={10} fill="var(--ink-3)">{clip(sub, 22)}</text>
    </>
  )
}

/** Garita, o la app: lo de adentro es suyo. */
const Container = ({ frame: f, tone, icon, inset = 14 }: { frame: Frame; tone: string; icon: string; inset?: number }) => (
  <g>
    <rect x={f.x} y={f.y} width={f.w} height={f.h} rx={20} fill={tone} fillOpacity={0.06} stroke={tone} strokeOpacity={0.45} strokeWidth={1.2} />
    <g transform={`translate(${f.x + inset} ${f.y + 11}) scale(.75)`} fill="none" stroke={tone} strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round"><KindShape kind={icon} /></g>
    <text x={f.x + inset + 21} y={f.y + 23} fontSize={12.5} fontWeight={700} fill={tone}>{clip(f.title, Math.floor((f.w - 45) / 6.8))}</text>
  </g>
)

/** Cuánto tarda en recorrerla, en ms: en las largas va más rápido, para no esperarla. */
const pace = (long: number) => 16 * Math.sqrt(long)

/** Dónde está la solicitud: el nodo resalta y dice qué pasa ahí. */
function Here({ box, text, tone, halted }: { box: Box; text: string; tone: string; /** De aquí no pasó */ halted: boolean }) {
  const w = Math.max(70, text.length * 5.5 + 18)
  return (
    <g data-live pointerEvents="none" transform={`translate(${box.x} ${box.y})`}>
      <rect x={-4} y={-4} width={W + 8} height={H + 8} rx={13} fill="none" stroke={tone} strokeOpacity={0.28} strokeWidth={7} />
      <rect width={W} height={H} rx={9} fill={tone} fillOpacity={0.16} stroke={tone} strokeWidth={2.5} />
      <rect x={(W - w) / 2} y={H + 1} width={w} height={19} rx={9.5} fill={tone} />
      <text x={W / 2} y={H + 14} textAnchor="middle" fontSize={10.5} fontWeight={600} fill="var(--panel)">{text}</text>
      {halted && <g transform={`translate(${W} 0)`}><circle r={10} fill={tone} stroke="var(--panel)" strokeWidth={2} /><path d="M-3.5-3.5 3.5 3.5M3.5-3.5-3.5 3.5" stroke="var(--panel)" strokeWidth={2} strokeLinecap="round" /></g>}
    </g>
  )
}

/** Una solicitud en camino. */
const Dot = ({ tone }: { tone: string }) => (
  <>
    <circle r={11} fill={tone} fillOpacity={0.18} />
    <circle r={5} fill={tone} stroke="var(--panel)" strokeWidth={1.5} />
  </>
)

const Round = ({ label, onClick, disabled, children }: { label: string; onClick: () => void; disabled?: boolean; children: ReactNode }) => (
  <button type="button" aria-label={label} title={label} disabled={disabled} onClick={onClick} className="grid h-8 min-w-8 place-items-center rounded-[9px] px-1.5 text-[12.5px] font-medium text-ink-2 transition-colors hover:bg-fill/[.09] hover:text-ink disabled:pointer-events-none disabled:opacity-30">
    {children}
  </button>
)
const Glyph = ({ d }: { d: string }) => <svg viewBox="0 0 16 16" aria-hidden className="h-4 w-4 fill-none stroke-current stroke-[1.5]" strokeLinecap="round" strokeLinejoin="round"><path d={d} /></svg>
const FLOAT = 'absolute rounded-[13px] bg-float shadow-[0_0_0_.5px_var(--edge),0_8px_28px_var(--float-shade)]'

/** Lo que hace el nodo escogido, con sus reglas. */
function Detail({ box: b, onClose }: { box: Box; onClose: () => void }) {
  const n = b.node
  const dot = (mode: Mode) => <i aria-hidden className="mt-[6px] h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: COLOR[mode] }} />
  const line = (r: { name: string; mode: Mode }) => <li key={r.name} title={DOES[r.mode]} className="flex gap-2 py-[3px] text-[12px] leading-[18px] text-ink-2">{dot(r.mode)}<span className="min-w-0 break-words">{r.name}</span></li>
  return (
    <aside className={`${FLOAT} right-4 top-[68px] flex max-h-[calc(100%-140px)] w-[270px] flex-col p-4 max-sm:left-4 max-sm:top-[124px] max-sm:w-auto`}>
      <div className="flex items-center gap-2">
        <KindIcon kind={n.icon} className="h-4 w-4 text-ink-3" />
        <p className="min-w-0 flex-1 text-[14px] font-semibold">{n.title}</p>
        <button type="button" aria-label={tr('Cerrar el detalle', 'Close the detail')} onClick={onClose} className="-mr-1 grid h-6 w-6 place-items-center rounded-full text-ink-3 hover:bg-fill/[.09]"><Glyph d="m5 5 6 6M11 5l-6 6" /></button>
      </div>
      <p className="pt-1.5 text-[12.5px] leading-[18px] text-ink-3">{n.about}</p>
      {b.mode !== 'off' && <p className="pt-1.5 text-[12.5px] font-medium" style={{ color: COLOR[b.mode] }}>{DOES[b.mode]}{stops(b.mode) && n.code ? ` · ${n.code}` : ''}</p>}
      {n.chips && !n.alone && (
        <ul className="mt-3 min-h-0 overflow-y-auto overscroll-contain border-t border-fill/[.09] pt-2">
          {n.chips.map((c) => c.inside ? (
            <li key={c.name}>
              <details>
                <summary className="flex list-none gap-2 rounded-md py-[3px] text-[12px] leading-[18px] text-ink-2 hover:text-ink">{dot(c.mode)}<span className="flex-1">{c.name}</span><span className="text-ink-4">{c.inside.length}</span></summary>
                <ul className="pb-1.5 pl-3.5">{c.inside.map(line)}</ul>
              </details>
            </li>
          ) : line(c))}
        </ul>
      )}
    </aside>
  )
}

/** El camino de una solicitud como un lienzo: se mueve, se acerca, se reacomoda y se descarga. */
export function HowItWorks({ project: p, rules, onClose }: { project: Project; rules: Rules; onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null)
  const canvas = useRef<SVGSVGElement>(null)
  const drawing = useRef<SVGGElement>(null)
  const [view, setView] = useState({ x: 0, y: 0, k: 1 })
  const [moved, setMoved] = useState<Record<string, Spot>>({})
  const [picked, setPicked] = useState<string | null>(null)
  const [still] = useState(() => matchMedia('(prefers-reduced-motion: reduce)').matches)
  const hands = useRef(new Map<number, Spot>())
  const drag = useRef<{ id: string | null; from: Spot; far: boolean } | null>(null)

  const plan = useMemo(() => {
    const stages = p.mode === 'off' ? [{ title: tr('Apagado', 'Off'), nodes: [{ icon: 'trusted', title: tr('Sin revisar', 'Unchecked'), sub: tr('Todo pasa', 'Everything passes'), about: tr('La protección de este proyecto está apagada.', "This project's protection is off.") }, ...(rules.code ? [{ icon: 'custom', title: tr('Código del proyecto', "Project's code"), sub: [rules.code.request && 'onRequest', rules.code.response && 'onResponse'].filter(Boolean).join(' · '), about: tr('Sigue corriendo aunque la protección esté apagada.', 'It keeps running even with the protection off.') }] : [])] }] : stagesOf(p, rules)
    const late = p.mode === 'off' || !p.proxied ? [] : rules.rules.filter((r) => r.mode !== 'off' && ['scan', 'errors', 'fields'].includes(r.kind))
    const lures = stops(p.mode) && rules.rules.some((r) => r.id === 'honeypot' && r.mode !== 'off')
    return { ...place(stages, p, late, lures, p.mode !== 'off' && !!rules.code?.response), titles: stages.map((s) => s.title) }
  }, [p, rules])
  const boxes = plan.boxes.map((b) => ({ ...b, x: b.x + (moved[b.id]?.x ?? 0), y: b.y + (moved[b.id]?.y ?? 0) }))
  const lines = connect(plan, new Map(boxes.map((b) => [b.id, b])), plan.titles, p)
  const { main, ret, edges, frames, garita, client, notes } = lines

  const cases = useMemo(() => casesOf(p, rules, plan.boxes), [p, rules, plan])
  const chosen = boxes.find((b) => b.id === picked)
  const [sim, setSim] = useState<Sim>({ id: 'normal', step: 0, mode: still ? null : 'run', away: false, on: !still })
  const dot = useRef<SVGGElement>(null)
  /** Lo que lleva del tramo de ahora, y lo que falta para salir del nodo, en ms */
  const progress = useRef({ gone: 0, wait: 600 })
  const playing = cases.find((c) => c.id === sim.id) ?? cases[0]!
  const legs = routeOf(playing, lines, boxes, p)
  const done = sim.step >= legs.length
  const active = sim.on
  const result = done ? endOf(playing, boxes, p) : null
  const hits = (id: string) => id === playing.at || (playing.id === 'trusted' && !!boxes.find((b) => b.id === id)?.node.skips)

  // por dónde ya pasó, y de qué color: cambia en el nodo que la nota
  let tone = 'var(--accent)'
  const seen: Record<string, string> = active ? { start: tone } : {}
  legs.slice(0, sim.step).forEach((l) => {
    if (hits(l.to)) tone = endOf(playing, boxes, p).tone
    seen[l.to] = tone
  })
  const at = sim.step ? legs[sim.step - 1]!.to : 'start'
  const spotted = active && !sim.away ? boxes.find((b) => b.id === at) : undefined
  const saying = sim.step ? doing(playing, legs, sim.step - 1, boxes, p) : tr('Pide algo', 'Asks for something')

  // al arrastrar un nodo a mitad de camino, sigue por la línea nueva
  const now = useRef(legs)
  now.current = legs
  /** Dónde va el punto en ese tramo; al llegar al final, `end`. */
  const spotAt = (step: number, gone: number): Spot & { end: boolean; long: number } => {
    const point = (l: Leg, last: boolean) => {
      shape.setAttribute('d', l.d)
      return shape.getPointAtLength(last !== !!l.rev ? shape.getTotalLength() : 0)
    }
    const shape = document.createElementNS('http://www.w3.org/2000/svg', 'path')
    const [before, leg] = [now.current[step - 1], now.current[step]]
    const from = before && point(before, true)
    if (!leg) return { x: from?.x ?? 0, y: from?.y ?? 0, end: true, long: 0 }
    const first = point(leg, false)
    const long = shape.getTotalLength()
    // entre una línea y la otra cruza por debajo del nodo
    const cross = from ? Math.hypot(first.x - from.x, first.y - from.y) / 1.2 : 0
    if (from && gone < cross) return { x: from.x + ((first.x - from.x) * gone) / cross, y: from.y + ((first.y - from.y) * gone) / cross, end: false, long }
    const part = Math.min(1, (gone - cross) / Math.max(1, pace(long)))
    const { x, y } = shape.getPointAtLength(long * (leg.rev ? 1 - part : part))
    return { x, y, end: part >= 1, long }
  }
  const show = (s: Spot, follow: boolean) => {
    dot.current?.setAttribute('transform', `translate(${s.x} ${s.y})`)
    const el = canvas.current!
    // en un celular la vista la sigue
    if (follow && el.clientWidth < 640) setView((v) => ({ ...v, x: el.clientWidth / 2 - s.x * v.k, y: el.clientHeight / 2 - s.y * v.k }))
  }
  useLayoutEffect(() => show(spotAt(sim.step, progress.current.gone), false))

  useEffect(() => {
    if (!sim.mode) return
    let before = performance.now()
    let away = false
    const tick = (time: number) => {
      // al volver de otra pestaña no da un salto
      const passed = Math.min(50, Math.max(0, time - before))
      before = time
      const go = progress.current
      if (go.wait > 0) go.wait -= passed
      else go.gone += passed
      const spot = spotAt(sim.step, go.gone)
      show(spot, true)
      if (spot.end) {
        const to = now.current[sim.step]!.to
        // lo que se alcanza a leer
        progress.current = { gone: 0, wait: hits(to) ? 1300 : 420 }
        const last = sim.step + 1 >= now.current.length
        return setSim((s) => ({ ...s, step: s.step + 1, away: false, mode: last || s.mode === 'one' ? null : 'run' }))
      }
      // en un tramo largo ya no está en el nodo de donde salió
      if (go.gone > 0 && spot.long > 150 && !away) {
        away = true
        setSim((s) => ({ ...s, away }))
      }
      frame = requestAnimationFrame(tick)
    }
    let frame = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(frame)
  }, [sim.mode, sim.step, sim.id])

  /** Al empezar otra, o al moverla a mano. */
  const jump = (step: number, mode: Sim['mode'], id = sim.id) => {
    progress.current = { gone: 0, wait: mode === 'run' ? 600 : 0 }
    setSim({ id, step, mode, away: false, on: step > 0 || mode !== null })
  }
  const play = () => {
    if (sim.mode === 'run') return setSim({ ...sim, mode: null })
    setPicked(null)
    if (done) return jump(0, 'run')
    progress.current.wait = sim.step ? 0 : 600
    setSim({ ...sim, mode: 'run', on: true })
  }
  const next = () => {
    if (done || sim.mode === 'run') return
    // otra vez antes de llegar: llega de una y sigue
    if (sim.mode === 'one') return jump(sim.step + 1, sim.step + 1 < legs.length ? 'one' : null)
    progress.current.wait = 0
    setSim({ ...sim, mode: 'one', on: true })
  }
  const back = () => {
    if (sim.mode === 'run') return
    // a mitad de camino vuelve al nodo de donde salió
    const step = progress.current.gone > 0 ? sim.step : Math.max(0, sim.step - 1)
    jump(step, null)
    show(spotAt(step, 0), true)
  }

  const limits = () => {
    const b = drawing.current!.getBBox()
    return { x: b.x - 24, y: b.y - 24, w: b.width + 48, h: b.height + 48 }
  }
  const fit = () => {
    const [b, el] = [limits(), canvas.current!]
    const [w, h] = [el.clientWidth, el.clientHeight - 150]
    const k = Math.min(1.4, Math.max(0.2, Math.min(w / b.w, h / b.h)))
    setView({ k, x: (w - b.w * k) / 2 - b.x * k, y: 92 + (h - b.h * k) / 2 - b.y * k })
  }
  const zoom = (times: number, at?: Spot) =>
    setView((v) => {
      const el = canvas.current!
      const c = at ?? { x: el.clientWidth / 2, y: el.clientHeight / 2 }
      const k = Math.min(4, Math.max(0.2, v.k * times))
      return { k, x: c.x - ((c.x - v.x) * k) / v.k, y: c.y - ((c.y - v.y) * k) / v.k }
    })
  useEffect(() => {
    dialog.current!.showModal()
    dialog.current!.focus()
    // en un celular, todo a la vez no se lee: empieza por donde llega
    if (canvas.current!.clientWidth < 640) setView({ k: 0.9, x: 258, y: 330 })
    else fit()
    const el = canvas.current!
    // con `onWheel` de React no se puede evitar que el navegador haga zoom a toda la página
    const wheel = (e: WheelEvent) => {
      e.preventDefault()
      const at = el.getBoundingClientRect()
      if (e.ctrlKey || e.metaKey) zoom(Math.exp(-Math.max(-50, Math.min(50, e.deltaY)) * 0.01), { x: e.clientX - at.left, y: e.clientY - at.top })
      else setView((v) => ({ ...v, x: v.x - e.deltaX, y: v.y - e.deltaY }))
    }
    el.addEventListener('wheel', wheel, { passive: false })
    return () => el.removeEventListener('wheel', wheel)
  }, [])

  const grab = (e: PointerEvent, id: string | null) => {
    if (e.button) return
    e.stopPropagation()
    canvas.current!.setPointerCapture(e.pointerId)
    hands.current.set(e.pointerId, { x: e.clientX, y: e.clientY })
    if (hands.current.size === 1) drag.current = { id, from: { x: e.clientX, y: e.clientY }, far: false }
  }
  const move = (e: PointerEvent) => {
    const before = hands.current.get(e.pointerId)
    const d = drag.current
    if (!before || !d) return
    const here = { x: e.clientX, y: e.clientY }
    const other = [...hands.current].find(([id]) => id !== e.pointerId)?.[1]
    if (other) {
      // dos dedos: acercar
      hands.current.set(e.pointerId, here)
      d.far = true
      const box = canvas.current!.getBoundingClientRect()
      const apart = (a: Spot) => Math.max(1, Math.hypot(a.x - other.x, a.y - other.y))
      return zoom(apart(here) / apart(before), { x: (here.x + other.x) / 2 - box.left, y: (here.y + other.y) / 2 - box.top })
    }
    // un clic con mano temblorosa no mueve nada
    if (!d.far && Math.hypot(here.x - d.from.x, here.y - d.from.y) < 4) return
    d.far = true
    hands.current.set(e.pointerId, here)
    const [dx, dy] = [here.x - before.x, here.y - before.y]
    const { id } = d
    if (id) setMoved((m) => ({ ...m, [id]: { x: (m[id]?.x ?? 0) + dx / view.k, y: (m[id]?.y ?? 0) + dy / view.k } }))
    else setView((v) => ({ ...v, x: v.x + dx, y: v.y + dy }))
  }
  const drop = (e: PointerEvent) => {
    if (!hands.current.delete(e.pointerId) || hands.current.size) return
    if (drag.current && !drag.current.far && e.type === 'pointerup') setPicked(drag.current.id)
    drag.current = null
  }

  const download = () => {
    // sin el nodo escogido ni la simulación
    flushSync(() => (setPicked(null), setSim({ ...sim, step: 0, mode: null, away: false, on: false })))
    const b = limits()
    const copy = drawing.current!.cloneNode(true) as SVGGElement
    setPicked(picked)
    setSim(sim)
    copy.removeAttribute('transform')
    // los puntos que se mueven quedarían tirados en una esquina de un editor
    copy.querySelectorAll('[data-live]').forEach((el) => el.remove())
    const style = getComputedStyle(document.documentElement)
    const body = new XMLSerializer().serializeToString(copy).replace(/var\((--[\w-]+)\)/g, (_, name: string) => style.getPropertyValue(name).trim())
    const text = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${b.x} ${b.y} ${b.w} ${b.h}" width="${Math.round(b.w)}" height="${Math.round(b.h)}"><rect x="${b.x}" y="${b.y}" width="${b.w}" height="${b.h}" fill="${style.getPropertyValue('--panel').trim()}"/>${body}</svg>`
    const url = URL.createObjectURL(new Blob([text], { type: 'image/svg+xml' }))
    const a = Object.assign(document.createElement('a'), { href: url, download: `garita-${p.id}.svg` })
    a.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }

  return (
    <dialog
      ref={dialog}
      tabIndex={-1}
      aria-label={tr('Cómo funciona', 'How it works')}
      onClose={(e) => e.target === e.currentTarget && onClose()}
      onKeyDown={(e) => {
        if (e.metaKey || e.ctrlKey) return
        if (e.key === '+' || e.key === '=') zoom(1.2)
        if (e.key === '-') zoom(1 / 1.2)
        if (e.key === '0') fit()
        // con el foco en un botón, el teclado es del botón
        if (e.target !== e.currentTarget) return
        if (e.key === ' ') play()
        if (e.key === 'ArrowRight') next()
        if (e.key === 'ArrowLeft') back()
      }}
      className="fixed inset-3 m-0 h-[calc(100dvh-24px)] max-h-none w-[calc(100vw-24px)] max-w-none animate-sheet select-none overflow-hidden rounded-[22px] bg-panel text-ink shadow-[0_0_0_.5px_var(--edge),0_30px_80px_var(--shade)] outline-none backdrop:bg-black/55"
    >
      <svg ref={canvas} className="block h-full w-full cursor-grab touch-none active:cursor-grabbing" fontFamily={FONT} onPointerDown={(e) => grab(e, null)} onPointerMove={move} onPointerUp={drop} onPointerCancel={drop}>
        <defs>
          <pattern id="how-dots" width={20} height={20} patternUnits="userSpaceOnUse" patternTransform={`translate(${view.x} ${view.y}) scale(${view.k})`}>
            <circle cx={1} cy={1} r={0.9} fill="var(--fill)" fillOpacity={0.13} />
          </pattern>
        </defs>
        <rect width="100%" height="100%" fill="url(#how-dots)" />
        <g ref={drawing} transform={`translate(${view.x} ${view.y}) scale(${view.k})`} fontFamily={FONT}>
          <defs>
            {['good', 'bad', 'ink-3'].map((tone) => (
              <marker key={tone} id={`how-${tone}`} viewBox="0 0 8 8" refX={7} refY={4} markerWidth={6} markerHeight={6} orient="auto"><path d="M1 1 7 4 1 7" fill="none" stroke={`var(--${tone})`} strokeWidth={1.4} /></marker>
            ))}
          </defs>
          <Container frame={garita} tone="var(--accent)" icon="trusted" inset={ROOM + 1} />
          <Container frame={client} tone="var(--good)" icon={p.proxied ? 'network' : 'body'} />
          {frames.map((f, i) => (
            <g key={f.title}>
              <rect x={f.x} y={f.y} width={f.w} height={f.h} rx={14} fill="var(--fill)" fillOpacity={0.025} stroke="var(--fill)" strokeOpacity={0.08} />
              <text x={f.x + PAD} y={f.y + 20} fontSize={10.5} fontWeight={600} fill="var(--ink-3)"><tspan fill="var(--accent)">{i + 1}</tspan>{`  ${f.title}`}</text>
            </g>
          ))}
          {edges.map((e, i) => <path key={i} d={e.d} fill="none" stroke={e.tone} strokeOpacity={0.6} strokeWidth={1.2} strokeDasharray={e.dashed ? '4 4' : undefined} markerEnd={e.arrow ? `url(#how-${e.tone.slice(6, -1)})` : undefined} />)}
          {ret.map(({ d }, i) => <path key={i} d={d} fill="none" stroke="var(--ink-3)" strokeOpacity={0.8} strokeWidth={1.3} markerEnd="url(#how-ink-3)" />)}
          {notes.map((n) => <text key={n.text} x={n.x} y={n.y} textAnchor="middle" fontSize={10} fill="var(--ink-3)">{n.text}</text>)}
          {main.map(({ d }, i) => <path key={i} d={d} fill="none" stroke="var(--accent)" strokeOpacity={0.75} strokeWidth={1.5} />)}
          {active && (
            <g data-live>
              {legs.slice(0, sim.step).map((l, i) => <path key={i} d={l.d} fill="none" stroke={seen[l.to]} strokeWidth={2.5} strokeLinecap="round" />)}
              <g ref={dot} visibility={done ? 'hidden' : undefined}><Dot tone={tone} /></g>
            </g>
          )}
          {boxes.map((b) => (
            <g
              key={b.id}
              transform={`translate(${b.x} ${b.y})`}
              opacity={active && !seen[b.id] ? 0.5 : undefined}
              role="button"
              tabIndex={0}
              aria-label={b.node.title}
              style={{ cursor: 'pointer' }}
              onKeyDown={(e) => {
                if (e.key !== 'Enter' && e.key !== ' ') return
                e.preventDefault()
                setPicked(b.id)
              }}
              onPointerDown={(e) => grab(e, b.id)}
            >
              <NodeShape box={b} picked={b.id === picked} mark={seen[b.id]} />
            </g>
          ))}
          {spotted && <Here box={spotted} text={saying} tone={tone} halted={at === playing.at && at !== 'late' && stops(playing.mode!)} />}
        </g>
      </svg>

      <h2 className="pointer-events-none absolute left-6 top-5 text-[17px] font-bold tracking-[-0.02em]">{tr('Cómo funciona', 'How it works')}</h2>
      <div className={`${FLOAT} right-4 top-4 flex items-center p-1`}>
        <button type="button" onClick={download} className="flex h-8 items-center gap-1.5 rounded-[9px] px-2.5 text-[12.5px] font-medium text-ink-2 transition-colors hover:bg-fill/[.09] hover:text-ink"><Glyph d="M8 2.5v7.5M5 7.2 8 10l3-2.8M3 13h10" />SVG</button>
        <Round label={tr('Cerrar', 'Close')} onClick={() => dialog.current?.close()}><Glyph d="m4 4 8 8M12 4l-8 8" /></Round>
      </div>
      <div className="pointer-events-none absolute left-1/2 top-4 flex w-max max-w-[calc(100%-32px)] -translate-x-1/2 flex-col items-center gap-2 max-md:top-[68px]">
        <div className="pointer-events-auto flex items-center gap-1 rounded-[13px] bg-float p-1 shadow-[0_0_0_.5px_var(--edge),0_8px_28px_var(--float-shade)]">
          <span className="pl-2.5 text-[12.5px] text-ink-3 max-sm:hidden">{tr('Simular', 'Simulate')}</span>
          <TextMenu label={tr('Caso para simular', 'Case to simulate')} options={cases.map((c) => [c.id, c.label] as const)} value={sim.id} onChange={(id) => jump(0, null, id)} />
          {sim.mode !== 'run' && <Round label={tr('Atrás', 'Back')} onClick={back} disabled={!active}><Glyph d="M12.5 3.5v9L6 8zM3.8 3.5v9" /></Round>}
          <button type="button" onClick={play} title={tr('Es una animación: no envía nada', 'It is an animation: nothing is sent')} className="flex h-8 items-center gap-1.5 rounded-[9px] bg-accent pl-2.5 pr-3.5 text-[12.5px] font-semibold text-white day:bg-ink">
            <svg viewBox="0 0 16 16" aria-hidden className="h-3.5 w-3.5 fill-current"><path d={sim.mode === 'run' ? 'M4 3h3v10H4zM9 3h3v10H9z' : 'M4.5 2.8v10.4L13 8z'} /></svg>
            {sim.mode === 'run' ? tr('Pausar', 'Pause') : tr('Reproducir', 'Play')}
          </button>
          {sim.mode !== 'run' && <Round label={tr('Siguiente', 'Next')} onClick={next} disabled={done}><Glyph d="M3.5 3.5v9L10 8zM12.2 3.5v9" /></Round>}
        </div>
        <p role="status" className={result ? 'pointer-events-auto rounded-full bg-float px-3.5 py-1.5 text-center text-[12.5px] font-medium shadow-[0_0_0_.5px_var(--edge)]' : 'sr-only'} style={{ color: result?.tone }}>{result?.text}</p>
      </div>
      {chosen && <Detail key={chosen.id} box={chosen} onClose={() => setPicked(null)} />}
      <div className={`${FLOAT} bottom-4 left-1/2 flex -translate-x-1/2 items-center p-1`}>
        <Round label={tr('Alejar', 'Zoom out')} onClick={() => zoom(1 / 1.2)}><Glyph d="M3.5 8h9" /></Round>
        <Round label={tr('Tamaño real', 'Actual size')} onClick={() => zoom(1 / view.k)}><span className="w-10 text-center tabular-nums">{Math.round(view.k * 100)}%</span></Round>
        <Round label={tr('Acercar', 'Zoom in')} onClick={() => zoom(1.2)}><Glyph d="M3.5 8h9M8 3.5v9" /></Round>
        <Round label={tr('Ver todo', 'Fit')} onClick={fit}><Glyph d="M2.5 6V3.5a1 1 0 0 1 1-1H6M10 2.5h2.5a1 1 0 0 1 1 1V6M13.5 10v2.5a1 1 0 0 1-1 1H10M6 13.5H3.5a1 1 0 0 1-1-1V10" /></Round>
        {Object.keys(moved).length > 0 && <Round label={tr('Volver a ordenar', 'Tidy up')} onClick={() => setMoved({})}><Glyph d="M3 8a5 5 0 1 0 1.6-3.7M3 2.5v2.8h2.8" /></Round>}
      </div>
    </dialog>
  )
}
