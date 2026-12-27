import { useState, type ReactNode } from 'react'
import { stops, type Mode, type Project, type Rule, type Rules } from '../api'
import { country, kindName, number, plural } from '../format'
import { MODE_TONES, Sheet } from '../kit'
import { KindIcon } from '../KindIcon'
import { tr } from '../lang'

/** Una regla, o un tipo con las suyas adentro. */
type Chip = { name: string; mode: Mode; icon?: string; inside?: { name: string; mode: Mode }[] }
type Node = {
  icon: string
  title: string
  about: string
  chips?: Chip[]
  /** Es una sola regla y ya la dice el título */
  alone?: boolean
  /** Con qué responde si no la deja seguir */
  code?: string
  /** Lo que hace, si no depende de una regla */
  mode?: Mode
  /** A quién le pregunta por fuera de este servidor */
  asks?: { icon: string; title: string; about: string }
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

  const known = ['flood', 'scan', 'size', 'country', 'network', 'reputation', 'origin', 'identity', 'behavior', 'bot', 'errors', 'file']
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
      title: body ? tr('Tus reglas que miran los datos', 'Your rules that read the data') : tr('Tus reglas', 'Your rules'),
      about: tr('Tu código decide con todo lo de la solicitud. Si falla o se demora, pasa.', 'Your code decides with everything in the request. If it fails or takes too long, the request passes.'),
      chips: list.map((c) => ({ name: c.name, mode: real(c.mode) })),
      code: '403',
    }]
  }
  const fame = value.reputation
  const few = (list: string[]) => list.slice(0, 3).join(', ') + (list.length > 3 ? tr(` y ${list.length - 3} más`, ` and ${list.length - 3} more`) : '')
  const places = few(value.countries.map(country))

  const stages: Stage[] = [
    {
      title: tr('¿Quién llega?', 'Who is it?'),
      nodes: [
        ...(p.identity && p.proxied
          ? [{
              icon: 'identity',
              title: tr('De quién es la sesión', 'Whose session it is'),
              about: tr('Con el token averigua el usuario, su cliente y su riesgo. Recuerda la respuesta para no preguntar cada vez.', 'With the token it finds the user, their customer and their risk. It remembers the answer so as not to ask every time.'),
              asks: { icon: 'network', title: tr('Tu app', 'Your app'), about: tr('¿De quién es este token?', 'Whose token is this?') },
            }]
          : []),
        ...(id('reputation').length
          ? [{
              icon: 'reputation',
              title: tr('Fama de la IP', "The IP's reputation"),
              about: fame?.online === false
                ? tr('El servicio no responde: por ahora todas pasan.', 'The service is not answering: for now, everyone gets in.')
                : tr('Solo pregunta por una IP que no conoce, y espera hasta 300 ms. Sin respuesta, pasa.', 'It only asks about an IP it does not know, and waits up to 300 ms. With no answer, it gets in.'),
              asks: { icon: 'country', title: tr('Sale a internet', 'Goes out to the internet'), about: tr('La nube de Garita: listas públicas y reportes de otros servidores', "Garita's cloud: public lists and reports from other servers") },
            }]
          : []),
        {
          icon: 'trusted',
          title: tr('¿Es de confianza?', 'Is it trusted?'),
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
          title: tr('IP y cuentas bloqueadas', 'Blocked IPs and accounts'),
          about: tr('Quien ya cayó, o a quien bloqueaste a mano, no pasa de aquí. Tampoco a una ruta cerrada para esa persona.', 'Whoever already fell, or you blocked by hand, stops here. So does anyone on a route closed to them.'),
          mode: real('deny'),
          code: '403',
        },
        ...ruled(kind('origin'), { icon: 'vpn', title: tr('Tor y VPN', 'Tor and VPN'), about: tr('Busca la IP en listas que se descargan cada 6 horas: no sale a internet en cada solicitud.', 'Looks the IP up in lists downloaded every 6 hours: it does not go online for each request.'), code: '403' }),
        ...ruled(value.countries.length ? id('country') : [], { alone: true, icon: 'country', title: tr('País', 'Country'), about: value.countries_only ? tr(`Solo entran: ${places}.`, `Only allowed: ${places}.`) : tr(`No entran: ${places}.`, `Blocked: ${places}.`), code: '403' }),
        ...ruled(value.networks.length ? id('network') : [], { alone: true, icon: 'network', title: tr('Proveedor de internet', 'Internet provider'), about: tr(`${plural(value.networks.length, 'elegido', 'elegidos')} por proveedor, ASN o VPN.`, `${number(value.networks.length)} chosen by provider, ASN or VPN.`), code: '403' }),
        ...ruled(id('reputation'), {
          alone: true,
          icon: 'reputation',
          title: tr('Puntaje de la IP', "The IP's score"),
          about: fame ? tr(`De 0 a 100. Actúa desde ${fame.deny.value}${id('reputation')[0]?.mode === 'block' ? ` y bloquea desde ${fame.block.value}` : ''}.`, `From 0 to 100. Acts from ${fame.deny.value}${id('reputation')[0]?.mode === 'block' ? ` and blocks from ${fame.block.value}` : ''}.`) : '',
          code: '403',
        }),
        ...ruled(kind('bot'), { icon: 'bot', title: 'Bots', about: tr('Mira el navegador y sus encabezados, y si Google o Bing son los de verdad.', 'Looks at the browser and its headers, and whether Google or Bing are the real ones.'), code: '403' }),
      ],
    },
    {
      title: tr('¿Se comporta bien?', 'Is it behaving?'),
      nodes: [
        ...ruled(kind('flood'), { alone: true, icon: 'flood', title: tr('Cuántas lleva este minuto', 'How many this minute'), about: tr(`Hasta ${number(p.flood_per_minute)} por IP, y el límite de cada ruta que tenga uno.`, `Up to ${number(p.flood_per_minute)} per IP, plus the limit of any route that has one.`), code: '429' }),
        ...ruled(pick((r) => r.kind === 'identity' && r.id !== 'account-race'), { icon: 'identity', title: tr('La cuenta', 'The account'), about: tr('Lo que pide tu app para ella, y si se usa desde demasiados lugares.', 'What your app asks for it, and whether it is used from too many places.'), code: '403' }),
        ...ruled(id('behavior'), { alone: true, icon: 'behavior', title: tr('Red neuronal', 'Neural network'), about: tr('Compara lo que lleva en esta hora con lo normal de tu app. Corre en tu servidor.', "Compares what it has done this hour with what is normal for your app. It runs on your server."), code: '429' }),
      ],
    },
    {
      title: tr('¿Qué está pidiendo?', 'What is it asking for?'),
      nodes: [
        ...mine(false),
        ...(patterns.length ? [{
          icon: 'url',
          title: tr('Ataques en la dirección', 'Attacks in the URL'),
          about: tr('En este orden: rutas trampa, navegador, ruta, consulta y encabezados. Toca un tipo para ver sus reglas.', 'In this order: trap routes, browser, path, query and headers. Tap a type to see its rules.'),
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
        ...ruled(id('size'), { alone: true, icon: 'size', title: tr('Tamaño', 'Size'), about: p.max_mb ? tr(`Hasta ${number(p.max_mb)} MB, o lo que diga la ruta.`, `Up to ${number(p.max_mb)} MB, or what the route says.`) : tr('Lo que pesa lo que envía.', 'How big what it sends is.'), code: '413' }),
        ...(p.body !== 'off' && inBody.length ? [{ icon: 'body', title: tr('Ataques en los datos', 'Attacks in the data'), about: tr('Formularios, JSON y texto, hasta 1 MB. Solo si trae algo.', 'Forms, JSON and text, up to 1 MB. Only when it brings something.'), chips: byKind(inBody, top), code: '403' }] : []),
        ...ruled(files, { icon: 'file', title: tr('Archivos', 'Files'), about: tr('Mira el nombre y el comienzo de cada uno mientras sube.', 'Looks at the name and the start of each one while it uploads.'), code: '403' }),
        ...mine(true),
        ...ruled(value.single.length ? id('account-race') : [], { alone: true, icon: 'identity', title: tr('Una a la vez', 'One at a time'), about: tr(`En ${plural(value.single.length, 'ruta', 'rutas')}: espera a que termine la anterior del mismo usuario.`, `On ${plural(value.single.length, 'route', 'routes')}: waits for the same user's previous one to finish.`), code: '429' }),
      ],
    })
  }
  return stages.filter((s) => s.nodes.length)
}

const Card = ({ icon, title, about, children, tone = '' }: { icon: string; title: string; about?: string; children?: ReactNode; tone?: string }) => (
  <div className={`relative rounded-[16px] bg-[color-mix(in_srgb,var(--panel)_94%,var(--fill))] p-3.5 shadow-[0_0_0_.5px_var(--edge)] ${tone}`}>
    <div className="flex gap-3">
      <span className="grid h-9 w-9 shrink-0 place-items-center rounded-[11px] bg-accent/[.14]"><KindIcon kind={icon} className="h-[19px] w-[19px] text-accent" /></span>
      <div className="min-w-0 flex-1">
        <p className="text-[14.5px] font-semibold leading-5 tracking-[-0.01em]">{title}</p>
        {about && <p className="pt-0.5 text-[12.5px] leading-[18px] text-ink-3">{about}</p>}
      </div>
    </div>
    {children}
  </div>
)

function Chips({ list }: { list: Chip[] }) {
  const [open, setOpen] = useState<string | null>(null)
  const shown = list.find((c) => c.name === open)?.inside
  const look = 'inline-flex min-h-7 items-center gap-1.5 rounded-[9px] px-2.5 py-1 text-left text-[12px] leading-4'
  const dot = (mode: Mode) => <i aria-hidden className={`h-1.5 w-1.5 shrink-0 rounded-full ${MODE_TONES[mode]}`} />
  return (
    <>
      <div className="flex flex-wrap gap-1.5 pt-3">
        {list.map((c) =>
          c.inside ? (
            <button key={c.name} type="button" aria-expanded={open === c.name} onClick={() => setOpen(open === c.name ? null : c.name)} className={`${look} transition-colors ${open === c.name ? 'bg-accent/[.16] text-accent' : 'bg-fill/[.07] hover:bg-fill/[.12]'}`}>
              {dot(c.mode)}
              {c.name}
              <span className="text-ink-3">{number(c.inside.length)}</span>
            </button>
          ) : (
            <span key={c.name} title={DOES[c.mode]} className={`${look} bg-fill/[.07]`}>{dot(c.mode)}{c.name}</span>
          ),
        )}
      </div>
      {shown && (
        <ul className="mt-2.5 space-y-1.5 border-t border-fill/[.09] pt-2.5">
          {shown.map((r) => (
            <li key={r.name} className="flex items-baseline gap-2 text-[12.5px] leading-[18px] text-ink-2">
              <span className="inline-flex -translate-y-0.5">{dot(r.mode)}</span>
              <span className="min-w-0 break-words">{r.name}</span>
            </li>
          ))}
        </ul>
      )}
    </>
  )
}

/** La línea hacia el lado, con un punto que va; si pregunta por fuera, va y vuelve. */
const Wire = ({ both, tone }: { both?: boolean; tone: string }) => (
  <span aria-hidden className={`relative mt-[31px] block h-0 border-t border-dashed max-sm:hidden ${tone}`}>
    <i className={`absolute -top-[3.5px] h-1.5 w-1.5 rounded-full bg-current ${both ? 'animate-ask' : 'animate-leave'}`} />
  </span>
)

const OUT: Record<Mode, string> = { block: 'text-bad', deny: 'text-warn', monitor: 'text-ink-3', off: 'text-ink-3' }

function Step({ node: n }: { node: Node }) {
  const mode = n.mode ?? strongest((n.chips ?? []).map((c) => c.mode))
  const side = n.asks ? (
    <Card icon={n.asks.icon} title={n.asks.title} about={n.asks.about} tone="!bg-accent/[.08] max-sm:mt-2" />
  ) : n.skips ? (
    <p className="text-[12.5px] font-medium leading-[18px] text-good max-sm:pt-2 sm:pt-[22px]">{n.skips}</p>
  ) : mode === 'off' ? null : (
    <p className={`text-[12.5px] leading-[18px] max-sm:pt-2 sm:pt-[22px] ${OUT[mode]}`}>
      <b className="font-semibold">{DOES[mode]}</b>
      {stops(mode) ? n.code && <span className="opacity-80"> · {n.code}</span> : <span>{tr(' y sigue', ' and goes on')}</span>}
    </p>
  )
  return (
    <li className="relative sm:grid sm:grid-cols-[minmax(0,1fr)_48px_190px] sm:gap-x-2">
      <Card icon={n.icon} title={n.title} about={n.about}>
        {n.chips && !n.alone && <Chips list={n.chips} />}
        {/* en el celular no cabe al lado */}
        <div className="sm:hidden">{side}</div>
      </Card>
      {side && <Wire both={!!n.asks} tone={n.asks ? 'border-accent/50 text-accent' : n.skips ? 'border-good/50 text-good' : `border-current/40 ${OUT[mode]}`} />}
      <div className="max-sm:hidden">{side}</div>
    </li>
  )
}

/** Por dónde pasa una solicitud, en orden, con las reglas que están prendidas. */
export function HowItWorks({ project: p, rules, onClose }: { project: Project; rules: Rules; onClose: () => void }) {
  const stages = p.mode === 'off' ? [] : stagesOf(p, rules)
  const late = p.mode === 'off' || !p.proxied ? [] : rules.rules.filter((r) => r.mode !== 'off' && (r.kind === 'scan' || r.kind === 'errors'))
  const seen = (r: Rule): Mode => (stops(p.mode) ? r.mode : 'monitor')
  return (
    <Sheet
      wide
      title={
        <>
          <h2 className="text-[20px] font-bold tracking-[-0.02em]">{tr('Cómo funciona', 'How it works')}</h2>
          <p className="pt-1 text-[13px] leading-5 text-ink-3">{tr('El camino de cada solicitud, en orden, con las reglas que tienes activas', 'The path of every request, in order, with the rules you have on')}</p>
        </>
      }
      onClose={onClose}
    >
      <div className="flex flex-wrap gap-x-4 gap-y-1 pb-5 text-[12.5px] text-ink-3">
        {(['block', 'deny', 'monitor'] as const).map((m) => (
          <span key={m} className="inline-flex items-center gap-1.5">
            <i aria-hidden className={`h-1.5 w-1.5 rounded-full ${MODE_TONES[m]}`} />
            {m === 'block' ? tr('Rechaza y bloquea la IP', 'Rejects and blocks the IP') : m === 'deny' ? tr('Rechaza solo esa', 'Rejects only that one') : tr('Registra y la deja seguir', 'Logs it and lets it through')}
          </span>
        ))}
      </div>
      <div className="relative">
        {/* las tarjetas tapan la línea: el punto parece entrar en cada una */}
        <span aria-hidden className="absolute bottom-6 left-8 top-6 w-px bg-accent/40">
          {[0, 1, 2].map((i) => (
            <i key={i} className="absolute -left-[3px] h-[7px] w-[7px] animate-flow rounded-full bg-accent shadow-[0_0_10px_2px_var(--accent)]" style={{ animationDelay: `${i * -5}s` }} />
          ))}
        </span>
        <div className="relative sm:mr-[254px]"><Card icon="computer" title={tr('Llega una solicitud', 'A request arrives')} about={p.hosts.slice(0, 2).join(' · ')} /></div>
        {p.mode === 'off' && (
          <p className="relative my-7 ml-14 text-[13px] leading-5 text-warn">{tr('La protección está apagada: pasa directo, sin revisar.', 'Protection is off: it goes straight through, unchecked.')}</p>
        )}
        {stages.map((s, i) => (
          <section key={s.title}>
            <h3 className="py-5 pl-14 text-[13px] font-semibold text-ink-2"><span className="pr-1.5 text-accent">{i + 1}</span>{s.title}</h3>
            <ol className="space-y-5">{s.nodes.map((n) => <Step key={n.title} node={n} />)}</ol>
          </section>
        ))}
        <div className="relative mt-9 sm:mr-[254px]">
          <Card icon="network" title={p.proxied ? tr('Tu app responde', 'Your app answers') : tr('Se entrega tu sitio', 'Your site is served')} about={tr('Aquí solo llega lo que pasó por todo lo anterior.', 'Only what made it through everything above gets here.')} tone="!shadow-[0_0_0_1px_var(--good)]" />
        </div>
        {late.length > 0 && (
          <div className="relative mt-9">
            <Step node={{ icon: 'errors', title: tr('Mira la respuesta', 'It looks at the answer'), about: tr('Cuenta los errores y las rutas que no existen. Esta ya salió: el bloqueo es para las que siguen.', 'Counts errors and routes that do not exist. This one is already out: the block is for the next ones.'), chips: late.map((r) => ({ name: r.about, mode: seen(r) })) }} />
          </div>
        )}
        <div className="relative mt-9 sm:mr-[254px]"><Card icon="body" title={tr('Queda registrada', 'It is recorded')} about={tr('En Stream y Tráfico; si algo la señaló, también en Ataques.', 'In Stream and Traffic; if something flagged it, in Attacks too.')} /></div>
      </div>
    </Sheet>
  )
}
