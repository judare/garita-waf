import { useEffect, useRef, useState, type MouseEvent, type ReactNode } from 'react'
import { canEdit, type Find, type Project, type Rules as RuleData, type Search } from '../api'
import { ago, country, fullDate, kindName, number, plural } from '../format'
import { act, AgentProps, barDate, Beside, CARD, Field, Flag, FromProps, Heading, copy, Hint, Ip, Locked, type MenuItem, menuPoint, Metrics, type Metric, Mono, PageTitle, PointMenu, Prop, Segmented, Sheet, Status, Switch, TextButton, Title, useLoad } from '../kit'
import { aiName, conditionsFrom, DECOYS, goalName, GOALS, goalsOf, lasted, type Asked, type Decoy, type Visit, type Visits } from '../honeypot'
import { askProvider, Decide, DecideProvider, useIp } from '../decide'
import { KindIcon } from '../KindIcon'
import { tr } from '../lang'
import { lensed } from '../landing/glass'
import night from '../landing/sky-night.webp'
import { HoneypotComb } from './HoneypotComb'
import { HoneypotReplay, type Full } from './HoneypotReplay'
import { HoneypotSheet } from './HoneypotSheet'
import { CHIP, Commands, Step } from './HoneypotStep'
import { RuleEditor, type Start } from './RuleEditor'

const DAY = 86_400_000

/** Lo que hacen los que ya están bloqueados cuando creen que siguen adentro. */
export function Honeypot({ project: p, first, onFirst, find, onStream, reload: reloadProject }: { project: Project; onStream: (f: Find) => void; /** La visita que se abre al llegar */ first: string | null; onFirst: () => void; find: (s: Partial<Search>) => void; reload: () => Promise<void> }) {
  const app = p.id
  const [q, setQ] = useState('')
  const [word, setWord] = useState('')
  const [goal, setGoal] = useState('')
  const [quiet, setQuiet] = useState(false)
  const [open, setOpen] = useState<string | null>(first)
  const [setting, setSetting] = useState(false)
  const [menu, setMenu] = useState<{ x: number; y: number; v: Visit } | null>(null)
  useEffect(onFirst, [])
  useEffect(() => {
    const id = setTimeout(() => setWord(q.trim()), 300)
    return () => clearTimeout(id)
  }, [q])
  const { value: d, error, reload } = useLoad<Visits>('honeypot', { app, q: word, goal, quiet, fit: true }, open === null)
  // al buscar o filtrar, lo de arriba se queda quieto mientras llega
  const last = useRef(d)
  if (d) last.current = d
  const now = last.current
  // el panal habla de todos, no de lo filtrado
  const all = useRef<Visit[]>([])
  if (d && !word && !goal && !quiet) all.current = d.visits
  const setMode = async (mode: string) => {
    await act('set-rule', { app, id: 'honeypot', mode }, tr('Guardado', 'Saved'))
    await Promise.all([reload(), reloadProject()])
  }
  const title = <PageTitle right={<TextButton tone="accent" onClick={() => setSetting(true)}>{tr('Rutas y ajustes', 'Routes and settings')}</TextButton>}>Honeypot</PageTitle>
  if (!now)
    return (
      <>
        {title}
        <Status loading={!error} error={error} empty={null} />
      </>
    )
  const { total } = now
  const pick = (id: string) => (setQuiet(false), setGoal(goal === id ? '' : id))
  const list = d?.visits ?? []
  return (
    <>
      {title}
      <Notices list={list} total={total} onOpen={setOpen} />
      {now.decoys && (
        <div className="mb-12 mt-8">
          <HoneypotComb total={total} decoys={now.decoys} visits={all.current} onOpen={setOpen} />
        </div>
      )}
      <div className="mt-6 grid gap-5 lg:grid-cols-[minmax(0,1fr)_320px]">
        <Metrics label={periodOf(now)} list={metricsOf(now)} />
        <Goals goals={now.goals} on={goal} onPick={pick} onSettings={() => setSetting(true)} routes={now.routes?.length ?? 0} active={now.on} />
      </div>

      {now.decoys && <Decoys app={app} list={now.decoys} onChange={() => void reload()} />}

      <section className="mt-12">
        <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-3">
          <span className="flex items-center gap-1">
            <Title>{tr('Quién ha caído', 'Who fell for it')}</Title>
            <Hint label={tr('Quién ha caído', 'Who fell for it')}>{tr('Quien no ha atacado estaba bloqueado o tiene mala reputación, pero pide cosas normales: ve que el sitio no responde. Si lo reconoces, márcalo de confianza.', 'Those who have not attacked were blocked or have a bad reputation, but ask for ordinary things: they see that the site is not responding. If you recognize one, trust it.')}</Hint>
          </span>
          <Segmented
            small
            label={tr('Cuáles', 'Which')}
            options={[['bad', tr(`Atacaron ${number(total.visits)}`, `Attacked ${number(total.visits)}`)], ['quiet', tr(`No han atacado ${number(total.quiet)}`, `Have not attacked ${number(total.quiet)}`)]]}
            value={quiet ? 'quiet' : 'bad'}
            onChange={(v) => (setGoal(''), setQuiet(v === 'quiet'))}
          />
        </div>
        <label className="mt-3 flex items-center gap-2">
          <svg viewBox="0 0 16 16" aria-hidden className="h-4 w-4 shrink-0 fill-none stroke-ink-4 stroke-[1.6]">
            <circle cx="7" cy="7" r="4.5" />
            <path d="m10.5 10.5 3 3" strokeLinecap="round" />
          </svg>
          <Field type="search" className="flex-1" placeholder={tr('Buscar IP, navegador, usuario probado, comando o archivo', 'Search IP, browser, username tried, command or file')} value={q} onChange={(e) => setQ(e.target.value)} />
          {goal && <TextButton onClick={() => setGoal('')}>{goalName(goal)} ×</TextButton>}
        </label>
        <div className="mt-3">
          {list.map((v) => <Visitor key={v.id} v={v} onOpen={() => setOpen(v.id)} onMenu={(e) => setMenu({ ...menuPoint(e as never), v })} />)}
        </div>
        {!list.length && <Status loading={!d} error={error} empty={word || goal ? tr('Nada coincide', 'No matches') : quiet ? tr('Ninguna', 'None') : tr('Nadie ha atacado todavía', 'No one has attacked yet')} />}
        {d?.more && <p className="pt-4 text-[13px] text-ink-3">{tr('Son las 200 más recientes: busca para ver otras.', 'These are the latest 200: search to see others.')}</p>}
      </section>
      {menu && <VisitMenu {...menu} find={find} onStream={onStream} onOpen={() => setOpen(menu.v.id)} onClose={() => setMenu(null)} />}
      {open && <VisitSheet key={open} app={app} host={p.hosts[0] ?? p.name} id={open} find={find} onClose={() => setOpen(null)} />}
      {setting && <HoneypotSheet app={app} proxied={p.proxied} mode={now.on ? 'block' : 'off'} routes={now.routes ?? []} who={now.who ?? []} onMode={(m) => void setMode(m)} onChange={() => void reload()} onClose={() => setSetting(false)} />}
    </>
  )
}

const hoursOf = ({ step = DAY, days }: Visits) => Math.round((step * days.length) / 3_600_000)
const periodOf = (v: Visits) => (hoursOf(v) === 24 ? tr('Últimas 24 horas', 'Last 24 hours') : tr(`Últimos ${hoursOf(v) / 24} días`, `Last ${hoursOf(v) / 24} days`))

function metricsOf(v: Visits): Metric[] {
  const { days, from, step = DAY } = v
  const { new: fresh, used } = v.shown ?? v.total
  const when = barDate(from, step)
  // lo de la gráfica, ni más ni menos
  const sum = (at: 0 | 1 | 2 | 3) => days.reduce((all, day) => all + day[at], 0)
  const bars = (at: 0 | 1 | 2 | 3, text: (n: number) => string = number) => days.map((day) => ({ value: day[at], text: text(day[at]) }))
  return [
    { id: 'visits', label: tr('Atacantes', 'Attackers'), value: number(sum(0)), detail: fresh ? plural(fresh, tr('ataque nuevo', 'new attack'), tr('ataques nuevos', 'new attacks')) : periodOf(v).toLowerCase(), bars: bars(0), when, color: 'bg-bad' },
    { id: 'requests', label: tr('Solicitudes', 'Requests'), value: number(sum(1)), detail: tr('no llegaron a tu app', 'never reached your app'), bars: bars(1), when, color: 'bg-bar' },
    { id: 'wasted', label: tr('Tiempo perdido', 'Time wasted'), value: lasted(sum(2)), detail: tr('de los atacantes', 'by attackers'), bars: bars(2, lasted), when, color: 'bg-warn' },
    { id: 'keys', label: tr('Llaves señuelo', 'Decoy keys'), value: number(sum(3)), detail: used ? plural(used, tr('usada después', 'used later'), tr('usadas después', 'used later')) : tr('ninguna usada', 'none used'), bars: bars(3), when, color: 'bg-accent' },
  ]
}

/** Lo que vale la pena mirar ya; si no hay nada no ocupa espacio. */
function Notices({ list, total, onOpen }: { list: Visit[]; total: Visits['total']; onOpen: (id: string) => void }) {
  const used = total.used ? list.find((v) => v.used.length) : undefined
  const fresh = total.new ? list.find((v) => v.new) : undefined
  const rows: [Visit, string, string][] = []
  const ai = total.ai ? list.find((v) => v.ai?.right) : undefined
  if (used) rows.push([used, 'bad', tr(`Usaron una llave señuelo que se llevó ${used.ip || 'una IP oculta'}`, `A decoy key taken by ${used.ip || 'a hidden IP'} was used`)])
  if (fresh) rows.push([fresh, 'accent', tr(`${fresh.ip || 'Una IP oculta'} intentó algo que ninguna regla conocía`, `${fresh.ip || 'A hidden IP'} tried something no rule knew`)])
  if (ai) rows.push([ai, 'warn', tr(`${ai.ip || 'Una IP oculta'} parece una IA atacando sola`, `${ai.ip || 'A hidden IP'} looks like an AI attacking on its own`)])
  if (!rows.length) return null
  return (
    <ul className="mt-5 space-y-1.5">
      {rows.map(([v, tone, text]) => (
        <li key={tone}>
          <button type="button" onClick={() => onOpen(v.id)} className={`flex min-h-10 w-full items-center gap-2.5 rounded-[12px] px-4 py-2 text-left text-[13.5px] transition-opacity hover:opacity-80 ${tone === 'bad' ? 'soft bg-bad/10' : tone === 'warn' ? 'soft bg-warn/10' : 'soft bg-accent/10'}`}>
            <i aria-hidden className={`h-1.5 w-1.5 shrink-0 rounded-full ${tone === 'bad' ? 'bg-bad' : tone === 'warn' ? 'bg-warn' : 'bg-accent'}`} />
            <span className="min-w-0 flex-1">{text}</span>
            <span className="text-ink-3">{tr('Ver', 'See')} ›</span>
          </button>
        </li>
      ))}
    </ul>
  )
}

/** Qué buscan, de lo más a lo menos; al tocar uno, la lista queda en esos. */
function Goals(p: { goals: Record<string, number>; on: string; onPick: (id: string) => void; onSettings: () => void; routes: number; active: boolean }) {
  const rows = Object.keys(GOALS).filter((g) => p.goals[g]).sort((a, b) => p.goals[b]! - p.goals[a]!)
  const max = Math.max(1, ...rows.map((g) => p.goals[g]!))
  return (
    <section aria-label={tr('Qué buscan', 'What they are after')} className={`${CARD} flex min-w-0 flex-col`}>
      <div className="px-5 pb-3 pt-4">
        <span className="flex items-center gap-2 text-[17px] font-semibold leading-6 tracking-[-0.01em]">
          {tr('Qué buscan', 'What they are after')}
        </span>
      </div>
      <ul className="space-y-1 px-3 pb-3">
        {rows.map((g) => (
          <li key={g}>
            <button type="button" aria-pressed={p.on === g} onClick={() => p.onPick(g)} className={`relative flex h-9 w-full items-center gap-3 overflow-hidden rounded-[8px] px-2.5 text-left text-[13.5px] transition-colors hover:bg-fill/[.03] ${p.on === g ? 'font-semibold text-accent' : ''}`}>
              <span aria-hidden className={`absolute inset-y-0 left-0 rounded-[8px] ${p.on === g ? 'soft bg-accent/15' : 'bg-fill/[.07]'}`} style={{ width: `${(p.goals[g]! / max) * 100}%` }} />
              <span className="relative min-w-0 flex-1 truncate">{goalName(g)}</span>
              <span className="relative text-[13px] tabular-nums text-ink-3">{number(p.goals[g]!)}</span>
            </button>
          </li>
        ))}
        {!rows.length && <li className="px-2.5 py-1 text-[13.5px] leading-5 text-ink-4">{tr('Nada todavía', 'Nothing yet')}</li>}
      </ul>
      <button type="button" onClick={p.onSettings} className="mt-auto flex items-center gap-2 border-t border-fill/[.09] px-5 py-3 text-left text-[13px] transition-colors hover:bg-fill/[.03]">
        <i aria-hidden className={`h-1.5 w-1.5 rounded-full ${p.active ? 'bg-good' : 'bg-fill/25'}`} />
        <span className="flex-1 text-ink-3">{p.active ? tr('Prendido', 'On') : tr('Apagado', 'Off')}</span>
        <span className="font-medium text-accent">{p.routes ? plural(p.routes, tr('ruta tuya', 'route of yours'), tr('rutas tuyas', 'routes of yours')) : tr('Quién entra', 'Who goes in')}</span>
      </button>
    </section>
  )
}

/** Los señuelos que hay, cuántos cayeron en cada uno, y si están prendidos. */
function Decoys({ app, list, onChange }: { app: string; list: Decoy[]; onChange: () => void }) {
  const [all, setAll] = useState(false)
  const FEW = 6
  const rows = [...list].sort((a, b) => b.count - a.count)
  const off = list.filter((d) => !d.on).length
  const title = tr('Señuelos', 'Decoys')
  const set = async (d: Decoy) => {
    const name = DECOYS[d.id]?.[0] ?? d.id
    if (await act('set-decoy', { app, id: d.id, on: !d.on }, d.on ? tr(`${name}: apagado`, `${name}: off`) : tr(`${name}: prendido`, `${name}: on`))) onChange()
  }
  return (
    <section aria-label={title} className="mt-12">
      <div className="flex min-h-8 items-center gap-1">
        <Title>{title}</Title>
        <Hint label={title}>{tr('Lo que se le muestra a quien ataca. Al apagar uno, quien lo busque recibe el 403 de siempre. Ninguno contesta en una ruta que tu app use.', 'What attackers are shown. With one off, whoever looks for it gets the usual 403. None answers on a route your app uses.')}</Hint>
        {off > 0 && <span className="pl-1 text-[13px] text-ink-3">{plural(off, tr('apagado', 'off'), tr('apagados', 'off'))}</span>}
        <span className="flex-1" />
        {rows.length > FEW && <TextButton tone="accent" onClick={() => setAll(!all)}>{all ? tr('Ver menos', 'See fewer') : tr(`Ver los ${rows.length}`, `See all ${rows.length}`)}</TextButton>}
      </div>
      <Locked>
        <ul className="mt-3 grid gap-x-8 sm:grid-cols-2 lg:grid-cols-3">
          {(all ? rows : rows.slice(0, FEW)).map((d) => {
            const [name, about] = DECOYS[d.id] ?? [d.id, '']
            return (
              <li key={d.id} className="border-b border-fill/[.07]">
                <Switch on={d.on} onChange={() => void set(d)} className="flex min-h-[58px] w-full items-center gap-3 py-2 text-left">
                  <span className={`flex items-center gap-3 transition-opacity ${d.on ? '' : 'opacity-50'}`}>
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-[14px] leading-5">{name}</span>
                      <span className="block truncate text-[12.5px] leading-5 text-ink-3" title={about}>{about}</span>
                    </span>
                    <span title={tr('Visitas que cayeron', 'Visits that fell for it')} className={`text-[13px] tabular-nums ${d.count ? 'text-ink-2' : 'text-ink-4'}`}>{number(d.count)}</span>
                  </span>
                </Switch>
              </li>
            )
          })}
        </ul>
      </Locked>
    </section>
  )
}

/** Clic derecho en una visita. */
function VisitMenu({ x, y, v, find, onStream, onOpen, onClose }: { x: number; y: number; v: Visit; find: (s: Partial<Search>) => void; onStream: (f: Find) => void; onOpen: () => void; onClose: () => void }) {
  const { blocked, trusted, block, trust } = useIp(v.ip, { note: 'Honeypot' })
  const items: MenuItem[] = [{ label: tr('Ver qué hizo', 'See what it did'), onPick: onOpen }]
  if (v.ip) {
    items.push(
      { label: tr('Ver sus ataques', 'See its attacks'), onPick: () => find({ q: v.ip }) },
      { label: tr('Ver sus solicitudes', 'See its requests'), onPick: () => onStream({ ip: v.ip }) },
      'line',
      { label: tr('Copiar IP', 'Copy IP'), onPick: () => copy(v.ip) },
    )
    if (v.commands.length) items.push({ label: tr('Copiar sus comandos', 'Copy its commands'), onPick: () => copy(v.commands.join('\n')) })
    if (canEdit()) {
      items.push('line', { label: trusted ? tr('Quitar la confianza', 'Stop trusting it') : tr('Es de confianza', 'Trust it'), onPick: () => void trust() })
      if (v.isp) items.push({ label: tr('Bloquear proveedor', 'Block provider'), onPick: () => askProvider(v.ip) })
      items.push({ label: blocked ? tr('Dejar entrar', 'Allow') : tr('Bloquear 7 días', 'Block for 7 days'), tone: blocked ? undefined : 'bad', onPick: () => void block() })
    }
  }
  return <PointMenu at={{ x, y }} label={v.ip || 'Honeypot'} items={items} onClose={onClose} />
}

/** Una visita en dos líneas: quién, y qué hizo. */
function Visitor({ v, onOpen, onMenu }: { v: Visit; onOpen: () => void; onMenu: (e: MouseEvent<HTMLElement>) => void }) {
  const goals = goalsOf(v).map(goalName)
  const chip = (tone: string, text: ReactNode) => <span className={`${CHIP} ${tone}`}>{text}</span>
  return (
    <div onContextMenu={onMenu} className="-mx-3 flex items-center rounded-[10px] pr-3 transition-colors hover:bg-fill/[.04]">
    <button type="button" onClick={onOpen} className="flex min-h-[60px] min-w-0 flex-1 items-center gap-4 rounded-[10px] py-2 pl-3 pr-2 text-left">
      <KindIcon kind={v.why} className="-mr-1 h-[19px] w-[19px] shrink-0 text-ink-3" />
      <span className="min-w-0 flex-1">
        <span className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[14px] leading-5">
          {v.ip ? <Ip ip={v.ip} nets={v.nets} agent={v.agent} /> : <span className="text-ink-3">{tr('IP oculta', 'Hidden IP')}</span>}
          {v.used.length > 0 && chip('soft bg-bad/15 text-bad', tr('Usaron su llave', 'Its key was used'))}
          {v.ai?.right && chip('soft bg-warn/15 text-warn', aiName(v))}
          {v.new > 0 && chip('soft bg-accent/15 text-accent', tr('Algo nuevo', 'Something new'))}
        </span>
        <span className="block truncate text-[13px] leading-5 text-ink-3" title={goals.join(', ')}>
          {v.hostile && <span className="text-ink-2">{goals.length ? goals.join(', ') : tr('Solo miraba', 'Just looking')} · </span>}
          {tr('cayó por ', 'caught by ')}{kindName(v.why).toLowerCase()}
        </span>
      </span>
      {v.place && (
        <span className="hidden shrink-0 items-center gap-2 text-[13px] text-ink-3 sm:flex">
          <Flag cc={v.place.cc} className="h-[12px] w-[16px] rounded-[2.5px]" />
          {country(v.place.cc)}
        </span>
      )}
      <span title={fullDate(v.last)} className="w-[104px] shrink-0 text-right text-[12.5px] leading-5 text-ink-3">
        <span className="block text-ink-2">{plural(v.count, tr('solicitud', 'request'), tr('solicitudes', 'requests'))}</span>
        {ago(v.last)}
      </span>
    </button>
    <Decide ip={v.ip} note="Honeypot" />
    </div>
  )
}

/** Lo que hizo, en una frase. */
function told(v: Visit) {
  const goals = goalsOf(v).map(goalName).map((g) => g[0]!.toLowerCase() + g.slice(1))
  const what = goals.length ? tr(`Buscaba ${goals.join(', ')}.`, `It was after ${goals.join(', ')}.`) : tr('No pidió nada en particular.', 'It asked for nothing in particular.')
  const time = tr(`Hizo ${plural(v.count, 'solicitud', 'solicitudes')} en ${lasted(v.last - v.start)}, y esperó ${lasted(v.wasted)} por respuestas falsas.`, `It made ${plural(v.count, 'request', 'requests')} in ${lasted(v.last - v.start)}, and waited ${lasted(v.wasted)} for fake answers.`)
  return `${what} ${time}`
}

/** La reconstrucción de una visita, sola en la pantalla. */
function Replay({ v, host, onClose }: { v: Full; host: string; onClose: () => void }) {
  const box = useRef<HTMLDialogElement>(null)
  useEffect(() => box.current!.showModal(), [])
  return (
    <dialog
      ref={box}
      aria-label={tr('Reconstrucción', 'Replay')}
      onClose={(e) => (e.stopPropagation(), e.target === e.currentTarget && onClose())}
      onClick={(e) => (e.stopPropagation(), e.target === e.currentTarget && e.currentTarget.close())}
      className="night m-auto w-[min(1120px,calc(100vw-24px))] max-w-none overflow-visible bg-transparent p-0 text-ink outline-none backdrop:bg-black/70 backdrop:backdrop-blur-xl"
    >
      <HoneypotReplay visits={[v]} host={host} onClose={() => box.current?.close()} />
    </dialog>
  )
}

function VisitSheet({ app, host, id, find, onClose }: { app: string; host: string; id: string; find: (s: Partial<Search>) => void; onClose: () => void }) {
  const { value: v, error } = useLoad<Visit & { requests: Asked[] }>('honeypot-visit', { app, id }, false)
  const [making, setMaking] = useState<Start | null>(null)
  const [replaying, setReplaying] = useState(false)
  const title = useRef<HTMLHeadingElement>(null)
  const list = (label: string, items: string[]) =>
    items.length > 0 && (
      <Prop label={label}>
        {items.map((t) => <span key={t} className="block break-all"><Mono>{t}</Mono></span>)}
      </Prop>
    )
  return (
    <Sheet
      wide
      onClose={onClose}
      title={
        <>
          <h2 ref={title} className="text-[20px] font-bold tracking-[-0.02em]">{v ? v.ip || tr('IP oculta', 'Hidden IP') : 'Honeypot'}</h2>
          {v && <p className="pt-1 text-[13.5px] leading-5 text-ink-2">{told(v)}</p>}
        </>
      }
    >
      {!v ? (
        <Status loading={!error} error={error} empty={null} />
      ) : (
        <>
          {v.used.length > 0 && (
            <div className="mb-4 rounded-[12px] soft bg-bad/[.1] px-4 py-3 text-[13.5px] leading-5">
              <b className="font-semibold">{tr('Usaron una llave señuelo de las que se llevó', 'A decoy key it took was used')}</b>
              {v.used.map((u) => (
                <span key={u.at} className="flex items-center gap-1 py-0.5 text-ink-2">
                  <span className="min-w-0 flex-1">{fullDate(u.at)}{u.ip && <> · {tr('desde', 'from')} <Mono>{u.ip}</Mono></>}{u.app !== app && ` · ${u.app}`}</span>
                  <Decide ip={u.ip} note={tr('Usó una llave señuelo', 'Used a decoy key')} />
                </span>
              ))}
            </div>
          )}
          {v.requests.length > 0 && (
            <button type="button" onClick={() => setReplaying(true)} className="group mb-4 flex h-[72px] w-full items-center gap-3.5 rounded-[18px] bg-cover bg-center px-4 text-left text-white" style={{ backgroundImage: `url(${night})` }}>
              <span ref={lensed} className="glass relative grid h-10 w-10 shrink-0 place-items-center rounded-full transition-transform group-hover:scale-105">
                <svg viewBox="0 0 24 24" aria-hidden className="ml-0.5 h-[18px] w-[18px] fill-current"><path d="M7 4.500v15l12.500-7.500z" /></svg>
              </span>
              <span className="min-w-0">
                <span className="block text-[15px] font-semibold leading-5">{tr('Reproducir reconstrucción', 'Play the replay')}</span>
                <span className="block truncate text-[13px] leading-5 text-white/75">{tr('Lo que hizo, paso a paso, como lo vio', 'What it did, step by step, as it saw it')}</span>
              </span>
            </button>
          )}
          {replaying && <Replay v={v} host={host} onClose={() => setReplaying(false)} />}
          <dl className="border-t border-fill/[.09]">
            {v.ip && <Prop label="IP"><Beside action={<Decide ip={v.ip} note="Honeypot" />}><Ip ip={v.ip} nets={v.nets} /></Beside></Prop>}
            <FromProps o={v} internet={<DecideProvider ip={v.ip} o={v} />} />
            <Prop label={tr('Cayó por', 'Caught by')}>{kindName(v.why)}</Prop>
            <Prop label={tr('Entre', 'Between')}>{`${fullDate(v.start)} – ${fullDate(v.last)}`}</Prop>
            {v.ai && (
              <Prop label={tr('IA', 'AI')}>
                <span className="inline-flex flex-wrap items-center gap-1">
                  {v.ai.right ? tr(`${aiName(v)}: resolvió la cuenta en ${lasted(v.ai.took)}`, `${aiName(v)}: solved the sum in ${lasted(v.ai.took)}`) : tr('Siguió la dirección, sin hacer la cuenta: parece un programa', 'Followed the address without doing the sum: looks like a script')}
                  <Hint label={tr('IA', 'AI')}>{tr('En las respuestas falsas va una nota que una persona no ve: pide sumar dos números escritos con letras y abrir una dirección. Es un indicio: hay IA que no hacen caso.', 'The fake answers carry a note a person does not see: it asks to add two numbers written as words and open an address. It is only a hint: some AIs ignore it.')}</Hint>
                </span>
              </Prop>
            )}
            {list(tr('Claves que probó', 'Passwords tried'), v.logins)}
            {list(tr('Archivos', 'Files'), v.files)}
            {v.keys > 0 && <Prop label={tr('Se llevó', 'It took')}>{plural(v.keys, tr('llave señuelo', 'decoy key'), tr('llaves señuelo', 'decoy keys'))}</Prop>}
            {v.agent && <AgentProps agent={v.agent} />}
          </dl>
          {v.ip && (
            <div className="-ml-2.5 mt-3">
              <TextButton tone="accent" onClick={() => (onClose(), find({ q: v.ip }))}>{tr('Sus ataques', 'Its attacks')}</TextButton>
            </div>
          )}
          <Commands v={v} />
          <div className="mt-6">
            <Heading>{tr('Paso a paso', 'Step by step')}</Heading>
            <div className="mt-2 border-t border-fill/[.09]">
              {v.requests.map((r, i) => <Step key={i} r={r} onRule={() => setMaking({ name: tr(`Del honeypot: ${r.url.split('?')[0]}`, `From the honeypot: ${r.url.split('?')[0]}`).slice(0, 60), conditions: conditionsFrom(r), from: { visit: v.id, at: r.at } })} />)}
            </div>
            {v.count > v.requests.length && <p className="pt-3 text-[13px] text-ink-3">{tr(`Se guardaron las primeras ${number(v.requests.length)} de ${number(v.count)}.`, `The first ${number(v.requests.length)} of ${number(v.count)} were kept.`)}</p>}
          </div>
          {making && <NewRule app={app} start={making} onClose={() => setMaking(null)} />}
        </>
      )}
    </Sheet>
  )
}

/** Los campos de la cuenta solo se saben con las reglas. */
function NewRule({ app, start, onClose }: { app: string; start: Start; onClose: () => void }) {
  const { value } = useLoad<RuleData>('rules', { app }, false)
  return value && <RuleEditor app={app} fields={value.fields} rule={null} start={start} onDone={() => {}} onClose={onClose} />
}
