import { useMemo, useEffect, useRef, useState, type MouseEvent, type ReactNode } from 'react'
import { api, canEdit, type Find, type Project, type Rules as RuleData, type Search } from '../api'
import { download, isoDate } from '../csv'
import { ago, attackName, country, fullDate, kindName, number, plural } from '../format'
import { act, AgentProps, barDate, Beside, Download, Field, Flag, FromProps, Heading, copy, Hint, Ip, type MenuItem, menuPoint, Metrics, type Metric, Mono, PageTitle, PointMenu, Prop, Segmented, Sheet, Status, TextButton, Title, toast, useLoad } from '../kit'
import { aiName, conditionsFrom, goalName, goalsOf, lasted, replyName, type Asked, type Visit, type Visits } from '../honeypot'
import { askProvider, Decide, DecideProvider, useIp } from '../decide'
import { KindIcon } from '../KindIcon'
import { tr } from '../lang'
import { lensed } from '../landing/glass'
import night from '../landing/sky-night.webp'
import { explain, worst } from '../explain'
import { Explain } from './Explain'
import { HoneypotComb } from './HoneypotComb'
import { AddDecoy, DecoySheet } from './HoneypotDecoy'
import { HoneypotReplay, type Full } from './HoneypotReplay'
import { HoneypotSheet } from './HoneypotSheet'
import { CHIP, Commands, Step, StepSheet } from './HoneypotStep'
import { RuleEditor, type Start } from './RuleEditor'

const DAY = 86_400_000

/** Lo que hacen los que ya están bloqueados cuando creen que siguen adentro. */
export function Honeypot({ project: p, first, onFirst, find, onStream, reload: reloadProject }: { project: Project; onStream: (f: Find) => void; /** La visita que se abre al llegar */ first: string | null; onFirst: () => void; find: (s: Partial<Search>) => void; reload: () => Promise<void> }) {
  const app = p.id
  const [q, setQ] = useState('')
  const [word, setWord] = useState('')
  const [quiet, setQuiet] = useState(false)
  const [open, setOpen] = useState<string | null>(first)
  const [decoy, setDecoy] = useState<string | null>(null)
  const [adding, setAdding] = useState(false)
  const [setting, setSetting] = useState(false)
  const [menu, setMenu] = useState<{ x: number; y: number; v: Visit } | null>(null)
  useEffect(onFirst, [])
  useEffect(() => {
    const id = setTimeout(() => setWord(q.trim()), 300)
    return () => clearTimeout(id)
  }, [q])
  const [hours, setHours] = useState(0)
  const { value: d, error, reload } = useLoad<Visits>('honeypot', { app, q: word, quiet, fit: hours !== 720, hours: hours || undefined }, open === null)
  // al buscar o filtrar, lo de arriba se queda quieto mientras llega
  const last = useRef(d)
  if (d) last.current = d
  const now = last.current
  // el panal habla de todos, no de lo filtrado
  const all = useRef<Visit[]>([])
  if (d && !word && !quiet) all.current = d.visits
  const setMode = async (mode: string) => {
    await act('set-rule', { app, id: 'honeypot', mode }, tr('Guardado', 'Saved'))
    await Promise.all([reload(), reloadProject()])
  }
  const title = <PageTitle right={<span className="flex items-center gap-4">{now && !now.on && <span className="text-[14px] text-ink-3">{tr('Apagado', 'Off')}</span>}<TextButton tone="accent" onClick={() => setSetting(true)}>{tr('Rutas y ajustes', 'Routes and settings')}</TextButton></span>}>Honeypot</PageTitle>
  if (!now)
    return (
      <>
        {title}
        <Status loading={!error} error={error} empty={null} />
      </>
    )
  const save = async () => {
    const got = await api<Visits>('honeypot', { app, q: word, quiet, all: true })
    download(
      tr(`honeypot-${app}`, `honeypot-${app}`),
      [tr('Empezó', 'Started'), tr('Terminó', 'Ended'), 'IP', tr('País', 'Country'), tr('Ciudad', 'City'), tr('Proveedor', 'Provider'), tr('Red', 'Network'), tr('Cayó por', 'Caught by'), tr('Atacó', 'Attacked'), tr('Buscaba', 'After'), tr('Solicitudes', 'Requests'), tr('Señuelos', 'Decoys'), tr('Claves que probó', 'Passwords tried'), tr('Comandos que intentó', 'Commands it tried'), tr('Archivos', 'Files'), tr('Llaves señuelo', 'Decoy keys'), tr('Llaves usadas', 'Keys used'), tr('Segundos perdidos', 'Seconds wasted'), 'User-Agent'],
      got.visits.map((v) => [
        isoDate(v.start), isoDate(v.last), v.ip, v.place && country(v.place.cc), v.place?.city, v.isp, v.vpn ?? v.nets.join(' '), kindName(v.why), v.hostile ? tr('Sí', 'Yes') : 'No',
        goalsOf(v).map(goalName).join(', '), v.count, Object.keys(v.decoys ?? {}).join(', '), v.logins.join('\n'), v.commands.join('\n'), v.files.join('\n'), v.keys, v.used.length, Math.round(v.wasted / 1000), v.agent,
      ]),
    )
    toast(got.more ? tr(`Solo las ${number(got.visits.length)} más recientes: busca para bajar las demás`, `Only the latest ${number(got.visits.length)}: search to download the rest`) : tr(`${number(got.visits.length)} en el archivo`, `${number(got.visits.length)} in the file`))
  }
  const { total } = now
  const shown = lately(now, hours)
  const seen = now.decoys?.find((x) => x.id === decoy)
  const list = d?.visits ?? []
  return (
    <>
      {title}
      <div className="mt-6">
        {now.decoys ? (
          <HoneypotComb total={total} decoys={now.decoys} visits={all.current} chart={metricsOf(shown)[0]!} facts={metricsOf(shown).slice(1)} period={periodOf(shown)} hours={hoursOf(shown)} onHours={setHours} onPick={setDecoy} onAdd={() => setAdding(true)} />
        ) : (
          <Metrics label={periodOf(now)} list={metricsOf(now)} />
        )}
      </div>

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
            onChange={(v) => setQuiet(v === 'quiet')}
          />
        </div>
        <label className="mt-3 flex items-center gap-2">
          <svg viewBox="0 0 16 16" aria-hidden className="h-4 w-4 shrink-0 fill-none stroke-ink-4 stroke-[1.6]">
            <circle cx="7" cy="7" r="4.5" />
            <path d="m10.5 10.5 3 3" strokeLinecap="round" />
          </svg>
          <Field type="search" className="flex-1" placeholder={tr('Buscar IP, navegador, usuario probado, comando o archivo', 'Search IP, browser, username tried, command or file')} value={q} onChange={(e) => setQ(e.target.value)} />
          <Download disabled={!list.length} onClick={save} />
        </label>
        <div className="mt-3">
          {list.map((v) => <Visitor key={v.id} v={v} onOpen={() => setOpen(v.id)} onMenu={(e) => setMenu({ ...menuPoint(e as never), v })} />)}
        </div>
        {!list.length && <Status loading={!d} error={error} empty={word ? tr('Nada coincide', 'No matches') : quiet ? tr('Ninguna', 'None') : tr('Nadie ha atacado todavía', 'No one has attacked yet')} />}
        {d?.more && <p className="pt-4 text-[13px] text-ink-3">{tr('Son las 200 más recientes: busca para ver otras.', 'These are the latest 200: search to see others.')}</p>}
      </section>
      {menu && <VisitMenu {...menu} find={find} onStream={onStream} onOpen={() => setOpen(menu.v.id)} onClose={() => setMenu(null)} />}
      {seen && <DecoySheet app={app} host={p.hosts[0] ?? p.name} d={seen} visits={all.current} onChange={() => void reload()} onVisit={setOpen} onClose={() => setDecoy(null)} />}
      {adding && <AddDecoy app={app} list={(now.decoys ?? []).filter((x) => !x.on)} onChange={() => void reload()} onClose={() => setAdding(false)} />}
      {open && <VisitSheet key={open} app={app} host={p.hosts[0] ?? p.name} id={open} find={find} onClose={() => setOpen(null)} />}
      {setting && <HoneypotSheet app={app} proxied={p.proxied} mode={now.on ? 'block' : 'off'} routes={now.routes ?? []} who={now.who ?? []} onMode={(m) => void setMode(m)} onChange={() => void reload()} onClose={() => setSetting(false)} />}
    </>
  )
}

/** Un servidor sin actualizar no sabe de períodos: de lo que manda, se toma el final. */
function lately(v: Visits, hours: number): Visits {
  const { step = DAY, days } = v
  const keep = Math.ceil((hours * 3_600_000) / step)
  return hours && keep < days.length ? { ...v, days: days.slice(-keep), from: v.from + (days.length - keep) * step } : v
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
function told(v: Visit, /** La tarjeta no lo dice ya */ sought: boolean) {
  const goals = goalsOf(v).map(goalName).map((g) => g[0]!.toLowerCase() + g.slice(1))
  const what = goals.length ? tr(`Buscaba ${goals.join(', ')}.`, `It was after ${goals.join(', ')}.`) : tr('No pidió nada en particular.', 'It asked for nothing in particular.')
  const time = tr(`Hizo ${plural(v.count, 'solicitud', 'solicitudes')} en ${lasted(v.last - v.start)}, y esperó ${lasted(v.wasted)} por respuestas falsas.`, `It made ${plural(v.count, 'request', 'requests')} in ${lasted(v.last - v.start)}, and waited ${lasted(v.wasted)} for fake answers.`)
  return sought ? `${what} ${time}` : time
}

/** La reconstrucción de una visita, sola en la pantalla. */
function Replay({ v, host, onClose }: { v: Full; host: string; onClose: () => void }) {
  const box = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    box.current!.showModal()
    // así el espacio pausa, en vez de tocar el primer botón
    box.current!.querySelector('section')!.focus()
  }, [])
  return (
    <dialog
      ref={box}
      aria-label={tr('Reconstrucción', 'Replay')}
      onClose={(e) => (e.stopPropagation(), e.target === e.currentTarget && onClose())}
      onClick={(e) => (e.stopPropagation(), e.target === e.currentTarget && e.currentTarget.close())}
      className="night m-auto w-[min(1120px,calc(100vw-24px))] max-w-none overflow-visible bg-transparent p-0 text-ink outline-none backdrop:bg-black/70 backdrop:backdrop-blur-xl"
    >
      <HoneypotReplay v={v} host={host} onClose={() => box.current?.close()} />
    </dialog>
  )
}

function VisitSheet({ app, host, id, find, onClose }: { app: string; host: string; id: string; find: (s: Partial<Search>) => void; onClose: () => void }) {
  const { value: v, error } = useLoad<Visit & { requests: Asked[] }>('honeypot-visit', { app, id }, false)
  const [making, setMaking] = useState<Start | null>(null)
  const [replaying, setReplaying] = useState(false)
  const title = useRef<HTMLHeadingElement>(null)
  const [step, setStep] = useState<number | null>(null)
  const main = useMemo(() => worst(v?.requests ?? []), [v])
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
          {v && <p className="pt-1 text-[13.5px] leading-5 text-ink-2">{told(v, !main?.e.wanted.length)}</p>}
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
            <button type="button" onClick={() => setReplaying(true)} className="group mb-3 flex h-14 w-full items-center gap-3.5 rounded-[18px] bg-cover bg-center px-4 text-left text-white" style={{ backgroundImage: `url(${night})` }}>
              <span ref={lensed} className="glass relative grid h-9 w-9 shrink-0 place-items-center rounded-full transition-transform group-hover:scale-105">
                <svg viewBox="0 0 24 24" aria-hidden className="ml-0.5 h-4 w-4 fill-current"><path d="M7 4.500v15l12.500-7.500z" /></svg>
              </span>
              <span className="min-w-0">
                <span className="block text-[15px] font-semibold leading-5">{tr('Reproducir reconstrucción', 'Play the replay')}</span>
              </span>
            </button>
          )}
          {main && <div className="mb-4"><Explain e={main.e} kind={main.r.kind} safe /></div>}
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
            <div className="flex items-center justify-between">
              <Heading>{tr('Paso a paso', 'Step by step')}</Heading>
              <Download disabled={!v.requests.length} onClick={() => saveSteps(v)} />
            </div>
            <div className="mt-2 border-t border-fill/[.09]">
              {v.requests.map((r, i) => <Step key={i} r={r} onOpen={() => setStep(i)} />)}
            </div>
            {v.count > v.requests.length && <p className="pt-3 text-[13px] text-ink-3">{tr(`Se guardaron las primeras ${number(v.requests.length)} de ${number(v.count)}.`, `The first ${number(v.requests.length)} of ${number(v.count)} were kept.`)}</p>}
          </div>
          {step !== null && <StepSheet list={v.requests} at={step} onAt={setStep} onClose={() => setStep(null)} onRule={(r) => setMaking({ name: tr(`Del honeypot: ${r.url.split('?')[0]}`, `From the honeypot: ${r.url.split('?')[0]}`).slice(0, 60), conditions: conditionsFrom(r), from: { visit: v.id, at: r.at } })} />}
          {making && <NewRule app={app} start={making} onClose={() => setMaking(null)} />}
        </>
      )}
    </Sheet>
  )
}

/** Cada solicitud de una visita, con la falla que probaba. */
const saveSteps = (v: Visit & { requests: Asked[] }) =>
  download(
    `honeypot-${v.ip.replace(/[^\w.]+/g, '_') || v.id}`,
    [tr('Fecha', 'Date'), 'IP', tr('Método', 'Method'), 'URL', tr('Ataque', 'Attack'), 'CVE / CWE', 'CVSS', tr('Falla de', 'Flaw in'), tr('Buscaba', 'After'), tr('Regla', 'Rule'), tr('Comando', 'Command'), 'Body', tr('Respuesta', 'Response'), tr('Lo que se le respondió', 'What it got')],
    v.requests.map((r) => {
      const e = explain(r)
      return [isoDate(r.at), v.ip, r.method, r.url, e?.name ?? (r.kind && attackName(r)), (e?.cve ?? e?.tactic)?.id, e?.cve?.score, e?.cve?.name, e?.wanted.join(', '), r.rule, r.command, r.body, r.status, replyName(r.reply)]
    }),
  )

/** Los campos de la cuenta solo se saben con las reglas. */
function NewRule({ app, start, onClose }: { app: string; start: Start; onClose: () => void }) {
  const { value } = useLoad<RuleData>('rules', { app }, false)
  return value && <RuleEditor app={app} fields={value.fields} rule={null} start={start} onDone={() => {}} onClose={onClose} />
}
