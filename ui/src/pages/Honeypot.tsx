import { useEffect, useRef, useState } from 'react'
import { type Project, type Rules as RuleData, type Search } from '../api'
import { ago, attackName, country, fullDate, kindName, number, plural } from '../format'
import { act, AgentProps, Chip, Field, Figure, Flag, FromProps, Heading, Ip, Mono, PageTitle, Prop, Row, Sheet, SideScroll, Status, TextButton, useLoad } from '../kit'
import { conditionsFrom, goalName, GOALS, goalsOf, lasted, replyName, type Asked, type Visit, type Visits } from '../honeypot'
import { tr } from '../lang'
import { IpScore } from '../reputation'
import { HoneypotSheet } from './HoneypotSheet'
import { RuleEditor, type Start } from './RuleEditor'

const CHIP = 'inline-block shrink-0 rounded-[5px] px-1.5 text-[11px] font-semibold leading-[18px]'

/** Lo que hacen los que ya están bloqueados cuando creen que siguen adentro. */
export function Honeypot({ project: p, first, onFirst, find, reload: reloadProject }: { project: Project; /** La visita que se abre al llegar */ first: string | null; onFirst: () => void; find: (s: Partial<Search>) => void; reload: () => Promise<void> }) {
  const app = p.id
  const [q, setQ] = useState('')
  const [word, setWord] = useState('')
  const [goal, setGoal] = useState('')
  const [people, setPeople] = useState(false)
  const [open, setOpen] = useState<string | null>(first)
  const [setting, setSetting] = useState(false)
  useEffect(onFirst, [])
  useEffect(() => {
    const id = setTimeout(() => setWord(q.trim()), 300)
    return () => clearTimeout(id)
  }, [q])
  const { value, error, reload } = useLoad<Visits>('honeypot', { app, q: word, goal }, open === null)
  const found = value?.visits ?? []
  const quiet = found.filter((v) => !v.hostile)
  const list = people ? found : found.filter((v) => v.hostile)
  const total = value?.total
  const setMode = async (mode: string) => {
    await act('set-rule', { app, id: 'honeypot', mode }, tr('Guardado', 'Saved'))
    await Promise.all([reload(), reloadProject()])
  }
  return (
    <>
      <PageTitle right={<TextButton tone="accent" onClick={() => setSetting(true)}>{tr('Rutas y ajustes', 'Routes and settings')}</TextButton>}>Honeypot</PageTitle>
      <p className="mt-1 text-[14px] text-ink-3">{tr('A quien queda bloqueado se le sigue la corriente. Nada de esto le llega a tu app.', 'Whoever gets blocked is played along with. None of this reaches your app.')}</p>
      {total && total.visits > 0 && (
        <dl className="mt-6 flex flex-wrap gap-x-10 gap-y-4">
          <Figure label={tr('Visitas en 30 días', 'Visits in 30 days')} value={number(total.visits)} />
          <Figure label={tr('Solicitudes', 'Requests')} value={number(total.requests)} />
          <Figure label={tr('Tiempo que perdieron', 'Time they lost')} value={lasted(total.wasted)} />
          <Figure label={tr('Llaves señuelo que se llevaron', 'Decoy keys taken')} value={number(total.keys)} />
          <Figure label={tr('Usadas después', 'Used later')} value={number(total.used)} tone={total.used ? 'text-bad' : ''} />
          <Figure label={tr('Ataques nuevos', 'New attacks')} value={number(total.new)} tone={total.new ? 'text-accent' : ''} />
        </dl>
      )}
      <label className="mt-6 flex items-center gap-2">
        <svg viewBox="0 0 16 16" aria-hidden className="h-4 w-4 shrink-0 fill-none stroke-ink-4 stroke-[1.6]">
          <circle cx="7" cy="7" r="4.5" />
          <path d="m10.5 10.5 3 3" strokeLinecap="round" />
        </svg>
        <Field type="search" className="flex-1" placeholder={tr('Buscar IP, navegador, usuario probado, comando o archivo', 'Search IP, browser, username tried, command or file')} value={q} onChange={(e) => setQ(e.target.value)} />
      </label>
      {value && Object.keys(value.goals).length > 0 && (
        <div className="mt-3 flex flex-wrap gap-1.5">
          {Object.keys(GOALS).filter((g) => value.goals[g]).map((g) => (
            <Chip key={g} on={goal === g} onClick={() => setGoal(goal === g ? '' : g)}>
              {goalName(g)} <span className="font-normal opacity-60">{number(value.goals[g]!)}</span>
            </Chip>
          ))}
        </div>
      )}
      {list.length > 0 && <Table list={list} onOpen={setOpen} />}
      {!list.length && <Status loading={!value} error={error} empty={word || goal ? tr('Nada coincide', 'No matches') : tr('Nadie ha caído todavía', 'No one has fallen for it yet')} />}
      {(quiet.length > 0 || value?.more) && (
        <p className="mt-4 flex flex-wrap items-center gap-x-1 text-[13px] text-ink-3">
          {value?.more && tr('Son las 200 más recientes: busca para ver otras. ', 'These are the latest 200: search to see others. ')}
          {quiet.length > 0 && <TextButton onClick={() => setPeople(!people)}>{people ? tr('Solo los que atacaron', 'Only those who attacked') : tr(`Ver también ${plural(quiet.length, 'IP bloqueada que no atacó', 'IP bloqueadas que no atacaron')}`, `Also show ${plural(quiet.length, 'blocked IP that did not attack', 'blocked IPs that did not attack')}`)}</TextButton>}
        </p>
      )}
      {open && <VisitSheet key={open} app={app} id={open} find={find} onClose={() => setOpen(null)} />}
      {setting && value && <HoneypotSheet app={app} mode={value.on ? 'block' : 'off'} routes={value.routes ?? []} onMode={(m) => void setMode(m)} onChange={() => void reload()} onClose={() => setSetting(false)} />}
    </>
  )
}

function Table({ list, onOpen }: { list: Visit[]; onOpen: (id: string) => void }) {
  const head = 'border-b border-fill/[.09] px-4 py-2 font-normal'
  const cell = 'border-b border-fill/[.07] px-4 text-ink-2 group-hover:bg-fill/[.04]'
  return (
    <SideScroll className="mt-4">
      <table className="w-full border-separate border-spacing-0 whitespace-nowrap text-left text-[13px]">
        <thead className="text-[12.5px] text-ink-3">
          <tr>
            <th scope="col" className={`${head} pl-0`}>IP</th>
            <th scope="col" className={head}>{tr('Qué buscaba', 'What it was after')}</th>
            <th scope="col" className={head}>{tr('Solicitudes', 'Requests')}</th>
            <th scope="col" className={head}>{tr('Se quedó', 'Stayed')}</th>
            <th scope="col" className={head}>{tr('La última', 'Last one')}</th>
            <th scope="col" className={head}>{tr('Desde', 'From')}</th>
            <th scope="col" className={head}>{tr('Cayó por', 'Caught by')}</th>
          </tr>
        </thead>
        <tbody>
          {list.map((v) => {
            const goals = goalsOf(v)
            return (
              <tr key={v.id} onClick={() => onOpen(v.id)} className="group cursor-pointer">
                <td className="border-b border-fill/[.07] group-hover:bg-fill/[.04]">
                  <button type="button" onClick={(e) => (e.stopPropagation(), onOpen(v.id))} className="flex h-11 items-center gap-2.5">
                    {v.ip ? <Mono>{v.ip}</Mono> : <span className="text-ink-3">{tr('IP oculta', 'Hidden IP')}</span>}
                    <IpScore ip={v.ip} />
                  </button>
                </td>
                <td className={cell}>
                  <span className="flex items-center gap-1.5">
                    <span className="max-w-[320px] truncate font-medium text-ink" title={goals.map(goalName).join(', ')}>{goals.length ? goals.slice(0, 2).map(goalName).join(', ') + (goals.length > 2 ? ` +${goals.length - 2}` : '') : tr('Solo miraba', 'Just looking')}</span>
                    {v.used.length > 0 && <span className={`${CHIP} bg-bad/15 text-bad`}>{tr('Usó una llave señuelo', 'Used a decoy key')}</span>}
                    {v.new > 0 && <span className={`${CHIP} bg-accent/15 text-accent`}>{tr('Algo nuevo', 'Something new')}</span>}
                  </span>
                </td>
                <td className={cell}>{number(v.count)}</td>
                <td className={cell}>{lasted(v.last - v.start)}</td>
                <td className={cell} title={fullDate(v.last)}>{ago(v.last)}</td>
                <td className={cell}>{v.place ? <><Flag cc={v.place.cc} className="mr-2 h-[12px] w-[16px] rounded-[2.5px]" />{country(v.place.cc)}</> : <span className="text-ink-4">—</span>}</td>
                <td className={cell}>{kindName(v.why)}</td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </SideScroll>
  )
}

/** Lo que hizo, en una frase. */
function told(v: Visit) {
  const goals = goalsOf(v).map(goalName).map((g) => g[0]!.toLowerCase() + g.slice(1))
  const what = goals.length ? tr(`Buscaba ${goals.join(', ')}.`, `It was after ${goals.join(', ')}.`) : tr('No pidió nada en particular.', 'It asked for nothing in particular.')
  const time = tr(`Hizo ${plural(v.count, 'solicitud', 'solicitudes')} en ${lasted(v.last - v.start)}, y esperó ${lasted(v.wasted)} por respuestas falsas.`, `It made ${plural(v.count, 'request', 'requests')} in ${lasted(v.last - v.start)}, and waited ${lasted(v.wasted)} for fake answers.`)
  return `${what} ${time}`
}

function VisitSheet({ app, id, find, onClose }: { app: string; id: string; find: (s: Partial<Search>) => void; onClose: () => void }) {
  const { value: v, error } = useLoad<Visit & { requests: Asked[] }>('honeypot-visit', { app, id }, false)
  const [making, setMaking] = useState<Start | null>(null)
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
            <div className="mb-4 rounded-[12px] bg-bad/[.1] px-4 py-3 text-[13.5px] leading-5">
              <b className="font-semibold">{tr('Usaron una llave señuelo de las que se llevó', 'A decoy key it took was used')}</b>
              {v.used.map((u) => (
                <span key={u.at} className="block text-ink-2">
                  {fullDate(u.at)}{u.ip && <> · {tr('desde', 'from')} <Mono>{u.ip}</Mono></>}{u.app !== app && ` · ${u.app}`}
                </span>
              ))}
            </div>
          )}
          <dl className="border-t border-fill/[.09]">
            {v.ip && <Prop label="IP"><Ip ip={v.ip} nets={v.nets} /></Prop>}
            <FromProps o={v} />
            <Prop label={tr('Cayó por', 'Caught by')}>{kindName(v.why)}</Prop>
            <Prop label={tr('Entre', 'Between')}>{`${fullDate(v.start)} – ${fullDate(v.last)}`}</Prop>
            {list(tr('Claves que probó', 'Passwords tried'), v.logins)}
            {list(tr('Comandos', 'Commands'), v.commands)}
            {list(tr('Archivos', 'Files'), v.files)}
            {v.keys > 0 && <Prop label={tr('Se llevó', 'It took')}>{plural(v.keys, tr('llave señuelo', 'decoy key'), tr('llaves señuelo', 'decoy keys'))}</Prop>}
            {v.agent && <AgentProps agent={v.agent} />}
          </dl>
          {v.ip && (
            <div className="-ml-2.5 mt-3">
              <TextButton tone="accent" onClick={() => (onClose(), find({ q: v.ip }))}>{tr('Sus ataques', 'Its attacks')}</TextButton>
            </div>
          )}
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

/** Una solicitud, con lo que mandó y lo que se le contestó. */
function Step({ r, onRule }: { r: Asked; onRule: () => void }) {
  const [open, setOpen] = useState(false)
  const time = new Date(r.at).toLocaleTimeString(undefined, { hour12: false })
  return (
    <div className="border-b border-fill/[.07]">
      <button type="button" aria-expanded={open} onClick={() => setOpen(!open)} className="flex w-full items-start gap-3 py-2.5 text-left text-[13px] leading-5">
        <span className="shrink-0 tabular-nums text-ink-3">{time}</span>
        <span className="min-w-0 flex-1">
          <span className={`block ${open ? 'break-all' : 'truncate'}`}>
            <Mono><span className="text-ink-3">{r.method}</span> {r.url}</Mono>
          </span>
          <span className="block text-[12.5px] text-ink-3">{tr('Se le dio: ', 'It got: ')}{replyName(r.reply)}{r.wait > 0 && ` · ${lasted(Math.max(r.wait, 1000))}`}</span>
        </span>
        {r.new && <span className={`${CHIP} bg-accent/15 text-accent`}>{tr('Nuevo', 'New')}</span>}
        {r.kind && <span className={`${CHIP} bg-bad/15 text-bad`}>{attackName(r)}</span>}
      </button>
      {open && (
        <div className="pb-4 sm:pl-[72px]">
          {/* texto y nada más: lo escribió quien ataca */}
          <pre className="max-h-[420px] overflow-auto whitespace-pre-wrap break-all rounded-[12px] bg-well px-4 py-3 font-mono text-[12px] leading-[18px] text-ink-2 shadow-[inset_0_0_0_.5px_var(--edge)]">
            {`${r.method} ${r.url}\n${r.headers.map(([k, v]) => `${k}: ${v}`).join('\n')}${r.body ? `\n\n${r.body}` : ''}`}
          </pre>
          <Row className="!border-0 !py-1.5">
            <span className="text-[12.5px] text-ink-3">{tr(`Respondió ${r.status}`, `Answered ${r.status}`)}{r.size > 0 && ` · ${tr('mandó', 'sent')} ${number(r.size)} bytes`}</span>
            <span className="flex-1" />
            <TextButton edits tone="accent" onClick={onRule}>{tr('Crear regla con esto', 'Create a rule from this')}</TextButton>
          </Row>
        </div>
      )}
    </div>
  )
}
