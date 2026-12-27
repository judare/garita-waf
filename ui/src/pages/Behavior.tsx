import { type ReactNode, useState } from 'react'
import type { By, Find, Mode, Who } from '../api'
import { ago, number, plural } from '../format'
import { act, Heading, Hint, Locked, MODES, Mono, NumberField, Segmented, Sheet, Status, TextButton, useLoad, whoName } from '../kit'
import { tr } from '../lang'
import { CrowdInside, type CrowdList, crowdName, Crowds, CrowdTitle } from './Crowds'

type Reason = { about: string; value: number; usual: number; percent: boolean }
type Odd = { /** `user 12`, `customer 5` o `ip 1.2.3.4` */ id: string; who: Who | null; at: number; requests: number; stopped: number; score: number; why: Reason[]; /** Su grupo, y si se comparó con él */ crowd: string | null; grouped: boolean; normal: boolean }
type Data = {
  mode: Mode
  log: number
  deny: number
  learned: { hours: number; at: number } | null
  hours: number
  days: number
  enough: { hours: number; days: number }
  /** Horas de cada puntaje, de a 5 */
  spread: number[]
  odd: Odd[]
  /** Porcentaje de un núcleo mientras aprende, y MB en total */
  cpu: number
  ram: number
  /** Bytes que ocupa ahora, lo que demoró en aprender en ms, y los núcleos del servidor */
  used: number
  took: number
  cores: number
}

/** Raro no es malo: rechaza, pero no deja la IP por fuera. */
export const GENTLE = MODES.filter(([m]) => m !== 'block')
/** Por debajo no vale la pena mostrarlo. */
const PLAIN = 50

/** La red neuronal: qué tanto sabe, desde qué puntaje actúa y a quién señala. */
export function Behavior({ app, onChange, onStream, onClose }: { app: string; onChange: () => void; onStream: (f: Find) => void; onClose: () => void }) {
  const { value: v, error, reload } = useLoad<Data>('behavior', { app })
  const { value: list, reload: reloadList } = useLoad<CrowdList>('crowds', { app })
  /** El grupo que se está viendo; vacío = los que no tienen */
  const [crowd, setCrowd] = useState<string | null>(null)
  const again = () => Promise.all([reload(), reloadList()])
  const stream = (f: Find) => (onStream(f), onClose())
  const save = async (action: string, data: object, done = tr('Guardado', 'Saved')) => {
    if (!(await act(action, { app, ...data }, done))) return
    await again()
    onChange()
  }
  return (
    <Sheet
      wide="mid"
      title={
        crowd !== null && list ? (
          <CrowdTitle key={crowd} app={app} id={crowd} list={list} onBack={() => setCrowd(null)} onChange={again} />
        ) : <>
          <h2 className="text-[20px] font-bold tracking-[-0.02em]">{tr('Red neuronal', 'Neural network')}</h2>
          <p className="pt-1 text-[13px] leading-5 text-ink-3">
            {tr('Junta en grupos a quienes usan tu app parecido y compara a cada cuenta, o IP si no se sabe de quién es, con los suyos. Cada hora le pone un puntaje: 0 es lo de siempre y 100 es lo más raro.', 'It groups those who use your app alike and compares every account, or IP when nobody knows whose it is, with its own. Each hour it gives a score: 0 is the usual and 100 the oddest.')}
          </p>
        </>
      }
      onClose={onClose}
    >
      {crowd !== null && list ? (
        <CrowdInside key={crowd} app={app} id={crowd} list={list} onChange={again} onStream={stream} />
      ) : !v ? (
        <Status loading error={error} empty={null} />
      ) : (
        <div className="space-y-8">
          <div>
            <Locked>
              <Segmented label={tr('Red neuronal', 'Neural network')} small options={GENTLE} value={v.mode} onChange={(mode) => void save('set-rule', { id: 'behavior', mode })} />
            </Locked>
            {/* `Locked` no ocupa lugar: el espacio lo pone esto */}
            <div className="pt-3"><Learning v={v} /></div>
          </div>
          {v.learned && v.mode !== 'off' && (
            <section>
              <div className="flex items-center gap-0.5">
                <Heading>{tr('Puntajes en 24 horas', 'Scores in 24 hours')}</Heading>
                <Hint label={tr('Puntajes en 24 horas', 'Scores in 24 hours')}>{tr('Cuántas horas de uso tuvo cada puntaje. Pon Rechazar donde ya no haya barras de gente normal.', 'How many hours of use had each score. Put Reject where there are no more bars of ordinary people.')}</Hint>
              </div>
              <Scale v={v} />
              <div className="mt-4 border-t border-fill/[.09]">
                <Threshold color="bg-warn" label={tr('Registrar desde', 'Record from')} over={v.odd.filter((o) => !o.normal && o.score >= v.log).length}>
                  <NumberField key={v.log} label={tr('Registrar desde', 'Record from')} value={v.log} min={50} max={100} placeholder="90" className="!w-[72px]" onSave={(amount) => void save('set-amount', { id: 'behavior', amount })} />
                </Threshold>
                <Threshold color="bg-bad" label={tr('Rechazar desde', 'Reject from')} over={v.odd.filter((o) => !o.normal && o.score >= v.deny).length} off={v.mode !== 'deny'}>
                  <NumberField key={v.deny} label={tr('Rechazar desde', 'Reject from')} value={v.deny} min={50} max={100} placeholder="97" className="!w-[72px]" onSave={(amount) => void save('set-amount', { id: 'behavior-deny', amount })} />
                </Threshold>
              </div>
            </section>
          )}
          {v.learned && v.mode !== 'off' && list && <Crowds list={list} onOpen={setCrowd} />}
          {v.learned && v.mode !== 'off' && <Oddest v={v} list={list} onCrowd={setCrowd} save={save} onStream={stream} />}
          {v.mode !== 'off' && (
            <section>
              <div className="flex items-center gap-0.5">
                <Heading>{tr('Lo que puede gastar', 'What it may use')}</Heading>
                <Hint label={tr('Lo que puede gastar', 'What it may use')}>{tr('Aprende en segundo plano y de última en la fila: tu app siempre va primero. Con menos CPU demora más; con menos RAM recuerda a menos gente y aprende de menos horas. Vale para este proyecto.', 'It learns in the background and last in line: your app always goes first. With less CPU it takes longer; with less RAM it remembers fewer people and learns from fewer hours. It applies to this project.')}</Hint>
              </div>
              <div className="mt-2 border-t border-fill/[.09]">
                <Limit
                  label={tr('CPU máxima al aprender', 'Most CPU while learning')}
                  about={[tr(`% de un núcleo, de ${v.cores} que tiene el servidor`, `% of one core, out of the server's ${v.cores}`), v.took > 0 && tr(`la última vez demoró ${lasted(v.took)}`, `last time it took ${lasted(v.took)}`)].filter(Boolean).join(' · ')}
                  unit="%"
                >
                  <NumberField key={v.cpu} label={tr('CPU máxima al aprender', 'Most CPU while learning')} value={v.cpu} min={1} max={100} placeholder="20" className="!w-[72px]" onSave={(amount) => void save('set-amount', { id: 'behavior-cpu', amount })} />
                </Limit>
                <Limit label={tr('RAM máxima', 'Most RAM')} about={tr(`Ahora ocupa cerca de ${number(Math.ceil(v.used / 1048576))} MB`, `Now using about ${number(Math.ceil(v.used / 1048576))} MB`)} unit="MB">
                  <NumberField key={v.ram} label={tr('RAM máxima', 'Most RAM')} value={v.ram} min={8} max={512} placeholder="32" className="!w-[72px]" onSave={(amount) => void save('set-amount', { id: 'behavior-ram', amount })} />
                </Limit>
              </div>
            </section>
          )}

        </div>
      )}
    </Sheet>
  )
}

const lasted = (ms: number) => (ms < 1000 ? tr('menos de 1 s', 'under 1 s') : `${number(Math.round(ms / 1000))} s`)

const Limit = ({ label, about, unit, children }: { label: string; about: string; unit: string; children: ReactNode }) => (
  <div className="flex min-h-12 items-center gap-1 border-b border-fill/[.07] py-1">
    <span className="min-w-0 flex-1 text-[15px]">
      {label}
      <span className="block text-[13px] leading-5 text-ink-3">{about}</span>
    </span>
    {children}
    <span className="w-7 text-[13px] text-ink-3">{unit}</span>
  </div>
)

/** Qué tanto ha aprendido, o cuánto le falta. */
function Learning({ v }: { v: Data }) {
  if (v.mode === 'off') return <p className="text-[13px] leading-5 text-ink-3">{tr('Apagada: no puntúa ni guarda nada para aprender.', 'Off: it neither scores nor keeps anything to learn from.')}</p>
  if (v.learned)
    return <p className="text-[13px] leading-5 text-ink-3">{tr(`Aprendió de ${number(v.learned.hours)} horas de uso, ${ago(v.learned.at)}. Vuelve a aprender cada día.`, `It learned from ${number(v.learned.hours)} hours of use, ${ago(v.learned.at)}. It learns again every day.`)}</p>
  const part = Math.min(v.hours / v.enough.hours, v.days / v.enough.days, 1)
  return (
    <div className="space-y-2">
      <span role="progressbar" aria-label={tr('Aprendiendo', 'Learning')} aria-valuenow={Math.round(part * 100)} className="block h-1.5 overflow-hidden rounded-full bg-fill/[.09]">
        <i className="block h-full rounded-full bg-accent" style={{ width: `${Math.max(part * 100, 2)}%` }} />
      </span>
      <p className="text-[13px] leading-5 text-ink-3">
        {part === 1 ? tr('Ya tiene el uso que necesita. Está aprendiendo: puede demorar unos minutos.', 'It has the use it needs. It is learning now: it may take a few minutes.') : tr(`Aprendiendo cómo es lo normal: ${number(v.hours)} de ${v.enough.hours} horas de uso, ${v.days} de ${v.enough.days} días. Mientras tanto no señala a nadie.`, `Learning what is normal: ${number(v.hours)} of ${v.enough.hours} hours of use, ${v.days} of ${v.enough.days} days. Until then it points at nobody.`)}
      </p>
    </div>
  )
}

/** Una barra por cada 5 puntos, con dónde se registra y dónde se rechaza. */
function Scale({ v }: { v: Data }) {
  const top = Math.max(...v.spread, 1)
  const deny = v.mode === 'deny'
  return (
    <div className="mt-3">
      <div className="flex h-24 items-end gap-[3px]" role="img" aria-label={tr('Horas de uso por puntaje', 'Hours of use by score')}>
        {v.spread.map((n, i) => {
          const end = i * 5 + 5
          const tone = deny && end > v.deny ? 'bg-bad' : end > v.log ? 'bg-warn' : 'bg-accent/60'
          return (
            // en raíz: una sola hora rara se tiene que ver al lado de cientos normales
            <span key={i} title={`${i * 5}–${end}: ${number(n)}`} className="flex h-full flex-1 items-end rounded-[3px] bg-fill/[.05]">
              <i className={`block w-full rounded-[3px] ${tone}`} style={{ height: n ? `${Math.max(Math.sqrt(n / top) * 100, 5)}%` : 0 }} />
            </span>
          )
        })}
      </div>
      <div className="flex justify-between pt-1.5 text-[12px] text-ink-3">
        <span>{tr('0 · lo de siempre', '0 · the usual')}</span>
        <span>{tr('lo más raro · 100', 'the oddest · 100')}</span>
      </div>
    </div>
  )
}

const Threshold = ({ color, label, over, off, children }: { color: string; label: string; over: number; /** Con el modo de ahora no hace nada */ off?: boolean; children: ReactNode }) => (
  <div className="flex min-h-12 items-center gap-3 border-b border-fill/[.07]">
    <i aria-hidden className={`h-2 w-2 shrink-0 rounded-full ${off ? 'bg-fill/25' : color}`} />
    <span className="min-w-0 flex-1 text-[15px]">
      {label}
      <span className="block text-[13px] leading-5 text-ink-3">
        {off
          ? tr(`Ahora no rechaza. Con este número habría rechazado a ${over} en 24 h`, `Not rejecting now. With this number it would have rejected ${over} in 24 h`)
          : tr(`${plural(over, 'cuenta o IP', 'cuentas o IP')} en 24 h`, `${plural(over, 'account or IP', 'accounts or IPs')} in 24 h`)}
      </span>
    </span>
    {children}
  </div>
)

const said = (r: Reason, grouped: boolean) => {
  const end = r.percent ? ' %' : ''
  if (grouped) return tr(`${r.about}: ${number(r.value)}${end}, en su grupo es ${number(r.usual)}${end}`, `${r.about}: ${number(r.value)}${end}, in its group ${number(r.usual)}${end}`)
  return tr(`${r.about}: ${number(r.value)}${end}, lo normal es ${number(r.usual)}${end}`, `${r.about}: ${number(r.value)}${end}, normally ${number(r.usual)}${end}`)
}

function Oddest({ v, list: groups, onCrowd, save, onStream }: { v: Data; list: CrowdList | null; onCrowd: (id: string) => void; save: (action: string, data: object, done?: string) => Promise<void>; onStream: (f: Find) => void }) {
  const list = v.odd.filter((o) => o.score >= PLAIN || o.normal)
  return (
    <section>
      <Heading>{tr('Lo más raro en 24 horas', 'The oddest in 24 hours')}</Heading>
      <ul className="mt-2 border-t border-fill/[.09]">
        {list.map((o) => {
          const [kind, ...rest] = o.id.split(' ')
          const id = rest.join(' ')
          const crowd = groups?.crowds.find((c) => c.id === o.crowd)
          const name = (o.who && whoName(o.who)) || id
          const tone = o.normal ? 'text-ink-4' : v.mode === 'deny' && o.score >= v.deny ? 'text-bad' : o.score >= v.log ? 'text-warn' : 'text-ink-2'
          return (
            <li key={o.id} className="flex gap-4 border-b border-fill/[.07] py-3.5">
              <span className={`w-9 shrink-0 text-right text-[22px] font-bold leading-7 tabular-nums tracking-[-0.02em] ${tone}`}>{o.score}</span>
              <div className="min-w-0 flex-1">
                <p className="truncate text-[15px] leading-7">{kind === 'ip' ? <Mono>{id}</Mono> : name}</p>
                {o.why.map((r) => (
                  <p key={r.about} className="text-[13px] leading-5 text-ink-2 first-letter:uppercase">{said(r, o.grouped)}</p>
                ))}
                <p className="text-[13px] leading-5 text-ink-3">
                  {[plural(o.requests, tr('solicitud', 'request'), tr('solicitudes', 'requests')), o.stopped > 0 && tr(`${number(o.stopped)} rechazadas`, `${number(o.stopped)} rejected`), Date.now() - o.at < 3_600_000 ? tr('en esta hora', 'this hour') : ago(o.at)].filter(Boolean).join(' · ')}
                </p>
                {crowd && (
                  <p className="text-[13px] leading-5 text-ink-3">
                    {tr('Grupo: ', 'Group: ')}
                    <button type="button" onClick={() => onCrowd(crowd.id)} className="text-ink-2 underline decoration-fill/30 underline-offset-2 hover:text-ink">{crowdName(crowd, groups!.crowds)}</button>
                  </p>
                )}
                <div className="-ml-2.5 flex flex-wrap items-center">
                  <TextButton onClick={() => onStream(kind === 'ip' ? { ip: id } : kind === 'user' ? { user: id } : { customer: id })}>{tr('Ver solicitudes', 'See requests')}</TextButton>
                  <TextButton edits onClick={() => void save('set-normal', { id: o.id, on: !o.normal }, o.normal ? tr(`${name} se vuelve a señalar`, `${name} can be pointed at again`) : tr(`${name} ya no se señala`, `${name} is no longer pointed at`))}>
                    {o.normal ? tr('Ya no es normal', 'Not normal anymore') : tr('Es normal', 'It is normal')}
                  </TextButton>
                  {!o.normal && (
                    <TextButton
                      edits
                      tone="bad"
                      onClick={() =>
                        void (kind === 'ip'
                          ? save('block', { ip: id, minutes: 1440, note: tr('Comportamiento raro', 'Odd behavior') }, tr(`${name} bloqueada 24 horas`, `${name} blocked for 24 hours`))
                          : save('block-account', { by: kind as By, id, name: o.who && (kind === 'user' ? o.who.userName : o.who.customerName), minutes: 1440, ips: false, note: tr('Comportamiento raro', 'Odd behavior') }, tr(`${name} no entra por 24 horas`, `${name} is kept out for 24 hours`)))
                      }
                    >
                      {tr('Bloquear 24 h', 'Block 24 h')}
                    </TextButton>
                  )}
                </div>
              </div>
            </li>
          )
        })}
        {!list.length && <li className="py-3.5 text-[14px] text-ink-4">{tr('Nadie se ha salido de lo normal', 'Nobody has strayed from the usual')}</li>}
      </ul>
    </section>
  )
}
