import { useState, type ReactNode } from 'react'
import { stops, type Attack, type Overview as Data, type Project, type Rules, type Search, type TrafficDetail } from '../api'
import type { Tab } from '../App'
import { ACTIONS, ago, country, floodLimit, kindName, millis, number, percent, plural } from '../format'
import { barDate, CARD, Flag, Heading, Ip, Metrics, type Metric, Mono, MODES, PageTitle, Segmented, Status, TextButton, Title, useLoad } from '../kit'
import { Decide } from '../decide'
import { KindIcon } from '../KindIcon'
import { Score } from './Score'
import { tr } from '../lang'
import { IpScore } from '../reputation'

const PERIODS = [
  [24, '24 h'],
  [168, tr('7 días', '7 days')],
  [720, tr('30 días', '30 days')],
] as const

/** Cómo está el proyecto de un vistazo: el tráfico, qué tan protegido está y los ataques. */
export function Overview({ project, reload, find, onTab }: { project: Project; reload: () => Promise<void>; find: (s: Partial<Search>) => void; onTab: (tab: Tab) => void }) {
  const app = project.id
  const [hours, setHours] = useState<number>(24)
  const { value: d, error } = useLoad<Data>('overview', { app, hours })
  const { value: t } = useLoad<TrafficDetail>('traffic', { app, hours })
  const { value: rules, reload: reloadRules } = useLoad<Rules>('rules', { app })
  const period = <Segmented label={tr('Período', 'Period')} options={PERIODS} value={hours} onChange={setHours} />
  if (!d)
    return (
      <>
        <PageTitle right={period}>{tr('Resumen', 'Overview')}</PageTitle>
        <Status loading error={error} empty={null} />
      </>
    )
  const answered = t ? t.status.reduce((a, b) => a + b, 0) : 0
  const metrics: Metric[] = [
    {
      id: 'requests',
      pick: true,
      label: tr('Solicitudes', 'Requests'),
      value: number(d.total.requests),
      change: changed(d.total.requests, d.before.requests),
      detail: d.total.requests > 0 ? tr(`${percent(d.total.requests - d.total.stopped, d.total.requests)} permitidas`, `${percent(d.total.requests - d.total.stopped, d.total.requests)} allowed`) : '',
      bars: d.series.map((s) => ({ value: s.requests, text: number(s.requests) })),
      when: barDate(d.from, d.step),
      color: 'bg-bar',
    },
    {
      id: 'stopped',
      pick: true,
      label: tr('Detenidas', 'Stopped'),
      value: number(d.total.stopped),
      change: changed(d.total.stopped, d.before.stopped),
      detail: tr(`${percent(d.total.stopped, d.total.requests)} del total`, `${percent(d.total.stopped, d.total.requests)} of the total`),
      bars: d.series.map((s) => ({ value: s.stopped, text: number(s.stopped) })),
      when: barDate(d.from, d.step),
      color: 'bg-bad',
    },
  ]
  if (!project.proxied)
    metrics.push({
      id: 'attacks',
      pick: true,
      label: tr('Ataques', 'Attacks'),
      value: number(d.total.attacks),
      change: changed(d.total.attacks, d.before.attacks),
      detail: '',
      bars: d.series.map((s) => ({ value: s.attacks, text: number(s.attacks) })),
      when: barDate(d.from, d.step),
      color: 'bg-bad',
    })
  else {
    const when = t ? barDate(t.from, t.step) : () => ''
    metrics.push(
      {
        id: 'errors',
        label: tr('Errores 5xx', '5xx errors'),
        value: t ? number(t.status[3]) : '…',
        detail: t ? tr(`${percent(t.status[3], answered)} del total`, `${percent(t.status[3], answered)} of the total`) : '',
        bars: t?.series.map((s) => ({ value: s.errors, text: number(s.errors) })) ?? [],
        when,
        color: 'bg-warn',
      },
      {
        id: 'time',
        label: tr('Tiempo típico', 'Typical time'),
        value: t ? millis(t.p50) : '…',
        detail: t ? tr(`95 % en menos de ${millis(t.p95)}`, `95% under ${millis(t.p95)}`) : '',
        bars: t?.series.map((s) => ({ value: s.ms ?? 0, text: millis(s.ms) })) ?? [],
        when,
        color: 'bg-fill/35',
      },
    )
  }
  return (
    <>
      <PageTitle right={period}>{tr('Resumen', 'Overview')}</PageTitle>
      <Alerts project={project} rules={rules} traffic={t} onTab={onTab} />

      <div className="mt-6 grid gap-5 lg:grid-cols-[minmax(0,1fr)_320px]">
        <Metrics label={tr('Tráfico', 'Traffic')} list={metrics} onPick={d.spans ? (i) => find({ at: `${d.from + i * d.step}-${d.from + (i + 1) * d.step}` }) : undefined} />

        <section aria-label={tr('Protección', 'Protection')} className={`${CARD} flex min-w-0 flex-col`}>
          {rules && (
            <>
              <Score project={project} rules={rules} reload={() => Promise.all([reloadRules(), reload()])} find={find} onRules={() => onTab('reglas')} state={<State project={project} />} />
              <dl className="grid gap-x-10 border-t border-fill/[.09] px-5 py-2.5 sm:max-lg:grid-cols-2">
                <Protection project={project} rules={rules} />
              </dl>
              <button type="button" onClick={() => onTab('reglas')} className="mt-auto border-t border-fill/[.09] px-5 py-3 text-left text-[13px] font-medium text-accent transition-colors hover:bg-fill/[.03]">
                {tr('Ver las reglas', 'See the rules')}
              </button>
            </>
          )}
        </section>
      </div>

      <section className="mt-12">
        <div className="flex flex-wrap items-center justify-between gap-x-4">
          <Title>{tr('Ataques', 'Attacks')}</Title>
          <TextButton tone="accent" onClick={() => onTab('ataques')}>
            {tr('Ver todos', 'See all')}
          </TextButton>
        </div>
        <p className="text-[14px] text-ink-3">
          {d.total.attacks ? tr(`${number(d.total.attacks)} en este período`, `${number(d.total.attacks)} in this period`) : tr('Ninguno en este período', 'None in this period')}
          {' · '}
          <button type="button" disabled={!d.blocks} onClick={() => find({ action: 'now' })} className="transition-colors enabled:hover:text-accent">
            {tr(`${plural(d.blocks, 'IP bloqueada', 'IP bloqueadas')} ahora`, `${plural(d.blocks, 'blocked IP', 'blocked IPs')} now`)}
          </button>
        </p>
        <div className="mt-6 grid gap-x-14 gap-y-9 lg:grid-cols-2">
          <section className="min-w-0">
            <div className="flex h-8 items-center">
              <Heading>{tr('Los últimos', 'Latest')}</Heading>
            </div>
            <div className="mt-1">
              {d.recent.slice(0, 5).map((e) => (
                <Recent key={e.id} e={e} onOpen={() => find({ q: e.ip || e.rule })} />
              ))}
              {!d.recent.length && <p className="py-3 text-[14px] text-ink-4">{tr('Ninguno', 'None')}</p>}
            </div>
          </section>
          <Breakdown d={d} find={find} />
        </div>
      </section>
    </>
  )
}

/** Cuánto cambió frente al período anterior. */
function changed(now: number, before: number) {
  if (!before) return ''
  const change = Math.round((now / before - 1) * 100)
  return Math.abs(change) < 1 ? tr('igual', 'same') : `${change > 0 ? '↑' : '↓'} ${number(Math.abs(change))}${tr(' %', '%')}`
}

/** De dónde y cómo atacan: una pregunta a la vez. */
function Breakdown({ d, find }: { d: Data; find: (s: Partial<Search>) => void }) {
  const [by, setBy] = useState<'kind' | 'ip' | 'path' | 'cc'>('kind')
  const views = {
    kind: d.kinds.map((k) => ({
      id: k.name,
      label: (
        <span className="flex items-center gap-2.5">
          <KindIcon kind={k.name} />
          <span className="truncate">{kindName(k.name)}</span>
        </span>
      ) as ReactNode,
      count: k.count,
      go: { kind: k.name },
    })),
    ip: d.ips.map((i) => ({ id: i.ip, label: <><Mono>{i.ip}</Mono> <IpScore ip={i.ip} className="pl-1" /></> as ReactNode, count: i.count, go: { q: i.ip } })),
    path: d.paths.map((p) => ({ id: p.name, label: <Mono>{p.name}</Mono> as ReactNode, count: p.count, go: { q: p.name } })),
    cc: d.countries.map((c) => ({
      id: c.name,
      label: (
        <>
          <Flag cc={c.name} /> <span className="pl-1.5">{country(c.name)}</span>
        </>
      ) as ReactNode,
      count: c.count,
      go: { cc: c.name },
    })),
  } satisfies Record<string, { id: string; label: ReactNode; count: number; go: Partial<Search> }[]>
  const rows = views[by].slice(0, 5)
  const max = Math.max(1, ...rows.map((r) => r.count))
  return (
    <section className="min-w-0">
      <div className="flex h-8 items-center justify-between gap-3">
        <Heading>{tr('Desglose', 'Breakdown')}</Heading>
        <div role="group" className="-mr-2 flex">
          {([
            ['kind', tr('Tipo', 'Type')],
            ['ip', 'IP'],
            ['path', tr('Ruta', 'Path')],
            ['cc', tr('País', 'Country')],
          ] as const).map(([id, label]) => (
            <button
              key={id}
              type="button"
              aria-pressed={by === id}
              onClick={() => setBy(id)}
              className={`h-8 rounded-md px-2 text-[13px] transition-colors ${by === id ? 'font-semibold text-ink' : 'text-ink-3 hover:text-ink'}`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>
      <ul className="mt-1 space-y-1">
        {rows.map((r) => (
          <li key={r.id} className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => find(r.go)}
              className="relative flex h-[50px] min-w-0 flex-1 items-center gap-3 overflow-hidden rounded-[8px] px-3 text-left text-[14px] transition-colors hover:bg-fill/[.03]"
            >
              <span aria-hidden className="absolute inset-y-0 left-0 rounded-[8px] bg-fill/[.07]" style={{ width: `${(r.count / max) * 100}%` }} />
              <span className="relative min-w-0 flex-1 truncate">{r.label}</span>
              <span className="relative text-[13px] tabular-nums text-ink-3">{number(r.count)}</span>
            </button>
            {by === 'ip' && <Decide ip={r.id} />}
          </li>
        ))}
        {!rows.length && <li className="py-1 text-[14px] text-ink-4">{tr('Nada', 'Nothing')}</li>}
      </ul>
    </section>
  )
}

function State({ project: p }: { project: Project }) {
  const [dot, title] = stops(p.mode) ? ['bg-good', tr('Protegido', 'Protected')] : p.mode === 'monitor' ? ['bg-warn', tr('Solo registra', 'Logging only')] : ['bg-bad', tr('Sin protección', 'Not protected')]
  return (
    <span className="flex items-center gap-2 text-[17px] font-semibold leading-6 tracking-[-0.01em]">
      {title}
      <i aria-hidden className={`h-2 w-2 rounded-full ${dot}`} />
    </span>
  )
}

/** Solo lo que pide hacer algo; si todo va bien no ocupa espacio. */
function Alerts({ project: p, rules, traffic: t, onTab }: { project: Project; rules: Rules | null; traffic: TrafficDetail | null; onTab: (tab: Tab) => void }) {
  const failing = rules?.custom.filter((c) => c.failing && c.mode !== 'off') ?? []
  const empty = rules?.rules.filter((r) => r.kind === 'origin' && r.mode !== 'off' && !r.size) ?? []
  const answered = t?.status.reduce((a, b) => a + b, 0) ?? 0
  const errors = t?.status[3] ?? 0
  const list: [string, string, Tab][] = []
  if (p.mode === 'off') list.push(['bg-bad', tr('Los ataques no se revisan en este proyecto', 'Attacks are not being checked on this project'), 'reglas'])
  if (p.mode === 'monitor') list.push(['bg-warn', tr('Solo registra: los ataques no se detienen', 'Logging only: attacks are not stopped'), 'reglas'])
  // con muy pocas, una sola falla ya sería un porcentaje alto
  if (p.proxied && errors >= 20 && errors / answered >= 0.05)
    list.push(['bg-warn', tr(`La app falla en el ${percent(errors, answered)} de las solicitudes`, `The app fails on ${percent(errors, answered)} of requests`), 'trafico'])
  if (p.identity?.failing)
    list.push(['bg-warn', tr(`No se sabe de quién es cada sesión: ${p.identity.message}`, `Sessions cannot be identified: ${p.identity.message}`), 'reglas'])
  for (const c of failing) list.push(['bg-warn', tr(`La regla «${c.name}» está fallando`, `The rule “${c.name}” is failing`), 'reglas'])
  for (const r of empty) list.push(['bg-warn', tr(`${r.about}: falta descargar la lista`, `${r.about}: the list has not been downloaded`), 'reglas'])
  if (!list.length) return null
  return (
    <ul className="mt-5 space-y-1.5">
      {list.map(([dot, text, tab]) => (
        <li key={text}>
          <button
            type="button"
            onClick={() => onTab(tab)}
            className={`flex min-h-10 w-full items-center gap-2.5 rounded-[12px] px-4 py-2 text-left text-[13.5px] transition-opacity hover:opacity-80 ${dot === 'bg-bad' ? 'soft bg-bad/10' : 'soft bg-warn/10'}`}
          >
            <i aria-hidden className={`h-1.5 w-1.5 shrink-0 rounded-full ${dot}`} />
            <span className="min-w-0 flex-1">{text}</span>
            <span className="text-ink-3">{tr('Revisar', 'Review')} ›</span>
          </button>
        </li>
      ))}
    </ul>
  )
}

const Recent = ({ e, onOpen }: { e: Attack; onOpen: () => void }) => (
  <div className="-mx-3 flex items-center rounded-[10px] pr-3 transition-colors hover:bg-fill/[.04]">
  <button type="button" onClick={onOpen} className="flex h-[54px] min-w-0 flex-1 items-center gap-4 rounded-[10px] pl-3 pr-2 text-left">
    <KindIcon kind={e.kind} className="-mr-1 h-[19px] w-[19px] text-ink-3" />
    <span className="min-w-0 flex-1">
      <span className="flex items-center gap-2.5 text-[14px] leading-5">
        {kindName(e.kind)}
        <span className="min-w-0 text-[13px] text-ink-3">{e.ip && <Ip ip={e.ip} nets={e.nets} agent={e.agent} />}</span>
      </span>
      <span className="block truncate font-mono text-[12px] leading-5 text-ink-3">{`${e.method} ${e.path}`}</span>
    </span>
    <span className="shrink-0 text-right text-[12.5px] leading-5 text-ink-3">
      <span className={`block ${ACTIONS[e.action].tone}`}>{ACTIONS[e.action].label}</span>
      {ago(e.at)}
    </span>
  </button>
  <Decide ip={e.ip} note={tr(`Por ${kindName(e.kind)}`, `For ${kindName(e.kind)}`)} />
  </div>
)

function Protection({ project: p, rules: { rules, custom, countries } }: { project: Project; rules: Rules }) {
  const of = (id: string) => rules.find((r) => r.id === id)
  const off = rules.filter((r) => r.instant !== undefined && !stops(r.mode)).length
  const active = custom.filter((c) => c.mode !== 'off').length
  const state = (mode?: string): [string, string] => [MODES.find(([m]) => m === mode)?.[1] ?? '—', mode === 'block' || mode === 'deny' ? 'bg-good' : mode === 'monitor' ? 'bg-warn' : 'bg-fill/25']
  const open = of('country')?.mode === 'off' || !countries.length
  const rows: [string, string, string][] = [
    [tr('Ataques en la dirección', 'Attacks in the URL'), ...state(p.mode)],
    ...(p.proxied ? [[tr('Ataques en los datos', 'Attacks in the data'), ...state(p.body)] as [string, string, string]] : []),
    [floodLimit(p.flood_by), ...((of('flood')?.mode === 'off' ? [tr('Sin límite', 'No limit'), 'bg-fill/25'] : [number(p.flood_per_minute), 'bg-good']) as [string, string])],
    [tr('Países', 'Countries'), open ? tr('Entran todos', 'All allowed') : plural(countries.length, tr('elegido', 'chosen'), tr('elegidos', 'chosen')), open ? 'bg-fill/25' : 'bg-good'],
    ['Tor', ...state(of('tor')?.mode)],
    ['VPN', ...state(of('vpn')?.mode)],
    [tr('Reglas tuyas', 'Your rules'), active ? plural(active, tr('activa', 'active'), tr('activas', 'active')) : tr('Ninguna', 'None'), active ? 'bg-good' : 'bg-fill/25'],
    ...(off ? [[tr('Reglas que no detienen', 'Rules not stopping'), number(off), 'bg-warn'] as [string, string, string]] : []),
  ]
  return rows.map(([name, value, dot]) => (
    <div key={name} className="flex h-8 min-w-0 items-center justify-between gap-3 text-[13px]">
      <dt className="truncate text-ink-3">{name}</dt>
      <dd className="flex shrink-0 items-center gap-2">
        <i aria-hidden className={`h-1.5 w-1.5 shrink-0 rounded-full ${dot}`} />
        {value}
      </dd>
    </div>
  ))
}
