import { useState, type ReactNode } from 'react'
import { stops, type Attack, type Overview as Data, type Project, type Rules, type Search, type TrafficDetail } from '../api'
import type { Tab } from '../App'
import { ACTIONS, ago, country, kindName, millis, number, percent, plural } from '../format'
import { barDate, Bars, type Bar, Flag, Heading, Ip, Mono, MODES, PageTitle, Segmented, Status, TextButton, useLoad } from '../kit'
import { KindIcon } from '../KindIcon'
import { Score } from './Score'
import { tr } from '../lang'

const PERIODS = [
  [24, '24 h'],
  [168, tr('7 días', '7 days')],
  [720, tr('30 días', '30 days')],
] as const

/** Cómo está el proyecto de un vistazo: si está protegido, qué pasó y qué ha cambiado. */
export function Overview({ project, reload, find, onTab }: { project: Project; reload: () => Promise<void>; find: (s: Partial<Search>) => void; onTab: (tab: Tab) => void }) {
  const app = project.id
  const [hours, setHours] = useState<number>(24)
  const [metric, setMetric] = useState('requests')
  const [at, setAt] = useState<number | null>(null)
  const { value: d, error } = useLoad<Data>('overview', { app, hours })
  const { value: t } = useLoad<TrafficDetail>('traffic', { app, hours })
  const { value: rules, reload: reloadRules } = useLoad<Rules>('rules', { app })
  const period = <Segmented label={tr('Período', 'Period')} options={PERIODS} value={hours} onChange={(h) => (setHours(h), setAt(null))} />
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
      label: tr('Solicitudes', 'Requests'),
      value: number(d.total.requests),
      detail: [d.total.requests > 0 && tr(`${percent(d.total.requests - d.total.stopped, d.total.requests)} permitidas`, `${percent(d.total.requests - d.total.stopped, d.total.requests)} allowed`), changed(d.total.requests, d.before.requests)].filter(Boolean).join(' · '),
      bars: d.series.map((s) => ({ value: s.requests, text: number(s.requests) })),
      when: barDate(d.from, d.step),
      color: 'bg-bar',
    },
    {
      id: 'stopped',
      label: tr('Detenidas', 'Stopped'),
      value: number(d.total.stopped),
      detail: [percent(d.total.stopped, d.total.requests), changed(d.total.stopped, d.before.stopped)].filter(Boolean).join(' · '),
      bars: d.series.map((s) => ({ value: s.stopped, text: number(s.stopped) })),
      when: barDate(d.from, d.step),
      color: 'bg-bad',
    },
  ]
  if (!project.proxied)
    metrics.push({
      id: 'attacks',
      label: tr('Ataques', 'Attacks'),
      value: number(d.total.attacks),
      detail: changed(d.total.attacks, d.before.attacks),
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
        detail: t ? percent(t.status[3], answered) : '',
        bars: t?.series.map((s) => ({ value: s.errors, text: number(s.errors) })) ?? [],
        when,
        color: 'bg-bad',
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
  const now = metrics.find((m) => m.id === metric) ?? metrics[0]!
  return (
    <>
      <PageTitle right={period} beside={rules && <Score project={project} rules={rules} reload={() => Promise.all([reloadRules(), reload()])} find={find} onRules={() => onTab('reglas')} />}>
        {tr('Resumen', 'Overview')}
      </PageTitle>
      <Health project={project} blocks={d.blocks} attacks={d.total.attacks} onBlocks={() => find({ action: 'now' })} />
      <Alerts project={project} rules={rules} traffic={t} onTab={onTab} />

      <section className="mt-7 overflow-hidden rounded-[20px] shadow-[inset_0_0_0_1px_var(--edge)]">
        <div role="tablist" className={`grid grid-cols-2 border-b border-fill/[.09] ${project.proxied ? 'sm:grid-cols-4' : 'sm:grid-cols-3'}`}>
          {metrics.map((m) => {
            const on = m === now
            const bar = on && at !== null ? m.bars[at] : undefined
            return (
              <button
                key={m.id}
                type="button"
                role="tab"
                aria-selected={on}
                onClick={() => (setMetric(m.id), setAt(null))}
                className={`relative min-w-0 px-5 pb-4 pt-4 text-left transition-colors ${on ? '' : 'hover:bg-fill/[.03]'}`}
              >
                <span className={`block text-[13px] ${on ? 'font-medium text-ink' : 'text-ink-3'}`}>{m.label}</span>
                {/* al pasar por una barra, la cifra es la de esa barra */}
                <span className="block text-[26px] font-bold leading-9 tracking-[-0.03em]">{bar ? bar.text : m.value}</span>
                <span className="block min-h-5 truncate text-[12.5px] leading-5 text-ink-3">{bar ? m.when(at!) : m.detail}</span>
                {on && <i aria-hidden className="absolute inset-x-5 bottom-0 h-0.5 rounded-full bg-ink" />}
              </button>
            )
          })}
        </div>
        <div className="px-5 pb-4 pt-5">
          <Bars bare axis key={now.id} label={now.label} value={now.value} bars={now.bars} at={at} onAt={setAt} when={now.when} color={now.color} height={150} />
        </div>
      </section>

      <div className="mt-9 grid gap-x-12 gap-y-9 md:grid-cols-2">
        <section>
          <More title={tr('Últimos ataques', 'Latest attacks')} onClick={() => onTab('ataques')} />
          <div className="mt-2 border-t border-fill/[.09]">
            {d.recent.slice(0, 5).map((e) => (
              <Recent key={e.id} e={e} onOpen={() => find({ q: e.ip || e.rule })} />
            ))}
            {!d.recent.length && <p className="py-3 text-[14px] text-ink-4">{tr('Ninguno', 'None')}</p>}
          </div>
        </section>
        <Breakdown d={d} find={find} />
      </div>

      <section className="mt-9">
        <More title={tr('Protección', 'Protection')} onClick={() => onTab('reglas')} />
        <dl className="mt-2 grid grid-cols-2 gap-x-8 gap-y-4 border-t border-fill/[.09] pt-4 sm:grid-cols-4">
          {rules && <Protection project={project} rules={rules} />}
        </dl>
      </section>
    </>
  )
}

type Metric = { id: string; label: string; value: string; detail: string; bars: Bar[]; when: (i: number) => string; color: string }

/** Cuánto cambió frente al período anterior. */
function changed(now: number, before: number) {
  if (!before) return ''
  const change = Math.round((now / before - 1) * 100)
  return Math.abs(change) < 1 ? tr('igual que antes', 'same as before') : `${change > 0 ? '↑' : '↓'} ${number(Math.abs(change))}${tr(' %', '%')}`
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
    ip: d.ips.map((i) => ({ id: i.ip, label: <Mono>{i.ip}</Mono> as ReactNode, count: i.count, go: { q: i.ip } })),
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
      <div className="-my-1.5 flex min-h-8 items-center justify-between gap-3">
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
      <ul className="mt-2 space-y-1 border-t border-fill/[.09] pt-2">
        {rows.map((r) => (
          <li key={r.id}>
            <button
              type="button"
              onClick={() => find(r.go)}
              className="relative flex h-[46px] w-full items-center gap-3 overflow-hidden rounded-[8px] px-3 text-left text-[14px] transition-colors hover:bg-fill/[.03]"
            >
              <span aria-hidden className="absolute inset-y-0 left-0 rounded-[8px] bg-fill/[.07]" style={{ width: `${(r.count / max) * 100}%` }} />
              <span className="relative min-w-0 flex-1 truncate">{r.label}</span>
              <span className="relative text-[13px] tabular-nums text-ink-3">{number(r.count)}</span>
            </button>
          </li>
        ))}
        {!rows.length && <li className="py-1 text-[14px] text-ink-4">{tr('Nada', 'Nothing')}</li>}
      </ul>
    </section>
  )
}

function Health({ project: p, blocks, attacks, onBlocks }: { project: Project; blocks: number; attacks: number; onBlocks: () => void }) {
  const [dot, title] =
    stops(p.mode)
      ? ['bg-good', tr('Protegido', 'Protected')]
      : p.mode === 'monitor'
        ? ['bg-warn', tr('Solo registra: no detiene nada', 'Logging only: nothing is stopped')]
        : ['bg-bad', tr('Sin protección', 'Not protected')]
  return (
    <p className="mt-2 flex flex-wrap items-center gap-x-2 text-[14px] text-ink-3">
      <i aria-hidden className={`h-2 w-2 rounded-full ${dot}`} />
      <span className="text-ink">{title}</span>
      {`· ${attacks ? plural(attacks, tr('ataque', 'attack'), tr('ataques', 'attacks')) : tr('Sin ataques', 'No attacks')}`}
      <button type="button" disabled={!blocks} onClick={onBlocks} className="transition-colors enabled:hover:text-accent">
        {tr(`· ${plural(blocks, 'IP bloqueada', 'IP bloqueadas')} ahora`, `· ${plural(blocks, 'blocked IP', 'blocked IPs')} now`)}
      </button>
    </p>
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
  // con muy pocas, una sola falla ya sería un porcentaje alto
  if (p.proxied && errors >= 20 && errors / answered >= 0.05)
    list.push(['bg-bad', tr(`La app falla en el ${percent(errors, answered)} de las solicitudes`, `The app fails on ${percent(errors, answered)} of requests`), 'trafico'])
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
            className={`flex min-h-10 w-full items-center gap-2.5 rounded-[12px] px-4 py-2 text-left text-[13.5px] transition-opacity hover:opacity-80 ${dot === 'bg-bad' ? 'bg-bad/10' : 'bg-warn/10'}`}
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

const More = ({ title, onClick }: { title: string; onClick: () => void }) => (
  <div className="-my-1.5 flex items-center justify-between">
    <Heading>{title}</Heading>
    <TextButton tone="accent" onClick={onClick}>
      {tr('Ver', 'View')}
    </TextButton>
  </div>
)

const Recent = ({ e, onOpen }: { e: Attack; onOpen: () => void }) => (
  <button type="button" onClick={onOpen} className="flex w-full items-center gap-4 border-b border-fill/[.07] py-2.5 text-left transition-colors hover:bg-fill/[.025]">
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
    [tr('Máximo por minuto e IP', 'Limit per minute and IP'), ...((of('flood')?.mode === 'off' ? [tr('Sin límite', 'No limit'), 'bg-fill/25'] : [number(p.flood_per_minute), 'bg-good']) as [string, string])],
    [tr('Países', 'Countries'), open ? tr('Entran todos', 'All allowed') : plural(countries.length, tr('elegido', 'chosen'), tr('elegidos', 'chosen')), open ? 'bg-fill/25' : 'bg-good'],
    ['Tor', ...state(of('tor')?.mode)],
    ['VPN', ...state(of('vpn')?.mode)],
    [tr('Reglas tuyas', 'Your rules'), active ? plural(active, tr('activa', 'active'), tr('activas', 'active')) : tr('Ninguna', 'None'), active ? 'bg-good' : 'bg-fill/25'],
    ...(off ? [[tr('Reglas que no detienen', 'Rules not stopping'), number(off), 'bg-warn'] as [string, string, string]] : []),
  ]
  return rows.map(([name, value, dot]) => (
    <div key={name} className="min-w-0">
      <dt className="truncate text-[12.5px] leading-5 text-ink-3">{name}</dt>
      <dd className="flex items-center gap-2 text-[14px] leading-6">
        <i aria-hidden className={`h-1.5 w-1.5 shrink-0 rounded-full ${dot}`} />
        {value}
      </dd>
    </div>
  ))
}
