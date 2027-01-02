import { useState } from 'react'
import { many, type Failure, type Find, type Project, type TrafficDetail } from '../api'
import { arrange, HeadCell, useView, ViewChips, type Head } from '../columns'
import { download, isoDate } from '../csv'
import { deviceName, ago, country, fullDate, millis, number, percent } from '../format'
import { barDate, CARD, Download, Field, Flag, Metrics, type Metric, Mono, PageTitle, Segmented, Status, TextButton, Title, Tops, useLoad } from '../kit'
import { Accounts } from './Accounts'
import { Decide } from '../decide'
import { tr } from '../lang'
import { IpScore } from '../reputation'

const PERIODS = [
  [1, '1 h'],
  [24, '24 h'],
  [168, tr('7 días', '7 days')],
  [720, tr('30 días', '30 days')],
] as const
/** Rutas antes de «Ver las…» */
const FEW = 10
type Row = TrafficDetail['routes'][number]
const some = (n: number) => [n ? 'yes' : 'no']
const YES_NO = { list: ['yes', 'no'], name: (id: string) => (id === 'yes' ? tr('Con errores', 'With errors') : tr('Sin errores', 'No errors')) }
const HEADS: Head<Row>[] = [
  { id: 'route', label: tr('Ruta', 'Route'), by: (r) => r.route.slice(r.route.indexOf(' ') + 1), of: (r) => [r.route.slice(0, r.route.indexOf(' '))], name: (m) => (m === '*' ? tr('Todos', 'All') : m) },
  { id: 'count', label: tr('Solicitudes', 'Requests'), right: true, by: (r) => r.count, order: 'number' },
  { id: 'bad', label: '4xx', right: true, by: (r) => r.bad, order: 'number', of: (r) => some(r.bad), ...YES_NO },
  { id: 'errors', label: '5xx', right: true, by: (r) => r.errors, order: 'number', of: (r) => some(r.errors), ...YES_NO },
  { id: 'ms', label: tr('Promedio', 'Average'), right: true, by: (r) => r.ms, order: 'number' },
  { id: 'max', label: tr('Máximo', 'Maximum'), right: true, by: (r) => r.max, order: 'number' },
]


/** Qué contesta la app: volumen, errores, tiempos y rutas. */
export function TrafficPage({ project, onFind }: { project: Project; onFind: (f: Find) => void }) {
  const [hours, setHours] = useState<number>(24)
  const { value: d, error } = useLoad<TrafficDetail>('traffic', { app: project.id, hours })
  const title = (
    <PageTitle right={<Segmented label={tr('Período', 'Period')} options={PERIODS} value={hours} onChange={setHours} />}>
      {tr('Tráfico', 'Traffic')}
    </PageTitle>
  )
  if (!d)
    return (
      <>
        {title}
        <Status loading error={error} empty={null} />
      </>
    )
  const [ok, moved, bad, errors] = d.status
  const answered = ok + moved + bad + errors
  const when = barDate(d.from, d.step)
  const metrics: Metric[] = [
    {
      id: 'requests',
      label: tr('Solicitudes', 'Requests'),
      value: number(d.requests),
      detail: d.unique > 0 ? tr(`${number(d.unique)} IP distintas`, `${number(d.unique)} unique IPs`) : '',
      bars: d.series.map((s) => ({ value: s.requests, text: number(s.requests) })),
      when,
      color: 'bg-bar',
    },
  ]
  if (project.proxied)
    metrics.push(
      {
        id: 'errors',
        label: tr('Errores 5xx', '5xx errors'),
        value: number(errors),
        detail: tr(`${percent(errors, answered)} del total`, `${percent(errors, answered)} of the total`),
        bars: d.series.map((s) => ({ value: s.errors, text: number(s.errors) })),
        when,
        color: 'bg-warn',
      },
      {
        id: 'time',
        label: tr('Tiempo típico', 'Typical time'),
        value: millis(d.p50),
        detail: tr(`Promedio ${millis(d.ms)} · 95 % < ${millis(d.p95)}`, `Average ${millis(d.ms)} · 95% < ${millis(d.p95)}`),
        bars: d.series.map((s) => ({ value: s.ms ?? 0, text: millis(s.ms) })),
        when,
        color: 'bg-fill/35',
      },
    )
  const side = project.proxied && answered > 0
  return (
    <>
      {title}
      <div className={`mt-6 grid gap-5 ${side ? 'lg:grid-cols-[minmax(0,1fr)_320px]' : ''}`}>
        <Metrics label={tr('Volumen, errores y tiempo', 'Volume, errors and time')} list={metrics} />
        {side && <Answers status={d.status} total={answered} />}
      </div>
      <RouteTable app={project.id} onFind={onFind} routes={d.routes} proxied={project.proxied} />
      {project.proxied && <Failures app={project.id} list={d.failures} />}
      <section className="mt-14">
        <Title>{tr('De dónde llega', 'Where it comes from')}</Title>
        <div className="mt-5 grid gap-x-12 gap-y-9 md:grid-cols-3">
          <Tops title="IP" items={d.ips.map((i) => ({ id: i.name, label: <Mono>{i.name}</Mono>, count: i.count }))} onPick={(ip) => onFind({ ip })} action={(ip) => <Decide ip={ip} />} />
          <Tops
            title={tr('Países', 'Countries')}
            items={d.countries.map((c) => ({ id: c.name, label: <><Flag cc={c.name} /> <span className="pl-1.5">{country(c.name)}</span></>, count: c.count }))}
            onPick={(cc) => onFind({ cc })}
          />
          <Tops title={tr('Equipos', 'Devices')} onPick={(device) => onFind({ device })} items={d.clients.map((c) => ({ id: c.name, label: deviceName(c.name), count: c.count }))} />
        </div>
      </section>
      {project.identity && !project.private && <Accounts app={project.id} onFind={onFind} />}
    </>
  )
}

const ANSWERS = [
  [tr('Bien', 'OK'), '2xx', 'bg-good'],
  [tr('Redirige', 'Redirect'), '3xx', 'bg-fill/35'],
  [tr('Error de quien pide', 'Client error'), '4xx', 'bg-fill/60'],
  [tr('Error de la app', 'App error'), '5xx', 'bg-warn'],
] as const

/** Qué contestó la app, al lado de las cifras. */
function Answers({ status, total }: { status: number[]; total: number }) {
  return (
    <section className={`${CARD} flex flex-col`}>
      <div className="border-b border-fill/[.09] px-5 pb-5 pt-4">
        <h2 className="text-[17px] font-semibold tracking-[-0.01em]">{tr('Respuestas', 'Responses')}</h2>
        <p className="text-[13px] text-ink-3">{tr(`${number(total)} contestadas`, `${number(total)} answered`)}</p>
        <div aria-hidden className="mt-4 flex h-2.5 gap-[2px] overflow-hidden rounded-full">
          {ANSWERS.map(([, code, color], i) => (status[i] ? <span key={code} className={`min-w-1 ${color}`} style={{ flexGrow: status[i] }} /> : null))}
        </div>
      </div>
      <dl className="flex flex-1 flex-col px-5 py-2.5">
        {ANSWERS.map(([label, code, color], i) => (
          <div key={code} className="flex min-h-12 flex-1 items-center gap-3">
            <i aria-hidden className={`h-2 w-2 shrink-0 rounded-full ${color}`} />
            <dt className="min-w-0 flex-1 text-[13.5px] leading-5">
              {label}
              <span className="block text-[12.5px] leading-[18px] text-ink-3">{code}</span>
            </dt>
            <dd className="text-right text-[13.5px] tabular-nums leading-5">
              {number(status[i] ?? 0)}
              <span className="block text-[12.5px] leading-[18px] text-ink-3">{percent(status[i] ?? 0, total)}</span>
            </dd>
          </div>
        ))}
      </dl>
    </section>
  )
}

function RouteTable({ app, onFind, routes, proxied }: { app: string; onFind: (f: Find) => void; routes: TrafficDetail['routes']; proxied: boolean }) {
  const view = useView('traffic', 'count')
  const [q, setQ] = useState('')
  const [all, setAll] = useState(false)
  const mine = routes.filter((r) => r.route.toLowerCase().includes(q.trim().toLowerCase())).sort((a, b) => b.count - a.count)
  const heads = proxied ? HEADS : HEADS.slice(0, 2)
  const found = arrange(view, heads, mine)
  const hidden = many(view.hidden)
  const columns = heads.filter((h) => !hidden.includes(h.id))
  /** Se miran los errores: al tocar una ruta se abren esos */
  const errors = ['bad', 'errors'].some((id) => view.sort?.id === id || view.only[id] === 'yes')
  const shown = all ? found : found.slice(0, FEW)
  const max = Math.max(1, ...found.map((r) => r.count))
  return (
    <section className="mt-14">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <Title>{tr('Rutas', 'Routes')}</Title>
        <Field type="search" className="flex-1 !text-[14px]" placeholder={tr('Buscar', 'Search')} value={q} onChange={(e) => setQ(e.target.value)} />
        <Download
          disabled={!found.length}
          onClick={() =>
            download(
              tr(`trafico-rutas-${app}`, `traffic-routes-${app}`),
              [tr('Ruta', 'Route'), tr('Solicitudes', 'Requests'), '4xx', '5xx', tr('Promedio ms', 'Average ms'), tr('Máximo ms', 'Maximum ms')],
              found.map((r) => [r.route, r.count, r.bad, r.errors, r.ms, r.max]),
            )
          }
        />
      </div>
      {Object.keys(view.only).length > 0 && <div className="mt-3 flex flex-wrap items-center gap-1.5"><ViewChips view={view} heads={heads} /></div>}
      <div className="mt-3 overflow-x-auto">
        <table className="w-full text-[13px]">
          <thead>
            <tr className="text-right text-[12.5px] text-ink-3 [&>th]:py-2 [&>th]:pl-6 [&>th]:font-normal">
              {/* en celular la tabla se desplaza: así el nombre se alcanza a leer */}
              {columns.map((h) => <HeadCell key={h.id} h={h} heads={heads} view={view} rows={mine} stays={h.id === 'route'} className={h.id === 'route' ? '!pl-3 text-left' : ''} inner={h.id === 'route' ? 'max-sm:mr-[170px]' : ''} />)}
            </tr>
          </thead>
          <tbody>
            {shown.map((r) => (
              <tr
                key={r.route}
                onClick={() => onFind({ route: r.route, show: errors ? 'errors' : 'all' })}
                className="group cursor-pointer text-right [&>td]:whitespace-nowrap transition-colors hover:bg-fill/[.03] [&>td]:h-11 [&>td]:pl-6"
              >
                <td className="relative w-full max-w-0 truncate !pl-3 text-left" title={r.route}>
                  <span aria-hidden className="absolute inset-y-0.5 left-0 rounded-[8px] bg-fill/[.07]" style={{ width: `${(r.count / max) * 100}%` }} />
                  <span className="relative">
                    <RouteName route={r.route} />
                  </span>
                </td>
                {columns.slice(1).map(({ id }) => (
                  <td key={id} className={id === 'bad' ? (errors && r.bad ? 'text-ink' : 'text-ink-3') : id === 'errors' ? (r.errors ? 'text-warn' : 'text-ink-3') : id === 'max' ? 'text-ink-3' : ''}>
                    {id === 'count' ? number(r.count) : id === 'bad' ? (r.bad ? number(r.bad) : '—') : id === 'errors' ? (r.errors ? number(r.errors) : '—') : millis(id === 'ms' ? r.ms : r.max)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {!found.length && <p className="py-4 text-[14px] text-ink-4">{tr('Nada coincide', 'No matches')}</p>}
      {found.length > FEW && (
        <div className="mt-2 text-center">
          <TextButton tone="accent" onClick={() => setAll(!all)}>
            {all ? tr('Ver menos', 'See less') : tr(`Ver las ${number(found.length)}`, `See all ${number(found.length)}`)}
          </TextButton>
        </div>
      )}
    </section>
  )
}

export function RouteName({ route }: { route: string }) {
  const [method, path] = [route.slice(0, route.indexOf(' ')), route.slice(route.indexOf(' ') + 1)]
  return (
    <Mono>
      <span className="text-ink-3">{method === '*' ? tr('TODOS', 'ALL') : method}</span> {path}
    </Mono>
  )
}

function Failures({ app, list }: { app: string; list: Failure[] }) {
  const [all, setAll] = useState(false)
  return (
    <section className="mt-14">
      <div className="flex items-center justify-between">
        <Title>{tr('Últimos errores', 'Latest errors')}</Title>
        <Download
          disabled={!list.length}
          onClick={() =>
            download(
              tr(`errores-${app}`, `errors-${app}`),
              [tr('Fecha', 'Date'), 'IP', tr('Método', 'Method'), 'URL', tr('Respuesta', 'Response'), tr('Milisegundos', 'Milliseconds')],
              list.map((f) => [isoDate(f.at), f.ip, f.method, f.url, f.status, f.ms]),
            )
          }
        />
      </div>
      <div className="mt-3">
        {(all ? list : list.slice(0, 6)).map((f, i) => (
          <div key={i} className="-mx-3 flex h-11 items-center gap-4 rounded-[10px] px-3">
            <span className="w-9 text-[14px] font-semibold text-warn">{f.status}</span>
            <span className="min-w-0 flex-1 truncate text-[13px]" title={f.url}>
              <RouteName route={`${f.method} ${f.url}`} />
            </span>
            <span className="text-[12.5px] text-ink-3 max-sm:hidden">
              <Mono>{f.ip}</Mono> <IpScore ip={f.ip} className="pl-1" />
            </span>
            <span className="w-14 text-right text-[12.5px] text-ink-3">{millis(f.ms)}</span>
            <span className="w-24 text-right text-[12.5px] text-ink-3 max-sm:w-16" title={fullDate(f.at)}>
              {ago(f.at)}
            </span>
            <Decide ip={f.ip} />
          </div>
        ))}
        {!list.length && <p className="text-[14px] text-ink-4">{tr('Sin errores 5xx', 'No 5xx errors')}</p>}
        {list.length > 6 && (
          <div className="mt-2 text-center">
            <TextButton tone="accent" onClick={() => setAll(!all)}>
              {all ? tr('Ver menos', 'See less') : tr(`Ver los ${number(list.length)}`, `See all ${number(list.length)}`)}
            </TextButton>
          </div>
        )}
      </div>
    </section>
  )
}
