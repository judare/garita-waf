import { useState } from 'react'
import type { Failure, Find, Project, TrafficDetail } from '../api'
import { download, isoDate } from '../csv'
import { deviceName, ago, country, fullDate, millis, number, percent } from '../format'
import { barDate, Bars, Download, Field, Flag, Figure, Heading, List, Mono, PageTitle, Ranking, Row, Segmented, Status, TextButton, useLoad } from '../kit'
import { Accounts } from './Accounts'
import { tr } from '../lang'

const PERIODS = [
  [1, '1 h'],
  [24, '24 h'],
  [168, tr('7 días', '7 days')],
  [720, tr('30 días', '30 days')],
] as const
const SORTS = [
  ['count', tr('Más usadas', 'Most used')],
  ['errors', tr('Con errores', 'With errors')],
  ['ms', tr('Más lentas', 'Slowest')],
] as const
type Sort = (typeof SORTS)[number][0]

/** 4xx y 5xx */
const failed = (r: { bad: number; errors: number }) => r.bad + r.errors

/** Qué contesta la app: volumen, errores, tiempos y rutas. */
export function TrafficPage({ project, onFind }: { project: Project; onFind: (f: Find) => void }) {
  const [hours, setHours] = useState<number>(24)
  const [at, setAt] = useState<number | null>(null)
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
  return (
    <>
      {title}
      <dl className="mt-7 flex flex-wrap gap-x-10 gap-y-4">
        <Figure label={tr('Solicitudes', 'Requests')} value={number(d.requests)} />
        {d.unique > 0 && <Figure label={tr('IP distintas', 'Unique IPs')} value={number(d.unique)} />}
        {project.proxied && (
          <>
            <Figure label={tr('Errores 5xx', '5xx errors')} value={number(errors)} tone={errors ? 'text-bad' : ''} />
            <Figure label={tr('Tasa de error', 'Error rate')} value={percent(errors, answered)} />
            <Figure label={tr('Tiempo típico', 'Typical time')} value={millis(d.p50)} />
            <Figure label={tr('El 95 % en menos de', '95% under')} value={millis(d.p95)} />
          </>
        )}
      </dl>
      <div className="mt-9 space-y-8">
        <Bars
          axis={!project.proxied}
          label={tr('Solicitudes', 'Requests')}
          value={number(d.requests)}
          bars={d.series.map((s) => ({ value: s.requests, text: number(s.requests) }))}
          at={at}
          onAt={setAt}
          when={when}
          color="bg-bar"
          height={130}
        />
        {project.proxied && (
          <>
            <Bars
              label={tr('Errores 5xx', '5xx errors')}
              value={number(errors)}
              bars={d.series.map((s) => ({ value: s.errors, text: number(s.errors) }))}
              at={at}
              onAt={setAt}
              when={when}
              color="bg-bad"
              height={56}
            />
            <Bars
              axis
              label={tr('Tiempo promedio', 'Average time')}
              value={millis(d.ms)}
              bars={d.series.map((s) => ({ value: s.ms ?? 0, text: millis(s.ms) }))}
              at={at}
              onAt={setAt}
              when={when}
              color="bg-fill/30"
              height={56}
            />
          </>
        )}
      </div>
      {project.proxied && answered > 0 && <Answers status={d.status} total={answered} />}
      <RouteTable app={project.id} onFind={onFind} routes={d.routes} proxied={project.proxied} />
      {project.identity && !project.private && <Accounts app={project.id} onFind={onFind} />}
      {project.proxied && <Failures app={project.id} list={d.failures} />}
      <div className="mt-12 grid gap-x-12 gap-y-10 md:grid-cols-3">
        <Ranking
          title={tr('IP con más solicitudes', 'Most active IPs')}
          items={d.ips.map((i) => ({ id: i.name, label: <Mono>{i.name}</Mono>, count: i.count }))}
          onPick={(ip) => onFind({ ip })}
        />
        <Ranking
          title={tr('Países', 'Countries')}
          items={d.countries.map((c) => ({ id: c.name, label: <><Flag cc={c.name} /> <span className="pl-1.5">{country(c.name)}</span></>, count: c.count }))}
          onPick={(cc) => onFind({ cc })}
        />
        <Ranking title={tr('Desde qué', 'From what')} onPick={(device) => onFind({ device })} items={d.clients.map((c) => ({ id: c.name, label: deviceName(c.name), count: c.count }))} />
      </div>
    </>
  )
}

const ANSWERS = [
  [tr('Bien', 'OK'), '2xx', 'bg-good'],
  [tr('Redirige', 'Redirect'), '3xx', 'bg-fill/35'],
  [tr('Error de quien pide', 'Client error'), '4xx', 'bg-warn'],
  [tr('Error de la app', 'App error'), '5xx', 'bg-bad'],
] as const

function Answers({ status, total }: { status: number[]; total: number }) {
  return (
    <section className="mt-12">
      <Heading>{tr('Respuestas', 'Responses')}</Heading>
      <div aria-hidden className="mt-3 flex h-2.5 gap-[2px] overflow-hidden rounded-full">
        {ANSWERS.map(([, code, color], i) =>
          status[i] ? <span key={code} className={`min-w-1 ${color}`} style={{ flexGrow: status[i] }} /> : null,
        )}
      </div>
      <dl className="mt-3 flex flex-wrap gap-x-8 gap-y-2 text-[13px]">
        {ANSWERS.map(([label, code, color], i) => (
          <div key={code} className="flex items-center gap-2">
            <i aria-hidden className={`h-2 w-2 rounded-full ${color}`} />
            <dt className="text-ink-3">
              {code} {label}
            </dt>
            <dd>
              {number(status[i] ?? 0)} <span className="text-ink-4">{percent(status[i] ?? 0, total)}</span>
            </dd>
          </div>
        ))}
      </dl>
    </section>
  )
}

function RouteTable({ app, onFind, routes, proxied }: { app: string; onFind: (f: Find) => void; routes: TrafficDetail['routes']; proxied: boolean }) {
  const [sort, setSort] = useState<Sort>('count')
  const [q, setQ] = useState('')
  const [all, setAll] = useState(false)
  const found = routes
    .filter((r) => r.route.toLowerCase().includes(q.trim().toLowerCase()) && (sort !== 'errors' || failed(r) > 0))
    .sort((a, b) => (sort === 'errors' ? failed(b) - failed(a) : (b[sort] ?? -1) - (a[sort] ?? -1)))
  const shown = all ? found : found.slice(0, 12)
  const max = Math.max(1, ...found.map((r) => r.count))
  return (
    <section className="mt-12">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <Heading>{tr('Rutas', 'Routes')}</Heading>
        <Field type="search" className="flex-1 !text-[14px]" placeholder={tr('Buscar', 'Search')} value={q} onChange={(e) => setQ(e.target.value)} />
        {proxied && <Segmented small label={tr('Orden', 'Order')} options={SORTS} value={sort} onChange={setSort} />}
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
      <div className="mt-2 overflow-x-auto">
        <table className="w-full border-t border-fill/[.09] text-[13px]">
          <thead>
            <tr className="text-right text-[12.5px] text-ink-3 [&>th]:py-2 [&>th]:pl-6 [&>th]:font-normal">
              <th className="!pl-0 text-left">{tr('Ruta', 'Route')}</th>
              <th>{tr('Solicitudes', 'Requests')}</th>
              {proxied && (
                <>
                  <th>4xx</th>
                  <th>5xx</th>
                  <th>{tr('Promedio', 'Average')}</th>
                  <th>{tr('Máximo', 'Maximum')}</th>
                </>
              )}
            </tr>
          </thead>
          <tbody>
            {shown.map((r) => (
              <tr
                key={r.route}
                onClick={() => onFind({ route: r.route, show: sort === 'errors' ? 'errors' : 'all' })}
                className="cursor-pointer border-t border-fill/[.07] text-right [&>td]:whitespace-nowrap transition-colors hover:bg-fill/[.03] [&>td]:py-2.5 [&>td]:pl-6"
              >
                <td className="relative w-full max-w-0 truncate !pl-0 text-left" title={r.route}>
                  <RouteName route={r.route} />
                  <span
                    aria-hidden
                    className="absolute bottom-0 left-0 h-[2px] rounded-full bg-bar/70"
                    style={{ width: `${(r.count / max) * 100}%` }}
                  />
                </td>
                <td>{number(r.count)}</td>
                {proxied && (
                  <>
                    <td className={sort === 'errors' && r.bad ? 'text-warn' : 'text-ink-3'}>{r.bad ? number(r.bad) : '—'}</td>
                    <td className={r.errors ? 'text-bad' : 'text-ink-3'}>{r.errors ? number(r.errors) : '—'}</td>
                    <td>{millis(r.ms)}</td>
                    <td className="text-ink-3">{millis(r.max)}</td>
                  </>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {!found.length && <p className="py-4 text-[14px] text-ink-4">{sort === 'errors' ? tr('Sin errores', 'No errors') : tr('Nada', 'Nothing')}</p>}
      {found.length > 12 && (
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
  return (
    <section className="mt-12">
      <div className="-my-2 flex items-center justify-between">
        <Heading>{tr('Últimos errores', 'Latest errors')}</Heading>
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
      <div className="mt-2">
        <List>
          {list.map((f, i) => (
            <Row key={i}>
              <span className="w-9 text-[14px] font-semibold text-bad">{f.status}</span>
              <span className="min-w-0 flex-1 truncate text-[13px]" title={f.url}>
                <RouteName route={`${f.method} ${f.url}`} />
              </span>
              <span className="text-[12.5px] text-ink-3 max-sm:hidden">
                <Mono>{f.ip}</Mono>
              </span>
              <span className="w-14 text-right text-[12.5px] text-ink-3">{millis(f.ms)}</span>
              <span className="w-24 text-right text-[12.5px] text-ink-3" title={fullDate(f.at)}>
                {ago(f.at)}
              </span>
            </Row>
          ))}
        </List>
        {!list.length && <p className="py-3 text-[14px] text-ink-4">{tr('Sin errores 5xx', 'No 5xx errors')}</p>}
      </div>
    </section>
  )
}
