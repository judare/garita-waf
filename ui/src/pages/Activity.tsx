import { useState } from 'react'
import type { Past } from '../api'
import { download, isoDate } from '../csv'
import { country, fullDate, number, plural, TAGS, tagName } from '../format'
import { Download, Flag, Heading, Segmented, useLoad, useSolo } from '../kit'
import { KindIcon } from '../KindIcon'
import { RouteName } from './TrafficPage'
import { LOCALE, tr } from '../lang'

const SHOW = [
  ['all', tr('Todo', 'All')],
  ['bad', tr('Sospechoso', 'Suspicious')],
] as const
const FEW = 60

/** Lo que hizo una IP hasta un ataque o un bloqueo, de lo último a lo primero. */
export function Activity({ app, ip, at, nameOf }: { app: string; ip: string; at: number; nameOf: (app: string) => string }) {
  const { value, error } = useLoad<{ activity: Past | null }>('activity', { app, ip, at }, false)
  const solo = useSolo()
  const [show, setShow] = useState<'all' | 'bad'>('all')
  const [max, setMax] = useState(FEW)
  const past = value?.activity
  const all = past?.requests.toReversed() ?? []
  const list = show === 'all' ? all : all.filter((r) => !['clean', 'trusted'].includes(r.tag))
  const elsewhere = all.some((r) => r.app !== app)
  const save = () =>
    download(
      tr(`actividad-${ip.replace(/[^\w.]+/g, '_')}`, `activity-${ip.replace(/[^\w.]+/g, '_')}`),
      [tr('Fecha', 'Date'), ...(solo ? [] : [tr('Proyecto', 'Project')]), 'IP', tr('Método', 'Method'), 'URL', tr('Respuesta', 'Response'), tr('Milisegundos', 'Milliseconds'), tr('Etiqueta', 'Tag'), tr('Regla', 'Rule'), tr('Coincidió', 'Matched'), tr('Rechazada', 'Rejected'), tr('Navegador', 'Browser')],
      all.map((r) => [isoDate(r.at), ...(solo ? [] : [nameOf(r.app)]), r.ip, r.method, r.url, r.status, r.ms, tagName(r), r.rule, r.sample, r.stopped ? tr('Sí', 'Yes') : 'No', r.agent]),
    )
  return (
    <section className="mt-8">
      <div className="flex min-h-9 flex-wrap items-center gap-x-3 gap-y-2">
        <Heading>{tr('Qué estaba haciendo', 'What it was doing')}{past ? tr(` · ${plural(past.total, 'solicitud', 'solicitudes')}`, ` · ${plural(past.total, 'request', 'requests')}`) : ''}</Heading>
        <span className="flex-1" />
        {all.length > 0 && (
          <>
            <Segmented small label={tr('Mostrar', 'Show')} options={SHOW} value={show} onChange={setShow} />
            <Download onClick={save} />
          </>
        )}
      </div>
      {past && (
        <p className="pt-1 text-[12.5px] text-ink-3">
          {past.kept ? tr('Hasta ese momento', 'Up to that moment') : tr('Lo que ha hecho hace poco', 'What it did recently')}
          {!solo && tr(', en todos los proyectos', ', on every project')}
          {past.total > all.length && tr(` · las últimas ${number(all.length)}`, ` · the last ${number(all.length)}`)}
        </p>
      )}
      <ol className="mt-3 border-t border-fill/[.09]">
        {list.slice(0, max).map((r) => (
          <li
            key={r.id}
            title={[fullDate(r.at), tagName(r), r.sample, r.agent].filter(Boolean).join('\n')}
            className="grid grid-cols-[62px_19px_minmax(0,1fr)_auto] items-center gap-x-3 border-b border-fill/[.06] py-1.5 text-[12.5px] sm:grid-cols-[62px_19px_minmax(0,1fr)_34px_128px]"
          >
            <span className="text-ink-3">{new Date(r.at).toLocaleTimeString(LOCALE, { hour12: false })}</span>
            {/* el `title` vacío tapa el del renglón: solo sale la IP */}
            {r.ip ? (
              <span role="img" aria-label={[r.place && country(r.place.cc), r.ip].filter(Boolean).join(', ')} data-tip={r.ip} title="" className="tip -m-1 flex items-center p-1">
                {r.place ? <Flag cc={r.place.cc} /> : <KindIcon kind="country" className="mx-auto h-[14px] w-[14px] text-ink-4" />}
              </span>
            ) : (
              <span />
            )}
            <span className="truncate">
              <RouteName route={`${r.method} ${r.url}`} />
              {elsewhere && <span className="pl-2 text-ink-3">{nameOf(r.app)}</span>}
            </span>
            <span className={`text-right max-sm:hidden ${(r.status ?? 0) >= 500 ? 'text-bad' : (r.status ?? 0) >= 400 ? 'text-warn' : 'text-ink-3'}`}>{r.status ?? '—'}</span>
            <span className={`flex min-w-0 items-center gap-1.5 ${TAGS[r.tag].tone}`}>
              <i aria-hidden className={`h-1.5 w-1.5 shrink-0 rounded-full ${TAGS[r.tag].dot}`} />
              <span className="truncate">{tagName(r)}</span>
            </span>
          </li>
        ))}
        {(value || error) && !list.length && (
          <li className="py-3 text-[14px] text-ink-3">{error ?? (all.length ? tr('Nada sospechoso', 'Nothing suspicious') : tr('No quedó actividad guardada de ese momento', 'No activity was kept from that moment'))}</li>
        )}
      </ol>
      {list.length > max && (
        <button type="button" onClick={() => setMax(max + 300)} className="h-9 text-[13px] font-medium text-accent">
          {tr(`Ver más (${number(list.length - max)})`, `See more (${number(list.length - max)})`)}
        </button>
      )}
    </section>
  )
}
