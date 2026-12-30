import type { Rule, Rules } from '../api'
import { kindName, plural, since } from '../format'
import { Hint, Sheet, Status } from '../kit'
import { KindIcon } from '../KindIcon'
import { LOCALE, tr } from '../lang'

/** Se miran juntas en una sola pasada: su tiempo es uno solo. */
const TOGETHER = ['origin', 'bot', 'file', 'errors']
const PLACES = ['account-ips', 'account-countries']

type Row = { key: string; icon: string; title: string; about: string; ns: number }

function rowsOf({ rules, custom, code, costs, countries, networks, traps, single }: Rules): Row[] {
  const ns = (key: string) => costs?.ns[key] ?? 0
  // prendidas, pero sin nada elegido no revisan
  const idle: Record<string, boolean> = { country: !countries.length, network: !networks.length, trap: !traps.length, 'account-race': !single.length }
  const active = rules.filter((r) => r.mode !== 'off' && !idle[r.id])
  const joined = (key: string, icon: string, list: Rule[], title: string): Row[] =>
    list.length ? [{ key, icon, title, about: tr(`${plural(list.length, 'regla', 'reglas')} en una sola pasada`, `${plural(list.length, 'rule', 'rules')} in a single pass`), ns: ns(key) }] : []
  const names = (list: Rule[]) => list.map((r) => r.about).join(' · ')
  const of = (kind: string) => active.filter((r) => r.kind === kind)
  const places = active.filter((r) => PLACES.includes(r.id))
  const own = custom.filter((c) => c.mode !== 'off')
  return [
    ...active
      .filter((r) => !TOGETHER.includes(r.kind) && !PLACES.includes(r.id))
      .map((r) => ({ key: r.id, icon: r.kind, title: r.about, about: kindName(r.kind), ns: ns(r.id) })),
    ...joined('origin', 'vpn', of('origin'), names(of('origin'))),
    ...joined('bot', 'bot', of('bot'), 'Bots'),
    ...joined('file', 'file', of('file'), tr('Archivos peligrosos', 'Dangerous files')),
    ...joined('errors', 'errors', of('errors'), tr('Muchos errores de una IP', 'Many errors from one IP')),
    ...joined('account-places', 'identity', places, names(places)),
    ...own.map((c) => ({ key: `custom:${c.id}`, icon: 'custom', title: c.name, about: tr('Tuya', 'Yours'), ns: ns(`custom:${c.id}`) })),
    ...(own.length ? [{ key: 'custom', icon: 'custom', title: tr('Preparar las tuyas', 'Preparing yours'), about: tr('Pasarles los datos de la solicitud, una vez para todas', 'Handing them the request data, once for all'), ns: ns('custom') }] : []),
    ...(code?.request ? [{ key: 'on-request', icon: 'custom', title: 'onRequest', about: tr('El código del proyecto, antes de revisar', "The project's code, before checking"), ns: ns('on-request') }] : []),
    ...(code?.response ? [{ key: 'on-response', icon: 'custom', title: 'onResponse', about: tr('El código del proyecto, con la respuesta', "The project's code, on the response"), ns: ns('on-response') }] : []),
  ].sort((a, b) => b.ns - a.ns)
}

/** Todo en la misma unidad, para comparar de un vistazo. */
const millis = (ns: number, digits: number) => {
  const least = 10 ** -digits
  const show = (n: number) => n.toLocaleString(LOCALE, { minimumFractionDigits: digits, maximumFractionDigits: digits })
  return ns > 0 && ns / 1e6 < least ? `< ${show(least)} ms` : `${show(ns / 1e6)} ms`
}
/** «Comandos de Redis: FLUSHALL, CONFIG SET» → lo de antes de los dos puntos; lo demás va en la "i". */
const short = (title: string) => /^([^:]{4,}): /.exec(title)?.[1] ?? title

/** Cuánto le suma cada regla activa a una solicitud, de la más lenta a la más rápida. */
export function Performance({ rules, onClose }: { rules: Rules; onClose: () => void }) {
  const costs = rules.costs
  const ready = !!costs?.requests
  const rows = ready ? rowsOf(rules) : []
  const sum = rows.reduce((all, r) => all + r.ns, 0)
  const most = rows[0]?.ns || 1
  return (
    <Sheet title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">Performance</h2>} onClose={onClose}>
      {!ready ? (
        <Status
          loading={false}
          error={null}
          empty={costs ? tr('Aún no hay solicitudes medidas', 'No requests measured yet') : tr('Actualiza Garita en el servidor para medirlas', 'Update Garita on the server to measure them')}
        />
      ) : (
        <>
          <p className="flex items-center gap-1 text-[28px] font-bold tabular-nums leading-tight tracking-[-0.02em]">
            {millis(sum, 2)}
            <Hint label={tr('Cómo se mide', 'How it is measured')}>
              {tr(
                `Lo que todas las reglas activas y el código del proyecto le suman en promedio a una solicitud. Medido en ${plural(costs.requests, 'solicitud', 'solicitudes')} al azar${costs.since ? `, en ${since(costs.since)}` : ''}. Aparte, Garita gasta ${millis(costs.ns.common ?? 0, 2)} en lo que no es de ninguna regla. No cuenta la espera a tu app ni a la red.`,
                `What all active rules and the project's code add to a request on average. Measured on ${plural(costs.requests, 'random request', 'random requests')}${costs.since ? `, over ${since(costs.since)}` : ''}. On top of that, Garita spends ${millis(costs.ns.common ?? 0, 2)} on what belongs to no rule. Waiting for your app or the network is not counted.`,
              )}
            </Hint>
          </p>
          <ul className="mt-4 border-t border-fill/[.09]">
            {rows.map((r) => (
              <li key={r.key} className="flex items-center gap-3 border-b border-fill/[.07] py-2">
                <KindIcon kind={r.icon} className="h-[18px] w-[18px] shrink-0 text-ink-3" />
                <div className="flex min-w-0 flex-1 items-center gap-0.5 text-[14px] leading-6">
                  <span className="truncate">{short(r.title)}</span>
                  <Hint label={r.title}>{short(r.title) === r.title ? r.about : `${r.about} · ${r.title}`}</Hint>
                </div>
                <span aria-hidden className="h-[3px] w-12 shrink-0 overflow-hidden rounded-full bg-fill/[.08]">
                  <span className="block h-full rounded-full bg-accent" style={{ width: `${(r.ns / most) * 100}%` }} />
                </span>
                <span className="w-[76px] shrink-0 text-right text-[13px] tabular-nums text-ink-2">{millis(r.ns, 3)}</span>
              </li>
            ))}
          </ul>
        </>
      )}
    </Sheet>
  )
}
