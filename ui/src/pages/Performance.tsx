import type { Rule, Rules } from '../api'
import { kindName, number, plural, since } from '../format'
import { Sheet, Status } from '../kit'
import { KindIcon } from '../KindIcon'
import { tr } from '../lang'

/** Se miran juntas en una sola pasada: su tiempo es uno solo. */
const TOGETHER = ['origin', 'bot', 'file', 'errors']
const PLACES = ['account-ips', 'account-countries']

type Row = { key: string; icon: string; title: string; about: string; ns: number }

function rowsOf({ rules, custom, costs, countries, networks, traps, single }: Rules): Row[] {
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
    ...(own.length ? [{ key: 'custom', icon: 'custom', title: tr('Preparar los datos para las tuyas', 'Preparing the data for yours'), about: tr('Una vez para todas', 'Once for all of them'), ns: ns('custom') }] : []),
  ].sort((a, b) => b.ns - a.ns)
}

const nanos = (ns: number) => (ns > 0 && ns < 1 ? '< 1 ns' : `${number(Math.round(ns))} ns`)

/** Cuánto le suma cada regla activa a una solicitud, de la más lenta a la más rápida. */
export function Performance({ rules, onClose }: { rules: Rules; onClose: () => void }) {
  const costs = rules.costs
  const ready = !!costs?.requests
  const rows = ready ? rowsOf(rules) : []
  const sum = rows.reduce((all, r) => all + r.ns, 0)
  const most = rows[0]?.ns || 1
  return (
    <Sheet
      wide="mid"
      title={
        <>
          <h2 className="text-[20px] font-bold tracking-[-0.02em]">Performance</h2>
          <p className="pt-1 text-[13px] leading-5 text-ink-3">{tr('Lo que cada regla activa le suma en promedio a una solicitud', 'What each active rule adds to a request on average')}</p>
        </>
      }
      onClose={onClose}
    >
      {!ready ? (
        <Status
          loading={false}
          error={null}
          empty={costs ? tr('Aún no hay solicitudes medidas', 'No requests measured yet') : tr('Actualiza Garita en el servidor para medirlas', 'Update Garita on the server to measure them')}
        />
      ) : (
        <>
          <p className="text-[28px] font-bold tabular-nums leading-tight tracking-[-0.02em]">{nanos(sum)}</p>
          <p className="pt-1 text-[13px] leading-5 text-ink-3">
            {tr(
              `Entre todas. Medido en ${plural(costs.requests, 'solicitud', 'solicitudes')} al azar${costs.since ? `, en ${since(costs.since)}` : ''}.`,
              `All together. Measured on ${plural(costs.requests, 'random request', 'random requests')}${costs.since ? `, over ${since(costs.since)}` : ''}.`,
            )}
          </p>
          <ul className="mt-5 border-t border-fill/[.09]">
            {rows.map((r) => (
              <li key={r.key} className="flex items-center gap-3 border-b border-fill/[.07] py-2.5">
                <KindIcon kind={r.icon} className="h-[19px] w-[19px] shrink-0 text-ink-3" />
                <div className="min-w-0 flex-1">
                  <p className="break-words text-[14px] leading-5">{r.title}</p>
                  <p className="text-[12.5px] leading-5 text-ink-3">{r.about}</p>
                </div>
                <div className="w-[104px] shrink-0">
                  <p className="text-right text-[13.5px] font-medium tabular-nums">{nanos(r.ns)}</p>
                  <div aria-hidden className="mt-1.5 h-[3px] overflow-hidden rounded-full bg-fill/[.08]">
                    <div className="h-full rounded-full bg-accent" style={{ width: `${(r.ns / most) * 100}%` }} />
                  </div>
                </div>
              </li>
            ))}
          </ul>
          <p className="pt-4 text-[12.5px] leading-5 text-ink-3">
            {tr(
              `Aparte, Garita gasta ${nanos(costs.ns.common ?? 0)} por solicitud en lo que no es de ninguna regla: contadores, permisos y abrir los datos. No cuenta la espera a tu app ni a la red.`,
              `On top of that, Garita spends ${nanos(costs.ns.common ?? 0)} per request on what belongs to no rule: counters, permissions and decoding the data. Waiting for your app or the network is not counted.`,
            )}
          </p>
        </>
      )}
    </Sheet>
  )
}
