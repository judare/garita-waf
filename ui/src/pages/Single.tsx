import { type ReactNode, useState } from 'react'
import type { Mode, Route, Turns } from '../api'
import { number } from '../format'
import { act, Field, Hint, Locked, MODES, Mono, NumberField, Part, Segmented, Sheet, useLoad } from '../kit'
import { NORMAL } from './Routes'
import { tr } from '../lang'

/** En qué rutas solo puede haber una solicitud a la vez, y de quién. Los GET no cambian datos: no salen. */
export function Single({ app, mode, turns, onMode, onChange, onClose }: { app: string; mode: Mode; turns?: Turns; onMode: (m: Mode) => void; onChange: () => void; onClose: () => void }) {
  const [q, setQ] = useState('')
  const { value, reload } = useLoad<{ routes: Route[] }>('routes', { app }, false)
  const all = (value?.routes ?? []).filter((r) => r.settings?.single || !/^(GET|HEAD|OPTIONS) /.test(r.route))
  const chosen = all.filter((r) => r.settings?.single)
  const word = q.trim().toLowerCase()
  const found = all.filter((r) => !r.settings?.single && r.route.toLowerCase().includes(word))
  const save = async (r: Route, set: { single?: boolean; parallel?: boolean }) => {
    if (!(await act('set-route', { app, route: r.route, settings: { ...NORMAL, ...r.settings, ...set } }, tr('Guardado', 'Saved')))) return
    await reload()
    onChange()
  }
  const toggle = (r: Route) => save(r, r.settings?.single ? { single: false, ...(r.settings.parallel && { parallel: false }) } : { single: true })
  const turn = async (set: Partial<Turns>) => {
    if (await act('set-turns', { app, ...turns, ...set }, tr('Guardado', 'Saved'))) onChange()
  }
  const line = (label: string, about: string, end: ReactNode) => (
    <div className="flex min-h-[52px] items-center justify-between gap-3 border-b border-fill/[.07] py-2 text-[14px]">
      <span className="flex min-w-0 items-center gap-1">{label}<Hint label={label}>{about}</Hint></span>
      {end}
    </div>
  )
  const row = (r: Route) => (
    <div key={r.route} className="flex min-h-10 items-center gap-3 border-b border-fill/[.07] text-[13.5px] hover:bg-fill/[.03]">
    <label className="flex min-w-0 flex-1 cursor-pointer items-center gap-3 py-1.5">
      <input type="checkbox" checked={!!r.settings?.single} onChange={() => void toggle(r)} className="h-4 w-4 shrink-0 accent-accent" />
      <span className="min-w-0 flex-1 break-all"><Mono>{r.route}</Mono></span>
    </label>
      {turns && r.settings?.single && (
        <label className="flex shrink-0 cursor-pointer items-center gap-1.5 text-[12.5px] text-ink-3">
          <input type="checkbox" checked={!!r.settings.parallel} onChange={() => void save(r, { parallel: !r.settings?.parallel })} className="h-3.5 w-3.5 accent-accent" />
          {tr('Menos integraciones', 'Except integrations')}
        </label>
      )}
      <span className="text-[12.5px] text-ink-3">{number(r.count)}</span>
    </div>
  )
  return (
    <Sheet title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">{tr('Solicitudes a la vez', 'Simultaneous requests')}</h2>} onClose={onClose}>
      <Locked><div className="space-y-6">
        <p className="text-[13px] leading-5 text-ink-3">
          {tr('Nadie puede mandar otra hasta que la app responda la anterior, use la IP que use. Sirve donde repetir hace daño: pagos, retiros, cupones. No la pongas donde tu página pide varias a la vez.', 'Nobody can send another one until the app answers the previous one, whatever IP they use. Meant for places where repeating does harm: payments, withdrawals, coupons. Do not use it where your page sends several at once.')}
        </p>
        <Part label={tr('Estado', 'Status')}>
          <Segmented small label={tr('Estado', 'Status')} options={MODES} value={mode} onChange={onMode} />
        </Part>
        {turns && (
          <Part label={tr('El turno', 'The turn')}>
            {line(
              tr('Uno por', 'One per'),
              tr('Con Cliente, lo que haga una persona hace esperar a toda la gente de su cliente.', 'With Customer, what one person does makes everyone in their customer wait.'),
              <Segmented small label={tr('Uno por', 'One per')} options={[['user', tr('Usuario', 'User')], ['customer', tr('Cliente', 'Customer')]]} value={turns.by} onChange={(by) => void turn({ by })} />,
            )}
            {line(
              tr('Vale en', 'Applies to'),
              tr('En todas: un pago también hace esperar un retiro. En cada ruta: solo espera lo que va a la misma.', 'All: a payment also makes a withdrawal wait. Each route: only what goes to the same one waits.'),
              <Segmented small label={tr('Vale en', 'Applies to')} options={[['each', tr('Cada ruta', 'Each route')], ['all', tr('Todas juntas', 'All together')]]} value={turns.shared ? 'all' : 'each'} onChange={(v) => void turn({ shared: v === 'all' })} />,
            )}
            {line(
              tr('Segundos después de responder', 'Seconds after the answer'),
              tr('Contra el doble toque. Si la app nunca responde, el turno se libera a los 60 segundos. Las integraciones (limits.parallel) no esperan estos segundos.', 'Against double taps. If the app never answers, the turn is freed after 60 seconds. Integrations (limits.parallel) do not wait these seconds.'),
              <NumberField key={turns.linger} label={tr('Segundos después de responder', 'Seconds after the answer')} value={turns.linger || null} min={0} max={59} placeholder="0" className="!w-[72px]" onSave={(n) => void turn({ linger: n ?? 0 })} />,
            )}
          </Part>
        )}
        <Part label={tr('En qué rutas', 'On which routes')}>
          {chosen.map(row)}
          <Field type="search" className="w-full border-b border-fill/[.14] !text-[14px]" placeholder={tr('Buscar una ruta', 'Search a route')} value={q} onChange={(e) => setQ(e.target.value)} />
          {found.slice(0, 50).map(row)}
          {value && !found.length && <p className="py-3 text-[14px] text-ink-4">{tr('Nada coincide', 'No matches')}</p>}
          <p className="pt-2 text-[12.5px] leading-5 text-ink-3">{tr('Una carpeta entera se elige en Rutas.', 'A whole folder is chosen in Routes.')}</p>
        </Part>
      </div></Locked>
    </Sheet>
  )
}
