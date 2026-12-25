import { useState } from 'react'
import type { Mode, Route } from '../api'
import { number } from '../format'
import { act, Field, Locked, MODES, Mono, Part, Segmented, Sheet, useLoad } from '../kit'
import { NORMAL } from './Routes'
import { tr } from '../lang'

/** En qué rutas un usuario solo puede tener una solicitud a la vez. Los GET no cambian datos: no salen. */
export function Single({ app, mode, onMode, onChange, onClose }: { app: string; mode: Mode; onMode: (m: Mode) => void; onChange: () => void; onClose: () => void }) {
  const [q, setQ] = useState('')
  const { value, reload } = useLoad<{ routes: Route[] }>('routes', { app }, false)
  const all = (value?.routes ?? []).filter((r) => r.settings?.single || !/^(GET|HEAD|OPTIONS) /.test(r.route))
  const chosen = all.filter((r) => r.settings?.single)
  const word = q.trim().toLowerCase()
  const found = all.filter((r) => !r.settings?.single && r.route.toLowerCase().includes(word))
  const toggle = async (r: Route) => {
    const single = !r.settings?.single
    if (!(await act('set-route', { app, route: r.route, settings: { ...NORMAL, ...r.settings, single } }, tr('Guardado', 'Saved')))) return
    await reload()
    onChange()
  }
  const row = (r: Route) => (
    <label key={r.route} className="flex min-h-10 cursor-pointer items-center gap-3 border-b border-fill/[.07] py-1.5 text-[13.5px] hover:bg-fill/[.03]">
      <input type="checkbox" checked={!!r.settings?.single} onChange={() => void toggle(r)} className="h-4 w-4 shrink-0 accent-accent" />
      <span className="min-w-0 flex-1 break-all"><Mono>{r.route}</Mono></span>
      <span className="text-[12.5px] text-ink-3">{number(r.count)}</span>
    </label>
  )
  return (
    <Sheet title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">{tr('Solicitudes a la vez', 'Simultaneous requests')}</h2>} onClose={onClose}>
      <Locked><div className="space-y-6">
        <p className="text-[13px] leading-5 text-ink-3">
          {tr('Un usuario no puede mandar otra a la misma ruta hasta que la app responda la anterior, use la IP que use. Sirve donde repetir hace daño: pagos, retiros, cupones. No la pongas donde tu página pide varias a la vez.', 'A user cannot send another one to the same route until the app answers the previous one, whatever IP it uses. Meant for places where repeating does harm: payments, withdrawals, coupons. Do not use it where your page sends several at once.')}
        </p>
        <Part label={tr('Estado', 'Status')}>
          <Segmented small label={tr('Estado', 'Status')} options={MODES} value={mode} onChange={onMode} />
        </Part>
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
