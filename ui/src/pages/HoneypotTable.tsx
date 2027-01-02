import type { MouseEvent, ReactNode } from 'react'
import { Decide, DecideProvider, OnHover, withActions } from '../decide'
import { country, fullDate, kindName, moment, number } from '../format'
import { aiName, goalName, goalsOf, lasted, type Visit } from '../honeypot'
import { KindIcon } from '../KindIcon'
import { AgentIcons, FIXED, Flag, Mono, RobotMark, SideScroll } from '../kit'
import { tr } from '../lang'
import { IpScore } from '../reputation'
import { byDay } from './Attacks'
import { CHIP } from './HoneypotStep'

type Column = { id: string; label: string; max?: string; right?: boolean; cell: (v: Visit) => ReactNode; title?: (v: Visit) => string | undefined }

const NONE = <span className="text-ink-4">—</span>
const LINE = 'border-b border-fill/[.07] day:border-transparent'
const wanted = (v: Visit) => goalsOf(v).map(goalName).join(', ')
const chip = (tone: string, text: ReactNode) => <span className={`${CHIP} ${tone}`}>{text}</span>

/** Quién cayó: una visita por línea, como en Ataques. Se desplaza de lado; la IP queda fija. */
export function HoneypotTable({ list, more, onOpen, onMenu }: { list: Visit[]; /** Hay más sin mostrar */ more: boolean; onOpen: (v: Visit) => void; onMenu: (v: Visit, e: MouseEvent<HTMLElement>) => void }) {
  const marked = list.some((v) => v.used.length || v.ai?.right || v.new)
  const keys = list.some((v) => v.keys > 0)
  const nets = list.some((v) => v.nets.length > 0)
  const all: (Column | false)[] = [
    { id: 'wanted', label: tr('Buscaba', 'After'), max: 'max-w-[300px]', cell: (v) => wanted(v) ? <span className="font-medium day:text-ink">{wanted(v)}</span> : <span className="text-ink-3">{tr('Solo miraba', 'Just looking')}</span>, title: wanted },
    marked && {
      id: 'marks',
      label: tr('Señales', 'Signs'),
      cell: (v) => (
        <span className="flex gap-1.5">
          {v.used.length > 0 && chip('soft bg-bad/15 text-bad', tr('Usaron su llave', 'Its key was used'))}
          {v.ai?.right && chip('soft bg-warn/15 text-warn', aiName(v))}
          {v.new > 0 && chip('soft bg-accent/15 text-accent', tr('Algo nuevo', 'Something new'))}
        </span>
      ),
    },
    { id: 'count', label: tr('Solicitudes', 'Requests'), right: true, cell: (v) => <span className="tabular-nums">{number(v.count)}</span> },
    { id: 'wasted', label: tr('Perdió', 'Wasted'), right: true, cell: (v) => (v.wasted >= 1000 ? <span className="tabular-nums">{lasted(v.wasted)}</span> : NONE) },
    { id: 'when', label: tr('Última vez', 'Last seen'), cell: (v) => moment(v.last), title: (v) => fullDate(v.last) },
    { id: 'why', label: tr('Cayó por', 'Caught by'), max: 'max-w-[190px]', cell: (v) => (v.why ? kindName(v.why) : NONE) },
    keys && { id: 'keys', label: tr('Llaves señuelo', 'Decoy keys'), right: true, cell: (v) => (v.keys ? <span className="tabular-nums">{number(v.keys)}</span> : NONE) },
    { id: 'country', label: tr('País', 'Country'), max: 'max-w-[170px]', cell: (v) => (v.place ? country(v.place.cc) : NONE) },
    { id: 'isp', label: tr('Proveedor', 'Provider'), max: 'max-w-[230px]', cell: (v) => withActions(v.isp, <DecideProvider ip={v.ip} o={v} />), title: (v) => v.isp ?? undefined },
    nets && { id: 'net', label: tr('Red', 'Network'), cell: (v) => (v.nets.length ? <span className="text-warn day:text-ink-2">{v.vpn ?? v.nets.map((n) => (n === 'tor' ? 'Tor' : 'VPN')).join(', ')}</span> : NONE) },
    { id: 'device', label: tr('Equipo', 'Device'), cell: (v) => (v.agent ? <span className="flex items-center gap-2"><AgentIcons agent={v.agent} /><RobotMark agent={v.agent} /></span> : NONE) },
  ]
  const columns = all.filter((c) => c !== false)
  const fixed = `${FIXED} pr-4 day:pl-3`
  return (
    <SideScroll className="mt-1 day:-ml-3 day:mt-3">
      <table className="w-full border-separate border-spacing-0 whitespace-nowrap text-left text-[13px]">
        <thead className="text-[12.5px] text-ink-3">
          <tr>
            <th scope="col" className={`${fixed} border-b border-fill/[.09] py-2 font-normal`}>IP</th>
            {columns.map((c) => <th key={c.id} scope="col" className={`border-b border-fill/[.09] px-4 py-2 font-normal ${c.right ? 'text-right' : ''}`}>{c.label}</th>)}
          </tr>
        </thead>
        {byDay(list, (v) => v.last).map(([day, some]) => (
          <tbody key={day}>
            <tr>
              <th scope="rowgroup" colSpan={columns.length + 1} className="border-b border-fill/[.09] pb-2 pt-5 text-[13px] font-semibold day:border-0 day:text-[14px]">
                <span className="sticky left-0 day:left-3">{day}<span className="pl-2 font-normal text-ink-3">{number(some.length)}{more && some.at(-1) === list.at(-1) && '+'}</span></span>
              </th>
            </tr>
            {some.map((v) => (
              <tr key={v.id} onClick={() => onOpen(v)} onContextMenu={(e) => onMenu(v, e)} className="group cursor-pointer">
                <td className={`${fixed} ${LINE} group-hover:bg-[color-mix(in_srgb,var(--color-fill)_4%,var(--color-page))] day:rounded-l-[12px] day:group-hover:bg-card`}>
                  <OnHover actions={<Decide ip={v.ip} note="Honeypot" />}>
                    {/* con el teclado se entra por aquí */}
                    <button type="button" onClick={(e) => (e.stopPropagation(), onOpen(v))} title={v.ip} aria-label={`${v.ip || tr('IP oculta', 'Hidden IP')}: ${wanted(v)}`} className="flex h-10 w-[142px] items-center gap-2.5 sm:w-[236px]">
                      <KindIcon kind={v.why} className="h-[17px] w-[17px] text-ink-3" />
                      {v.place && <span title={country(v.place.cc)} className="flex shrink-0 max-sm:hidden"><Flag cc={v.place.cc} className="h-[12px] w-[16px] rounded-[2.5px]" /></span>}
                      <span className="truncate">{v.ip ? <Mono>{v.ip}</Mono> : <span className="text-ink-3">{tr('IP oculta', 'Hidden IP')}</span>}</span>
                      <IpScore ip={v.ip} className="max-sm:hidden day:text-ink-3" />
                    </button>
                  </OnHover>
                </td>
                {columns.map((c) => (
                  <td key={c.id} title={c.title?.(v)} className={`${LINE} px-4 text-ink-2 group-hover:bg-fill/[.04] day:last:rounded-r-[12px] day:group-hover:bg-card ${c.right ? 'text-right' : ''} ${c.max ?? ''} ${c.max && c.id !== 'isp' ? 'truncate' : ''}`}>{c.cell(v)}</td>
                ))}
              </tr>
            ))}
          </tbody>
        ))}
      </table>
    </SideScroll>
  )
}
