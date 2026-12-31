import { useState } from 'react'
import type { AccountRow, By, Find } from '../api'
import { download, isoDate } from '../csv'
import { ago, number } from '../format'
import { Download, Field, RiskChip, Segmented, TextButton, Title, useLoad } from '../kit'
import { AccountSheet, type AccountId } from './AccountSheet'
import { DecideAccount } from '../decide'
import { useDecided } from '../held'
import { tr } from '../lang'

const BY = [
  ['user', tr('Usuarios', 'Users')],
  ['customer', tr('Clientes', 'Customers')],
] as const

const FEW = 8

/** Las cuentas que más usan la app; las bloqueadas, de primeras. */
export function Accounts({ app, onFind }: { app: string; onFind: (f: Find) => void }) {
  const [by, setBy] = useState<By>('user')
  const [q, setQ] = useState('')
  const [all, setAll] = useState(false)
  const [open, setOpen] = useState<AccountId | null>(null)
  const { value: v, reload } = useLoad<{ total: number; accounts: AccountRow[] }>('accounts', { app, by, q }, open === null)
  useDecided(reload)
  const list = v?.accounts ?? []
  const nameOf = (r: AccountRow) => (by === 'user' ? r.who.userName : r.who.customerName)
  const about = (r: AccountRow) => (by === 'user' ? [r.who.customerName ?? r.who.customerId, r.who.role, r.who.staff && tr('del equipo', 'staff')].filter(Boolean).join(' · ') : tr(`${number(r.users)} ${r.users === 1 ? 'usuario' : 'usuarios'}`, `${number(r.users)} ${r.users === 1 ? 'user' : 'users'}`))
  return (
    <section className="mt-14">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <Title>{tr('Cuentas', 'Accounts')}</Title>
        <Field type="search" className="flex-1 !text-[14px]" placeholder={tr('Buscar nombre, ID o IP', 'Search name, ID or IP')} value={q} onChange={(e) => setQ(e.target.value)} />
        <Segmented small label={tr('Agrupar', 'Group')} options={BY} value={by} onChange={setBy} />
        <Download
          disabled={!list.length}
          onClick={() =>
            download(
              tr(`cuentas-${app}`, `accounts-${app}`),
              ['ID', tr('Nombre', 'Name'), tr('Cliente', 'Customer'), tr('Riesgo', 'Risk'), tr('Solicitudes', 'Requests'), tr('Detenidas', 'Stopped'), 'IP', tr('Última vez', 'Last seen'), tr('Bloqueada', 'Blocked')],
              list.map((r) => [r.id, nameOf(r), r.who.customerName ?? r.who.customerId, r.who.risk, r.requests, r.stopped, r.ips, r.last ? isoDate(r.last) : '', r.blocked ? tr('Sí', 'Yes') : 'No']),
            )
          }
        />
      </div>
      <ul className="mt-3">
        {(all ? list : list.slice(0, FEW)).map((r) => (
          <li key={r.id} className="-mx-3 flex items-center rounded-[10px] pr-3 transition-colors hover:bg-fill/[.04]">
            <button
              type="button"
              onClick={() => setOpen({ by, id: r.id, name: nameOf(r) })}
              className="flex h-[54px] min-w-0 flex-1 items-center gap-4 rounded-[10px] pl-3 pr-2 text-left text-[13.5px]"
            >
              <span className="min-w-0 flex-1">
                <span className="flex items-center gap-2">
                  <span className="truncate font-medium">{nameOf(r) ?? r.id}</span>
                  <RiskChip risk={r.who.risk} />
                  {r.blocked && <span className="shrink-0 rounded-[5px] soft bg-bad/12 px-1.5 text-[11px] font-semibold leading-[18px] text-bad">{tr('No entra', 'Blocked')}</span>}
                </span>
                <span className="block truncate text-[12.5px] text-ink-3">{about(r)}</span>
              </span>
              <span className="w-16 text-right text-[12.5px] text-ink-3 max-sm:hidden">{number(r.ips)} IP</span>
              <span className="w-20 text-right">{number(r.requests)}</span>
              <span className="w-24 text-right text-[12.5px] text-ink-3 max-sm:hidden">{r.last ? ago(r.last) : '—'}</span>
            </button>
            <DecideAccount see={false} blocked={r.blocked} account={{ by, id: r.id, name: nameOf(r) }} />
          </li>
        ))}
        {v && !list.length && <li className="py-3 text-[14px] text-ink-4">{q ? tr('Nada coincide', 'No matches') : tr('Aún no hay: salen cuando la app diga de quién es una sesión', 'None yet: they show up once the app says who a session belongs to')}</li>}
      </ul>
      {list.length > FEW && (
        <div className="mt-2 text-center">
          <TextButton tone="accent" onClick={() => setAll(!all)}>
            {all ? tr('Ver menos', 'See less') : tr(`Ver las ${number(list.length)}`, `See all ${number(list.length)}`)}
          </TextButton>
        </div>
      )}
      <p className="pt-2 text-[12.5px] text-ink-3">
        {tr('Últimos 30 días', 'Last 30 days')}
        {v && v.total > list.length && tr(` · ${number(list.length)} de ${number(v.total)}: busca las demás`, ` · ${number(list.length)} of ${number(v.total)}: search for the rest`)}
      </p>
      {open && <AccountSheet app={app} account={open} onStream={onFind} onChange={() => void reload()} onClose={() => setOpen(null)} />}
    </section>
  )
}
