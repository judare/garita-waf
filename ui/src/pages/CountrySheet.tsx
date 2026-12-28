import { useState } from 'react'
import { stops, type AccountRow, type Count, type Find, type Mode, type Origin, type Project } from '../api'
import { ago, country, kindName, number, percent } from '../format'
import { act, Field, Figure, Flag, Heading, Ip, Ranking, Segmented, Sheet, Status, TextButton, useLoad } from '../kit'
import { tr } from '../lang'
import { AccountSheet, type AccountId } from './AccountSheet'

type Data = {
  requests: number
  /** De todos los países, para saber cuánto pesa este */
  total: number
  stopped: number
  ips: number
  /** Los que la app dijo quiénes son, en 30 días. Un agente viejo no lo manda */
  users?: number
  cities: Count[]
  isps: Count[]
  attacks: Count[]
  last: number | null
  out: boolean
  /** Cómo está la regla Países, y los que ya tiene */
  mode: Mode
  chosen: number
  /** Los proveedores que ya no entran, y cómo está esa regla */
  networks: string[]
  network_mode: Mode
}
type Row = Origin & { ip: string; count: number; blocked: boolean; trusted: boolean }
const PAGE = 20

const items = (list: Count[], label = (name: string) => name) => list.map((c) => ({ id: c.name, label: label(c.name), count: c.count }))

/** Un país del mapa: quién llega de ahí, y dejarlo entrar o no. */
export function CountrySheet({ project, cc, onChange, onStream, onAttacks, onClose }: {
  project: Project
  cc: string
  onChange: () => void
  onStream: (find?: Find) => void
  onAttacks: () => void
  onClose: () => void
}) {
  const { value: v, error, reload } = useLoad<Data>('country', { app: project.id, cc }, false)
  const name = country(cc)
  const [tab, setTab] = useState<'about' | 'ips' | 'users'>('about')
  const set = async (out: boolean) => {
    if (!(await act('set-country', { app: project.id, cc, out }, out ? tr(`${name} ya no entra`, `${name} is now blocked`) : tr(`${name} puede entrar`, `${name} is allowed`)))) return
    await reload()
    onChange()
  }
  // con la regla apagada y una lista guardada, prenderla dejaría por fuera a otros: eso se decide en Reglas
  const asleep = !!v && !stops(v.mode) && v.chosen > 0
  return (
    <Sheet
      title={
        <div className="flex items-center gap-3">
          <Flag cc={cc} className="h-[24px] w-[32px] rounded-[5px]" />
          <h2 className="min-w-0 truncate text-[20px] font-bold tracking-[-0.02em]">{name}</h2>
          {v?.out && <span className="shrink-0 rounded-[5px] soft bg-bad/12 px-1.5 text-[11px] font-semibold leading-[18px] text-bad">{tr('No entra', 'Blocked')}</span>}
        </div>
      }
      onClose={onClose}
      footer={
        v && !asleep ? (
          <span className="-ml-2.5">
            <TextButton edits tone={v.out ? 'accent' : 'bad'} onClick={() => void set(!v.out)}>
              {v.out ? tr(`Dejar entrar a ${name}`, `Allow ${name}`) : tr(`Bloquear ${name}`, `Block ${name}`)}
            </TextButton>
          </span>
        ) : undefined
      }
    >
      {!v ? (
        <Status loading error={error} empty={null} />
      ) : (
        <div className="space-y-7">
          <div className="border-t border-fill/[.09] pt-4">
            <dl className="grid grid-cols-3 gap-3">
              <Figure label={tr('Solicitudes', 'Requests')} value={number(v.requests)} />
              <Figure label={tr('IP distintas', 'Unique IPs')} value={number(v.ips)} />
              <Figure label={tr('Detenidas', 'Stopped')} value={number(v.stopped)} tone={v.stopped ? 'text-bad' : ''} />
            </dl>
            <p className="pt-2 text-[12.5px] text-ink-3">
              {[tr('En 24 h', 'In 24 h'), v.requests > 0 && tr(`${percent(v.requests, v.total)} de todo lo que llega`, `${percent(v.requests, v.total)} of all traffic`), v.last && tr(`último ataque ${ago(v.last)}`, `last attack ${ago(v.last)}`)].filter(Boolean).join(' · ')}
            </p>
          </div>
          {(v.requests > 0 || !!v.users) && (
            <Segmented small label={tr('Qué ver', 'What to see')} options={[['about', tr('Resumen', 'Overview')], ['ips', tr('Listar IP', 'List IPs')], ...(v.users ? [['users', tr('Listar usuarios', 'List users')] as const] : [])]} value={tab} onChange={setTab} />
          )}
          {tab === 'ips' && <Ips app={project.id} cc={cc} onChange={onChange} />}
          {tab === 'users' && <Users app={project.id} cc={cc} onStream={onStream} />}
          {tab === 'about' && v.requests > 0 && (
            <>
              <Ranking title={tr('Ciudades', 'Cities')} items={items(v.cities, (c) => c || tr('Sin ciudad', 'Unknown city'))} />
              <Providers app={project.id} v={v} onChange={() => void reload().then(onChange)} />
            </>
          )}
          {tab === 'about' && v.attacks.length > 0 && <Ranking title={tr('Ataques en 30 días', 'Attacks in 30 days')} items={items(v.attacks, kindName)} onPick={onAttacks} />}
          {tab === 'about' && v.requests > 0 && (
            <div className="-ml-2.5">
              <TextButton tone="accent" onClick={() => onStream()}>
                {tr('Ver sus solicitudes', 'See its requests')}
              </TextButton>
            </div>
          )}
          {tab === 'about' && <p className="text-[13px] leading-5 text-ink-3">
            {asleep
              ? tr('La regla Países tiene una lista guardada pero no está en Rechazar ni Bloquear. Préndela en Reglas: aplicaría a toda la lista.', 'The Countries rule has a saved list but is not set to Reject or Block. Turn it on in Rules: it would apply to the whole list.')
              : !stops(project.mode)
                ? tr('Este proyecto no está bloqueando: aunque lo elijas, por ahora solo queda registrado.', 'This project is not blocking: even if you choose it, for now it is only logged.')
                : cc === 'US' && !v.out
                  ? tr('Google y otros buscadores llegan desde Estados Unidos: quedarían por fuera.', 'Google and other search engines come from the United States: they would be kept out.')
                  : tr('Vale para todo el proyecto. La gente de confianza siempre pasa.', 'Applies to the whole project. Trusted people always get in.')}
          </p>}
        </div>
      )}
    </Sheet>
  )
}

/** Google y Microsoft: por ahí entran sus buscadores. */
const SEARCH = /google|microsoft/i

/** Quién les da internet, y dejarlo por fuera: en todo el proyecto, no solo en este país. */
function Providers({ app, v, onChange }: { app: string; v: Data; onChange: () => void }) {
  const [asking, setAsking] = useState<string | null>(null)
  const set = async (name: string, out: boolean) => {
    const done = !out ? tr(`${name} puede entrar`, `${name} is allowed`) : stops(v.network_mode) ? tr(`${name} ya no entra`, `${name} is now blocked`) : tr(`${name} agregado: la regla no está en Rechazar ni Bloquear`, `${name} added: the rule is not set to Reject or Block`)
    if (!(await act('set-network', { app, id: `isp:${name}`, out }, done))) return
    setAsking(null)
    onChange()
  }
  return (
    <section>
      <Heading>{tr('Proveedores de internet', 'Internet providers')}</Heading>
      <ul className="mt-2 border-t border-fill/[.09]">
        {v.isps.map(({ name, count }) => {
          const out = v.networks.includes(`isp:${name}`)
          return (
            <li key={name} className="border-b border-fill/[.07]">
              <div className="flex min-h-10 items-center gap-2 text-[14px]">
                <span className="min-w-0 flex-1 truncate" title={name}>{name}</span>
                <span className="text-[13px] text-ink-3">{number(count)}</span>
                <span className="-mr-2.5">
                  <TextButton edits tone={out ? 'accent' : 'bad'} onClick={() => (out ? void set(name, false) : setAsking(asking === name ? null : name))}>
                    {out ? tr('Dejar entrar', 'Allow') : tr('Bloquear', 'Block')}
                  </TextButton>
                </span>
              </div>
              {asking === name && (
                <div className="animate-page pb-2">
                  <p className="text-[12.5px] leading-5 text-ink-3">
                    {tr('Deja por fuera a todos sus clientes, desde cualquier país, en este proyecto.', 'Keeps out all of its customers, from any country, on this project.')}
                    {SEARCH.test(name) && <span className="text-warn"> {tr('Su buscador también quedaría por fuera.', 'Its search engine would be kept out too.')}</span>}
                  </p>
                  <span className="-ml-2.5 flex">
                    <TextButton tone="bad" onClick={() => void set(name, true)}>{tr('Sí, bloquear', 'Yes, block')}</TextButton>
                    <TextButton onClick={() => setAsking(null)}>{tr('Cancelar', 'Cancel')}</TextButton>
                  </span>
                </div>
              )}
            </li>
          )
        })}
        {!v.isps.length && <li className="py-3 text-[14px] text-ink-4">{tr('Nada', 'Nothing')}</li>}
      </ul>
    </section>
  )
}

/** Cada IP del país en 24 h: cuánto pide, si es de una VPN, y bloquearla. */
function Ips({ app, cc, onChange }: { app: string; cc: string; onChange: () => void }) {
  const [q, setQ] = useState('')
  const [limit, setLimit] = useState(PAGE)
  const { value: v, error, reload } = useLoad<{ total: number; ips: Row[] }>('country-ips', { app, cc, q, limit }, false)
  const change = async (r: Row) => {
    const done = r.blocked
      ? await act('unblock', { app, ip: r.ip }, tr(`${r.ip} puede entrar`, `${r.ip} is allowed`))
      : await act('block', { app, ip: r.ip, note: tr(`Desde ${country(cc)}`, `From ${country(cc)}`), minutes: 10_080 }, tr(`${r.ip} bloqueada 7 días`, `${r.ip} blocked for 7 days`))
    if (!done) return
    await reload()
    onChange()
  }
  return (
    <section>
      <Field type="search" className="w-full border-b border-fill/[.14] !text-[14px]" placeholder={tr('Buscar IP, ciudad, proveedor o VPN', 'Search IP, city, provider or VPN')} value={q} onChange={(e) => (setQ(e.target.value), setLimit(PAGE))} />
      {!v ? (
        <Status loading error={error} empty={null} />
      ) : (
        <>
          <ul>
            {v.ips.map((r) => (
              <li key={r.ip} className="flex min-h-12 items-center gap-2 border-b border-fill/[.07] py-1.5 text-[13.5px]">
                <span className="min-w-0 flex-1">
                  <Ip ip={r.ip} nets={r.nets} />
                  <span className="block truncate text-[12.5px] leading-5 text-ink-3">{[r.vpn, r.place?.city, r.isp].filter(Boolean).join(' · ')}</span>
                </span>
                <span className="text-[13px] text-ink-3">{number(r.count)}</span>
                <span className="-mr-2.5 flex w-[104px] shrink-0 justify-end">
                  {r.trusted ? (
                    <span className="px-2.5 text-[13px] text-ink-3">{tr('Confianza', 'Trusted')}</span>
                  ) : (
                    <TextButton edits tone={r.blocked ? 'accent' : 'bad'} onClick={() => void change(r)}>
                      {r.blocked ? tr('Dejar entrar', 'Allow') : tr('Bloquear', 'Block')}
                    </TextButton>
                  )}
                </span>
              </li>
            ))}
            {!v.ips.length && <li className="py-3 text-[14px] text-ink-4">{q ? tr('Nada coincide', 'No matches') : tr('Nada en 24 h', 'Nothing in 24 h')}</li>}
          </ul>
          <div className="flex items-center justify-between pt-2 text-[12.5px] text-ink-3">
            {tr(`${number(v.ips.length)} de ${number(v.total)} · 24 h · se bloquean 7 días, en este proyecto`, `${number(v.ips.length)} of ${number(v.total)} · 24 h · blocked for 7 days, on this project`)}
            {v.total > v.ips.length && <TextButton tone="accent" onClick={() => setLimit(limit + 50)}>{tr('Ver más', 'See more')}</TextButton>}
          </div>
        </>
      )}
    </section>
  )
}

/** Quiénes, de los que la app identificó, han llegado desde el país. Al tocar uno, todo lo suyo. */
function Users({ app, cc, onStream }: { app: string; cc: string; onStream: (find: Find) => void }) {
  const [q, setQ] = useState('')
  const [open, setOpen] = useState<AccountId | null>(null)
  const { value: v, error, reload } = useLoad<{ total: number; accounts: AccountRow[] }>('accounts', { app, by: 'user', q, cc }, false)
  return (
    <section>
      <Field type="search" className="w-full border-b border-fill/[.14] !text-[14px]" placeholder={tr('Buscar nombre, ID o IP', 'Search name, ID or IP')} value={q} onChange={(e) => setQ(e.target.value)} />
      {!v ? (
        <Status loading error={error} empty={null} />
      ) : (
        <>
          <ul>
            {v.accounts.map((r) => (
              <li key={r.id} className="border-b border-fill/[.07]">
                <button type="button" onClick={() => setOpen({ by: 'user', id: r.id, name: r.who.userName })} className="flex min-h-12 w-full items-center gap-3 py-1.5 text-left text-[13.5px] transition-colors hover:bg-fill/[.03]">
                  <span className="min-w-0 flex-1">
                    <span className="flex items-center gap-2">
                      <span className="truncate font-medium">{r.who.userName ?? r.id}</span>
                      {r.blocked && <span className="shrink-0 rounded-[5px] soft bg-bad/12 px-1.5 text-[11px] font-semibold leading-[18px] text-bad">{tr('No entra', 'Blocked')}</span>}
                    </span>
                    <span className="block truncate text-[12.5px] leading-5 text-ink-3">{[r.who.customerName ?? r.who.customerId, `${number(r.ips)} IP`, ago(r.last)].filter(Boolean).join(' · ')}</span>
                  </span>
                  <span className="text-[13px] text-ink-3">{number(r.requests)}</span>
                </button>
              </li>
            ))}
            {!v.accounts.length && <li className="py-3 text-[14px] text-ink-4">{tr('Nada coincide', 'No matches')}</li>}
          </ul>
          <p className="pt-2 text-[12.5px] text-ink-3">
            {tr(`${number(v.accounts.length)} de ${number(v.total)} · 30 días · lo que hicieron desde ${country(cc)}`, `${number(v.accounts.length)} of ${number(v.total)} · 30 days · what they did from ${country(cc)}`)}
          </p>
        </>
      )}
      {open && <AccountSheet app={app} account={open} onStream={onStream} onChange={() => void reload()} onClose={() => setOpen(null)} />}
    </section>
  )
}
