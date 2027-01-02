import { useState, type FormEvent } from 'react'
import { stops, type Mode } from '../api'
import { askAllow } from '../decide'
import { number, plural } from '../format'
import { act, Field, Locked, Part, Segmented, Sheet, Status, TextButton, useLoad, MODES } from '../kit'
import { tr } from '../lang'

type Network = { id: string; name: string; requests: number; ips: number; out: boolean }
type Data = { networks: Network[]; mode: Mode }

const isVpn = (n: Network) => n.id.startsWith('vpn-')
/** Google y Microsoft: por ahí entran sus buscadores. */
const SEARCH = /google|microsoft|^AS(15169|8075)\b/i

/** Quién no entra según su proveedor de internet, ASN o VPN. Con `ip`, solo lo de esa IP. */
export function Networks({ app, ip, onChange, onClose }: { app: string; ip?: string; onChange?: () => void; onClose: () => void }) {
  const { value, error, reload } = useLoad<Data>('networks', { app, ip }, false)
  const [q, setQ] = useState('')
  const word = q.trim().toLowerCase()
  const asn = /^(?:as)?\s*(\d{1,10})$/i.exec(q.trim())?.[1]
  const all = value?.networks ?? []
  const shown = all.filter((n) => !word || `${n.name} ${n.id}`.toLowerCase().includes(word))
  const groups: [string, Network[]][] = ip
    ? [['', all]]
    : [
        [tr('No entran', 'Blocked'), shown.filter((n) => n.out)],
        [tr('VPN conocidas', 'Known VPNs'), shown.filter((n) => !n.out && isVpn(n))],
        [tr('Los que más llegaron en 24 h', 'Most active in 24 h'), shown.filter((n) => !n.out && !isVpn(n))],
      ]

  const set = async (id: string, name: string, out: boolean) => {
    const done = !out ? tr(`${name} puede entrar`, `${name} is allowed`) : stops(value?.mode) ? tr(`${name} ya no entra`, `${name} is now blocked`) : tr(`${name} agregado: la regla no está en Rechazar ni Bloquear`, `${name} added: the rule is not set to Reject or Block`)
    if (!(await act('set-network', { app, id, out }, done))) return
    setQ('')
    await reload()
    onChange?.()
  }
  const add = (e: FormEvent) => {
    e.preventDefault()
    if (asn) void set(`AS${Number(asn)}`, `AS${Number(asn)}`, true)
  }
  return (
    <Sheet title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">{ip ? tr('Bloquear proveedor', 'Block provider') : tr('Proveedores de internet', 'Internet providers')}</h2>} onClose={onClose}>
      {!value ? (
        <Status loading error={error} empty={null} />
      ) : (
        <div className="space-y-6">
          {!ip && (
            <form onSubmit={add} className="flex items-center border-b border-fill/[.14]">
              <Field className="flex-1" placeholder={tr('Buscar, o un ASN: AS64500', 'Search, or an ASN: AS64500')} value={q} onChange={(e) => setQ(e.target.value)} />
              {asn && (
                <TextButton submit tone="bad">
                  {tr('Bloquear AS', 'Block AS')}{Number(asn)}
                </TextButton>
              )}
            </form>
          )}
          {groups.map(
            ([title, list]) =>
              list.length > 0 && (
                <section key={title}>
                  {title && <h3 className="pb-2 text-[13px] text-ink-3">{title}</h3>}
                  <ul className="border-t border-fill/[.09]">
                    {list.map((n) => (
                      <li key={n.id} className="flex items-center gap-3 border-b border-fill/[.07] py-2.5">
                        <span className="min-w-0 flex-1">
                          <span className="block truncate text-[14.5px] leading-5">{n.name}</span>
                          <span className="block text-[12.5px] leading-5 text-ink-3">
                            {[ip && about(n), n.requests ? tr(`${number(n.requests)} ${n.requests === 1 ? 'solicitud' : 'solicitudes'} de ${plural(n.ips, 'IP', 'IP')} en 24 h`, `${plural(n.requests, 'request', 'requests')} from ${plural(n.ips, 'IP', 'IPs')} in 24 h`) : tr('Nadie en 24 h', 'No one in 24 h')]
                              .filter(Boolean)
                              .join(' · ')}
                          </span>
                          {n.id === 'vpn-icloud' && <span className="block text-[12.5px] leading-5 text-warn">{tr('Viene en iPhone y Mac: es gente común', 'Built into iPhone and Mac: these are ordinary people')}</span>}
                          {SEARCH.test(n.name) && <span className="block text-[12.5px] leading-5 text-warn">{tr('Su buscador también quedaría por fuera', 'Its search engine would be kept out too')}</span>}
                        </span>
                        <TextButton edits tone={n.out ? 'accent' : 'bad'} onClick={() => (n.out ? askAllow({ name: n.name, about: tr('Todos sus clientes vuelven a entrar a este proyecto.', 'All of its customers can get into this project again.'), go: () => set(n.id, n.name, false) }) : void set(n.id, n.name, true))}>
                          {n.out ? tr('Dejar entrar', 'Allow') : tr('Bloquear', 'Block')}
                        </TextButton>
                      </li>
                    ))}
                  </ul>
                </section>
              ),
          )}
          {!ip && (
            <Part label={tr('Estado', 'Status')}>
              <Locked><Segmented
                small
                label={tr('Estado', 'Status')}
                options={MODES}
                value={value.mode}
                onChange={(mode) => void act('set-rule', { app, id: 'network', mode }, tr('Guardado', 'Saved')).then(() => reload()).then(onChange)}
              /></Locked>
            </Part>
          )}
          <p className="text-[13px] leading-5 text-ink-3">
            {ip && !all.length ? tr('No se sabe de quién es esta IP.', 'We do not know who this IP belongs to.') : tr('Deja por fuera a todos sus clientes en este proyecto, no solo a quien atacó. La gente de confianza siempre pasa.', 'Keeps out all of its customers on this project, not just the attacker. Trusted people always get in.')}
          </p>
        </div>
      )}
    </Sheet>
  )
}

const about = (n: Network) => (isVpn(n) ? tr('Toda la VPN', 'The whole VPN') : n.id.startsWith('AS') ? tr('Solo esta red', 'Only this network') : tr('Todas sus redes', 'All its networks'))
