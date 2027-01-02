import { useState } from 'react'
import type { AccountDetail, By, Find } from '../api'
import { ago, country, deviceName, fullDate, kindName, number, plural, remaining } from '../format'
import { act, Chip, Figure, Flag, Heading, Ip, Mono, Part, Prop, Ranking, Segmented, Sheet, Status, TextButton, useLoad, WhoProps } from '../kit'
import { askAllow, customerOf, Decide, DecideAccount } from '../decide'
import { useDecided } from '../held'
import { RouteName } from './TrafficPage'
import { tr } from '../lang'

export type AccountId = { by: By; id: string; name: string | null }

const DURATIONS = [
  ['1440', tr('1 día', '1 day')],
  ['10080', tr('7 días', '7 days')],
  ['43200', tr('30 días', '30 days')],
  ['always', tr('Siempre', 'Forever')],
] as const
const FEW = 8

/** Un usuario o un cliente: desde dónde entra, qué usa, qué riesgo tiene, y no dejarlo entrar. */
export function AccountSheet({ app, account, onStream, onChange, onClose }: {
  app: string
  account: AccountId
  onStream?: (f: Find) => void
  onChange?: () => void
  onClose: () => void
}) {
  // de un usuario se pasa a su cliente, y al revés, sin abrir otro panel
  const [now, setNow] = useState(account)
  const [blocking, setBlocking] = useState(false)
  const [all, setAll] = useState(false)
  const { value: v, error, reload } = useLoad<AccountDetail>('account', { app, by: now.by, id: now.id }, false)
  useDecided(reload)
  const go = (next: AccountId) => (setNow(next), setAll(false))
  const name = now.name ?? now.id
  const own = v?.blocks.find((b) => b.by === now.by)
  const above = v?.blocks.find((b) => b.by !== now.by)
  const changed = async () => {
    await reload()
    onChange?.()
  }
  const unblock = async (reason?: string) => {
    if (await act('unblock-account', { app, by: now.by, id: now.id, reason }, tr(`${name} ya puede entrar`, `${name} can get in now`))) await changed()
  }
  const trust = v?.trusts.find((t) => t.by === now.by)
  const trustAbove = v?.trusts.find((t) => t.by !== now.by)
  const setTrust = async (on: boolean) => {
    const done = on ? tr(`${name} ya no se revisa`, `${name} is no longer checked`) : tr(`${name} se revisa de nuevo`, `${name} is checked again`)
    if (await act(on ? 'trust-account' : 'distrust-account', { app, by: now.by, id: now.id, name: now.name }, done)) await changed()
  }
  const related = v ? (now.by === 'user' ? v.customers : v.users) : []
  return (
    <Sheet
      wide
      title={
        <>
          <span className="flex items-center gap-2 text-[13px] text-ink-3">
            {now.by === 'user' ? tr('Usuario', 'User') : tr('Cliente', 'Customer')}
            {(trust || trustAbove) && !own && !above && (
              <span className="rounded-[5px] soft bg-accent/12 px-1.5 text-[11px] font-semibold leading-[18px] text-accent">
                {trust ? tr('De confianza', 'Trusted') : tr('Su cliente es de confianza', 'Its customer is trusted')}
              </span>
            )}
            {(own || above) && (
              <span className="rounded-[5px] soft bg-bad/12 px-1.5 text-[11px] font-semibold leading-[18px] text-bad">
                {own ? tr('No entra', 'Blocked') : tr('Su cliente no entra', 'Its customer is blocked')}
              </span>
            )}
          </span>
          <h2 className="break-words pt-1 text-[20px] font-bold tracking-[-0.02em]">{name}</h2>
        </>
      }
      onClose={onClose}
      footer={
        v ? (
          <span className="-ml-2.5 flex flex-wrap gap-1">
            {own ? (
              <TextButton edits tone="accent" onClick={() => askAllow({ name, account: now, go: unblock })}>{tr('Dejar entrar', 'Allow')}</TextButton>
            ) : (
              <TextButton edits tone="bad" onClick={() => setBlocking(true)}>{now.by === 'user' ? tr('Bloquear usuario', 'Block user') : tr('Bloquear cliente', 'Block customer')}</TextButton>
            )}
            <TextButton edits onClick={() => void setTrust(!trust)}>{trust ? tr('Quitar la confianza', 'Stop trusting it') : tr('Es de confianza', 'Trust it')}</TextButton>
            {onStream && (
              <TextButton onClick={() => (onStream(now.by === 'user' ? { user: now.id } : { customer: now.id }), onClose())}>{tr('Ver sus solicitudes', 'See its requests')}</TextButton>
            )}
          </span>
        ) : undefined
      }
    >
      {!v ? (
        <Status loading error={error} empty={null} />
      ) : (
        <div className="space-y-8">
          <dl className="grid grid-cols-2 gap-x-3 gap-y-4 border-t border-fill/[.09] pt-4 sm:grid-cols-4">
            <Figure label={tr('Solicitudes', 'Requests')} value={number(v.requests)} />
            <Figure label={tr('IP usadas', 'IPs used')} value={number(v.ips.length)} />
            <Figure label={tr('Errores', 'Errors')} value={number(v.errors)} tone={v.errors ? 'text-warn' : ''} />
            <Figure label={tr('Detenidas', 'Stopped')} value={number(v.stopped)} tone={v.stopped ? 'text-bad' : ''} />
          </dl>
          <dl className="border-t border-fill/[.09]">
            {now.by === 'user' ? (
              <WhoProps who={v.who} action={(by) => by === 'customer' && <DecideAccount account={customerOf(v.who)} />} />
            ) : (
              <>
                <Prop label="ID"><Mono>{now.id}</Mono></Prop>
                {/* el rol es de una persona; el riesgo lo da la última que entró */}
                <WhoProps who={{ ...v.who, userId: null, userName: null, customerId: null, customerName: null, role: null, staff: false }} />
              </>
            )}
            {v.last > 0 && <Prop label={tr('Última vez', 'Last seen')}>{`${fullDate(v.last)} (${ago(v.last)})`}</Prop>}
            {v.first > 0 && <Prop label={tr('Se conoce', 'Known')}>{tr(`desde ${fullDate(v.first)}`, `since ${fullDate(v.first)}`)}</Prop>}
            {v.blocks.map((b) => (
              <Prop key={b.by} label={tr('Bloqueo', 'Block')}>
                {[
                  b.by === 'customer' ? tr('Todo el cliente', 'The whole customer') : tr('Este usuario', 'This user'),
                  remaining(b.until),
                  b.ips && tr('también sus IP', 'its IPs too'),
                  !!b.nets?.length && tr(`por usar ${ips(b.nets)}`, `for using ${ips(b.nets)}`),
                  plural(b.hits, tr('intento', 'attempt'), tr('intentos', 'attempts')),
                  b.note,
                ].filter(Boolean).join(' · ')}
              </Prop>
            ))}
          </dl>
          {related.length > 0 && (
            <section>
              <Heading>{now.by === 'user' ? tr('Clientes', 'Customers') : tr('Usuarios', 'Users')}</Heading>
              <div className="mt-3 flex flex-wrap gap-1.5">
                {related.map((o) => (
                  <Chip key={o.id} on={false} onClick={() => go({ by: now.by === 'user' ? 'customer' : 'user', id: o.id, name: o.name })}>
                    {o.name ?? o.id} ›
                  </Chip>
                ))}
              </div>
            </section>
          )}
          <section>
            <Heading>{tr('Desde qué IP', 'From which IPs')}</Heading>
            <ul className="mt-2 border-t border-fill/[.09]">
              {(all ? v.ips : v.ips.slice(0, FEW)).map((i) => (
                <li key={i.ip} className="flex min-h-10 items-center gap-3 border-b border-fill/[.07] py-1.5 text-[13.5px]">
                  {i.place && <Flag cc={i.place.cc} />}
                  <span className="min-w-0 flex-1">
                    <Ip ip={i.ip} nets={i.nets} />
                    <span className="block truncate text-[12.5px] text-ink-3">{[i.place && (i.place.city || country(i.place.cc)), i.isp].filter(Boolean).join(' · ')}</span>
                  </span>
                  <span className="text-right text-[12.5px] text-ink-3">
                    {number(i.count)}
                    <span className="block">{ago(i.last)}</span>
                  </span>
                  <Decide ip={i.ip} note={tr(`De ${name}`, `From ${name}`)} />
                </li>
              ))}
              {!v.ips.length && <li className="py-3 text-[14px] text-ink-4">{tr('Nada en 30 días', 'Nothing in 30 days')}</li>}
            </ul>
            {v.ips.length > FEW && <TextButton tone="accent" onClick={() => setAll(!all)}>{all ? tr('Ver menos', 'See less') : tr(`Ver las ${v.ips.length}`, `See all ${v.ips.length}`)}</TextButton>}
          </section>
          <Ranking title={tr('Rutas que usa', 'Routes it uses')} items={v.routes.map((r) => ({ id: r.name, label: <RouteName route={r.name} />, count: r.count }))} />
          <div className="grid gap-x-10 gap-y-8 sm:grid-cols-2">
            <Ranking title={tr('Países', 'Countries')} items={v.countries.map((c) => ({ id: c.name, label: <><Flag cc={c.name} /> <span className="pl-1.5">{country(c.name)}</span></>, count: c.count }))} />
            <Ranking title={tr('Desde qué', 'From what')} items={v.devices.map((d) => ({ id: d.name, label: deviceName(d.name), count: d.count }))} />
          </div>
          {v.attacks.length > 0 && <Ranking title={tr('En Ataques', 'In Attacks')} items={v.attacks.map((a) => ({ id: a.name, label: kindName(a.name), count: a.count }))} />}
          <p className="text-[12.5px] leading-5 text-ink-3">{tr('Últimos 30 días. De cada usuario se guardan sus 40 IP y 40 rutas más recientes.', 'Last 30 days. The 40 most recent IPs and routes are kept for each user.')}</p>
        </div>
      )}
      {blocking && <BlockAccount app={app} account={{ ...now, name: now.name }} onDone={() => void changed()} onClose={() => setBlocking(false)} />}
    </Sheet>
  )
}

const ips = (nets: string[]) => nets.map((n) => n.replace(/\/32$/, '')).join(', ')

export function BlockAccount({ app, account: a, onDone, onClose }: { app: string; account: AccountId; onDone: () => void; onClose: () => void }) {
  return (
    <Sheet title={<h2 className="break-words text-[20px] font-bold tracking-[-0.02em]">{tr(`Bloquear a ${a.name ?? a.id}`, `Block ${a.name ?? a.id}`)}</h2>} onClose={onClose}>
      <BlockAccountForm app={app} by={a.by} account={a} onDone={() => (onDone(), onClose())} />
    </Sheet>
  )
}

/** `account`: `null` mientras no se haya escogido. */
export function BlockAccountForm({ app, by, account: a, onDone }: { app: string; by: By; account: AccountId | null; onDone: () => void }) {
  const [time, setTime] = useState<string>('10080')
  const [ips, setIps] = useState<string>('yes')
  const [busy, setBusy] = useState(false)
  const save = async () => {
    if (!a) return
    const name = a.name ?? a.id
    const minutes = time === 'always' ? null : Number(time)
    setBusy(true)
    const done = await act('block-account', { app, by, id: a.id, name: a.name, minutes, ips: ips === 'yes' }, tr(`${name} ya no entra`, `${name} is now blocked`))
    setBusy(false)
    if (done) onDone()
  }
  return (
    <div className="space-y-6">
      <p className="text-[14px] leading-6 text-ink-2">
        {by === 'user'
          ? tr('Ninguna solicitud con su sesión entra a este proyecto, use la IP que use.', 'No request with its session gets into this project, whatever IP it uses.')
          : tr('Nadie de este cliente entra a este proyecto, use la IP que use.', 'Nobody from this customer gets into this project, whatever IP they use.')}
      </p>
      <Part label={tr('Por cuánto', 'For how long')}>
        <Segmented small label={tr('Por cuánto', 'For how long')} options={DURATIONS} value={time} onChange={setTime} />
      </Part>
      <Part label={tr('¿Bloquear también sus IP?', 'Block its IPs too?')}>
        <Segmented small label={tr('¿Bloquear también sus IP?', 'Block its IPs too?')} options={[['yes', tr('Sí', 'Yes')], ['no', tr('Solo la cuenta', 'Only the account')]]} value={ips} onChange={setIps} />
        <p className="pt-2 text-[12.5px] leading-5 text-ink-3">
          {ips === 'yes'
            ? tr('Cada IP nueva desde donde aparezca queda por fuera un día, también sin sesión. Si la comparte con otros (una oficina, datos del celular), ellos tampoco entran.', 'Each new IP it shows up from is kept out for a day, even without a session. If it is shared with others (an office, mobile data), they are kept out too.')
            : tr('Podrá abrir la página sin sesión, pero no usar su cuenta.', 'It can open the page without a session, but not use its account.')}
        </p>
      </Part>
      <div className="-ml-2.5">
        <TextButton tone="bad" disabled={!a || busy} onClick={() => void save()}>{tr('Bloquear', 'Block')}</TextButton>
      </div>
    </div>
  )
}
