import { createContext, useContext, useState, type ReactNode } from 'react'
import { canEdit, type By, type Find, type Origin, type Who } from './api'
import { useAccountState, useIpState, useShared } from './held'
import { act, IconButton, StateButton } from './kit'
import { tr } from './lang'
import { AccountSheet, BlockAccount, type AccountId } from './pages/AccountSheet'
import { Allow, type Allowing } from './pages/Allow'
import { Networks } from './pages/Networks'
import { App } from './reputation'

/** Lo que una decisión abre: vive aquí y no en la fila, que en Stream se va antes de terminar de escoger. */
type Asked = { see: AccountId } | { block: AccountId } | { network: string } | { allow: Allowing }
let show: (a: Asked) => void = () => {}
/** La lista de proveedores, con el de esta IP. */
export const askProvider = (network: string) => show({ network })
export const askBlock = (block: AccountId) => show({ block })
/** Desbloquear y confiar en una IP pasan siempre por aquí: pregunta, y solo entonces lo hace. «Deshacer» un bloqueo recién puesto no. */
export const askAllow = (allow: Allowing) => show({ allow })

export function Decisions({ app, onStream }: { app: string; onStream: (f: Find) => void }) {
  const [open, setOpen] = useState<{ id: number; asked: Asked }[]>([])
  show = (asked) => setOpen((all) => [...all, { id: (all.at(-1)?.id ?? 0) + 1, asked }])
  return open.map(({ id, asked }) => {
    const onClose = () => setOpen((all) => all.filter((o) => o.id !== id))
    if ('see' in asked) return <AccountSheet key={id} app={app} account={asked.see} onStream={onStream} onClose={onClose} />
    if ('block' in asked) return <BlockAccount key={id} app={app} account={asked.block} onDone={() => {}} onClose={onClose} />
    if ('allow' in asked) return <Allow key={id} app={app} asked={asked.allow} onClose={onClose} />
    return <Networks key={id} app={app} ip={asked.network} onClose={onClose} />
  })
}

const WEEK = 10_080
/** Si una IP está bloqueada o es de confianza, y cómo cambiarlo. */
export function useIp(ip: string, { note = tr('Desde el panel', 'From the panel'), minutes = WEEK }: { note?: string; minutes?: number } = {}) {
  const app = useContext(App)
  const { ready, blocked, trusted } = useIpState(app, ip)
  const [busy, setBusy] = useState(false)
  const set = async (action: string, data: object, done: string, undo?: () => void) => {
    setBusy(true)
    // lo de confianza no se puede bloquear: primero deja de serlo
    const free = action !== 'block' || !trusted || (await act('distrust', { app, ip }, tr(`${ip} ya no es de confianza`, `${ip} is no longer trusted`)))
    if (free) await act(action, { app, ip, ...data }, done, undo)
    setBusy(false)
  }
  // solo si antes no era ni lo uno ni lo otro: deshacer no sabría devolver lo que había
  const undo = (action: string, done: string) => (blocked || trusted ? undefined : () => void act(action, { app, ip }, done))
  const long = minutes === WEEK ? tr('7 días', '7 days') : tr('24 h', '24 h')
  return {
    blocked,
    trusted,
    long,
    wait: busy || !ready,
    block: () => (blocked ? askAllow({ name: ip, ip, go: (reason) => set('unblock', { reason }, tr(`${ip} ya puede entrar`, `${ip} can get in now`)) }) : set('block', { note, minutes }, tr(`${ip} bloqueada ${long}`, `${ip} blocked for ${long}`), undo('unblock', tr(`${ip} ya puede entrar`, `${ip} can get in now`)))),
    trust: () => (trusted ? set('distrust', {}, tr(`${ip} ya no es de confianza`, `${ip} is no longer trusted`)) : askAllow({ name: ip, ip, trust: true, go: () => set('trust', { note }, tr(`${ip} es de confianza`, `${ip} is trusted`), undo('distrust', tr(`${ip} se revisa de nuevo`, `${ip} is checked again`))) })),
  }
}

/** Los botones van dentro de filas que también se tocan. */
const Buttons = ({ children }: { children: ReactNode }) => (
  <span className="flex shrink-0 items-center font-sans" onClick={(e) => e.stopPropagation()}>
    {children}
  </span>
)

/** Donde salen de a una a la vez (con el mouse encima), bloquear va con su palabra; en una lista sería repetirla en cada fila. */
export const Worded = createContext(false)
const LET_IN = tr('Dejar entrar', 'Allow')
const UNTRUST = tr('Dejar de confiar', 'Stop trusting')
const TRUSTED = tr('De confianza', 'Trusted')

/** Al lado de una IP: bloquearla o confiar en ella. Si ya se decidió, solo dice cómo está, y tocarlo lo quita. */
export const Decide = (p: { ip?: string | null; note?: string; minutes?: number }) => (p.ip && canEdit() ? <DecideIp {...p} ip={p.ip} /> : null)

function DecideIp({ ip, note, minutes }: { ip: string; note?: string; minutes?: number }) {
  const { blocked, trusted, wait, long, block, trust } = useIp(ip, { note, minutes })
  const worded = useContext(Worded)
  if (blocked) return <Buttons><StateButton tone="bad" state={tr('Bloqueada', 'Blocked')} action={LET_IN} disabled={wait} onClick={() => void block()} /></Buttons>
  if (trusted) return <Buttons><StateButton tone="good" state={TRUSTED} action={tr('Quitar', 'Remove')} about={UNTRUST} disabled={wait} onClick={() => void trust()} /></Buttons>
  return (
    <Buttons>
      <IconButton icon="block" tone="bad" word={worded ? tr('Bloquear', 'Block') : undefined} disabled={wait} label={tr(`Bloquear ${long}`, `Block for ${long}`)} onClick={() => void block()} />
      <IconButton icon="trust" tone="good" disabled={wait} label={tr('Confiar', 'Trust it')} onClick={() => void trust()} />
    </Buttons>
  )
}

/** Al lado del proveedor. No se bloquea con un toque: abre la lista, que dice a cuánta gente deja por fuera. */
export const DecideProvider = ({ ip, o }: { ip?: string | null; o: Origin }) => (ip && o.isp && canEdit() ? <Provider ip={ip} o={o} /> : null)

function Provider({ ip, o }: { ip: string; o: Origin }) {
  const app = useContext(App)
  const value = useShared<{ networks: { id: string; name: string; out: boolean }[] }>('networks', app ? { app } : null)
  const out = !!value?.networks.some((n) => n.out && (n.id === `isp:${o.isp}` || n.id === `AS${o.asn}` || (!!o.vpn && n.name === o.vpn)))
  return (
    <Buttons>
      {out ? <StateButton tone="bad" state={tr('Bloqueado', 'Blocked')} action={LET_IN} onClick={() => show({ network: ip })} /> : <IconButton icon="block" tone="bad" label={tr('Bloquear proveedor', 'Block provider')} onClick={() => show({ network: ip })} />}
    </Buttons>
  )
}

export const userOf = (w?: Who | null): AccountId | null => (w?.userId ? { by: 'user', id: w.userId, name: w.userName } : null)
export const customerOf = (w?: Who | null): AccountId | null => (w?.customerId ? { by: 'customer', id: w.customerId, name: w.customerName } : null)
export const oneOf = (w: Who | null | undefined, by: By) => (by === 'user' ? userOf(w) : customerOf(w))

/** Al lado de un usuario o un cliente: verlo, bloquearlo o confiar en él. Bloquear pregunta por cuánto y si también sus IP; desbloquear, si está seguro. */
export function DecideAccount({ account: a, blocked: known, see = true }: { account: AccountId | null; /** Si la lista ya lo dice */ blocked?: boolean; /** Donde tocar la fila ya lo abre, no hace falta */ see?: boolean }) {
  return a && (see || canEdit()) ? <DecideOne account={a} known={known} see={see} /> : null
}

function DecideOne({ account: a, known, see }: { account: AccountId; known?: boolean; see: boolean }) {
  const app = useContext(App)
  const { ready, blocked, trusted } = useAccountState(app, a, known)
  const [busy, setBusy] = useState(false)
  const worded = useContext(Worded)
  const name = a.name ?? a.id
  const wait = !ready || busy
  const set = async (action: string, done: string, reason?: string) => {
    setBusy(true)
    await act(action, { app, by: a.by, id: a.id, name: a.name, reason }, done)
    setBusy(false)
  }
  return (
    <Buttons>
      {see && <IconButton icon="find" label={a.by === 'user' ? tr('Ver el usuario', 'See the user') : tr('Ver el cliente', 'See the customer')} onClick={() => show({ see: a })} />}
      {blocked ? (
        <StateButton tone="bad" state={tr('Bloqueado', 'Blocked')} action={LET_IN} disabled={wait} onClick={() => askAllow({ name, account: a, go: (reason) => set('unblock-account', tr(`${name} ya puede entrar`, `${name} can get in now`), reason) })} />
      ) : trusted ? (
        <StateButton tone="good" state={TRUSTED} action={tr('Quitar', 'Remove')} about={UNTRUST} disabled={wait} onClick={() => void set('distrust-account', tr(`${name} se revisa de nuevo`, `${name} is checked again`))} />
      ) : (
        <>
          <IconButton icon="block" tone="bad" word={worded ? tr('Bloquear', 'Block') : undefined} disabled={wait} label={a.by === 'user' ? tr('Bloquear usuario', 'Block user') : tr('Bloquear cliente', 'Block customer')} onClick={() => askBlock(a)} />
          <IconButton icon="trust" tone="good" disabled={wait} label={tr('Confiar', 'Trust it')} onClick={() => void set('trust-account', tr(`${name} ya no se revisa`, `${name} is no longer checked`))} />
        </>
      )}
    </Buttons>
  )
}

/** En una tabla, los botones salen sobre la celda al pasar el mouse: siempre a la vista serían cientos. En celular están en el detalle. */
export function OnHover({ children, actions, className = '' }: { children: ReactNode; actions: ReactNode; className?: string }) {
  const [on, setOn] = useState(false)
  return (
    <span className={`relative flex min-w-0 items-center ${className}`} onPointerEnter={(e) => e.pointerType === 'mouse' && setOn(true)} onPointerLeave={() => setOn(false)}>
      <span className="min-w-0 flex-1">{children}</span>
      {on && (
        <span data-actions className="absolute -right-7 top-1/2 z-10 flex -translate-y-1/2 items-center rounded-[8px] bg-panel px-0.5 py-1.5 shadow-[0_0_0_.5px_var(--edge),0_4px_14px_var(--shade)] empty:hidden">
          <Worded.Provider value>{actions}</Worded.Provider>
        </span>
      )}
    </span>
  )
}

/** El texto de una celda con sus botones, o una raya si no hay. */
export const withActions = (text: string | null | undefined, actions: ReactNode) =>
  text ? (
    <OnHover actions={actions}>
      <span className="block truncate">{text}</span>
    </OnHover>
  ) : (
    <span className="text-ink-4">—</span>
  )
