import { useEffect, useState } from 'react'
import { api, logout, type Invited, type Role } from '../api'
import { Logo, Status, toast } from '../kit'
import { tr } from '../lang'
import { go, to } from '../path'
import { Login } from './Login'

const MAY: Record<Role, string> = {
  view: tr('Vas a ver su tráfico, sus ataques y sus reglas', 'You will see its traffic, attacks and rules'),
  edit: tr('Vas a poder verlo, bloquear y cambiar sus reglas', 'You will be able to see it, block and change its rules'),
  admin: tr('Vas a poder cambiarlo todo y manejar su equipo', 'You will be able to change everything and manage its team'),
}

/** Lo que abre el enlace de una invitación (`/app/invitacion/…`). Quien no tiene sesión, entra o crea su cuenta y con eso acepta. */
export function InvitePage({ token, inside, onIn }: { token: string; inside: boolean; onIn: (inside: boolean) => void }) {
  const [invite, setInvite] = useState<Invited | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  useEffect(() => {
    api<Invited>('invited', { invite: token }).then(setInvite, (e: Error) => setError(e.message))
  }, [token])

  const accept = async () => {
    setBusy(true)
    try {
      const { agent, app } = await api<{ agent: string; app: string }>('join', { invite: token })
      onIn(true)
      go(`${agent}/${app}/resumen`)
    } catch (e) {
      // con sesión: aquí mismo puede intentar otra vez
      onIn(true)
      toast((e as Error).message, true)
      setBusy(false)
    }
  }
  if (error)
    return (
      <Card>
        <p role="alert" className="pt-3 text-[15px] leading-6 text-ink-2">{error}</p>
        <a href={to()} className="mt-6 inline-block rounded-md px-2 py-1 text-[13.5px] text-accent">{tr('Ir a Garita', 'Go to Garita')}</a>
      </Card>
    )
  if (!invite) return <Status loading error={null} empty={null} />
  if (!inside) return <Login invite={{ ...invite, token }} onEnter={() => void accept()} />
  return (
    <Card>
      <InviteText invite={invite} />
      <button type="button" disabled={busy} onClick={() => void accept()} className="mt-7 h-[52px] w-full rounded-[16px] bg-ink text-[16px] font-semibold text-page transition active:scale-[.985] disabled:opacity-40">
        {busy ? tr('Un momento…', 'One moment…') : tr('Aceptar', 'Accept')}
      </button>
      <p className="pt-4 text-[13px] text-ink-3">{tr(`Es para ${invite.email}`, `This is for ${invite.email}`)}</p>
      <button type="button" onClick={() => void logout().then(() => onIn(false))} className="rounded-md px-2 py-1 text-[13.5px] text-ink-3 transition-colors hover:text-ink">
        {tr('Entrar con otra cuenta', 'Use another account')}
      </button>
    </Card>
  )
}

export const InviteText = ({ invite: i }: { invite: Invited }) => (
  <>
    <h1 className="mt-5 text-[26px] font-bold leading-8 tracking-[-0.03em]">{tr(`Te invitaron a ${i.project}`, `You are invited to ${i.project}`)}</h1>
    <p className="pt-1.5 text-[14px] leading-5 text-ink-3">
      <span className="break-words">{i.by}</span>
      <span className="block">{MAY[i.role]}</span>
    </p>
  </>
)

export const Card = ({ children }: { children: React.ReactNode }) => (
  <main className="grid min-h-dvh place-items-center px-6 pb-[10vh]">
    <div className="w-full max-w-[340px] animate-page text-center">
      <Logo className="mx-auto h-14 w-14" />
      {children}
    </div>
  </main>
)
