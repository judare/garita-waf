import { useEffect, useState } from 'react'
import { api } from '../api'
import { Status, toast } from '../kit'
import { tr } from '../lang'
import { Card } from './InvitePage'

type Mail = { email: string; by: string; project: string; on: boolean }

/** Lo que abre el enlace de un aviso (`/app/aviso/…`): aceptarlos o dejar de recibirlos, sin cuenta. Nada pasa con solo abrirlo: hay correos que visitan los enlaces. */
export function AlertMailPage({ token }: { token: string }) {
  const [mail, setMail] = useState<Mail | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState<'on' | 'off' | null>(null)
  const [busy, setBusy] = useState(false)
  useEffect(() => {
    api<Mail>('alert-mail', { invite: token }).then(setMail, (e: Error) => setError(e.message))
  }, [token])
  const answer = async (to: 'on' | 'off') => {
    setBusy(true)
    try {
      await api(`alert-mail-${to}`, { invite: token })
      setDone(to)
    } catch (e) {
      toast((e as Error).message, true)
    }
    setBusy(false)
  }
  if (error) return <Card><p role="alert" className="pt-3 text-[15px] leading-6 text-ink-2">{error}</p></Card>
  if (!mail) return <Status loading error={null} empty={null} />
  const title = done === 'on' ? tr('Listo', 'Done') : done === 'off' ? tr('Ya no te llegan', 'You are off the list') : mail.on ? tr(`Recibes los avisos de ${mail.project}`, `You get alerts about ${mail.project}`) : tr(`¿Recibir los avisos de ${mail.project}?`, `Get alerts about ${mail.project}?`)
  return (
    <Card>
      <h1 className="mt-5 break-words text-[26px] font-bold leading-8 tracking-[-0.03em]">{title}</h1>
      <p className="break-words pt-1.5 text-[14px] leading-5 text-ink-3">
        {done === 'on'
          ? tr(`Los avisos de ${mail.project} llegan a ${mail.email}. Cada uno trae cómo dejarlos.`, `Alerts about ${mail.project} go to ${mail.email}. Each one says how to stop them.`)
          : done === 'off'
            ? tr(`${mail.email} no recibe más avisos de ${mail.project}.`, `${mail.email} gets no more alerts about ${mail.project}.`)
            : tr(`Lo pidió ${mail.by}. Llegan a ${mail.email} cuando lo atacan.`, `Requested by ${mail.by}. They go to ${mail.email} when it is attacked.`)}
      </p>
      {!done && (
        <button type="button" disabled={busy} onClick={() => void answer(mail.on ? 'off' : 'on')} className="mt-7 h-[52px] w-full rounded-[16px] bg-ink text-[16px] font-semibold text-page transition active:scale-[.985] disabled:opacity-40">
          {busy ? tr('Un momento…', 'One moment…') : mail.on ? tr('Dejar de recibirlos', 'Stop getting them') : tr('Recibirlos', 'Get them')}
        </button>
      )}
    </Card>
  )
}
