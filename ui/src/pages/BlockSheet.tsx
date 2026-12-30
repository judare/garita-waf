import { useEffect, useState, type FormEvent } from 'react'
import type { AccountRow, By } from '../api'
import { act, Field, List, Mono, Part, Segmented, Sheet, TextButton, useLoad, useSolo } from '../kit'
import { tr } from '../lang'
import { BlockAccountForm, type AccountId } from './AccountSheet'

const DURATIONS = [
  ['60', tr('1 hora', '1 hour')],
  ['1440', tr('1 día', '1 day')],
  ['10080', tr('7 días', '7 days')],
  ['always', tr('Siempre', 'Forever')],
] as const

type What = 'ip' | By
const WHAT: [What, string][] = [
  ['ip', 'IP'],
  ['user', tr('Usuario', 'User')],
  ['customer', tr('Cliente', 'Customer')],
]

/** Bloquear a mano una IP o, si la app dice de quién es cada sesión, un usuario o un cliente. */
export function BlockSheet({ app, accounts, onDone, onClose }: { app: string; accounts: boolean; onDone: () => void; onClose: () => void }) {
  const [what, setWhat] = useState<What>('ip')
  const done = () => (onDone(), onClose())
  return (
    <Sheet title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">{accounts ? tr('Bloquear', 'Block') : tr('Bloquear IP', 'Block IP')}</h2>} onClose={onClose}>
      {accounts && (
        <div className="pb-6">
          <Segmented label={tr('A quién', 'Who')} options={WHAT} value={what} onChange={setWhat} />
        </div>
      )}
      {what === 'ip' ? <BlockIp app={app} onDone={done} /> : <BlockSomeone key={what} app={app} by={what} onDone={done} />}
    </Sheet>
  )
}

const FEW = 6

/** Se busca entre los que han entrado; uno que aún no, por su ID. */
function BlockSomeone({ app, by, onDone }: { app: string; by: By; onDone: () => void }) {
  const [typed, setTyped] = useState('')
  const [q, setQ] = useState('')
  const [picked, setPicked] = useState<AccountId | null>(null)
  useEffect(() => {
    const id = setTimeout(() => setQ(typed.trim()), 250)
    return () => clearTimeout(id)
  }, [typed])
  const { value } = useLoad<{ accounts: AccountRow[] }>('accounts', { app, by, q }, false)
  const found = (value?.accounts ?? []).filter((r) => !r.blocked)
  const nameOf = (r: AccountRow) => (by === 'user' ? r.who.userName : r.who.customerName)
  const known = (value?.accounts ?? []).some((r) => r.id === q)
  const option = (a: AccountId, about: string | null) => (
    <button key={a.id} type="button" onClick={() => setPicked(a)} className="flex min-h-11 w-full items-center gap-3 border-b border-fill/[.07] py-1.5 text-left text-[14px] transition-opacity hover:opacity-70">
      <span className="min-w-0 flex-1 truncate">{a.name ?? a.id}</span>
      {about && <span className="shrink-0 text-[12.5px] text-ink-3"><Mono>{about}</Mono></span>}
    </button>
  )
  return (
    <div className="space-y-6">
      <Part label={by === 'user' ? tr('Usuario', 'User') : tr('Cliente', 'Customer')}>
        {picked ? (
          <div className="flex items-center gap-3 border-b border-fill/[.14] py-1.5 text-[15px]">
            <span className="min-w-0 flex-1 break-words">
              {picked.name ?? picked.id}
              {picked.name && <span className="pl-2 text-[12.5px] text-ink-3"><Mono>{picked.id}</Mono></span>}
            </span>
            <TextButton tone="accent" onClick={() => setPicked(null)}>{tr('Cambiar', 'Change')}</TextButton>
          </div>
        ) : (
          <>
            <Field autoFocus className="w-full border-b border-fill/[.14]" placeholder={tr('Nombre, ID o IP', 'Name, ID or IP')} value={typed} onChange={(e) => setTyped(e.target.value)} />
            <List>
              {found.slice(0, FEW).map((r) => option({ by, id: r.id, name: nameOf(r) }, nameOf(r) ? r.id : null))}
              {q && q === typed.trim() && value && !known && option({ by, id: q, name: null }, tr('usar este ID', 'use this ID'))}
            </List>
            {known && !found.length && <p className="pt-3 text-[13px] text-ink-3">{tr('Ya está bloqueado', 'Already blocked')}</p>}
          </>
        )}
      </Part>
      <BlockAccountForm app={app} by={by} account={picked} onDone={onDone} />
    </div>
  )
}

function BlockIp({ app, onDone }: { app: string; onDone: () => void }) {
  const solo = useSolo()
  const [ip, setIp] = useState('')
  const [note, setNote] = useState('')
  const [all, setAll] = useState('one')
  const [time, setTime] = useState<string>('1440')
  const save = async (e: FormEvent) => {
    e.preventDefault()
    const minutes = time === 'always' ? null : Number(time)
    if (!(await act('block', { app, ip, note, minutes, all: all === 'all' }, tr(`${ip.trim()} bloqueada`, `${ip.trim()} blocked`)))) return
    onDone()
  }
  return (
    <form onSubmit={save} className="space-y-6">
      <Part label={tr('IP o rango', 'IP or range')}>
        <Field autoFocus className="w-full border-b border-fill/[.14] font-mono" placeholder="203.0.113.7" value={ip} onChange={(e) => setIp(e.target.value)} />
      </Part>
      <Part label={tr('Motivo', 'Reason')} hint={tr('opcional', 'optional')}>
        <Field className="w-full border-b border-fill/[.14]" placeholder={tr('Copia el sitio', 'Copies the site')} value={note} onChange={(e) => setNote(e.target.value)} />
      </Part>
      <Part label={tr('Por cuánto', 'For how long')}>
        <Segmented small label={tr('Por cuánto', 'For how long')} options={DURATIONS} value={time} onChange={setTime} />
      </Part>
      {!solo && (
        <Part label={tr('Dónde', 'Where')}>
          <Segmented small label={tr('Dónde', 'Where')} options={[['one', tr('Este proyecto', 'This project')], ['all', tr('Todos los proyectos', 'All projects')]]} value={all} onChange={setAll} />
        </Part>
      )}
      <p className="text-[12.5px] leading-5 text-ink-3">{tr('Los usuarios que la han usado en 30 días también quedan por fuera, hasta que se quite el bloqueo.', 'Users seen on it in 30 days are kept out too, until the block is lifted.')}</p>
      <div className="-ml-2.5">
        <TextButton submit tone="bad" disabled={!ip.trim()}>
          {tr('Bloquear', 'Block')}
        </TextButton>
      </div>
    </form>
  )
}
