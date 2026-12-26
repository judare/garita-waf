import { useState, type FormEvent } from 'react'
import { act, Field, Part, Segmented, Sheet, TextButton, useSolo } from '../kit'
import { tr } from '../lang'

const DURATIONS = [
  ['60', tr('1 hora', '1 hour')],
  ['1440', tr('1 día', '1 day')],
  ['10080', tr('7 días', '7 days')],
  ['always', tr('Siempre', 'Forever')],
] as const

/** Bloquear una IP a mano. */
export function BlockSheet({ app, onDone, onClose }: { app: string; onDone: () => void; onClose: () => void }) {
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
    onClose()
  }
  return (
    <Sheet title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">{tr('Bloquear IP', 'Block IP')}</h2>} onClose={onClose}>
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
    </Sheet>
  )
}
