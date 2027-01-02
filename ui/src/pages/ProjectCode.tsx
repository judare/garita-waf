import { lazy, Suspense, useEffect, useState } from 'react'
import { api, canEdit, type Fault, type ProjectCode, type Shelf } from '../api'
import { askAllow } from '../decide'
import { ago, number, plural } from '../format'
import { act, copy, Field, List, MainButton, Mono, Part, Row, Status, Switch, TextButton, toast, useLoad } from '../kit'
import { tr } from '../lang'
import guiaEs from '../../../docs/codigo.md?raw'
import guideEn from '../../../docs/project-code.md?raw'

const Code = lazy(() => import('./Code'))

/** El código que corre alrededor de cada solicitud: `docs/codigo.md`. */
export function CodeForm({ app }: { app: string }) {
  const { value, error, reload } = useLoad<ProjectCode>('code', { app }, false)
  const [text, setText] = useState<string | null>(null)
  const [on, setOn] = useState<boolean | null>(null)
  const [fault, setFault] = useState<Fault | null>(null)
  const [busy, setBusy] = useState(false)
  if (!value) return <Status loading error={error} empty={null} />
  const saved = value.code
  const code = text ?? saved?.text ?? ''
  const runs = on ?? saved?.on ?? true
  const changed = code !== (saved?.text ?? '') || (!!saved && runs !== saved.on)
  const save = async () => {
    setBusy(true)
    try {
      const r = await api<{ fault?: Fault }>('set-code', { app, code, on: runs })
      setFault(r.fault ?? null)
      if (!r.fault) {
        toast(code.trim() ? tr('Código guardado', 'Code saved') : tr('Código eliminado', 'Code deleted'))
        await reload()
        setText(null)
        setOn(null)
      }
    } catch (e) {
      toast((e as Error).message, true)
    }
    setBusy(false)
  }
  const { failing, secrets } = value
  return (
    <div className="space-y-6">
      <p className="text-[13.5px] leading-5 text-ink-3">
        {tr('Corre en cada solicitud antes de revisarla, y en cada respuesta. Ve todo en claro.', 'Runs on every request before it is checked, and on every response. It sees everything in the clear.')}{' '}
        <TextButton tone="accent" onClick={() => copy(tr(guiaEs, guideEn))}>{tr('Copiar la guía', 'Copy the guide')}</TextButton>
      </p>
      {failing && !fault && (
        <p role="alert" className="text-[13.5px] text-bad">
          {tr(`Falló en ${plural(failing.count, 'solicitud', 'solicitudes')}, la última ${ago(failing.at)}${failing.line ? `, línea ${failing.line}` : ''}: `, `Failed on ${plural(failing.count, 'request', 'requests')}, last ${ago(failing.at)}${failing.line ? `, line ${failing.line}` : ''}: `)}
          <Mono>{failing.message}</Mono>
        </p>
      )}
      <div className="min-h-[258px] overflow-hidden rounded-[14px] bg-well shadow-[inset_0_0_0_.5px_var(--edge)] focus-within:shadow-[inset_0_0_0_1px_rgba(41,151,255,.7)]">
        <Suspense>
          <Code whole fields={null} value={code} onChange={(next) => (setText(next), setFault(null))} fault={fault} />
        </Suspense>
      </div>
      {fault && (
        <p role="alert" className="text-[13.5px] text-bad">
          {fault.line ? tr(`Línea ${fault.line}: `, `Line ${fault.line}: `) : ''}
          <Mono>{fault.message}</Mono>
        </p>
      )}
      {saved && (
        <Switch on={runs} onChange={setOn}>
          {tr('Prendido', 'On')}
        </Switch>
      )}
      <MainButton disabled={busy || !changed} onClick={() => void save()}>
        {tr('Guardar', 'Save')}
      </MainButton>
      <Part label={tr('Secretos', 'Secrets')} hint={tr('solo se cambian en el servidor', 'only changed on the server')}>
        {secrets.length > 0 && (
          <List>
            {secrets.map((name) => (
              <Row key={name}>
                <Mono>{name}</Mono>
              </Row>
            ))}
          </List>
        )}
        <p className="pt-2 text-[12.5px] text-ink-3">
          <Mono>{`sudo garita secret set ${app} ${tr('NOMBRE', 'NAME')}`}</Mono>
        </p>
      </Part>
    </div>
  )
}

const KINDS: Record<string, string> = { ip: 'IP', user: tr('Usuario', 'User'), client: tr('Cliente', 'Customer'), key: tr('Llave', 'Key') }
const left = (until: number) => {
  const m = Math.max(1, Math.round((until - Date.now()) / 60_000))
  return m < 60 ? `${m} min` : m < 2880 ? `${Math.round(m / 60)} h` : `${Math.round(m / 1440)} d`
}

/** Lo que recuerdan las reglas y el código, por dueño. Borrarlo desbloquea a alguien por intentos. */
export function MemoryList({ app }: { app: string }) {
  const [typed, setTyped] = useState('')
  const [q, setQ] = useState('')
  useEffect(() => {
    const id = setTimeout(() => setQ(typed.trim()), 250)
    return () => clearTimeout(id)
  }, [typed])
  const { value, error, reload } = useLoad<{ owners: Shelf[]; total: number; full: number | null }>('memory', { app, q })
  const forget = async (owner: string, name?: string) => {
    if (await act('forget', { app, owner, name }, tr('Olvidado', 'Forgotten'))) await reload()
  }
  return (
    <>
      <p className="pb-5 text-[13.5px] leading-5 text-ink-3">{tr('Lo que tus reglas y tu código guardaron de cada quien. Todo vence solo.', 'What your rules and code kept about each one. It all expires on its own.')}</p>
      <Field placeholder={tr('Una IP, un usuario, un correo…', 'An IP, a user, an email…')} value={typed} onChange={(e) => setTyped(e.target.value)} />
      {value?.full && <p className="pt-3 text-[13px] text-warn">{tr(`Se llenó ${ago(value.full)}: salió lo que vencía antes.`, `It filled up ${ago(value.full)}: what expired first was dropped.`)}</p>}
      <div className="pt-4">
        {value?.owners.length ? (
          <List>
            {value.owners.map((o) => {
              const [kind = '', ...rest] = o.owner.split(' ')
              return (
                <Row key={o.owner} className="items-start">
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-[14px]">
                      <span className="text-ink-3">{KINDS[kind] ?? kind}</span> {rest.join(' ')}
                    </p>
                    <ul className="pt-1 text-[12.5px] leading-5 text-ink-3">
                      {o.items.map((i) => (
                        <li key={i.name} className="break-words">
                          {i.name}: <Mono>{JSON.stringify(i.value)}</Mono> · {tr(`vence en ${left(i.until)}`, `expires in ${left(i.until)}`)}
                        </li>
                      ))}
                    </ul>
                  </div>
                  {canEdit() && (
                    <TextButton edits tone="bad" onClick={() => askAllow({ name: rest.join(' '), ask: tr(`¿Olvidar a ${rest.join(' ')}?`, `Forget ${rest.join(' ')}?`), yes: tr('Olvidar', 'Forget'), about: tr('Se borra lo que tus reglas y tu código guardaron, también sus intentos.', 'What your rules and code kept is deleted, including its attempts.'), go: () => forget(o.owner) })}>
                      {tr('Olvidar', 'Forget')}
                    </TextButton>
                  )}
                </Row>
              )
            })}
          </List>
        ) : (
          <Status loading={!value} error={error} empty={q ? tr('Nadie con eso', 'No one matches') : tr('Aún no hay nada guardado', 'Nothing kept yet')} />
        )}
        {value && value.total > value.owners.length && <p className="pt-3 text-[12.5px] text-ink-3">{tr(`Los ${value.owners.length} más nuevos de ${number(value.total)}: busca para ver otros.`, `The ${value.owners.length} newest of ${number(value.total)}: search to see others.`)}</p>}
      </div>
    </>
  )
}
