import { lazy, Suspense, useRef, useState } from 'react'
import { canEdit, api, type Custom, type Fault, type Mode, type Trial } from '../api'
import { ago, deviceName, number, plural } from '../format'
import { act, Chip, Countries, Field, Ip, Mono, Part, Segmented, Sheet, TextButton, TextMenu, toast } from '../kit'
import {
  ACCOUNT_STARTS,
  EMPTY,
  EXAMPLES,
  FIELDS,
  incomplete,
  kindOf,
  offered,
  OPERATORS,
  RISKS,
  SESSIONS,
  STARTS,
  SUBJECTS,
  toCode,
  TOOLS,
  userFields,
  type Act,
  type Condition,
  type Conditions,
  type Subject,
} from '../ruleCode'
import type { CodeApi } from './Code'
import guiaEs from '../../../docs/reglas-propias.md?raw'
import guideEn from '../../../docs/custom-rules.md?raw'
import { RouteName } from './TrafficPage'
import { tr } from '../lang'

const Code = lazy(() => import('./Code'))
const WAYS = [
  ['conditions', tr('Condiciones', 'Conditions')],
  ['code', tr('Código', 'Code')],
] as const
const ACTS = [
  ['block', tr('Rechazar', 'Reject'), tr('Esa solicitud no pasa', 'That request does not get in'), 'bg-warn'],
  ['ban', tr('Bloquear la IP', 'Block the IP'), tr('Y deja de entrar a todos los proyectos', 'It loses access to every project'), 'bg-bad'],
  ['log', tr('Solo registrar', 'Just log'), tr('Pasa y queda en Ataques', 'Gets in and shows in Attacks'), 'bg-fill/35'],
] as const
const STATES = [
  ['block', tr('Activa', 'On')],
  ['monitor', tr('En prueba', 'Trial')],
  ['off', tr('Apagada', 'Off')],
] as const satisfies readonly (readonly [Mode, string])[]
const DID: Record<Act, [string, string]> = {
  block: [tr('La rechaza', 'Rejects it'), 'text-bad'],
  ban: [tr('Bloquea la IP', 'Blocks the IP'), 'text-bad'],
  log: [tr('La registra', 'Logs it'), 'text-warn'],
}

/** Crear o cambiar una regla propia: con condiciones, o escribiendo el código. */
export function RuleEditor(p: { app: string; fields: string[] | null; rule: Custom | null; onDone: () => void; onClose: () => void }) {
  const { rule } = p
  const [name, setName] = useState(rule?.name ?? '')
  const [way, setWay] = useState<'conditions' | 'code'>(rule && !rule.conditions ? 'code' : 'conditions')
  const [conditions, setConditions] = useState<Conditions>(rule?.conditions ?? EMPTY)
  const [code, setCode] = useState(rule?.code ?? '')
  const [mode, setMode] = useState<Mode>(rule?.mode ?? 'block')
  const [fault, setFault] = useState<Fault | null>(null)
  const [trial, setTrial] = useState<Trial | null>(null)
  const [busy, setBusy] = useState(false)
  const editor = useRef<CodeApi>(null)
  const generated = toCode(conditions)
  const current = way === 'code' ? code : generated
  // sin la condición que falta, la regla caería sobre mucha más gente
  const ready = !!current.trim() && (way === 'code' || !conditions.list.some(incomplete))

  const change = (next: string) => {
    setCode(next)
    setFault(null)
    setTrial(null)
  }
  const turn = (to: 'conditions' | 'code') => {
    // el código que nadie ha tocado sigue a las condiciones
    if (to === 'code' && (!code || rule?.conditions)) setCode(generated)
    setWay(to)
    setFault(null)
    setTrial(null)
  }
  const send = async <T,>(action: string, data: object, then: (r: T) => void) => {
    setBusy(true)
    try {
      const r = await api<T & { fault?: Fault }>(action, { app: p.app, code: current, ...data })
      setFault(r.fault ?? null)
      if (!r.fault) then(r)
    } catch (e) {
      toast((e as Error).message, true)
    }
    setBusy(false)
  }
  const save = () =>
    send('set-custom', { id: rule?.id, name, conditions: way === 'code' ? null : conditions, mode }, () => {
      toast(tr('Regla guardada', 'Rule saved'))
      p.onDone()
      p.onClose()
    })
  const remove = async () => {
    if (!rule || !(await act('remove-custom', { app: p.app, id: rule.id }, tr(`${rule.name} eliminada`, `${rule.name} deleted`)))) return
    p.onDone()
    p.onClose()
  }

  return (
    <Sheet
      wide
      onClose={p.onClose}
      title={
        <input
          autoFocus={!rule}
          aria-label={tr('Nombre de la regla', 'Rule name')}
          placeholder={tr('Nombre de la regla', 'Rule name')}
          value={name}
          onChange={(e) => setName(e.target.value)}
          className="w-full bg-transparent text-[24px] font-bold tracking-[-0.025em] outline-none placeholder:text-ink-4"
        />
      }
      footer={
        <>
          {canEdit() && <button
            type="button"
            disabled={busy || !name.trim() || !ready}
            onClick={() => void save()}
            className="h-9 rounded-full bg-accent px-5 text-[14px] font-semibold text-white transition-opacity disabled:opacity-35"
          >
            {tr('Guardar', 'Save')}
          </button>}
          <TextButton edits disabled={busy || !ready} onClick={() => void send<Trial>('try-custom', {}, setTrial)}>
            {tr('Probar', 'Test')}
          </TextButton>
          <span className="flex-1" />
          {rule && (
            <TextButton edits tone="bad" onClick={() => void remove()}>
              {tr('Eliminar', 'Delete')}
            </TextButton>
          )}
        </>
      }
    >
      <div className="space-y-7">
        <div className="max-w-[300px]">
          <Segmented small label={tr('Cómo se escribe', 'How to write it')} options={WAYS} value={way} onChange={turn} />
        </div>

        {way === 'conditions' ? (
          <>
            {!rule && conditions === EMPTY && (
              <div className="!mt-5 flex flex-wrap items-center gap-1.5">
                <span className="pr-1 text-[13px] text-ink-3">{tr('Empieza con', 'Start with')}</span>
                {[...STARTS, ...ACCOUNT_STARTS.filter(([field]) => p.fields?.includes(field)).map(([, label, start]) => [label, start] as const)].map(([label, start]) => (
                  <Chip key={label} on={false} onClick={() => (setConditions(start), setTrial(null), name || setName(label))}>
                    {label}
                  </Chip>
                ))}
              </div>
            )}
            <Builder fields={p.fields} value={conditions} onChange={(c) => (setConditions(c), setTrial(null))} />
          </>
        ) : (
          <div>
            <div className="min-h-[258px] overflow-hidden rounded-[16px] bg-well shadow-[inset_0_0_0_.5px_var(--edge)] focus-within:shadow-[inset_0_0_0_1px_rgba(41,151,255,.7)]">
              <Suspense>
                <Code fields={p.fields} ref={editor} value={code} onChange={change} fault={fault} />
              </Suspense>
            </div>
            {!code.trim() && (
              <div className="flex flex-wrap items-center gap-1.5 pt-3">
                <span className="pr-1 text-[13px] text-ink-3">{tr('Empieza con', 'Start with')}</span>
                {EXAMPLES.map(([label, text]) => (
                  <Chip key={label} on={false} onClick={() => change(text)}>
                    {label}
                  </Chip>
                ))}
              </div>
            )}
          </div>
        )}
        {fault && (
          <p role="alert" className="!mt-4 text-[13.5px] text-bad">
            {fault.line ? tr(`Línea ${fault.line}: `, `Line ${fault.line}: `) : ''}
            <Mono>{fault.message}</Mono>
          </p>
        )}
        {trial && <Result trial={trial} />}
        {way === 'code' && <Reference fields={p.fields} onPick={(text) => editor.current?.insert(text)} />}

        <section className={`flex flex-wrap items-center gap-x-6 gap-y-3 px-4 py-3.5 ${CARD}`}>
          <div className="min-w-[200px] flex-1">
            <h3 className="text-[14px] font-medium leading-6">{tr('Estado', 'Status')}</h3>
            <p className="text-[12.5px] leading-[18px] text-ink-3">
              {mode === 'block'
                ? tr('Hace lo que dice.', 'Does what it says.')
                : mode === 'monitor'
                  ? tr('Nunca rechaza: lo que encuentre queda en Ataques. Buena para empezar.', 'Never rejects: what it finds goes to Attacks. A good way to start.')
                  : tr('No se ejecuta.', 'Does not run.')}
            </p>
          </div>
          <Segmented small label={tr('Estado', 'Status')} options={STATES} value={mode} onChange={setMode} />
        </section>
      </div>
    </Sheet>
  )
}

const CARD = 'rounded-[16px] bg-fill/[.035] shadow-[inset_0_0_0_.5px_var(--edge)]'
const INPUT = 'h-9 rounded-[10px] !bg-fill/[.08] px-3 font-mono !text-[13px] focus:shadow-[inset_0_0_0_1px_var(--accent)]'

function Builder({ value, fields, onChange }: { fields: string[] | null; value: Conditions; onChange: (c: Conditions) => void }) {
  const set = (i: number, change: Partial<Condition>) =>
    onChange({ ...value, list: value.list.map((c, at) => (at === i ? { ...c, ...change } : c)) })
  const pick = (i: number, subject: Subject) =>
    set(i, { subject, name: '', value: kindOf(subject) === 'method' ? 'POST' : kindOf(subject) === 'risk' ? 'high' : kindOf(subject) === 'session' ? 'valid' : kindOf(subject) === 'device' ? 'Bots' : '', op: OPERATORS[kindOf(subject)][0]?.[0] ?? 'is' })
  const several = value.list.length > 1
  return (
    <div className="space-y-6">
      <section>
        <div className="flex min-h-9 items-center justify-between gap-4 pb-2">
          <h3 className="text-[15px] font-semibold tracking-[-0.01em]">{tr('Si', 'If')}</h3>
          {several && (
            <Segmented
              small
              label={tr('Cuántas se deben cumplir', 'How many must match')}
              options={[
                ['all', tr('Se cumplen todas', 'All match')],
                ['any', tr('Se cumple alguna', 'Any matches')],
              ]}
              value={value.all ? 'all' : 'any'}
              onChange={(v) => onChange({ ...value, all: v === 'all' })}
            />
          )}
        </div>
        <div className={CARD}>
          {value.list.map((c, i) => {
            const kind = kindOf(c.subject)
            return (
              <div key={i} className="flex items-start gap-2 border-b border-fill/[.07] p-3">
                {several && <span className="w-5 shrink-0 text-[13px] leading-9 text-ink-3">{i === 0 ? '' : value.all ? tr('y', 'and') : tr('o', 'or')}</span>}
                <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                  <TextMenu
                    filled
                    label={tr('Qué se mira', 'What to check')}
                    value={c.subject}
                    onChange={(s) => pick(i, s as Subject)}
                    options={Object.entries(SUBJECTS).filter(([k]) => k === c.subject || offered(k as Subject, fields)).map(([k, [label]]) => [k, label] as const)}
                  />
                  {kind === 'named' && (
                    <Field className={`w-[140px] ${INPUT}`} placeholder={(c.subject === 'extra' && fields?.find((f) => f.startsWith('extra.'))?.slice(6)) || tr('nombre', 'name')} value={c.name} onChange={(e) => set(i, { name: e.target.value })} />
                  )}
                  <TextMenu filled label={tr('Comparación', 'Comparison')} value={c.op} onChange={(op) => set(i, { op })} options={OPERATORS[kind]} />
                  {kind === 'country' ? (
                    <Countries value={c.value.split(',').filter(Boolean)} onChange={(list) => set(i, { value: list.join(',') })} />
                  ) : kind === 'method' || kind === 'device' ? (
                    <TextMenu
                      filled
                      label={tr('Valor', 'Value')}
                      value={c.value}
                      onChange={(v) => set(i, { value: v })}
                      options={(kind === 'method' ? ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] : ['Bots', 'Programas', 'Celular', 'Computador']).map((v) => [v, deviceName(v)] as const)}
                    />
                  ) : kind === 'risk' || kind === 'session' ? (
                    <TextMenu filled label={tr('Valor', 'Value')} value={c.value} onChange={(v) => set(i, { value: v })} options={kind === 'risk' ? RISKS : SESSIONS} />
                  ) : kind === 'flag' ? null : (
                    <Field
                      className={`min-w-[160px] flex-1 ${INPUT}`}
                      inputMode={kind === 'number' ? 'numeric' : undefined}
                      placeholder={c.subject === 'path' ? '/admin' : kind === 'number' ? '60' : tr('valor', 'value')}
                      value={c.value}
                      onChange={(e) => set(i, { value: kind === 'number' ? e.target.value.replace(/\D/g, '') : e.target.value })}
                    />
                  )}
                </div>
                {several && (
                  <button
                    type="button"
                    aria-label={tr('Quitar condición', 'Remove condition')}
                    onClick={() => onChange({ ...value, list: value.list.filter((_, at) => at !== i) })}
                    className="grid h-9 w-8 shrink-0 place-items-center rounded-[10px] text-ink-4 transition-colors hover:bg-fill/[.08] hover:text-ink"
                  >
                    <svg viewBox="0 0 12 12" aria-hidden className="h-2.5 w-2.5 stroke-current stroke-[1.8]" strokeLinecap="round">
                      <path d="m2 2 8 8M10 2l-8 8" />
                    </svg>
                  </button>
                )}
              </div>
            )
          })}
          <button
            type="button"
            disabled={value.list.some(incomplete)}
            onClick={() => onChange({ ...value, list: [...value.list, { subject: 'country', name: '', op: 'is', value: '' }] })}
            className="flex h-11 w-full items-center gap-2 rounded-b-[16px] px-4 text-[13px] font-medium text-accent transition-colors enabled:hover:bg-fill/[.04] disabled:text-ink-4"
          >
            <svg viewBox="0 0 12 12" aria-hidden className="h-3 w-3 stroke-current stroke-[1.8]" strokeLinecap="round">
              <path d="M6 1.5v9M1.5 6h9" />
            </svg>
            {tr('Agregar condición', 'Add condition')}
          </button>
        </div>
      </section>
      <section>
        <h3 className="pb-2 text-[15px] font-semibold leading-9 tracking-[-0.01em]">{tr('Entonces', 'Then')}</h3>
        <div role="radiogroup" aria-label={tr('Qué se hace', 'What to do')} className="grid gap-2 sm:grid-cols-3">
          {ACTS.map(([act, title, about, dot]) => (
            <button
              key={act}
              type="button"
              role="radio"
              aria-checked={value.act === act}
              onClick={() => onChange({ ...value, act })}
              className={`rounded-[16px] px-4 py-3 text-left transition-[background-color,box-shadow] ${value.act === act ? 'bg-accent/10 shadow-[inset_0_0_0_1.5px_var(--accent)]' : 'bg-fill/[.035] shadow-[inset_0_0_0_.5px_var(--edge)] hover:bg-fill/[.07]'}`}
            >
              <span className="flex items-center gap-2 text-[14px] font-medium leading-6">
                <i aria-hidden className={`h-2 w-2 shrink-0 rounded-full ${dot}`} />
                {title}
              </span>
              <span className="block text-[12.5px] leading-[18px] text-ink-3">{about}</span>
            </button>
          ))}
        </div>
      </section>
    </div>
  )
}

/** Qué hay disponible; tocarlo lo escribe. */
const Reference = ({ fields, onPick }: { fields: string[] | null; onPick: (text: string) => void }) => (
  <Part label={tr('Lo que puedes usar', 'What you can use')} hint={tr('toca para escribirlo', 'tap to insert it')}>
    <dl className="grid border-t border-fill/[.09] sm:grid-cols-2 sm:gap-x-8">
      {[
        ...FIELDS.filter((f) => fields !== null || !['user', 'session'].includes(f.name)).map((f) => ({ code: `request.${f.name}`, about: f.about, text: `request.${f.name}` })),
        ...userFields(fields).map((f) => ({ code: `user.${f.name}`, about: f.about, text: `request.user?.${f.name}` })),
        ...TOOLS.map((f) => ({ code: tr(`${f.name}('motivo')`, `${f.name}('reason')`), about: f.about, text: `return ${f.name}('')` })),
      ].map((f) => (
        <button
          key={f.code}
          type="button"
          onClick={() => onPick(f.text)}
          className="flex items-baseline gap-3 border-b border-fill/[.07] py-1.5 text-left transition-colors hover:bg-fill/[.04]"
        >
          <dt className="w-[136px] shrink-0 font-mono text-[12.5px] text-(--code-name)">{f.code}</dt>
          <dd className="min-w-0 text-[12.5px] leading-[18px] text-ink-3">{f.about}</dd>
        </button>
      ))}
    </dl>
    <p className="flex flex-wrap items-center gap-x-1 pt-2 text-[13px] text-ink-3">
      {tr('¿La escribe una IA?', 'Is an AI writing it?')}
      <TextButton tone="accent" onClick={() => void navigator.clipboard.writeText(tr(guiaEs, guideEn)).then(() => toast(tr('Guía copiada: pégala en tu IA y dile qué quieres', 'Guide copied: paste it into your AI and tell it what you want')))}>
        {tr('Copiar la guía', 'Copy the guide')}
      </TextButton>
    </p>
  </Part>
)

const Result = ({ trial: t }: { trial: Trial }) => (
  <div aria-live="polite" className="animate-page">
    <p className="text-[14px]">
      {t.total === 0 ? (
        tr('Aún no hay solicitudes con que probar', 'No requests to test with yet')
      ) : (
        <>
          <b className={t.count ? 'text-warn' : 'text-good'}>{t.count ? number(t.count) : tr('Ninguna', 'None')}</b>
          {tr(` de las últimas ${number(t.total)} solicitudes`, ` of the last ${number(t.total)} requests`)}
        </>
      )}
    </p>
    <p className="text-[13px] text-ink-3">{tr('De las que ya pasaron no se guardan encabezados ni cuerpo: aquí llegan vacíos.', 'Headers and body are not kept from past requests: here they come empty.')}</p>
    {t.last && (
      <p className="pt-1 text-[13px] text-warn">
        {tr(`Falló en ${plural(t.faults, 'solicitud', 'solicitudes')}${t.last.line ? `, línea ${t.last.line}` : ''}: `, `Failed on ${plural(t.faults, 'request', 'requests')}${t.last.line ? `, line ${t.last.line}` : ''}: `)}
        <Mono>{t.last.message}</Mono>
      </p>
    )}
    {t.hits.length > 0 && (
      <ul className="mt-3 max-h-[230px] overflow-y-auto border-t border-fill/[.09] text-[13px]">
        {t.hits.map((h, i) => (
          <li key={i} className="flex items-center gap-4 border-b border-fill/[.07] py-2">
            <span className="min-w-0 flex-1 truncate" title={h.reason || h.url}>
              <RouteName route={`${h.method} ${h.url}`} />
            </span>
            <span className="text-ink-3 max-sm:hidden">{h.ip && <Ip ip={h.ip} nets={[]} />}</span>
            <span className={DID[h.act][1]}>{DID[h.act][0]}</span>
            <span className="w-20 text-right text-ink-3">{ago(h.at)}</span>
          </li>
        ))}
      </ul>
    )}
  </div>
)
