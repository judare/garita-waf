import { lazy, Suspense, useRef, useState, type ReactNode } from 'react'
import { canEdit, api, type Custom, type Fault, type Mode, type Trial } from '../api'
import { Decide } from '../decide'
import { ago, deviceName, number, plural } from '../format'
import { act, Box, Countries, Field, Hint, Ip, Locked, MainButton, Mono, NameInput, Part, Segmented, Sheet, Switch, TextButton, TextMenu, toast } from '../kit'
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
const ACTS = [
  ['block', tr('Rechazar', 'Reject'), tr('Esa solicitud no pasa', 'That request does not get in')],
  ['ban', tr('Bloquear la IP', 'Block the IP'), tr('No pasa, y la IP deja de entrar a todos los proyectos', 'It does not get in, and the IP loses access to every project')],
  ['log', tr('Solo registrar', 'Just log'), tr('Pasa y queda en Ataques', 'Gets in and shows in Attacks')],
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

/** Con qué empezar; al escoger uno queda escrito y listo para cambiar. */
const Examples = <T,>({ list, onPick }: { list: readonly (readonly [string, T])[]; onPick: (label: string, start: T) => void }) => (
  <TextMenu always label={tr('Ejemplos', 'Examples')} value="" options={list.map(([label]) => [label, label] as const)} onChange={(label) => onPick(label, list.find(([l]) => l === label)![1])} />
)
const starts = (fields: string[] | null, onPick: (label: string, start: Conditions) => void) => (
  <Examples list={[...STARTS, ...ACCOUNT_STARTS.filter(([field]) => fields?.includes(field)).map(([, label, start]) => [label, start] as const)]} onPick={onPick} />
)

/** Una nueva que no empieza vacía: sale de una solicitud del honeypot. */
export type Start = { name: string; conditions: Conditions; from: { visit: string; at: number } }

/** Crear o cambiar una regla propia: con condiciones, o escribiendo el código. */
export function RuleEditor(p: { app: string; fields: string[] | null; rule: Custom | null; start?: Start; onDone: () => void; onClose: () => void }) {
  const { rule } = p
  const [name, setName] = useState(rule?.name ?? p.start?.name ?? '')
  const [way, setWay] = useState<'conditions' | 'code'>(rule && !rule.conditions ? 'code' : 'conditions')
  const [conditions, setConditions] = useState<Conditions>(rule?.conditions ?? p.start?.conditions ?? EMPTY)
  const [code, setCode] = useState(rule?.code ?? '')
  const [mode, setMode] = useState<Mode>(rule?.mode ?? (p.start ? 'monitor' : 'block'))
  const [trusted, setTrusted] = useState(!!rule?.trusted)
  const [fault, setFault] = useState<Fault | null>(null)
  const [trial, setTrial] = useState<Trial | null>(null)
  const [busy, setBusy] = useState(false)
  const editor = useRef<CodeApi>(null)
  /** El nombre que puso un ejemplo: otro ejemplo lo cambia, lo escrito a mano no */
  const named = useRef('')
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
    send('set-custom', { id: rule?.id, name, conditions: way === 'code' ? null : conditions, mode, trusted, from: p.start?.from }, () => {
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
      wide={way === 'code' ? true : 'mid'}
      onClose={p.onClose}
      title={<NameInput autoFocus={!rule} label={tr('Nombre de la regla', 'Rule name')} value={name} onChange={setName} />}
      footer={
        <>
          <MainButton disabled={busy || !name.trim() || !ready} onClick={() => void save()}>
            {tr('Guardar', 'Save')}
          </MainButton>
          <TextButton edits disabled={busy || !ready} onClick={() => void send<Trial>('try-custom', {}, setTrial)}>
            {tr('Probar', 'Test')}
          </TextButton>
          {canEdit() && (!name.trim() || !ready) && (
            <span className="pl-1 text-[12.5px] text-ink-3">{ready ? tr('Ponle un nombre', 'Give it a name') : way === 'code' ? tr('Escribe el código', 'Write the code') : tr('Completa la condición', 'Complete the condition')}</span>
          )}
          <span className="flex-1" />
          {rule && (
            <TextButton edits tone="bad" onClick={() => void remove()}>
              {tr('Eliminar', 'Delete')}
            </TextButton>
          )}
        </>
      }
    >
      <div className="space-y-6 pt-1">
        {way === 'conditions' ? (
          <Builder
            fields={p.fields}
            value={conditions}
            onChange={(c) => (setConditions(c), setTrial(null))}
            action={
              <span className="flex items-center">
                {!rule && starts(p.fields, (label, start) => (setConditions(start), setTrial(null), (!name || named.current === name) && setName((named.current = label))))}
                <TextButton tone="accent" onClick={() => turn('code')}>{tr('Escribir código', 'Write code')}</TextButton>
              </span>
            }
          />
        ) : (
          <section>
            <div className="flex min-h-8 items-center justify-between gap-3 pb-1">
              <h3 className="text-[13px] text-ink-3">{tr('Código', 'Code')}</h3>
              <span className="flex items-center">
                {!code.trim() && <Examples list={EXAMPLES} onPick={(_, text) => change(text)} />}
                <TextButton tone="accent" onClick={() => turn('conditions')}>{tr('Usar condiciones', 'Use conditions')}</TextButton>
              </span>
            </div>
            <div className="min-h-[258px] overflow-hidden rounded-[14px] bg-well shadow-[inset_0_0_0_.5px_var(--edge)] focus-within:shadow-[inset_0_0_0_1px_rgba(41,151,255,.7)]">
              <Suspense>
                <Code fields={p.fields} ref={editor} value={code} onChange={change} fault={fault} />
              </Suspense>
            </div>
          </section>
        )}
        {fault && (
          <p role="alert" className="!mt-4 text-[13.5px] text-bad">
            {fault.line ? tr(`Línea ${fault.line}: `, `Line ${fault.line}: `) : ''}
            <Mono>{fault.message}</Mono>
          </p>
        )}
        {trial && <Result trial={trial} />}
        {way === 'code' && <Reference fields={p.fields} onPick={(text) => editor.current?.insert(text)} />}

        <Part label={tr('Estado', 'Status')}>
          <Locked>
            <Segmented small label={tr('Estado', 'Status')} options={STATES} value={mode} onChange={setMode} />
          </Locked>
          <p className="px-1 pt-2 text-[12.5px] leading-[18px] text-ink-3">
            {mode === 'block'
              ? tr('Hace lo que dice desde que la guardes.', 'Does what it says as soon as you save it.')
              : mode === 'monitor'
                ? tr('Nunca rechaza: lo que encuentre queda en Ataques. Buena para empezar.', 'Never rejects: what it finds goes to Attacks. A good way to start.')
                : tr('No se ejecuta.', 'Does not run.')}
          </p>
          <Locked>
            <div className="mt-2 flex items-center gap-1 px-1 text-[14px]">
              <Switch on={trusted} onChange={setTrusted}>{tr('También a los de confianza', 'Trusted ones too')}</Switch>
              <Hint label={tr('También a los de confianza', 'Trusted ones too')}>{tr('A ellos casi nada los detiene. Préndelo para pausar algo de verdad.', 'Almost nothing stops them. Turn it on to really pause something.')}</Hint>
            </div>
          </Locked>
        </Part>
      </div>
    </Sheet>
  )
}

const INPUT = 'h-8 rounded-[8px] !bg-fill/[.07] px-2.5 font-mono !text-[13px] focus:shadow-[inset_0_0_0_1px_var(--accent)]'

/** Uno de varios: el escogido lleva el chulo. */
const Choice = ({ on, title, about, onPick }: { on: boolean; title: string; about: string; onPick: () => void }) => (
  <button type="button" role="radio" aria-checked={on} onClick={onPick} className="flex min-h-[52px] w-full items-center gap-3 px-4 py-2 text-left transition-colors hover:bg-fill/[.04]">
    <span className="min-w-0 flex-1">
      <span className={`block text-[14px] leading-5 ${on ? 'font-semibold' : ''}`}>{title}</span>
      <span className="block text-[12.5px] leading-[18px] text-ink-3">{about}</span>
    </span>
    <svg viewBox="0 0 12 12" aria-hidden className={`h-3.5 w-3.5 shrink-0 fill-none stroke-accent stroke-2 ${on ? '' : 'invisible'}`} strokeLinecap="round" strokeLinejoin="round">
      <path d="m2 6.4 2.6 2.6L10 3.4" />
    </svg>
  </button>
)

function Builder({ value, fields, action, onChange }: { fields: string[] | null; value: Conditions; /** Al lado del título */ action: ReactNode; onChange: (c: Conditions) => void }) {
  const set = (i: number, change: Partial<Condition>) =>
    onChange({ ...value, list: value.list.map((c, at) => (at === i ? { ...c, ...change } : c)) })
  const pick = (i: number, subject: Subject) =>
    set(i, { subject, name: '', value: kindOf(subject) === 'method' ? 'POST' : kindOf(subject) === 'risk' ? 'high' : kindOf(subject) === 'session' ? 'valid' : kindOf(subject) === 'device' ? 'Bots' : '', op: OPERATORS[kindOf(subject)][0]?.[0] ?? 'is' })
  const several = value.list.length > 1
  return (
    <>
      <Box title={tr('Si una solicitud cumple', 'If a request matches')} action={action}>
        {value.list.map((c, i) => {
          const kind = kindOf(c.subject)
          return (
            <div key={i} className="flex items-start gap-1 py-2 pl-2 pr-1.5">
              {/* la primera dice «y» u «o» para todas */}
              {several &&
                (i === 1 ? (
                  <span className="w-[54px] shrink-0">
                    <TextMenu label={tr('Cuántas se deben cumplir', 'How many must match')} options={[['all', tr('y', 'and')], ['any', tr('o', 'or')]]} value={value.all ? 'all' : 'any'} onChange={(v) => onChange({ ...value, all: v === 'all' })} />
                  </span>
                ) : (
                  <span className="w-[54px] shrink-0 px-2 text-[13px] leading-8 text-ink-3">{i ? (value.all ? tr('y', 'and') : tr('o', 'or')) : ''}</span>
                ))}
              <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1">
                <TextMenu
                  label={tr('Qué se mira', 'What to check')}
                  value={c.subject}
                  onChange={(s) => pick(i, s as Subject)}
                  options={Object.entries(SUBJECTS).filter(([k]) => k === c.subject || offered(k as Subject, fields)).map(([k, [label]]) => [k, label] as const)}
                />
                {kind === 'named' && (
                  <Field className={`w-[140px] ${INPUT}`} placeholder={(c.subject === 'extra' && fields?.find((f) => f.startsWith('extra.'))?.slice(6)) || tr('nombre', 'name')} value={c.name} onChange={(e) => set(i, { name: e.target.value })} />
                )}
                <TextMenu label={tr('Comparación', 'Comparison')} value={c.op} onChange={(op) => set(i, { op })} options={OPERATORS[kind]} />
                {kind === 'country' ? (
                  <Countries value={c.value.split(',').filter(Boolean)} onChange={(list) => set(i, { value: list.join(',') })} />
                ) : kind === 'method' || kind === 'device' ? (
                  <TextMenu
                    label={tr('Valor', 'Value')}
                    value={c.value}
                    onChange={(v) => set(i, { value: v })}
                    options={(kind === 'method' ? ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] : ['Bots', 'Programas', 'Celular', 'Computador']).map((v) => [v, deviceName(v)] as const)}
                  />
                ) : kind === 'risk' || kind === 'session' ? (
                  <TextMenu label={tr('Valor', 'Value')} value={c.value} onChange={(v) => set(i, { value: v })} options={kind === 'risk' ? RISKS : SESSIONS} />
                ) : kind === 'flag' ? null : (
                  <Field
                    className={`ml-1 min-w-[150px] flex-1 ${INPUT}`}
                    inputMode={kind === 'number' ? 'numeric' : undefined}
                    placeholder={c.subject === 'path' ? '/admin' : kind === 'number' ? '60' : tr('valor', 'value')}
                    value={c.value}
                    onChange={(e) => set(i, { value: kind === 'number' ? e.target.value.replace(/\D/g, '') : e.target.value })}
                  />
                )}
              </div>
              {several ? (
                <button
                  type="button"
                  aria-label={tr('Quitar condición', 'Remove condition')}
                  onClick={() => onChange({ ...value, list: value.list.filter((_, at) => at !== i) })}
                  className="grid h-8 w-8 shrink-0 place-items-center rounded-full text-ink-4 transition-colors hover:bg-fill/[.08] hover:text-ink"
                >
                  <svg viewBox="0 0 12 12" aria-hidden className="h-2.5 w-2.5 stroke-current stroke-[1.8]" strokeLinecap="round">
                    <path d="m2 2 8 8M10 2l-8 8" />
                  </svg>
                </button>
              ) : (
                <span className="w-1" />
              )}
            </div>
          )
        })}
        <button
          type="button"
          disabled={value.list.some(incomplete)}
          onClick={() => onChange({ ...value, list: [...value.list, { subject: 'country', name: '', op: 'is', value: '' }] })}
          className="flex h-11 w-full items-center px-4 text-[13.5px] font-medium text-accent transition-colors enabled:hover:bg-fill/[.04] disabled:text-ink-4"
        >
          {tr('Agregar condición', 'Add condition')}
        </button>
      </Box>
      <div role="radiogroup" aria-label={tr('Qué se hace', 'What to do')}>
        <Box title={tr('Entonces', 'Then')}>
          {ACTS.map(([act, title, about]) => (
            <Choice key={act} on={value.act === act} title={title} about={about} onPick={() => onChange({ ...value, act })} />
          ))}
        </Box>
      </div>
    </>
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
            <span className="flex items-center gap-1 text-ink-3 max-sm:hidden">{h.ip && <Ip ip={h.ip} nets={[]} />}<Decide ip={h.ip} /></span>
            <span className={DID[h.act][1]}>{DID[h.act][0]}</span>
            <span className="w-20 text-right text-ink-3">{ago(h.at)}</span>
          </li>
        ))}
      </ul>
    )}
  </div>
)
