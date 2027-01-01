import { useEffect, useState, type ReactNode } from 'react'
import { api, type Project, type Rules, type Search } from '../api'
import { plural } from '../format'
import { act, Heading, saving, Sheet, TextButton } from '../kit'
import { KindIcon } from '../KindIcon'
import { tr } from '../lang'
import { gain, score, type Check } from '../score'

const grade = (n: number): [name: string, stroke: string] =>
  n >= 90 ? [tr('Excelente', 'Excellent'), 'stroke-good'] : n >= 75 ? [tr('Muy buena', 'Very good'), 'stroke-good'] : n >= 50 ? [tr('Se puede mejorar', 'Could be better'), 'stroke-warn'] : [tr('Débil', 'Weak'), 'stroke-bad']

/** Se llena al aparecer, y se mueve cuando cambia. */
function Ring({ value, className, width, text }: { value: number; className: string; width: number; text: string }) {
  const [shown, setShown] = useState(0)
  useEffect(() => {
    const id = requestAnimationFrame(() => setShown(value))
    return () => cancelAnimationFrame(id)
  }, [value])
  const r = 50 - width / 2
  return (
    <span className={`relative grid shrink-0 place-items-center ${className}`}>
      <svg viewBox="0 0 100 100" aria-hidden className="absolute inset-0 h-full w-full -rotate-90 fill-none">
        <circle cx="50" cy="50" r={r} strokeWidth={width} className="stroke-fill/10" />
        <circle cx="50" cy="50" r={r} strokeWidth={width} pathLength={100} strokeDasharray={`${shown} 100`} strokeLinecap="round" className={`transition-[stroke-dasharray] duration-[900ms] ease-apple motion-reduce:transition-none ${grade(value)[1]}`} />
      </svg>
      <span className={`relative font-semibold tabular-nums tracking-[-0.02em] ${text}`}>{value}</span>
    </span>
  )
}

type Props = { project: Project; rules: Rules; /** Tras un cambio */ reload: () => Promise<unknown>; find: (s: Partial<Search>) => void; onRules?: () => void }

/** La calificación: al lado del título o, con `state`, encabezando la protección. Abre cómo subirla. */
export function Score({ state, ...p }: Props & { /** Cómo está el proyecto, en grande */ state?: ReactNode }) {
  const [open, setOpen] = useState(false)
  const { value } = score(p.project, p.rules)
  return (
    <div className="lively contents">
      <button
        type="button"
        onClick={() => setOpen(true)}
        aria-label={tr(`Protección: ${value} de 100. Cómo subirla`, `Protection: ${value} out of 100. How to raise it`)}
        className={state ? 'group flex w-full items-center gap-3.5 px-5 pb-4 pt-5 text-left transition-colors hover:bg-fill/[.03]' : 'group -my-1 flex items-center gap-2.5 rounded-full py-1 pl-1 pr-3 text-left transition-colors hover:bg-fill/[.06]'}
      >
        {state ? <Ring value={value} width={8} className="h-[52px] w-[52px]" text="text-[17px]" /> : <Ring value={value} width={9} className="h-9 w-9" text="text-[12.5px]" />}
        <span className="min-w-0 flex-1">
          {state}
          <span className="block text-[13px] text-ink-3 transition-colors group-hover:text-ink">{grade(value)[0]}</span>
        </span>
        {state && <span aria-hidden className="text-ink-4">›</span>}
      </button>
      {open && <Tips {...p} onClose={() => setOpen(false)} />}
    </div>
  )
}

/** Cuáles faltan por su nombre; si son muchas, las primeras y el resto al tocar. */
function Missing({ names, of }: { names: string[]; of: number }) {
  const [all, setAll] = useState(false)
  const few = 3
  const shown = all || names.length <= few + 1 ? names : names.slice(0, few)
  return (
    <p className="pt-0.5 text-[12.5px] leading-[18px] text-ink-3">
      {names.length === of ? tr('Faltan todas: ', 'All missing: ') : tr(`${names.length === 1 ? 'Falta' : 'Faltan'} ${names.length} de ${of}: `, `${names.length} of ${of} missing: `)}
      <span className="text-ink-2">{shown.join(' · ')}</span>
      {shown.length < names.length && (
        <button type="button" onClick={() => setAll(true)} className="whitespace-nowrap pl-1.5 text-accent hover:underline">
          {tr(`y ${names.length - shown.length} más`, `and ${names.length - shown.length} more`)}
        </button>
      )}
    </p>
  )
}

function Tips({ project: p, rules, reload, find, onRules, onClose }: Props & { onClose: () => void }) {
  const [busy, setBusy] = useState(false)
  const { value, checks } = score(p, rules)
  const left = checks.filter((c) => c.has < 1).map((c) => ({ c, up: gain(c, checks, p.mode) })).sort((a, b) => b.up - a.up)
  const done = checks.filter((c) => c.has === 1)
  const fix = async (c: Check) => {
    setBusy(true)
    const saved = c.id === 'size' ? tr(`${c.title}: ahora rechaza`, `${c.title}: now rejecting`) : tr(`${c.title}: ahora bloquea`, `${c.title}: now blocking`)
    if (c.how === 'rules')
      await saving(async () => {
        // un video grande no es un ataque: se rechaza sin bloquear a nadie
        for (const id of c.rules) await api('set-rule', { app: p.id, id, mode: id === 'size' ? 'deny' : 'block' })
      }, saved)
    else await act('set-app', { id: p.id, [c.how]: 'block' }, saved)
    await reload()
    setBusy(false)
  }
  return (
    <Sheet title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">{tr('Protección', 'Protection')}</h2>} onClose={onClose}>
      <div className="flex flex-col items-center pb-8 pt-3 text-center">
        <Ring value={value} width={7} className="h-[132px] w-[132px]" text="text-[42px] !font-bold !tracking-[-0.04em]" />
        <p className="pt-4 text-[17px] font-semibold tracking-[-0.01em]">{grade(value)[0]}</p>
        <p className="pt-0.5 text-[13.5px] text-ink-3">{left.length ? tr(`${plural(left.length, 'forma', 'formas')} de subirla`, `${plural(left.length, 'way', 'ways')} to raise it`) : tr('Tienes todo lo que recomendamos', 'You have everything we recommend')}</p>
      </div>
      {left.length > 0 && (
        <section>
          <Heading>{tr('Para subirla', 'To raise it')}</Heading>
          <ul className="mt-2 border-t border-fill/[.09]">
            {left.map(({ c, up }) => (
              <li key={c.id} className="flex gap-3 border-b border-fill/[.07] py-3">
                <KindIcon kind={c.icon} className="mt-0.5 h-[17px] w-[17px] text-ink-3" />
                <div className="min-w-0 flex-1">
                  <p className="flex items-baseline gap-2 text-[14px] font-medium leading-5">
                    {c.title}
                    <span className="text-[12.5px] font-semibold tabular-nums text-good">+{up}</span>
                  </p>
                  {c.about && <p className="pt-0.5 text-[12.5px] leading-[18px] text-ink-3">{c.about}</p>}
                  {c.missing.length > 0 && (!c.about || c.missing.length < c.of) && <Missing names={c.missing} of={c.of} />}
                  {c.logged > 0 && (
                    <button type="button" onClick={() => (onClose(), find(c.rules.length === 1 ? { rule: c.rules[0] } : { kind: c.icon, action: 'monitored' }))} className="pt-1 text-[12.5px] leading-[18px] text-warn hover:underline">
                      {tr(`Registró ${plural(c.logged, 'caso', 'casos')}: míralos antes ›`, `Logged ${plural(c.logged, 'case', 'cases')}: look at them first ›`)}
                    </button>
                  )}
                </div>
                <span className="-mr-2.5 -mt-1.5 shrink-0">
                  {c.how !== 'traps' ? (
                    <TextButton edits tone="accent" disabled={busy} onClick={() => void fix(c)}>
                      {c.id === 'size' ? tr('Rechazar', 'Reject') : tr('Bloquear', 'Block')}
                    </TextButton>
                  ) : (
                    onRules && (
                      <TextButton edits tone="accent" onClick={() => (onClose(), onRules())}>
                        {tr('Agregar', 'Add')}
                      </TextButton>
                    )
                  )}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}
      {done.length > 0 && (
        <section className="mt-8">
          <Heading>{tr('Ya bloqueas', 'Already blocking')}</Heading>
          <ul className="mt-3 grid grid-cols-2 gap-x-4 gap-y-2 text-[13px] text-ink-2">
            {done.map((c) => (
              <li key={c.id} className="flex items-center gap-2">
                <svg viewBox="0 0 12 12" aria-hidden className="h-3 w-3 shrink-0 fill-none stroke-good stroke-2" strokeLinecap="round" strokeLinejoin="round">
                  <path d="m2 6.4 2.6 2.6L10 3.4" />
                </svg>
                <span className="truncate">{c.title}</span>
              </li>
            ))}
          </ul>
        </section>
      )}
      <p className="mt-8 text-[12.5px] leading-5 text-ink-3">{tr('Países, proveedores y VPN no cuentan: dependen de dónde está tu gente. Una calificación alta reduce el riesgo, no reemplaza arreglar la app.', 'Countries, providers and VPN do not count: they depend on where your people are. A high score lowers the risk; it does not replace fixing the app.')}</p>
    </Sheet>
  )
}
