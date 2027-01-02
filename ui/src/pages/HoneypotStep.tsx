import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { explain } from '../explain'
import { attackName, number } from '../format'
import { bodyOf, lasted, queryOf, replyName, type Asked, type Visit } from '../honeypot'
import { copy, Mono, Sheet, TextButton } from '../kit'
import { tr } from '../lang'
import { CveMark, Explain } from './Explain'
import { pageAnswered, Site } from './HoneypotReplay'

export const CHIP = 'inline-block shrink-0 rounded-[5px] px-1.5 text-[11px] font-semibold leading-[18px]'
const WELL = 'overflow-hidden rounded-[14px] bg-well shadow-[inset_0_0_0_.5px_var(--edge)]'
/** Texto y nada más: lo escribió quien ataca. */
const PRE = 'max-h-[480px] overflow-auto whitespace-pre-wrap break-all px-4 py-3 font-mono text-[12px] leading-[18px] text-ink-2'

/** Lo que intentó correr en el servidor, y lo que le salió, como se ve en una terminal. */
export function Commands({ v }: { v: Visit & { requests: Asked[] } }) {
  const [all, setAll] = useState(false)
  // las visitas de antes no dicen en cuál solicitud fue
  const ran: { command: string; out?: string | null }[] = v.requests.filter((r) => r.command).map((r) => ({ command: r.command!, out: outOf(r) }))
  const list: typeof ran = ran.length ? ran : v.commands.map((command) => ({ command }))
  if (!list.length) return null
  const FEW = 6
  return (
    <section aria-label={tr('Comandos que intentó', 'Commands it tried')} className="mt-6">
      <div className="flex min-h-8 items-center gap-2 pb-1.5">
        <h3 className="text-[15px] font-semibold">{tr('Comandos que intentó', 'Commands it tried')}</h3>
        <span className="flex-1 text-[13px] text-ink-3">{number(list.length)}</span>
        <TextButton onClick={() => copy(list.map((c) => c.command).join('\n'))}>{tr('Copiar', 'Copy')}</TextButton>
      </div>
      <div className={`${WELL} max-h-[420px] space-y-2.5 overflow-y-auto px-4 py-3 font-mono text-[12px] leading-[18px]`}>
        {(all ? list : list.slice(0, FEW)).map((c, i) => (
          <div key={i}>
            <p className="flex gap-2 break-all">
              <span aria-hidden className="select-none text-good">$</span>
              <span className="min-w-0 flex-1 whitespace-pre-wrap font-medium text-ink">{c.command}</span>
            </p>
            {c.out && <pre className="line-clamp-4 whitespace-pre-wrap break-all pl-[15px] text-ink-3">{c.out}</pre>}
          </div>
        ))}
      </div>
      <p className="pt-1.5 text-[12.5px] text-ink-3">
        {tr('Nada se corrió: las salidas son inventadas.', 'Nothing ran: the output is made up.')}
        {!all && list.length > FEW && <button type="button" onClick={() => setAll(true)} className="pl-2 font-medium text-accent">{tr(`Ver los ${number(list.length)}`, `See all ${number(list.length)}`)}</button>}
      </p>
    </section>
  )
}
/** Una página entera no es la salida de un comando. */
const outOf = (r: Asked) => (r.answer && r.answer_kind?.startsWith('text/plain') ? r.answer.trim() : null)

const timeOf = (r: Asked) => new Date(r.at).toLocaleTimeString(undefined, { hour12: false })

/** Una solicitud en la lista; al tocarla se abre en su hoja. */
export function Step({ r, onOpen }: { r: Asked; onOpen: () => void }) {
  const time = timeOf(r)
  const e = useMemo(() => explain(r), [r])
  const flaw = e?.cve ?? e?.tactic
  return (
    <div className="border-b border-fill/[.07]">
      {/* el botón cubre la fila por debajo: así el enlace del CVE no queda dentro de otro botón */}
      <div className="relative -mx-2.5 flex items-start gap-3 rounded-[10px] px-2.5 py-2.5 text-[13px] leading-5 transition-colors hover:bg-fill/[.03]">
        <button type="button" aria-haspopup="dialog" aria-label={`${time} ${r.method} ${r.url.slice(0, 120)}`} onClick={onOpen} className="absolute inset-0 rounded-[10px]" />
        <span className="pointer-events-none relative shrink-0 tabular-nums text-ink-3">{time}</span>
        <span className="min-w-0 flex-1">
          <span className="block truncate"><Mono><span className="text-ink-3">{r.method}</span> {r.url}</Mono></span>
          <span className="block truncate text-[12.5px] text-ink-3">
            {r.kind && <span className="text-ink-2 sm:hidden">{e?.name ?? attackName(r)} · </span>}
            {r.command ? <Mono><span className="text-good">$</span> {r.command}</Mono> : e?.wanted.length ? tr(`Buscaba: ${e.wanted.slice(0, 3).join(' · ')}`, `After: ${e.wanted.slice(0, 3).join(' · ')}`) : replyName(r.reply)}
          </span>
        </span>
        {r.new && <span className={`${CHIP} soft bg-accent/15 text-accent`}>{tr('Nuevo', 'New')}</span>}
        {r.kind && (
          <span className="flex shrink-0 flex-col items-end max-sm:hidden">
            <span className="text-ink-2">{e?.name ?? attackName(r)}</span>
            {flaw && <CveMark link quiet cve={flaw} className="relative leading-5" />}
          </span>
        )}
        <span className="w-7 shrink-0 text-right tabular-nums text-ink-4">{r.status}</span>
        <svg viewBox="0 0 16 16" aria-hidden className="mt-0.5 h-4 w-4 shrink-0 fill-none stroke-ink-4 stroke-[1.6]"><path d="m6 4 4 4-4 4" strokeLinecap="round" strokeLinejoin="round" /></svg>
      </div>
    </div>
  )
}

const ARROW = (d: string) => <svg viewBox="0 0 16 16" aria-hidden className="h-4 w-4 fill-none stroke-current stroke-[1.7]"><path d={d} strokeLinecap="round" strokeLinejoin="round" /></svg>

/** Una solicitud sola: qué intentaba, qué mandó y qué se le contestó. Con las flechas se pasa a la de al lado. */
export function StepSheet({ list, at, host, onAt, onRule, onClose }: { list: Asked[]; at: number; host: string; onAt: (at: number) => void; onRule: (r: Asked) => void; onClose: () => void }) {
  const r = list[at]!
  const { path, query } = queryOf(r.url)
  const e = useMemo(() => explain(r), [r])
  const name = e?.name ?? (r.kind ? attackName(r) : tr('Solicitud', 'Request'))
  const top = useRef<HTMLDivElement>(null)
  useEffect(() => void top.current?.parentElement?.scrollTo(0, 0), [at])
  const go = (to: number) => list[to] && onAt(to)
  useEffect(() => {
    const press = (ev: KeyboardEvent) => {
      const step = { ArrowLeft: -1, ArrowRight: 1 }[ev.key]
      // con otra hoja encima, las flechas son de ella
      if (step && !ev.metaKey && !ev.altKey && [...document.querySelectorAll('dialog[open]')].at(-1)?.contains(top.current)) go(at + step)
    }
    addEventListener('keydown', press)
    return () => removeEventListener('keydown', press)
  })
  const turn = (to: number, label: string, d: string) => (
    <button type="button" aria-label={label} title={label} disabled={!list[to]} onClick={() => go(to)} className="grid h-8 w-8 place-items-center rounded-full bg-fill/[.07] text-ink-2 transition-colors enabled:hover:bg-fill/[.13] disabled:opacity-35">{ARROW(d)}</button>
  )
  return (
    <Sheet
      wide
      onClose={onClose}
      title={
        <>
          <h2 className="text-[20px] font-bold tracking-[-0.02em]">{name}</h2>
          <p className="pt-1 text-[13.5px] leading-5 tabular-nums text-ink-3">{timeOf(r)}{list.length > 1 && ` · ${tr(`${number(at + 1)} de ${number(list.length)}`, `${number(at + 1)} of ${number(list.length)}`)}`}</p>
        </>
      }
      footer={
        <>
          <span className="-ml-2.5 flex-1"><TextButton edits tone="accent" onClick={() => onRule(r)}>{tr('Crear regla con esto', 'Create a rule from this')}</TextButton></span>
          {list.length > 1 && turn(at - 1, tr('Anterior', 'Previous'), 'm10 4-4 4 4 4')}
          {list.length > 1 && turn(at + 1, tr('Siguiente', 'Next'), 'm6 4 4 4-4 4')}
        </>
      }
    >
      <div ref={top} key={at} className="space-y-5">
        {e && <Explain titled={name} e={e} kind={r.kind} safe />}
        <Pane title={tr('Lo que mandó', 'What it sent')} right={<TextButton onClick={() => copy(rawOf(r))}>{tr('Copiar', 'Copy')}</TextButton>}>
          <p className="flex items-start gap-2.5 px-4 py-3">
            <span className={`${CHIP} mt-px bg-fill/[.09] font-mono text-ink-2`}>{r.method}</span>
            <span className="min-w-0 flex-1 break-all font-mono text-[12.5px] leading-5">{path}</span>
          </p>
          {query.length > 0 && <Fold open title={tr('Parámetros', 'Parameters')} count={query.length}><Pairs list={query} /></Fold>}
          {r.body && <Body r={r} />}
          {r.headers.length > 0 && <Fold title={tr('Encabezados', 'Headers')} count={r.headers.length}><Pairs list={r.headers} /></Fold>}
        </Pane>
        <Answer r={r} host={host} />
      </div>
    </Sheet>
  )
}

/** Lo que se le respondió. Una página se ve como la vio; con "Raw", su código. */
function Answer({ r, host }: { r: Asked; host: string }) {
  const [raw, setRaw] = useState(false)
  const page = useMemo(() => pageAnswered(r, host), [r, host])
  return (
    <Pane title={tr('Lo que se le respondió', 'What it got')} right={
    r.answer ? (
      <span className="flex items-center gap-1">
        {page && <TextButton onClick={() => setRaw(!raw)}>{raw ? tr('Ver la página', 'See the page') : 'Raw'}</TextButton>}
        <TextButton onClick={() => copy(r.answer!)}>{tr('Copiar', 'Copy')}</TextButton>
      </span>
    ) : null
      }>
      <p className="flex flex-wrap items-center gap-x-2.5 gap-y-1 px-4 py-3 text-[13px] leading-5">
        <span className={`${CHIP} bg-fill/[.09] tabular-nums text-ink-2`}>{r.status}</span>
        <span className="min-w-0 flex-1">{replyName(r.reply)}</span>
        <span className="text-[12.5px] text-ink-3">{[r.answer_kind?.split(';')[0], r.wait > 0 && tr(`esperó ${lasted(Math.max(r.wait, 1000))}`, `waited ${lasted(Math.max(r.wait, 1000))}`)].filter(Boolean).join(' · ')}</span>
      </p>
      {page && !raw ? (
        <>
          <div className="relative h-[440px] border-t border-fill/[.09] bg-white max-sm:h-[300px]"><Site page={page.page} name={replyName(r.reply)} user={page.user} pass={page.pass} inner={900} /></div>
          {!page.same && <p className="border-t border-fill/[.09] px-4 py-2.5 text-[12.5px] leading-5 text-ink-3">{tr('Reconstruida: no se guardó la respuesta completa.', 'Rebuilt: the full answer was not kept.')}</p>}
        </>
      ) : r.answer ? <pre className={`${PRE} border-t border-fill/[.09]`}>{bodyOf(r.answer).text}</pre> : <p className="border-t border-fill/[.09] px-4 py-3 text-[12.5px] text-ink-3">{r.answer_size ? tr(`Un archivo de ${number(r.answer_size)} bytes`, `A file of ${number(r.answer_size)} bytes`) : r.answer_kind ? tr('Una respuesta sin contenido', 'An answer with no content') : tr('No se guardó: es de antes de que Garita anotara las respuestas (versión 1.21)', 'Not kept: it is from before Garita recorded its answers (version 1.21)')}</p>}
    </Pane>
  )
}

const rawOf = (r: Asked) => `${r.method} ${r.url}\n${r.headers.map(([k, v]) => `${k}: ${v}`).join('\n')}${r.body ? `\n\n${r.body}` : ''}`

const Pane = ({ title, right, children }: { title: string; right: ReactNode; children: ReactNode }) => (
  <section aria-label={title}>
    <div className="flex min-h-8 items-center">
      <h4 className="flex-1 text-[12.5px] font-medium text-ink-3">{title}</h4>
      {right}
    </div>
    <div className={WELL}>{children}</div>
  </section>
)

function Body({ r }: { r: Asked }) {
  const { text, fields } = bodyOf(r.body!)
  return (
    <Fold open title={tr('Body', 'Body')} count={null} note={`${number(r.size)} bytes`}>
      {fields ? <Pairs list={fields} /> : <pre className={PRE}>{text}</pre>}
    </Fold>
  )
}

function Fold({ title, count, note, open = false, children }: { title: string; count: number | null; note?: string; open?: boolean; children: ReactNode }) {
  return (
    <details open={open} className="group/fold border-t border-fill/[.09]">
      <summary className="flex min-h-9 cursor-pointer list-none items-center gap-2 px-4 text-[12.5px] text-ink-3 transition-colors hover:bg-fill/[.03] [&::-webkit-details-marker]:hidden">
        <svg viewBox="0 0 16 16" aria-hidden className="h-3.5 w-3.5 fill-none stroke-current stroke-[1.6] transition-transform group-open/fold:rotate-90"><path d="m6 4 4 4-4 4" strokeLinecap="round" strokeLinejoin="round" /></svg>
        <span className="flex-1">{title}</span>
        {count !== null ? number(count) : note}
      </summary>
      <div className="pb-1.5">{children}</div>
    </details>
  )
}

const Pairs = ({ list }: { list: [string, string][] }) => (
  <dl className="px-4 pb-1.5 font-mono text-[12px] leading-[18px]">
    {list.map(([k, v], i) => (
      <div key={i} className="flex gap-4 py-[3px]">
        <dt className="w-[34%] max-w-[190px] shrink-0 break-all text-ink-3">{k}</dt>
        <dd className="min-w-0 flex-1 whitespace-pre-wrap break-all text-ink-2">{v}</dd>
      </div>
    ))}
  </dl>
)
