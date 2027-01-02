import { useEffect, useMemo, useRef, useState } from 'react'
import { canEdit, type AccountDetail, type Attack, type Block, type By } from '../api'
import { gravity } from '../catalog'
import { explain } from '../explain'
import { useCatalog } from '../flaws'
import { ago, attackName, country, plural, remaining } from '../format'
import { useShared } from '../held'
import { LOOKING } from '../impact'
import { Chip, Field, Flag, Mono, useLoad } from '../kit'
import { KindIcon } from '../KindIcon'
import { tr } from '../lang'
import { decimal } from './Explain'

/** Lo que se va a dejar entrar, y qué hacer si dicen que sí. */
export type Allowing = {
  name: string
  /** Una IP: se muestra de dónde es y qué atacó */
  ip?: string
  account?: { by: By; id: string }
  /** Qué pasa, si no es una IP ni una cuenta */
  about?: string
  /** Confiar en la IP, no desbloquearla */
  trust?: boolean
  /** Si es otra cosa: la pregunta y el botón */
  ask?: string
  yes?: string
  /** `reason`: por qué se desbloquea, si lo dijeron */
  go: (reason?: string) => unknown
}

/** Los motivos de siempre se guardan por su id; otro, como lo escribieron. Quedan en Auditoría. */
export const REASONS_IN: Record<string, string> = {
  'false-positive': tr('Falso positivo', 'False positive'),
  known: tr('Es cliente o del equipo', 'Customer or teammate'),
  solved: tr('Ya se resolvió', 'Already solved'),
}

const MOST = 10
type Strong = { id: string; name: string; kind: string; flaw: string; score: number | null; rank: number; route: string; at: number; times: number }

/** Los distintos, del más grave al menos: con CVE por su calificación, después los que hacen daño y al final los que solo miraban. */
function strongest(events: Attack[]): Strong[] {
  const found = new Map<string, Strong>()
  for (const e of events) {
    const told = explain({ ...e, url: e.path })
    const cve = told?.cve
    const name = cve?.name || told?.name || attackName(e)
    const id = cve?.id ?? name
    const same = found.get(id)
    // llegan de lo más nuevo a lo más viejo: queda la ruta del último
    if (same) same.times++
    else found.set(id, { id, name, kind: e.kind, flaw: (cve ?? told?.tactic)?.id ?? '', score: cve?.score ?? null, rank: cve ? 2 + (cve.score ?? 0) : LOOKING.has(e.kind) ? 0 : 1, route: `${e.method} ${e.path}`, at: e.at, times: 1 })
  }
  return [...found.values()].sort((a, b) => b.rank - a.rank || b.times - a.times).slice(0, MOST)
}

const OTHER = 'other'
const BUTTON = 'h-10 truncate rounded-full px-5 text-[14px] font-semibold transition-[opacity,background-color]'

/** Desbloquear y confiar en una IP siempre preguntan. De una IP dice antes lo peor que intentó. */
export function Allow({ app, asked: a, onClose }: { app: string; asked: Allowing; onClose: () => void }) {
  const box = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    // el foco va al panel: un Enter de más no deja entrar a nadie
    box.current!.showModal()
    box.current!.focus()
  }, [])
  // un agente anterior no lo guardaría: no se pregunta
  const asks = !!useShared<{ reasons?: boolean }>('blocks', { app })?.reasons && !a.trust && !!(a.ip || a.account)
  const [why, setWhy] = useState('')
  const [other, setOther] = useState('')
  const title = a.ask ?? (a.trust ? tr(`¿Confiar en ${a.name}?`, `Trust ${a.name}?`) : tr(`¿Dejar entrar a ${a.name}?`, `Allow ${a.name}?`))
  return (
    <dialog
      ref={box}
      tabIndex={-1}
      aria-label={title}
      onClose={(e) => e.target === e.currentTarget && onClose()}
      onClick={(e) => e.target === e.currentTarget && e.currentTarget.close()}
      className="m-auto max-h-none w-[min(400px,calc(100vw-24px))] max-w-none animate-ask overflow-hidden rounded-[26px] bg-panel p-0 text-ink shadow-[0_0_0_.5px_var(--edge),0_30px_80px_var(--shade)] outline-none backdrop:bg-black/55 has-[ol]:w-[min(520px,calc(100vw-24px))]"
    >
      <div className="flex max-h-[min(640px,calc(100dvh-24px))] flex-col">
        <header className="px-7 pt-7 max-sm:px-5">
          <h2 className="break-words text-[22px] font-bold leading-7 tracking-[-0.025em]">{title}</h2>
          <p className="min-h-5 pt-1.5 text-[13.5px] leading-5 text-ink-3">{a.trust ? tr('Entra a este proyecto sin que la revisen, aunque ataque.', 'It gets into this project unchecked, even if it attacks.') : a.ip ? <AboutIp app={app} ip={a.ip} /> : a.account ? <AboutAccount app={app} account={a.account} /> : a.about}</p>
        </header>
        {a.ip && <Worst app={app} ip={a.ip} />}
        {asks && (
          <div role="group" aria-label={tr('Motivo, opcional', 'Reason, optional')} className="px-7 pt-5 max-sm:px-5">
            <p className="pb-2 text-[13px] text-ink-3">{tr('Motivo, opcional', 'Reason, optional')}</p>
            <div className="flex flex-wrap gap-1.5">
              {[...Object.entries(REASONS_IN), [OTHER, tr('Otro', 'Other')] as const].map(([id, label]) => (
                <Chip key={id} on={why === id} onClick={() => setWhy(why === id ? '' : id)}>{label}</Chip>
              ))}
            </div>
            {why === OTHER && <Field autoFocus maxLength={200} placeholder={tr('Cuál', 'Which one')} value={other} onChange={(e) => setOther(e.target.value)} className="mt-2 w-full border-b border-fill/[.14]" />}
          </div>
        )}
        <footer className="grid grid-cols-2 gap-2.5 px-7 pb-7 pt-6 max-sm:px-5">
          <button type="button" onClick={() => box.current!.close()} className={`${BUTTON} bg-fill/[.1] hover:bg-fill/[.16]`}>{tr('Cancelar', 'Cancel')}</button>
          {canEdit() && <button type="button" onClick={() => (box.current!.close(), void a.go((why === OTHER ? other.trim() : why) || undefined))} className={`${BUTTON} bg-accent text-white hover:opacity-85 day:bg-ink`}>{a.yes ?? (a.trust ? tr('Confiar', 'Trust') : tr('Dejar entrar', 'Allow'))}</button>}
        </footer>
      </div>
    </dialog>
  )
}

const held = (until: number | null, female: boolean) => (female ? tr(`Bloqueada ${remaining(until)}`, `Blocked, ${remaining(until)}`) : tr(`Bloqueo: ${remaining(until)}`, `Blocked, ${remaining(until)}`))

function AboutIp({ app, ip }: { app: string; ip: string }) {
  const b = useShared<{ blocks: Block[] }>('blocks', { app })?.blocks.find((b) => b.ip === ip && (b.all || b.app === app))
  if (!b) return null
  return (
    <>
      {b.place && <Flag cc={b.place.cc} className="mr-2 h-3 w-4 rounded-[2.5px]" />}
      {[b.place && country(b.place.cc), b.isp, held(b.until, true)].filter(Boolean).join(' · ')}
    </>
  )
}

function AboutAccount({ app, account: { by, id } }: { app: string; account: { by: By; id: string } }) {
  const b = useShared<AccountDetail>('account', { app, by, id })?.blocks.find((b) => b.by === by)
  return b ? held(b.until, false) : null
}

function Worst({ app, ip }: { app: string; ip: string }) {
  const ready = useCatalog()
  const { value } = useLoad<{ events: Attack[] }>('events', { app, q: ip, all: true }, false)
  // la búsqueda también trae las IP que la contienen: 1.2.3.4 está en 1.2.3.40
  const list = useMemo(() => strongest(value?.events.filter((e) => e.ip === ip) ?? []), [value, ip, ready])
  const box = useRef<HTMLOListElement>(null)
  const [more, setMore] = useState(false)
  const look = () => {
    const el = box.current
    if (el) setMore(el.scrollHeight - el.scrollTop - el.clientHeight > 4)
  }
  useEffect(() => {
    look()
    addEventListener('resize', look)
    return () => removeEventListener('resize', look)
  }, [list])
  if (!list.length) return null
  return (
    <>
      <h3 className="px-7 pb-2 pt-6 text-[13px] font-semibold max-sm:px-5">{tr('Sus ataques más fuertes', 'Its strongest attacks')}</h3>
      <ol
        ref={box}
        onScroll={look}
        className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-4 [scrollbar-width:none] max-sm:px-2"
        style={more ? { maskImage: 'linear-gradient(#000 calc(100% - 56px), transparent)' } : undefined}
      >
        {list.map((s) => (
          <li key={s.id} className="flex items-center gap-3.5 rounded-[14px] px-3 py-2 transition-colors hover:bg-fill/[.055]">
            <span className={`grid h-9 w-11 shrink-0 place-items-center rounded-[10px] text-[14px] font-semibold tabular-nums ${s.score === null ? 'bg-fill/[.07]' : `soft ${s.score >= 7 ? 'bg-bad/[.14]' : 'bg-warn/[.14]'} ${gravity(s.score).tone}`}`}>
              {s.score === null ? <KindIcon kind={s.kind} /> : decimal(s.score)}
            </span>
            <span className="min-w-0 flex-1">
              <span className="flex items-baseline gap-2 text-[12px] leading-5 text-ink-3">
                <span className="truncate text-[14px] font-medium text-ink">{s.name}</span>
                {s.flaw !== s.name && <span className="shrink-0">{s.flaw}</span>}
                <span className="ml-auto shrink-0 pl-2">{ago(s.at)}</span>
              </span>
              <span className="flex items-baseline gap-3 text-[12px] leading-[18px] text-ink-3">
                <span className="min-w-0 flex-1 truncate" title={s.route}><Mono>{s.route}</Mono></span>
                {s.times > 1 && <span className="shrink-0 tabular-nums">{plural(s.times, tr('vez', 'time'), tr('veces', 'times'))}</span>}
              </span>
            </span>
          </li>
        ))}
      </ol>
    </>
  )
}
