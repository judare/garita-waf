import { useEffect, useMemo, useState } from 'react'
import { ago, number, plural } from '../format'
import { ATTACKS, bodyOf, DECOYS, DOES, type Decoy, type Visit } from '../honeypot'
import { TECH } from '../honeypotTech'
import { act, Flag, Hint, Locked, Sheet, Switch, TextButton } from '../kit'
import { tr } from '../lang'
import { HEX, Mark } from './HoneypotComb'
import { LOCKED, Output, Site } from './HoneypotReplay'

const Badge = ({ id, size }: { id: string; size: number }) => (
  <svg viewBox="-60 -60 120 120" aria-hidden width={size} height={size} className="shrink-0 text-white">
    <polygon points={HEX} strokeWidth="14" strokeLinejoin="round" fill={TECH[id]?.color} stroke={TECH[id]?.color} />
    <g transform="scale(1.15)"><Mark id={id} /></g>
  </svg>
)

const turn = (app: string, id: string, on: boolean) => {
  const name = DECOYS[id]?.[0] ?? id
  return act('set-decoy', { app, id, on }, on ? tr(`${name}: prendido`, `${name}: on`) : tr(`${name}: apagado`, `${name}: off`))
}

/** Lo saca `cada_tipo_tiene_su_muestra`, en `src/decoy.rs`, de lo que el servidor contesta */
type Sample = { method: string; url: string; body: string; kind: string; answer: string }

/** Un señuelo: qué hace, qué ve quien cae, quiénes han caído, y prenderlo o apagarlo. */
export function DecoySheet({ app, host, d, visits, onChange, onVisit, onClose }: { app: string; host: string; d: Decoy; visits: Visit[]; onChange: () => void; onVisit: (id: string) => void; onClose: () => void }) {
  const [sample, setSample] = useState<Sample | null>(null)
  useEffect(() => {
    void import('../decoySamples.json').then((all) => setSample((all.default as Record<string, Sample>)[d.id] ?? null), () => {})
  }, [d.id])
  const [busy, setBusy] = useState(false)
  const fell = visits.filter((v) => v.decoys?.[d.id]).sort((a, b) => b.last - a.last).slice(0, 6)
  const set = async (on: boolean) => {
    if (busy) return
    setBusy(true)
    if (await turn(app, d.id, on)) onChange()
    setBusy(false)
  }
  return (
    <Sheet
      wide="mid"
      onClose={onClose}
      title={
        <div className="flex items-center gap-3">
          <Badge id={d.id} size={44} />
          <div className="min-w-0">
            <h2 className="truncate text-[20px] font-bold leading-7 tracking-[-0.02em]">{DECOYS[d.id]?.[0] ?? d.id}</h2>
            <p className="text-[13px] leading-5 text-ink-3">{d.count ? `${plural(d.count, tr('atacante', 'attacker'), tr('atacantes', 'attackers'))} ${d.count === 1 ? tr('cayó', 'fell for it') : tr('cayeron', 'fell for it')}` : tr('Nadie ha caído todavía', 'No one has fallen for it yet')}</p>
          </div>
        </div>
      }
    >
      <p className="pt-2 text-[15px] leading-6 text-ink-2">{DOES[d.id]}</p>
      <div className="mt-5 flex items-center gap-1 rounded-[14px] bg-fill/[.05] px-4">
        <Locked>
          <Switch on={d.on} onChange={(on) => void set(on)} className="flex min-h-[52px] w-full items-center gap-4 text-left text-[15px] font-medium">{d.on ? tr('Prendido', 'On') : tr('Apagado', 'Off')}</Switch>
        </Locked>
        <Hint label={tr('Prender o apagar', 'Turn on or off')}>{tr('Apagado, quien lo busque recibe el 403 de siempre. Prendido, nunca contesta en una ruta que tu app use.', 'When off, whoever looks for it gets the usual 403. When on, it never answers on a route your app uses.')}</Hint>
      </div>

      {sample && <Seen id={d.id} s={sample} host={host} />}

      {fell.length > 0 && (
        <>
          <h3 className="pt-8 text-[17px] font-semibold tracking-[-0.01em]">{tr('Los últimos en caer', 'Latest to fall for it')}</h3>
          <ul className="-mx-3 pt-1">
            {fell.map((v) => (
              <li key={v.id}>
                <button type="button" onClick={() => onVisit(v.id)} className="flex min-h-11 w-full items-center gap-3 rounded-[10px] px-3 text-left text-[14px] transition-colors hover:bg-fill/[.05]">
                  <Flag cc={v.place?.cc ?? ''} className="h-[13px] w-[18px] rounded-[3px]" />
                  <span className="min-w-0 flex-1 truncate font-medium">{v.ip || tr('IP oculta', 'Hidden IP')}</span>
                  <span className="text-[13px] tabular-nums text-ink-3">{plural(v.decoys![d.id]!, tr('vez', 'time'), tr('veces', 'times'))} · {ago(v.last)}</span>
                </button>
              </li>
            ))}
          </ul>
        </>
      )}
    </Sheet>
  )
}

const PANE = 'night mt-3 overflow-hidden rounded-[14px] bg-[#14151c] font-mono text-[12.5px] leading-5 text-white ring-1 ring-white/10'

/** Un ataque de muestra, y lo que recibiría quien lo manda: la página, o la respuesta tal cual. */
function Seen({ id, s: raw, host }: { id: string; s: Sample; host: string }) {
  const s = useMemo(() => ({ ...raw, answer: raw.answer.replaceAll('www.example.com', host).replaceAll('PRIVATE_KEY', 'PRIVATE KEY') }), [raw, host])
  const [open, setOpen] = useState(false)
  return (
    <div className="mt-3 rounded-[14px] bg-fill/[.05]">
      <button type="button" aria-expanded={open} onClick={() => setOpen(!open)} className="flex min-h-[52px] w-full items-center gap-4 rounded-[14px] px-4 text-left text-[15px] font-medium transition-colors hover:bg-fill/[.04]">
        <span className="flex-1">{tr('Un ataque de ejemplo', 'An example attack')}</span>
        <svg viewBox="0 0 12 12" aria-hidden className={`h-3.5 w-3.5 fill-none stroke-ink-3 stroke-[1.6] transition-transform duration-300 ease-apple ${open ? 'rotate-180' : ''}`} strokeLinecap="round" strokeLinejoin="round"><path d="m2.500 4.500 3.500 3.500 3.500-3.500" /></svg>
      </button>
      {open && (
        <div className="animate-page px-4 pb-4 pt-1.5">
          <p className="text-[14px] leading-5 text-ink-3">{ATTACKS[id]}</p>
          <div className={`${PANE} px-4 py-3`}>
            <p className="break-all"><span className="text-[#c4a7ff]">{s.method}</span> <span className="text-white/45">{host}</span>{s.url}</p>
            {s.body && <pre className="whitespace-pre-wrap break-all pt-2 text-white/65">{s.body}</pre>}
          </div>

          <h3 className="pt-5 text-[15px] font-medium">{tr('Lo que vería el atacante', 'What the attacker would see')}</h3>
          <div className={PANE}>
            {s.kind.startsWith('text/html') ? (
              <div className="relative h-[330px] bg-white max-sm:h-[240px]"><Site page={{ html: LOCKED + s.answer, ours: false }} name={DECOYS[id]?.[0] ?? id} inner={900} /></div>
            ) : (
              <div className="max-h-[330px] overflow-auto px-4 py-3 text-white/65">
                {spread(s).split('\n').slice(0, 60).map((line, i) => <Output key={i} line={line} hot />)}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
/** Un JSON en una sola línea no se lee */
const spread = (s: Sample) => (s.kind.includes('json') ? bodyOf(s.answer).text : s.answer).trim()

/** Los apagados, para volver a ponerlos. */
export function AddDecoy({ app, list, onChange, onClose }: { app: string; list: Decoy[]; onChange: () => void; onClose: () => void }) {
  const [busy, setBusy] = useState('')
  const add = async (id: string) => {
    setBusy(id)
    if (await turn(app, id, true)) onChange()
    setBusy('')
  }
  return (
    <Sheet wide="mid" onClose={onClose} title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">{tr('Agregar señuelo', 'Add a decoy')}</h2>}>
      <ul className="pt-1">
        {list.map((d) => (
          <li key={d.id} className="flex items-center gap-3 py-2.5">
            <Badge id={d.id} size={42} />
            <span className="min-w-0 flex-1">
              <span className="block truncate text-[15px] font-medium leading-5">{DECOYS[d.id]?.[0] ?? d.id}</span>
              <span className="block truncate text-[13px] leading-5 text-ink-3">{DECOYS[d.id]?.[1]}{d.count > 0 && ` · ${number(d.count)}`}</span>
            </span>
            <TextButton tone="accent" disabled={busy !== ''} onClick={() => void add(d.id)}>{tr('Agregar', 'Add')}</TextButton>
          </li>
        ))}
        {!list.length && <li className="py-4 text-[14px] text-ink-3">{tr('Ya están todos', 'They are all on')}</li>}
      </ul>
    </Sheet>
  )
}
