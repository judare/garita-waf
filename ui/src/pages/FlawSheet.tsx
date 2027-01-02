import { Fragment, useEffect, useState, type ReactNode } from 'react'
import { api } from '../api'
import { gravity } from '../catalog'
import { backFlaw, closeFlaw, openFlaw, useFlaws } from '../flaws'
import { fullDay, number, plural } from '../format'
import { Heading, Prop, Sheet, Status } from '../kit'
import { tr } from '../lang'
import { decimal } from './Explain'

type Text = { es: string; en: string }
type Small = { id: string; name: string; title: Text | null; score: number | null }
/** Una ficha completa (`Flaw` en `src/cloud/catalog.rs`). */
type Flaw = Omit<Small, 'title'> & {
  about: Text
  title: string
  description: string
  vector: string
  used: boolean
  published: string
  modified: string
  details: {
    products?: { name: string; versions: string[] }[]
    products_total?: number
    references?: { url: string; tags?: string[] }[]
    cisa?: { added: string; due?: string; action?: string }
    extended?: string
    likelihood?: string
    consequences?: { scope?: string[]; impact?: string[]; note?: string }[]
    mitigations?: { name: string; text: string }[]
    phases?: string[]
    platforms?: string[]
  }
  /** Cómo se cuenta (`Story` en `src/cloud/story.rs`) */
  story?: { title: Text; kind: Text; steps: { name: Text; text: Text }[]; todo: Text[]; calm?: boolean }
  /** La escena, ya dibujada */
  scene?: Text
  /** A qué versión actualizar */
  fix: { what: string; bad: string; good: string }[]
  /** Sus debilidades */
  weak: Small[]
  /** Las fallas que tienen esta debilidad */
  known: Small[]
}

/** De quién es la ficha, dónde está y con qué permiso se muestra. */
function sourceOf(id: string) {
  if (id.startsWith('CVE-')) return { name: 'NVD', url: `https://nvd.nist.gov/vuln/detail/${id}`, rights: tr('Datos de la NVD del NIST, que no respalda ni certifica a Garita.', 'This product uses the NVD API but is not endorsed or certified by the NVD.') }
  if (id.startsWith('CWE-')) return { name: 'CWE', url: `https://cwe.mitre.org/data/definitions/${id.slice(4)}.html`, rights: '© The MITRE Corporation. CWE™' }
  return { name: 'MITRE ATT&CK', url: `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`, rights: tr('© The MITRE Corporation. Se reproduce y distribuye con su permiso.', '© The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.') }
}

const HIGH = [tr('Alto', 'High'), 'text-bad'], LOW = [tr('Bajo', 'Low'), 'text-ink-2'], NONE = [tr('Ninguno', 'None'), 'text-ink-3']
const REACH = { N: [tr('Internet', 'Internet'), 'text-bad'], A: [tr('La misma red', 'The same network'), 'text-warn'], L: [tr('Dentro del equipo', 'Inside the machine'), 'text-ink-2'], P: [tr('Tocando el equipo', 'Touching the machine'), 'text-ink-2'] }
const HARM = { H: HIGH, L: LOW, N: NONE, C: [tr('Total', 'Complete'), 'text-bad'], P: [tr('Parcial', 'Partial'), 'text-warn'] }
/** Cada parte del vector de CVSS, dicha con palabras: de la versión 2 a la 4. */
const VECTOR: [keys: string[], label: string, values: Record<string, string[]>][] = [
  [['AV'], tr('Desde dónde', 'From where'), REACH],
  [['AC'], tr('Dificultad', 'Difficulty'), { L: [tr('Baja', 'Low'), 'text-bad'], M: [tr('Media', 'Medium'), 'text-warn'], H: [tr('Alta', 'High'), 'text-ink-2'] }],
  [['PR', 'Au'], tr('Cuenta que necesita', 'Account needed'), { N: [tr('Ninguna', 'None'), 'text-bad'], L: [tr('Cualquiera', 'Any'), 'text-warn'], S: [tr('Una', 'One'), 'text-warn'], H: [tr('De administrador', 'An administrator'), 'text-ink-2'], M: [tr('Varias', 'Several'), 'text-ink-2'] }],
  [['UI'], tr('Que alguien haga algo', 'Someone must act'), { N: [tr('No', 'No'), 'text-bad'], R: [tr('Sí', 'Yes'), 'text-ink-2'], P: [tr('Sí', 'Yes'), 'text-ink-2'], A: [tr('Sí', 'Yes'), 'text-ink-2'] }],
  [['C', 'VC'], tr('Ver datos', 'Seeing data'), HARM],
  [['I', 'VI'], tr('Cambiar datos', 'Changing data'), HARM],
  [['A', 'VA'], tr('Tumbar el servicio', 'Taking it down'), HARM],
]
function Vector({ text }: { text: string }) {
  const parts = Object.fromEntries(text.split('/').map((p) => p.split(':'))) as Record<string, string>
  const shown = VECTOR.flatMap(([keys, label, values]) => {
    const said = values[parts[keys.find((k) => parts[k]) ?? ''] ?? '']
    return said ? [{ label, said }] : []
  })
  if (!shown.length) return null
  return (
    <div>
      <dl className="grid grid-cols-2 gap-x-6 sm:grid-cols-4">
        {shown.map(({ label, said }) => (
          <div key={label} className="py-1.5">
            <dt className="text-[12.5px] leading-5 text-ink-3">{label}</dt>
            <dd className={`text-[13.5px] font-medium leading-5 ${said[1]}`}>{said[0]}</dd>
          </div>
        ))}
      </dl>
      <p className="break-all pt-1 font-mono text-[11.5px] text-ink-4">{text}</p>
    </div>
  )
}

/** Lo que va entre ` como código. */
const marked = (p: string) => p.split(/`([^`\n]+)`/).map((s, k) => (k % 2 ? <code key={k} className="rounded-[4px] bg-fill/[.08] px-1 font-mono text-[12px]">{s}</code> : <Fragment key={k}>{s}</Fragment>))

/** El texto de la fuente, en inglés: cada párrafo aparte. */
const Prose = ({ text, className = 'text-ink-2' }: { text: string; className?: string }) => (
  <div lang="en" className={`space-y-2.5 text-[13.5px] leading-[21px] ${className}`}>
    {text.split(/\n{2,}/).map((p, i) => (
      <p key={i} className="whitespace-pre-line break-words">
        {marked(p)}
      </p>
    ))}
  </div>
)

const Block = ({ title, children }: { title: string; children: ReactNode }) => (
  <section className="mt-6">
    <Heading>{title}</Heading>
    <div className="pt-2">{children}</div>
  </section>
)

/** Las primeras, y las demás si se piden. */
function Some<T>({ list, few, total = list.length, row }: { list: T[]; few: number; /** La fuente tiene más de las que se guardan */ total?: number; row: (x: T, i: number) => ReactNode }) {
  const [all, setAll] = useState(false)
  return (
    <>
      <ul className="border-t border-fill/[.07]">{(all ? list : list.slice(0, few)).map(row)}</ul>
      {!all && list.length > few && (
        <button type="button" onClick={() => setAll(true)} className="min-h-8 pt-1.5 text-[13px] font-medium text-accent">
          {tr(`Ver ${number(list.length - few)} más`, `See ${number(list.length - few)} more`)}
        </button>
      )}
      {(all || list.length <= few) && total > list.length && <p className="pt-2 text-[12.5px] text-ink-3">{tr(`Y ${number(total - list.length)} más en la ficha oficial.`, `And ${number(total - list.length)} more on the official page.`)}</p>}
    </>
  )
}

const said = (t: Text) => tr(t.es, t.en)
const Flaws = ({ list }: { list: Small[] }) => (
  <Some
    list={list}
    few={6}
    row={(f) => (
      <li key={f.id} className="border-b border-fill/[.07]">
        <button type="button" onClick={() => openFlaw(f.id)} className="flex min-h-10 w-full items-center gap-3 py-2 text-left text-[13.5px] leading-5 transition-colors hover:text-accent">
          <span className="w-[118px] shrink-0 font-medium">{f.id}</span>
          <span lang={f.title ? undefined : 'en'} className="min-w-0 flex-1 truncate text-ink-3">{f.title ? said(f.title) : f.name}</span>
          {f.score !== null && <b className={`font-semibold ${gravity(f.score).tone}`}>{decimal(f.score)}</b>}
        </button>
      </li>
    )}
  />
)

const dayOf = (text: string) => (Number.isNaN(Date.parse(text)) ? '' : fullDay(Date.parse(text.length === 10 ? `${text}T12:00:00` : text)))
const LIKELY: Record<string, string> = { High: tr('Alta', 'High'), Medium: tr('Media', 'Medium'), Low: tr('Baja', 'Low') }
const OUT = <svg viewBox="0 0 12 12" aria-hidden className="h-2.5 w-2.5 shrink-0 fill-none stroke-current stroke-[1.5]" strokeLinecap="round" strokeLinejoin="round"><path d="M4 2.500H2.500v7h7V8M6.500 2.500h3v3M9.500 2.500 5.500 6.500" /></svg>

/** La ficha de una falla, una debilidad o una técnica: lo de la fuente oficial, aquí mismo. Está una sola vez, en `App`. */
export function FlawSheet() {
  const open = useFlaws()
  // cambiar de sección la cierra
  useEffect(() => closeFlaw, [])
  const id = open.at(-1)
  // una sola hoja: al pasar de una ficha a otra cambia lo de adentro
  return id ? <One id={id} before={open.at(-2)} /> : null
}

function One({ id, before }: { id: string; before?: string }) {
  const [got, setGot] = useState<{ id: string; flaw?: Flaw; error?: string } | null>(null)
  useEffect(() => {
    let alive = true
    api<Flaw>('flaw', { id }).then(
      (flaw) => alive && setGot({ id, flaw }),
      (e: Error) => alive && setGot({ id, error: e.message }),
    )
    return () => void (alive = false)
  }, [id])
  const f = got?.id === id ? got.flaw : undefined
  const source = sourceOf(id)
  const name = f && (f.story ? said(f.story.title) : f.name || f.title)
  return (
    <Sheet
      wide
      onClose={closeFlaw}
      title={
        <>
          {before && (
            <button type="button" onClick={backFlaw} className="-ml-1 mb-1 flex min-h-7 items-center gap-1 text-[13px] font-medium text-accent">
              <svg viewBox="0 0 16 16" aria-hidden className="h-3.5 w-3.5 fill-none stroke-current stroke-[1.7]"><path d="m10 4-4 4 4 4" strokeLinecap="round" strokeLinejoin="round" /></svg>
              {before}
            </button>
          )}
          <h2 className="break-words text-[20px] font-bold leading-6 tracking-[-0.02em]">{name || id}</h2>
          <p className="flex flex-wrap items-center gap-x-2.5 gap-y-1 pt-1.5 text-[13px] text-ink-3">
            {name && <span>{id}{f.story && !id.startsWith('CVE-') && ` · ${said(f.story.kind)}`}</span>}
            {f?.score != null && <b className={`font-semibold ${gravity(f.score).tone}`}>{gravity(f.score).said} {decimal(f.score)}</b>}
            {f?.used && <span className="rounded-[5px] soft bg-bad/15 px-1.5 text-[11.5px] font-semibold leading-5 text-bad">{tr('Se usa en ataques reales', 'Used in real attacks')}</span>}
          </p>
        </>
      }
    >
      {!f ? <Status loading={!got || got.id !== id} error={got?.id === id ? (got.error ?? null) : null} empty={null} /> : <Card key={id} f={f} source={source} />}
    </Sheet>
  )
}

const CHECK = <svg viewBox="0 0 24 24" aria-hidden className="mt-px h-5 w-5 shrink-0 rounded-full bg-good/15 fill-none stroke-good stroke-[2.2] p-[3px]" strokeLinecap="round" strokeLinejoin="round"><path d="m6 12.500 4 4 8-9" /></svg>

function Card({ f, source }: { f: Flaw; source: ReturnType<typeof sourceOf> }) {
  const { details: d, story } = f
  const about = said(f.about)
  return (
    <>
      {about && (f.id.startsWith('CVE-') || !story) && <p className="pb-4 text-[14.5px] leading-[22px] text-ink-2">{marked(about)}</p>}
      {/* la dibuja el cloud, con todo lo que llega de afuera marcado (`esc` en `story.rs`) */}
      {f.scene && <div className="pt-1" dangerouslySetInnerHTML={{ __html: said(f.scene) }} />}
      {story && (
        <ol className="grid gap-x-6 gap-y-4 pt-5 sm:grid-cols-3">
          {story.steps.map((s, i) => (
            <li key={i}>
              <span className="block text-[12.5px] font-semibold leading-5 text-ink-4">{i + 1}</span>
              <h3 className="text-[14.5px] font-semibold leading-5">{said(s.name)}</h3>
              <p className="pt-0.5 text-[13.5px] leading-5 text-ink-3">{said(s.text)}</p>
            </li>
          ))}
        </ol>
      )}
      {f.fix.length > 0 && (
        <Block title={tr('A qué versión actualizar', 'Which version to update to')}>
          <ul className="border-t border-fill/[.07]">
            {f.fix.map((x) => (
              <li key={x.what + x.bad} className="flex items-baseline gap-4 border-b border-fill/[.07] py-2.5 text-[13.5px] leading-5">
                <span className="w-[190px] min-w-0 shrink-0 break-words max-sm:w-[38%]">{x.what}</span>
                <span className="min-w-0 flex-1 text-ink-3">{x.bad}</span>
                <b className="shrink-0 font-semibold">{x.good}</b>
              </li>
            ))}
          </ul>
        </Block>
      )}
      {story && (
        <Block title={story.calm ? tr('Qué significa', 'What it means') : tr('Qué hacer', 'What to do')}>
          <ul>
            {story.todo.map((t, i) => <li key={i} className="flex gap-3 py-2 text-[14.5px] leading-[22px]">{CHECK}<span>{said(t)}</span></li>)}
          </ul>
        </Block>
      )}
      {f.weak.length > 0 && <Block title={tr('Qué debilidad es', 'Which weakness it is')}><Flaws list={f.weak} /></Block>}
      {f.known.length > 0 && <Block title={tr(`${plural(f.known.length, 'falla que Garita reconoce', 'fallas que Garita reconoce')} con esta debilidad`, `${plural(f.known.length, 'flaw', 'flaws')} Garita recognizes with this weakness`)}><Flaws list={f.known} /></Block>}
      <Official source={source} open={!story}>
        {f.description ? (
          <>
            <Prose text={f.description} />
            {d.extended && <Extended text={d.extended} />}
          </>
        ) : (
          <p className="text-[13.5px] text-ink-3">{tr('Aún no llega el texto oficial.', 'The official text has not arrived yet.')}</p>
        )}
        {f.vector && <Block title={tr('Por qué es tan grave', 'What makes it serious')}><Vector text={f.vector} /></Block>}
        {d.consequences && (
          <Block title={tr('Qué puede pasar', 'What can happen')}>
            <Some
              list={d.consequences}
              few={4}
              row={(c, i) => (
                <li key={i} lang="en" className="border-b border-fill/[.07] py-2.5 text-[13.5px] leading-5">
                  <span className="font-medium">{c.impact?.join(', ')}</span>
                  {c.scope && <span className="text-ink-3"> · {c.scope.join(', ')}</span>}
                  {c.note && <Prose text={c.note} className="pt-0.5 text-ink-3" />}
                </li>
              )}
            />
          </Block>
        )}
        {d.products && (
          <Block title={tr('A qué afecta', 'What it affects')}>
            <Some
              list={d.products}
              few={5}
              total={d.products_total}
              row={(p) => (
                <li key={p.name} className="flex gap-4 border-b border-fill/[.07] py-2 text-[13.5px] leading-5 max-sm:flex-col max-sm:gap-0">
                  <span className="w-[210px] shrink-0 break-words font-medium">{p.name}</span>
                  <span className="min-w-0 flex-1 break-words text-ink-3">{p.versions.length ? p.versions.join(' · ') : tr('Todas las versiones', 'Every version')}</span>
                </li>
              )}
            />
          </Block>
        )}
        {d.mitigations && (
          <Block title={tr('Cómo se evita', 'How to prevent it')}>
            <Some list={d.mitigations} few={3} row={(m, i) => <li key={i} className="border-b border-fill/[.07] py-2.5"><p lang="en" className="text-[13.5px] font-medium leading-5">{m.name}</p><Prose text={m.text} className="pt-0.5 text-ink-3" /></li>} />
          </Block>
        )}
        {d.references && (
          <Block title={tr('Referencias', 'References')}>
            <Some
              list={d.references}
              few={4}
              row={(r) => (
                <li key={r.url} className="border-b border-fill/[.07]">
                  <a href={r.url} target="_blank" rel="noopener noreferrer" className="flex min-h-10 items-center gap-3 py-2 text-[13px] leading-5 text-ink-2 transition-colors hover:text-accent">
                    <span className="min-w-0 flex-1 truncate" title={r.url}>{r.url.replace(/^https?:\/\/(?:www\.)?/, '')}</span>
                    {!!r.tags?.length && <span lang="en" className="max-w-[40%] shrink-0 truncate text-[12px] text-ink-4">{r.tags.join(', ')}</span>}
                    {OUT}
                  </a>
                </li>
              )}
            />
          </Block>
        )}
        <dl className="mt-6 border-t border-fill/[.07] empty:hidden">
          {d.cisa && <Prop label="CISA">{tr(`Confirmó ataques el ${dayOf(d.cisa.added)}.`, `Confirmed attacks on ${dayOf(d.cisa.added)}.`)}{d.cisa.action && <span lang="en" className="block text-ink-3">{d.cisa.action}</span>}</Prop>}
          {d.likelihood && <Prop label={tr('Qué tan usada', 'How likely')}>{LIKELY[d.likelihood] ?? d.likelihood}</Prop>}
          {d.phases && <Prop label={tr('Momento', 'Stage')}><span lang="en" className="capitalize">{d.phases.map((p) => p.replaceAll('-', ' ')).join(', ')}</span></Prop>}
          {d.platforms && <Prop label={tr('Dónde', 'Where')}>{d.platforms.join(', ')}</Prop>}
          {dayOf(f.published) && <Prop label={tr('Publicada', 'Published')}>{dayOf(f.published)}</Prop>}
          {dayOf(f.modified) && <Prop label={tr('Actualizada', 'Updated')}>{dayOf(f.modified)}</Prop>}
        </dl>
      </Official>
    </>
  )
}

/** Lo de la fuente, tal cual y en inglés: cerrado, y su enlace siempre a la vista. */
function Official({ source, open: start, children }: { source: ReturnType<typeof sourceOf>; open: boolean; children: ReactNode }) {
  const [open, setOpen] = useState(start)
  return (
    <section className="mt-7 border-t border-fill/[.09] pt-2">
      <div className="flex items-center gap-4">
        <button type="button" aria-expanded={open} onClick={() => setOpen(!open)} className="flex min-h-10 min-w-0 flex-1 items-center gap-2 text-left text-[13.5px] text-ink-2 transition-colors hover:text-ink">
          <svg viewBox="0 0 16 16" aria-hidden className={`h-3.5 w-3.5 shrink-0 fill-none stroke-current stroke-[1.6] transition-transform ${open ? 'rotate-90' : ''}`}><path d="m6 4 4 4-4 4" strokeLinecap="round" strokeLinejoin="round" /></svg>
          {tr('Texto oficial, en inglés', 'Official text')}
        </button>
        <a href={source.url} target="_blank" rel="noopener noreferrer" className="inline-flex min-h-10 shrink-0 items-center gap-1.5 text-[13.5px] font-medium text-accent hover:underline">
          {tr(`Ver en ${source.name}`, `See on ${source.name}`)} {OUT}
        </a>
      </div>
      {open && <div className="pt-2">{children}</div>}
      <p className="pt-2 text-[12px] leading-[18px] text-ink-4">{source.rights}</p>
    </section>
  )
}

/** Lo largo, solo si se pide. */
function Extended({ text }: { text: string }) {
  const [all, setAll] = useState(false)
  return all ? <div className="pt-2.5"><Prose text={text} /></div> : <button type="button" onClick={() => setAll(true)} className="min-h-8 pt-1 text-[13px] font-medium text-accent">{tr('Seguir leyendo', 'Keep reading')}</button>
}
