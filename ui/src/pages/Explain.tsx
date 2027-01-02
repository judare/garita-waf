import { cveUrl, gravity, type Cve } from '../cves'
import type { Explained } from '../explain'
import type { Tactic } from '../tactics'
import { copy, TextButton } from '../kit'
import { KindIcon } from '../KindIcon'
import { LOCALE, tr } from '../lang'

const OUT = <svg viewBox="0 0 12 12" aria-hidden className="h-2.5 w-2.5 fill-none stroke-current stroke-[1.5]" strokeLinecap="round" strokeLinejoin="round"><path d="M4 2.500H2.500v7h7V8M6.500 2.500h3v3M9.500 2.500 5.500 6.500" /></svg>
const LINK = { target: '_blank', rel: 'noopener noreferrer' }

/** A dónde lleva: la ficha de NVD, o la de MITRE si no tiene CVE */
const pageOf = (c: Cve | Tactic) => ('url' in c ? c.url : cveUrl(c.id))

/** En una fila: el número y qué tan grave es. Con `link`, lleva a la ficha oficial. */
export function CveMark({ cve, link, quiet, className = '' }: { cve: Cve | Tactic; link?: boolean; /** En una lista larga: gris hasta que se señala */ quiet?: boolean; className?: string }) {
  const look = `inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap text-[12px] font-medium ${className}`
  const title = `${cve.name || cve.id}${cve.score === null ? '' : ` · ${gravity(cve.score).said} ${decimal(cve.score)}`}`
  const inside = (
    <>
      {cve.score !== null && <i aria-hidden className={`h-1.5 w-1.5 rounded-full ${gravity(cve.score).dot}`} />}
      {cve.id}
      {!link && cve.score !== null && <b className={`font-semibold ${gravity(cve.score).tone}`}>{decimal(cve.score)}</b>}
    </>
  )
  return link ? <a href={pageOf(cve)} {...LINK} title={title} className={`${look} ${quiet ? 'text-ink-3 transition-colors hover:text-ink' : 'text-accent hover:underline'}`}>{inside}{OUT}</a> : <span title={title} className={`${look} text-ink-3`}>{inside}</span>
}
export const decimal = (n: number) => n.toLocaleString(LOCALE, { minimumFractionDigits: 1 })

const USED = tr('Se usa en ataques reales.', 'It is used in real attacks.')
const MORE = <svg viewBox="0 0 16 16" aria-hidden className="h-3.5 w-3.5 fill-none stroke-current stroke-[1.6]"><path d="m6 4 4 4-4 4" strokeLinecap="round" strokeLinejoin="round" /></svg>
const FEW = 3
/** `GitHub` y `AWS` se quedan como están */
const small = (s: string) => s.replace(/^[A-ZÁÉÍÓÚ][a-záéíóúñ]*(?![A-Za-z])/, (w) => w.toLowerCase())

/** Lo que buscaba en una frase: lo primero, y cuántas cosas más. */
function after(wanted: string[]) {
  const some = wanted.length > FEW + 1 ? wanted.slice(0, FEW) : wanted
  const rest = wanted.length - some.length
  const list = [...some.map(small), ...(rest ? [tr(`${rest} cosas más`, `${rest} more things`)] : [])]
  const said = list.length > 1 ? `${list.slice(0, -1).join(', ')} ${tr('y', 'and')} ${list.at(-1)}` : list[0]
  return tr(`Buscaba ${said}.`, `It was after ${said}.`)
}

/** Qué intentaba: el nombre, qué tan grave es y una frase. Lo demás, al abrirlo. */
export function Explain({ e, kind, safe, titled }: { e: Explained; kind: string; /** Lo contestó el honeypot: nada llegó a la app */ safe?: boolean; /** El nombre ya es el título de la hoja */ titled?: string }) {
  const { cve, tactic, how, wanted, hidden } = e
  const page = cve ?? tactic
  const first = wanted.length ? after(wanted) : how
  const score = cve && cve.score !== null && (
    <span className={`shrink-0 text-[13px] font-semibold ${gravity(cve.score).tone}`} title={tr('Calificación CVSS, de 0 a 10', 'CVSS score, from 0 to 10')}>{gravity(cve.score).said} {decimal(cve.score)}</span>
  )
  const more = (wanted.length > 0 && !!how) || wanted.length > FEW + 1 || hidden.length > 0 || !!tactic
  const link = page && (
    <a href={pageOf(page)} {...LINK} title={tr('Ver la ficha oficial', 'See the official page')} className="inline-flex min-h-7 items-center gap-1.5 text-[12.5px] max-sm:order-last max-sm:basis-full text-ink-3 transition-colors hover:text-ink">{page.id}{OUT}</a>
  )
  return (
    <section aria-label={tr('Qué intentaba', 'What it tried to do')} className="rounded-[14px] bg-fill/[.05] px-4 pb-2.5 pt-3.5 text-[13.5px] leading-5">
      <div className="flex flex-wrap items-center gap-x-2">
        {!titled && <KindIcon kind={kind || 'rce'} className="h-[17px] w-[17px] shrink-0 text-bad" />}
        <h4 className={`min-w-0 flex-1 truncate font-semibold ${titled ? 'text-[13.5px]' : 'text-[15px]'}`}>{titled ? (cve && cve.name !== titled ? cve.name : e.name !== titled && e.name) || tr('Qué intentaba', 'What it tried to do') : e.name}</h4>
        {link}
        {score}
      </div>
      {first && <p className="pt-1 text-ink-2">{first}</p>}
      {more ? (
        <details className="group/more">
          <summary className="flex min-h-7 w-fit cursor-pointer list-none items-center gap-1 pt-1 text-[13px] font-medium text-accent [&::-webkit-details-marker]:hidden">
            {tr('Ver detalle', 'See details')}
            <span className="transition-transform group-open/more:rotate-90">{MORE}</span>
          </summary>
          <div className="space-y-3 pb-1.5 pt-2">
            {wanted.length > 0 && how && <p className="text-ink-2">{how}{cve?.used && ` ${USED}`}</p>}
            {wanted.length > FEW + 1 && (
              <ul className="grid gap-x-5 border-t border-fill/[.09] pt-2.5 sm:grid-cols-2">
                {wanted.map((w) => <li key={w} className="py-0.5">{w}</li>)}
              </ul>
            )}
            {hidden.length > 0 && (
              <details className="group/code border-t border-fill/[.09] pt-2">
                <summary className="flex min-h-7 w-fit cursor-pointer list-none items-center gap-1 text-[13px] font-medium text-accent [&::-webkit-details-marker]:hidden">
                  {tr('El código que traía escondido', 'The code it was hiding')}
                  <span className="transition-transform group-open/code:rotate-90">{MORE}</span>
                </summary>
                <pre className="mt-1.5 max-h-[300px] overflow-auto whitespace-pre-wrap break-all rounded-[10px] bg-well px-3.5 py-3 font-mono text-[12px] leading-[18px] text-ink-2">{hidden.join('\n\n')}</pre>
                <div className="-ml-2.5"><TextButton onClick={() => copy(hidden.join('\n\n'))}>{tr('Copiar', 'Copy')}</TextButton></div>
              </details>
            )}
            {tactic && <p className="text-[12.5px] text-ink-3">{tr('No tiene CVE: no es la falla de un programa concreto.', 'It has no CVE: it is not the flaw of a specific program.')}</p>}
            {safe && <p className="flex items-center gap-1.5 border-t border-fill/[.09] pt-2.5 text-[12.5px] text-ink-3"><i aria-hidden className="h-1.5 w-1.5 rounded-full bg-good" />{tr('No llegó a tu app: le contestó el honeypot', 'It did not reach your app: the honeypot answered')}</p>}
          </div>
        </details>
      ) : (
        cve?.used && <p className="pt-1 text-ink-3">{USED}</p>
      )}
    </section>
  )
}
