import { cveUrl, gravity, type Cve } from '../cves'
import type { Explained } from '../explain'
import { copy, TextButton } from '../kit'
import { KindIcon } from '../KindIcon'
import { LOCALE, tr } from '../lang'

const OUT = <svg viewBox="0 0 12 12" aria-hidden className="h-2.5 w-2.5 fill-none stroke-current stroke-[1.5]" strokeLinecap="round" strokeLinejoin="round"><path d="M4 2.500H2.500v7h7V8M6.500 2.500h3v3M9.500 2.500 5.500 6.500" /></svg>
const LINK = { target: '_blank', rel: 'noopener noreferrer' }

/** En una fila: el número y qué tan grave es. Con `link`, lleva a la ficha oficial. */
export function CveMark({ cve, link, className = '' }: { cve: Cve; link?: boolean; className?: string }) {
  const look = `inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap text-[12px] font-medium ${className}`
  const title = `${cve.name}${cve.score === null ? '' : ` · ${gravity(cve.score).said} ${decimal(cve.score)}`}`
  const inside = (
    <>
      {cve.score !== null && <i aria-hidden className={`h-1.5 w-1.5 rounded-full ${gravity(cve.score).dot}`} />}
      {cve.id}
      {!link && cve.score !== null && <b className={`font-semibold ${gravity(cve.score).tone}`}>{decimal(cve.score)}</b>}
    </>
  )
  return link ? <a href={cveUrl(cve.id)} {...LINK} title={title} className={`${look} text-accent hover:underline`}>{inside}{OUT}</a> : <span title={title} className={`${look} text-ink-3`}>{inside}</span>
}
const decimal = (n: number) => n.toLocaleString(LOCALE, { minimumFractionDigits: 1 })

/** Qué intentaba, antes de todo lo técnico. */
export function Explain({ e, kind, safe, titled }: { e: Explained; kind: string; /** Lo contestó el honeypot: nada llegó a la app */ safe?: boolean; /** El nombre ya es el título de la hoja */ titled?: boolean }) {
  return (
    <section aria-label={tr('Qué intentaba', 'What it tried to do')} className="rounded-[14px] soft bg-bad/[.09] px-4 py-3.5 text-[13.5px] leading-5">
      {!titled && (
        <h4 className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
          <KindIcon kind={kind || 'rce'} className="h-[17px] w-[17px] shrink-0 text-bad" />
          <span className="text-[15px] font-semibold">{e.name}</span>
        </h4>
      )}
      {e.cve && (
        <p className={`flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[12.5px] text-ink-3 ${titled ? '' : 'pt-1.5'}`}>
          <span className="font-medium text-ink">{e.cve.id}</span>
          {e.cve.name !== e.name && <span>{e.cve.name}</span>}
          {e.cve.score !== null && (
            <span className="inline-flex items-center gap-1" title={tr('Calificación CVSS, de 0 a 10', 'CVSS score, from 0 to 10')}>
              <b className={`font-semibold ${gravity(e.cve.score).tone}`}>{gravity(e.cve.score).said} {decimal(e.cve.score)}</b>{tr('de 10', 'out of 10')}
            </span>
          )}
          {e.cve.used && <span title={tr('La CISA de Estados Unidos la tiene en su lista de fallas explotadas', 'The US CISA lists it among its exploited flaws')}>{tr('Se usa en ataques reales', 'Used in real attacks')}</span>}
        </p>
      )}
      {e.how && <p className={`text-ink-2 ${titled && !e.cve ? '' : 'pt-1.5'}`}>{e.how}</p>}
      {e.cve && (
        <a href={cveUrl(e.cve.id)} {...LINK} className="mt-2.5 inline-flex h-8 items-center gap-1.5 rounded-full bg-fill/[.09] px-3.5 text-[13px] font-medium transition-colors hover:bg-fill/[.14]">
          {tr('Ver la ficha oficial', 'See the official page')}{OUT}
        </a>
      )}
      {e.wanted.length > 0 && (
        <>
          <p className="pt-3 text-[12.5px] text-ink-3">{tr('Qué buscaba', 'What it was after')}</p>
          <ul className="grid gap-x-5 pt-1 sm:grid-cols-2">
            {e.wanted.map((w) => (
              <li key={w} className="flex gap-2 py-0.5"><i aria-hidden className="mt-[7px] h-1.5 w-1.5 shrink-0 rounded-full bg-bad" />{w}</li>
            ))}
          </ul>
        </>
      )}
      {e.hidden.length > 0 && (
        <details className="group/code pt-3">
          <summary className="flex min-h-7 cursor-pointer list-none items-center gap-1.5 font-medium text-accent [&::-webkit-details-marker]:hidden">
            {tr('Ver el código que traía escondido', 'See the code it was hiding')}
            <svg viewBox="0 0 16 16" aria-hidden className="h-3.5 w-3.5 fill-none stroke-current stroke-[1.6] transition-transform group-open/code:rotate-90"><path d="m6 4 4 4-4 4" strokeLinecap="round" strokeLinejoin="round" /></svg>
          </summary>
          <pre className="mt-1.5 max-h-[300px] overflow-auto whitespace-pre-wrap break-all rounded-[10px] bg-well px-3.5 py-3 font-mono text-[12px] leading-[18px] text-ink-2">{e.hidden.join('\n\n')}</pre>
          <div className="-ml-2.5"><TextButton onClick={() => copy(e.hidden.join('\n\n'))}>{tr('Copiar', 'Copy')}</TextButton></div>
        </details>
      )}
      {safe && <p className="flex items-center gap-1.5 pt-3 text-[12.5px] text-ink-2"><i aria-hidden className="h-1.5 w-1.5 rounded-full bg-good" />{tr('No llegó a tu app: le contestó el honeypot', 'It did not reach your app: the honeypot answered')}</p>}
    </section>
  )
}
