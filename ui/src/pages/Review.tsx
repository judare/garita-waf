import { useState } from 'react'
import { api, type Fault } from '../api'
import { ago, COUNTRIES, country, number, plural } from '../format'
import { act, Field, Flag, Heading, Hint, List, Mono, Part, Row, Sheet, Status, TextButton, TextMenu, toast, useLoad } from '../kit'
import { codeFrom, type Lesson, type Suggestion } from '../honeypot'
import { tr } from '../lang'

type Heard = { id: string; lesson: Lesson; count: number; accounts: number; first: number; last: number; codes: string[] }
type Data = { lessons: Heard[]; suggestions: (Suggestion & { accepted: number; dismissed: number })[] }

/** Lo nuevo que cuentan los honeypots. Quien revisa escribe la regla, y les sale como sugerencia a todos. */
export function Review() {
  const { value, error, reload } = useLoad<Data>('lessons', {})
  const [open, setOpen] = useState<Heard | 'new' | null>(null)
  if (!value) return <Status loading error={error} empty={null} />
  return (
    <div className="space-y-9">
      <section>
        <div className="flex min-h-8 items-center gap-6 pb-3">
          <span className="flex flex-1 items-center gap-1">
            <Heading>{tr('Ataques nuevos', 'New attacks')}</Heading>
            <Hint label={tr('Ataques nuevos', 'New attacks')}>{tr('Los que ninguna regla conocía, contados por los honeypots. La regla que publiques les sale como sugerencia a los administradores de cada proyecto.', 'The ones no rule knew, told by the honeypots. The rule you publish shows as a suggestion to the admins of each project.')}</Hint>
          </span>
          <TextButton tone="accent" onClick={() => setOpen('new')}>{tr('Escribir una', 'Write one')}</TextButton>
        </div>
        <List>
          {value.lessons.map((h) => (
            <Row key={h.id}>
              <button type="button" onClick={() => setOpen(h)} className="min-w-0 flex-1 text-left">
                <span className="block truncate text-[14px]"><Mono><span className="text-ink-3">{h.lesson.method}</span> {h.lesson.path}{h.lesson.query && `?${h.lesson.query}`}</Mono></span>
                <span className="block text-[12.5px] text-ink-3">
                  {plural(h.accounts, tr('cuenta', 'account'), tr('cuentas', 'accounts'))} · {plural(h.count, tr('vez', 'time'), tr('veces', 'times'))} · {ago(h.last)}
                  {h.codes.length > 0 && <span className="text-accent"> · {tr('ya le hicieron una regla', 'someone already made a rule')}</span>}
                </span>
              </button>
              <TextButton onClick={() => void act('drop-lesson', { id: h.id }, tr('Descartado', 'Dismissed')).then(reload)}>{tr('Descartar', 'Dismiss')}</TextButton>
              <TextButton tone="accent" onClick={() => setOpen(h)}>{tr('Hacer regla', 'Make a rule')}</TextButton>
            </Row>
          ))}
        </List>
        {!value.lessons.length && <p className="py-4 text-[14px] text-ink-4">{tr('Nada nuevo por ahora', 'Nothing new for now')}</p>}
      </section>
      <section>
        <Heading>{tr('Publicadas', 'Published')}</Heading>
        <div className="mt-2">
          <List>
            {value.suggestions.map((s) => (
              <Row key={s.id}>
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-[14px]">{s.name}</span>
                  <span className="block text-[12.5px] text-ink-3">{tr(`${plural(s.accepted, 'proyecto la aceptó', 'proyectos la aceptaron')} · ${s.dismissed} no · ${ago(s.at)}`, `${plural(s.accepted, 'project accepted it', 'projects accepted it')} · ${s.dismissed} declined · ${ago(s.at)}`)}</span>
                </span>
                <TextButton tone="bad" onClick={() => void act('withdraw-suggestion', { id: s.id }, tr('Ya no se sugiere', 'No longer suggested')).then(reload)}>{tr('Retirar', 'Withdraw')}</TextButton>
              </Row>
            ))}
          </List>
          {!value.suggestions.length && <p className="py-4 text-[14px] text-ink-4">{tr('Ninguna', 'None')}</p>}
        </div>
      </section>
      <Places />
      {open && <Publish heard={open === 'new' ? null : open} onDone={() => (setOpen(null), void reload())} onClose={() => setOpen(null)} />}
    </div>
  )
}

/** Lo que la base de ubicación pone en otro país: se corrige una vez, para todos los servidores. */
function Places() {
  const { value, error, reload } = useLoad<{ places: { ip: string; cc: string }[]; lists: { name: string; nets: number; at: number }[] }>('places', {})
  const [ip, setIp] = useState('')
  const set = async (net: string, cc: string | null) => {
    // el atlas pesa: se baja solo si hace falta
    const at = cc ? (await import('../countries')).centerOf(cc) : {}
    if (!(await act('set-place', { ip: net, cc, ...at }, cc ? tr(`${net} es de ${country(cc)}`, `${net} is from ${country(cc)}`) : tr('Corrección quitada', 'Correction removed')))) return
    if (cc) setIp('')
    await reload()
  }
  return (
    <section>
      <span className="flex items-center gap-1">
        <Heading>{tr('Países corregidos', 'Corrected countries')}</Heading>
        <Hint label={tr('Países corregidos', 'Corrected countries')}>{tr('Una red que cambió de dueño puede salir en otro país, y quedar por fuera. Lo que digas aquí manda sobre la base en todos los servidores, en segundos.', 'A network that changed owner can show up in another country, and be left out. What you say here wins over the database on every server, within seconds.')}</Hint>
      </span>
      <div className="mt-2 flex min-h-11 items-center gap-4 border-b border-fill/[.14]">
        <Field className="min-w-0 flex-1 !text-[14px]" aria-label={tr('IP o red', 'IP or network')} placeholder="203.0.113.0/24" value={ip} onChange={(e) => setIp(e.target.value)} />
        {ip.trim() && <TextMenu label={tr('Es de…', 'It is from…')} value="" icon={(cc) => <Flag cc={cc} className="h-[13px] w-[18px] rounded-[3px]" />} onChange={(cc) => void set(ip.trim(), cc)} options={COUNTRIES} />}
      </div>
      {!value ? (
        <Status loading error={error} empty={null} />
      ) : (
        <>
        <List>
          {value.places.map((p) => (
            <Row key={p.ip}>
              <span className="min-w-0 flex-1 truncate text-[14px]"><Mono>{p.ip}</Mono></span>
              <Flag cc={p.cc} className="h-[13px] w-[18px] rounded-[3px]" />
              <span className="text-[13px] text-ink-3">{country(p.cc)}</span>
              <TextButton onClick={() => void set(p.ip, null)}>{tr('Quitar', 'Remove')}</TextButton>
            </Row>
          ))}
        </List>
        {value.lists.length > 0 && (
          <div className="pt-6">
            <span className="flex items-center gap-1 pb-2">
              <Heading>{tr('Listas automáticas', 'Automatic lists')}</Heading>
              <Hint label={tr('Listas automáticas', 'Automatic lists')}>{tr('Estas redes reparten sus IP entre países y publican dónde está cada una. Se revisan cada 6 horas y le llegan a todos los servidores. Lo que corrijas arriba manda sobre ellas.', 'These networks spread their IPs across countries and publish where each one is. They are checked every 6 hours and reach every server. What you correct above wins over them.')}</Hint>
            </span>
            <List>
              {value.lists.map((l) => (
                <Row key={l.name}>
                  <span className="min-w-0 flex-1 truncate text-[14px]">{l.name}</span>
                  <span className="text-[13px] text-ink-3">{l.at ? <>{tr(`${number(l.nets)} redes`, `${number(l.nets)} networks`)} · {ago(l.at)}</> : tr('Sin descargar', 'Not downloaded')}</span>
                </Row>
              ))}
            </List>
          </div>
        )}
        </>
      )}
    </section>
  )
}

function Publish({ heard, onDone, onClose }: { heard: Heard | null; onDone: () => void; onClose: () => void }) {
  const [name, setName] = useState('')
  const [about, setAbout] = useState('')
  const [english, setEnglish] = useState('')
  // la que alguien ya probó en su servidor sirve más que una inventada
  const [code, setCode] = useState(() => (heard ? (heard.codes[0] ?? codeFrom(heard.lesson)) : ''))
  const [fault, setFault] = useState<Fault | null>(null)
  const publish = async () => {
    try {
      const said = await api<{ fault?: Fault }>('publish-suggestion', { id: heard?.id ?? '', name, about, about_en: english, code })
      setFault(said.fault ?? null)
      if (!said.fault) (toast(tr('Publicada: ya les sale a los administradores', 'Published: admins can see it now')), onDone())
    } catch (e) {
      toast((e as Error).message, true)
    }
  }
  const l = heard?.lesson
  const line = 'w-full border-b border-fill/[.14]'
  return (
    <Sheet wide="mid" title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">{tr('Regla para todos', 'Rule for everyone')}</h2>} onClose={onClose}>
      <form className="space-y-6" onSubmit={(e) => (e.preventDefault(), void publish())}>
        {l && (
          <Part label={tr('Lo que mandaron', 'What was sent')}>
            <pre className="max-h-[220px] overflow-auto whitespace-pre-wrap break-all rounded-[12px] bg-fill/[.05] px-4 py-3 font-mono text-[12px] leading-[18px] text-ink-2">{`${l.method} ${l.path}${l.query ? `?${l.query}` : ''}\nuser-agent: ${l.agent}${l.body ? `\n\n${l.body}` : ''}`}</pre>
          </Part>
        )}
        <Part label={tr('Nombre', 'Name')}>
          <Field aria-label={tr('Nombre', 'Name')} maxLength={80} value={name} onChange={(e) => setName(e.target.value)} className={line} />
        </Part>
        <Part label={tr('Qué detiene', 'What it stops')} hint={tr('en español', 'in Spanish')}>
          <Field aria-label={tr('Qué detiene, en español', 'What it stops, in Spanish')} maxLength={300} value={about} onChange={(e) => setAbout(e.target.value)} className={line} />
        </Part>
        <Part label={tr('Qué detiene', 'What it stops')} hint={tr('en inglés', 'in English')}>
          <Field aria-label={tr('Qué detiene, en inglés', 'What it stops, in English')} maxLength={300} value={english} onChange={(e) => setEnglish(e.target.value)} className={line} />
        </Part>
        <Part label={tr('Código', 'Code')}>
          <textarea aria-label={tr('Código', 'Code')} rows={9} spellCheck={false} autoCapitalize="off" value={code} onChange={(e) => (setCode(e.target.value), setFault(null))} className="block w-full resize-y rounded-[12px] bg-well px-4 py-3 font-mono text-[12.5px] leading-[19px] outline-none shadow-[inset_0_0_0_.5px_var(--edge)]" />
          {fault && <p role="alert" className="pt-2 text-[13px] text-bad">{fault.line ? tr(`Línea ${fault.line}: `, `Line ${fault.line}: `) : ''}<Mono>{fault.message}</Mono></p>}
          <p className="pt-2 text-[12.5px] leading-5 text-ink-3">{tr('Lo que en un sitio es un ataque, en otro puede ser de la app: que pida algo que solo mande quien ataca, además de la ruta.', 'What is an attack on one site may belong to the app on another: ask for something only an attacker would send, besides the path.')}</p>
        </Part>
        <div className="-ml-2.5">
          <TextButton submit tone="accent" disabled={!name.trim() || !about.trim() || !english.trim() || !code.trim()}>{tr('Publicar', 'Publish')}</TextButton>
        </div>
      </form>
    </Sheet>
  )
}
