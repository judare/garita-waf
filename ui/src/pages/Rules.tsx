import { Children, createContext, Fragment, isValidElement, useContext, useEffect, useState, type ComponentProps, type ReactElement, type ReactNode } from 'react'
import { canEdit, api, stops, type Custom, type Find, type FloodBy, type Mode, type Project, type Route, type Rule, type Rules as Data, type Search } from '../api'
import { Behavior, GENTLE } from './Behavior'
import { BlockTimes } from './BlockTimes'
import { HoneypotFrom } from './HoneypotSheet'
import { HowItWorks } from './HowItWorks'
import { Networks } from './Networks'
import { Performance } from './Performance'
import { Score } from './Score'
import { ReputationSheet } from './ReputationSheet'
import { Single } from './Single'
import { forgetReputation } from '../reputation'
import { RuleEditor } from './RuleEditor'
import { Suggestions } from './Suggestions'
import type { Suggestion } from '../honeypot'
import { country, FLOOD_BY, inText, kindName, lapse, number, plural, SEVERITIES } from '../format'
import { act, Countries, Field, Heading, Hint, Locked, MODES, MODE_TONES, NumberField, PageTitle, Part, saving, Segmented, Sheet, Status, TextButton, TextMenu, useLoad } from '../kit'
import { KindIcon } from '../KindIcon'
import { EXAMPLES } from '../examples'
import { suggestTraps } from '../traps'
import { tr } from '../lang'

/** Qué busca cada tipo, para quien no conoce los nombres. */
const ABOUT: Record<string, string> = {
  probe: tr('Buscan archivos y paneles olvidados: .env, WordPress, respaldos', 'Look for forgotten files and panels: .env, WordPress, backups'),
  sqli: tr('Meten SQL en un dato para leer o cambiar la base', 'Put SQL in a value to read or change the database'),
  rce: tr('Meten comandos para que el servidor los corra', 'Send commands for the server to run'),
  traversal: tr('Piden archivos por fuera de la app: ../../etc/passwd', 'Ask for files outside the app: ../../etc/passwd'),
  operator: tr('Cambian objetos de JavaScript, encabezados internos o el token de la sesión', 'Tamper with JavaScript objects, internal headers or the session token'),
  xss: tr('Meten código para que corra en el navegador de otra persona', "Send code to run in someone else's browser"),
  mongo: tr('Operadores, cambios y comandos de la base metidos en un dato', 'Database operators, changes and commands inside a value'),
  graphql: tr('Piden el esquema, o consultas hechas para cargar el servidor', 'They ask for the schema, or send queries made to load the server'),
  redis: tr('Comandos para Redis metidos en un dato', 'Redis commands inside a value'),
  elastic: tr('Consultas directas al buscador, o con código', 'Direct queries to the search engine, or with code'),
  errors: tr('Una IP que junta muchas respuestas de error de tu app en 5 minutos, con un número para cada una. Repetir la misma solicitud cuenta una vez, y si tu app le falla a casi todos no se bloquea a nadie', 'An IP that collects many error answers from your app in 5 minutes, with its own number for each. Repeating the same request counts once, and if your app fails for almost everyone nobody is blocked'),
  tool: tr('Programas de ataque conocidos: sqlmap, nikto', 'Known attack tools: sqlmap, nikto'),
  encoded: tr('Mandan un número como 0x1F o 0b101 para esconder su valor, en la URL o en los datos', 'Send a number as 0x1F or 0b101 to hide its value, in the URL or the data'),
  file: tr('Suben un programa o código, muchas veces como si fuera una foto. Se mira el nombre y el comienzo de cada archivo', 'Upload a program or code, often posing as a photo. The name and the start of each file are checked'),
}
/** Qué pasa con lo que se detecta. */
const MEANS: Record<Mode, string> = {
  block: tr('se rechaza y se bloquea la IP', 'rejected and the IP is blocked'),
  deny: tr('se rechaza, sin bloquear la IP', 'rejected, without blocking the IP'),
  monitor: tr('pasa y queda en Ataques', 'gets in and shows in Attacks'),
  off: tr('no se revisa', 'not checked'),
}

/** Los tipos que son de una herramienta. */
const TOOLS = ['mongo', 'graphql', 'redis', 'elastic']
/** Se saben con la respuesta de la app: ya no hay qué rechazar. */
const LATE = MODES.filter(([m]) => m !== 'deny')
/** Las que solo registran. */
const QUIET = MODES.filter(([m]) => !stops(m))

/** Cuánto dura el bloqueo de una regla. */
const lastsWith = (bans: Data['bans']) => (r: Pick<Rule, 'severity'>) => {
  const minutes = r.severity && bans[r.severity]
  return minutes === undefined ? '' : minutes ? tr(`El bloqueo dura ${lapse(minutes)}`, `The block lasts ${lapse(minutes)}`) : tr('El bloqueo es definitivo', 'The block is permanent')
}
const also = (...parts: (string | undefined)[]) => parts.filter(Boolean).join('. ')
/** Las propias ya dicen en su código si rechazan o bloquean. */
const CUSTOM_MODES = [
  ['block', tr('Activa', 'On')],
  ['monitor', tr('En prueba', 'Trial')],
  ['off', tr('Apagada', 'Off')],
] as const satisfies readonly (readonly [Mode, string])[]

/** Dónde está una regla: en su fila, adentro de un tipo, o es una propia. */
export type RulePlace = { line: string } | { kind: string } | { custom: string }
const URL_LINE = tr('Ataques en la dirección', 'Attacks in the URL')
const BODY_LINE = tr('Ataques en los datos enviados', 'Attacks in the data sent')
const TIMES_LINE = tr('Cuánto dura un bloqueo', 'How long a block lasts')
const ERRORS_LINE = tr('Muchos errores de una IP', 'Many errors from one IP')
/** Todas, con su nombre, para buscarlas. */
export function findable({ rules, custom }: Data, p: Project): { icon: string; title: string; about?: string; at: RulePlace }[] {
  const lines = rules.filter((r) => ['flood', 'scan', 'size', 'fields', 'country', 'network', 'reputation', 'origin', 'identity', 'behavior', 'bot', 'honeypot'].includes(r.kind))
  const inside = rules.filter((r) => !lines.includes(r) && r.kind !== 'errors')
  return [
    ...custom.map((c) => ({ icon: 'custom', title: c.name, about: tr('Tuya', 'Yours'), at: { custom: c.id } })),
    { icon: 'url', title: URL_LINE, at: { line: URL_LINE } },
    ...(p.proxied ? [{ icon: 'body', title: BODY_LINE, at: { line: BODY_LINE } }] : []),
    { icon: 'duration', title: TIMES_LINE, at: { line: TIMES_LINE } },
    ...lines.map((r) => ({ icon: r.kind === 'origin' ? r.id : r.kind, title: r.about, at: { line: r.about } })),
    ...(rules.some((r) => r.kind === 'errors') ? [{ icon: 'errors', title: ERRORS_LINE, about: '401 · 403 · 500', at: { kind: 'errors' } }] : []),
    ...[...new Set(inside.map((r) => r.kind))].map((kind) => ({ icon: kind, title: kindName(kind), about: tr('Tipo de ataque', 'Attack type'), at: { kind } })),
    ...inside.map((r) => ({ icon: r.kind, title: r.about, about: kindName(r.kind), at: { kind: r.kind } })),
  ]
}

export function Rules({ project: p, agent, suggested, onSuggested, onHoneypot, onCode, reload: reloadProject, find, onStream, first, onFirst }: { agent: string; suggested: Suggestion[]; onSuggested: () => void; /** A su pestaña */ onHoneypot: () => void; /** Al código del proyecto; sin él, no es suyo o no puede tenerlo */ onCode?: () => void; onStream: (f: Find) => void; /** La que se abre al llegar */ first: RulePlace | null; onFirst: () => void; project: Project; reload: () => Promise<void>; /** Ver en Ataques lo que encontró una regla */ find: (s: Partial<Search>) => void }) {
  const app = p.id
  const { value, error, reload } = useLoad<Data>('rules', { app })
  const [editing, setEditing] = useState<Custom | 'new' | null>(null)
  const [choosing, setChoosing] = useState(false)
  const [networks, setNetworks] = useState(false)
  const [single, setSingle] = useState(false)
  const [fame, setFame] = useState(false)
  const [counting, setCounting] = useState(false)
  const [timing, setTiming] = useState(false)
  const [odd, setOdd] = useState(false)
  const [lure, setLure] = useState(false)
  const [how, setHow] = useState(false)
  const [speed, setSpeed] = useState(false)
  const [open, setOpen] = useState<string | null>(null)
  const [q, setQ] = useState('')
  const [lax, setLax] = useState(false)
  const rules = value?.rules ?? []
  const [start] = useState(first)
  useEffect(onFirst, [])
  const ready = !!value
  useEffect(() => {
    if (!start || !value) return
    if ('kind' in start) return setOpen(start.kind)
    if ('custom' in start) return setEditing(value.custom.find((c) => c.id === start.custom) ?? null)
    const row = [...document.querySelectorAll<HTMLElement>('[data-line]')].find((el) => el.dataset.line === start.line)
    row?.scrollIntoView({ block: 'center' })
    row?.animate([{ backgroundColor: 'color-mix(in srgb, var(--accent) 22%, transparent)' }, { backgroundColor: 'transparent' }], { duration: 1800, easing: 'ease-out' })
  }, [ready])
  const general = rules.filter((r) => ['flood', 'scan', 'size', 'fields', 'country', 'network', 'reputation', 'origin'].includes(r.kind))
  const bots = rules.filter((r) => r.kind === 'bot')
  // salen solas cuando la app manda el dato que cada una necesita
  const accounts = rules.filter((r) => r.kind === 'identity')
  const brain = rules.find((r) => r.kind === 'behavior')
  const errors = rules.filter((r) => r.kind === 'errors')
  const honey = rules.find((r) => r.kind === 'honeypot')
  const kinds = [...new Set(rules.filter((r) => ![...general, ...bots, ...accounts, ...errors].includes(r) && r !== brain && r !== honey).map((r) => r.kind))]
  const tools = kinds.filter((k) => TOOLS.includes(k))

  const setPart = async (change: { mode?: Mode; body?: Mode }) => {
    await act('set-app', { id: app, ...change }, tr('Guardado', 'Saved'))
    await reloadProject()
  }
  const setLimit = async (n: number | null) => {
    await act('set-app', { id: app, flood_per_minute: n }, tr('Límite actualizado', 'Limit updated'))
    await reload()
  }
  const setFloodBy = async (flood_by: FloodBy) => {
    await act('set-app', { id: app, flood_by }, tr('Guardado', 'Saved'))
    await reloadProject()
  }
  const setCountries = async (change: { countries?: string[]; countries_only?: boolean }) => {
    await act('set-app', { id: app, ...change }, tr('Guardado', 'Saved'))
    await reload()
  }
  const setCustom = async (c: Custom, mode: Mode) => {
    await act('set-custom', { app, ...c, mode }, tr('Guardado', 'Saved'))
    await reload()
  }
  const setAmount = async (r: Pick<Rule, 'id'>, amount: number | null) => {
    await act('set-amount', { app, id: r.id, amount }, tr('Guardado', 'Saved'))
    await reload()
  }
  const amount = (r: Pick<Rule, 'id' | 'about' | 'amount'>) =>
    r.amount && (
      <NumberField
        key={r.amount.value}
        label={tr(`Cuántos: ${r.about}`, `How many: ${r.about}`)}
        value={r.amount.value}
        min={r.amount.min}
        max={r.amount.max}
        // vacío vuelve al normal
        placeholder={String(r.amount.normal)}
        className="!w-[72px] max-sm:!w-[56px]"
        onSave={(n) => void setAmount(r, n)}
      />
    )
  const setTraps = async (text: string) => {
    if (await act('set-traps', { app, traps: text.split('\n') }, tr('Guardado', 'Saved'))) await reload()
  }
  const setRules = async (list: Rule[], mode: Mode) => {
    const save = async () => {
      for (const r of list) await api('set-rule', { app, id: r.id, mode })
    }
    await saving(save, tr('Guardado', 'Saved'))
    if (list.some((r) => r.id === 'reputation')) forgetReputation()
    await reload()
    // de eso depende su pestaña
    if (list.some((r) => r.id === 'honeypot')) await reloadProject()
  }
  if (!value)
    return (
      <>
        <PageTitle>{tr('Reglas', 'Rules')}</PageTitle>
        <Status loading error={error} empty={null} />
      </>
    )
  const body = p.mode === 'off' ? 'off' : p.body
  const { bans } = value
  const lasts = lastsWith(bans)
  // sin la ruta que dice de quién es cada sesión solo se puede por IP
  const counts = !!p.identity
  const strict = rules.filter((r) => r.kind === open && r.strict)
  const after = (n: number) => (n === 1 ? tr('Bloquea la IP a la primera', 'Blocks the IP the first time') : tr(`Bloquea la IP a las ${n} en una hora`, `Blocks the IP after ${n} in an hour`))
  const inBody = value.strikes_body.value
  const blocksAt =
    value.strikes.value === inBody ? after(inBody) : `${after(value.strikes.value)}; ${tr(`en los datos enviados, ${inBody === 1 ? 'a la primera' : `a las ${inBody}`}`, `in the data sent, ${inBody === 1 ? 'the first time' : `after ${inBody}`}`)}`
  /** Un tipo, con todas sus reglas adentro. */
  const group = (kind: string) => {
    // el nivel exigente se prende adentro: aquí se quedaría encendido sin querer
    const own = rules.filter((r) => r.kind === kind && !r.strict)
    const extra = rules.filter((r) => r.kind === kind && r.strict)
    return (
      <Line
        key={kind}
        icon={kind}
        title={kindName(kind)}
        detail={also(ABOUT[kind], own[0] && lasts(own[0]))}
        more={extra.some((r) => r.mode !== 'off') ? tr('Exigente', 'Strict') : plural(own.filter((r) => r.id !== 'trap').length, tr('regla', 'rule'), tr('reglas', 'rules'))}
        count={[...own, ...extra].reduce((sum, r) => sum + r.count, 0)}
        passed={[...own, ...extra].reduce((sum, r) => sum + (r.mode === 'monitor' ? r.count : 0), 0)}
        onCount={() => find({ kind })}
        onOpen={() => setOpen(kind)}
        mode={shared(own)}
        words={[...own, ...extra].map((r) => r.about).join(' ')}
        end={<ModeMenu label={kindName(kind)} value={shared(own)} onChange={(m) => void setRules(m === 'off' ? [...own, ...extra] : own, m)} />}
      />
    )
  }
  return (
    <>
      <PageTitle
        right={
          <div className="flex flex-wrap items-center">
            <TextButton tone="accent" onClick={() => setHow(true)}>{tr('Cómo funciona', 'How it works')}</TextButton>
            <TextButton tone="accent" onClick={() => setSpeed(true)}>Performance</TextButton>
            <TextButton edits tone="accent" onClick={() => setEditing('new')}>
              {tr('Crear regla', 'New rule')}
            </TextButton>
          </div>
        }
        beside={<Score project={p} rules={value} reload={() => Promise.all([reload(), reloadProject()])} find={find} onRules={() => setOpen('probe')} />}
      >
        {tr('Reglas', 'Rules')}
      </PageTitle>

      <div className="mt-5 flex flex-wrap items-center gap-x-4 gap-y-2">
        <label className="flex min-w-[120px] flex-1 items-center gap-2 transition-colors day:rounded-full day:bg-card day:px-3.5 day:focus-within:bg-fill/[.1]">
          <svg viewBox="0 0 16 16" aria-hidden className="h-4 w-4 shrink-0 fill-none stroke-ink-4 stroke-[1.6]">
            <circle cx="7" cy="7" r="4.5" />
            <path d="m10.5 10.5 3 3" strokeLinecap="round" />
          </svg>
          <Field type="search" className="flex-1" placeholder={tr('Buscar regla', 'Search rules')} value={q} onChange={(e) => setQ(e.target.value)} />
        </label>
        <Segmented small label={tr('Cuáles', 'Which ones')} options={[['all', tr('Todas', 'All')], ['lax', tr('No detienen', 'Not stopping')]]} value={lax ? 'lax' : 'all'} onChange={(v) => setLax(v === 'lax')} />
      </div>

      <Suggestions agent={agent} app={app} list={suggested} onDone={() => (onSuggested(), void reload())} />

      <Shown.Provider value={{ word: plain(q.trim()), lax }}>
      <div className="group/rules">
      <Sorted start={start && 'line' in start ? start.line : null}>
      <Table
        always
        title={tr('Tuyas', 'Yours')}
        hint={tr('Con condiciones, o en JavaScript con todo lo de la solicitud: ruta, encabezados, cuerpo, país, VPN.', 'With conditions, or in JavaScript with everything in the request: path, headers, body, country, VPN.')}
      >
        {value.custom.map((c) => (
          <Line
            key={c.id}
            icon="custom"
            title={c.name}
            detail={c.conditions ? tr('Con condiciones', 'With conditions') : 'JavaScript'}
            warning={c.failing ? tr(`Falló ${plural(c.failing.count, 'vez', 'veces')}${c.failing.line ? `, línea ${c.failing.line}` : ''}: ${c.failing.message}`, `Failed ${plural(c.failing.count, 'time', 'times')}${c.failing.line ? `, line ${c.failing.line}` : ''}: ${c.failing.message}`) : undefined}
            count={c.count}
            onCount={() => find({ rule: c.name })}
            onOpen={() => setEditing(c)}
            mode={c.mode}
            end={<ModeMenu label={c.name} value={c.mode} options={CUSTOM_MODES} onChange={(m) => void setCustom(c, m)} />}
          />
        ))}
        {onCode && (
          <Line
            icon="custom"
            title={tr('Código del proyecto', "Project's code")}
            detail={tr('onRequest corre antes de revisar cada solicitud, y onResponse con cada respuesta. Se edita en Configuración.', 'onRequest runs before each request is checked, and onResponse on each response. Edited in Settings.')}
            words="onRequest onResponse script"
            more={value.code ? [value.code.request && 'onRequest', value.code.response && 'onResponse'].filter(Boolean).join(', ') : tr('Editar', 'Edit')}
            onOpen={onCode}
            end={null}
          />
        )}
        {!value.custom.length && !onCode && !q.trim() && !lax && (
          <p data-none className="border-b border-fill/[.07] py-3.5 day:border-0 day:pt-1 text-[14px] text-ink-4">{tr('Ninguna', 'None')}</p>
        )}
      </Table>

      <Table title="General">
        <Line
          icon="url"
          title={URL_LINE}
          detail={tr(`La URL y el navegador: ${MEANS[p.mode]}`, `The URL and the browser: ${MEANS[p.mode]}`)}
          mode={p.mode}
          end={<ModeMenu label={tr('Ataques en la dirección', 'Attacks in the URL')} value={p.mode} onChange={(mode) => void setPart({ mode })} />}
        />
        {p.proxied && (
          <Line
            icon="body"
            title={BODY_LINE}
            detail={tr(`Formularios y JSON: ${MEANS[body]}`, `Forms and JSON: ${MEANS[body]}`)}
            mode={body}
            end={<ModeMenu label={tr('Ataques en los datos enviados', 'Attacks in the data sent')} value={body} onChange={(mode) => void setPart({ body: mode })} />}
          />
        )}
        {general.map((r) => r.kind === 'country' ? (
          <Line
            key={r.id}
            icon="country"
            title={r.about}
            detail={also(describe(value), lasts(r))}
            more={tr('Elegir', 'Choose')}
            onOpen={() => setChoosing(true)}
            count={r.count} onCount={() => find({ rule: r.id })}
            mode={r.mode}
            end={<ModeMenu label={r.about} value={r.mode} onChange={(m) => (m !== 'off' && !value.countries.length ? setChoosing(true) : void setRules([r], m))} />}
          />
        ) : r.kind === 'network' ? (
          <Line
            key={r.id}
            icon="network"
            title={r.about}
            detail={value.networks.length ? tr(`No entran: ${named(value.networks)}`, `Blocked: ${named(value.networks)}`) : tr('También por ASN o por VPN. Ninguno elegido', 'Also by ASN or VPN. None chosen')}
            more={tr('Elegir', 'Choose')}
            onOpen={() => setNetworks(true)}
            count={r.count} onCount={() => find({ rule: r.id })}
            mode={r.mode}
            end={<ModeMenu label={r.about} value={r.mode} onChange={(m) => void setRules([r], m)} />}
          />
        ) : r.kind === 'reputation' ? (
          <Line
            key={r.id}
            icon="reputation"
            title={r.about}
            detail={also(tr('Le pregunta a Garita qué tan mala es cada IP que llega, y la rechaza o la bloquea desde el puntaje y los reportes que pongas', 'Asks Garita how bad each arriving IP is, and rejects or blocks it from the score and reports you set'), lasts(r))}
            more={r.mode === 'off' ? tr('Umbrales', 'Thresholds') : r.mode === 'block' ? tr(`Rechaza en ${value.reputation.deny.value}, bloquea en ${value.reputation.block.value}`, `Rejects at ${value.reputation.deny.value}, blocks at ${value.reputation.block.value}`) : tr(`Desde ${value.reputation.deny.value}`, `From ${value.reputation.deny.value}`)}
            warning={r.mode !== 'off' && !value.reputation.online ? tr('El servicio no responde: por ahora todas pasan', 'The service is not answering: for now, everyone gets in') : undefined}
            onOpen={() => setFame(true)}
            count={r.count} onCount={() => find({ rule: r.id })}
            mode={r.mode}
            end={<ModeMenu label={r.about} value={r.mode} onChange={(m) => (r.mode === 'off' && setFame(true), void setRules([r], m))} />}
          />
        ) : (
          <Line
            key={r.id}
            // Tor y VPN son del mismo tipo: los distingue su id
            icon={r.kind === 'origin' ? r.id : r.kind}
            title={r.about}
            detail={also(
              r.detail ??
                (r.limit !== undefined
                  ? p.flood_by === 'ip'
                    ? tr('Solicitudes de una IP en un minuto', 'Requests from one IP in a minute')
                    : tr(`Solicitudes de un ${inText(p.flood_by)} en un minuto, sumando sus IP. Sin sesión, por IP`, `Requests from one ${inText(p.flood_by)} in a minute, adding up its IPs. With no session, by IP`)
                  : r.size
                    ? tr(`${plural(r.size, 'red conocida', 'redes conocidas')}: ${MEANS[r.mode]}`, `${plural(r.size, 'known network', 'known networks')}: ${MEANS[r.mode]}`)
                    : undefined),
              lasts(r),
            )}
            warning={r.detail === undefined && r.limit === undefined && !r.size ? tr('Falta descargar la lista', 'The list has not been downloaded') : undefined}
            count={r.count} onCount={() => find({ rule: r.id })}
            quiet={r.id === 'fields'}
            mode={r.mode}
            onOpen={r.limit !== undefined && counts ? () => setCounting(true) : undefined}
            more={r.limit !== undefined && counts ? tr(`Por ${inText(p.flood_by)}`, `By ${inText(p.flood_by)}`) : r.routes === undefined || r.mode === 'off' ? undefined : r.routes ? tr(`Conoce ${plural(r.routes, 'ruta', 'rutas')}`, `Knows ${plural(r.routes, 'route', 'routes')}`) : tr('Aprendiendo: toma 3 días', 'Learning: takes 3 days')}
            number={
              r.limit !== undefined ? (
                <NumberField key={r.limit} label={r.about} value={r.limit} min={30} className="!w-[72px] max-sm:!w-[56px]" onSave={(n) => void setLimit(n)} />
              ) : (
                amount(r)
              )
            }
            end={<ModeMenu label={r.about} value={r.mode} options={r.id === 'scan' ? LATE : r.id === 'fields' ? QUIET : undefined} onChange={(m) => void setRules([r], m)} />}
          />
        ))}
        {errors.length > 0 && (
          <Line
            icon="errors"
            title={ERRORS_LINE}
            detail={also(ABOUT.errors, lasts(errors[0]!))}
            more={errors.map((r) => `${r.id.slice(7)}: ${r.amount?.value}`).join(' · ')}
            onOpen={() => setOpen('errors')}
            count={errors.reduce((sum, r) => sum + r.count, 0)} onCount={() => find({ kind: 'errors' })}
            mode={shared(errors)}
            end={<ModeMenu label={tr('Muchos errores de una IP', 'Many errors from one IP')} value={shared(errors)} options={shared(errors) ? LATE : undefined} onChange={(m) => m !== 'deny' && void setRules(errors, m)} />}
          />
        )}
      </Table>

      {accounts.length > 0 && (
        <Table title={tr('Cuentas', 'Accounts')}>
          {accounts.map((r) => r.id === 'account-race' ? (
            <Line
              key={r.id}
              icon="identity"
              title={r.about}
              detail={also(r.detail, lasts(r))}
              more={value.single.length ? plural(value.single.length, tr('ruta', 'route'), tr('rutas', 'routes')) : tr('Elegir rutas', 'Choose routes')}
              onOpen={() => setSingle(true)}
              count={r.count} onCount={() => find({ rule: r.id })}
              mode={r.mode}
              end={<ModeMenu label={r.about} value={r.mode} onChange={(m) => (m !== 'off' && !value.single.length ? setSingle(true) : void setRules([r], m))} />}
            />
          ) : (
            <Line key={r.id} icon="identity" title={r.about} detail={also(r.detail, lasts(r))} count={r.count} onCount={() => find({ rule: r.id })} mode={r.mode} number={amount(r)} end={<ModeMenu label={r.about} value={r.mode} onChange={(m) => void setRules([r], m)} />} />
          ))}
        </Table>
      )}

      <Table title={tr('Después de bloquear', 'After blocking')}>
        <Line
          icon="duration"
          title={TIMES_LINE}
          detail={tr('Según lo grave que fue: leve, media, alta o crítica', 'By how serious it was: low, medium, high or critical')}
          more={SEVERITIES.map(([s]) => lapse(bans[s])).join(' · ')}
          onOpen={() => setTiming(true)}
          end={null}
        />
        {honey && <Line
          icon="honeypot"
          title={honey.about}
          detail={tr('Le sigue la corriente a toda IP bloqueada, a los ataques claros y a la mala reputación con respuestas inventadas, para ver qué buscan. A tu app no le llega nada', 'Plays along with every blocked IP, clear attack and badly reputed IP using made-up answers, to see what they are after. Nothing reaches your app')}
          more={honey.mode === 'off' ? tr('Qué hace', 'What it does') : value.honeypot.length ? plural(value.honeypot.length, tr('ruta', 'route'), tr('rutas', 'routes')) : tr('Elegir rutas', 'Choose routes')}
          onOpen={() => setLure(true)}
          end={<ModeMenu label={honey.about} value={honey.mode} options={[['block', tr('Prendido', 'On')], ['off', tr('Apagado', 'Off')]]} onChange={(m) => (honey.mode === 'off' && setLure(true), void setRules([honey], m))} />}
        />}
        {honey && honey.mode !== 'off' && <div className="-ml-2.5 pt-1"><TextButton tone="accent" onClick={onHoneypot}>{tr('Ver quién ha caído', 'See who fell for it')}</TextButton></div>}
      </Table>

      {brain && (
        <Table title={tr('Comportamiento', 'Behavior')}>
          <Line
            icon="behavior"
            title={brain.about}
            detail={brain.detail}
            more={brain.learned ? tr('Ver grupos y lo más raro', 'See groups and the oddest') : tr('Aprendiendo', 'Learning')}
            onOpen={() => setOdd(true)}
            count={brain.count} onCount={() => find({ rule: brain.id })}
            mode={brain.mode}
            end={<ModeMenu label={brain.about} value={brain.mode} options={GENTLE} onChange={(m) => void setRules([brain], m)} />}
          />
        </Table>
      )}

      <Table title="Bots">
        {bots.map((r) => (
          <Line
            key={r.id}
            icon="bot"
            title={r.about}
            detail={r.sure ? also(r.detail, lasts(r)) : r.detail}
            quiet={!r.sure}
            count={r.count} onCount={() => find({ rule: r.id })}
            mode={r.mode}
            end={
              <ModeMenu
                label={r.about}
                value={r.mode}
                options={r.sure ? MODES : MODES.filter(([m]) => !stops(m))}
                onChange={(m) => void setRules([r], m)}
              />
            }
          />
        ))}
      </Table>

      <Table title={tr('Tipos de ataque', 'Attack types')}>
        <Line
          icon="strikes"
          title={tr('Ataques en la URL antes de bloquear la IP', 'Attacks in the URL before blocking the IP')}
          detail={tr('En una hora, los dudosos: cada uno se rechaza igual. Lo inconfundible bloquea a la primera', 'Within an hour, the doubtful ones: each is rejected anyway. The unmistakable blocks the first time')}
          number={amount({ id: 'strikes', about: tr('Ataques en la URL antes de bloquear la IP', 'Attacks in the URL before blocking the IP'), amount: value.strikes })}
          end={<span className="w-[126px] max-sm:w-[114px]" />}
        />
        <Line
          icon="body"
          title={tr('Ataques en los datos antes de bloquear la IP', 'Attacks in the data before blocking the IP')}
          detail={tr('En una hora, en formularios, JSON y archivos. Si tu app recibe código o texto libre, como un chat, un número bajo puede bloquear a alguien que solo lo pegó', 'Within an hour, in forms, JSON and files. If your app takes code or free text, like a chat, a low number can block someone who only pasted it')}
          number={amount({ id: 'strikes-body', about: tr('Ataques en los datos antes de bloquear la IP', 'Attacks in the data before blocking the IP'), amount: value.strikes_body })}
          end={<span className="w-[126px] max-sm:w-[114px]" />}
        />
        <Line
          icon="body"
          title={tr('Lo inconfundible en los datos antes de bloquear la IP', 'The unmistakable in the data before blocking the IP')}
          detail={tr('En una hora. Con 1 bloquea a la primera, como en la URL. En 100 cuenta igual que los demás', 'Within an hour. With 1 it blocks the first time, as in the URL. At 100 it counts like the rest')}
          number={amount({ id: 'strikes-body-sure', about: tr('Lo inconfundible en los datos antes de bloquear la IP', 'The unmistakable in the data before blocking the IP'), amount: value.strikes_sure })}
          end={<span className="w-[126px] max-sm:w-[114px]" />}
        />
        {kinds.filter((k) => !TOOLS.includes(k)).map(group)}
      </Table>
      {tools.length > 0 && (
        <Table title={tr('Por herramienta', 'By tool')} hint={tr('Si tu app recibe consultas de una de estas a propósito, cámbiala aquí o solo en esa ruta.', 'If your app takes queries for one of these on purpose, change it here or only on that route.')}>
          {tools.map(group)}
        </Table>
      )}
      </Sorted>
      {(q.trim() || lax) && <p className="mt-9 text-[14px] text-ink-4 group-has-[[data-line]]/rules:hidden">{q.trim() ? tr('Ninguna regla coincide', 'No rule matches') : tr('Todas detienen', 'All of them stop')}</p>}
      </div>
      </Shown.Provider>
      <p className="mt-4 text-[13px] text-ink-3">{tr('Bloquear deja por fuera la IP y los usuarios que la han usado en 30 días; Rechazar solo detiene esa solicitud. Para una sola carpeta o ruta, cámbialo en Rutas.', 'Block keeps out the IP and the users seen on it in 30 days; Reject only stops that request. For a single folder or route, change it in Routes.')}</p>

      {editing && (
        <RuleEditor app={app} fields={value.fields} rule={editing === 'new' ? null : editing} onDone={() => void reload()} onClose={() => setEditing(null)} />
      )}
      {choosing && (
        <Sheet title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">{tr('Países', 'Countries')}</h2>} onClose={() => setChoosing(false)}>
          <Locked><div className="space-y-6">
            <Part label={tr('Los que elijas', 'The ones you choose')}>
              <Segmented
                small
                label={tr('Los que elijas', 'The ones you choose')}
                options={[['no', tr('No entran', 'Blocked')], ['only', tr('Son los únicos que entran', 'The only ones allowed')]]}
                value={value.countries_only ? 'only' : 'no'}
                onChange={(v) => void setCountries({ countries_only: v === 'only' })}
              />
            </Part>
            <Part label={tr('Países', 'Countries')}>
              <Countries value={value.countries} onChange={(countries) => void setCountries({ countries })} />
            </Part>
            <Part label={tr('Estado', 'Status')}>
              <Segmented
                small
                label={tr('Estado', 'Status')}
                options={MODES}
                value={rules.find((r) => r.kind === 'country')?.mode ?? 'off'}
                onChange={(m) => void setRules(rules.filter((r) => r.kind === 'country'), m)}
              />
            </Part>
            <p className="text-[13px] leading-5 text-ink-3">
              {value.countries_only && !value.countries.includes('US')
                ? tr('Google y otros buscadores llegan desde Estados Unidos: quedarían por fuera.', 'Google and other search engines come from the United States: they would be kept out.')
                : tr('Una IP sin país conocido siempre pasa. La gente de confianza también.', 'An IP with no known country always gets in. So do trusted people.')}
            </p>
          </div></Locked>
        </Sheet>
      )}
      {counting && (
        <Sheet title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">{tr('Máximo por minuto', 'Limit per minute')}</h2>} onClose={() => setCounting(false)}>
          <Locked>
            <Part label={tr('Se cuenta por', 'Counted by')}>
              <Segmented small label={tr('Se cuenta por', 'Counted by')} options={FLOOD_BY} value={p.flood_by} onChange={(by) => void setFloodBy(by)} />
            </Part>
            <p className="mt-6 text-[13px] leading-5 text-ink-3">
              {p.flood_by === 'ip'
                ? tr('Quienes comparten una IP comparten el límite. También en el de cada ruta.', "People sharing an IP share the limit. The same goes for each route's.")
                : p.flood_by === 'user'
                  ? tr('Cada usuario tiene el suyo, use la IP que use, y si se pasa cae él y no la IP. Sin sesión se cuenta por IP. También en el límite de cada ruta.', "Each user has their own, whatever IP they use, and going over it blocks them and not the IP. With no session it is counted by IP. The same goes for each route's limit.")
                  : tr('Toda la gente del cliente gasta el mismo, use la IP que use, y si se pasa cae el cliente completo. Sin sesión se cuenta por IP. También en el límite de cada ruta.', "Everyone in the customer uses up the same one, whatever IP they use, and going over it blocks the whole customer. With no session it is counted by IP. The same goes for each route's limit.")}
            </p>
          </Locked>
        </Sheet>
      )}
      {timing && <BlockTimes app={app} bans={bans} rules={rules} onChange={() => void reload()} onClose={() => setTiming(false)} />}
      {single && (
        <Single
          app={app}
          turns={value.turns}
          mode={rules.find((r) => r.id === 'account-race')?.mode ?? 'off'}
          onMode={(m) => void setRules(rules.filter((r) => r.id === 'account-race'), m)}
          onChange={() => void reload()}
          onClose={() => setSingle(false)}
        />
      )}
      {fame && (
        <ReputationSheet
          mode={rules.find((r) => r.id === 'reputation')?.mode ?? 'off'}
          limits={value.reputation}
          lasts={lasts(rules.find((r) => r.id === 'reputation') ?? {})}
          onMode={(m) => void setRules(rules.filter((r) => r.id === 'reputation'), m)}
          onAmount={(id, n) => void setAmount({ id }, n)}
          onClose={() => setFame(false)}
        />
      )}
      {lure && honey && <HoneypotFrom app={app} proxied={p.proxied} mode={honey.mode} onMode={(m) => void setRules([honey], m)} onChange={() => void reload()} onClose={() => setLure(false)} />}
      {how && <HowItWorks project={p} rules={value} onClose={() => setHow(false)} />}
      {speed && <Performance rules={value} onClose={() => setSpeed(false)} />}
      {odd && <Behavior app={app} onChange={() => void reload()} onStream={onStream} onClose={() => setOdd(false)} />}
      {networks && <Networks app={app} onChange={() => void reload()} onClose={() => setNetworks(false)} />}
      {open && (
        <Sheet
          title={
            <>
              <h2 className="text-[20px] font-bold tracking-[-0.02em]">{kindName(open)}</h2>
              <p className="pt-1 text-[13px] leading-5 text-ink-3">{ABOUT[open]}</p>
            </>
          }
          onClose={() => setOpen(null)}
        >
          <div className="border-t border-fill/[.09]">
            {rules
              .filter((r) => r.kind === open && !r.strict && r.id !== 'trap')
              .map((r) => (
                <Line
                  key={r.id}
                  title={r.about}
                  detail={open === 'errors' ? tr('Cuántas en 5 minutos. Vacío vuelve al normal', 'How many in 5 minutes. Empty goes back to the default') : <About id={r.id} blocks={r.kind === 'file' ? after(inBody) : r.instant ? tr('Bloquea la IP a la primera', 'Blocks the IP the first time') : blocksAt} lasts={lasts(r)} />}
                  count={r.count} onCount={() => find({ rule: r.id })}
                  number={amount(r)}
                  end={<ModeMenu label={r.about} value={r.mode} options={open === 'errors' ? LATE : undefined} onChange={(m) => void setRules([r], m)} />}
                />
              ))}
          </div>
          {strict.length > 0 && (
            <div className="mt-7">
              <Part label={tr('Nivel exigente', 'Strict level')}>
                <Locked><Segmented small label={tr('Nivel exigente', 'Strict level')} options={shared(strict) ? MODES : [['', tr('Varios', 'Mixed')], ...MODES]} value={shared(strict) ?? ''} onChange={(m) => m && void setRules(strict, m as Mode)} /></Locked>
                <p className="pt-2 text-[12.5px] leading-5 text-ink-3">
                  {tr('Rutas que casi siempre son un escaneo, pero que alguna app sí usa. Empieza en "Solo registrar" y míralas en Ataques antes de bloquear.', 'Paths that are almost always a scan, but that some apps do use. Start with "Log only" and check them in Attacks before blocking.')}
                </p>
              </Part>
              <div className="mt-3 border-t border-fill/[.09]">
                {strict.map((r) => (
                  <Line
                    key={r.id}
                    title={r.about}
                    detail={<About id={r.id} blocks={blocksAt} lasts={lasts(r)} />}
                    warning={r.uses?.length ? tr(`Tu app sí usa ${r.uses.slice(0, 3).join(', ')}${r.uses.length > 3 ? ` y ${r.uses.length - 3} más` : ''}`, `Your app does use ${r.uses.slice(0, 3).join(', ')}${r.uses.length > 3 ? ` and ${r.uses.length - 3} more` : ''}`) : undefined}
                    count={r.count} onCount={() => find({ rule: r.id })}
                    end={<ModeMenu label={r.about} value={r.mode} onChange={(m) => void setRules([r], m)} />}
                  />
                ))}
              </div>
              <Traps key={value.traps.join('\n')} app={app} start={value.traps} rule={rules.find((r) => r.id === 'trap')} onSave={(t) => void setTraps(t)} onCount={() => find({ rule: 'trap' })} />
            </div>
          )}
        </Sheet>
      )}
    </>
  )
}

/** Lo que sale en la "i" de una regla. Una más nueva que el panel solo dice cuándo bloquea. */
function About({ id, blocks: when, lasts }: { id: string; blocks: string; lasts: string }) {
  const e = EXAMPLES[id]
  const blocks = tr(`En Bloquear: ${also(when, lasts)}`, `On Block: ${also(when, lasts)}`)
  if (!e) return blocks
  return (
    <span className="block py-0.5">
      <span className="block">{e.what}</span>
      {e.example && <code className="mt-2 block break-words rounded-[7px] bg-fill/[.07] px-2 py-1 font-mono text-[11.5px] leading-[17px] text-ink-2">{e.example}</code>}
      {e.cve && <span className="mt-2 block whitespace-pre-line text-[12px] font-medium leading-[18px] text-warn">{e.cve}</span>}
      <span className="mt-1.5 block text-[12px] leading-[18px] text-ink-3">{blocks}</span>
    </span>
  )
}

/** Rutas falsas del proyecto: quien pida una queda bloqueado a la primera. */
function Traps({ app, start, rule, onSave, onCount }: { app: string; start: string[]; rule?: Rule; onSave: (text: string) => void; onCount: () => void }) {
  const [text, setText] = useState(start.join('\n'))
  const [added, setAdded] = useState(0)
  const { value: seen } = useLoad<{ routes: Route[] }>('routes', { app }, false)
  const now = text.split('\n').map((t) => t.trim()).filter(Boolean)
  const ideas = seen ? suggestTraps(seen.routes, now) : []
  const suggest = () => {
    setText([...now, ...ideas].join('\n'))
    setAdded(ideas.length)
  }
  return (
    <form className="mt-7" onSubmit={(e) => (e.preventDefault(), onSave(text))}>
      <Part label={tr('Tus rutas trampa', 'Your trap routes')} hint={tr('una por línea', 'one per line')}>
        <textarea
          aria-label={tr('Tus rutas trampa', 'Your trap routes')}
          rows={4}
          readOnly={!canEdit()}
          spellCheck={false}
          autoCapitalize="off"
          placeholder={tr('/api/v1/admin/export\n/viejo/*', '/api/v1/admin/export\n/old/*')}
          value={text}
          onChange={(e) => setText(e.target.value)}
          className="block w-full resize-y rounded-[12px] bg-fill/[.06] px-3.5 py-3 font-mono text-[13px] leading-6 outline-none placeholder:text-ink-4 focus:bg-fill/[.09]"
        />
        <p className="pt-2 text-[12.5px] leading-5 text-ink-3">
          {tr('Rutas que no existen y que nadie normal pide. Quien entre a una queda bloqueado a la primera, para siempre y en todos los proyectos. No las enlaces en tu página: los buscadores las seguirían.', 'Routes that do not exist and no ordinary person asks for. Whoever opens one is blocked the first time, permanently and on all projects. Do not link them on your page: search engines would follow them.')}
        </p>
        {added > 0 && text !== start.join('\n') && (
          <p className="pt-2 text-[12.5px] leading-5 text-warn">
            {tr('Nadie ha pedido las sugeridas en 30 días. Borra la que tu app sí tenga y guarda.', 'No one has asked for the suggested ones in 30 days. Delete any your app does have, then save.')}
          </p>
        )}
      </Part>
      <div className="-ml-2.5 flex items-center pt-1">
        <TextButton edits submit tone="accent" disabled={text === start.join('\n')}>{tr('Guardar', 'Save')}</TextButton>
        <TextButton edits disabled={!ideas.length} onClick={suggest}>{tr('Sugeridas', 'Suggestions')}</TextButton>
        {!!rule?.count && <TextButton onClick={onCount}>{tr(`Ver quién cayó (${number(rule.count)})`, `See who fell for it (${number(rule.count)})`)}</TextButton>}
      </div>
    </form>
  )
}

function describe({ countries: list, countries_only }: Data) {
  if (!list.length) return tr('Ninguno elegido', 'None chosen')
  const names = list.slice(0, 4).map(country).join(', ') + (list.length > 4 ? tr(` y ${list.length - 4} más`, ` and ${list.length - 4} more`) : '')
  return tr(`${countries_only ? 'Solo entran' : 'No entran'}: ${names}`, `${countries_only ? 'Only allowed' : 'Blocked'}: ${names}`)
}

const VPNS: Record<string, string> = { 'vpn-icloud': 'iCloud Private Relay', 'vpn-warp': 'Cloudflare WARP', 'vpn-nord': 'NordVPN', 'vpn-mullvad': 'Mullvad', 'vpn-pia': 'Private Internet Access', 'vpn-ivpn': 'IVPN' }
const named = (ids: string[]) =>
  ids.slice(0, 3).map((id) => VPNS[id] ?? id.replace('isp:', '')).join(', ') + (ids.length > 3 ? tr(` y ${ids.length - 3} más`, ` and ${ids.length - 3} more`) : '')

/** El modo que comparten; `null` si hay de varios. */
const shared = (list: Rule[]) => (list.every((r) => r.mode === list[0]?.mode) ? (list[0]?.mode ?? null) : null)

const ModeMenu = (p: { label: string; value: Mode | null; onChange: (mode: Mode) => void; options?: readonly (readonly [Mode, string])[] }) => (
  <span className="flex w-[126px] items-center max-sm:w-[114px]">
    <i aria-hidden className={`h-1.5 w-1.5 shrink-0 rounded-full ${p.value ? MODE_TONES[p.value] : 'bg-accent'}`} />
    {!canEdit() ? <span className="px-2 text-[13px] font-medium">{p.value ? MODES.find(([m]) => m === p.value)![1] : tr('Varios', 'Mixed')}</span> : <TextMenu
      label={p.label}
      options={p.options ?? (p.value ? MODES : [['', tr('Varios', 'Mixed')], ...MODES])}
      value={p.value ?? ''}
      onChange={(m) => m && p.onChange(m as Mode)}
    />}
  </span>
)

type LineProps = ComponentProps<typeof Line>
const isLine = (c: ReactNode): c is ReactElement<LineProps> => isValidElement(c) && c.type === Line
const linesIn = (children: ReactNode) => Children.toArray(children).filter(isLine)

/** Las que salen arriba, y la que se vino a buscar. */
const Apart = createContext<{ top: ReadonlySet<string>; start: string | null }>({ top: new Set(), start: null })
/** Los grupos que se abrieron siguen abiertos al volver. */
const unfolded = new Set<string>()

/** Arriba, las que registran y han saltado: falta decidir si detienen. Lo demás queda plegado en su grupo. */
function Sorted({ start, children }: { start: string | null; children: ReactNode }) {
  const tables = Children.toArray(children).filter((c): c is ReactElement<{ children: ReactNode }> => isValidElement(c) && c.type === Table)
  const lines = tables.flatMap((t) => linesIn(t.props.children))
  const passed = (l: LineProps) => (l.quiet ? 0 : (l.passed ?? (l.mode === 'monitor' ? l.count : 0)) ?? 0)
  // se escogen al llegar: la que se cambia no salta a otra parte
  const [top] = useState(() => new Set(lines.filter((l) => passed(l.props) > 0).map((l) => l.props.title)))
  const waiting = lines.filter((l) => top.has(l.props.title)).sort((a, b) => passed(b.props) - passed(a.props))
  return (
    <>
      <Table always title={tr('Solo registran', 'Logging only')} hint={tr('Han encontrado algo y lo dejaron pasar. Mira cuáles fueron antes de ponerlas a detener.', 'They found something and let it through. See what it was before making them stop it.')}>
        {waiting.map((l) => <Fragment key={l.props.title}>{l}</Fragment>)}
      </Table>
      <Apart.Provider value={{ top, start }}>{children}</Apart.Provider>
    </>
  )
}

function Table({ title, hint, always, children }: { title: string; hint?: string; /** No se pliega */ always?: boolean; children: ReactNode }) {
  const shown = useContext(Shown)
  const { top, start } = useContext(Apart)
  const rest = Children.toArray(children).filter((c) => !isLine(c) || !top.has(c.props.title))
  const lines = rest.filter(isLine).map((l) => l.props)
  // lo que falla no se esconde
  const [opened, setOpened] = useState(() => unfolded.has(title) || lines.some((l) => l.title === start || l.warning))
  const filtering = !!shown?.word || !!shown?.lax
  const folds = !always && !filtering
  const open = !folds || opened
  const loose = lines.filter((l) => l.mode !== undefined && !(l.mode && stops(l.mode))).length
  const flip = () => {
    if (opened) unfolded.delete(title)
    else unfolded.add(title)
    setOpened(!opened)
  }
  if (folds && !lines.length) return null
  return (
    // sin renglones que mostrar, sobra también el título; «Tuyas» vacía sí se dice
    <section data-fold={folds || undefined} className={folds ? '[:not([data-fold])+&]:mt-9 day:mt-2.5 day:rounded-[18px] day:bg-card day:px-5' : 'mt-9 [&:not(:has([data-line],[data-none]))]:hidden'}>
      <div className={`relative flex items-center gap-0.5 ${folds ? `min-h-[49px] border-b border-fill/[.09] day:min-h-[54px] day:border-0 ${open ? 'pt-4 day:pt-0' : ''}` : ''}`}>
        {folds && <button type="button" aria-expanded={open} aria-label={title} onClick={flip} className="peer absolute inset-0 rounded-md" />}
        <span className="pointer-events-none relative transition-opacity peer-hover:opacity-70 day:[&>h2]:text-[16px] day:[&>h2]:font-semibold day:[&>h2]:tracking-[-0.015em] day:[&>h2]:text-ink">
          <Heading>{title}</Heading>
        </span>
        {hint && <span className="relative"><Hint label={title}>{hint}</Hint></span>}
        {folds && (
          <span className="pointer-events-none relative ml-auto flex items-center gap-3 text-[13px] text-ink-3">
            {!open && (loose ? tr(loose === 1 ? '1 no detiene' : `${loose} no detienen`, `${loose} not stopping`) : tr(plural(lines.length, 'regla', 'reglas'), plural(lines.length, 'rule', 'rules')))}
            <svg viewBox="0 0 12 12" aria-hidden className={`h-3 w-3 fill-none stroke-current stroke-[1.6] transition-transform ${open ? 'rotate-180' : ''}`} strokeLinecap="round" strokeLinejoin="round"><path d="m2.5 4.5 3.5 3.5 3.5-3.5" /></svg>
          </span>
        )}
      </div>
      {open && <div className={folds ? 'pb-6 day:pb-3' : 'mt-2 border-t border-fill/[.09] day:border-0'}>{rest}</div>}
    </section>
  )
}

/** Lo que se busca en la lista. Dentro de una hoja no hay filtro. */
const Shown = createContext<{ word: string; lax: boolean } | null>(null)
const plain = (text: string) => text.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase()

/** Nombre a la izquierda, con su explicación en la "i"; a la derecha, cuántas veces saltó y qué se hace, siempre en la misma columna. */
function Line(p: { icon?: string; title: string; detail?: ReactNode; warning?: string; more?: string; count?: number; onCount?: () => void; /** De esas, las que dejó pasar, si adentro hay de varios modos */ passed?: number; /** Nunca detiene: no hay qué decidir */ quiet?: boolean; /** `null` si adentro hay de varios */ mode?: Mode | null; /** Lo de adentro, para buscarlo */ words?: string; /** El número que se cambia, en su propia columna */ number?: ReactNode; end: ReactNode; onOpen?: () => void }) {
  const shown = useContext(Shown)
  if (shown?.word && !plain(`${p.title} ${p.words ?? ''}`).includes(shown.word)) return null
  if (shown?.lax && (p.mode === undefined || (p.mode && stops(p.mode)))) return null
  const last = p.title.lastIndexOf(' ') + 1
  return (
    <div data-line={p.title} className="flex items-center gap-x-3 border-b border-fill/[.07] transition-colors max-sm:gap-x-2 day:-mx-3 day:rounded-[14px] day:border-0 day:px-3 day:hover:bg-fill/[.06]">
      {p.icon && <KindIcon kind={p.icon} className="h-[19px] w-[19px] text-ink-3" />}
      <div className="relative min-w-0 flex-1 py-3">
        {/* cubre toda la fila; la "i" queda encima */}
        {p.onOpen && <button type="button" aria-label={tr(`Ver las reglas de ${p.title}`, `See the rules of ${p.title}`)} onClick={p.onOpen} className="peer absolute inset-0 rounded-md" />}
        <div className="pointer-events-none relative text-[15px] leading-6 tracking-[-0.01em] transition-opacity peer-hover:opacity-70 day:peer-hover:opacity-100">
          {p.title.slice(0, last)}
          {/* pegada a la última palabra: nunca queda sola en otra línea */}
          <span className="whitespace-nowrap">
            {p.title.slice(last)}
            {p.detail && (
              <span className="pointer-events-auto pl-0.5">
                <Hint label={p.title}>{p.detail}</Hint>
              </span>
            )}
          </span>
          {p.more && <span className="whitespace-nowrap pl-1.5 text-[13px] text-accent day:text-ink-3">{p.more} ›</span>}
        </div>
        {p.warning && <span className="pointer-events-none relative block truncate text-[13px] leading-5 text-warn">{p.warning}</span>}
      </div>
      {!!p.count && (
        <button type="button" title={tr('Ver cuáles', 'See which ones')} onClick={p.onCount} className="whitespace-nowrap py-2 text-[13px] text-ink-3 transition-colors hover:text-accent hover:underline focus-visible:text-accent max-sm:hidden">
          {tr(`${number(p.count)} ${p.count === 1 ? 'vez' : 'veces'}`, `${plural(p.count, 'time', 'times')}`)}
        </button>
      )}
      {(shown || p.number) && <span className="w-[72px] shrink-0 max-sm:w-auto max-sm:empty:hidden">{p.number}</span>}
      <span className="flex shrink-0 items-center">{p.end}</span>
    </div>
  )
}
