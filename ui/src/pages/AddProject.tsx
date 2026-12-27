import { useState, type ReactNode } from 'react'
import type { Agent, Home } from '../api'
import { plural } from '../format'
import { Field, Hint, Part, Segmented, Sheet, TextButton, copy } from '../kit'
import { tr } from '../lang'
import { AddAgent, Dot, stateOf } from './AgentSheet'

type Kind = 'api' | 'static'
type Lang = 'toml' | 'nginx' | 'shell'

/** Los colores del editor de reglas. En cada lenguaje gana la primera que calce. */
const COLORS: Record<Lang, [color: string, pattern: string][]> = {
  toml: [
    ['text', '"(?:\\\\.|[^"\\\\])*"'],
    ['note', '#.*'],
    ['name', '^[\\w-]+(?= *=)'],
  ],
  nginx: [
    ['name', '\\$\\w+'],
    ['word', '(?<=^ *)[a-z_]+(?=[ ;])'],
    ['text', 'https?://[^\\s;]+|snippets/[^\\s;]+'],
    ['number', '\\[[\\da-f:]+\\]:\\d+|\\b\\d[\\d.:]*s?\\b'],
  ],
  shell: [
    ['text', 'https?://\\S+'],
    ['word', '\\bsudo\\b'],
    ['call', '(?<=sudo )\\w+|^curl\\b'],
    ['number', '(?<= )-[\\w-]+'],
  ],
}

function Highlight({ text, lang }: { text: string; lang: Lang }) {
  const rules = COLORS[lang]
  const parts: ReactNode[] = []
  let from = 0
  for (const m of text.matchAll(new RegExp(rules.map(([, p]) => `(${p})`).join('|'), 'gm'))) {
    const color = rules.find((_, i) => m[i + 1] !== undefined)?.[0]
    parts.push(text.slice(from, m.index), <span key={m.index} style={{ color: `var(--code-${color})` }}>{m[0]}</span>)
    from = m.index + m[0].length
  }
  return <>{parts}{text.slice(from)}</>
}

/** Un pedazo de código, con su botón de copiar. */
export const Snippet = ({ label, text, lang }: { label: string; text: string; lang: Lang }) => (
  <div className="mt-3 overflow-hidden rounded-[12px] bg-fill/[.06]">
    <div className="flex items-center justify-between gap-2 pl-3.5 pr-1 pt-1 text-[12px] text-ink-3">
      <span className="min-w-0 truncate">{label}</span>
      <TextButton onClick={() => copy(text)}>{tr('Copiar', 'Copy')}</TextButton>
    </div>
    <pre className="overflow-x-auto px-3.5 pb-3 pt-1 font-mono text-[12px] leading-5"><Highlight text={text} lang={lang} /></pre>
  </div>
)

/** `Mi Tienda` → `mi-tienda`: el nombre del archivo y el id. */
const slug = (name: string) =>
  name.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')

/** Lo mismo que `deploy/app.example.toml` y `deploy/nginx`, con los datos de este proyecto. */
function files({ name, host, server: machine, port, kind }: { name: string; host: string; server: string; port: string; kind: Kind }) {
  const id = slug(name)
  const api = kind === 'api'
  const app = `${machine.includes(':') ? `[${machine}]` : machine || '127.0.0.1'}:${port}`
  const toml = [
    `id = "${id}"`,
    `name = ${JSON.stringify(name)}`,
    `hosts = [${JSON.stringify(host)}]`,
    api && `upstream = "${app}"`,
    tr('mode = "monitor"  # solo registra', 'mode = "monitor"  # log only'),
  ]
  const install = `sudo garita project add ${id}.toml`
  const upstream = `upstream waf_${id} {
    server 127.0.0.1:4500 max_fails=1 fail_timeout=2s;
    server ${app} backup;
}`
  const server = api
    ? `include snippets/waf-error-page.conf;

location / {
    proxy_pass http://waf_${id};
    proxy_next_upstream error;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}`
    : `include snippets/waf-check.conf;
include snippets/waf-error-page.conf;`
  return { id, toml: toml.filter(Boolean).join('\n'), install, upstream, server, reload: 'sudo nginx -t && sudo systemctl reload nginx' }
}

/** Un título que se queda en su línea: las hojas de aquí cambian de paso sin cerrarse. */
const Title = ({ children }: { children: ReactNode }) => <h2 className="text-[20px] font-bold tracking-[-0.02em]">{children}</h2>

/** Agregar un proyecto: primero en qué servidor. Uno conocido ya tiene Garita; uno nuevo se conecta antes. */
export function AddProject({ home, reload, server, onClose }: { home: Home; reload: () => Promise<void>; /** Si ya se sabe cuál */ server?: string; onClose: () => void }) {
  const [picked, setPicked] = useState<string | null>(server ?? null)
  const [adding, setAdding] = useState(false)
  // en el de otra persona no se instala nada
  const mine = home.agents.filter((a) => !a.owner)
  const on = mine.find((a) => a.id === picked)
  if (adding) return <AddAgent home={home} reload={reload} onProject={(id) => (setPicked(id), setAdding(false))} onClose={onClose} />
  if (on) return <Steps key={on.id} on={on} onBack={() => setPicked(null)} onClose={onClose} />
  const row = 'flex w-full items-center gap-3 rounded-[13px] px-2.5 py-2.5 text-left transition-colors hover:bg-fill/[.08] disabled:pointer-events-none disabled:opacity-50'
  return (
    <Sheet title={<Title>{tr('¿En qué servidor?', 'On which server?')}</Title>} onClose={onClose}>
      <ul className="-mx-2.5">
        {mine.map((a) => (
          <li key={a.id}>
            {/* sin instalar todavía no hay dónde agregarlo */}
            <button type="button" disabled={!a.seen} onClick={() => setPicked(a.id)} className={row}>
              <span className="grid h-9 w-9 shrink-0 place-items-center rounded-[10px] bg-fill/[.08]"><Dot agent={a} /></span>
              <span className="min-w-0 flex-1">
                <span className="block truncate text-[15px] font-medium">{a.name}</span>
                <span className="block truncate text-[12.5px] text-ink-3">
                  {[a.online && a.apps ? plural(a.apps.length, tr('proyecto', 'project'), tr('proyectos', 'projects')) : stateOf(a), a.apps?.slice(0, 3).map((x) => x.name).join(', ')].filter(Boolean).join(' · ')}
                </span>
              </span>
            </button>
          </li>
        ))}
        <li className={mine.length ? 'mt-1.5 border-t border-fill/[.09] pt-1.5' : ''}>
          <button type="button" onClick={() => setAdding(true)} className={row}>
            <Plus className="h-9 w-9 rounded-[10px]" />
            <span className="text-[15px] font-medium">{tr('Servidor nuevo', 'New server')}</span>
          </button>
        </li>
      </ul>
    </Sheet>
  )
}

/** Los pasos en un servidor que ya tiene Garita. Se hacen allá: el panel no toca su configuración. */
function Steps({ on, onBack, onClose }: { on: Agent; onBack: () => void; onClose: () => void }) {
  const [kind, setKind] = useState<Kind>('api')
  const [name, setName] = useState('')
  const [domain, setDomain] = useState('')
  const [server, setServer] = useState('')
  const [port, setPort] = useState('')
  const api = kind === 'api'
  // lo que falte se ve con un ejemplo
  const f = files({
    kind,
    name: slug(name) ? name.trim() : tr('Tienda', 'Store'),
    host: domain.trim().replace(/^https?:\/\//, '').replace(/\/+$/, '').toLowerCase() || (api ? 'api.tienda.co' : 'tienda.co'),
    server,
    port: port || '5000',
  })
  const remote = api && !!server && !/^(127\.|::1$|localhost$)/.test(server)
  const badServer = !!server && !/^(localhost|\d{1,3}(\.\d{1,3}){3}|[\da-f]*:[\da-f:]+)$/i.test(server)
  const steps: { title: string; about?: ReactNode; code: [label: string, text: string, lang: Lang][] }[] = [
    {
      title: tr('Crea su archivo', 'Create its file'),
      about: tr('Guárdalo en el servidor (y una copia en el repo del proyecto). Empieza solo registrando.', "Save it on the server (and a copy in the project's repo). It starts by only logging."),
      code: [[`${f.id}.toml`, f.toml, 'toml']],
    },
    {
      title: tr('Instálalo', 'Install it'),
      about: tr(`En la carpeta de ese archivo. Si algo está mal, vuelve a lo de antes.${remote ? ' Le abre al WAF la IP de ese servidor, y avisa si no llega.' : ''} Reinicia el WAF cuando termine lo que esté abierto, máximo 2 minutos.`, `In that file's folder. If something is wrong, it goes back to how it was.${remote ? " It lets the WAF reach that server's IP, and warns if it can't." : ''} It restarts the WAF once what is open finishes, 2 minutes at most.`),
      code: [[tr('Terminal', 'Terminal'), f.install, 'shell']],
    },
    {
      title: tr('Pasa su tráfico por aquí', 'Send its traffic through here'),
      about: api
        ? tr('En el nginx del servidor. Si ya tenías el location, cambia el proxy_pass y deja lo demás. Si el WAF se cae, nginx va directo a tu app.', "In the server's nginx. If you already had the location, change its proxy_pass and keep the rest. If the WAF goes down, nginx goes straight to your app.")
        : tr('En el nginx del servidor, dentro del server del sitio. Si el WAF se cae, el sitio sigue.', "In the server's nginx, inside the site's server block. If the WAF goes down, the site keeps working."),
      code: [
        ...(api ? [[`/etc/nginx/conf.d/waf-${f.id}.conf`, f.upstream, 'nginx'] as [string, string, Lang]] : []),
        [tr('En su server { }', 'In its server { }'), f.server, 'nginx'],
        [tr('Terminal', 'Terminal'), f.reload, 'shell'],
      ],
    },
    {
      title: tr('Míralo y actívalo', 'Watch it, then turn it on'),
      about: tr('Recarga el panel y ábrelo. Tras unos días sin nada tuyo en Ataques, ponlo en Bloquear en Reglas › General.', 'Reload the panel and open it. After a few days with nothing of yours in Attacks, set it to Block in Rules › General.'),
      code: [],
    },
  ]
  const all = () => steps.map((s, i) => [`${i + 1}. ${s.title}. ${s.about}`, ...s.code.map(([label, text]) => `${label}:\n\`\`\`\n${text}\n\`\`\``)].join('\n\n')).join('\n\n')
  return (
    <Sheet
      title={<Title>{tr('Agregar proyecto', 'Add project')}</Title>}
      onClose={onClose}
      footer={
        <span className="-ml-2.5">
          <TextButton tone="accent" onClick={() => copy(all())}>
            {tr('Copiar todo para tu IA', 'Copy everything for your AI')}
          </TextButton>
        </span>
      }
    >
      <div className="space-y-7">
        <div className="space-y-5">
          <p className="flex items-center gap-2 text-[13.5px]">
            <Dot agent={on} />
            <span className="min-w-0 truncate font-medium">{on.name}</span>
            <span className="flex-1" />
            <span className="-my-2"><TextButton onClick={onBack}>{tr('Cambiar', 'Change')}</TextButton></span>
          </p>
          <Segmented small label={tr('Qué es', 'What it is')} options={[['api', tr('App o API', 'App or API')], ['static', tr('Sitio estático', 'Static site')]]} value={kind} onChange={setKind} />
          <Part label={tr('Nombre', 'Name')}>
            <Field autoFocus aria-label={tr('Nombre', 'Name')} className="w-full border-b border-fill/[.14]" placeholder={tr('Tienda', 'Store')} value={name} onChange={(e) => setName(e.target.value)} />
          </Part>
          <Part label={tr('Dominio', 'Domain')} hint={tr('o una carpeta: tienda.co/blog', 'or a folder: store.com/blog')}>
            <Field aria-label={tr('Dominio', 'Domain')} autoCapitalize="off" spellCheck={false} className="w-full border-b border-fill/[.14]" placeholder={api ? 'api.tienda.co' : 'tienda.co'} value={domain} onChange={(e) => setDomain(e.target.value.replace(/\s/g, ''))} />
          </Part>
          {api && (
            <Part label={tr('Servidor de la app', "App's server")} hint={tr('vacío: esta misma máquina', 'empty: this same machine')}>
              <Field aria-label={tr('Servidor de la app', "App's server")} aria-invalid={badServer} autoCapitalize="off" spellCheck={false} className="w-full border-b border-fill/[.14]" placeholder="127.0.0.1" value={server} onChange={(e) => setServer(e.target.value.replace(/\s|^https?:\/\//g, ''))} />
              {badServer ? (
                <p role="alert" className="pt-2 text-[12.5px] leading-5 text-bad">{tr('Escribe solo la IP, como 10.0.0.5. Un nombre no sirve: puede cambiar de IP', 'Write only the IP, like 10.0.0.5. A name does not work: its IP can change')}</p>
              ) : (
                remote && <p className="pt-2 text-[12.5px] leading-5 text-ink-3">{tr('Entre las dos máquinas va sin cifrar: usa la IP de una red privada o un túnel. En la otra, abre el puerto solo para la IP de este servidor, o se podría entrar sin pasar por el WAF.', 'Traffic between the two machines is not encrypted: use the IP of a private network or a tunnel. On the other one, open the port only to the IP of this server, or people could get in without going through the WAF.')}</p>
              )}
            </Part>
          )}
          {api && (
            <Part label={tr('Puerto de la app', "App's port")}>
              <Field aria-label={tr('Puerto de la app', "App's port")} inputMode="numeric" className="w-full border-b border-fill/[.14]" placeholder="5000" value={port} onChange={(e) => setPort(e.target.value.replace(/\D/g, '').slice(0, 5))} />
            </Part>
          )}
        </div>
        <ol className="space-y-7">
          {steps.map((s, i) => (
            <li key={s.title}>
              <h3 className="flex items-center text-[15px] font-semibold tracking-[-0.01em]">
                <span className="pr-2.5 text-ink-4">{i + 1}</span>
                <span className="pr-0.5">{s.title}</span>
                <Hint label={s.title}>{s.about}</Hint>
              </h3>
              {s.code.map(([label, text, lang]) => (
                <Snippet key={label} label={label} text={text} lang={lang} />
              ))}
            </li>
          ))}
        </ol>
      </div>
    </Sheet>
  )
}

/** El renglón que la abre, al final de una lista de proyectos. */
export const Plus = ({ className }: { className: string }) => (
  <span aria-hidden className={`grid shrink-0 place-items-center bg-fill/[.08] text-ink-2 ${className}`}>
    <svg viewBox="0 0 12 12" className="h-3.5 w-3.5 fill-none stroke-current stroke-[1.6]">
      <path d="M6 1.5v9M1.5 6h9" strokeLinecap="round" />
    </svg>
  </span>
)
