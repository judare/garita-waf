import { useState } from 'react'
import type { Alerts, Chat, ChatKind, Home, Project } from '../api'
import { ago } from '../format'
import { act, Chip, Field, Hint, Part, Segmented, Sheet, Status, Switch, TextButton, useLoad } from '../kit'
import { tr } from '../lang'

/** De qué avisa el servidor que se está mirando. Van al correo de la cuenta y a sus chats. */
export function AlertsForm({ home, projects }: { home: Home; projects: Project[] }) {
  const { value: v, error, reload } = useLoad<Alerts>('alerts', {}, false)
  if (!v) return <Status loading error={error} empty={null} />
  return (
    <div className="space-y-7">
      <Chats />
      <Form key={JSON.stringify([v.on, v.all, v.off])} start={v} email={home.mail ? home.email : ''} projects={projects} reload={reload} />
    </div>
  )
}

export const AlertsSheet = ({ onClose, ...p }: { home: Home; projects: Project[]; onClose: () => void }) => (
  <Sheet title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">{tr('Avisos', 'Alerts')}</h2>} onClose={onClose}>
    <AlertsForm {...p} />
  </Sheet>
)

function Form({ start: v, email, projects, reload }: { start: Alerts; email: string; projects: Project[]; reload: () => Promise<void> }) {
  const [on, setOn] = useState(v.on)
  const [all, setAll] = useState(v.all)
  const [off, setOff] = useState(v.off)
  const save = async () => {
    if (await act('set-alerts', { on, all, off }, on ? tr('Avisos guardados', 'Alerts saved') : tr('Sin avisos', 'Alerts off'))) await reload()
  }
  const test = async () => {
    if (await act('test-alert', {}, tr('Enviado', 'Sent'))) void reload()
  }
  return (
    <form onSubmit={(e) => (e.preventDefault(), void save())} className="space-y-6">
      <Switch on={on} onChange={setOn}>
        {tr('Avisarme de ataques nuevos', 'Tell me about new attacks')}
        <span className="block text-[12.5px] text-ink-3">{email ? tr(`A ${email} y a tus chats`, `To ${email} and your chats`) : tr('A tus chats', 'To your chats')}</span>
      </Switch>
      <Part label={tr('De qué', 'About what')}>
        <Segmented
          small
          label={tr('De qué', 'About what')}
          options={[['some', tr('Ataques', 'Attacks')], ['all', tr('También escaneos', 'Scans too')]]}
          value={all ? 'all' : 'some'}
          onChange={(x) => setAll(x === 'all')}
        />
        <p className="pt-2 text-[12.5px] leading-5 text-ink-3">
          {all
            ? tr('También quien busca archivos olvidados, como /.env. Son bots y llegan todo el día: espera muchos avisos.', 'Also whoever looks for forgotten files, like /.env. They are bots and come all day: expect many alerts.')
            : tr('Inyecciones, herramientas de ataque, exceso de solicitudes, tokens probados, campos nuevos en una ruta y tus reglas que rechazan.', 'Injections, attack tools, too many requests, tokens being tried, new fields on a route and your own rules that reject.')}
        </p>
      </Part>
      {projects.length > 1 && (
        <Part label={tr('En qué proyectos', 'On which projects')}>
          <span className="flex flex-wrap gap-1.5">
            {projects.map((p) => (
              <Chip key={p.id} on={!off.includes(p.id)} onClick={() => setOff(off.includes(p.id) ? off.filter((x) => x !== p.id) : [...off, p.id])}>
                {p.name}
              </Chip>
            ))}
          </span>
        </Part>
      )}
      <p className="text-[12.5px] leading-5 text-ink-3">
        {tr('El primero llega en menos de un minuto; los siguientes, juntos cada 10. Lo mismo desde la misma IP no se repite en un día. Dice qué tan grave es, de dónde vino y qué hacer; lo que mandaron, solo se ve aquí.', 'The first one arrives in under a minute; the rest, together every 10. The same thing from the same IP is not repeated within a day. It says how serious it is, where it came from and what to do; what they sent is only shown here.')}
      </p>
      {v.last && (
        <p className={`break-words text-[13px] leading-5 ${v.last.error ? 'text-bad' : 'text-ink-3'}`}>
          {v.last.error ? tr(`El último no salió (${ago(v.last.at)}): ${v.last.error}`, `The last one was not sent (${ago(v.last.at)}): ${v.last.error}`) : tr(`Último aviso: ${ago(v.last.at)}`, `Last alert: ${ago(v.last.at)}`)}
        </p>
      )}
      <div className="-ml-2.5 flex flex-wrap gap-1">
        <TextButton submit tone="accent">{tr('Guardar', 'Save')}</TextButton>
        <TextButton onClick={() => void test()}>{tr('Mandar uno de prueba', 'Send a test')}</TextButton>
      </div>
    </form>
  )
}

const KINDS: Record<ChatKind, { name: string; field: string; how: string }> = {
  telegram: { name: 'Telegram', field: tr('Token del bot', 'Bot token'), how: tr('En Telegram, pídele un bot a @BotFather con /newbot. Escríbele algo a ese bot, o mételo al grupo, y pega aquí su token.', 'On Telegram, ask @BotFather for a bot with /newbot. Write something to that bot, or add it to the group, and paste its token here.') },
  slack: { name: 'Slack', field: 'https://hooks.slack.com/services/…', how: tr('En api.slack.com/apps crea una app, prende Incoming Webhooks, escoge el canal y pega aquí la dirección.', 'At api.slack.com/apps create an app, turn on Incoming Webhooks, pick the channel and paste the address here.') },
  discord: { name: 'Discord', field: 'https://discord.com/api/webhooks/…', how: tr('En el canal: Editar canal › Integraciones › Webhooks › Nuevo. Copia la dirección y pégala aquí.', 'On the channel: Edit channel › Integrations › Webhooks › New. Copy the address and paste it here.') },
}

/** Los chats de la cuenta: sirven para todos sus servidores. */
function Chats() {
  const { value, reload } = useLoad<{ chats: Chat[] }>('chats', {}, false)
  const [adding, setAdding] = useState<ChatKind | null>(null)
  const [key, setKey] = useState('')
  const [busy, setBusy] = useState(false)
  if (!value) return null
  const pick = (kind: ChatKind | null) => (setAdding(kind), setKey(''))
  const add = async () => {
    setBusy(true)
    if (await act('add-chat', { kind: adding, key }, tr('Conectado: mira el mensaje de prueba', 'Connected: check the test message'))) {
      pick(null)
      await reload()
    }
    setBusy(false)
  }
  const remove = async (id: string) => {
    if (await act('remove-chat', { id }, tr('Chat quitado', 'Chat removed'))) await reload()
  }
  return (
    <Part label={tr('Chats', 'Chats')}>
      {value.chats.map((c) => (
        <div key={c.id} className="flex min-h-10 items-center gap-3 border-b border-fill/[.07] text-[14px]">
          <span className="min-w-0 flex-1 truncate">
            {KINDS[c.kind].name}
            {c.name && <span className="text-ink-3"> · {c.name}</span>}
            {c.failed && <span className="block text-[12.5px] text-bad">{tr('El último aviso no llegó', 'The last alert did not arrive')}</span>}
          </span>
          <TextButton tone="bad" onClick={() => void remove(c.id)}>{tr('Quitar', 'Remove')}</TextButton>
        </div>
      ))}
      {adding ? (
        <form onSubmit={(e) => (e.preventDefault(), void add())}>
          <span className="flex items-center gap-1 border-b border-fill/[.14]">
            <Field autoFocus type="password" autoComplete="off" maxLength={300} aria-label={KINDS[adding].field} placeholder={KINDS[adding].field} value={key} onChange={(e) => setKey(e.target.value)} className="min-w-0 flex-1" />
            <Hint label={tr('Cómo se consigue', 'How to get it')}>{KINDS[adding].how}</Hint>
          </span>
          <div className="-ml-2.5 flex gap-1 pt-1">
            <TextButton submit tone="accent" disabled={busy || !key.trim()}>{tr(`Conectar ${KINDS[adding].name}`, `Connect ${KINDS[adding].name}`)}</TextButton>
            <TextButton onClick={() => pick(null)}>{tr('Cancelar', 'Cancel')}</TextButton>
          </div>
        </form>
      ) : (
        value.chats.length < 5 && (
          <div className="-ml-2.5 flex flex-wrap gap-1 pt-1">
            {(Object.keys(KINDS) as ChatKind[]).map((k) => (
              <TextButton key={k} tone="accent" onClick={() => pick(k)}>{KINDS[k].name}</TextButton>
            ))}
          </div>
        )
      )}
    </Part>
  )
}
