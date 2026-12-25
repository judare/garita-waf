import { useState } from 'react'
import type { Alerts, Home, Project } from '../api'
import { ago } from '../format'
import { act, Chip, Part, Segmented, Sheet, Status, Switch, TextButton, useLoad } from '../kit'
import { tr } from '../lang'

/** De qué avisa el servidor que se está mirando. Van al correo de la cuenta. */
export function AlertsForm({ home, projects }: { home: Home; projects: Project[] }) {
  const { value: v, error, reload } = useLoad<Alerts>('alerts', {}, false)
  if (!home.mail) return <p className="text-[14px] leading-6 text-ink-2">{tr('Este panel no tiene con qué mandar correos. Falta [mail] en garita.toml.', 'This panel has no way to send emails. [mail] is missing in garita.toml.')}</p>
  if (!v) return <Status loading error={error} empty={null} />
  return <Form key={JSON.stringify([v.on, v.all, v.off])} start={v} email={home.email} projects={projects} reload={reload} />
}

export const AlertsSheet = ({ onClose, ...p }: { home: Home; projects: Project[]; onClose: () => void }) => (
  <Sheet title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">{tr('Avisos por correo', 'Email alerts')}</h2>} onClose={onClose}>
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
        <span className="block text-[12.5px] text-ink-3">{email}</span>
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
            ? tr('También quien busca archivos olvidados, como /.env. Son bots y llegan todo el día: espera muchos correos.', 'Also whoever looks for forgotten files, like /.env. They are bots and come all day: expect many emails.')
            : tr('Inyecciones, herramientas de ataque, exceso de solicitudes, tokens probados y tus reglas que rechazan.', 'Injections, attack tools, too many requests, tokens being tried and your own rules that reject.')}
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
        {tr('El primero llega en menos de un minuto; los siguientes, juntos cada 10. Lo mismo desde la misma IP no se repite en un día. El correo dice qué pasó y en qué proyecto; de dónde, solo se ve aquí.', 'The first one arrives in under a minute; the rest, together every 10. The same thing from the same IP is not repeated within a day. The email says what happened and in which project; where from is only shown here.')}
      </p>
      {v.last && (
        <p className={`break-words text-[13px] leading-5 ${v.last.error ? 'text-bad' : 'text-ink-3'}`}>
          {v.last.error ? tr(`El último no salió (${ago(v.last.at)}): ${v.last.error}`, `The last one was not sent (${ago(v.last.at)}): ${v.last.error}`) : tr(`Último correo enviado: ${ago(v.last.at)}`, `Last email sent: ${ago(v.last.at)}`)}
        </p>
      )}
      <div className="-ml-2.5 flex flex-wrap gap-1">
        <TextButton submit tone="accent">{tr('Guardar', 'Save')}</TextButton>
        <TextButton onClick={() => void test()}>{tr('Mandar uno de prueba', 'Send a test')}</TextButton>
      </div>
    </form>
  )
}
