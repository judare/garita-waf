import { useState } from 'react'
import { canEdit, type Mode, type Route } from '../api'
import { suggestLures } from '../honeypot'
import { act, Locked, Part, Segmented, Sheet, TextButton, useLoad } from '../kit'
import { tr } from '../lang'

/** Prender el honeypot y escoger las rutas que contesta en vez de la app. */
export function HoneypotSheet({ app, mode, routes, onMode, onChange, onClose }: { app: string; mode: Mode; routes: string[]; onMode: (m: Mode) => void; onChange: () => void; onClose: () => void }) {
  const [text, setText] = useState(routes.join('\n'))
  const { value: seen } = useLoad<{ routes: Route[] }>('routes', { app }, false)
  const now = text.split('\n').map((t) => t.trim()).filter(Boolean)
  const ideas = seen ? suggestLures(seen.routes, now) : []
  const save = async () => {
    if (await act('set-honeypot', { app, routes: now }, tr('Guardado', 'Saved'))) onChange()
  }
  return (
    <Sheet title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">Honeypot</h2>} onClose={onClose}>
      <div className="space-y-6">
        <p className="text-[13px] leading-5 text-ink-3">
          {tr(
            'A toda IP bloqueada, por la regla que sea, a todo ataque claro y a quien se rechaza por mala reputación, Garita les sigue la corriente con respuestas inventadas: un .env falso, un panel que parece abrir. A tu app no le llega nada. En la pestaña Honeypot ves qué buscaban y todo lo que mandaron.',
            'To every blocked IP, whatever rule blocked it, to every clear attack and to anyone rejected for bad reputation, Garita plays along with made-up answers: a fake .env, a panel that seems to open. Nothing reaches your app. The Honeypot tab shows what they were after and everything they sent.',
          )}
        </p>
        <Part label={tr('Estado', 'Status')}>
          <Locked>
            <Segmented small label={tr('Estado', 'Status')} options={[['block', tr('Prendido', 'On')], ['off', tr('Apagado', 'Off')]]} value={mode === 'off' ? 'off' : 'block'} onChange={(m) => onMode(m)} />
          </Locked>
        </Part>
        <form onSubmit={(e) => (e.preventDefault(), void save())}>
          <Part label={tr('Rutas del honeypot', 'Honeypot routes')} hint={tr('una por línea', 'one per line')}>
            <textarea
              aria-label={tr('Rutas del honeypot', 'Honeypot routes')}
              rows={6}
              readOnly={!canEdit()}
              spellCheck={false}
              autoCapitalize="off"
              placeholder={tr('/admin-viejo\n/respaldo/*', '/admin-old\n/backup/*')}
              value={text}
              onChange={(e) => setText(e.target.value)}
              className="block w-full resize-y rounded-[12px] bg-fill/[.06] px-3.5 py-3 font-mono text-[13px] leading-6 outline-none placeholder:text-ink-4 focus:bg-fill/[.09]"
            />
            <p className="pt-2 text-[12.5px] leading-5 text-ink-3">
              {tr('Las contesta el honeypot a cualquiera que las pida, sin bloquear su IP. No se puede poner una que tu app use.', 'The honeypot answers them to anyone who asks, without blocking their IP. You cannot add one your app uses.')}
            </p>
          </Part>
          <div className="-ml-2.5 flex items-center pt-1">
            <TextButton edits submit tone="accent" disabled={text === routes.join('\n')}>{tr('Guardar', 'Save')}</TextButton>
            <TextButton edits disabled={!ideas.length} onClick={() => setText([...now, ...ideas].join('\n'))}>{tr('Sugeridas', 'Suggestions')}</TextButton>
          </div>
        </form>
        <Part label={tr('Qué debes saber', 'What to know')}>
          <ul className="list-disc space-y-2 pl-4 text-[13px] leading-5 text-ink-3">
            <li>{tr('Prendido, este servidor le cuenta a Garita los ataques nuevos que lleguen y las reglas que saques de ellos, para proponerlas a todos. Van sin IP, sin tus dominios y sin claves.', 'While on, this server tells Garita about new attacks that arrive and the rules you make from them, to suggest them to everyone. They go without IPs, your domains or passwords.')}</li>
            <li>{tr('Lo que mandan se guarda 30 días solo en tu servidor, como texto, hasta 64 KB por solicitud. Las claves y las cookies quedan tapadas.', 'What they send is kept for 30 days on your server only, as text, up to 64 KB per request. Passwords and cookies are masked.')}</li>
            <li>{tr('Detrás de una IP bloqueada puede haber gente normal: quien no ataca ve que el sitio no responde, ya no la página de “No puedes entrar aquí”, y de sus datos no se guarda nada.', 'There may be ordinary people behind a blocked IP: whoever is not attacking sees that the site is not responding, no longer the “You cannot enter” page, and none of their data is kept.')}</li>
            <li>{tr('Las llaves de esos archivos falsos son señuelos: si alguien usa una, desde donde sea, se bloquea y te avisa.', 'The keys in those fake files are decoys: if anyone uses one, from anywhere, they are blocked and you are alerted.')}</li>
          </ul>
        </Part>
      </div>
    </Sheet>
  )
}
