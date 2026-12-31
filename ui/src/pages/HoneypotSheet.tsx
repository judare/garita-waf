import { useState } from 'react'
import { canEdit, type Mode } from '../api'
import { number } from '../format'
import type { Visits, Who } from '../honeypot'
import { act, Hint, Locked, Segmented, Sheet, TextButton, useLoad } from '../kit'
import { tr } from '../lang'
import { HoneypotWho } from './HoneypotWho'

/** Las sugeridas que se ven; el botón las agrega todas. */
const SHOWN = 14

/** Prender el honeypot y escoger las rutas que contesta en vez de la app. */
export function HoneypotSheet({ app, proxied, mode, routes, who, onMode, onChange, onClose }: { app: string; /** Sin serlo, Garita no sabe qué archivos hay */ proxied: boolean; mode: Mode; routes: string[]; who: Who[]; onMode: (m: Mode) => void; onChange: () => void; onClose: () => void }) {
  const [tab, setTab] = useState<'who' | 'routes'>('who')
  const [text, setText] = useState(routes.join('\n'))
  const { value: seen } = useLoad<Visits>('honeypot', { app }, false)
  const now = text.split('\n').map((t) => t.trim()).filter(Boolean)
  // las que quepan: son máximo 100
  const ideas = (seen?.suggested ?? []).filter((r) => !now.includes(r)).slice(0, Math.max(0, 100 - now.length))
  const add = (more: string[]) => setText([...now, ...more].join('\n'))
  const save = async () => {
    if (await act('set-honeypot', { app, routes: now }, tr('Guardado', 'Saved'))) onChange()
  }
  const name = tr('Rutas', 'Routes')
  return (
    <Sheet
      wide="mid"
      title={
        <h2 className="flex items-center gap-1 text-[20px] font-bold tracking-[-0.02em]">
          Honeypot
          <Hint label="Honeypot">{tr('A las IP bloqueadas y a quien ataca les contesta con respuestas inventadas. A tu app no le llega nada. Una persona normal en una IP bloqueada ve que el sitio no responde.', 'Blocked IPs and attackers get made-up answers. Nothing reaches your app. An ordinary person on a blocked IP sees that the site is not responding.')}</Hint>
        </h2>
      }
      onClose={onClose}
    >
      <div className="space-y-7">
        <div>
          <Locked>
            <Segmented small label={tr('Estado', 'Status')} options={[['block', tr('Prendido', 'On')], ['off', tr('Apagado', 'Off')]]} value={mode === 'off' ? 'off' : 'block'} onChange={(m) => onMode(m)} />
          </Locked>
          <p className="flex items-center gap-0.5 pt-2 text-[12.5px] text-ink-3">
            {tr('Comparte los ataques nuevos con Garita', 'Shares new attacks with Garita')}
            <Hint label={tr('Qué se comparte', 'What is shared')}>{tr('Lo que ninguna regla conocía, y las reglas que saques de ahí. Va sin IP, sin tus dominios y sin claves. Lo demás se guarda 30 días, solo en tu servidor.', 'What no rule knew, and the rules you make from it. It goes without IPs, your domains or passwords. The rest is kept for 30 days, on your server only.')}</Hint>
          </p>
          {!proxied && (
            <p className="flex items-center gap-0.5 text-[12.5px] text-ink-3">
              {tr('Necesita sus archivos en nginx', 'Needs its files in nginx')}
              <Hint label="nginx">{tr('En un sitio estático contesta nginx. Copia waf.conf, waf-errors.conf y waf-error-page.conf de la carpeta deploy/nginx.', 'On a static site nginx answers. Copy waf.conf, waf-errors.conf and waf-error-page.conf from the deploy/nginx folder.')}</Hint>
            </p>
          )}
        </div>
        <Segmented small label={tr('Qué ajustar', 'What to set')} options={[['who', tr('Quién entra', 'Who goes in')], ['routes', name]]} value={tab} onChange={setTab} />
        {tab === 'who' && <HoneypotWho app={app} who={who} onChange={onChange} />}
        {tab === 'routes' && <form onSubmit={(e) => (e.preventDefault(), void save())}>
          <div className="flex min-h-8 items-center gap-1 pb-1 text-[13px] text-ink-3">
            {name}
            <Hint label={name}>
              {tr('Una por línea. Las contesta el honeypot a cualquiera que las pida, sin bloquear su IP. ', 'One per line. The honeypot answers them to anyone who asks, without blocking their IP. ')}
              {proxied ? tr('No puede ser una que tu app use.', 'It cannot be one your app uses.') : tr('Revisa que ninguna sea una página de verdad.', 'Make sure none of them is a real page.')}
            </Hint>
            <span className="flex-1" />
            <TextButton edits submit tone="accent" disabled={text === routes.join('\n')}>{tr('Guardar', 'Save')}</TextButton>
          </div>
          <textarea
            aria-label={name}
            rows={8}
            readOnly={!canEdit()}
            spellCheck={false}
            autoCapitalize="off"
            placeholder={tr('/admin-viejo\n/respaldo/*', '/admin-old\n/backup/*')}
            value={text}
            onChange={(e) => setText(e.target.value)}
            className="block w-full resize-y rounded-[12px] bg-fill/[.06] px-3.5 py-3 font-mono text-[13px] leading-6 outline-none placeholder:text-ink-4 focus:bg-fill/[.09]"
          />
          {canEdit() && ideas.length > 0 && (
            <div className="pt-5">
              <div className="flex min-h-8 items-center gap-1 text-[13px] text-ink-3">
                {tr('Sugeridas', 'Suggested')}
                <Hint label={tr('Sugeridas', 'Suggested')}>{proxied ? tr('Las que prueban los que atacan y tu app no usa.', 'The ones attackers try and your app does not use.') : tr('Las que prueban los que atacan y nadie más ha pedido en tu sitio.', 'The ones attackers try and no one else has asked for on your site.')}</Hint>
                <span className="flex-1" />
                <TextButton tone="accent" onClick={() => add(ideas)}>{tr(`Agregar las ${number(ideas.length)}`, `Add all ${number(ideas.length)}`)}</TextButton>
              </div>
              <div className="mt-1 flex flex-wrap gap-1.5">
                {ideas.slice(0, SHOWN).map((r) => (
                  <button key={r} type="button" onClick={() => add([r])} className="h-7 rounded-full bg-fill/[.07] px-2.5 font-mono text-[12px] text-ink-2 transition-colors hover:bg-accent/15 hover:text-accent">
                    {r}
                  </button>
                ))}
              </div>
            </div>
          )}
        </form>}
      </div>
    </Sheet>
  )
}

/** Desde Reglas, que no trae lo del honeypot. */
export function HoneypotFrom({ onChange, ...p }: { app: string; proxied: boolean; mode: Mode; onMode: (m: Mode) => void; onChange: () => void; onClose: () => void }) {
  const { value, reload } = useLoad<Visits>('honeypot', { app: p.app }, false)
  return value && <HoneypotSheet {...p} routes={value.routes ?? []} who={value.who ?? []} onChange={() => (void reload(), onChange())} />
}
