import { useState } from 'react'
import type { Rules } from '../api'
import { kindName, lapse } from '../format'
import type { Lured, Who } from '../honeypot'
import { act, Hint, Locked, TextButton, TextMenu, useLoad } from '../kit'
import { KindIcon } from '../KindIcon'
import { tr } from '../lang'
import { ReputationSheet } from './ReputationSheet'
import { RuleEditor } from './RuleEditor'

export const REASONS: Record<string, string> = {
  'attack:critical': tr('Ataques críticos', 'Critical attacks'),
  'attack:high': tr('Ataques altos', 'High attacks'),
  'attack:medium': tr('Ataques medios', 'Medium attacks'),
  'attack:low': tr('Ataques leves', 'Low attacks'),
  reputation: tr('Mala reputación', 'Bad reputation'),
  network: tr('Proveedores, Tor y VPN', 'Providers, Tor and VPN'),
  country: tr('Países por fuera', 'Countries left out'),
  bot: tr('Bots', 'Bots'),
  flood: tr('Demasiadas solicitudes', 'Too many requests'),
  behavior: tr('Comportamiento raro', 'Odd behavior'),
  account: tr('Cuentas', 'Accounts'),
  manual: tr('Bloqueadas a mano', 'Blocked by hand'),
}
const ICONS: Record<string, string> = { account: 'identity' }
const LEVELS: Record<string, string> = {
  'attack:critical': tr('Comandos y herramientas de ataque', 'Commands and attack tools'),
  'attack:high': tr('SQL, archivos del servidor, NoSQL', 'SQL, server files, NoSQL'),
  'attack:medium': tr('Escaneos, XSS y archivos peligrosos', 'Scans, XSS and dangerous files'),
  'attack:low': tr('Los demás', 'The rest'),
}
/** De crítico a leve. */
const TONES: Record<string, string> = { 'attack:critical': 'bg-bad', 'attack:high': 'bg-warn', 'attack:medium': 'bg-warn/50', 'attack:low': 'bg-fill/30' }

/** Escoger, por lo que rechazó a alguien, si lo contesta el honeypot o recibe el 403 de siempre. */
export function HoneypotWho({ app, who, onChange }: { app: string; who: Who[]; onChange: () => void }) {
  const { value: rules, reload } = useLoad<Rules>('rules', { app }, false)
  const [fame, setFame] = useState(false)
  const [making, setMaking] = useState(false)
  const again = () => (void reload(), onChange())
  const set = async (id: string, to: string) => {
    if (await act('set-lured', { app, id, to: to as Lured }, tr('Guardado', 'Saved'))) onChange()
  }
  const reputation = rules?.rules.find((r) => r.id === 'reputation')
  const row = (w: Who) => {
    const own = w.id.startsWith('custom:')
    const name = w.name ?? REASONS[w.id] ?? kindName(w.id)
    const options = ([['all', tr('Siempre', 'Always')], ['blocked', tr('Si queda bloqueada', 'If it gets blocked')], ['none', tr('Nunca: 403', 'Never: 403')]] as const).filter(([to]) => to !== 'all' || w.most === 'all')
    return (
      <li key={w.id} className="flex min-h-12 items-center gap-3 border-b border-fill/[.07] py-1.5">
        {TONES[w.id] ? <span aria-hidden className="grid h-[18px] w-[18px] shrink-0 place-items-center"><i className={`h-2 w-2 rounded-full ${TONES[w.id]} ${w.to === 'none' ? 'opacity-40' : ''}`} /></span> : <KindIcon kind={own ? 'custom' : (ICONS[w.id] ?? w.id)} className={`h-[18px] w-[18px] shrink-0 ${w.to === 'none' ? 'text-ink-4' : 'text-ink-3'}`} />}
        <span className="min-w-0 flex-1 leading-5">
          <span className={`block truncate text-[14px] ${w.to === 'none' ? 'text-ink-3' : ''}`}>{name}</span>
          {LEVELS[w.id] && <span className="block truncate text-[12.5px] text-ink-3">{LEVELS[w.id]}</span>}
          {w.id === 'reputation' && rules && (
            <button type="button" onClick={() => setFame(true)} className="block text-[12.5px] text-accent">
              {!reputation || reputation.mode === 'off' ? tr('Apagada: prenderla', 'Off: turn it on') : reputation.mode === 'monitor' ? tr('En prueba: no rechaza', 'Trial: it does not reject') : tr(`Rechaza desde ${rules.reputation.deny.value} de 100`, `Rejects from ${rules.reputation.deny.value} of 100`)}
            </button>
          )}
          {own && w.mode === 'off' && <span className="block text-[12.5px] text-ink-3">{tr('Regla apagada', 'Rule is off')}</span>}
        </span>
        <TextMenu label={name} options={options} value={w.to} onChange={(to) => void set(w.id, to)} />
      </li>
    )
  }
  const mine = who.filter((w) => w.id.startsWith('custom:'))
  const title = tr('Según lo que lo rechazó', 'By what rejected them')
  return (
    <div className="space-y-6">
      <div>
        <div className="flex min-h-8 items-center gap-1 text-[13px] text-ink-3">
          {title}
          <Hint label={title}>{tr('Siempre: a todos los que rechaza. Si queda bloqueada: solo a las IP que además bloquea. Nunca: reciben el 403 de siempre. De una IP bloqueada también cuenta lo que intenta: basta con que una de las dos entre. Las rutas señuelo contestan a cualquiera.', 'Always: everyone it rejects. If it gets blocked: only IPs it also blocks. Never: they get the usual 403. For a blocked IP what it tries counts too: either one is enough. Decoy routes answer anyone.')}</Hint>
        </div>
        <Locked><ul className="border-t border-fill/[.07]">{who.filter((w) => !w.id.startsWith('custom:')).map(row)}</ul></Locked>
      </div>
      <div>
        <div className="flex min-h-8 items-center gap-1 text-[13px] text-ink-3">
          {tr('Reglas propias', 'Custom rules')}
          <Hint label={tr('Reglas propias', 'Custom rules')}>{tr('Para mandar al honeypot a quien tú digas: por ruta, país, navegador o lo que mande. En Siempre recibe señuelos aunque no ataque.', 'To send whoever you say to the honeypot: by path, country, browser or what they send. On Always they get decoys even without attacking.')}</Hint>
          <span className="flex-1" />
          <TextButton edits tone="accent" onClick={() => setMaking(true)}>{tr('Nueva regla', 'New rule')}</TextButton>
        </div>
        <Locked><ul className="border-t border-fill/[.07]">{mine.map(row)}</ul></Locked>
        {!mine.length && <p className="py-3 text-[13px] text-ink-4">{tr('Ninguna todavía', 'None yet')}</p>}
      </div>
      {fame && rules && (
        <ReputationSheet
          mode={reputation?.mode ?? 'off'}
          limits={rules.reputation}
          lasts={reputation?.severity && rules.bans[reputation.severity] ? tr(`El bloqueo dura ${lapse(rules.bans[reputation.severity])}`, `The block lasts ${lapse(rules.bans[reputation.severity])}`) : tr('El bloqueo es definitivo', 'The block is permanent')}
          onMode={(mode) => void act('set-rule', { app, id: 'reputation', mode }, tr('Guardado', 'Saved')).then(again)}
          onAmount={(id, amount) => void act('set-amount', { app, id, amount }, tr('Guardado', 'Saved')).then(again)}
          onClose={() => setFame(false)}
        />
      )}
      {making && rules && <RuleEditor app={app} fields={rules.fields} rule={null} onDone={again} onClose={() => setMaking(false)} />}
    </div>
  )
}
