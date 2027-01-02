import type { Rule, Rules, Severity } from '../api'
import { kindName, lapse, SEVERITIES } from '../format'
import { act, Hint, Locked, Sheet, TextMenu } from '../kit'
import { tr } from '../lang'

/** En minutos; 0 = definitivo. */
const TIMES = [60, 720, 1440, 4320, 10_080, 43_200, 129_600, 0]

/** Cuánto dura un bloqueo según lo grave que fue. */
export function BlockTimes({ app, bans, rules, onChange, onClose }: { app: string; bans: Rules['bans']; rules: Rule[]; onChange: () => void; onClose: () => void }) {
  const save = async (severity: Severity, minutes: number) => {
    if (await act('set-bans', { app, [severity]: minutes }, tr('Guardado', 'Saved'))) onChange()
  }
  /** Lo que cae en ese nivel. */
  const inside = (severity: Severity) => [...new Set(rules.filter((r) => r.severity === severity && !['behavior', 'honeypot'].includes(r.kind)).map((r) => (r.id === 'trap' ? tr('Rutas trampa', 'Trap paths') : kindName(r.kind))))].join(', ')
  return (
    <Sheet title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">{tr('Cuánto dura un bloqueo', 'How long a block lasts')}</h2>} onClose={onClose}>
      <Locked>
        <div className="border-t border-fill/[.09]">
          {SEVERITIES.map(([severity, name]) => {
            const now = bans[severity]
            // por MCP se puede poner cualquiera
            const times = TIMES.includes(now) ? TIMES : [now, ...TIMES]
            return (
              <div key={severity} className="flex min-h-[52px] items-center justify-between gap-3 border-b border-fill/[.07] py-2 text-[14px]">
                <span className="flex min-w-0 items-center gap-1">
                  {name}
                  <Hint label={name}>
                    {inside(severity)}
                    {severity === 'low' && tr('. También los ataques en los datos enviados y tus reglas', '. Also attacks in the data sent, and your own rules')}
                  </Hint>
                </span>
                <TextMenu label={name} options={times.map((m) => [String(m), lapse(m)] as const)} value={String(now)} onChange={(m) => void save(severity, Number(m))} />
              </div>
            )
          })}
        </div>
        <p className="mt-6 flex items-center gap-1 text-[13px] leading-5 text-ink-3">
          {tr('Vale para los bloqueos nuevos.', 'Applies to new blocks.')}
          <Hint label={tr('Quien repite', 'Repeating')}>{tr('Quien repite un ataque sube un nivel cada vez, pero nunca a definitivo: detrás de una IP puede haber más gente. Si ataca estando bloqueado, IP o cuenta, el tiempo nuevo se suma al que le quedaba; y si ese ataque es de los definitivos, queda para siempre.', 'Repeating an attack goes up a level each time, but never to forever: there may be more people behind an IP. Attacking while blocked, as an IP or an account, adds the new time to what was left; and if that attack is a permanent one, the block becomes permanent.')}</Hint>
        </p>
      </Locked>
    </Sheet>
  )
}
