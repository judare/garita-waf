import type { Mode, Rules } from '../api'
import { Locked, MODES, NumberField, Part, Segmented, Sheet } from '../kit'
import { tr } from '../lang'

type Limits = NonNullable<Rules['reputation']>

/** Desde qué puntaje y cuántos reportes se rechaza o se bloquea una IP. */
export function ReputationSheet({ mode, limits, lasts, onMode, onAmount, onClose }: { mode: Mode; limits: Limits; /** Cuánto dura el bloqueo */ lasts: string; onMode: (m: Mode) => void; onAmount: (id: string, n: number | null) => void; onClose: () => void }) {
  const row = (title: string, about: string, id: string, score: Limits['deny'], reports: Limits['deny'], used: boolean) => (
    <div className={`flex items-center gap-3 border-b border-fill/[.07] py-3 transition-opacity ${used ? '' : 'opacity-45'}`}>
      <span className="min-w-0 flex-1">
        <span className="block text-[15px] leading-6">{title}</span>
        <span className="block text-[12.5px] leading-5 text-ink-3">{about}</span>
      </span>
      {([[id, tr('Puntaje', 'Score'), score], [`${id}-reports`, tr('Reportes', 'Reports'), reports]] as const).map(([key, label, a]) => (
        <span key={key} className="w-[76px] text-right">
          <span aria-hidden className="block pr-2 text-[12px] text-ink-3">{label}</span>
          <NumberField key={a.value} label={`${title}: ${label}`} value={a.value} min={a.min} max={a.max} placeholder={String(a.normal)} className="!w-[72px]" onSave={(n) => onAmount(key, n)} />
        </span>
      ))}
    </div>
  )
  return (
    <Sheet title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">{tr('Reputación de la IP', 'IP reputation')}</h2>} onClose={onClose}>
      <Locked><div className="space-y-6">
        <p className="text-[13px] leading-5 text-ink-3">
          {tr(
            'El puntaje va de 0 a 100. Sale de listas públicas (AbuseIPDB e ipsum) y de los ataques que reportan otros servidores con Garita.',
            'The score goes from 0 to 100. It comes from public lists (AbuseIPDB and ipsum) and from the attacks other servers with Garita report.',
          )}
        </p>
        <Part label={tr('Estado', 'Status')}>
          <Segmented small label={tr('Estado', 'Status')} options={MODES} value={mode} onChange={onMode} />
        </Part>
        {mode !== 'off' && !limits.online && <p className="text-[13px] leading-5 text-warn">{tr('El servicio no responde: por ahora todas pasan.', 'The service is not answering: for now, everyone gets in.')}</p>}
        <Part label={tr('Desde cuánto', 'From how much')} hint={tr('se deben cumplir los dos números', 'both numbers must be met')}>
          <div className="border-t border-fill/[.09]">
            {row(tr('Rechazar', 'Reject'), tr('Solo esa solicitud', 'Only that request'), 'reputation-deny', limits.deny, limits.deny_reports, mode !== 'off')}
            {row(tr('Bloquear la IP', 'Block the IP'), mode === 'block' ? tr(`${lasts}, en este proyecto`, `${lasts}, on this project`) : tr('Solo con el estado en Bloquear', 'Only with the status on Block'), 'reputation-block', limits.block, limits.block_reports, mode === 'block')}
          </div>
          <p className="pt-2 text-[12.5px] leading-5 text-ink-3">
            {tr(
              'Reportes son los de otros servidores con Garita en 30 días. Con 0 solo cuenta el puntaje: las listas públicas no dicen cuántos tiene.',
              'Reports are those from other servers with Garita in 30 days. With 0 only the score counts: public lists do not say how many there are.',
            )}
          </p>
        </Part>
        <p className="text-[13px] leading-5 text-ink-3">
          {tr(
            'Mientras no esté apagada, este servidor le envía a Garita cada IP que llega, y las que bloquea por un ataque. La primera solicitud de una IP espera hasta 300 ms; si no hay respuesta, pasa. Una IP puede ser de mucha gente: empieza en Solo registrar.',
            'Unless it is off, this server sends Garita every IP that arrives, and the ones it blocks for an attack. The first request from an IP waits up to 300 ms; with no answer, it gets in. An IP can belong to many people: start with Log only.',
          )}
        </p>
      </div></Locked>
    </Sheet>
  )
}
