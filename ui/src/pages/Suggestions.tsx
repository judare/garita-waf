import { useState } from 'react'
import type { Mode } from '../api'
import type { Suggestion } from '../honeypot'
import { act, Heading, Hint, Part, Segmented, Sheet, TextButton } from '../kit'
import { LANG, tr } from '../lang'
import { KindIcon } from '../KindIcon'
import { ago } from '../format'

/** Las reglas que Garita propone para este proyecto. Nada llega al servidor sin aceptarlo aquí. */
export function Suggestions({ agent, app, list, onDone }: { agent: string; app: string; list: Suggestion[]; onDone: () => void }) {
  const [seeing, setSeeing] = useState<Suggestion | null>(null)
  if (!list.length) return null
  const about = (s: Suggestion) => (LANG === 'es' ? s.about : s.about_en)
  return (
    <section className="mt-7 rounded-[16px] soft bg-accent/[.08] px-5 pb-2 pt-4">
      <span className="flex items-center gap-1">
        <Heading>{tr('Garita te sugiere', 'Garita suggests')}</Heading>
        <Hint label={tr('Garita te sugiere', 'Garita suggests')}>{tr('Reglas hechas con ataques nuevos que vieron otros servidores. No cambia nada hasta que las aceptes.', 'Rules made from new attacks other servers saw. Nothing changes until you accept them.')}</Hint>
      </span>
      <div className="mt-1 divide-y divide-fill/[.08]">
        {list.map((s) => (
          <div key={s.id} className="flex items-center gap-3 py-3">
            <KindIcon kind="custom" className="h-[18px] w-[18px] shrink-0 text-accent" />
            <button type="button" onClick={() => setSeeing(s)} className="min-w-0 flex-1 text-left">
              <span className="block text-[14.5px] font-medium leading-5">{s.name}</span>
              <span className="block text-[13px] leading-5 text-ink-3">{about(s)}</span>
            </button>
            <TextButton tone="accent" onClick={() => setSeeing(s)}>{tr('Revisar', 'Review')}</TextButton>
          </div>
        ))}
      </div>
      {seeing && <One s={seeing} about={about(seeing)} agent={agent} app={app} onDone={() => (setSeeing(null), onDone())} onClose={() => setSeeing(null)} />}
    </section>
  )
}

function One({ s, about, agent, app, onDone, onClose }: { s: Suggestion; about: string; agent: string; app: string; onDone: () => void; onClose: () => void }) {
  const [mode, setMode] = useState<Mode>('monitor')
  const [busy, setBusy] = useState(false)
  const choose = async (action: string, said: string) => {
    setBusy(true)
    if (await act(action, { agent, app, id: s.id, mode }, said)) onDone()
    else setBusy(false)
  }
  return (
    <Sheet
      title={
        <>
          <h2 className="text-[20px] font-bold tracking-[-0.02em]">{s.name}</h2>
          <p className="pt-1 text-[13.5px] leading-5 text-ink-2">{about}</p>
        </>
      }
      onClose={onClose}
    >
      <div className="space-y-6">
        <Part label={tr('La regla', 'The rule')} hint={ago(s.at)}>
          <pre className="max-h-[320px] overflow-auto whitespace-pre-wrap break-words rounded-[12px] bg-well px-4 py-3 font-mono text-[12.5px] leading-[19px] shadow-[inset_0_0_0_.5px_var(--edge)]">{s.code}</pre>
        </Part>
        <Part label={tr('Cómo empieza', 'How it starts')}>
          <Segmented small label={tr('Cómo empieza', 'How it starts')} options={[['monitor', tr('En prueba', 'Trial')], ['block', tr('Activa', 'On')]]} value={mode} onChange={setMode} />
          <p className="px-1 pt-2 text-[12.5px] leading-[18px] text-ink-3">
            {mode === 'monitor' ? tr('No rechaza nada: lo que encuentre queda en Ataques. Míralo unos días y actívala en Reglas.', 'It rejects nothing: what it finds goes to Attacks. Watch it for a few days, then turn it on in Rules.') : tr('Hace lo que dice desde que la aceptes.', 'Does what it says as soon as you accept it.')}
          </p>
        </Part>
        <div className="flex items-center gap-1">
          <button type="button" disabled={busy} onClick={() => void choose('accept-suggestion', tr('Regla enviada al servidor', 'Rule sent to the server'))} className="h-9 rounded-full bg-accent px-5 text-[14px] font-semibold text-white transition-opacity disabled:opacity-35 day:bg-ink">
            {tr('Aceptar', 'Accept')}
          </button>
          <TextButton disabled={busy} onClick={() => void choose('dismiss-suggestion', tr('No se vuelve a sugerir aquí', 'It will not be suggested here again'))}>{tr('No, gracias', 'No, thanks')}</TextButton>
        </div>
      </div>
    </Sheet>
  )
}
