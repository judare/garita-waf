import { useState } from 'react'
import { clean, closedBy, routeNamed, WHOLE, written } from '../access'
import { api, type Group, type Project, type Route, type RouteSettings } from '../api'
import { number, plural } from '../format'
import { tr } from '../lang'
import { Chip, Locked, Mono, Part, saving, Segmented, Sheet, TextButton } from '../kit'
import { isGroup, pathOf } from '../routeTree'
import { NORMAL } from './Routes'
import { GroupSheet } from './TrustedIps'

const IDEAS = 12

/** Quién entra a todo el proyecto y, si es solo de unos grupos, qué sigue abierto a internet. */
export function AccessSheet(p: { /** El agente entiende `{token}` */ slots: boolean; project: Project; routes: Route[]; people: Group[]; you?: string; onPeople: () => void; onDone: () => Promise<unknown>; onClose: () => void }) {
  const whole = p.routes.find((r) => r.route === WHOLE)?.settings
  const before = p.routes.filter((r) => r.settings?.access === 'open' && r.route !== WHOLE).map((r) => r.route)
  const [closed, setClosed] = useState<'yes' | 'no'>(whole?.access === 'trusted' ? 'yes' : 'no')
  const [groups, setGroups] = useState(whole?.groups ?? [])
  const [text, setText] = useState(before.map(written).join('\n'))
  const [creating, setCreating] = useState(false)
  const [busy, setBusy] = useState(false)

  const lines = text.split('\n').map(clean).filter(Boolean)
  const wrong = lines.find((l) => !routeNamed(l) || routeNamed(l) === WHOLE || (!p.slots && l.includes('{')))
  /** Una que deja sin efecto a las demás de su método */
  const loose = lines.find((l) => routeNamed(l) !== WHOLE && isGroup(routeNamed(l) ?? '') && pathOf(routeNamed(l)!) === '/*')
  const open = [...new Set(lines.map(routeNamed).filter((r) => r !== null))]
  const out = closedBy(p.routes, open)
  const total = out.reduce((n, r) => n + r.count, 0)
  // los de confianza total entran siempre: no hay que elegirlos
  const choices = p.people.filter((g) => !g.full)

  const save = async () => {
    const set = async (route: string, change: Partial<RouteSettings>) => {
      const now = p.routes.find((r) => r.route.toLowerCase() === route.toLowerCase())
      const settings = { ...NORMAL, ...now?.settings, ...change }
      const normal = JSON.stringify(settings) === JSON.stringify(NORMAL)
      await api('set-route', { app: p.project.id, route: now?.route ?? route, settings: normal ? null : settings })
    }
    setBusy(true)
    const done = await saving(
      async () => {
        if (closed === 'no') return set(WHOLE, { access: 'all', groups: [] })
        // primero lo que se abre: si algo falla a la mitad, nada útil queda cerrado
        for (const r of open) if (!before.includes(r)) await set(r, { access: 'open', groups: [] })
        await set(WHOLE, { access: 'trusted', groups })
        for (const r of before) if (!open.includes(r)) await set(r, { access: 'all', groups: [] })
      },
      closed === 'yes' ? tr('Solo entran los grupos', 'Only the groups get in') : tr('Abierto a todos', 'Open to everyone'),
    )
    await p.onDone()
    setBusy(false)
    if (done) p.onClose()
  }

  return (
    <Sheet title={<h2 className="text-[20px] font-bold tracking-[-0.02em]">{tr('Quién entra', 'Who gets in')}</h2>} onClose={p.onClose}>
      <Locked>
        <form className="space-y-6" onSubmit={(e) => (e.preventDefault(), void save())}>
          <Segmented
            label={tr('Quién entra', 'Who gets in')}
            options={[
              ['no', tr('Todo internet', 'Everyone')],
              ['yes', tr('Solo grupos', 'Groups only')],
            ]}
            value={closed}
            onChange={setClosed}
          />
          {closed === 'yes' && (
            <>
              <Part label={tr('Entran a todo', 'Get into everything')}>
                <div className="flex flex-wrap items-center gap-1.5">
                  {choices.map((g) => (
                    <Chip key={g.id} on={groups.includes(g.id)} onClick={() => setGroups(groups.includes(g.id) ? groups.filter((x) => x !== g.id) : [...groups, g.id])}>
                      {g.name}
                    </Chip>
                  ))}
                  <span className={choices.length ? '' : '-ml-2.5'}>
                    <TextButton edits tone="accent" onClick={() => setCreating(true)}>{tr('Crear grupo', 'New group')}</TextButton>
                  </span>
                </div>
                {!groups.length && <p className="pt-2 text-[13px] text-ink-3">{tr('Sin elegir uno, solo entra quien tenga confianza total.', 'If you choose none, only fully trusted people get in.')}</p>}
              </Part>
              <Part label={tr('Abiertas a todo internet', 'Open to the whole internet')} hint={tr('una por línea', 'one per line')}>
                <textarea
                  aria-label={tr('Abiertas a todo internet', 'Open to the whole internet')}
                  rows={6}
                  spellCheck={false}
                  autoCapitalize="off"
                  placeholder={'/login\n/assets/*\nGET /pago/{token}\nPOST /webhooks/*'}
                  value={text}
                  onChange={(e) => setText(e.target.value)}
                  className="block w-full resize-y rounded-[12px] bg-fill/[.06] px-3.5 py-3 font-mono text-[13px] leading-6 outline-none placeholder:text-ink-4 focus:bg-fill/[.09]"
                />
                <p className="pt-2 text-[12.5px] leading-5 text-ink-3">
                  {tr('/pago/* es toda la carpeta; /pago/{token}, un solo tramo; /{token:24+}, uno de 24 o más letras y números. Una página también necesita sus archivos (estilos, imágenes) y las rutas que llama. No olvides los webhooks, como los de pagos.', '/pay/* is the whole folder; /pay/{token}, a single segment; /{token:24+}, one of 24 or more letters and digits. A page also needs its files (styles, images) and the routes it calls. Do not forget webhooks, like payment ones.')}
                </p>
                {wrong && <p className="pt-2 text-[12.5px] leading-5 text-bad">{!p.slots && wrong.includes('{') ? tr(`Para usar ${wrong}, actualiza Garita en el servidor`, `To use ${wrong}, update Garita on the server`) : tr(`Revisa esta línea: ${wrong}`, `Check this line: ${wrong}`)}</p>}
                {loose && <p className="pt-2 text-[12.5px] leading-5 text-warn">{tr(`${loose} abre todo el sitio, también lo que quieres cerrar`, `${loose} opens the whole site, including what you want closed`)}</p>}
              </Part>
              {out.length > 0 && (
                <Part label={tr(`Quedan cerradas ${plural(out.length, 'ruta', 'rutas')}`, `${plural(out.length, 'route', 'routes')} will be closed`)} hint={tr(`${number(total)} solicitudes en 30 días`, `${number(total)} requests in 30 days`)}>
                  <ul className="border-t border-fill/[.07]">
                    {out.slice(0, IDEAS).map((r) => (
                      <li key={r.route} className="flex items-center gap-3 border-b border-fill/[.07] text-[13px]">
                        <span className="min-w-0 flex-1 truncate" title={r.route}><Mono>{r.route}</Mono></span>
                        <span className="text-ink-3">{number(r.count)}</span>
                        <TextButton edits tone="accent" onClick={() => setText([...lines, r.route].join('\n'))}>{tr('Abrir', 'Open')}</TextButton>
                      </li>
                    ))}
                  </ul>
                  {out.length > IDEAS && <p className="pt-2 text-[12.5px] text-ink-4">{tr(`Y ${number(out.length - IDEAS)} menos usadas`, `And ${number(out.length - IDEAS)} less used`)}</p>}
                </Part>
              )}
              {p.project.mode !== 'block' && <p className="text-[13px] leading-5 text-warn">{tr('Este proyecto no está en Bloquear: por ahora entran todos.', 'This project is not set to Block: for now everyone gets in.')}</p>}
            </>
          )}
          <div className="-ml-2.5">
            <TextButton edits submit tone="accent" disabled={busy || (closed === 'yes' && !!wrong)}>{tr('Guardar', 'Save')}</TextButton>
          </div>
        </form>
      </Locked>
      {creating && <GroupSheet app={p.project.id} group={null} you={p.you} onDone={p.onPeople} onClose={() => setCreating(false)} />}
    </Sheet>
  )
}
