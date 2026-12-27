import { useState, type FormEvent, type ReactNode } from 'react'
import { api, type Home, type Me } from '../api'
import { readAgent } from '../agent'
import { ago } from '../format'
import { act, Field, List, Logo, Part, Row, Sheet, Status, TextButton, toast, useLoad } from '../kit'
import { LOCALE, tr } from '../lang'
import { to } from '../path'
import { Snippet } from './AddProject'
import { McpKeys } from './McpKeys'
import { Review } from './Review'
import { Teams } from './Team'

type Open = 'password' | 'mfa-on' | 'mfa-off' | 'remove' | null

const TABS = [
  ['seguridad', tr('Seguridad', 'Security')],
  ['sesiones', tr('Sesiones', 'Sessions')],
  ['equipo', tr('Equipo', 'Team')],
  ['asistentes', tr('Asistentes de IA', 'AI assistants')],
  // solo quien publica reglas para todos
  ['revision', tr('Reglas para todos', 'Rules for everyone')],
] as const

/** La cuenta, por pestañas: seguridad, dónde está abierta, con quién se comparte y qué asistentes entran. */
export function AccountPage({ tab: wanted, home, reload: reloadHome, onGone }: { /** `/app/cuenta/<pestaña>` */ tab: string; /** `null` mientras llega */ home: Home | null; reload: () => Promise<void>; onGone: () => void }) {
  const { value: me, error, reload } = useLoad<Me>('me', {}, false)
  const [open, setOpen] = useState<Open>(null)
  const tab = TABS.find(([id]) => id === wanted)?.[0] ?? 'seguridad'
  /** La que se está por cerrar */
  const [closing, setClosing] = useState<string | null>(null)
  const closeSession = async (session: string) => {
    if (await act('close-session', { session }, tr('Sesión cerrada', 'Session closed'))) await reload()
    setClosing(null)
  }
  const close = () => (setOpen(null), void reload())
  return (
    <main className="mx-auto max-w-[620px] animate-page px-5 pb-24">
      <header className="flex h-[68px] items-center">
        <a href={to()} aria-label={tr('Todos los proyectos', 'All projects')} className="flex items-center">
          <Logo className="h-[21px] w-[21px]" />
          <span className="pl-2 text-[16px] font-bold tracking-[-0.025em]">Garita</span>
        </a>
      </header>
      <h1 className="mt-[5vh] text-[32px] font-bold leading-tight tracking-[-0.025em]">{tr('Tu cuenta', 'Your account')}</h1>
      {!me ? (
        <Status loading error={error} empty={null} />
      ) : (
        <>
          <p className="pt-1 text-[14px] text-ink-3">
            {me.email} · {tr('desde el', 'since')} {new Date(me.at).toLocaleDateString(LOCALE, { dateStyle: 'long' })}
          </p>
          <nav aria-label={tr('Tu cuenta', 'Your account')} className="mt-7 flex gap-6 overflow-x-auto overflow-y-hidden [scrollbar-width:none] border-b border-fill/[.1] text-[14px] max-sm:-mx-5 max-sm:px-5">
            {TABS.filter(([id]) => id !== 'revision' || me.reviewer).map(([id, label]) => (
              <a key={id} href={to(`cuenta/${id}`)} aria-current={id === tab ? 'page' : undefined} className={`-mb-px shrink-0 border-b-2 py-3 transition-colors ${id === tab ? 'border-ink font-semibold text-ink' : 'border-transparent text-ink-3 hover:text-ink'}`}>
                {label}
              </a>
            ))}
          </nav>
          <div key={tab} className="pt-6">
            {tab === 'seguridad' && (
              <div className="divide-y divide-fill/[.09]">
                <Block title={tr('Contraseña', 'Password')} about={tr('Al cambiarla se cierran las demás sesiones.', 'Changing it closes your other sessions.')}>
                  <TextButton tone="accent" onClick={() => setOpen('password')}>{tr('Cambiar', 'Change')}</TextButton>
                </Block>
                <Block
                  title={tr('Verificación en dos pasos', 'Two-step verification')}
                  about={
                    me.mfa === null
                      ? tr('Además de la contraseña, un código de una app como Google Authenticator o 1Password.', 'On top of your password, a code from an app like Google Authenticator or 1Password.')
                      : tr(`Activa: se pide al entrar. Te quedan ${me.mfa} códigos de respaldo.`, `On: required to sign in. You have ${me.mfa} backup codes left.`)
                  }
                  good={me.mfa !== null}
                >
                  {me.mfa === null ? <TextButton tone="accent" onClick={() => setOpen('mfa-on')}>{tr('Activar', 'Turn on')}</TextButton> : <TextButton onClick={() => setOpen('mfa-off')}>{tr('Quitar', 'Turn off')}</TextButton>}
                </Block>
                <Block title={tr('Borrar la cuenta', 'Delete account')} about={tr('Se borran tu cuenta y las llaves de tus servidores, y tus invitados dejan de verlos. Garita sigue protegiéndolos con los ajustes que tienen, sin panel.', 'Your account and your server keys are deleted, and the people you invited lose access. Garita keeps protecting your servers with their current settings, without a panel.')}>
                  <TextButton tone="bad" onClick={() => setOpen('remove')}>{tr('Borrar', 'Delete')}</TextButton>
                </Block>
              </div>
            )}
            {tab === 'sesiones' && (
              <section>
                <div className="flex items-center min-h-8 gap-6 pb-4">
                  <p className="flex-1 text-[13.5px] leading-5 text-ink-3">{tr('Dónde está abierta tu cuenta. Si no reconoces una, ciérrala y cambia la contraseña.', 'Where your account is open. If you do not recognize one, close it and change your password.')}</p>
                  {me.sessions.length > 1 && <TextButton onClick={() => void act('close-others', {}, tr('Las demás quedaron cerradas', 'The others were closed')).then(reload)}>{tr('Cerrar las demás', 'Close the others')}</TextButton>}
                </div>
                <List>
                  {me.sessions.map((s, i) => {
                    const from = readAgent(s.agent)
                    return (
                      <Row key={s.id ?? i}>
                        <span className="min-w-0 flex-1">
                          <span className="block truncate text-[14px]">{[from?.name, from?.system].filter(Boolean).join(' · ') || tr('Un programa', 'A program')}</span>
                          <span className="block text-[12.5px] text-ink-3">{s.ip} · {tr('entró', 'signed in')} {ago(s.at)}</span>
                        </span>
                        {s.this ? (
                          <span className="shrink-0 text-[12.5px] text-good">{tr('Esta', 'This one')}</span>
                        ) : !s.id ? null : closing === s.id ? (
                          <span className="flex shrink-0">
                            <TextButton tone="bad" onClick={() => void closeSession(s.id!)}>{tr('Sí, cerrar', 'Yes, close')}</TextButton>
                            <TextButton onClick={() => setClosing(null)}>{tr('No', 'No')}</TextButton>
                          </span>
                        ) : (
                          <TextButton onClick={() => setClosing(s.id!)}>{tr('Cerrar', 'Close')}</TextButton>
                        )}
                      </Row>
                    )
                  })}
                </List>
              </section>
            )}
            {tab === 'equipo' && (home ? <Teams home={home} reload={reloadHome} /> : <Status loading error={null} empty={null} />)}
            {tab === 'asistentes' && <McpKeys />}
            {tab === 'revision' && me.reviewer && <Review />}
          </div>
        </>
      )}
      {open === 'password' && <PasswordSheet onClose={close} />}
      {open === 'mfa-on' && <MfaSheet onClose={close} />}
      {open === 'mfa-off' && (
        <SureSheet
          title={tr('Quitar la verificación', 'Turn verification off')}
          button={tr('Quitar', 'Turn off')}
          mfa
          onClose={close}
          save={(data) => act('mfa-off', data, tr('Ya no se pide al entrar', 'No longer required to sign in'))}
        />
      )}
      {open === 'remove' && <SureSheet title={tr('Borrar la cuenta', 'Delete account')} button={tr('Borrar para siempre', 'Delete forever')} mfa={me?.mfa !== null} onClose={() => setOpen(null)} save={(data) => act('remove-me', data, tr('Cuenta borrada', 'Account deleted')).then((ok) => (ok && onGone(), ok))} />}
    </main>
  )
}

const Block = (p: { title: string; about: string; good?: boolean; children: ReactNode }) => (
  <section className="flex items-start gap-6 py-5 first:pt-0">
    <div className="min-w-0 flex-1">
      <h2 className="flex items-center gap-2 text-[15px] font-semibold tracking-[-0.01em]">
        {p.title}
        {p.good && <i aria-hidden className="h-2 w-2 rounded-full bg-good" />}
      </h2>
      <p className="pt-1 text-[13.5px] leading-5 text-ink-3">{p.about}</p>
    </div>
    {p.children}
  </section>
)

const LINE = 'w-full border-b border-fill/[.14]'
const heading = (text: string) => <h2 className="text-[20px] font-bold tracking-[-0.02em]">{text}</h2>
const Password = (p: { label?: string; value: string; onChange: (v: string) => void; fresh?: boolean; autoFocus?: boolean }) => (
  <Part label={p.label ?? tr('Tu contraseña', 'Your password')}>
    <Field autoFocus={p.autoFocus} type="password" aria-label={p.label ?? tr('Tu contraseña', 'Your password')} autoComplete={p.fresh ? 'new-password' : 'current-password'} value={p.value} onChange={(e) => p.onChange(e.target.value)} className={LINE} />
  </Part>
)
const Code = (p: { value: string; onChange: (v: string) => void; hint?: string; autoFocus?: boolean }) => (
  <Part label={tr('Código de tu app', 'Code from your app')} hint={p.hint}>
    <Field autoFocus={p.autoFocus} autoComplete="one-time-code" aria-label={tr('Código de tu app', 'Code from your app')} value={p.value} onChange={(e) => p.onChange(e.target.value)} className={LINE} />
  </Part>
)

function PasswordSheet({ onClose }: { onClose: () => void }) {
  const [password, setPassword] = useState('')
  const [fresh, setFresh] = useState('')
  const save = async (e: FormEvent) => {
    e.preventDefault()
    if (await act('set-password', { password, new: fresh }, tr('Contraseña cambiada', 'Password changed'))) onClose()
  }
  return (
    <Sheet title={heading(tr('Cambiar la contraseña', 'Change password'))} onClose={onClose}>
      <form onSubmit={(e) => void save(e)} className="space-y-6">
        <Password autoFocus label={tr('La de ahora', 'Current one')} value={password} onChange={setPassword} />
        <Password fresh label={tr('La nueva, 10 o más', 'New one, 10 or more')} value={fresh} onChange={setFresh} />
        <div className="-ml-2.5">
          <TextButton submit tone="accent" disabled={!password || fresh.length < 10}>{tr('Cambiar', 'Change')}</TextButton>
        </div>
      </form>
    </Sheet>
  )
}

function SureSheet(p: { title: string; button: string; mfa: boolean; onClose: () => void; save: (data: object) => Promise<boolean> }) {
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const save = async (e: FormEvent) => {
    e.preventDefault()
    if (await p.save({ password, code })) p.onClose()
  }
  return (
    <Sheet title={heading(p.title)} onClose={p.onClose}>
      <form onSubmit={(e) => void save(e)} className="space-y-6">
        <Password autoFocus value={password} onChange={setPassword} />
        {p.mfa && <Code value={code} onChange={setCode} hint={tr('o uno de respaldo', 'or a backup one')} />}
        <div className="-ml-2.5">
          <TextButton submit tone="bad" disabled={!password || (p.mfa && !code)}>{p.button}</TextButton>
        </div>
      </form>
    </Sheet>
  )
}

function MfaSheet({ onClose }: { onClose: () => void }) {
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [app, setApp] = useState<{ secret: string; qr: string; size: number } | null>(null)
  const [backup, setBackup] = useState<string[] | null>(null)
  const next = async (e: FormEvent) => {
    e.preventDefault()
    try {
      if (!app) setApp(await api('mfa-start', { password }))
      else setBackup((await api<{ backup: string[] }>('mfa-on', { code })).backup)
    } catch (err) {
      toast((err as Error).message, true)
    }
  }
  return (
    <Sheet title={heading(backup ? tr('Guarda tus códigos', 'Save your codes') : tr('Verificación en dos pasos', 'Two-step verification'))} onClose={onClose}>
      {backup ? (
        <>
          <p className="text-[14px] leading-6 text-ink-2">{tr('Ya está activa. Si pierdes el teléfono, entras con uno de estos: cada uno sirve una vez, y no se vuelven a mostrar.', 'It is on. If you lose your phone, sign in with one of these: each works once, and they will not be shown again.')}</p>
          <Snippet label={tr('Códigos de respaldo', 'Backup codes')} lang="toml" text={backup.join('\n')} />
        </>
      ) : (
        <form onSubmit={(e) => void next(e)} className="space-y-6">
          {!app ? (
            <Password autoFocus value={password} onChange={setPassword} />
          ) : (
            <>
              <p className="text-[14px] leading-6 text-ink-2">{tr('Escanéalo con tu app y escribe el código que te da.', 'Scan it with your app and enter the code it gives you.')}</p>
              <svg viewBox={`-3 -3 ${app.size + 6} ${app.size + 6}`} role="img" aria-label={tr('Código QR', 'QR code')} shapeRendering="crispEdges" className="mx-auto h-52 w-52 rounded-[14px] bg-white">
                <path d={app.qr} fill="#000" />
              </svg>
              <p className="text-center text-[12.5px] leading-5 text-ink-3">
                {tr('¿No puedes escanear? Escribe esto:', 'Cannot scan it? Type this:')}
                <span className="block select-all break-all font-mono text-ink-2">{app.secret}</span>
              </p>
              <Code autoFocus value={code} onChange={setCode} />
            </>
          )}
          <div className="-ml-2.5">
            <TextButton submit tone="accent" disabled={app ? code.trim().length < 6 : !password}>{app ? tr('Activar', 'Turn on') : tr('Seguir', 'Continue')}</TextButton>
          </div>
        </form>
      )}
    </Sheet>
  )
}
