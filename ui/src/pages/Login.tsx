import { useEffect, useState, type FormEvent, type InputHTMLAttributes } from 'react'
import { api, enter, type Entry, type Invited } from '../api'
import { Logo, ThemeButton } from '../kit'
import { tr } from '../lang'
import { InviteText } from './InvitePage'

const Input = (p: InputHTMLAttributes<HTMLInputElement>) => (
  <input
    autoCapitalize="none"
    spellCheck={false}
    {...p}
    aria-label={p.placeholder}
    className="block h-[52px] w-full bg-transparent px-4 text-[17px] outline-none placeholder:text-ink-4 focus-visible:bg-fill/[.04]"
  />
)

/** Entrar, crear la cuenta, confirmar el correo, pedir otra clave y ponerla. `second` = el código de la app. */
type Step = 'login' | 'signup' | 'verify' | 'forgot' | 'reset' | 'second'

const TEXT: Record<Step, [about: string, button: string]> = {
  login: [tr('Mira quién entra', 'See who gets in'), tr('Entrar', 'Sign in')],
  signup: [tr('Crea tu cuenta', 'Create your account'), tr('Crear cuenta', 'Create account')],
  verify: [tr('Escribe el código que te llegó al correo', 'Enter the code we emailed you'), tr('Confirmar', 'Confirm')],
  forgot: [tr('Te mandamos un código para cambiarla', 'We will email you a code to change it'), tr('Mandar código', 'Send code')],
  reset: [tr('Si ese correo tiene cuenta, le llegó un código', 'If that email has an account, it got a code'), tr('Cambiar contraseña', 'Change password')],
  second: [tr('Escribe el código de tu app, o uno de respaldo', 'Enter the code from your app, or a backup one'), tr('Entrar', 'Sign in')],
}

export function Login({ invite, onEnter }: { /** Llegó por una invitación: es para ese correo */ invite?: Invited & { token: string }; onEnter: () => void }) {
  const [step, setStep] = useState<Step>((invite ? !invite.known : new URLSearchParams(location.search).has('crear')) ? 'signup' : 'login')
  /** De dónde se llegó a pedir el código de la app */
  const [from, setFrom] = useState<'login' | 'reset'>('login')
  const [entry, setEntry] = useState<Required<Entry>>({ email: invite?.email ?? '', password: '', code: '', second: '', invite: invite?.token ?? '' })
  const [error, setError] = useState<string | null>(null)
  const [wrong, setWrong] = useState(0)
  const [busy, setBusy] = useState(false)
  const [signup, setSignup] = useState(false)
  useEffect(() => {
    api<{ signup: boolean }>('start').then((r) => setSignup(r.signup), () => {})
  }, [])

  const go = (next: Step) => {
    setStep(next)
    setError(null)
    setWrong(0)
    setEntry((e) => ({ ...e, code: '', second: '', password: next === 'reset' || next === 'forgot' ? '' : e.password }))
  }
  const set = (key: keyof Entry) => (e: { target: { value: string } }) => setEntry((old) => ({ ...old, [key]: e.target.value }))
  const needs: Record<Step, (keyof Entry)[]> = {
    login: ['email', 'password'],
    signup: ['email', 'password'],
    verify: ['code'],
    forgot: ['email'],
    reset: ['code', 'password'],
    second: ['second'],
  }
  const ready = needs[step].every((k) => entry[k].trim()) && !busy

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (!ready) return
    setBusy(true)
    setError(null)
    const action = step === 'second' ? from : step
    try {
      const { token, mfa } = await enter(action, entry)
      if (token) return onEnter()
      if (mfa) {
        setFrom(action === 'reset' ? 'reset' : 'login')
        // la clave y el código del correo siguen puestos: se mandan otra vez con este
        setStep('second')
        setWrong(0)
      } else go(step === 'forgot' ? 'reset' : 'verify')
    } catch (err) {
      const said = (err as Error).message
      // la cuenta existe y la clave es esa: solo falta el código
      if (step === 'login' && said === tr('Falta confirmar tu correo', 'Your email is not confirmed yet')) {
        await enter('signup', entry).then(() => go('verify'), (e: Error) => setError(e.message))
      } else {
        setError(said)
        setWrong((n) => n + 1)
        if (step === 'login') setEntry((old) => ({ ...old, password: '' }))
        if (step === 'second') setEntry((old) => ({ ...old, second: '' }))
      }
    } finally {
      setBusy(false)
    }
  }

  const code = { inputMode: 'numeric', autoComplete: 'one-time-code' } as const
  const link = 'rounded-md px-2 py-1 text-[13.5px] text-ink-3 transition-colors hover:text-ink'
  const [about, button] = TEXT[step]
  const first = invite && (step === 'login' || step === 'signup')
  return (
    <main className="grid min-h-dvh place-items-center px-6 pb-[10vh]">
      <div className="absolute right-5 top-[18px]">
        <ThemeButton />
      </div>
      <form onSubmit={submit} className="w-full max-w-[340px] animate-page text-center">
        <Logo className="mx-auto h-14 w-14" />
        {first ? (
          <>
            <InviteText invite={invite} />
            <p className="pt-3 text-[13.5px] text-ink-2">{step === 'signup' ? tr('Ponle una contraseña a tu cuenta', 'Choose a password for your account') : tr('Entra con tu cuenta', 'Sign in to your account')}</p>
          </>
        ) : (
          <>
            <h1 className="mt-5 text-[32px] font-bold leading-10 tracking-[-0.035em]">Garita</h1>
            <p className="text-[14px] text-ink-3">{about}</p>
          </>
        )}
        {(step === 'verify' || step === 'reset') && <p className="truncate pt-0.5 text-[14px] font-medium">{entry.email}</p>}
        <div key={`${step}${wrong}`} className={`mt-7 divide-y divide-fill/[.09] overflow-hidden rounded-[16px] bg-card text-left ${wrong ? 'animate-shake' : ''}`}>
          {(step === 'login' || step === 'signup' || step === 'forgot') && (
            <Input autoFocus={!wrong && !invite} readOnly={!!invite} name="email" type="email" autoComplete="username" placeholder={tr('Correo', 'Email')} value={entry.email} onChange={set('email')} />
          )}
          {(step === 'verify' || step === 'reset') && <Input autoFocus {...code} name="code" placeholder={tr('Código de 6 números', '6-digit code')} value={entry.code} onChange={set('code')} />}
          {step === 'second' && <Input autoFocus name="second" autoComplete="one-time-code" placeholder={tr('Código', 'Code')} value={entry.second} onChange={set('second')} />}
          {(step === 'login' || step === 'signup' || step === 'reset') && (
            <Input
              autoFocus={wrong > 0 || !!first}
              name="password"
              type="password"
              minLength={step === 'login' ? undefined : 10}
              autoComplete={step === 'login' ? 'current-password' : 'new-password'}
              placeholder={step === 'login' ? tr('Contraseña', 'Password') : tr('Contraseña nueva, 10 o más', 'New password, 10 or more')}
              aria-invalid={error !== null}
              value={entry.password}
              onChange={set('password')}
            />
          )}
        </div>
        <p role="alert" className="flex min-h-11 items-center justify-center text-[13px] text-bad">
          {error}
        </p>
        <button disabled={!ready} className="h-[52px] w-full rounded-[16px] bg-ink text-[16px] font-semibold text-page transition active:scale-[.985] disabled:bg-fill/[.14] disabled:text-fill/40">
          {busy ? tr('Un momento…', 'One moment…') : first ? tr(step === 'signup' ? 'Crear cuenta y aceptar' : 'Entrar y aceptar', step === 'signup' ? 'Create account and accept' : 'Sign in and accept') : button}
        </button>
        <div className="mt-4 flex justify-center gap-2">
          {first && step === 'signup' ? null : step === 'login' ? (
            <>
              {signup && !invite && (
                <button type="button" className={link} onClick={() => go('signup')}>
                  {tr('Crear cuenta', 'Create account')}
                </button>
              )}
              <button type="button" className={link} onClick={() => go('forgot')}>
                {tr('Olvidé la contraseña', 'Forgot password')}
              </button>
            </>
          ) : (
            <button type="button" className={link} onClick={() => go('login')}>
              {tr('Volver a entrar', 'Back to sign in')}
            </button>
          )}
        </div>
      </form>
    </main>
  )
}
