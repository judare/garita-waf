import { useCallback, useEffect, useRef, useSyncExternalStore } from 'react'
import { api, lookingAt, type AccountDetail, type Block, type By, type Trusted } from './api'

/** Lo que ya se decidió de cada IP, cuenta y proveedor. Se pregunta una sola vez, aunque en la página salgan cien. */
type Kept = { value: unknown; at: number; turn: number }
const FRESH = 15_000
const MOST = 300
const kept = new Map<string, Kept>()
const listeners = new Set<() => void>()
const watch = (changed: () => void) => (listeners.add(changed), () => void listeners.delete(changed))
const tell = () => listeners.forEach((f) => f())
/** Sube con cada decisión: lo de antes se vuelve a preguntar */
let turn = 0

const DECISIONS = /block|trust|network|group/
/** Alguien bloqueó, dejó entrar o confió (`act` en `kit.tsx`). */
export function decided(action: string) {
  if (!DECISIONS.test(action)) return
  turn++
  tell()
}

function ask(key: string, action: string, data: object) {
  const old = kept.get(key)
  if (old && old.turn === turn && Date.now() - old.at < FRESH) return
  if (!old && kept.size >= MOST) kept.delete(kept.keys().next().value!)
  const mine: Kept = { value: old?.value ?? null, at: Date.now(), turn }
  kept.set(key, mine)
  api(action, data).then(
    (value) => {
      // si mientras tanto se decidió otra cosa, ya viene otra respuesta
      if (kept.get(key) !== mine) return
      kept.set(key, { ...mine, value })
      tell()
    },
    () => {},
  )
}

const useTurn = () => useSyncExternalStore(watch, () => turn)

/** `data` en `null`: no se pregunta. */
export function useShared<T>(action: string, data: object | null): T | null {
  const key = data && `${lookingAt()}/${action}${JSON.stringify(data)}`
  const now = useTurn()
  useEffect(() => {
    if (key) ask(key, action, JSON.parse(key.slice(key.indexOf('{'))) as object)
  }, [key, action, now])
  return useSyncExternalStore(watch, useCallback(() => (key ? ((kept.get(key)?.value as T | undefined) ?? null) : null), [key]))
}

/** Para una lista que dice quién está bloqueado: se recarga cuando algo se decide en otra parte. */
export function useDecided(reload: () => unknown) {
  const now = useTurn()
  const [seen, latest] = [useRef(now), useRef(reload)]
  latest.current = reload
  useEffect(() => {
    if (seen.current === now) return
    seen.current = now
    void latest.current()
  }, [now, seen])
}

/** Se busca en cada fila: se arma una vez por respuesta. */
const sets = new WeakMap<object, Set<string>>()
const setOf = (value: object, make: () => string[]) => {
  let set = sets.get(value)
  if (!set) sets.set(value, (set = new Set(make())))
  return set
}

export function useIpState(app: string, ip: string) {
  const on = !!app && !!ip
  const held = useShared<{ blocks: Block[] }>('blocks', on ? { app } : null)
  const known = useShared<Trusted>('trusted', on ? { app } : null)
  const trusted = !!known && setOf(known.trusted, () => known.trusted.map((t) => t.ip)).has(ip)
  return {
    ready: !!held && !!known,
    // la confianza en este proyecto le gana a un bloqueo de todos
    blocked: !trusted && !!held && setOf(held, () => held.blocks.filter((b) => b.all || b.app === app).map((b) => b.ip)).has(ip),
    trusted,
  }
}

/** `known`: si la lista ya dice que está bloqueada, no se pregunta por cada una. */
export function useAccountState(app: string, a: { by: By; id: string }, known?: boolean) {
  const trusts = useShared<Trusted>('trusted', app ? { app } : null)
  const detail = useShared<AccountDetail>('account', app && known === undefined ? { app, by: a.by, id: a.id } : null)
  return {
    ready: !!trusts && (known !== undefined || !!detail),
    blocked: known ?? !!detail?.blocks.some((b) => b.by === a.by),
    trusted: !!trusts && setOf(trusts.accounts, () => trusts.accounts.map((t) => `${t.by} ${t.id}`)).has(`${a.by} ${a.id}`),
  }
}
