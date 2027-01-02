import { useEffect, useState, useSyncExternalStore } from 'react'
import { api, lookingAt } from './api'
import { remember, remembered } from './cache'
import { book, setCatalog, type Catalog } from './catalog'

/** De dónde llega el catálogo, y qué ficha está abierta. */
let asked: Promise<void> | null = null
/** Lo último que se vio sirve ya; lo nuevo llega por detrás. */
async function load() {
  const kept = `${lookingAt()}catalog`
  const fresh = api<Catalog>('catalog').then((c) => (setCatalog(c), remember(kept, c)))
  const old = await remembered<Catalog>(kept)
  if (old && !book.version) {
    setCatalog(old)
    fresh.catch(() => {})
  } else await fresh
}

/** ¿Ya se pueden reconocer los ataques? Si no llega, la página sale igual, sin fichas. */
export function useCatalog() {
  const [ready, setReady] = useState(!!book.version)
  useEffect(() => {
    if (ready) return
    asked ??= load().catch(() => void (asked = null))
    void asked.then(() => setReady(true))
  }, [ready])
  return ready
}

// la ficha abierta: se abre desde cualquier parte, encima de lo que haya
let open: string[] = []
const watching = new Set<() => void>()
const change = (to: string[]) => {
  open = to
  for (const tell of watching) tell()
}
/** Abre una ficha; si ya había una, se puede volver a ella. */
export const openFlaw = (id: string) => open.at(-1) !== id && change([...open, id])
export const backFlaw = () => change(open.slice(0, -1))
export const closeFlaw = () => change([])
export const useFlaws = () => useSyncExternalStore((tell) => (watching.add(tell), () => void watching.delete(tell)), () => open)
