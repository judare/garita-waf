/** Lo último que se vio de cada proyecto, en este navegador: al volver se pinta ya, mientras el agente contesta. Se
 * borra al cerrar sesión. Sin IndexedDB (ventana privada, disco lleno) todo sigue, solo que sin copia. */
const STORE = 'vistas'
/** Cuántas se guardan, y cuánto duran. */
const MOST = 300
const DAYS = 7 * 86_400_000

type Kept = { at: number; value: unknown }

const done = <T,>(req: IDBRequest<T>) =>
  new Promise<T>((yes, no) => {
    req.onsuccess = () => yes(req.result)
    req.onerror = () => no(req.error)
  })

let opened: Promise<IDBDatabase> | null = null
const open = () =>
  (opened ??= (() => {
    const req = indexedDB.open('garita', 1)
    req.onupgradeneeded = () => req.result.createObjectStore(STORE).createIndex('at', 'at')
    return done(req)
  })())

async function table(mode: IDBTransactionMode) {
  return (await open()).transaction(STORE, mode).objectStore(STORE)
}

export async function remembered<T>(key: string): Promise<T | null> {
  try {
    const kept = (await done((await table('readonly')).get(key))) as Kept | undefined
    return kept && Date.now() - kept.at < DAYS ? (kept.value as T) : null
  } catch {
    return null
  }
}

export async function remember(key: string, value: unknown) {
  try {
    await done((await table('readwrite')).put({ at: Date.now(), value } satisfies Kept, key))
  } catch {
    // sin copia
  }
}

export async function forget() {
  try {
    await done((await table('readwrite')).clear())
  } catch {
    // no había
  }
}

/** Al abrir: quita lo vencido, y lo más viejo si hay demasiado. */
export async function prune() {
  try {
    const store = await table('readwrite')
    const extra = (await done(store.count())) - MOST
    let left = Math.max(extra, 0)
    const walk = store.index('at').openCursor()
    walk.onsuccess = () => {
      const at = walk.result
      if (!at || (left <= 0 && Date.now() - (at.value as Kept).at < DAYS)) return
      left--
      at.delete()
      at.continue()
    }
  } catch {
    // sin copia
  }
}
