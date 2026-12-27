/** Dónde está el panel, con la barra: `/`, o la carpeta donde lo sirve el cloud. De ahí cuelgan los archivos y la API. */
export const ROOT = import.meta.env.DEV ? '/' : new URL('.', import.meta.url).pathname
const APP = `${ROOT}app`

/** El enlace a una parte del panel: `cuenta/equipo` es `/app/cuenta/equipo`. */
export const to = (path = '') => (path ? `${APP}/${path}` : APP)

/** Los enlaces de antes iban con `#`: los de un correo o un marcador siguen sirviendo. */
if (location.hash.length > 1) history.replaceState(null, '', to(location.hash.slice(1)))

/** Dónde se está: `<servidor>/tienda/stream?cc=CO`. */
export const here = () => location.pathname.slice(APP.length).replace(/^\/+|\/+$/g, '') + location.search

const MOVED = 'garita:moved'
/** Avisa al llegar a otra parte, también con «atrás». Devuelve cómo dejar de avisar. */
export function onMove(run: () => void) {
  const events = [MOVED, 'popstate']
  events.forEach((e) => addEventListener(e, run))
  return () => events.forEach((e) => removeEventListener(e, run))
}

export function go(path = '') {
  if (path !== here()) history.pushState(null, '', to(path))
  dispatchEvent(new Event(MOVED))
}

// un enlace del panel no recarga la página; con ⌘ o en otra pestaña, lo de siempre
document.addEventListener('click', (e) => {
  const a = (e.target as Element).closest?.('a')
  if (!a || e.defaultPrevented || e.button || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || a.target || a.origin !== location.origin) return
  if (a.pathname !== APP && !a.pathname.startsWith(`${APP}/`)) return
  e.preventDefault()
  go(a.pathname.slice(APP.length + 1) + a.search)
})

/** Lo que instala o actualiza el agente. */
export const INSTALLER = 'https://github.com/judare/garita-waf/releases/latest/download/install.sh'
