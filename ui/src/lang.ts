/** El idioma: el que se escogió en Cuenta o el del navegador; si no es español, inglés (`public/theme.js` lo decide). */
export type Lang = 'es' | 'en'
export const LANG: Lang = document.documentElement.lang === 'es' ? 'es' : 'en'
export const LOCALE = LANG === 'es' ? 'es-CO' : 'en-US'

/** Un texto en los dos idiomas, juntos para que ninguno se quede atrás. */
export const tr = (es: string, en: string) => (LANG === 'es' ? es : en)

/** Se recarga: muchos textos se arman una sola vez, al abrir. */
export function setLang(lang: Lang) {
  localStorage.setItem('waf.lang', lang)
  location.reload()
}
