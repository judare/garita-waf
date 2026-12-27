import { tr } from '../lang'

export type Kind = {
  name: string
  code: string
  /** Lo que Garita dice que es; sin esto, pasa */
  why?: string
  /** La regla que lo detiene */
  rule?: string
  say: string
  /** Cuánto queda por fuera la IP la primera vez; sin esto, solo se rechaza la solicitud */
  out?: string
  /** Una herramienta con su repositorio: las estrellas de GitHub, en miles (diciembre de 2026) */
  stars?: number
}

// lo que Garita respondió a cada una en una prueba local
const SQL = tr('Inyección SQL', 'SQL injection'), SCAN = tr('Escaneo de rutas', 'Path scanning'), TOOL = tr('Herramienta de ataque', 'Attack tool')
export const SHOP = tr('GET /productos?id=12', 'GET /products?id=12'), SHOES = tr('?q=select de zapatos', '?q=select shoes'), PASS = tr('Pasa', 'Gets in')
const WEEK = tr('7 días', '7 days'), MONTH = tr('30 días', '30 days'), EVER = tr('para siempre', 'forever')

export const KINDS: Kind[] = [
  { name: tr('Buscar tu .env', 'Look for your .env'), code: 'GET /.env', why: SCAN, rule: 'dotfile', out: WEEK, say: tr('Nadie normal pide ese archivo.', 'No real visitor asks for that file.') },
  { name: SQL, code: tr('?id=1 UNION SELECT clave', '?id=1 UNION SELECT password'), why: SQL, rule: 'union-select', out: MONTH, say: tr('Quería leer tu base de datos.', 'It wanted to read your database.') },
  { name: 'Log4Shell', code: '?q=${jndi:ldap://…}', why: tr('Ejecución remota', 'Remote execution'), rule: 'jndi', out: EVER, say: tr('Quería correr su código en tu servidor.', 'It wanted to run its code on your server.') },
  { name: 'XSS', code: '?q=<script>alert(1)', why: 'XSS', rule: 'script-tag', say: tr('Código para el navegador de otra persona.', "Code meant for someone else's browser.") },
  { name: tr('Una visita normal', 'A normal visit'), code: SHOP, say: tr('Una persona mirando un producto. Ni se entera.', 'Someone looking at a product. They never notice.') },
]
const tool = (name: string, stars: number, code: string, say: string): Kind => ({ name, stars, code, say, why: TOOL, rule: 'tool-user-agent', out: EVER })
export const TOOLS: Kind[] = [
  tool('ARTEX', 54, 'ARTEX-Assessment/1.0', tr('Una IA que ataca sola. Si esconde su nombre, la delata lo que manda.', 'An AI that attacks on its own. If it hides its name, what it sends gives it away.')),
  tool('sqlmap', 39, 'sqlmap/1.9#stable', tr('Vacía bases de datos. Lo dice en su propio nombre.', 'It empties databases. It says so in its own name.')),
  tool('Nuclei', 34, 'Nuclei - Open-source project', tr('Prueba miles de fallas conocidas, una tras otra.', 'It tries thousands of known flaws, one after another.')),
  tool('masscan', 26, 'masscan/1.3', tr('Recorre internet entero buscando puertas abiertas.', 'It sweeps the whole internet for open doors.')),
  tool('ffuf', 17, 'Fuzz Faster U Fool v2.1.0', tr('Adivina rutas escondidas, miles por minuto.', 'It guesses hidden paths, thousands a minute.')),
  tool('WPScan', 9, 'WPScan v3.8.28', tr('Busca WordPress sin actualizar.', 'It looks for outdated WordPress sites.')),
]
export const GOOD = [SHOP, 'GET /', SHOES, 'POST /login', tr('GET /carrito', 'GET /cart'), tr('GET /precios', 'GET /pricing')]

const HUB = '<svg class="gh" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 0a8 8 0 0 0-2.53 15.59c.4.07.55-.17.55-.38v-1.49c-2.23.48-2.7-.95-2.7-.95-.36-.92-.89-1.17-.89-1.17-.73-.5.05-.49.05-.49.8.06 1.23.83 1.23.83.71 1.22 1.87.87 2.33.66.07-.52.28-.87.5-1.07-1.77-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82a7.6 7.6 0 0 1 4 0c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48v2.2c0 .21.15.46.55.38A8 8 0 0 0 8 0"/></svg>'
const safe = (t: string) => t.replace(/</g, '&lt;')
/** Cómo se nombra: una herramienta, con su ícono y sus estrellas; lo demás, con lo que mandó. */
export const label = (k: Kind) => (k.stars ? `<code class="tool">${HUB}<strong>${k.name}</strong><i>${k.stars}k ★</i></code>` : `<code>${safe(k.code)}</code>`)
export const flag = (cc: string) => `<img class="fl" src="flags/${cc}.svg" alt="">`
