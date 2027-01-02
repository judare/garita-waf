// Lo que el servidor le dice al panel debe tener su traducción en `ui/src/server.ts`.
// Uso: node test/lang.mjs
import { readFileSync } from 'node:fs'

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8')
/** El código sin sus pruebas. */
const rust = (name) => read(`src/${name}.rs`).split('#[cfg(test)]')[0]
const TEXT = String.raw`"((?:[^"\\]|\\.)*)"`
const all = (text, shape) => [...text.matchAll(new RegExp(shape.replaceAll('TEXT', TEXT), 'g'))].flatMap((m) => m.slice(1))

const said = [
  ...all(rust('admin'), String.raw`StatusCode::(?:BAD_REQUEST|UNAUTHORIZED|CONFLICT|NOT_FOUND|TOO_MANY_REQUESTS),\s*TEXT`),
  ...all(rust('admin'), String.raw`row\([^;]*?json!\([^)]*\),\s*TEXT`),
  ...all(rust('admin'), String.raw`\["detail"\] = json!\(\s*TEXT\s*\)`),
  ...all(rust('rules'), String.raw`(?:rule|lean)\(\s*"[^"]+",\s*\w+,\s*\w+,\s*TEXT`),
  ...all(rust('rules'), String.raw`\bfile\(\s*"[^"]+",\s*TEXT`),
  ...all(rust('rules'), String.raw`(?:about|detail): TEXT`),
  ...all(rust('rules'), String.raw`\("errors-\d+", \d+, TEXT\)`),
  ...all(rust('neural'), String.raw`(?:count|share)\(TEXT\)`),
  ...all(rust('admin'), String.raw`row\(rules::BEHAVIOR, rules::BEHAVIOR, TEXT\)`),
  ...all(rust('bots'), String.raw`bot\(\s*"[^"]+",\s*TEXT,\s*TEXT`),
  ...all(rust('identity'), String.raw`(?:String::from\(|Err\()TEXT`),
  ...['server', 'team', 'users', 'places'].flatMap((f) => all(rust(`cloud/${f}`), String.raw`StatusCode::[A-Z_]+,\s*TEXT`)),
  ...all(rust('cloud/chat'), String.raw`(?:Err\(|ok_or\(|Kind::\w+ => |WRONG: &str = )TEXT`),
  ...all(rust('scripts'), String.raw`(?:plain\(|unwrap_or_else\(\|\| )TEXT`),
]
// iguales en los dos idiomas
const SAME = new Set([
  'WordPress, Joomla, Drupal, Magento', 'UNION SELECT', "' OR '1'='1", 'OR 1=1', 'SLEEP, BENCHMARK, WAITFOR', 'EXTRACTVALUE, LOAD_FILE, INTO OUTFILE',
  'Log4Shell: ${jndi:…}', 'Shellshock: () { :; };', 'php://, gopher://, file:///etc', '<script>, <iframe>', 'javascript:', 'onerror=, onload=',
  'sqlmap, nuclei, ffuf, nikto, Artex…', 'Puppeteer, Playwright, Selenium, PhantomJS', 'HAVING 1=1', 'Text4Shell: ${script:…}, ${dns:…}', 'Error', 'Not found\\n', 'text/plain', 'application/xml; charset=utf-8', 'text/html; charset=utf-8', 'image/svg+xml',
])
const known = read('ui/src/server.ts')
const missing = [...new Set(said)].filter((text) => !SAME.has(text) && !known.includes(`${text}': '`) && !known.includes(`${text}": "`) && !known.includes(`  ${text}: '`))
for (const text of missing) console.log(`sin traducir: ${text}`)
console.log(`${said.length} textos del servidor, ${missing.length} sin traducir`)
process.exit(missing.length || said.length < 80 ? 1 : 0)
