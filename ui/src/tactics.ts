import type { Cve } from './cves'
import { tr } from './lang'

/**
 * Lo que no tiene CVE porque no es la falla de un programa: archivos publicados por descuido, claves que se adivinan,
 * puertas que dejó otro atacante. Cada uno lleva a la ficha pública de esa debilidad (CWE) o de esa técnica (MITRE ATT&CK).
 */
const cwe = (n: number) => ({ id: `CWE-${n}`, url: `https://cwe.mitre.org/data/definitions/${n}.html` })
const attack = (t: string) => ({ id: t, url: `https://attack.mitre.org/techniques/${t.replace('.', '/')}/` })

const WORDPRESS = tr('Búsqueda de WordPress', 'WordPress search')
const WORDPRESS_WHY = tr('Averiguan si el sitio usa WordPress y qué versiones tiene, para después atacar la que sea vulnerable.', 'They find out whether the site uses WordPress and which versions it has, to then attack the vulnerable one.')

/** Por lo que pidió: se mira solo la ruta, sin lo que va después de `?`. Gana el primero. */
const BY_PATH: [name: string, sign: RegExp, ref: { id: string; url: string }, about: string][] = [
  [tr('Robo del código', 'Code theft'), /\/\.(?:git|svn|hg|bzr)(?:\/|$)|\/\.git(?:ignore|modules|attributes)$/i, cwe(527), tr('Si la carpeta de Git quedó publicada, se baja todo el código con su historial, hasta las claves que ya se habían borrado.', 'If the Git folder was published, all the code can be downloaded with its history, even keys that had been deleted.')],
  [tr('Robo de copias', 'Backup theft'), /\.(?:bak|old|orig|save|swp|sql|dump|sqlite3?|mdb)(?:\.\w{2,4})?$|~$|\/(?:backups?|dump|db|database|www|web|site|html|public_html|magento|wordpress)[\w.-]{0,30}\.(?:zip|rar|7z|tar|t?gz|bz2)$/i, cwe(530), tr('Una copia olvidada en la carpeta pública se baja como cualquier archivo, con la base de datos o las claves adentro.', 'A backup left in the public folder downloads like any file, with the database or the keys inside.')],
  [tr('Robo de claves', 'Key theft'), /\/\.(?:env|aws|ssh|npmrc|pypirc|netrc|docker|kube|azure|config|vscode|idea|cursor|claude|codex|github|gitlab|circleci|travis|dev\.vars|composer-auth|bash|zsh|profile|htpasswd|htaccess|credentials|secrets|s3cfg|boto|ftpconfig|terraform)|\.(?:env|tfstate|tfvars|pem|key|p12|pfx|ppk|jks)$|\/wp-config\b|\/(?:[\w.-]{0,40}[-_.])?(?:credentials?|secrets?|service[-_]?account|adminsdk|(?:gcp|google)[-_](?:key|sa))[\w.-]{0,40}(?:\.\w{2,5})?$|\/(?:docker-compose|appsettings|config|settings|local|parameters|database|application|composer|package|vercel|netlify|serverless|firebase|wrangler|fly|render|app|sftp|mcp|auth)[\w-]{0,20}(?:\.[\w-]{1,20})?\.(?:json|ya?ml|toml|ini|conf|xml|properties)$|\/config(?:uration)?\.(?:php|js|py|rb|inc)$|\/id_(?:rsa|dsa|ed25519|ecdsa)/i, cwe(538), tr('Piden archivos de configuración que a veces quedan publicados con la app: traen claves de la base, de la nube o de otros servicios.', 'They ask for configuration files that are sometimes published with the app: they hold keys for the database, the cloud or other services.')],
  [tr('WordPress sin instalar', 'Unfinished WordPress'), /\/wp-admin\/(?:install|setup-config)\.php$/i, cwe(306), tr('Si un WordPress quedó a medio instalar, quien abra esta página termina la instalación y queda de administrador.', 'If a WordPress was left half installed, whoever opens this page finishes the installation and becomes administrator.')],
  [tr('Entrada de WordPress', 'WordPress login'), /\/wp-login\.php$|\/xmlrpc\.php$|\/wp-admin\/?$|\/wp-json\/wp\/v2\/users/i, cwe(307), tr('Buscan por dónde entrar a un WordPress para después probar miles de claves.', 'They look for the way into a WordPress, to then try thousands of passwords.')],
  [tr('Panel de la base', 'Database panel'), /\/(?:php-?my-?admin|pma|myadmin|mysql(?:-?admin)?|adminer|pgadmin|phppgadmin|dbadmin)\b/i, cwe(307), tr('Buscan el panel que administra la base de datos. Con una clave débil, se llevan todo.', 'They look for the panel that manages the database. With a weak password, they take everything.')],
  [tr('Datos internos', 'Internal details'), /\/(?:php_?info|info|i|pi|test|server-?info|server-?status)\.?(?:php)?$|\/actuator(?:\/|$)|\/(?:_profiler|telescope|horizon|_debugbar|debug|metrics|trace\.axd|elmah\.axd|heapdump|_ignition)\b|\.log$|\/\.DS_Store$|\/(?:\.vite\/|asset-)?manifest\.json$|\.map$/i, cwe(497), tr('Páginas y archivos de diagnóstico que muestran cómo es la app por dentro: rutas, versiones y a veces claves.', 'Diagnostic pages and files that show what the app is like inside: paths, versions and sometimes keys.')],
  [WORDPRESS, /\/wlwmanifest\.xml$|\/wp-(?:json|content\/(?:plugins|themes)\/[\w-]+\/(?:readme|changelog|style|license))|\/wp-(?:cron|mail|trackback|links-opml|comments-post|signup|activate|blog-header|load|settings)\.php$|\/wp-includes\/[^\s]{0,200}\.(?:js|css)$|\/wp-(?:content|includes)\/?$/i, attack('T1595.002'), WORDPRESS_WHY],
  [tr('Puerta trasera', 'Back door'), /\.(?:php\d?|phtml|phar|aspx?|ashx|jspx?|cgi|cfm)$/i, attack('T1505.003'), tr('Prueban nombres de programas que otros atacantes dejan en servidores ya tomados. Si uno contesta, entran sin esfuerzo.', 'They try the names of programs that other attackers leave on servers already taken. If one answers, they get in with no effort.')],
  [WORDPRESS, /\/wp-(?:content|includes|admin)\/(?![^\n]*\.(?:jpe?g|png|gif|webp|svg|pdf|mp4|ico|woff2?)$)/i, attack('T1595.002'), WORDPRESS_WHY],
]
/** Las normales de PHP no son la puerta de nadie. */
const PLAIN = /^\/+(?:index|login|home|default|contact|search|register|signup)\.(?:php|aspx?|jsp)$/i

/** Reglas que dicen por sí solas qué era. */
const RULES: [ref: { id: string; url: string }, rules: string][] = [
  [cwe(22), 'dot-dot-slash sensitive-file null-byte'],
  [cwe(918), 'file-scheme internal-address redis-protocol'],
  [cwe(611), 'xml-entity'],
  [cwe(1321), 'proto-pollution'],
  [cwe(943), 'nosql-operator mongo-update mongo-pipeline mongo-code mongo-command elastic-script'],
  [cwe(306), 'elastic-api redis-command'],
  [cwe(90), 'ldap-xpath'],
  [cwe(113), 'header-injection'],
  [cwe(347), 'jwt-none jwt-key-id jwt-remote-key'],
  [cwe(89), 'union-select quote-tautology numeric-tautology quote-comment stacked-query time-based schema-probe sql-function subselect sql-procedure having-probe sql-blind sql-admin sql-condition encoded-sql'],
  [cwe(502), 'serialized object-gadget'],
  [cwe(94), 'expression php-gadget node-code php-code server-include'],
  [cwe(1336), 'template-code template-probe template-object template-engine'],
  [cwe(78), 'reverse-shell shell-download shell-exec shell-probe shell-chain shell-word'],
  [cwe(79), 'script-tag js-url event-handler js-disguised js-obfuscated js-breakout html-remote data-page file-svg'],
  [cwe(434), 'file-program file-webshell file-disguise file-macro file-script file-zip'],
  [attack('T1595.002'), 'appliance tool-user-agent framework-debug vite-dev ai-tools'],
  [attack('T1595.003'), 'dotfile leaked-file cms admin-panel script-extension strict-hidden strict-files strict-scripts strict-panels strict-deploy'],
]
const BY_RULE = new Map(RULES.flatMap(([ref, rules]) => rules.split(' ').map((rule) => [rule, ref] as const)))
/** Las que solo dicen que buscaba algo: la ruta dice qué. */
const LOOKING = /^T1595/

/** `/%252eenv` es `/.env`: lo disfrazan para que no se reconozca. */
function plainOf(path: string) {
  for (let i = 0; i < 2 && path.includes('%'); i++)
    try {
      path = decodeURIComponent(path)
    } catch {
      break
    }
  return path
}

/** Una debilidad se muestra igual que un CVE, sin calificación. */
export type Tactic = Cve & { url: string; /** La regla ya la nombra */ plain?: boolean }

export function tacticOf(url: string, rule: string, attacked: boolean): Tactic | null {
  const ref = BY_RULE.get(rule)
  if (!ref || LOOKING.test(ref.id)) {
    const path = plainOf(url.split(/[?#]/, 1)[0]!)
    const found = BY_PATH.find(([, sign]) => sign.test(path))
    // los mapas, los registros y los PHP sueltos también los pide gente normal: cuentan si una regla los vio
    if (found && !PLAIN.test(path) && (attacked || SURE.test(path))) return { ...found[2], name: found[0], about: found[3], score: null, used: false }
  }
  return ref ? { ...ref, name: '', about: '', score: null, used: false, plain: true } : null
}
/** Nadie los pide por accidente, ni siquiera desde una IP bloqueada por otra cosa. */
const SURE = /\/\.(?:git|svn|hg|env|aws|ssh)|\/wp-(?:login|admin|config|content|includes)|\/xmlrpc\.php$|\/php-?my-?admin/i
