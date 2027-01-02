import { book, type Cve } from './catalog'

/**
 * Lo que no tiene CVE porque no es la falla de un programa: archivos publicados por descuido, claves que se adivinan,
 * puertas que dejó otro atacante. Lo dice la regla que lo vio o, si solo buscaba algo, la ruta que pidió.
 */
/** Las normales de PHP no son la puerta de nadie. */
const PLAIN = /^\/+(?:index|login|home|default|contact|search|register|signup)\.(?:php|aspx?|jsp)$/i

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
export type Tactic = Cve & { /** La regla ya la nombra */ plain?: boolean }

export function tacticOf(url: string, rule: string, attacked: boolean): Tactic | null {
  const known = book.rule.get(rule)
  const ref = known?.id.startsWith('CVE-') ? undefined : known
  if (!ref || LOOKING.test(ref.id)) {
    const path = plainOf(url.split(/[?#]/, 1)[0]!)
    const found = book.path.find(({ sign }) => sign.test(path))
    // los mapas, los registros y los PHP sueltos también los pide gente normal: cuentan si una regla los vio
    if (found && !PLAIN.test(path) && (attacked || SURE.test(path))) return { id: found.flaw.id, name: found.name, about: found.about, score: null, used: false }
  }
  return ref ? { id: ref.id, name: '', about: '', score: null, used: false, plain: true } : null
}
/** Nadie los pide por accidente, ni siquiera desde una IP bloqueada por otra cosa. */
const SURE = /\/\.(?:git|svn|hg|env|aws|ssh)|\/wp-(?:login|admin|config|content|includes)|\/xmlrpc\.php$|\/php-?my-?admin/i
