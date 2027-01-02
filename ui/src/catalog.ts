import { tr } from './lang'

/**
 * Las fallas (CVE), debilidades (CWE) y técnicas (T) que Garita reconoce, y con qué huella. Viven en la base del cloud
 * (`src/cloud/catalog.rs`): aquí solo se leen. Para agregar una: `docs/fichas.md`.
 */
type Text = { es: string; en: string }
type Sign = { key: string; look: 'request' | 'path' | 'rule'; flaw: string; pattern: string; flags: string; name: Text; about: Text }
export type Catalog = { version: string; flaws: { id: string; name: string; about: Text; score: number | null; used: boolean }[]; signs: Sign[] }

/** Una falla, como se muestra junto a un ataque. */
export type Cve = {
  id: string
  name: string
  /** Qué falla es, en una o dos frases */
  about: string
  /** CVSS, de 0 a 10 (NVD) */
  score: number | null
  /** La CISA confirmó que la usan en ataques reales */
  used: boolean
}
type Found = { sign: RegExp; flaw: Cve; name: string; about: string }

export const book = {
  version: '',
  /** En todo lo que mandó; gana la primera */
  request: [] as Found[],
  /** Solo en la ruta */
  path: [] as Found[],
  /** La regla que la vio lo dice todo */
  rule: new Map<string, Cve>(),
}

export function setCatalog(c: Catalog) {
  const said = (t: Text) => tr(t.es, t.en)
  const flaws = new Map(c.flaws.map((f) => [f.id, { ...f, about: said(f.about) }]))
  Object.assign(book, { version: c.version, request: [], path: [], rule: new Map() })
  for (const s of c.signs) {
    const flaw = flaws.get(s.flaw)
    if (!flaw) continue
    if (s.look === 'rule') {
      for (const rule of s.pattern.split(' ')) book.rule.set(rule, flaw)
      continue
    }
    try {
      book[s.look].push({ sign: new RegExp(s.pattern, s.flags), flaw, name: said(s.name), about: said(s.about) })
    } catch {
      // este navegador no entiende esa expresión: las demás siguen
    }
  }
}

/** Los cortes de CVSS 3. */
export const gravity = (score: number) =>
  score >= 9 ? { said: tr('Crítica', 'Critical'), tone: 'text-bad', dot: 'bg-bad' } : score >= 7 ? { said: tr('Alta', 'High'), tone: 'text-bad', dot: 'bg-bad' } : score >= 4 ? { said: tr('Media', 'Medium'), tone: 'text-warn', dot: 'bg-warn' } : { said: tr('Baja', 'Low'), tone: 'text-ink-2', dot: 'bg-fill/25' }
