import { explain, type Sent } from './explain'

/** De dónde sale el score de un atacante. */
export type Impact = {
  /** De 0 a 100 */
  score: number
  /** Las fallas con CVE que intentó, de la más grave a la menos */
  cves: { id: string; name: string; score: number | null }[]
  /** Otras formas de atacar, sin CVE */
  others: number
  count: number
}

/** Solo miraba qué hay: nada de esto hace daño por sí solo. */
export const LOOKING = new Set(['probe', 'tool', 'scan', 'bot', 'flood', 'errors', 'reputation', 'tor', 'vpn', 'country', 'network', 'honeypot', 'identity', 'behavior', 'size', 'manual', ''])

/**
 * Qué tan grave fue lo que hizo una visita, de 0 a 100:
 * - lo peor que intentó, hasta 55: la calificación de su CVE más grave; sin CVE, 30 si atacó y 10 si solo buscaba;
 * - cuántas cosas distintas, hasta 25: 6 por cada CVE de más y 3 por cada otra forma;
 * - cuántas solicitudes, hasta 20: 10 son 7 puntos, 100 son 13 y 1.000 son 20.
 */
export function impactOf(requests: Sent[], count = requests.length): Impact {
  const cves = new Map<string, Impact['cves'][number]>()
  const others = new Map<string, boolean>()
  for (const r of requests) {
    const e = explain(r)
    if (!e) continue
    if (e.cve) cves.set(e.cve.id, e.cve)
    else if (e.tactic || !LOOKING.has(r.kind)) others.set(e.tactic?.id ?? r.kind, others.get(e.tactic?.id ?? r.kind) || !LOOKING.has(r.kind))
  }
  const list = [...cves.values()].map(({ id, name, score }) => ({ id, name, score })).sort((a, b) => (b.score ?? 0) - (a.score ?? 0))
  // un CVE que todavía no tiene calificación cuenta como uno medio
  const worst = Math.max(...list.map((c) => (c.score ?? 5) * 5.5), [...others.values()].some(Boolean) ? 30 : others.size ? 10 : 0)
  const first = list.length ? 1 : 0
  const range = Math.min(25, (list.length - first) * 6 + (others.size - (first || !others.size ? 0 : 1)) * 3)
  const many = Math.min(20, (20 * Math.log10(Math.max(1, count))) / 3)
  return { score: Math.round(worst + range + many), cves: list, others: others.size, count }
}
