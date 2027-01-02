import { book, type Cve } from './catalog'

/** La falla exacta que probaba una solicitud, por su huella. Se busca en `MÉTODO url`, `encabezado: valor` y el body. */
export function cveOf(sent: string, rule = ''): Cve | null {
  const found = book.request.find(({ sign }) => sign.test(sent))?.flaw
  if (found) return found
  // un ataque guardado trae un pedazo, que puede no ser el de la huella: lo dice la regla que solo encuentra esa falla
  const known = book.rule.get(rule)
  return known?.id.startsWith('CVE-') ? known : null
}
