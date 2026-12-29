// Baja de los datos abiertos de la Superfinanciera las quejas que muestra `/brechas/bancos`: transacciones no reconocidas y fallas de los canales. Y de MinDefensa, los delitos informáticos denunciados.
// node brechas/quejas.mjs  → escribe brechas/quejas.json y brechas/delitos.json, que `/brechas/bancos` lee al compilar
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

const FROM = 2025
/** Tipo y código con que la Superfinanciera identifica a cada una. Lo demás se suma en «Otras» */
const BANKS = {
  '1-7': ['Bancolombia', 'bancolombia'], '1-39': ['Davivienda', 'davivienda'], '4-130': ['Nequi', 'nequi'], '1-1': ['Banco de Bogotá', 'bancodebogota'],
  '1-13': ['BBVA', 'bbva'], '1-56': ['Banco Falabella', 'falabella'], '1-49': ['AV Villas', 'avvillas'], '1-30': ['Banco Caja Social', 'cajasocial'],
}
/** Las que tienen quejas por fallas todos los meses; una con muy pocas da saltos que no dicen nada */
const FAILS = { '1-7': BANKS['1-7'], '1-39': BANKS['1-39'], '1-42': ['Scotiabank Colpatria', 'colpatria'], '1-13': BANKS['1-13'], '1-6': ['Itaú', 'itau'], '1-54': ['Banco Coomeva', 'coomeva'], '1-2': ['Banco Popular', 'popular'], '1-30': BANKS['1-30'] }
const PRODUCTS = [['Cuenta de ahorro', /^Cuenta de ahorro/], ['Tarjeta de crédito', /^Tarjetas de crédito/], ['Billetera o depósito de bajo monto', /^Depósitos de bajo monto/]]
const CRIMES = [['Robo por medios informáticos', '269I'], ['Entrar a un sistema sin permiso', '269A'], ['Uso ilegal de datos personales', '269F'], ['Transferencias sin permiso', '269J'], ['Páginas falsas para robar datos', '269G']]
const ask = async (query, from = 'xyy7-rn7p') => {
  const res = await fetch(`https://www.datos.gov.co/resource/${from}.json?$query=${encodeURIComponent(query)}`, { signal: AbortSignal.timeout(90_000) })
  if (!res.ok) throw new Error(`datos.gov.co respondió ${res.status}`)
  return res.json()
}
const add = (n, r) => n + +r.n
const month = (r) => `${r.a}-${String(r.m).padStart(2, '0')}`
const mine = "motivo = 'Transacción no reconocida'"
const [every, rows, broken, products, wallets] = await Promise.all([
  ask(`select a_o_creacion as a, mes_creacion as m, sum(cantidad_quejas_recibidas) as n where a_o_creacion >= ${FROM} group by a, m limit 1000`),
  ask(`select a_o_creacion as a, mes_creacion as m, tipo_entidad as t, codigo_entidad as c, sum(cantidad_quejas_recibidas) as n where a_o_creacion >= ${FROM} and ${mine} group by a, m, t, c limit 50000`),
  ask(`select a_o_creacion as a, mes_creacion as m, tipo_entidad as t, codigo_entidad as c, sum(cantidad_quejas_recibidas) as n where a_o_creacion >= ${FROM} and motivo = 'No disponibilidad o fallas de los canales de atención' group by a, m, t, c limit 50000`),
  ask(`select a_o_creacion as a, mes_creacion as m, producto as p, sum(cantidad_quejas_recibidas) as n where a_o_creacion >= ${FROM} and ${mine} group by a, m, p limit 50000`),
  // El departamento suele ser el de la sede del banco. En las billeteras de Nequi (hasta agosto de 2026, dentro de Bancolombia) sí es el de la persona
  ask(`select a_o_creacion as a, mes_creacion as m, departamento as d, sum(cantidad_quejas_recibidas) as n where a_o_creacion >= ${FROM} and ${mine} and producto like 'Depósitos de bajo monto%' and ((tipo_entidad = '1' and codigo_entidad = '7') or (tipo_entidad = '4' and codigo_entidad = '130')) group by a, m, d limit 50000`),
])
// Un mes a medio cargar trae muchas menos quejas que los demás: no se muestra. Uno que falta queda en `null`
const usual = every.map((r) => +r.n).sort((a, b) => a - b)[every.length >> 1]
const whole = every.filter((r) => +r.n > usual / 2).map(month).sort()
const [year, last] = whole.at(-1).split('-').map(Number)
const months = Array.from({ length: (year - FROM) * 12 + last }, (_, i) => `${FROM + Math.floor(i / 12)}-${String((i % 12) + 1).padStart(2, '0')}`)
const series = (rows, pick) => months.map((m) => (whole.includes(m) ? rows.filter((r) => month(r) === m && pick(`${r.t}-${r.c}`)).reduce(add, 0) : null))
const entidades = [['Todas', null, () => true], ...Object.entries(BANKS).map(([id, [name, icon]]) => [name, icon, (k) => k === id]), ['Otras', null, (k) => !BANKS[k]]]
  .map(([nombre, icono, pick]) => ({ nombre, icono, quejas: series(rows, pick) }))
// Lo que va del último año, solo con los meses completos
const fresh = whole.filter((m) => m.startsWith(String(year))), mineNow = (r) => fresh.includes(month(r))
const dias = fresh.reduce((n, m) => n + new Date(year, +m.slice(5), 0).getDate(), 0)
const productos = PRODUCTS.map(([nombre, is]) => ({ nombre, quejas: products.filter((r) => mineNow(r) && is.test(r.p ?? '')).reduce(add, 0) }))
const fallas = Object.entries(FAILS).map(([id, [nombre, icono]]) => ({ nombre, icono, quejas: series(broken, (k) => k === id) }))
// «ARCHIPIÉLAGO DE SAN ANDRÉS…» y «BOGOTÁ, D.C.» se llaman distinto en `departamentos.json`
const flat = (s) => s.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase()
const places = Object.keys(JSON.parse(readFileSync(join(import.meta.dirname, 'departamentos.json'), 'utf8')))
const place = (d) => places.find((p) => flat(d).replace(/^archipielago de /, '').replace(/ (d\.? ?c\.?|islas)$/, '').split(',')[0].split(' y ')[0].trim() === flat(p).split(' y ')[0])
const lost = [...new Set(wallets.map((r) => r.d).filter((d) => d && !place(d)))]
if (lost.length) throw new Error(`Departamento sin forma: ${lost.join('; ')}`)
const crimes = await ask(`select date_trunc_ym(fecha_hecho) as f, departamento as d, descripcion_conducta as t, sum(cantidad) as n where fecha_hecho >= '${year}-01-01' group by f, d, t limit 50000`, '4v6r-wu98')
const strange = [...new Set(crimes.map((r) => r.d).filter((d) => d && !place(d)))]
if (strange.length) throw new Error(`Departamento sin forma: ${strange.join('; ')}`)
const perMonth = Object.entries(Object.groupBy(crimes, (r) => r.f.slice(0, 7))).map(([m, l]) => [m, l.reduce(add, 0)])
const half = perMonth.map((m) => m[1]).sort((a, b) => a - b)[perMonth.length >> 1] / 2, full = perMonth.filter((m) => m[1] > half).map((m) => m[0]).sort()
const kept = crimes.filter((r) => full.includes(r.f.slice(0, 7)))
const delitos = CRIMES.map(([nombre, art]) => {
  const mine = kept.filter((r) => r.t.includes(art))
  return { nombre, total: mine.reduce(add, 0), donde: Object.fromEntries(places.map((p) => [p, mine.filter((r) => r.d && place(r.d) === p).reduce(add, 0)]).filter((e) => e[1])) }
})
const mapa = Object.fromEntries(places.map((p) => [p, wallets.filter((r) => mineNow(r) && r.d && place(r.d) === p).reduce(add, 0)]))
const lines = (l) => `[\n    ${l.map((v) => JSON.stringify(v)).join(',\n    ')}\n  ]`
writeFileSync(join(import.meta.dirname, 'quejas.json'), `{\n  "meses": ${JSON.stringify(months)},\n  "dias": ${dias},\n  "entidades": ${lines(entidades)},\n  "productos": ${lines(productos)},\n  "fallas": ${lines(fallas)},\n  "mapa": ${JSON.stringify(mapa)}\n}\n`)
writeFileSync(join(import.meta.dirname, 'delitos.json'), `{\n  "hasta": "${full.at(-1)}",\n  "total": ${kept.reduce(add, 0)},\n  "delitos": ${lines(delitos)}\n}\n`)
console.log(`Delitos: a ${full.at(-1)}`)
console.log(`${months[0]} a ${months.at(-1)}, sin dato: ${months.filter((m) => !whole.includes(m)).join(', ') || 'ninguno'}`)
