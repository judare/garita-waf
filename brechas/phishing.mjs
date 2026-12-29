// Baja los casos de phishing de Colombia que documenta Proyecto Cóndor (datos abiertos, licencia MIT)
// les suma los que buscamos nosotros (brechas/phishing-otros.json) y deja en brechas/phishing.json lo que muestra `/brechas/phishing`. Se corre a mano: node brechas/phishing.mjs
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

const FROM = 'https://raw.githubusercontent.com/proyecto-condor/condor-datos/main/exports/threats.json'
/** Marca en Cóndor: cómo sale aquí, su icono en `iconos/` y su grupo */
const BRANDS = {
  bancolombia: ['Bancolombia', 'bancolombia', 'banco'], davivienda: ['Davivienda', 'davivienda', 'banco'], nequi: ['Nequi', 'nequi', 'banco'], daviplata: ['Daviplata', 'daviplata', 'banco'],
  'banco-caja-social': ['Banco Caja Social', 'cajasocial', 'banco'], 'banco-popular': ['Banco Popular', 'popular', 'banco'], 'banco-de-occidente': ['Banco de Occidente', 'occidente', 'banco'], bbva: ['BBVA', 'bbva', 'banco'],
  sufi: ['Sufi', 'sufi', 'banco'], finesa: ['Finesa', 'finesa', 'banco'], 'bre-b': ['Bre-B', null, 'banco'],
  'acueducto-bogota': ['Acueducto de Bogotá', null, 'recibo'], afinia: ['Afinia', 'afinia', 'recibo'], 'air-e': ['Air-e', 'aire', 'recibo'], 'enel-colombia': ['Enel', 'enel', 'recibo'], epm: ['EPM', 'epm', 'recibo'], emcali: ['Emcali', 'emcali', 'recibo'],
  'aguas-cartagena': ['Aguas de Cartagena', null, 'recibo'], 'las-ceibas': ['Las Ceibas', 'ceibas', 'recibo'], movistar: ['Movistar', 'movistar', 'recibo'], claro: ['Claro', 'claro', 'recibo'],
  'prosperidad-social': ['Prosperidad Social', 'prosperidad', 'gobierno'], dian: ['DIAN', 'dian', 'gobierno'], 'cancilleria-colombia': ['Cancillería', 'cancilleria', 'gobierno'], registraduria: ['Registraduría', 'registraduria', 'gobierno'],
  'ministerio-del-trabajo-colombia': ['Ministerio del Trabajo', null, 'gobierno'], 'migracion-colombia': ['Migración Colombia', 'migracion', 'gobierno'], 'presidencia-colombia': ['Presidencia', 'presidencia', 'gobierno'],
  'ministerio-comercio-colombia': ['Ministerio de Comercio', null, 'gobierno'], 'secretaria-movilidad-bogota': ['Movilidad de Bogotá', 'bogota', 'gobierno'], 'secretaria-hacienda-bogota': ['Hacienda de Bogotá', 'bogota', 'gobierno'], simit: ['Simit', 'simit', 'gobierno'],
  'el-tiempo': ['El Tiempo', 'eltiempo', 'noticia'], semana: ['Semana', 'semana', 'noticia'], 'canal-caracol': ['Noticias Caracol', 'caracol', 'noticia'], 'el-universal-mexico': ['El Universal', 'eluniversal', 'noticia'],
  sura: ['Sura', 'sura', 'otro'], 'mundial-seguros': ['Mundial de Seguros', 'mundial', 'otro'], falabella: ['Falabella', 'falabella', 'otro'], ktronix: ['Ktronix', 'ktronix', 'otro'], colsanitas: ['Colsanitas', 'colsanitas', 'otro'], compensar: ['Compensar', null, 'otro'],
  'banco-de-alimentos-bogota': ['Banco de Alimentos', null, 'otro'],
}
/** Las que Cóndor no tiene como marca, y las de `phishing-otros.json`, por su nombre */
const LOOSE = { 'Gobernación del Meta': ['Gobernación del Meta', 'meta', 'gobierno'], 'Ministerio de Minas': ['Ministerio de Minas', null, 'gobierno'], Vanti: ['Vanti', 'vanti', 'recibo'], Tigo: ['Tigo', 'tigo', 'recibo'], Servientrega: ['Servientrega', null, 'otro'], Allianz: ['Allianz', 'allianz', 'otro'], 'Constructora Bolívar': ['Constructora Bolívar', 'constructorabolivar', 'otro'], '4-72': ['4-72', null, 'otro'], '4-72 (Servicios Postales Nacionales)': ['4-72', null, 'otro'], 'Programa Colombia Solidaria (programa inexistente)': ['Colombia Solidaria', null, 'gobierno'] }
const CHANNELS = { sms: 'Mensaje de texto', whatsapp: 'WhatsApp', email: 'Correo', social_media: 'Redes sociales', search_ads: 'Anuncio en buscadores', web: 'Página web' }
const WANTS = { credentials: 'claves', card: 'tarjeta', otp: 'código de un solo uso', personal_id: 'datos personales', bank_data: 'datos bancarios', bank_transfer: 'una transferencia', app_install: 'instalar una aplicación' }
/** Esa lista es un archivo de miles de direcciones: se enlaza al proyecto */
const LIST = 'https://github.com/mitchellkrogza/Phishing.Database'

const res = await fetch(FROM)
if (!res.ok) throw new Error(`${FROM}: ${res.status}`)
const every = await res.json(), mine = every.filter((t) => t.country === 'CO' && t.type === 'phishing' && t.status !== 'false_positive')
// Ninguna dirección falsa va completa, tampoco dentro de los textos
const others = JSON.parse(readFileSync(join(import.meta.dirname, 'phishing-otros.json'), 'utf8')), whole = (s) => s.replaceAll('[.]', '.')
const fake = [...every.map((t) => t.domain), ...others.map((t) => whole(t.sitio))].sort((a, b) => b.length - a.length)
const cut = (s) => s && fake.reduce((r, d) => r.replaceAll(d, d.replaceAll('.', '[.]')), s)

const casos = mine.map((t) => {
  const named = BRANDS[t.brand] ?? LOOSE[t.brand_name] ?? (t.brand_name ? null : ['Sin marca', null, 'noticia'])
  if (!named) throw new Error(`${t.id}: falta «${t.brand}» (${t.brand_name}) en BRANDS`)
  const [marca, icono, grupo] = named
  const title = /^Título de la página: «(.+)»$/.exec(t.lure ?? '')?.[1]
  return {
    id: t.id, fecha: t.first_seen, marca, icono, grupo, sitio: t.indicator_defanged, canal: CHANNELS[t.channel] ?? null,
    gancho: cut(title ? `Se titula «${title}»` : t.lure), texto: cut(t.evidence?.description ?? null), pide: t.data_targeted?.map((d) => WANTS[d] ?? d) ?? null, estado: t.status,
    fuentes: t.sources.map((s) => [s.publisher, s.url.includes('mitchellkrogza') ? LIST : s.url]),
  }
})
const byName = Object.fromEntries([...Object.values(BRANDS), ...Object.values(LOOSE)].map((b) => [b[0], b]))
for (const { fecha, marca, sitio, canal, gancho, texto, pide, confirma, fuente } of others) {
  // Si Cóndor ya lo tiene, vale el de allá
  if (casos.some((c) => c.sitio === sitio)) continue
  if (!byName[marca]) throw new Error(`${sitio}: falta «${marca}» en LOOSE`)
  const [, icono, grupo] = byName[marca]
  casos.push({ id: whole(sitio).replaceAll('.', '-'), fecha, marca, icono, grupo, sitio, canal, gancho: cut(gancho), texto: cut(texto), pide, estado: confirma ? 'confirmed' : 'reported', fuentes: [fuente] })
}
for (const { icono } of casos) if (icono && !existsSync(join(import.meta.dirname, 'iconos', `${icono}.webp`))) throw new Error(`Falta iconos/${icono}.webp`)
casos.sort((a, b) => b.fecha.localeCompare(a.fecha) || a.marca.localeCompare(b.marca))
writeFileSync(join(import.meta.dirname, 'phishing.json'), `[\n${casos.map((c) => JSON.stringify(c)).join(',\n')}\n]\n`)
console.log(`${casos.length} casos, el último de ${casos[0].fecha}`)
