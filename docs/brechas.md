# Agregar un caso a `/brechas`

La página muestra los incidentes de seguridad que se han hecho públicos en Colombia. Abre en 2026 y 2027 (`SINCE`, en `ui/src/brechas/cols.ts`); los demás años se escogen arriba. Los casos están en `brechas/`, un archivo por año (`2027.json` se crea con su primer caso), y los iconos en `brechas/iconos/`. La página se arma al compilar `ui`; un caso mal escrito detiene la compilación y dice cuál es.

## Cuándo entra

- Lo reconoce la entidad o una autoridad, lo cuentan al menos dos medios, o un medio revisó una muestra y lo dice. Si no lo reconoce nadie, va `sin confirmar`.
- Abriste cada fuente y dice lo que escribiste. Primero la oficial.
- Una empresa que repite lleva un caso por cada brecha. Si el robo fue a un proveedor, va un caso por cada empresa de la que alguien revisó los datos.
- También entra el robo de dinero por medios informáticos, si lo dice la entidad o una autoridad. A los acusados no se les nombra.
- La toma de una cuenta en redes solo entra si la entidad la reconoce.
- No entra: un ataque bloqueado, los engaños a personas (mensajes y páginas falsas), que van en `/brechas/phishing`, datos reciclados de otra filtración, ni un nombre que solo aparece en la lista de un grupo de extorsión.

## Campos

| Campo | Qué va |
| --- | --- |
| `id` | Único, en minúsculas y con guiones. Es la dirección del caso: `/brechas#id` |
| `fecha` | Cuándo se hizo público, `AAAA-MM-DD`. Si ocurrió antes, va en `ocurrio` |
| `empresa`, `sector`, `ciudad` | A quién le pasó |
| `icono` | Nombre del archivo en `brechas/iconos/`, sin `.webp` (72 px). `null` muestra la inicial |
| `datos`, `ataque` | Una frase corta, de menos de 40 letras. Si no se sabe: `Por confirmar`, `Sin precisar` |
| `sistema` | Opcional: qué se afectó. En la lista reemplaza a `datos` cuando no se sabe qué salió |
| `riesgo` | `muy alto`, `alto`, `medio` o `bajo`. Siempre va uno |
| `porConfirmar` | `true` si el riesgo es nuestro cálculo: no se sabe qué salió, o el caso no está `confirmado`. Pone el punto naranja |
| `estado` | `confirmado`, `en investigación`, `sin confirmar` o `lo niega la entidad` |
| `texto` | Dos o tres frases. Lo que dice el atacante se atribuye al atacante |
| `alcance`, `quien`, `ocurrio` | Opcionales. `alcance` es una cifra y de qué es, con quién la dio |
| `fuentes` | Pares de nombre y dirección `https` |

## Riesgo

Los criterios son de [brechas.es](https://brechas.es/criterios/#riesgo) y dependen de los datos que salieron, no del tamaño del ataque:

- **Muy alto:** salud, o tarjetas que permiten pagos.
- **Alto:** documento de identidad, datos bancarios, facturas o claves. También si se robaron dinero.
- **Medio:** contacto o perfil.
- **Bajo:** solo el correo, o un ataque del que no se reportan datos.

Si no se sabe qué salió, se calcula por lo que guarda el sistema afectado, y `medio` si tampoco se sabe. En los dos casos, con `porConfirmar`.

## Mapa y cifras oficiales

- Una ciudad nueva va en `PLACES`, en `ui/src/brechas/page.ts`, si debe salir en el globo.
- **`/brechas/bancos`** (los reclamos a los bancos) se arma en `ui/src/brechas/bancos.ts` con `brechas/quejas.json`. Se actualiza con `node brechas/quejas.mjs`, que baja los datos abiertos de la Superfinanciera y deja por fuera los meses a medio cargar. Lo que explique un salto en una entidad va en `NOTES`.
- El mapa usa solo las billeteras de Nequi: los demás bancos registran casi todas sus quejas en la ciudad de su sede. Las formas (Natural Earth) y la población (proyección 2025 del DANE) están en `brechas/departamentos.json`.
- Las cifras de ColCERT y MinDefensa están escritas ahí mismo, con su fecha de corte. Salen de sus datos abiertos: [incidentes](https://www.datos.gov.co/d/agi2-ekag) y [denuncias](https://www.datos.gov.co/d/4v6r-wu98).
- **`/brechas/phishing`** (páginas falsas) se arma en `ui/src/brechas/phishing.ts` con `brechas/phishing.json`. Se actualiza con `node brechas/phishing.mjs`, que baja los casos de [Proyecto Cóndor](https://github.com/proyecto-condor/condor-datos); un caso nuevo se agrega allá. En `phishing-otros.json` están los que buscamos nosotros: solo entran si la fuente nombra la dirección y a quién copia. Una marca nueva va en `BRANDS` o `LOOSE`. Las direcciones falsas van siempre con corchetes (`sitio[.]com`) y nunca como enlace. Los mensajes de la portada son recreados: solo con lo que cuenta la fuente.
- El mapa de la portada de `/brechas/bancos` sale de `brechas/delitos.json`, que también escribe `node brechas/quejas.mjs`.
