# Crear una regla propia del WAF (guía para un agente)

Una regla es **el cuerpo de una función en JavaScript**. Corre en cada solicitud del proyecto, antes de que llegue a la app. Recibe `request` y puede devolver una decisión; si no devuelve nada, la solicitud sigue.

```js
// Al panel solo se entra desde Colombia
if (request.path.startsWith('/admin') && request.country !== 'CO') {
  return block('Panel desde ' + request.country)
}
```

No escribas `function`, `export` ni `import`: solo el cuerpo.

## Qué puede devolver

| | Qué pasa |
| --- | --- |
| nada | Sigue su camino |
| `return log('motivo')` | Pasa, y queda en Ataques |
| `return block('motivo')` | Se rechaza (403). `return true` es lo mismo, sin motivo |
| `return ban('motivo')` | Se rechaza y su IP queda bloqueada en **todos** los proyectos, un día o más |

Hay que usar `return`: `block('x')` sin `return` no hace nada. El motivo se ve en el panel: corto, y nunca con contraseñas, tokens ni datos personales.

## Qué trae `request`

| Campo | Tipo | Ejemplo y cuidado |
| --- | --- | --- |
| `method` | texto | `'POST'` |
| `path` | texto | `'/v1/pagos/8821'`, sin la consulta y tal como llegó (sin decodificar) |
| `url` | texto | `'/v1/pagos?id=3'` |
| `query` | objeto | `request.query.id`. Ya decodificada, siempre texto. Repetida, queda la última |
| `headers` | objeto | Nombres en minúscula: `request.headers['x-api-key']`. El que no vino es `undefined` |
| `body` | texto o `null` | Los primeros 64 KB. `null` si no hay, si es un archivo o si el sitio es estático |
| `data` | objeto o `null` | El cuerpo ya leído (JSON o formulario). `null` si no se pudo leer: usa `request.data?.monto` |
| `ip` | texto | `'190.1.2.3'`; en IPv6, su red `/64` |
| `country` | texto o `null` | Dos letras: `'CO'`. `null` o `''` si no se sabe |
| `city` | texto o `null` | `'Medellín'` |
| `vpn`, `tor` | sí o no | Está en las listas públicas |
| `device` | texto | `'Celular'`, `'Computador'`, `'Bots'` o `'Programas'` (curl, Python…) |
| `userAgent` | texto | Lo dice quien visita: se puede falsificar |
| `bot` | texto o `null` | `'bot-automated'`, `'bot-fake'`, `'bot-crawler'`, `'bot-program'` o `'bot-odd'` |
| `requests` | número | Cuántas lleva esa IP en este minuto, contando esta |
| `user` | objeto o `null` | La cuenta, si el proyecto tiene `[identity]` ([`identidad.md`](identidad.md)): `userId`, `userName`, `customerId`, `customerName` (los id, siempre texto), `role`, `staff`, `risk`, `riskReasons` y `extra`. Usa `request.user?.customerId`. Al "Probar" en el panel, sin `extra` |
| `session` | texto o `null` | `'valid'`, `'invalid'` (el token no abre sesión), `'unknown'` (no se pudo preguntar) o `null` sin token |

Es de solo lectura. Es JavaScript moderno (QuickJS), pero **no hay** `fetch`, `require`, `setTimeout`, `console`, ni archivos. Fecha: `new Date()` (UTC).

Lo único que pasa de una solicitud a otra es `memory` (por IP, usuario, cliente o una llave tuya, siempre con vencimiento): `memory.ip.add('intentos', 1, 600).total`. Cómo se usa: [`codigo.md`](codigo.md#memory). "Probar" usa una memoria vacía, y no cambia la de verdad.

Para cambiar la solicitud o la respuesta, y no solo decidir si entra, está el [código del proyecto](codigo.md).

## Límites

- 10 ms y 16 MB para todas las reglas de una solicitud, 20.000 caracteres por regla y 50 reglas por proyecto.
- Si la regla falla o se demora, **la solicitud pasa** y el panel avisa. Una regla nunca tumba el sitio.
- Una regla que menciona `body` o `data` corre cuando ya llegó el cuerpo; las demás, antes. No los menciones si no los usas.
- No corren para IP ni cuentas de confianza, salvo con "También a los de confianza" (`trusted: true`), IP ya bloqueadas, ni rutas que tengan "Regla propia" en "No revisar aquí".
- Evita expresiones regulares con repeticiones anidadas, como `(a+)+`.

## Cómo hacerla bien

1. **Entiende el caso.** Qué ruta, qué dato y quién sí debe pasar. Si falta algo de esto, pregúntalo.
2. **Mira si ya existe.** Por país, bots, VPN, límite por minuto, apagar una ruta o dejar entrar solo a un grupo: eso ya está en Reglas, Rutas y Confianza. No lo escribas en código.
3. **Empieza por la ruta**, para no tocar lo demás: `if (request.path !== '/pagos') return`.
4. **Compara con lo exacto.** `=== '/pagos'` o `startsWith('/pagos/')`; `includes('pagos')` también atrapa `/ayuda/pagos-en-linea`.
5. **Ante la duda, deja pasar.** Un país desconocido, un dato que falta o de otro tipo no son un ataque.
6. **Pruébala** con casos que debe parar y, sobre todo, con los que debe dejar pasar.
7. **Guárdala en `monitor`** (solo registra). Pásala a `block` cuando lo que salga en Ataques sea lo esperado, y solo si quien la pidió está de acuerdo.
8. `ban` es para lo inconfundible: detrás de una IP puede haber una oficina entera.

## Probarla sin tocar nada

Una línea por caso. Lo que no pongas queda con valores normales. `expect` es `pass`, `log`, `block` o `ban`.

```sh
cat > casos.jsonl <<'FIN'
{"expect":"block","method":"POST","url":"/pagos","body":"{\"monto\":90000000}","headers":{"content-type":"application/json"}}
{"expect":"pass","method":"POST","url":"/pagos","body":"{\"monto\":20000}","headers":{"content-type":"application/json"}}
{"expect":"pass","url":"/ayuda/pagos-en-linea"}
FIN
waf rule regla.js < casos.jsonl
```

Dice qué respondió en cada caso y termina con error si alguno no dio lo esperado o si el código no compila.

## Instalarla

**En el panel:** Reglas › Crear regla › Código. "Probar" la corre contra las últimas 1.000 solicitudes reales (sin encabezados ni cuerpo: esos no se guardan).

**Por API**, si te dieron un token de sesión. Todo es `POST` con JSON y `Authorization: Bearer <token>`, en `https://<dominio del panel>/waf/api/<acción>`:

| Acción | Envía | Responde |
| --- | --- | --- |
| `login` | `{user, password}` | `{token}` |
| `apps` | `{}` | `{apps: [{id, name, …}]}` |
| `rules` | `{app}` | `{custom: [{id, name, code, mode, count, failing}], …}` |
| `try-custom` | `{app, code}` | `{total, count, hits, faults, last}`, o `{fault: {message, line}}` si no compila |
| `set-custom` | `{app, name, code, conditions: null, mode: "monitor"}`; con `id`, cambia esa | `{id}` o `{fault}` |
| `remove-custom` | `{app, id}` | `{}` |

`mode`: `block` (hace lo que dice), `deny` (igual, pero `ban` solo rechaza), `monitor` (nunca rechaza, solo registra) u `off`. Revisa siempre `fault`: llega con código 200. Al cambiar una regla manda también su `name` y su `mode`. Guarda una copia de `code` antes de cambiarla: no hay historial. Nunca escribas la contraseña ni el token en un archivo o en un mensaje.

Después de instalarla, mira `failing` en `rules`: ahí sale si está fallando y en qué línea.

## Ejemplos

```js
// Exigir una llave en una ruta de integración
if (!request.path.startsWith('/integracion/')) return
if (request.headers['x-llave'] !== 'el-valor-acordado') return block('Sin llave')
```

```js
// Un dato imposible en un pago
if (request.method !== 'POST' || request.path !== '/pagos') return
const monto = Number(request.data?.monto)
if (monto > 50_000_000) return block('Monto: ' + monto)
```

```js
// Un webhook solo desde quien lo manda. Mejor aún: un grupo en Confianza
const suyas = ['203.0.113.10', '203.0.113.11']
if (request.path === '/webhooks/banco' && !suyas.includes(request.ip)) return block('Webhook desde otra IP')
```

```js
// Un programa que va rápido en el inicio de sesión
if (request.path === '/login' && request.device === 'Programas' && request.requests > 10) {
  return block('Programa en el login')
}
```

```js
// Un reporte pesado, solo en horario de oficina de Colombia (UTC-5)
if (!request.path.startsWith('/reportes/pesado')) return
const hora = (new Date().getUTCHours() + 19) % 24
if (hora < 7 || hora >= 19) return block('Fuera de horario')
```

## Qué entregar

El código, los casos con los que la probaste y su resultado, en qué modo quedó, y a quién podría afectar por error.
