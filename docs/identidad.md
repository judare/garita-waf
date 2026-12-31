# Decirle al WAF de quién es cada sesión (guía para un agente)

El WAF ve un token y una IP, pero no sabe de quién son. Si tu app tiene una ruta que lo diga, el WAF le pregunta y con eso:

- muestra cliente, usuario, rol y riesgo en Stream, Ataques y Tráfico, y deja buscar por ellos;
- arma la ficha de cada usuario y cliente: sus IP, rutas, países, aparatos y ataques de 30 días;
- deja bloquear un usuario o un cliente desde el panel, use la IP que use;
- prende reglas nuevas según los datos que mandes;
- los pasa a las reglas propias como `request.user` y `request.session`;
- rechaza las cuentas que la app pida, y limita las solicitudes por minuto de un cliente aunque use muchas IP.

Es opcional: sin `[identity]` en el archivo del proyecto no se pregunta nada. (In English: [`identity.md`](identity.md).)

## Activarla

Al **final** del archivo del proyecto (en TOML, lo que siga queda dentro de `[identity]`):

```toml
[identity]
path = "/internal/waf/identity"  # en el mismo upstream del proyecto
token = ["bearer"]               # por defecto
timeout_ms = 1000                # por defecto; de 50 a 5000
```

`token` dice dónde viene, en orden: gana el primero que aparezca. Debe ser **el mismo que autentica la app**, en el mismo orden; si no, alguien manda uno falso y esconde el suyo.

| Valor | De dónde sale |
| --- | --- |
| `bearer` | `Authorization: Bearer <token>` |
| `cookie:nombre` | Una cookie |
| `header:nombre` | Un encabezado completo |
| `query:nombre` | La consulta de la URL |

Solo sirve donde el WAF es el proxy (`upstream`), no en un sitio estático.

## Lo que recibe la ruta

`POST` con JSON y el encabezado `x-waf-secret`:

```json
{
  "token": "eyJ…",
  "ip": "203.0.113.7",
  "country": "CO",
  "city": "Medellín",
  "vpn": false,
  "tor": false,
  "device": "Celular",
  "bot": null,
  "userAgent": "Mozilla/5.0 …"
}
```

`country`, `city` y `bot` pueden ser `null`. Lo describe todo [`reglas-propias.md`](reglas-propias.md).

## Lo que responde

`200` con JSON, suelto o dentro de `data` (`{ "ok": true, "data": { … } }`):

```json
{
  "found": true,
  "userId": "u_12",
  "userName": "Ana Gómez",
  "customerId": "c_8",
  "customerName": "Tienda Uno",
  "role": "admin",
  "staff": false,
  "risk": "low",
  "riskReasons": [],
  "block": null,
  "limitPerMinute": null,
  "ttlSeconds": 300,
  "extra": { "plan": "pro" }
}
```

| Campo | Obligatorio | Qué es |
| --- | --- | --- |
| `found` | sí | `false` si el token no abre ninguna sesión: basta `{ "found": false }`, con `200` |
| `userId`, `customerId` | al menos uno | Texto o número. `customerId` es la empresa, negocio o workspace |
| `userName`, `customerName` | no | Se ven en el panel |
| `role` | no | El rol del usuario, como lo llame la app |
| `staff` | no | `true` si es del equipo del proyecto |
| `risk` | no | `low`, `medium` o `high` |
| `riskReasons` | no | Por qué, en palabras cortas |
| `block` | no | El motivo (texto) o `true`: el WAF responde 403 |
| `limitPerMinute` | no | Solicitudes por minuto de todo el cliente (o del usuario, si no hay cliente), sumando sus IP. Al pasarlo, 429 |
| `limits` | no | Sus propios límites, en vez de los del proyecto. `{ "requestsPerMinute": 200, "attacksBeforeBlock": 2 }`; `false` quita el tope. Con `"parallel": true` es una integración: ver "Solicitudes a la vez". Lo que no venga queda como en el proyecto |
| `ttlSeconds` | no | Cuánto vale la respuesta: 300 por defecto, máximo 6 horas. Un `found: false` vale a lo sumo 1 minuto |
| `extra` | no | Un objeto con lo propio del proyecto, solo para las reglas |

- `block` cierra **todas** las rutas, también las de pagar o cerrar sesión. Si una cuenta suspendida debe poder entrar a algunas, no uses `block`: manda `extra.suspended` y decide por ruta en una regla.
- Un cambio (suspender, cerrar sesión, subir el riesgo) llega al WAF cuando vence la respuesta. Baja `ttlSeconds` donde importe. La app sigue siendo quien autentica.
- No mandes correo, teléfono, saldos ni nada que el WAF no necesite. Lo que se ve en el panel queda guardado hasta 30 días con los ataques. `extra` no se guarda.
- Un error es un `500`, nunca `found: false`.

## El secreto

El WAF lo crea solo al arrancar con `[identity]`. En el servidor:

```sh
sudo cat /var/lib/private/waf/identity/<id>.key
```

Ponlo en el entorno de la app (por ejemplo `WAF_SECRET`), nunca en el repo. La ruta debe:

1. Comparar `x-waf-secret` en tiempo constante y responder `404` o `401` si no coincide. **Si `WAF_SECRET` no está puesto, rechazar siempre.**
2. No pedir sesión de usuario ni tener límite por IP: todas las preguntas llegan desde el WAF.
3. No contar como actividad del usuario ni renovar su sesión.
4. No escribir el token en los logs.

El WAF responde 404 a quien pida esa ruta desde afuera. Aun así el secreto es necesario: si el WAF se cae, nginx va directo a la app.

## Cómo se comporta

- Una pregunta por token e IP mientras valga la respuesta. Varias solicitudes a la vez esperan la misma. Los tokens se guardan como SHA-256, en memoria.
- No se pregunta sin token, por una IP bloqueada, en una ruta apagada ni con el proyecto en "No revisar".
- **Si la ruta falla o se demora, la solicitud pasa** sin saber de quién es (`request.session` es `'unknown'`), o con lo último que se supo. Tras 3 fallas seguidas se deja de preguntar 10 segundos, y el Resumen lo avisa.
- Para que en ese caso **no pase**, pon `on_failure = "reject"` en el archivo del proyecto (o Configuración › Proyecto): responde 503, no usa lo último que se supo y no deja de preguntar. Sin token, pasa igual.
- El bloqueo de una IP también deja por fuera a los usuarios que se vieron en ella. Con `block_reach = "customer"`, al cliente completo del último que la usó.
- **El máximo por minuto se cuenta por IP.** Con `flood_by = "user"` o `"customer"` (o en Reglas › Máximo por minuto) se cuenta por usuario o por cliente, use la IP que use, también en el límite de cada ruta. Si se pasa y la regla está en "Bloquear", cae la cuenta y no su IP. Si la app no manda ese dato se usa el otro, y sin sesión válida siempre se cuenta por IP.
- `limits.requestsPerMinute` se cuenta por IP (o por lo que diga `flood_by`) y, aparte, sumando todas las de su cliente. Pasarlo es la regla "Exceso": según su modo, bloquea (24 horas, si no lo cambias en Reglas › Cuánto dura un bloqueo) o responde 429. `limitPerMinute` es otra cosa: solo responde 429.
- `limits.attacksBeforeBlock` es cuántos ataques dudosos en una hora bloquean, también en el cuerpo. Con `false` se rechazan, pero ni la IP ni la cuenta quedan bloqueadas por ellos: úsalo solo con cuentas propias.
- La primera solicitud de cada token espera la respuesta: la ruta debe tardar pocos milisegundos.
- Con el proyecto en `monitor`, todo lo de cuentas solo registra. Nada de esto aplica a IP de confianza, salvo "Solicitudes a la vez".
- Con `private = true` la cuenta llega a las reglas, pero no se guarda ni se muestra.

## Reglas que se prenden solas

En Reglas › Cuentas sale cada una cuando la app ya mandó el dato que usa. Empiezan en "solo registrar", salvo la primera, que rechaza, y "Solicitudes a la vez", que viene apagada. "Cuenta" en "No revisar aquí" las apaga en una ruta.

| Regla | Necesita | Qué hace en "Rechazar" |
| --- | --- | --- |
| Lo que pide tu app | `block` o `limitPerMinute` | 403, o 429 al pasar el límite. Empieza rechazando |
| Riesgo alto | `risk: "high"` | Rechaza |
| Un usuario en varios países | `userId` | Rechaza si en la última hora entró desde 2 países o más. No cuenta VPN ni Tor |
| Un usuario desde muchas IP | `userId` | Rechaza si pasa de 10 IP en una hora |
| Solicitudes a la vez | `userId` o `customerId` | Solo en las rutas que elijas: 429 a la segunda mientras la app no responda la primera |
| Probar tokens | nada más | 20 distintos en `Authorization` que no abren sesión y a los que tu app responde 401 o 403, en 5 minutos: no pasa ninguno más hasta que terminen. La cookie y la dirección no cuentan |

En "Bloquear", además, la IP queda por fuera en ese proyecto 24 horas, si no lo cambias, y con ella sus cuentas (ver abajo).

Los mismos datos salen como condiciones al crear una regla propia: cliente, usuario, rol, riesgo, equipo, sesión y lo que mandes en `extra`.

Los números de estas reglas (países, IP, tokens) se cambian en Reglas, al lado de cada una. Vacío vuelve al normal.

### Solicitudes a la vez

Contra condiciones de carrera: mandar diez retiros juntos para que todos vean el mismo saldo. Viene apagada y no vale en ninguna ruta hasta que la elijas en Reglas › Cuentas.

- El turno es de un usuario en cada ruta, desde cualquier IP. En esa misma hoja puede ser de **todo el cliente**, y **uno solo para todas** las rutas elegidas: así un pago también hace esperar un retiro. Leer (`GET`) nunca espera.
- El turno se suelta cuando la app empieza a responder o, contra el doble toque, los segundos que digas después. Con un 503, o si la app no contesta, se suelta de una: no la atendió.
- Quien corta antes de la respuesta no lo suelta: la app puede seguir trabajando. Ningún turno dura más de 60 segundos.
- Una integración (`limits.parallel: true`) no espera esos segundos. Y en las rutas marcadas "Menos integraciones" manda varias a la vez.
- También vale para IP y cuentas de confianza.
- No manda avisos, salvo con "También escaneos": un doble toque lo hace cualquiera. En Ataques queda cuál ruta tenía el turno.
- No la pongas donde tu página pide varias a la vez a la misma ruta.
- Es una ayuda, no reemplaza el candado en la base de datos: si el WAF no sabe de quién es la sesión, no la aplica.

## Confiar en una cuenta

Desde Confianza › Agregar cliente, o en su ficha. A ese usuario o cliente no se le revisa nada ni se le bloquea, use la IP que use, solo en ese proyecto.

- Entra aunque su IP esté bloqueada, pero no a las rutas que son solo de unos grupos.
- Si le roban la sesión, tampoco se revisa a quien la use.
- Un usuario bloqueado no entra aunque su cliente sea de confianza.

## Bloquear una cuenta

Desde Tráfico › Cuentas, o al abrir una solicitud o un ataque con cuenta. Por usuario (`userId`) o por cliente (`customerId`, con toda su gente), solo en ese proyecto.

- La cuenta no entra desde ninguna IP, ni las de ahora ni las que use después.
- Con "también sus IP", cada IP desde donde aparezca queda además por fuera un día. En una oficina o con datos del celular eso alcanza a otras personas. Al dejar entrar la cuenta, esas IP también entran.
- **Al bloquear una IP** (una regla o alguien a mano) quedan por fuera también los usuarios que la han usado en 30 días, desde cualquier IP; si tu app no manda `userId`, el cliente. Dura lo que dure ese bloqueo, y al quitarlo entran. A los de confianza no les pasa. En una oficina o con datos del celular alcanza a otras personas: si no lo quieres, usa "Rechazar".
- Depende de que la ruta conteste: si no se sabe de quién es la sesión, el bloqueo no la reconoce. Para cerrarla del todo, suspéndela también en la app.

## Ejemplo (Node y Express)

```js
import { createHash, timingSafeEqual } from 'node:crypto'

const sha = (text) => createHash('sha256').update(text).digest()
const isWaf = (given) => !!process.env.WAF_SECRET && timingSafeEqual(sha(given ?? ''), sha(process.env.WAF_SECRET))

app.post('/internal/waf/identity', express.json(), async (req, res) => {
  if (!isWaf(req.get('x-waf-secret'))) return res.status(404).end()
  const session = await sessionOf(req.body.token) // la misma función que autentica la app
  if (!session) return res.json({ found: false })
  res.json({
    found: true,
    userId: session.user.id,
    userName: session.user.name,
    customerId: session.company.id,
    customerName: session.company.name,
    role: session.user.role,
    ttlSeconds: 300,
    extra: { plan: session.company.plan, suspended: session.company.suspended },
  })
})
```

## En las reglas propias

```js
// El módulo de administración, solo para el equipo
if (request.path.startsWith('/admin/') && request.session === 'valid' && !request.user.staff) return block('No es del equipo')
```

```js
// Una cuenta de alto riesgo por VPN no retira dinero
if (request.path === '/retiros' && request.user?.risk === 'high' && request.vpn) return block('Riesgo alto por VPN')
```

`request.user` es `null` si no hay token, si no abre sesión o si no se pudo preguntar: usa `?.` y mira `request.session` antes de rechazar por no saber.

## Ponerla en marcha

1. Crear la ruta en la app y desplegarla (sin `WAF_SECRET` responde 404: no hay riesgo).
2. Agregar `[identity]` al archivo del proyecto e instalarlo: `deploy/project.sh <id>.toml`. Ahí nace el secreto.
3. Poner el secreto en la app, reiniciarla y probar desde el servidor:

   ```sh
   curl -s http://127.0.0.1:<puerto>/internal/waf/identity -H "x-waf-secret: $WAF_SECRET" -H 'content-type: application/json' -d '{"token":"<uno real>","ip":"203.0.113.7"}'
   ```

4. Abrir la app con una sesión y ver en Stream el cliente y el usuario. Entre los pasos 2 y 3 el Resumen avisa que no se sabe de quién es cada sesión: es normal.

Pruebas que no pueden faltar en la app: sin secreto, con uno malo, sin `WAF_SECRET` configurado, token válido, token vencido o revocado, y usuario bloqueado.
