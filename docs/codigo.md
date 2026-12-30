# Código de un proyecto (guía para un agente)

Un proyecto puede traer su propio código. Corre alrededor de **cada** solicitud y puede cambiarla: abrir un cuerpo cifrado, contar intentos, contestar sin molestar a la app o darle otra forma a los rechazos del WAF. Para solo decidir si algo entra, basta una [regla propia](reglas-propias.md).

```js
export function onRequest(request) {
  const { total, expiresIn } = memory.ip.add('intentos', 1, 600)
  if (request.path === '/login' && total > 10) return respond(429, { error: `Espera ${expiresIn} segundos` })
}

export function onResponse(request, response) {
  if (response.rule) response.body = bytes(JSON.stringify({ error: 'No se puede', rule: response.rule }))
}
```

Es un módulo: exporta una de las dos funciones, o ambas. Sin `async`, `import`, `fetch`, archivos ni temporizadores.

## El orden

1. IP bloqueada, de quién es la sesión, cuenta bloqueada, Tor, países, reputación, robots y límites.
2. **`onRequest`**.
3. Reglas propias y ataques, sobre el cuerpo y los encabezados que dejó `onRequest`.
4. La app.
5. **`onResponse`**, también con los rechazos: ahí `onRequest` pudo no haber corrido.

Corre también con las IP de confianza y con el proyecto apagado: si no, la app recibiría algo que no entiende. No corre en sitios estáticos, en lo que contesta el honeypot ni en un WebSocket ya abierto.

## `request`

Lo mismo que en una regla (`method`, `url`, `path`, `query`, `headers`, `userAgent`, `ip`, `country`, `city`, `vpn`, `tor`, `device`, `bot`, `user`, `session`; no trae `data` ni `requests`) y además:

| Campo | Qué es |
| --- | --- |
| `body` | El cuerpo completo, o `null` si no hay o es un archivo (`multipart`, imagen, audio, video, `octet-stream`): esos pasan sin guardarse. Se puede cambiar |
| `headers` | Se pueden cambiar, agregar y borrar. `content-length` lo calcula el WAF |
| `size` | Bytes del cuerpo como llegó. `0` si no hay; `null` si es un archivo que no dice cuánto mide |
| `trusted` | ¿Su IP o su cuenta es de confianza? |
| `state` | Un objeto para `onResponse`. Solo datos que quepan en JSON |
| `readResponse` | Ponlo en `true` para recibir el cuerpo de la respuesta. Sin eso pasa directo, sin guardarse |

`return respond(estado, cuerpo, encabezados)` contesta de una vez: no corren las reglas ni la app, pero sí `onResponse`. El cuerpo es un texto, unos `bytes` o un objeto (sale como JSON).

## `response`

| Campo | Qué es |
| --- | --- |
| `status`, `headers`, `body` | Se pueden cambiar. `body` es `null` sin `readResponse`, y siempre viene si contestó el WAF |
| `source` | `'app'` o `'waf'` (también lo que contestó tu `respond`) |
| `rule` | Por qué rechazó el WAF; `null` si no fue un rechazo |
| `kind` | El tipo de regla: `sqli`, `probe`… |
| `until` | Hasta cuándo queda bloqueado, en milisegundos. `null` si es para siempre; no viene si no lo está |
| `aborted` | `true` si quien pidió se fue sin esperar. Lo que cambies no le llega a nadie: sirve para devolver lo que habías apartado |

`rule` es el id de la regla (`union-select`, `tor`, `flood`, `size`…) o uno de estos:

| | |
| --- | --- |
| `blocked-ip` | La IP está bloqueada |
| `off` | La ruta está apagada (Rutas) |
| `blocked-account` | El usuario o el cliente está bloqueado |
| `identity-failed` | No se supo de quién es la sesión, y el proyecto rechaza en ese caso |
| `code-failed` | Falló `onRequest`, y el proyecto rechaza en ese caso |
| `upstream` | La app no respondió |

## Cuerpos: `bytes`

Un cuerpo no es un texto: vive fuera de JavaScript, y así uno de 10 MB no cuesta nada.

- `.text()`, `.json()`, `.isJson()`, `.startsWith(texto)`, `.length`
- `.split(texto)` y `.slice(desde, hasta)` devuelven otros `bytes`
- `.toBase64url()`, `.fromBase64url()`, `.toHex()`
- `bytes(parte, parte…)` une textos y `bytes`

## Cifrado y secretos

- `crypto.sha256(datos)`, `crypto.random(cuántos)`
- `crypto.xor(datos, 'xoshiro128**', semilla)`: la semilla mide 16 bytes. Hacerlo dos veces devuelve el original
- `secrets.get('NOMBRE')`: falla si no existe

Los secretos se ponen en el servidor y no salen de ahí: ni el cloud ni el panel los ven. Pero el código sí los lee: **quien puede cambiar el código puede sacarlos**.

```sh
sudo garita secret set <proyecto> NOMBRE      # pide el valor
sudo garita secret list <proyecto>
```

## `memory`

Lo que se guarda en una solicitud sirve en las siguientes. También la tienen las reglas propias.

| | De quién es |
| --- | --- |
| `memory.ip` | La IP (en IPv6, su red `/64`) |
| `memory.user` | El usuario de la sesión. `null` si no se sabe |
| `memory.client` | El cliente, con todos sus usuarios. `null` si no se sabe |
| `memory.key('correo', valor)` | Lo que tú definas |

| | |
| --- | --- |
| `get(nombre)` | `undefined` si no existe o ya venció |
| `set(nombre, valor, segundos)` | Cualquier cosa que quepa en JSON, hasta 2 KB |
| `add(nombre, cuánto, segundos)` | Suma de una sola vez y devuelve `{ total, expiresIn }`. Los segundos corren desde la primera: sumar no los alarga |
| `delete(nombre)` | |

- **Para contar usa `add`**: con `get` y `set`, dos solicitudes a la vez se pisan.
- Todo vence, a lo sumo en 30 días. Caben 50 variables por dueño y 200.000 por proyecto; al llenarse sale lo que vence antes.
- Se guarda cada minuto y al apagar: un corte de luz puede perder el último minuto. En un proyecto `private` no queda en disco.
- No guardes claves ni tokens: se ve en el panel.

En **Configuración → Memoria** se busca un dueño y se borra lo suyo; así se desbloquea a alguien por intentos. O `garita memory <proyecto> 300` y `garita forget <proyecto> key celular 300`.

## Límites

- 50 ms de JavaScript por función y 32 MB. Lo que hace Rust (abrir, cifrar, partir) no cuenta, hasta 2 segundos.
- 64 KB de código. El cuerpo completo cabe hasta el tamaño máximo del proyecto, o 32 MB si no tiene (más es un `413`); la respuesta, hasta 64 MB.
- Con `readResponse` se le pide a la app que no comprima.

## Si falla

Un error, o demorarse, depende del proyecto (**Configuración → Proyecto → Si algo falla**, o `on_failure` en su archivo):

| | `pass` (normal) | `reject` |
| --- | --- | --- |
| `onRequest` | Sigue la original, sin cambios | `503`, regla `code-failed` |
| `onResponse` | Sale la original | `502`: la app ya pudo haber hecho el trabajo |
| No se sabe de quién es la sesión | Sigue | `503`, regla `identity-failed` |

Si el código abre lo que manda la app, usa `reject`: con `pass`, un cuerpo sin abrir pasaría sin revisar.

## Ponerlo

En el panel, **Configuración → Código**: solo el dueño del servidor, con la verificación en dos pasos. Cada cambio queda en **Auditoría**, con quién fue y los renglones de antes y de después; cuánto tarda cada función, en **Reglas → Performance**. O en el servidor:

```sh
sudo garita script <proyecto> codigo.js       # revisa que esté bien escrito y lo pone
sudo garita script <proyecto> off
```

Vale desde la siguiente solicitud, sin reiniciar. Pruébalo primero en un proyecto que no sea el de producción.

## Que la app sepa que pasó por el WAF

Con `sign = true` en su archivo, el WAF le manda a la app `x-waf-secret` en cada solicitud (el mismo de [`identidad.md`](identidad.md)) y borra cualquier `x-waf-…` que venga de afuera. La app puede rechazar lo que no lo traiga.
