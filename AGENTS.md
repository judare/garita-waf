# Para un agente

- Qué es y cómo se trabaja aquí: [`README.md`](README.md).
- **Crear o cambiar una regla propia** (JavaScript, sin compilar ni desplegar): [`docs/reglas-propias.md`](docs/reglas-propias.md).
- **Escribir el código de un proyecto** (`onRequest` y `onResponse`: abrir cuerpos cifrados, contar intentos, plantillas de error): [`docs/codigo.md`](docs/codigo.md). Un cambio ahí va también en `docs/project-code.md`. Pruébalo con `node test/around.mjs <binario>`.
- **Crear en una app la ruta que dice de quién es cada sesión** (`[identity]`): [`docs/identidad.md`](docs/identidad.md). Un cambio ahí va también en `docs/identity.md`.
- Una regla no puede afectar tráfico real: pruébala con casos buenos y malos, e instálala primero en `monitor`.
- **Medir cuánto detecta** y compararlo con otros: [`docs/medicion.md`](docs/medicion.md). Un cambio ahí va también en `docs/measurement.md`. Las cifras también están en `ui/src/vs/pages.ts` (las páginas `/vs/…` que comparan a Garita con otros). Tras tocar `src/rules.rs`, mídelo (`test/blaze.mjs`) y prueba las fallas conocidas (`test/cves.mjs`).
- **Cambiar una página del honeypot** (WordPress, phpMyAdmin…): [`honeypot/README.md`](honeypot/README.md).
- **Cambiar el panel** (textos, páginas, hojas): [`DESIGN.md`](DESIGN.md). Menos texto; lo que haya que explicar, en la "i".
- **Agregar o corregir un caso en `/brechas`** (incidentes públicos en Colombia): [`docs/brechas.md`](docs/brechas.md). Sin fuente pública no entra.
- **Manejar Garita desde un asistente de IA** (MCP): [`docs/mcp.md`](docs/mcp.md). Una acción nueva en `src/admin.rs` que sirva ahí va también en `src/cloud/mcp.rs`.
- **Las cuentas y la base de datos** (solo la toca `garita-cloud`, nunca un agente): [`docs/base-de-datos.md`](docs/base-de-datos.md). Un campo nuevo lleva su columna en `TABLES`. Pruébalo con `node test/db.mjs`.
- **Agregar un CVE, cambiar su ficha o su dibujo** (también las páginas públicas `/cve/…`): [`docs/fichas.md`](docs/fichas.md).
- El repo es genérico: ningún nombre, dominio ni IP de un proyecto en `src/`, `ui/`, `test/`, `docs/` ni `README.md`. La excepción es `brechas/`, que solo tiene casos ya públicos.
- No pruebes ataques contra producción: el WAF bloquea la IP en todos los proyectos. Usa `node test/attacks.mjs <binario>`.
- El panel está en español e inglés: todo texto nuevo va con `tr('español', 'english')` (`ui/src/lang.ts`); si lo manda el servidor, su traducción va en `ui/src/server.ts` (`node test/lang.mjs`). Un cambio en `docs/reglas-propias.md` va también en `docs/custom-rules.md`.
