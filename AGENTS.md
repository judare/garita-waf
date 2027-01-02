# Para un agente

- Qué es y cómo se trabaja aquí: [`README.md`](README.md).
- **Crear o cambiar una regla propia** (JavaScript, sin compilar ni desplegar): [`docs/reglas-propias.md`](docs/reglas-propias.md).
- **Escribir el código de un proyecto** (`onRequest` y `onResponse`: abrir cuerpos cifrados, contar intentos, plantillas de error): [`docs/codigo.md`](docs/codigo.md). Un cambio ahí va también en `docs/project-code.md`. Pruébalo con `node test/around.mjs <binario>`.
- **Crear en una app la ruta que dice de quién es cada sesión** (`[identity]`): [`docs/identidad.md`](docs/identidad.md). Un cambio ahí va también en `docs/identity.md`.
- Una regla no puede afectar tráfico real: pruébala con casos buenos y malos, e instálala primero en `monitor`.
- **Medir cuánto detecta** y compararlo con otros: [`docs/medicion.md`](docs/medicion.md). Un cambio ahí va también en `docs/measurement.md`. Tras tocar `src/rules.rs`, mídelo (`test/blaze.mjs`) y prueba las fallas conocidas (`test/cves.mjs`).
- **Cambiar una página del honeypot** (WordPress, phpMyAdmin…): [`honeypot/README.md`](honeypot/README.md).
- El repo es público y genérico: ningún nombre, dominio ni IP de un proyecto en `src/`, `test/`, `docs/` ni `README.md`.
- No pruebes ataques contra producción: el WAF bloquea la IP en todos los proyectos. Usa `node test/attacks.mjs <binario>`.
- El panel y el cloud viven en otro repo, privado, que usa este como librería: un cambio en algo `pub`, en `src/wire.rs` o en lo que contesta `src/admin.rs` también los afecta. Un cambio en `docs/reglas-propias.md` va también en `docs/custom-rules.md`.
