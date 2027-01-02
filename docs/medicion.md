# Cuánto detecta Garita

Medido en diciembre de 2026, con la app contestando 200 a todo. En inglés: [`measurement.md`](measurement.md).

**Ataques** = parte de los ataques que se rechazan. **Uso real** = parte de las solicitudes buenas que se rechazan por error.

| Muestras | Perfil | Ataques | Uso real |
|---|---|---|---|
| [WAF Comparison Project](https://github.com/openappsec/waf-comparison-project) (73.924 y 1.040.242) | de fábrica | 48,98 % → **99,88 %** | **0,080 %** |
| | cuerpo | 97,96 % → **99,88 %** | 0,087 % → **0,080 %** |
| [blazehttp](https://github.com/chaitin/blazehttp) (658 y 33.219) | de fábrica | 74,01 % → **96,66 %** | 0,06 % → **0,14 %** |
| | cuerpo | 91,19 % → **96,66 %** | 0,13 % → **0,14 %** |
| [GoTestWAF](https://github.com/wallarm/gotestwaf)\* (668 y 141) | cuerpo | 64,67 % → **97,75 %** | 0 % → **0 %** |

- **De fábrica**: un proyecto nuevo, sin tocar nada. Lo sospechoso del cuerpo se rechaza sin bloquear la IP. Antes solo se registraba, y así sigue en los proyectos que ya existían hasta que lo cambies.
- **cuerpo**: con "Ataques en los datos enviados" en Rechazar. Es como miden a los demás, y desde ahora lo mismo que de fábrica.
- La flecha va de la versión 1.21.0 a la siguiente.
- \* Sus mismas cargas, codificaciones y lugares, enviadas con un programa propio: no es la cifra que da GoTestWAF.

## Frente a otros

Con las muestras de WAF Comparison Project. Lo de los demás lo [publicaron sus autores](https://www.openappsec.io/post/best-waf-solutions-in-2026-real-world-comparison), que hacen open-appsec; aquí no se midió.

| WAF | Ataques | Uso real | Promedio |
|---|---|---|---|
| **Garita**, de fábrica | 99,88 % | 0,08 % | 99,9 |
| open-appsec, por defecto | 99,56 % | 0,99 % | 99,3 |
| F5 NGINX App Protect, por defecto | 91,01 % | 2,87 % | 94,1 |
| F5 BIG-IP Advanced WAF | 79,04 % | 2,89 % | 88,1 |
| AWS WAF, reglas administradas | 79,89 % | 6,05 % | 86,9 |
| ModSecurity, CRS 4.20 | 92,26 % | 18,64 % | 86,8 |
| Cloudflare, administradas y OWASP | 63,46 % | 0,06 % | 81,7 |
| Azure WAF, CRS 3.2 | 97,54 % | 54,41 % | 71,6 |
| Google Cloud Armor | 91,01 % | 57,00 % | 67,0 |

Promedio = el de ataques detenidos y uso real sin tocar.

## Lo que hay que saber antes de creerle

- Las reglas se mejoraron mirando los fallos en estas mismas muestras: en ataques que nadie ha visto detecta menos. La primera vez que se midió con GoTestWAF, antes de mirar sus fallos, detuvo el 77,10 %: esa es la cifra más parecida a lo que no se conoce.
- Cada muestra es una solicitud suelta desde otra IP. No mide los bloqueos, el máximo por minuto, los bots, la reputación ni el honeypot.
- Un detector no reemplaza actualizar la app ni validar lo que recibe.

## Fallas conocidas y escaneos reales

`node test/cves.mjs <binario>` manda la solicitud de cada falla de `/cve` a una app que sí tiene el programa, los escaneos que cayeron en honeypots y el uso normal de esos programas. Cada falla que pasa lleva escrito por qué: se ve igual que el uso normal, y se arregla actualizando.

- Lo que puede ser de la app (`MAYBE` en `src/rules.rs`) solo cuenta si ella responde que no existe.
- `known-address`, `known-flaw` y `known-header` empiezan registrando.

## Repetirlo

Las muestras no van en este repo.

```sh
cargo build --release
git clone --depth 1 https://github.com/chaitin/blazehttp /tmp/blazehttp
node test/blaze.mjs target/release/waf /tmp/blazehttp/testcases cuerpo detalle.json
node test/comparison.mjs target/release/waf cuerpo 5700 1 pasaron.json <muestras>/Malicious/*.json
WANT=stop node test/comparison.mjs target/release/waf cuerpo 5700 0.1 detenidas.json <muestras>/Legitimate/*.json
```

`detalle.json` dice qué regla actuó en cada una. Al cambiar una regla:

1. Lo nuevo sale de una familia de ataques, no de una sola muestra.
2. Ningún caso de uso real de `node test/attacks.mjs` puede caer.
3. `cargo test --release --lib cuanto_tarda -- --ignored --nocapture` dice cuáles reglas pesan más.
