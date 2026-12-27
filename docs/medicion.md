# Cuánto detecta Garita

Medido en diciembre de 2026, con la app contestando 200 a todo. En inglés: [`measurement.md`](measurement.md).

**Ataques** = parte de los ataques que se rechazan. **Uso real** = parte de las solicitudes buenas que se rechazan por error.

| Muestras | Perfil | Ataques | Uso real |
|---|---|---|---|
| [WAF Comparison Project](https://github.com/openappsec/waf-comparison-project) (73.924 y 1.040.242) | cuerpo | 70,41 % → **97,96 %** | 6,31 %* → **0,087 %** |
| | de fábrica | 48,98 % | |
| [blazehttp](https://github.com/chaitin/blazehttp) (658 y 33.219) | cuerpo | 53,50 % → **91,19 %** | 5,11 % → **0,13 %** |
| | de fábrica | 48,18 % → **74,01 %** | 4,48 % → **0,06 %** |
| [GoTestWAF](https://github.com/wallarm/gotestwaf) (249 y 94) | cuerpo | 44,18 % → **65,86 %** | 2,13 % → **0 %** |

- **De fábrica**: lo sospechoso del cuerpo solo se registra. Por eso detiene mucho menos: la mitad de estos ataques va ahí.
- **cuerpo**: además, "Ataques en los datos enviados" en Rechazar. Es como miden a los demás.
- La flecha va de la versión 1.11.1 a la siguiente.
- \* Con 1 de cada 10 solicitudes reales; lo demás, con todas.

## Frente a otros

Con las muestras de WAF Comparison Project. Lo de los demás lo [publicaron sus autores](https://www.openappsec.io/post/best-waf-solutions-in-2026-real-world-comparison), que hacen open-appsec; aquí no se midió.

| WAF | Ataques | Uso real | Promedio |
|---|---|---|---|
| open-appsec, por defecto | 99,56 % | 0,99 % | 99,3 |
| **Garita**, cuerpo | 97,96 % | 0,09 % | 98,9 |
| F5 NGINX App Protect, por defecto | 91,01 % | 2,87 % | 94,1 |
| F5 BIG-IP Advanced WAF | 79,04 % | 2,89 % | 88,1 |
| AWS WAF, reglas administradas | 79,89 % | 6,05 % | 86,9 |
| ModSecurity, CRS 4.20 | 92,26 % | 18,64 % | 86,8 |
| Cloudflare, administradas y OWASP | 63,46 % | 0,06 % | 81,7 |
| Azure WAF, CRS 3.2 | 97,54 % | 54,41 % | 71,6 |
| Google Cloud Armor | 91,01 % | 57,00 % | 67,0 |

Promedio = el de ataques detenidos y uso real sin tocar.

## Lo que hay que saber antes de creerle

- Las reglas se mejoraron mirando los fallos en blazehttp y en WAF Comparison Project: en ataques que nadie ha visto detecta menos. GoTestWAF es la medida más independiente.
- No detecta inyección de MongoDB escrita como JavaScript suelto ni inyección en correos: lo que falta en GoTestWAF es sobre todo eso.
- Cada muestra es una solicitud suelta desde otra IP. No mide los bloqueos, el máximo por minuto, los bots, la reputación ni el honeypot.
- Un detector no reemplaza actualizar la app ni validar lo que recibe.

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
