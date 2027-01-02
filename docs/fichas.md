# Fichas de fallas (CVE, CWE y técnicas)

Al tocar un `CVE-…`, un `CWE-…` o un `T…` en el panel se abre su ficha: la explicación de Garita, y debajo lo que dice la fuente oficial, en inglés.

- `flaws`: una fila por ficha. `name` y `about_es`/`about_en` son nuestros; lo demás es de la fuente y se actualiza solo: [NVD](https://nvd.nist.gov) y [CWE](https://cwe.mitre.org) cada 7 días, [ATT&CK](https://attack.mitre.org) cada 30.
- `signs`: con qué se reconoce cada una. Solo le ponen nombre a un ataque ya visto: no detectan ni bloquean.

Sin base de datos vale `src/cloud/catalog.json`, con el que también se llena la base la primera vez.

## Agregar un CVE, sin publicar una versión

```json
{
  "id": "CVE-2021-41773",
  "name": "Apache 2.4.49",
  "about": { "es": "Qué falla es, en una frase.", "en": "What flaw it is, in one sentence." },
  "pattern": "\\/cgi-bin\\/(?:\\.%2e\\/){2,}",
  "flags": "i",
  "examples": ["GET /cgi-bin/.%2e/.%2e/.%2e/bin/sh"]
}
```

`garita-cloud flaw huella.json` la revisa y la guarda; el panel la usa a los 5 minutos, al volver a abrirlo. Lee `db.url` de `/etc/garita`: va con `sudo`.

- `pattern` es una expresión de JavaScript. Se prueba en `MÉTODO url`, `encabezado: valor` y el cuerpo.
- No entra si no reconoce sus `examples`, si casa con una solicitud normal, si se demora con un texto largo o si NVD no conoce el CVE.
- Si dos reconocen lo mismo, gana la de `place` menor.

## Poner al día la semilla

`garita-cloud flaws src/cloud/catalog.json` le pregunta a las fuentes (unos 10 minutos: NVD deja 5 solicitudes cada 30 segundos). Después, `node test/explain.mjs`.
