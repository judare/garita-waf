# La base de datos del cloud

Garita tiene tres partes, y solo una se conecta a la base:

| Parte | Qué es | Dónde guarda |
| --- | --- | --- |
| **Agente** (`waf`) | En cada servidor. Decide solo | En su servidor. No conoce la base |
| **Back del cloud** (`garita-cloud`) | Cuentas, conexión con los agentes y la API del panel | **MySQL 8** |
| **Panel** (`ui/`) | Lo que se ve en el navegador | Le pregunta todo al back |

## Conectarla

```sql
CREATE DATABASE garita;
CREATE USER garita@localhost IDENTIFIED BY '…';
GRANT ALL ON garita.* TO garita@localhost;
```

1. La dirección, en `/etc/garita/db.url` (de root, modo 600): `mysql://garita:CLAVE@localhost/garita?socket=/var/run/mysqld/mysqld.sock`. La conexión no lleva TLS: la base va en la misma máquina.
2. `sudo systemctl edit garita-cloud`, para que el servicio la reciba:

   ```ini
   [Unit]
   After=mysql.service
   [Service]
   LoadCredential=db.url:/etc/garita/db.url
   ```
3. Reinicia `garita-cloud`.

Sin `db.url`, todo queda en archivos en `data_dir`, como siempre.

## La mudanza

Al arrancar con base por primera vez, crea las tablas, mete lo que había en los archivos, lo vuelve a leer y lo compara. Si algo quedó distinto, lo deshace y no arranca. Los archivos no se borran: sirven para volver a la versión anterior, pero ya no se leen (`imports` dice cuáles pasaron).

Para ensayarla sin tocar lo que corre: `garita-cloud move garita.toml`, con una copia de `data_dir` y otra base (`CREDENTIALS_DIRECTORY` = la carpeta de ese `db.url`).

## Las tablas

| Tabla | Qué tiene |
| --- | --- |
| `users` | Las cuentas. De la contraseña, su hash |
| `workspaces` | Los servidores de cada cuenta, con sus proyectos adentro. De la llave, su sha256 |
| `members`, `invites` | Quién más entra a un proyecto |
| `alert_mails` | Otros correos que reciben los avisos de un proyecto, y si ya aceptaron |
| `sessions`, `mcp_keys` | Sesiones y llaves de MCP, por su sha256 |
| `icons`, `pictures` | La foto de cada proyecto |
| `lessons`, `suggestions`, `choices` | Lo que cuentan los honeypots y las reglas que salieron de ahí |
| `places` | Redes con el país corregido |
| `flaws`, `signs` | [Las fichas y sus huellas](fichas.md) |

Las listas públicas que se descargan (reputación, ubicación) siguen en archivos: se vuelven a bajar solas.

- Lo que se usa vive en memoria; cada cambio se escribe antes de responder, en una transacción. Si la base se cae, lo que ya hay se sigue viendo y lo que no se pudo guardar da error.
- **Solo un `garita-cloud` por base**, y nada más escribe en las tablas de cuentas: un cambio hecho a mano se lee al reiniciar. Las de fichas sí se pueden tocar: se releen cada 5 minutos.
- Un campo nuevo en `User`, `Agent`… lleva su columna en `TABLES`, y la columna se agrega a mano en las bases que ya existen (`ALTER TABLE`).

Probarla: `node test/db.mjs <garita-cloud> <carpeta de mysql>` y `node test/cloud.mjs <waf> <garita-cloud> <carpeta de mysql>`.
