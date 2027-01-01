# Las páginas del honeypot

Lo que ve quien ataca. Cada una es un HTML suelto, con su CSS adentro: ábrela con el navegador para verla y cámbiala aquí. Van dentro del programa: un cambio sale al compilar (`src/decoy.rs`). También salen en el panel, al reproducir una visita (`ui/src/pages/HoneypotReplay.tsx`), que llena el usuario y la clave.

| Carpeta | Qué imita |
|---|---|
| `wordpress` | La entrada y el escritorio |
| `phpmyadmin`, `adminer` | La entrada a la base, y el inicio |
| `jenkins`, `grafana` | La entrada |
| `admin` | Un panel cualquiera: entrada e inicio |
| `php` | `phpinfo()`, un error de MySQL y una consola |
| `nginx` | 404, portada y carpeta abierta |
| `api` | Swagger y GraphiQL |
| `router` | La entrada de un router y su estado |
| `vpn` | Fortinet, Cisco y Outlook: la entrada, y lo que hay adentro |
| `files` | Los archivos que buscan: `vercel.json`, `.env`, `config.js`, `terraform.tfstate`… |

## Lo que se cambia al mostrarlas

Los datos de muestra se reemplazan por los de cada visitante, así nadie recibe la misma página:

- `www.example.com`: el dominio. `web-f00d`: el nombre del servidor.
- `f00dfeed` y `00000000feedface00000000feedface`: números al azar.
- `6.8.2`, `8.1.27`, `8.0.36`, `5.15.0-105-generic #115`: versiones de WordPress, PHP, MySQL y el sistema.
- `<!--wrong …-->`: sale solo si la clave no era.
- `<!--row …-->`: una fila por usuario, con `{{id}}`, `{{email}}` y `{{role}}`. Lo que hay entre `<!--sample-->` y `<!--/sample-->` es de muestra y se quita.
- `<!--hint-->`: la nota para una IA.

## Los archivos (`files`)

Son plantillas de texto, una carpeta por señuelo. `src/templates.rs` dice en qué rutas sale cada una (`FILES`) y llena lo que va entre `{{…}}`:

| Se escribe | Queda |
|---|---|
| `{{host}}` | El dominio |
| `{{key db 14}}` | Una llave señuelo, con 14 letras después de la marca: si alguien la usa, Garita avisa |
| `{{key aws 10 AKIA}}` | Lo mismo, y empieza por `AKIA` |
| `{{mixed app 43}}`, `{{hex build 7}}` | Letras y números al azar; solo hexadecimal |
| `{{number net 20}}`, `{{number port 20 10}}` | De 0 a 19; de 10 a 29 |
| `{{lines gcp 24 64 \n}}` | 24 renglones de 64, unidos por `\n` |
| `{{mysql}}`, `{{hint}}`, `{{private}}` | La versión de MySQL, la nota para una IA y la palabra `PRIVATE` |

- El mismo nombre da siempre lo mismo al mismo visitante: `{{key db 14}}` es la misma clave en el `.env` y en el `docker-compose.yml`.
- La extensión dice de qué tipo se entrega: `.json`, `.js`, `.xml`; lo demás, como texto.
- Para agregar uno: crea el archivo y ponlo en `FILES`. `cargo test templates` avisa si falta, si no se llenó o si el JSON no se lee.

## La nota para una IA

Un comentario que una persona no ve. Pide sumar dos números escritos con letras y abrir `/session/<visitante>/<suma>`. Un programa que recoge enlaces no hace la cuenta; una IA sí puede. Quien la resuelve queda marcado, con lo que tardó: en menos de un minuto, "Parece una IA"; después, "Quizá". Es un indicio: una persona que lea el código también puede, y hay IA que no hacen caso. No pide nada que haga daño.

## Reglas

- Nada de lo que mandan vuelve en la página.
- Ningún dato, correo ni clave es de verdad.
- Sin archivos de afuera ni código que se conecte a algo. Los logos salen de [Simple Icons](https://simpleicons.org) (CC0).
- Solo las ve quien ataca. Una persona en una IP bloqueada ve un 503.
