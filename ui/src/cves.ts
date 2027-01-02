import SCORES from './cveScores.json'
import { tr } from './lang'

/**
 * La falla exacta que probaba una solicitud, por su huella: una ruta o un texto que solo usa ese ataque. Lo que sirve
 * para muchas fallas (`../`, `{{7*7}}`) no va aquí. Se busca en `MÉTODO url`, `encabezado: valor` y el body, crudos y
 * ya decodificados; gana la primera. Una nueva necesita su calificación: `node test/cve-scores.mjs`.
 */
const CVES: [cve: string, name: string, sign: RegExp, about: string][] = [
  ['CVE-2025-55182', 'React2Shell', /"status"\s{0,5}:\s{0,5}"resolved_model"|\$\d{1,4}:(?:\w{1,30}:){0,4}(?:constructor|__proto__)\b/, tr('Next.js y React convierten en código lo que llega en un formulario. Una sola solicitud, sin iniciar sesión, toma el servidor.', 'Next.js and React turn what arrives in a form into code. A single request, with no login, takes over the server.')],
  ['CVE-2021-44228', 'Log4Shell', /\$\{jndi:|\$\{(?:lower|upper|::-|env:)[^\n]{0,60}\}?[^\n]{0,80}(?:ldap|rmi|dns)[^\n]{0,20}:\/\//i, tr('Log4j, que escribe los registros de muchas apps Java, baja y corre un programa si el texto trae ${jndi:…}. Basta con que lo registre.', 'Log4j, which writes the logs of many Java apps, downloads and runs a program if the text holds ${jndi:…}. Logging it is enough.')],
  ['CVE-2022-42889', 'Text4Shell', /\$\{(?:script:[a-z]|url:utf|dns:address)/i, tr('Una librería de textos de Java corre lo que venga en ${script:…}.', 'A Java text library runs whatever comes in ${script:…}.')],
  ['CVE-2014-6271', 'Shellshock', /\(\)\s{0,5}\{\s{0,5}:;\s{0,5}\}\s{0,5};/, tr('Bash corre lo que venga después de una función escrita en un encabezado. Afecta páginas viejas en /cgi-bin/.', 'Bash runs whatever follows a function written in a header. It affects old pages in /cgi-bin/.')],
  ['CVE-2022-22965', 'Spring4Shell', /class\.module\.classLoader/i, tr('En apps Spring sobre Tomcat, los campos de un formulario cambian ajustes internos y dejan una página para controlar el servidor.', 'On Spring apps over Tomcat, form fields change inner settings and leave a page to control the server.')],
  ['CVE-2022-22963', 'Spring Cloud Function', /\/functionRouter\b|spring\.cloud\.function\.routing-expression/i, tr('Spring Cloud Function corre como código un encabezado que debía decir a dónde mandar la solicitud.', 'Spring Cloud Function runs as code a header meant to say where to send the request.')],
  ['CVE-2022-22947', 'Spring Cloud Gateway', /\/actuator\/gateway\/(?:routes|refresh)/i, tr('Con el panel interno abierto, se crea una ruta falsa en Spring Cloud Gateway que corre código.', 'With the internal panel open, a fake route created in Spring Cloud Gateway runs code.')],
  ['CVE-2017-9841', 'PHPUnit', /\/eval-stdin\.php/i, tr('Un archivo de pruebas de PHPUnit que quedó publicado corre el PHP que le manden.', 'A PHPUnit test file left public runs any PHP sent to it.')],
  ['CVE-2024-4577', 'PHP-CGI', /%ad(?:d|s)?[^\n]{0,20}(?:allow_url_include|auto_prepend_file|cgi\.force_redirect)/i, tr('En Windows, PHP confunde un carácter raro con un guion y acepta opciones que le hacen correr código.', 'On Windows, PHP mistakes an odd character for a dash and accepts options that make it run code.')],
  ['CVE-2012-1823', 'PHP-CGI', /\?[^\n]{0,20}-d[+\s]{0,3}(?:allow_url_include|auto_prepend_file|safe_mode)/i, tr('Un PHP viejo toma la dirección de la página como opciones del programa, y con ellas corre código.', 'An old PHP takes the page address as program options, and runs code with them.')],
  ['CVE-2026-109618', 'PHP2Shell', /\bPHP_SESSION_UPLOAD_PROGRESS\b/, tr('Al quedarse sin memoria, PHP deja a medias la solicitud y usa memoria sin limpiar. Aquí se provoca con el avance de subida de archivos.', 'When it runs out of memory, PHP leaves the request half done and uses uncleaned memory. Here it is triggered through upload progress.')],
  ['CVE-2021-42013', 'Apache', /^[A-Z]+ \/[^\s?]{0,40}%%32%65/im, tr('El arreglo de la falla anterior de Apache 2.4.49 quedó incompleto: con doble disfraz se leen archivos y se corren comandos.', 'The fix for the earlier Apache 2.4.49 flaw was incomplete: with double encoding, files are read and commands run.')],
  ['CVE-2021-41773', 'Apache', /^[A-Z]+ \/(?:cgi-bin|icons)\/(?:\.%2e|%2e\.|%2e%2e)/im, tr('Apache 2.4.49 deja subir de carpeta con puntos disfrazados: se leen archivos y, con CGI, se corren comandos.', 'Apache 2.4.49 lets encoded dots climb folders: files are read and, with CGI, commands run.')],
  ['CVE-2026-142748', 'ASP.NET', /\/\([a-z]\([^)\n]{0,80}\)\)\/[^\n]{0,200}[\u201c\u201d\u2028\u2029]/i, tr('Un texto metido en la ruta termina dentro de la página que .NET compila, y corre como código.', 'Text slipped into the path ends up in the page .NET compiles, and runs as code.')],
  ['CVE-2025-53770', 'SharePoint', /\/_layouts\/1[56]\/ToolPane\.aspx/i, tr('SharePoint instalado en la empresa abre datos sin revisarlos, y eso corre código sin iniciar sesión.', 'On-premises SharePoint opens data without checking it, which runs code with no login.')],
  ['CVE-2021-34473', 'ProxyShell · Exchange', /\/autodiscover\/autodiscover\.json[^\n]{0,80}(?:@|powershell|mapi)/i, tr('La dirección engaña a Exchange para llegar a partes internas sin clave. Es el primer paso de ProxyShell.', 'The address tricks Exchange into reaching internal parts with no password. It is the first step of ProxyShell.')],
  ['CVE-2021-26855', 'ProxyLogon · Exchange', /X-BEResource|X-AnonResource-Backend/i, tr('Una cookie hace que Exchange pida cosas a su propio nombre, y así se entra a los correos sin clave.', 'A cookie makes Exchange ask for things in its own name, which opens mailboxes with no password.')],
  ['CVE-2025-29927', 'Next.js', /x-middleware-subrequest/i, tr('Un encabezado interno hace creer a Next.js que ya revisó el permiso, y se entra a páginas privadas.', 'An internal header makes Next.js believe access was already checked, and private pages open.')],
  ['CVE-2025-30208', 'Vite', /^[A-Z]+ \/[^\n]{1,200}\?(?:import&)?raw\?\?/im, tr('Un final raro en la dirección se salta la lista de carpetas permitidas de Vite y lee cualquier archivo.', 'An odd ending in the address skips the allowed folders of Vite and reads any file.')],
  ['CVE-2026-140097', 'Vite', /__vite-(?:browser-external|optional-peer-dep)/, tr('Un servidor de desarrollo de Vite abierto a internet mete en su código datos que llegan en la solicitud.', 'A Vite dev server open to the internet puts data from the request inside its own code.')],
  ['CVE-2026-42271', 'LiteLLM', /^[A-Z]+ \/+mcp-rest\/test\//im, tr('Dos rutas de prueba de LiteLLM corren el comando que les manden. Sirven para robar las llaves de IA.', 'Two LiteLLM test routes run any command sent to them. They are used to steal AI keys.')],
  ['CVE-2025-3248', 'Langflow', /\/api\/v1\/validate\/code\b/i, tr('Langflow revisa el código que le mandan corriéndolo, sin pedir inicio de sesión.', 'Langflow checks the code it is sent by running it, with no login.')],
  ['CVE-2022-47945', 'ThinkPHP', /^[A-Z]+ \/(?:public\/)?(?:index\.php)?\?(?:[^\n]{0,80}&)?lang=[^\n&]{0,80}(?:pearcmd|\.\.\/)/im, tr('El idioma que se pide en la dirección se usa como nombre de archivo, y termina corriendo código.', 'The language asked for in the address is used as a file name, and ends up running code.')],
  ['CVE-2018-20062', 'ThinkPHP', /invokefunction|think\\(?:app|request|container)/i, tr('La dirección escoge qué función de PHP correr, incluso las que lanzan comandos.', 'The address picks which PHP function to run, even the ones that launch commands.')],
  ['CVE-2021-3129', 'Laravel Ignition', /\/_ignition\/execute-solution/i, tr('La página de errores de Laravel, en modo de pruebas, escribe archivos que después corren código.', 'The Laravel error page, in debug mode, writes files that later run code.')],
  ['CVE-2018-7600', 'Drupal', /element_parents=account|\bmail\[(?:#|%23)(?:post_render|markup|type)/i, tr('Drupal corre funciones escondidas en los campos de un formulario, sin iniciar sesión.', 'Drupal runs functions hidden in form fields, with no login.')],
  ['CVE-2023-23752', 'Joomla', /\/api\/(?:index\.php\/)?v1\/config\/application\?[^\n]{0,20}public=true/i, tr('Un parámetro en la dirección hace que Joomla entregue su configuración, con la clave de la base.', 'A parameter in the address makes Joomla hand over its settings, database password included.')],
  ['CVE-2020-25213', 'WP File Manager', /wp-file-manager\/lib\/php\/connector\.minimal\.php/i, tr('Este complemento de WordPress deja subir un archivo PHP sin clave, y con eso se controla el sitio.', 'This WordPress plugin lets anyone upload a PHP file with no password, which controls the site.')],
  ['CVE-2026-63030', 'wp2shell · WordPress', /\/wp-json\/batch\/v1\b|[?&]rest_route=(?:\/|%2f)batch(?:\/|%2f)v1\b/i, tr('WordPress 6.9 a 7.0.1 confunde las solicitudes que llegan en grupo, y con eso se corre código sin iniciar sesión.', 'WordPress 6.9 to 7.0.1 mixes up requests that arrive in a batch, and that runs code without signing in.')],
  ['CVE-2026-19598', 'Pods · WordPress', /\/admin-ajax\.php\?(?=[^\n]{0,200}action=pods_admin)(?=[^\n]{0,200}meta-box-loader)/i, tr('El complemento Pods anota que no hay permiso, pero sigue: cualquiera crea un administrador de WordPress.', 'The Pods plugin notes that permission is missing but carries on: anyone can create a WordPress administrator.')],
  ['CVE-2020-11514', 'Rank Math · WordPress', /\/rankmath\/v1\/updateMeta\b/i, tr('El complemento Rank Math deja cambiar datos internos sin iniciar sesión, hasta volver administrador a un usuario.', 'The Rank Math plugin lets anyone change internal data without signing in, even making a user an administrator.')],
  ['CVE-2026-4020', 'Gravity SMTP · WordPress', /\/gravitysmtp\/v1\/tests\/mock-data\b/i, tr('Una página de prueba del complemento Gravity SMTP muestra su configuración a cualquiera.', 'A test page of the Gravity SMTP plugin shows its settings to anyone.')],
  ['CVE-2024-29895', 'Cacti', /\/cmd_realtime\.php\?[^\n]{0,80}(?:[;|&`]|%26|%3b|%7c)/i, tr('Una versión en desarrollo de Cacti corre como comando lo que llegue en la dirección.', 'A development version of Cacti runs whatever arrives in the address as a command.')],
  ['CVE-2023-49103', 'ownCloud', /\/graphapi\/[^\n]{0,80}GetPhpInfo\.php/i, tr('Una página de prueba de ownCloud muestra sus variables de entorno, con la clave del administrador.', 'An ownCloud test page shows its environment variables, admin password included.')],
  ['CVE-2022-46169', 'Cacti', /\/remote_agent\.php\?[^\n]{0,40}action=polldata/i, tr('Cacti corre comandos que llegan en la dirección si se finge ser un servidor conocido.', 'Cacti runs commands from the address when the sender pretends to be a known server.')],
  ['CVE-2023-38646', 'Metabase', /\/api\/setup\/validate\b/i, tr('La instalación de Metabase deja una llave a la vista, y con ella se corren comandos sin iniciar sesión.', 'The Metabase setup leaves a token in sight, and with it commands run with no login.')],
  ['CVE-2021-41277', 'Metabase', /\/api\/geojson\?url=(?:file|http)/i, tr('El mapa propio de Metabase abre cualquier dirección, incluso los archivos del servidor.', 'The custom map in Metabase opens any address, even files on the server.')],
  ['CVE-2021-43798', 'Grafana', /\/public\/plugins\/[^\s/]{1,40}\/(?:\.\.|%2e)/i, tr('La carpeta de complementos de Grafana deja subir de carpeta y leer archivos del servidor.', 'The Grafana plugins folder lets them climb folders and read files on the server.')],
  ['CVE-2024-36401', 'GeoServer', /valueReference[^\n]{0,20}exec\(\s{0,3}java/i, tr('GeoServer corre como código el nombre de un campo que llega en la consulta.', 'GeoServer runs as code the name of a field that comes in the query.')],
  ['CVE-2022-26134', 'Confluence', /^[A-Z]+ \/(?:\$|%24)(?:\{|%7b)[^\n]{0,300}(?:java\.lang|getRuntime|ServletActionContext)/im, tr('Confluence corre como código lo que venga escrito en la dirección, sin iniciar sesión.', 'Confluence runs as code whatever is written in the address, with no login.')],
  ['CVE-2023-22515', 'Confluence', /\/setup\/setupadministrator(?:-start)?\.action|bootstrapStatusProvider\.applicationConfig\.setupComplete/i, tr('Se vuelve a abrir la instalación de Confluence y se crea un administrador nuevo.', 'The Confluence setup is opened again and a new administrator is created.')],
  ['CVE-2017-5638', 'Struts', /^content-type: [^\n]{0,40}[%$]\{[^\n]{0,800}(?:ognl|multipart)/im, tr('Struts corre como código el tipo de contenido cuando da un error al subir archivos.', 'Struts runs the content type as code when an upload fails.')],
  ['CVE-2017-12615', 'Tomcat', /^PUT \/[^\s?]{1,120}\.jsp(?:\/|%20|::\$DATA)/im, tr('Tomcat en Windows deja subir una página JSP con PUT, y al abrirla corre.', 'Tomcat on Windows lets anyone upload a JSP page with PUT, and it runs when opened.')],
  ['CVE-2020-14882', 'WebLogic', /\/console\/(?:css|images)\/%(?:25)?2e%(?:25)?2e/i, tr('Unos puntos disfrazados abren la consola de WebLogic sin clave, y desde ahí se corre código.', 'Encoded dots open the WebLogic console with no password, and code runs from there.')],
  ['CVE-2017-10271', 'WebLogic', /\/wls-wsat\/\w/i, tr('Un XML mandado a WebLogic crea objetos de Java que corren comandos.', 'An XML sent to WebLogic creates Java objects that run commands.')],
  ['CVE-2019-2725', 'WebLogic', /\/_async\/AsyncResponseService/i, tr('Otro servicio de WebLogic abre un XML sin revisarlo y corre comandos, sin iniciar sesión.', 'Another WebLogic service opens an XML without checking it and runs commands, with no login.')],
  ['CVE-2024-27198', 'TeamCity', /\?jsp=\/app\/rest\//i, tr('Un truco en la dirección salta el inicio de sesión de TeamCity y deja crear un administrador.', 'A trick in the address skips the TeamCity login and lets them create an administrator.')],
  ['CVE-2024-1709', 'ScreenConnect', /\/SetupWizard\.aspx\/./i, tr('Una barra de más vuelve a abrir la instalación de ScreenConnect, y se crea un administrador.', 'One extra slash opens the ScreenConnect setup again, and an administrator is created.')],
  ['CVE-2021-21972', 'VMware vCenter', /\/vropspluginui\/rest\/services\/uploadova/i, tr('Un complemento de vCenter recibe archivos sin pedir clave, y con uno se controla el servidor.', 'A vCenter plugin takes files with no password, and one of them controls the server.')],
  // VPN y equipos de red
  ['CVE-2018-13379', 'FortiOS', /\/remote\/fgt_lang\b/i, tr('La VPN de Fortinet entrega archivos internos, con usuarios y claves de quienes están conectados.', 'The Fortinet VPN hands over internal files, with the users and passwords of those connected.')],
  ['CVE-2024-3400', 'PAN-OS', /SESSID=[^\n;]{0,20}\.\.\//i, tr('El firewall de Palo Alto crea un archivo con el nombre que llega en una cookie, y ese nombre corre como comando.', 'The Palo Alto firewall creates a file named after a cookie, and that name runs as a command.')],
  ['CVE-2023-4966', 'CitrixBleed', /\/oauth\/idp\/\.well-known\/openid-configuration/i, tr('Un encabezado muy largo hace que Citrix devuelva pedazos de su memoria, con sesiones abiertas.', 'A very long header makes Citrix return pieces of its memory, with open sessions.')],
  ['CVE-2019-19781', 'Citrix', /\/vpns?\/(?:\.\.|%2e%2e)\/vpns\//i, tr('Citrix deja subir de carpeta hasta sus programas internos, y con ellos se corren comandos.', 'Citrix lets them climb folders up to its internal programs, which then run commands.')],
  ['CVE-2024-21887', 'Ivanti', /\/api\/v1\/totp\/user-backup-code\/(?:\.\.|%2e)/i, tr('La VPN de Ivanti corre comandos que llegan en la dirección. Suele ir con otra falla que salta la clave.', 'The Ivanti VPN runs commands from the address. It usually comes with another flaw that skips the password.')],
  ['CVE-2019-11510', 'Pulse Secure', /\/dana-na\/(?:\.\.|%2e%2e)\/dana\/html5acc/i, tr('La VPN de Pulse entrega cualquier archivo, con claves guardadas, sin iniciar sesión.', 'The Pulse VPN hands over any file, saved passwords included, with no login.')],
  ['CVE-2024-24919', 'Check Point', /\/clients\/MyCRL\b/i, tr('La VPN de Check Point deja leer archivos internos, como las claves cifradas de sus usuarios.', 'The Check Point VPN lets them read internal files, such as the password hashes of its users.')],
  ['CVE-2020-3452', 'Cisco ASA', /\/\+CSCOT\+\/(?:translation-table|oem-customization)\?/i, tr('El firewall de Cisco deja leer archivos de su página de VPN sin iniciar sesión.', 'The Cisco firewall lets them read files of its VPN page with no login.')],
  ['CVE-2023-20198', 'Cisco IOS XE', /\/%25?77ebui_wsma|\/webui\/logoutconfirm\.html\?logon_hash/i, tr('La página de administración de Cisco deja crear un usuario con todos los permisos, sin clave.', 'The Cisco admin page lets them create a user with full rights, with no password.')],
  ['CVE-2020-5902', 'F5 BIG-IP', /\/tmui\/login\.jsp\/\.\.;\//i, tr('Un punto y coma en la dirección salta la clave de F5 y abre páginas que corren comandos.', 'A semicolon in the address skips the F5 password and opens pages that run commands.')],
  ['CVE-2022-1388', 'F5 BIG-IP', /\/mgmt\/tm\/util\/bash\b/i, tr('Un truco con los encabezados salta la clave de F5 y deja correr comandos como administrador.', 'A header trick skips the F5 password and lets them run commands as an administrator.')],
  ['CVE-2022-30525', 'Zyxel', /\/ztp\/cgi-bin\/handler\b/i, tr('El firewall de Zyxel corre comandos que llegan en un ajuste, sin iniciar sesión.', 'The Zyxel firewall runs commands that come inside a setting, with no login.')],
  // routers y cámaras
  ['CVE-2018-10562', 'Routers GPON', /\/GponForm\/diag_Form/i, tr('La prueba de ping de estos routers corre cualquier comando. Lo usan para sumarlos a redes de bots.', 'The ping test of these routers runs any command. It is used to add them to botnets.')],
  ['CVE-2023-1389', 'TP-Link Archer', /\/cgi-bin\/luci\/?;stok=[^\n/]{0,40}\/locale/i, tr('El ajuste de país de este router corre comandos, sin clave. Lo usan las redes de bots.', 'The country setting of this router runs commands, with no password. Botnets use it.')],
  ['CVE-2024-3721', 'TBK DVR', /___S_O_S_T_R_E_A_MAX___/, tr('Grabadoras de cámaras TBK que corren el comando que venga en la dirección. Lo usan las redes de bots.', 'TBK camera recorders that run any command in the address. Botnets use it.')],
  ['CVE-2016-20016', 'MVPower DVR', /^GET \/shell\?(?:cd|cat|id|ls|wget|busybox|uname|echo|rm|%63%64)\b/im, tr('Grabadoras de cámaras con una página /shell que corre cualquier comando, sin clave.', 'Camera recorders with a /shell page that runs any command, with no password.')],
  ['CVE-2017-17215', 'Huawei HG532', /\/ctrlt\/DeviceUpgrade_1/i, tr('La actualización de este router de Huawei corre comandos que llegan en la solicitud.', 'The update service of this Huawei router runs commands that come in the request.')],
  ['CVE-2014-8361', 'Realtek', /\/(?:picsdesc|wanipcn)\.xml\b/i, tr('Un servicio de red de equipos con chip Realtek corre comandos. Lo usan las redes de bots.', 'A network service on devices with a Realtek chip runs commands. Botnets use it.')],
  ['CVE-2015-2051', 'D-Link', /^soapaction: [^\n]{0,80}purenetworks\.com\/HNAP1\/[^\n]{0,60}[`;|$]/im, tr('Un encabezado de administración de routers D-Link corre comandos, sin clave.', 'An admin header on D-Link routers runs commands, with no password.')],
  ['CVE-2020-25078', 'D-Link', /^[A-Z]+ \/config\/getuser(?:\?index=|$)/im, tr('Una dirección de estas cámaras D-Link entrega la clave del administrador.', 'An address on these D-Link cameras hands over the admin password.')],
  ['CVE-2021-36260', 'Hikvision', /\/SDK\/webLanguage\b/i, tr('El ajuste de idioma de cámaras Hikvision corre comandos, sin clave.', 'The language setting of Hikvision cameras runs commands, with no password.')],
  ['CVE-2017-7921', 'Hikvision', /[?&]auth=YWRtaW46MTEK/, tr('Una clave fija en la dirección abre cámaras Hikvision viejas como administrador.', 'A fixed key in the address opens old Hikvision cameras as an administrator.')],
]

/** Reglas que solo encuentran una falla: un ataque guardado trae un pedazo, que puede no ser el de la huella. */
const BY_RULE: Record<string, string> = { 'react-flight': 'CVE-2025-55182', jndi: 'CVE-2021-44228', 'text-lookup': 'CVE-2022-42889', shellshock: 'CVE-2014-6271', 'next-middleware': 'CVE-2025-29927', 'aspnet-path': 'CVE-2026-142748' }

export type Cve = {
  id: string
  name: string
  /** Qué falla es, en una o dos frases */
  about: string
  /** CVSS, de 0 a 10 (NVD) */
  score: number | null
  /** La CISA confirmó que la usan en ataques reales */
  used: boolean
}
export const CVE_IDS = CVES.map(([id]) => id)
export const cveOf = (sent: string, rule = ''): Cve | null => {
  const found = CVES.find(([, , sign]) => sign.test(sent)) ?? CVES.find(([id]) => id === BY_RULE[rule])
  if (!found) return null
  const [id, name, , about] = found
  const [score, used] = (SCORES as unknown as Record<string, [number | null, boolean] | undefined>)[id] ?? [null, false]
  return { id, name, about, score, used }
}
/** Los cortes de CVSS 3. */
export const gravity = (score: number) =>
  score >= 9 ? { said: tr('Crítica', 'Critical'), tone: 'text-bad', dot: 'bg-bad' } : score >= 7 ? { said: tr('Alta', 'High'), tone: 'text-bad', dot: 'bg-bad' } : score >= 4 ? { said: tr('Media', 'Medium'), tone: 'text-warn', dot: 'bg-warn' } : { said: tr('Baja', 'Low'), tone: 'text-ink-2', dot: 'bg-fill/25' }
/** La ficha oficial de la falla. */
export const cveUrl = (id: string) => `https://nvd.nist.gov/vuln/detail/${id}`
