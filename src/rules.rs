//! Qué es un ataque. Patrones de alta señal, probados contra tráfico real y llevados
//! a `regex`, que corre en tiempo lineal: ningún texto puede colgarlo.

use crate::{body::unescape, bots, config::Mode, cost, store::Lured};
use hyper::HeaderMap;
use percent_encoding::percent_decode_str;
use regex::Regex;
use serde::Serialize;
use std::{collections::HashMap, sync::LazyLock};

const CRLF: &str = "header-injection";
/// Lo que se busca en los demás encabezados: ahí solo cabe lo que no puede ser otra cosa.
const IN_HEADERS: [&str; 9] = [
    "callback-host",
    "disguised-address",
    "expression",
    "next-middleware",
    "jndi",
    "shell-download",
    "shell-exec",
    "shellshock",
    "strange-charset",
];
/// Y esto, menos en el `Referer` del mismo sitio: ahí está la dirección de una página de la app, que ya se revisó.
const IN_FOREIGN: [&str; 23] = [
    "encoded-sql",
    "js-disguised",
    "object-gadget",
    "php-call",
    "php-code",
    "quote-tautology",
    "react-flight",
    "reverse-shell",
    "script-tag",
    "sensitive-file",
    "serialized",
    "shell-disguised",
    "sql-admin",
    "sql-blind",
    "sql-function",
    "sql-script",
    "stacked-query",
    "template-engine",
    "template-probe",
    "text-lookup",
    "time-based",
    "union-select",
    "xml-entity",
];
/// Los que miran el nombre de un encabezado o un token abierto: solo tienen sentido aquí.
const ONLY_HEADERS: [&str; 6] = [
    "jwt-key-id",
    "jwt-none",
    "jwt-remote-key",
    "known-header",
    "method-override",
    "url-override",
];
/// Lo que alguien puede escribir sin mala intención: empieza solo registrando.
/// También lo nuevo: se mira unos días qué detiene antes de dejarlo bloquear.
const DOUBTFUL: [&str; 9] = [
    "html-remote",
    "jwt-remote-key",
    KNOWN_ADDRESS,
    "known-flaw",
    "known-header",
    "local-address",
    "method-override",
    "shell-word",
    "sql-condition",
];

/// Rutas que alguna app sí tiene: si el WAF ve la respuesta, espera a que diga que no existen (`Engine::absent`).
pub const MAYBE: [&str; 7] = [
    "script-extension",
    "cms",
    "appliance",
    "leaked-backup",
    "leaked-secret",
    "server-probe",
    DEPLOY,
];

/// Mira la ruta y la consulta juntas: por separado no dicen nada.
const KNOWN_ADDRESS: &str = "known-address";

/// Archivos que una app rara vez publica: cuenta solo si ella no los tiene, aunque conteste el honeypot.
pub const DEPLOY: &str = "strict-deploy";

/// El cuerpo se revisa hasta aquí; lo que sigue pasa sin revisar.
pub const MAX_BODY: usize = 1024 * 1024;
const MAX_SAMPLE: usize = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Probe,
    Sqli,
    Rce,
    Traversal,
    Operator,
    Xss,
    Tool,
    /// Los archivos que se suben: los mira `files.rs`
    File,
    /// Un número escrito para que no lo parezca: 0x1F, 0b101
    Encoded,
    // --- Lo de una sola herramienta: cada proyecto decide según lo que usa
    Mongo,
    Graphql,
    Redis,
    Elastic,
}

/// Los tipos que son de una herramienta. Antes lo de Mongo era de `Operator`.
pub const TOOLS: [Kind; 4] = [Kind::Mongo, Kind::Graphql, Kind::Redis, Kind::Elastic];

pub struct Rule {
    pub id: &'static str,
    pub kind: Kind,
    /// Inconfundible: a la primera se bloquea la IP. Las demás necesitan varias (`engine::STRIKES`)
    pub instant: bool,
    pub about: &'static str,
    /// Del nivel exigente: apagada hasta que el proyecto la prenda, porque alguna app sí sirve rutas así
    pub strict: bool,
    /// Solo la ruta: un campo que menciona `wp-admin` no es un ataque
    path_only: bool,
    re: Regex,
}

fn rule(id: &'static str, kind: Kind, instant: bool, about: &'static str, re: &str) -> Rule {
    let path_only = kind == Kind::Probe;
    Rule {
        id,
        kind,
        instant,
        about,
        strict: false,
        path_only,
        // con el `\b` de Unicode, una sola tilde en el texto la pasa a un motor veinte veces más lento
        re: Regex::new(&re.replace(r"\b", r"(?-u:\b)")).expect(id),
    }
}

/// Como `rule`, con `\w` y `\d` solo de letras ASCII: con todo Unicode, una expresión larga pesa cien veces más.
fn lean(id: &'static str, kind: Kind, instant: bool, about: &'static str, re: &str) -> Rule {
    let (mut out, mut class, mut chars) = (String::new(), false, re.chars());
    while let Some(c) = chars.next() {
        if c != '\\' {
            class = c == '[' || class && c != ']';
            out.push(c);
            continue;
        }
        match (chars.next(), class) {
            (Some('w'), true) => out += "0-9A-Za-z_",
            (Some('w'), false) => out += "[0-9A-Za-z_]",
            (Some('d'), true) => out += "0-9",
            (Some('d'), false) => out += "[0-9]",
            (next, _) => {
                out.push(c);
                out.extend(next);
            }
        }
    }
    rule(id, kind, instant, about, &out)
}

/// Un dato que es todo él un número así, no un texto que lo menciona. Las direcciones y transacciones de
/// criptomonedas (0x y 40 o 64 letras) se escriben así de verdad: pasan.
static ENCODED: LazyLock<String> = LazyLock::new(|| {
    let hex = "[0-9a-f]";
    let number = format!(
        r"(?:[+-]?0(?:x(?:{hex}{{1,39}}|{hex}{{41,63}}|{hex}{{65,}})|b[01]+|o[0-7]+)|x'{hex}+'|b'[01]+')"
    );
    [
        // a=0x1F&b=2
        format!(r"(?:^|&)[^=&\s]{{1,100}}=\s{{0,3}}{number}\s{{0,3}}(?:$|&)"),
        // "a": "0x1F"
        format!(r#""\s{{0,5}}:\s{{0,5}}(?:"\s{{0,3}}{number}\s{{0,3}}"|{number}\s{{0,5}}[,}}\]])"#),
        // ["0x1F", "0x2"]
        format!(r#"[\[,]\s{{0,5}}"\s{{0,3}}{number}\s{{0,3}}"\s{{0,5}}[\],]"#),
        // <a>0x1F</a>
        format!(r">\s{{0,5}}{number}\s{{0,5}}</"),
        // el campo de un formulario con archivos llega en su propio renglón
        format!(r"\n[ \t]{{0,3}}{number}[ \t]{{0,3}}(?:\n|$)"),
    ]
    .join("|")
    .replacen("", "(?i)", 1)
});

fn strict(id: &'static str, about: &'static str, re: &str) -> Rule {
    Rule {
        strict: true,
        ..rule(id, Kind::Probe, false, about, re)
    }
}

fn file(id: &'static str, about: &'static str) -> Rule {
    // no se buscan en un texto
    rule(id, Kind::File, false, about, r"[^\s\S]")
}

pub static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    use Kind::*;
    vec![
        // --- Escaneo de rutas: productos y archivos que ningún proyecto nuestro sirve
        rule(
            "dotfile",
            Probe,
            true,
            "Archivos ocultos: .env, .git, .aws",
            r"(?i)/\.(?:env\w{0,12}[~;]?|git(?:modules|ignore|attributes|config)?|svn|hg|bzr|aws|boto|ssh|docker(?:cfg|ignore)?|kube|vscode|idea|ds_store|htaccess|htpasswd|user\.ini|npmrc|yarnrc|pypirc|nuget|m2|composer|(?:ba|z)?sh_history|(?:mysql|psql|python|irb|node_repl)_history|(?:ba|z)shrc|bash_profile|config|secrets|credentials|dev\.vars|circleci|travis|drone|woodpecker|github|gitlab|terraform|azure|gcloud|chalice|chef|elasticbeanstalk|s3cfg|netrc|pgpass|my\.cnf|msmtprc|esmtprc|ftpconfig|remote-sync|dbeaver|vault-token)(?:[/._-]|$)",
        ),
        rule(
            "cms",
            Probe,
            true,
            "WordPress, Joomla, Drupal, Magento",
            r"(?i)/(?:wp-admin|wp-login|wp-content|wp-includes|wp-json|wp-config|xmlrpc\.php|joomla|administrator/index|drupal|sites/default|magento|typo3|umbraco|bitrix)(?:[/._-]|$)",
        ),
        rule(
            "script-extension",
            Probe,
            true,
            "Páginas PHP, ASP, JSP o CGI",
            r"(?i)\.(?:php\d?|phtml|phar|aspx?|ashx|asmx|jspx?|cgi|cfm)(?:/|$)|\.(?:php\d?|phtml|jspx?|aspx?)\.(?:jpe?g|png|gif|txt|bak)$",
        ),
        rule(
            "leaked-file",
            Probe,
            true,
            "Respaldos, llaves y configuraciones olvidadas",
            r"(?i)/(?:id_rsa|id_dsa|id_ed25519|web\.config|docker-compose\.ya?ml|composer\.(?:json|lock)|credentials(?:\.json)?|secrets?\.(?:json|ya?ml)|secrets?\.(?:env|txt)|appsettings(?:\.\w{1,20})?\.json|local\.settings\.json|application(?:-\w{1,20})?\.(?:ya?ml|properties)|parameters\.yml|database\.yml|settings\.py|terraform\.tf(?:state(?:\.backup)?|vars)|(?:gcp|google|firebase|aws)[_-](?:credentials|service[_-]?account|adminsdk|key|sa)\.json|service[_-]?account\.json|application_default_credentials\.json|sftp-config\.json|app/etc/local\.xml|php\.ini|(?:sasl_|dovecot-|ht)passwd(?:\.(?:db|txt))?|(?:server|master|privkey|key)\.(?:key|pem)|(?:config|settings|database|db)\.(?:php|inc)(?:~|\.\w{1,8})|docker-compose\.\w{1,20}\.ya?ml|[\w-]{1,30}\.env|(?:error|access|debug)\.log|(?:backup|dump|database|db|www|site|public_html|html|web)\.(?:sql|zip|tar(?:\.gz)?|tgz|gz|rar|7z|bak))(?:/|$)|\.(?:sql\.gz|sqlite3?|bak|ppk|p12|pfx|swp)$",
        ),
        // --- Lo que piden en los honeypots. Cuentan solo si la app dice que no existe (`MAYBE`)
        rule(
            "leaked-backup",
            Probe,
            true,
            "Respaldos de la base de datos o del sitio: /mysql.sql, /backup-jan.zip",
            r"(?ix-u)^/+(?:(?:backups?|bak|old|db|database|dumps?|sql|admin|wp-content)/){0,2}(?:
            [\w.-]{1,60}\.(?:sql|dump|dmp|rdb|pgsql|psql|sqlite3?|db)(?:\.(?:zip|gz|bz2|xz|tgz|rar|7z|tar(?:\.(?:gz|bz2|xz))?))?
            |(?:(?:[\w-]{0,20}[_-])?(?:site|web|website|www|db|sql|wp)?backups?(?:[_-][\w-]{1,24}|\d{1,8})?
              |wwwroot|webroot|htdocs|public_html|(?:db|sql)[_-]?dump|dbadmin|dbase|mysql(?:dump)?|mongo(?:dump|db)?|postgres\w{0,6}|pgsql
              |sql|users|www|src|source|old|bak|etc|root|var|srv|prod|production|staging|wordpress|wp|\d{4}(?:-\d\d){0,2}
            )\.(?:zip|gz|bz2|xz|tgz|rar|7z|tar(?:\.(?:gz|bz2|xz))?)
            )$",
        ),
        rule(
            "leaked-secret",
            Probe,
            true,
            "Llaves y cuentas de la nube: serviceAccountKey.json, id_rsa_old, secrets.txt",
            r"(?ix-u)/(?:
            id_(?:rsa|dsa|ecdsa|ed25519)[\w.-]{1,20}
            |(?:secrets?|tokens?|api[_-]?keys?|passwords?)\.txt[\w.-]{0,20}
            |secrets?\.(?:toml|js|key)|api[_-]?keys?\.js(?:on)?
            |client_secrets?\.json[\w.-]{0,20}
            |credentials\.(?:ya?ml(?:\.enc)?|xml|csv|json[~._-]\w{0,12})
            |service[_-]?accounts?(?:[_-]?(?:key|credentials))?\.(?:json|ya?ml)
            |gcloud(?:[\w-]{0,30}\.json|/key\.json)|(?:[\w-]{1,20}-)?sa\.json
            |(?:gcp|vertex|vertex-ai|google-ai|google-vertex|openai|azure-openai|bedrock|aws-bedrock|cluster|smtp|sendgrid|hubspot)(?:[_-](?:credentials|api-key|key))?\.(?:json|ya?ml)
            |googleservice-info\.plist
            |local_settings\.py|settings_\w{1,12}\.py|config/environments/\w{1,20}\.rb
            |(?:[\w-]{1,30}[.-])?config\.(?:js|ts|json|ya?ml)[._-](?:old|bak|backup|tmp|temp|orig|sample|dist|src|release|stage|prod|dev|copy|save|swp)
            |s3\.(?:key|secret|properties|ya?ml)
            |(?:bitbucket|azure)-pipelines\.ya?ml|gitlab-ci\.ya?ml|cloudbuild\.ya?ml|buildspec\.ya?ml|jenkinsfile|samconfig\.toml|serverless\.ya?ml
            |(?:k8s|helm|ansible)/[\w./-]{1,60}\.ya?ml
            )$",
        ),
        rule(
            "server-probe",
            Probe,
            true,
            "Consolas de servidores: Kibana, Prometheus, NiFi, SAP, Centreon",
            r"(?ix-u)^/+(?:
            kibana/api/|\.kibana|prometheus/api/|grafana/api/|hystrix\.stream$|debug/vars$|configprops$|config_dump$|redfish/v1
            |officescan/|ipcamdesc\.xml|nmap(?:/folder/|uppercheck)|sap/bc/|kylin/|centreon/|pandora_console/|nifi(?:-api)?/|am_bin/
            |magicinfo/|scadabr/|jtcgi/|decisioncenter-api/|nidp/app|kubepi/|webapp/js/ui_string|ext-js/app/common/zld_|geoserver/web
            |language/en-gb/en-gb\.xml|info/refs$
            )",
        ),
        rule(
            "admin-panel",
            Probe,
            true,
            "Paneles de bases de datos y hosting",
            r"(?i)/(?:_?phpmyadmin\d?|pma|myadmin|mysqladmin|adminer|phppgadmin|pgadmin|cpanel|whm|plesk|webmin|vtigercrm|elfinder|kcfinder|ckfinder|fckeditor)(?:[/._-]|$)",
        ),
        rule(
            "framework-debug",
            Probe,
            true,
            "Consolas y depuración de frameworks",
            r"(?i)/(?:actuator|jolokia|jmx-console|web-console|manager/html|host-manager|axis2|struts|solr/admin|_ignition|telescope/requests|_profiler|_debugbar|vendor/phpunit|phpunit|storage/logs|debug/default|server-status|server-info|phpinfo|elmah|druid/index|nacos|hudson|_cat/indices|containers/json)(?:[/._-]|$)",
        ),
        // CVE-2026-140097: solo lo que Vite pide para sí mismo. `/@vite` o `/@id/ana` pueden ser el perfil de alguien
        rule(
            "vite-dev",
            Probe,
            true,
            "Servidor de desarrollo de Vite: /@id/__vite, /@fs/",
            r"(?i)^/+\.vite/|/@(?:id/__|vite/(?:client|env)\b|fs/+(?:root|home|users|etc|proc|var|app|srv|opt|usr|tmp|mnt|[a-z]:)/)|__vite-(?:browser-external|optional-peer-dep)|/_sw_rpc/?$",
        ),
        // CVE-2026-142748: tras la sesión en la ruta, `/(X(A))/`, unas comillas cierran la página que ASP.NET compila
        rule(
            "aspnet-path",
            Probe,
            true,
            "NemesIIS: código en la ruta de ASP.NET",
            r"(?i)/\([a-z]\([^)]{0,80}\)\)/[^\n]{0,200}[\x{201c}\x{201d}\x{2028}\x{2029}]|\bshared\s{1,5}sub\s{1,5}new\b",
        ),
        lean(
            "exploit-path",
            Probe,
            true,
            "Rutas de fallas conocidas: WebLogic, SharePoint, Confluence, Hikvision",
            r#"(?i)/(?:wls-wsat/|_async/asyncresponseservice|invoker/(?:jmx|ejb)invokerservlet|cfide/(?:administrator|adminapi)|_vti_(?:bin|pvt)/|_layouts/1[56]/toolpane\.aspx|sdk/weblanguage|vpns?/portal/scripts|webtools/control/(?:forgotpassword|programexport|xmlrpc)|setup/setup-s/|setup/setupadministrator\.action|setupwizard\.aspx/|apisix/(?:admin|batch-requests)(?:/|$)|plugins/servlet/gadgets/makerequest|securityrealm/user/|descriptorbyname/|api/jsonws/|v2/_catalog$|api/v1/namespaces/|manager/text/|mgmt/shared/|catalog-portal/ui/|api/2\.0/mlflow/|ajax-api/2\.0/|api/kernels$|computermetadata/v1|latest/(?:meta-data|user-data|dynamic/instance-identity)|mifs/|telerik\.web\.ui|sitecore/shell|hoverfly|cslu/v1|geoserver/w[fm]s\?|functionrouter$|ctrlt/deviceupgrade_|ctcwebservice/ctcwebservicebean|\./restapi/|webui_wsma_https?$|minio/bootstrap/v1/verify|template/aui/text-inline\.vm|app/rest/[^\n]+/rpc2$|gwtest/formssso|graphapi/[^\n]*getphpinfo\.php|gravitysmtp/v1/tests/mock-data|cgi-bin/nas_sharing\.cgi)|;\.wadl$"#,
        ),
        rule(
            "ai-tools",
            Probe,
            true,
            "Llaves de asistentes de IA y servidores de IA: .claude, .codex",
            r"(?i)/\.(?:claude|codex|cursor|gemini|openclaw|anthropic|continue|aider[\w.]{0,20}|windsurf|mcp|roo|cline|copilot|ollama|n8n|streamlit|huggingface|openai)(?:/|\.json$|$)|^/+mcp-rest/test/|^/+api/v1/build_public_tmp/",
        ),
        rule(
            "appliance",
            Probe,
            true,
            "VPN, routers y servidores de correo",
            r"(?i)/(?:remote/(?:login|fgt_lang)|dana-na|\+CSCOE\+|global-protect|sslvpn|owa/auth|ecp/|autodiscover|GponForm|boaform|HNAP1|setup\.cgi|goform|cgi-bin|tmui|mgmt/tm|nmaplowercheck|developmentserver/metadatauploader|___proxy_subdomain_|bin/screenconnect\.|evox)(?:[/._-]|$|\w)",
        ),
        strict(
            "strict-hidden",
            "Cualquier archivo o carpeta que empiece por punto",
            r"(?i)/\.[\w-][\w.-]{0,63}(?:/|$)",
        ),
        strict(
            "strict-files",
            "Configuraciones, registros, llaves y comprimidos: .yml, .log, .key, .zip",
            r"(?i)\.(?:sql|sqlite3?|db|bak|backup|old|orig|save|swp|tar|tgz|gz|7z|rar|zip|pem|key|ppk|p12|pfx|ini|log|conf|cfg|ya?ml|toml|properties)(?:/|$)|/(?:dockerfile|package-lock\.json|yarn\.lock|config\.json)(?:/|$)",
        ),
        strict(
            "strict-scripts",
            "Programas y páginas de otros lenguajes: .sh, .py, .pl, .do, .action",
            r"(?i)\.(?:sh|bash|bat|ps1|py|pl|rb|do|action|axd|jsf|env)(?:/|$)",
        ),
        strict(
            "strict-panels",
            "Paneles y servicios: Solr, Jenkins, WordPress, GraphiQL, Elasticsearch",
            r"(?i)/(?:solr|jenkins|wordpress|administrator|dbadmin|sqladmin|webadmin|filemanager|tinymce/plugins|console/login|invoker|telescope|horizon/api|__debug__|graphiql|_nodes|_cluster|metrics/v1|script/text|ghost/api|downloader|vpn/index|mapi|ews|reportserver|hsqldb)(?:[/._-]|$)",
        ),
        strict(
            DEPLOY,
            "Archivos de despliegue y llaves: vercel.json, netlify.toml, auth.json",
            r"(?i)/(?:(?:vercel|auth|aws|(?:api|stripe|sendgrid)[_-]keys)\.json|netlify\.toml|wrangler\.toml|config\.(?:prod|production|staging|dev|development|local)\.json|[\w-]{0,40}\.tfvars\.json|portal/redlion)/?$|^/+mcp\.json/?$",
        ),
        // la busca `trapped`: sus rutas las pone cada proyecto
        rule(TRAP, Probe, true, "Tus rutas trampa", r"[^\s\S]"),
        // --- Salir de la carpeta
        rule(
            "dot-dot-slash",
            Traversal,
            false,
            "../ para salir de la carpeta",
            r#"(?i)(?:^|[/\\"'=\s])\.\.;?[/\\]|(?:^|[/\\=])(?:\.{3,4}|\?\.|\.\?|\?\?)[/\\]{1,3}(?:\.{3,4}|\?\.|\.\?|\?\?)[/\\]|(?:%c0%ae|%uff0e|0x2e){2}"#,
        ),
        rule(
            "sensitive-file",
            Traversal,
            true,
            "Archivos del sistema: /etc/passwd",
            // también con la barra disfrazada (`etc%c0%afpasswd`, `etc0x2fissue`), como la leen algunos servidores
            r"(?i)/etc/(?:passwd|shadow|group|issue)(?-u:\b)|etc(?:%(?:u[0-9a-f]{4}|[0-9a-z]{2})|0x(?:2f|5c)|\\u[0-9a-f]{4}|[^\w\s\x00-\x7f]|[\x00-\x08]|/|\\){1,8}(?:passwd|shadow)(?-u:\b)|etc(?:%(?:u[0-9a-f]{4}|[0-9a-z]{2})|0x(?:2f|5c)|\\u[0-9a-f]{4}|[^\w\s\x00-\x7f]|//|\\|\?/){1,8}(?:issue|hosts)(?-u:\b)|windows(?:%(?:u[0-9a-f]{4}|[0-9a-z]{2})|0x(?:2f|5c)|\\u[0-9a-f]{4}|[^\w\s\x00-\x7f]|[\x00-\x08]|/|\\){1,8}system32(?:%(?:u[0-9a-f]{4}|[0-9a-z]{2})|0x(?:2f|5c)|\\u[0-9a-f]{4}|[^\w\s\x00-\x7f]|[\x00-\x08]|/|\\){1,8}drivers(?:%(?:u[0-9a-f]{4}|[0-9a-z]{2})|0x(?:2f|5c)|\\u[0-9a-f]{4}|[^\w\s\x00-\x7f]|[\x00-\x08]|/|\\){1,8}etc|/proc/self/|(?-u:\b)(?:win|boot)\.ini(?-u:\b)|(?:%(?:u[0-9a-f]{4}|[0-9a-z]{2})|0x(?:2f|5c)|\\u[0-9a-f]{4})boot\.ini(?-u:\b)|/WEB-INF/(?:[\w-]{1,40}\.(?:xml|properties)|classes/)",
        ),
        rule("null-byte", Traversal, false, "Byte nulo", r"\x00|\\u0000"),
        // --- Operadores
        lean(
            "path-disguised",
            Traversal,
            false,
            "Rutas disfrazadas: ..%c1%1c, ....//, /var/run/secrets",
            r#"(?i)(?:etc|winnt|windows)[/\\]{0,3}[\x{fffd}\x00-\x08\x0e-\x1f^]{1,3}[/\\\x00-\x08\x0e-\x1f]{0,3}(?:passwd|shadow|issue|hosts|group|system32)|(?:\.\.[\x01\x{fffd}]{1,3}[/\\\x1c]{1,2}){2}|\.{4,8}[/\\]{2,4}[\w.]|(?:%{2}5c\.\.){2}|etc/{2,4}(?:passwd|shadow|issue|hosts)\b|/var/run/secrets/|\\\\[\w:.-]{2,40}\\(?:[a-z]|admin|ipc)\$|[\\/\n]n?tuser\.dat\b|=[-/.\\]{0,80}/etc/[\w./-]{2,40}\s{0,3}(?:&|$)|(?:^|=)[-/.\\]{2,80}(?:winnt|windows)[/\\][\w./\\-]{2,40}|/proc/(?:\d{1,7}|thread-self)/(?:environ|cmdline|maps|fd)|/(?:root|home/[\w.-]{1,30})/\.(?:ssh|aws|bash_history|kube|docker)\b"#,
        ),
        rule(
            "proto-pollution",
            Operator,
            true,
            "__proto__ para alterar objetos",
            r#"__proto__|\bconstructor\]?\[prototype\]|\bconstructor\.prototype\.\w{1,40}=|"constructor"\s{0,10}:\s{0,10}\{\s{0,10}"prototype""#,
        ),
        rule(
            "url-override",
            Operator,
            false,
            "X-Original-URL: pedir una ruta y entrar a otra",
            r"(?:^|\n)x-(?:original|rewrite)-url: ",
        ),
        rule(
            "method-override",
            Operator,
            false,
            "X-HTTP-Method-Override: cambiar el método por dentro",
            r"(?i)(?:^|\n)x-(?:http-)?method(?:-override)?: (?:put|patch|delete|connect|trace)\b",
        ),
        rule(
            "jwt-none",
            Operator,
            true,
            "Token sin firma: alg none",
            r#"(?i)(?:^|\n)jwt: [^\n]{0,400}"alg"\s{0,5}:\s{0,5}"none""#,
        ),
        rule(
            "jwt-key-id",
            Operator,
            true,
            "Token que ataca con su llave: kid con SQL o ../",
            r#"(?:^|\n)jwt: [^\n]{0,400}"kid"\s{0,5}:\s{0,5}"[^"\n]{0,200}(?:'|\.\./|/dev/null|[;|`]|\$\()"#,
        ),
        rule(
            "jwt-remote-key",
            Operator,
            false,
            "Token que trae su propia llave: jku, x5u, jwk",
            r#"(?:^|\n)jwt: [^\n]{0,400}"(?:jku|x5u|jwk)"\s{0,5}:"#,
        ),
        // --- MongoDB
        rule(
            "nosql-operator",
            Mongo,
            false,
            "Operadores de Mongo: $ne, $where",
            r#""\$(?:where|ne|eq|gte?|lte?|n?in|regex|exists|or|and|not|nor|expr|function|elemMatch|all|mod|size|comment|jsonSchema|near(?:Sphere)?|geoWithin|geoIntersects)"\s{0,10}:|\[\$(?:where|ne|eq|gte?|lte?|n?in|regex|exists|or|and|not|nor|expr|function|elemMatch|all|mod|size|comment|jsonSchema)\]"#,
        ),
        rule(
            "mongo-update",
            Mongo,
            false,
            "Cambiar datos: $set, $unset, $inc, $push",
            r#""\$(?:set|unset|setOnInsert|inc|mul|rename|push|pull|pullAll|addToSet|pop|currentDate)"\s{0,10}:|\[\$(?:set|unset|setOnInsert|inc|mul|rename|push|pull|pullAll|addToSet|pop|currentDate)\]"#,
        ),
        rule(
            "mongo-pipeline",
            Mongo,
            false,
            "Leer otras colecciones: $lookup, $unionWith, $out",
            r#""\$(?:lookup|graphLookup|unionWith|match|group|project|unwind|facet|merge|out|addFields|replaceRoot|sample|collStats|indexStats|currentOp|listSessions)"\s{0,10}:|\[\$(?:lookup|graphLookup|unionWith|match|group|unwind|facet|merge|out|addFields|replaceRoot)\]"#,
        ),
        rule(
            "mongo-code",
            Mongo,
            true,
            "JavaScript dentro de Mongo: $accumulator, this.password",
            r#""\$accumulator"\s{0,10}:|['"]\s{0,5}(?:\|\||&&)\s{0,5}!?this\.\w{1,40}|['"]\s{0,5};\s{0,5}(?:return\b|while\s{0,3}\(|sleep\s{0,3}\()|['"\d]\s{0,5}\|\|\s{0,5}(?:['"]\w{0,8}['"]|\d{1,8})\s{0,3}={2,3}\s{0,3}(?:['"]\w{0,8}['"]?|\d{1,8})\s{0,5}(?:$|[&/;"'}])|\bfunction\s{0,3}\(\s{0,3}\)\s{0,3}\{\s{0,5}(?:return\s{1,3}(?:true|1)\b|sleep\s{0,3}\(|while\s{0,3}\()|;\s{0,3}sleep\s{0,3}\(\s{0,3}\d{3,6}\s{0,3}\)|\bthis\.\w{1,30}\.match\s{0,3}\(\s{0,3}/|(?:['"]|true|false|\d)\s{0,3},\s{0,3}\$(?:or|and|nor|where|ne|gt|regex)\s{0,3}:|\bdo\s{0,3}\{[^}\n]{0,100}\bnew\s{1,3}Date\s{0,3}\([^}\n]{0,60}\}\s{0,3}while\b"#,
        ),
        rule(
            "mongo-command",
            Mongo,
            false,
            "Comandos: dropDatabase, listCollections, mapReduce",
            r#""(?:dropDatabase|listDatabases|listCollections|createUser|dropUser|grantRolesToUser|mapReduce|getParameter|setParameter)"\s{0,5}:\s{0,5}["\d]|\bdb\.(?:dropDatabase|adminCommand|createUser|getCollectionNames|currentOp|\w{1,40}\.(?:drop|remove|deleteMany|mapReduce))\s{0,3}\(|(?:^|=)\s{0,3}db\.\w{1,40}\.(?:insert|insertOne|insertMany|update|updateMany|find|findOne|count|aggregate)\s{0,3}\(|\bObjectId\s{0,3}\(\s{0,3}\)"#,
        ),
        // --- GraphQL: lo que no es una expresión lo mira `graphql`
        rule(
            "graphql-introspection",
            Graphql,
            false,
            "Pedir el esquema completo: __schema, __type",
            r"\b__schema\s{0,10}\{|\b__type\s{0,5}\(\s{0,5}name\b|\bIntrospectionQuery\b",
        ),
        rule(
            "graphql-batch",
            Graphql,
            false,
            "Muchas consultas en una sola solicitud",
            r#""query"\s{0,5}:"#,
        ),
        rule(
            "graphql-alias",
            Graphql,
            false,
            "El mismo campo repetido con otros nombres",
            r"\b\w{1,60}\s{0,5}:\s{0,5}([A-Za-z_]\w{0,60})\s{0,5}[({]",
        ),
        rule(
            "graphql-depth",
            Graphql,
            false,
            "Consultas anidadas sin fin",
            r"\{",
        ),
        // --- Redis
        rule(
            "redis-protocol",
            Redis,
            true,
            "Redis metido en un dato: *3 $3 SET",
            r"(?:^|\n)\*\d{1,3}\r?\n\$\d{1,5}\r?\n",
        ),
        rule(
            "redis-command",
            Redis,
            false,
            "Comandos de Redis: FLUSHALL, CONFIG SET, SLAVEOF",
            r#"(?i)(?:^|[\r\n;]|\\n)\s{0,5}(?:flushall|flushdb|config\s{1,5}set\s{1,5}(?:dir|dbfilename|requirepass|save)\b|(?:slaveof|replicaof)\s{1,5}[\w.-]{1,80}\s{1,5}\d|module\s{1,5}load\s{1,5}/|bgrewriteaof)|\bredis\.p?call\s{0,3}\("#,
        ),
        // --- Elasticsearch
        rule(
            "elastic-api",
            Elastic,
            true,
            "Rutas de Elasticsearch: /_search, /_bulk, /_cat",
            r"(?i)^(?:/[\w.*,-]{1,80})?/_(?:search|msearch|bulk|mapping|cat|cluster|nodes|snapshot|aliases|delete_by_query|update_by_query|sql|plugins|security)(?:/|$)",
        ),
        rule(
            "elastic-script",
            Elastic,
            false,
            "Código en una consulta de Elasticsearch: script",
            r#""script(?:_fields)?"\s{0,5}:\s{0,5}\{[^{}]{0,200}"(?:source|inline|lang)"\s{0,5}:|"match_all"\s{0,5}:\s{0,5}\{\s{0,5}\}|"query_string"\s{0,5}:\s{0,5}\{"#,
        ),
        // --- SQL
        rule(
            "union-select",
            Sqli,
            true,
            "UNION SELECT",
            // "union select" también se busca y se escribe: hace falta algo de SQL antes o después
            r#"(?ix)
              /\*!\d{0,6}\s{0,3}union\b
              |(?:['")\d]|--|\*/)[\s+]{0,10}union(?:[\s+]{1,10}(?:all|distinct))?[\s(/*+]{1,20}select\b
              |\bunion(?:[\s+]{1,10}(?:all|distinct))?[\s(/*+]{1,20}select\b[\s(+~!-]{0,10}(?:select\b|null\b|\d|['"@*$]|\.\d|\[|[a-z0-9_.`]{1,60}\s{0,5}[,(]
                |[\w.`]{1,60}\s{1,5}from\s{1,5}[\w.`]{1,60}\s{0,5}(?:$|[-\#&;)'"]|where\b|limit\b|order\b))"#,
        ),
        rule(
            "quote-tautology",
            Sqli,
            false,
            "' OR '1'='1",
            r#"(?i)['"]\s{0,10}\)?\s{0,10}(?:(?:or|and)\s{1,10}|(?:\|\||&&)\s{0,10})\(?\s{0,10}['"]?\w{0,20}['"]?\s{0,10}(?:=|like\b|[<>]\s{0,5}\d)|['"]\s{0,10}\)?\s{0,10}(?:or|\|\|)\s{0,10}(?:true|\d{1,9})\s{0,10}(?:--|#|/\*)"#,
        ),
        rule(
            "numeric-tautology",
            Sqli,
            false,
            "OR 1=1",
            r"(?i)\b(?:or|and)\s{1,10}(\d{1,10})\s{0,10}=\s{0,10}(\d{1,10})\b",
        ),
        rule(
            "quote-comment",
            Sqli,
            false,
            "Comilla y comentario: admin'--",
            r#"(?i)'\s{0,10}\){0,3}\s{0,10};?\s{0,10}(?:--\s{0,3}-?\s{0,3}(?:$|["'&}\r\n])|/\*)|['")]\s{1,10}(?:order|group)\s{1,10}by\s{1,10}\d{1,3}\b|\border\s{1,5}by\s{1,5}\d{1,3}\s{0,3}(?:--|#)|\b(?:or|and)\s{1,5}(?:true|false|x\s?=\s?[xy]|\d{1,9}\s?=\s?\d{1,9})\s{0,3}(?:--|#|/\*)|(?:^|[=\n])\s{0,3}\w{0,20}"\s{0,3}(?:--|#|/\*)\s{0,3}$"#,
        ),
        rule(
            "stacked-query",
            Sqli,
            true,
            "Otra sentencia tras ;",
            r"(?i);\s{0,10}(?:(?:drop|truncate|alter)\s{1,10}(?:table|database|schema)\b|delete\s{1,10}from\b|insert\s{1,10}into\b|update\s{1,10}\w{1,64}\s{1,10}set\b|exec(?:ute)?\s{0,10}\(|shutdown\b)",
        ),
        rule(
            "time-based",
            Sqli,
            true,
            "SLEEP, BENCHMARK, WAITFOR",
            r#"(?i)(?:[-+*/=|&;,('")]|\b(?:and|or|select|union|when|then|else|by|xor|not)\b)\s{0,10}\(?\s{0,10}(?:pg_)?sleep\s{0,10}\(\s{0,10}[\d(@]|\bbenchmark\s{0,10}\(\s{0,10}\d{3,}|\bwaitfor\s{1,10}delay\s{1,10}'"#,
        ),
        rule(
            "schema-probe",
            Sqli,
            true,
            "Catálogo de la base: information_schema",
            r"(?i)\binformation_schema\b|\bpg_catalog\b|\bsysobjects\b|\bsqlite_master\b|\bfrom\s{1,5}(?:all_tables|all_tab_columns|user_tables)\b|\bmysql\.user\b|@@(?:version|datadir|hostname)\b",
        ),
        rule(
            "sql-function",
            Sqli,
            true,
            "EXTRACTVALUE, LOAD_FILE, INTO OUTFILE",
            r#"(?i)\b(?:extractvalue|updatexml|load_file)\s{0,10}\(|\binto\s{1,10}(?:out|dump)file\s{0,5}(?:['"@]|0x)"#,
        ),
        rule(
            "subselect",
            Sqli,
            false,
            "Subconsulta (SELECT … FROM",
            r"(?i)\(\s{0,10}select\b[^)]{1,200}?\bfrom\b|\band\s{1,5}\d{1,9}\s{0,3}=\s{0,3}(?:convert|cast)\s{0,3}\(",
        ),
        rule(
            "sql-procedure",
            Sqli,
            false,
            "Funciones del servidor: xp_cmdshell, UTL_HTTP",
            r"(?i)\bxp_(?:cmdshell|dirtree|regread|fileexist)\b|\b(?:dbms_pipe\.receive_message|dbms_lock\.sleep|utl_(?:http|inaddr|file)\.\w{1,40})\s{0,5}\(|\bpg_read_file\s{0,5}\(",
        ),
        rule(
            "having-probe",
            Sqli,
            false,
            "HAVING 1=1",
            r#"(?i)\bhaving\s{1,10}\(?\s{0,5}(?:['"]?\d{1,9}['"]?\s{0,5}=\s{0,5}['"]?\d|'\w{0,20}'\s{0,5}=\s{0,5}')"#,
        ),
        rule(
            "sql-blind",
            Sqli,
            true,
            "Sacar datos letra por letra: ASCII(SUBSTR(…))",
            r#"(?i)\b(?:ascii|ord|hex)\s{0,5}\(\s{0,5}(?:substr(?:ing)?|mid)\s{0,5}\(|\b(?:substr(?:ing)?|mid)\s{0,5}\(\s{0,5}(?:\(\s{0,5}select\b|(?:user|database|version|current_user)\s{0,3}\()|\b(?:or|and|xor|\|\|)\s{1,5}if\s{0,5}\(\s{0,5}\d{1,9}\s{0,5}=\s{0,5}\d|\brandomblob\s{0,5}\(\s{0,5}\d{5,}|(?:\|\||\brlike\b|\bregexp\b)\s{0,5}\(\s{0,5}select\b|\bselect\s{1,5}(?:version|current_user|database|pg_sleep)\s{0,3}\(|\bselect\s{1,5}case\s{1,5}when\b|\b(?:or|and)\s{1,5}(?:isnull\s{0,3}\(\s{0,3}\d|make_set\s{0,3}\()|\b(?:or|and)\s{1,5}(?:left|right|length|substr|mid)\s{0,3}\(\s{0,3}(?:left\s{0,3}\(\s{0,3})?(?:[a-z_]{1,20}\s{0,3}\(\s{0,3}\)|\(?\s{0,3}select\b)|^\s*select\s{1,5}(?:session_user|current_user|system_user|current_database\s?\(\s?\)|user\s{1,5}from\s{1,5}dual)\s*;?\s*$"#,
        ),
        rule(
            "sql-admin",
            Sqli,
            true,
            "Funciones de administración: COPY … PROGRAM, DBMS_…",
            r#"(?i)(?-u:\b)copy\s{1,5}[a-zA-Z0-9_]{1,60}\s{0,5}(?:\([^)]{0,100}\)\s{0,5})?(?:to|from)\s{1,5}program(?-u:\b)|(?-u:\b)copy\s{0,5}\([^)]{0,200}\)\s{0,5}to\s{1,5}program(?-u:\b)|(?-u:\b)procedure\s{1,5}analyse\s{0,3}\(|(?-u:\b)dbms_[a-zA-Z0-9_]{1,40}\.[a-zA-Z0-9_]{1,60}\s{0,3}\(|(?-u:\b)lo_(?:import|export)\s{0,3}\(|(?-u:\b)from\s{1,5}(?:sysibm|syscat|sysmaster|pg_catalog)\.[a-zA-Z0-9_]|(?-u:\b)select\s{1,5}(?:current_setting\s{0,3}\(|@@(?:version|microsoftversion|datadir|hostname))|(?-u:\b)bulk\s{1,5}insert\s+[a-z0-9_.]+\s+from\s{1,5}['"]|(?-u:\b)load\s{1,5}data\s{1,5}(?:local\s{1,5})?infile\s{1,5}['"]|;\s*create\s{1,5}table\s+[a-z0-9_.]+\s*\([^;\n]*;?\s*--"#,
        ),
        rule(
            "sql-condition",
            Sqli,
            false,
            "Condiciones raras: ' OR 1 IN (1), ' OR NOT 1=2",
            r#"(?i)['"]\s{0,5}\)?\s{0,5}(?:or|and|xor|\|\||&&)\s{1,5}(?:not\s{1,5})?(?:exists\s{0,5}\(|\w{1,40}\s{1,5}(?:not\s{1,5})?in\s{0,5}\(|\d{1,9}\s{1,5}between\s{1,5}\d|\w{1,40}\s{1,5}is\s{1,5}(?:not\s{1,5})?null\b|not\s{1,5}\d|\d{1,9}\s{0,5}(?:=\s{0,5}\d|--|#|$)|\w{1,40}\s{0,3}\()"#,
        ),
        lean(
            "mail-injection",
            Operator,
            false,
            "Órdenes de correo metidas en un dato: Bcc:, RCPT TO, IMAP",
            r#"(?i)[\r\n]\s{0,3}(?:bcc\s{0,3}:\s{0,3}[^\s@]{1,80}@|rcpt\s{1,3}to\s{0,3}:|mail\s{1,3}from\s{0,3}:\s{0,3}<?[^\s@]{1,80}@|(?:ehlo|helo)\s{1,3}[\w.-]{2,80}\s{0,3}[\r\n]|[a-z]{1,2}\d{1,4}\s{1,3}(?:capability|fetch\s|login\s|logout|select\s|create\s|delete\s|examine\s|list\s|noop)|(?:quit|rset)\s{0,3}(?:[\r\n]|$))"#,
        ),
        lean(
            "sql-script",
            Sqli,
            false,
            "Una sentencia completa como dato: select * from pg_shadow, declare @q",
            r#"(?ix)
              \bfrom\s{1,10}(?:dual|pg_(?:shadow|group|user|roles|database|tables|class|authid|stat_activity)|sys(?:users|databases|logins|columns|serverse?)|sys\.\w{1,40}|master\.\.\w{1,40}|(?:all|dba)_(?:users|tables|objects)|v\$\w{1,30}|msysaccessobjects|rdb\$\w{1,30})\b
              |(?:^|[=\n]|":\s{0,3}")\s{0,5}\(?\s{0,3}select\s{1,10}(?:\*\s{1,10}from\s{1,10}[\w.`\["]{1,60}|'[^']{0,40}'\s{1,10}(?:from|where)\b|@@\w{1,30}|(?:count|group_concat|concat|database|user|version|current_database)\s{0,3}\()
              |(?:^|[=\n])\s{0,5}select\s{1,10}(?:session_user|current_user|system_user|user)\s{0,3};?\s{0,3}(?:&|$)
              |\bdeclare\s{1,10}@\w{1,30}\s{1,10}(?:as\s{1,5})?(?:n?varchar|int|sysname|table)\b
              |\bexec(?:ute)?\s{0,5}\(\s{0,5}@\w
              |\bexec\s{1,10}(?:master|sp_\w{1,40}|xp_\w{1,40})\b
              |'\s{0,5};?\s{0,5}grant\s{1,10}\w{1,30}\s{1,10}to\b
              |\bbackup\s{1,10}database\s{1,10}\w{1,60}\s{1,10}to\s{1,10}disks?\b
              |\bchr\s{0,3}\(\s{0,3}\d{1,3}\s{0,3}\)\s{0,3}\|\|
              |\|\|\s{0,5}(?:lpad|rpad|chr|pg_sleep|cast)\s{0,3}\(
              |\(\s{0,3}select\s{0,3}\(\s{0,3}@|\(@\w{0,10}:=
              |\b(?:or|and)\s{1,10}json_[a-z]{3,20}\s{0,3}\(
              |\bgenerate_series\s{0,3}\(\s{0,3}\d{1,9}\s{0,3},
              |\bdrop\s{1,10}(?:function|procedure|user|view|index|trigger)\s{1,10}\w{1,60}\s{0,5}(?:--|;)
              |\bcreate\s{1,10}(?:or\s{1,5}replace\s{1,5})?(?:function|alias|user)\s{1,10}\w{1,60}\s{1,10}(?:as|identified|language)\b
              |\binto\s{1,10}(?:@\w|\w{1,40}\s{1,5}fields\s{1,5}terminated)
              |\b(?:json_keys|json_extract|st_latfromgeohash|gtid_subset|ordsys\.ord_dicom\.getmappingxpath|ctxsys\.drithsx\.sn|xmltype)\s{0,3}\(\s{0,3}\(?\s{0,3}(?:select|concat|user|chr)\b
              |@@(?:servername|global\.\w{1,30}|session\.\w{1,30}|basedir|tmpdir)\b"#,
        ),
        lean(
            "sql-logic",
            Sqli,
            false,
            "Condiciones que siempre dan lo mismo: ' OR 1.5=1.5, (1)and(1)=(1)",
            r#"(?ix)
              ['"]\s{0,5}\)?\s{0,5}(?:or|and|xor|\|\||&&)\s{0,5}(?:\(?\s{0,3}exists\b|if\s{0,3}\(|\d{1,9}(?:\.\d{1,9})?\s{0,5}(?:=|<>|!=|<|>)\s{0,5}\d|\d{1,9}\s{1,5}limit\b|'[^']{0,20}'\s{0,5}(?:=|like|<|>))
              |(?:^|[=\n])\s{0,5}['"]?\(?\d{0,9}\)?\s{0,5}\b(?:or|and|xor)\b\s{0,5}\(?\s{0,3}(?:\d{1,9}\s{0,3}\)?\s{0,3}(?:=|<>|!=|<|>)\s{0,3}\(?\s{0,3}\d|'[^']{1,20}'\s{0,3}=\s{0,3}'|([xyz])\s{0,3}=\s{0,3}[xyz]\s{0,5}(?:&|$|--|\#)|\[randnum\])
              |(?:^|[=\n])\s{0,5}['"]?\)?\s{0,5}(?:order|group)\s{1,10}by\s{1,10}\d{1,3}\s{0,5}(?:&|$|--|\#|,\s{0,3}\d)
              |(?:^|[=\n])\s{0,5}-?\d{1,9}['"]?\)?\s{1,5}(?:or|and)\s{1,5}(?:sleep|benchmark|length|ascii|substr(?:ing)?|exists|not\s{1,5}exists|if|\(\s{0,3}select)\s{0,3}\(?
              |\)\s{0,5}(?:or|and)\s{0,5}\(\s{0,3}(?:'[^']{0,20}'\s{0,3}=\s{0,3}'|\d{1,9}\s{0,3}=\s{0,3}\d)
              |(?:^|[=\n])\s{0,5}\d{1,9}\s{0,5}(?:\|\||&&)\s{0,5}\w{1,40}\s{1,5}is\s{1,5}(?:not\s{1,5})?null\b"#,
        ),
        rule(
            "ldap-xpath",
            Operator,
            false,
            "Filtros de LDAP y XPath: *)(uid=*",
            r#"(?i)\(\s{0,3}objectclass\s{0,3}=|\*\)\s{0,5}\({1,2}\s{0,5}[|&!]|[*\w]\)\s{0,5}\(\s{0,5}(?:[|&!]\s{0,5}\(|\w{1,30}=\*)|['"]\s{1,10}(?:or|and)\s{1,10}count\s{0,5}\(\s{0,5}/|\b\w{2,30}:[\d.]{3,40}:=|[\w*]\)\s{0,3}\((?:uid|cn|sn|mail|ou|dc|userpassword|objectclass|samaccountname)\s{0,3}[=~<>]|\(&\(\w{1,30}=[^)]{0,60}\)\(|['"]\s{0,3}\]\s{0,3}\|\s{0,3}//|\b(?:substring|string-length|name|count)\s{0,3}\(\s{0,3}/{1,2}[*\w]"#,
        ),
        // --- Ejecución remota
        rule(
            "serialized",
            Rce,
            false,
            "Objetos serializados de Java, PHP o Node",
            r#"\brO0AB[XHcQ]|\baced0005[0-9a-f]{8}|\bO:\d{1,4}:"[\w\\]{1,120}":\d{1,4}:\{|_\$\$ND_FUNC\$\$_"#,
        ),
        rule(
            "expression",
            Rce,
            false,
            "Expresiones de Java: Spring4Shell, OGNL, SpEL",
            r"(?i)\bclass\.module\.classloader\b|#_memberaccess\b|\(#\w{1,40}\s{0,5}=\s{0,5}@[a-z][a-z0-9_.]{2,60}@|%\{\s{0,5}\(?#[a-z_]\w{1,40}\s{0,5}[=.(\[]|#\w{1,40}\s{0,3}=\s{0,3}\(?(?:@java|#(?:context|attr|session)\b)|\bT\(\s{0,5}java\.lang\.\w{1,40}\s{0,5}\)|\$\w{1,40}\.getClass\(\)|\.getClass\(\)\s{0,3}\.\s{0,3}forName\s{0,3}\(|\bjava\.lang\.(?:Runtime|ProcessBuilder)\b|\bRuntime\.getRuntime\s{0,3}\(|\bjavax\.script\.ScriptEngineManager\b|\$\\{1,2}[AB]\{",
        ),
        rule(
            "template-code",
            Rce,
            false,
            "Código en plantillas: Twig, FreeMarker, ERB",
            r"(?i)_self\.env\.\w|freemarker\.template\.utility|<%=?\s{0,5}(?:system|exec|`\s?[a-z]{2,20}\b|IO\.popen|File\.(?:open|read)|(?:eval|execute)[\s(]{1,5}request)",
        ),
        lean(
            "shell-disguised",
            Rce,
            false,
            "Comandos partidos para esconderlos: /bin$u/cat$u, $(echo … | rev)",
            r#"(?i)/(?:bin|etc|usr|tmp)\$\w{0,10}/|\$\(\s{0,5}(?:echo|printf|expr)\b[^)\n]{0,200}(?:\|\s{0,5}(?:rev|base64|xxd|sh|bash|tr|sed)\b|>)|\[\s{1,3}\d{1,9}\s{1,3}-(?:ne|eq|gt|lt)\s{1,3}\$\(|\$\(\s{0,3}\x60?\s{0,3}(?:ls|dir|id|whoami|pwd|uname|hostname|ifconfig|cat|rm|curl|wget|nslookup|ping|sleep|touch|nc)\b[^)\n]{0,200}\)|\b(?:echo|printf)\s[^\n|]{2,400}\|\s{0,5}(?:base64\s{1,3}(?:-d|-D|--decode)|xxd\s{1,3}-r)|\{(?:cat|ls|curl|wget|nc|ping|echo),(?:[-/"']|https?:|\d)[^}\s]{0,80}\}|\b(?:cat|ls|head|tail|less|more|nl|tac|od|xxd|strings)\s{0,3}<\s{0,3}/(?:etc|proc|var|root|home)/|/[a-z?*]{1,4}[?*][a-z?*]{0,4}/[a-z?*]{1,6}[?*][a-z?*]{0,6}\s{1,3}/"#,
        ),
        lean(
            "shell-value",
            Rce,
            false,
            "Un comando como dato: ;id, 127.0.0.1; ls, cat /etc/hosts",
            r#"(?ix)
              (?:=|":\s{0,3}"|^)\s{0,3}["')]{0,3}(?:;|\|{1,2}|&&|&\s)\s{0,3}(?:(?:/usr)?/?(?:bin/)?(?:id|dir|ls|pwd|env|set|whoami|hostname|ipconfig|ifconfig|uname|ps|w|who|netstat|systeminfo|tasklist|ver|date)|net\s{1,3}(?:view|user|localgroup))(?:\s{1,3}[-/]\w{1,8}){0,3}\s{0,3}(?:[;|\#&]|\\n|\n|"|$)
              |\)\s{0,3}(?:;|\|{1,2}|&&)\s{0,3}(?:id|whoami|ls|dir|pwd)\s{0,3}(?:[;|]|\\n|&|$)
              |\b\d{1,3}(?:\.\d{1,3}){3}\s{0,3}(?:;|\|{1,2}|&&|&\s|\n)\s{0,3}(?:(?:/usr)?/s?bin/)?(?:id|ls|dir|cat|ping|pwd|whoami|echo|sleep|uname|hostname|netstat|ifconfig|ipconfig|curl|wget|nslookup|dig|nc|ncat|bash|sh|ps|touch|env|printenv|head|tail|type|net|python3?|perl|php|ruby|rm|cp|mv)(?:\s|[;|&"]|$)
              |=\s{0,3}\n\s{0,5}(?:(?:/usr)?/bin/)?(?:id|ls|ping|cat|whoami|uname|pwd|curl|wget|nslookup|sleep|env)\b[^\n&]{0,80}(?:\n|&|$)
              |(?:^|=)\s{0,3}(?:ls\s{1,3}-[a-z]{1,6}\s{1,3}/|cat\s{1,3}/(?:etc|proc|var|home|root)/|dir\s{1,3}[a-z]:\\|ipconfig\s{1,3}/all|netstat\s{1,3}-\w{1,6}|nc(?:at)?\s{1,3}-\w{1,6}\s|net\s{1,3}(?:user|view|localgroup)\b|type\s{1,3}[a-z]:\\|(?:/usr)?/bin/[a-z]{2,10}(?:\s|;|\||&|$))
              |(?:^|=)\s{0,3}\x60\s{0,3}(?:ping|curl|wget|nslookup|dig|touch|id|whoami|sleep|cat|ls|nc|uname|host)\b[^\x60\n]{0,150}\x60\s{0,3}(?:&|$|--)
              |(?:[;|]|&&)\s{0,5}(?:touch\s{1,3}/|nslookup\s{1,3}\S|dig\s{1,3}[\w.-]{1,60}\.[a-z]|chmod\s{1,3}[0-7+ax]{2,5}\s|(?:cat|head|tail|more)\s{1,3}/|net\s{1,3}(?:user|view)\b|set\s{1,3}/a\b|certutil\s|bitsadmin\s|crontab\s{1,3}-|useradd\s|kill\s{1,3}-9|ping\s{1,3}-[cnwi]\s{0,3}\d)
              |\bnc(?:at)?\s{1,5}(?:-?\w{1,20}\s{1,5}){1,5}-[ec]\s{1,5}(?:/bin/|cmd|sh\b|bash\b)
              |--open-files-in-pager=|(?:^|=)-TvTT=|"utilcmdargs""#,
        ),
        lean(
            "php-call",
            Rce,
            false,
            "Funciones de PHP como dato: phpinfo(), ${@print(…)}",
            r#"(?i)(?:^|[=;|&:{@\n'"])\s{0,5}php(?:info|version)\s{0,3}\(\s{0,3}-?\d{0,3}\s{0,3}\)|\$\{\s{0,5}@?\s{0,5}(?:print|system|exec|eval|phpinfo|passthru|shell_exec|assert|sleep|md5|die)\s{0,3}\(|\{\$\{?_?(?:GET|POST|REQUEST|COOKIE|SERVER)\s{0,3}\[|\b(?:system|exec|shell_exec|passthru|eval|assert|include|require)\s{0,3}\(?\s{0,3}\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b|=\s{0,3}(?:file_put_contents|file_get_contents|call_user_func(?:_array)?|create_function|shell_exec|proc_open|passthru|pcntl_exec|array_map|assert)\s{0,3}(?:&|$)|\brunphp\s{0,3}=\s{0,3}['"]yes|\{[a-z]{2,20}(?:/[a-z]{2,20})?:if[:(]|;\s{0,3}(?:system|exec|passthru|shell_exec)\s{0,3}\(\s{0,3}['"]|\bset_time_limit\s{0,3}\(\s{0,3}0\s{0,3}\)\s{0,3};"#,
        ),
        lean(
            "code-exec",
            Rce,
            false,
            "Programas abiertos desde Groovy, Lua, Python o Ruby",
            r#"(?i)["']\s{0,3}\.\s{0,3}execute\s{0,3}\(\s{0,3}\)|\bio\.popen\s{0,3}\(|\bos\.execute\s{0,3}\(|\bnew\s{1,5}(?:java\.lang\.)?ProcessBuilder\s{0,3}\(|__import__\s{0,3}\(\s{0,3}['"](?:os|subprocess|pty|socket)|\bimport\s{1,3}os\s{0,3};\s{0,3}os\.|\bpty\.spawn\s{0,3}\(|\bKernel\.(?:exec|system|open)\b|\bIO\.popen\s{0,3}\(|\bProcess\.(?:spawn|Start)\s{0,3}\(\s{0,3}["']|\bchild_process\b[^\n]{0,40}\b(?:exec|spawn)(?:Sync)?\s{0,3}\(|\bWScript\.Shell\b|\bCreateObject\s{0,3}\(\s{0,3}"|\bInvoke-(?:Expression|WebRequest)\b|\bIEX\s{0,3}\(|\bDownloadString\s{0,3}\(|@GrabConfig|@ASTTest|\bScriptEngineManager\b|\bexec\s{0,3}\(\s{0,3}["']import\s"#,
        ),
        rule(
            "server-include",
            Rce,
            false,
            "Inclusiones del servidor: <!--#exec",
            r"(?i)<!--\s{0,5}#\s{0,5}(?:exec|include|echo|config|printenv|set|fsize)\b|<esi:(?:include|vars|inline|debug)\b",
        ),
        // --- Fallas conocidas, por lo que mandan
        rule(
            "react-flight",
            Rce,
            true,
            "React2Shell: componentes de servidor de React y Next.js",
            r#"\$[0-9a-fA-F]{1,6}:(?:[a-zA-Z0-9_]{1,30}:){0,4}(?:constructor|__proto__|prototype)\b|"status"\s{0,5}:\s{0,5}"resolved_model"|"_formData"\s{0,5}:\s{0,5}\{\s{0,5}"get"\s{0,5}:\s{0,5}"\$"#,
        ),
        rule(
            "php-session-upload",
            Rce,
            false,
            "PHP2Shell: sesión de PHP dentro de un formulario con archivos",
            r"(?:^|\n)PHP_SESSION_UPLOAD_PROGRESS\s{0,3}\n|(?:\[[^\]\n]{0,40}\]){24}",
        ),
        rule(
            "php-gadget",
            Rce,
            false,
            "Fallas de PHP: ThinkPHP, PEAR, Laravel Ignition",
            r"(?i)[\\/]think[\\/]\w{1,40}[\\/]invokefunction|\bfunction=call_user_func(?:_array)?\b|\+?\bconfig-create\b[ +]{1,3}/|MakeViewVariableOptionalSolution|\[#(?:post_render|pre_render|lazy_builder|access_callback)\]",
        ),
        // --- Fallas conocidas de programas que la app sí puede tener. Se prueban en `test/cves.mjs`
        lean(
            KNOWN_ADDRESS,
            Rce,
            true,
            "Direcciones de fallas conocidas: Exchange, TeamCity, WordPress, Tomcat",
            r#"(?ix)
            /autodiscover/autodiscover\.json[^\n]*/(?:powershell|mapi/|ews/|ecp/|owa/)
            |/app\?(?:[^\n]*&)?service=page/setupcompleted
            |\?(?:[^\n]*[&;])?jsp=/?app/rest/
            |/v1/config/application\?(?:[^\n]*&)?public=true
            |/admin-ajax\.php\?(?:[^\n]*action=pods_admin[^\n]*meta-box-loader|[^\n]*meta-box-loader[^\n]*action=pods_admin)
            |/cmd_realtime\.php\?[^\n]*[;|&`]
            |/config/getuser\?index=
            |\?--(?:templatespath|configpath|basepath)=
            |\?unix:[^|\n]{20}[^|\n]*\|https?:
            |\.jsp(?:/|\x20|::\$data)\??$
            |\.session\??$
            |/vropspluginui/rest/services/uploadova
            |/service/extension/backup/mboximport
            |/json/setup-restore(?:-local|-progress)?\.action
            |/goanywhere/lic/accept
            |/oa_html/syncservlet
            |/wp-automatic/inc/csv\.php
            |[?&]auth=ywrtaw46mtek
            |\?(?:phpinfo=\d|=phpinfo$)
            |[?&]rest_route=/gravitysmtp/v1/tests/
            "#,
        ),
        lean(
            "known-flaw",
            Rce,
            true,
            "Cargas de fallas conocidas: Magento, Struts, Craft CMS, XWiki, Livewire",
            r#"(?ix)
            this\.gettemplatefilter\(|addafterfiltercallback
            |"dataisurl"\s{0,5}:
            |"sessionconfig"\s{0,5}:\s{0,5}\{[^}]*"savepath"
            |"(?:__)?class"\s{0,5}:\s{0,5}"(?:guzzlehttp|monolog|yii|craft|illuminate|symfony|laravel|phpunit)\\{1,4}\w
            |\bwp_c\S{1,2}pabilities(?:\]?\[|"\s{0,5}:|=)
            |"_template"\s{0,5}:\s{0,5}"[^"]*(?:://|\.\./)
            |params\.resource\.loader\.enabled|\bv\.template\.custom=
            |\btop\.uploadfilename\b|\buploadfilename"?[\s=:]{1,6}"?[^\n&"]*\.\.[/\\]
            |\buser\[email\]\[\][^\n]+\buser\[email\]\[\]
            |<include>[^<\n]+</include>
            |<(?:j:jelly|g:evaluate)\b
            |\}\}\}\s{0,5}\{\{(?:async|groovy|python|velocity)\b
            |"_metadata"\s{0,5}:\s{0,5}\{\s{0,5}"classname"
            |<(?:\w{1,20}:)?retrievalmethod\s[^>]*uri\s{0,3}=\s{0,3}["']https?:
            |___s_o_s_t_r_e_a_max___
            |^need_fuck=
            |\\?"\s{1,5}-(?:oq|x)\s{0,3}/
            |\(metadata\s[^\n]*\n?[^\n]*\bqx\{
            |(?:^|[=&"])%\{\s{0,5}['"(\#@]
            "#,
        ),
        lean(
            "known-header",
            Rce,
            true,
            "Encabezados de fallas conocidas: Palo Alto, FortiGate, WooCommerce, Exchange",
            r#"(?ix)(?:^|\n)(?:
            x-pan-authcheck:\x20off
            |x-wcpay-platform-checkout-user:
            |x-silock-transaction:\x20folder_add_by_path
            |vlsync:\x20[^\n]*\.\.[/\\]
            |soapaction:\x20[^\n]*purenetworks\.com/hnap1/[^\n]*[`;|$]
            |authorization:\x20[^\n]*credential=crushadmin/
            |authorization:\x20bearer\x20[^\n]*'(?:\s|/\*\*/){0,5}(?:or\b|and\b|union\b|;|\|\||/\*)
            |cookie:\x20[^\n]*(?:x-beresource|x-anonresource-backend|sessid=[^;\n]*\.\./)
            |forwarded:\x20[^\n]*by="?\[?127\.0\.0\.1
            |[\w-]{1,40}:\x20php://filter
            )"#,
        ),
        rule(
            "object-gadget",
            Rce,
            false,
            "Objetos que corren código al abrirse: Fastjson, YAML, .NET",
            r#"(?i)"@type"\s{0,5}:\s{0,5}"L?(?:com\.sun|com\.mchange|org\.apache|java|javax)\.|!!(?:javax?\.|com\.sun\.|python/(?:object|module|name))|!ruby/object|\bSystem\.Windows\.Data\.ObjectDataProvider\b|\bTypeConfuseDelegate\b|<java\.util\.PriorityQueue\b|\bserialization\s?=\s?['"]custom['"]|\bcom\.sun\.(?:org\.apache\.x|security\.auth\.module\.JndiLoginModule\b)"#,
        ),
        rule(
            "text-lookup",
            Rce,
            true,
            "Text4Shell: ${script:…}, ${dns:…}",
            r"(?i)\$\{\s{0,5}(?:script:\w{1,20}:|dns:address\|?|url:UTF-?8:)",
        ),
        rule(
            "node-code",
            Rce,
            false,
            "Código de Node que abre programas",
            r#"(?i)\bprocess\.mainModule\b|\bprocess\.binding\s{0,3}\(|\brequire\s{0,3}\(\s{0,3}['"](?:node:)?child_process['"]\s{0,3}\)\s{0,3}\.\s{0,3}(?:exec|spawn|fork)"#,
        ),
        rule(
            "reverse-shell",
            Rce,
            false,
            "Consola hacia afuera: /dev/tcp, mkfifo",
            r"(?i)/dev/(?:tcp|udp)/[a-z0-9_.-]{1,60}/\d|\b(?:ba|z|da)?sh\s{1,5}-i\s{0,5}[>&0-9]{1,4}|\bmkfifo\s{1,5}/tmp/|\bnc(?:at)?\s{1,5}(?:-\w{1,5}\s{1,5}){0,3}-e\s{1,5}/bin/|\bbase64\s{1,5}(?:-d|--decode)\s{0,5}\|\s{0,5}(?:ba)?sh\b",
        ),
        rule(
            "next-middleware",
            Operator,
            true,
            "Saltarse el control de acceso de Next.js",
            r"\b(?:src/)?middleware(?::(?:src/)?middleware){2,}|\bpages/_middleware\b",
        ),
        rule(
            "jndi",
            Rce,
            true,
            "Log4Shell: ${jndi:…}",
            r"(?i)\$\{\s{0,5}(?:jndi|\$\{[^}]{0,30}\}\s{0,5}ndi|j\$\{|\$\{(?:::-|lower:|upper:|env:))|\$\{\s{0,5}[a-z]{0,6}\$\{[^\n]*?:/{1,2}[a-z0-9_-]+\.[a-z]|\bj\$\{[a-z]{1,10}:[^\n}]*-n?d?\}",
        ),
        rule(
            "shell-download",
            Rce,
            true,
            "wget o curl tras un separador",
            r"(?i)(?:[;|`&]|\$\()\s{0,10}(?:wget|curl|tftp|nc|ncat|busybox)\s{1,10}(?:-[a-z]{1,4}\s{1,10}){0,3}(?:https?://|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})",
        ),
        rule(
            "shell-exec",
            Rce,
            true,
            "Un shell tras un separador",
            r"(?i)(?:[;|`]|\$\(|&&)\s{0,10}(?:/bin/(?:ba)?sh|/usr/bin/(?:env|python3?|perl)|cmd(?:\.exe)?\s{1,10}/c|powershell(?:\.exe)?\s)",
        ),
        rule(
            "php-code",
            Rce,
            true,
            "Código PHP",
            r"(?i)<\?php\b|\b(?:eval|assert|system|passthru|shell_exec)\s{0,5}\(\s{0,5}(?:base64_decode|\$_(?:GET|POST|REQUEST|COOKIE))|allow_url_include|auto_prepend_file",
        ),
        rule(
            "template-probe",
            Rce,
            true,
            "Plantillas: {{7*7}}",
            r"(?:\{\{|\$\{|#\{)\s{0,5}\d{1,6}\s{0,5}\*\s{0,5}\d{1,6}\s{0,5}\}",
        ),
        rule(
            "shell-probe",
            Rce,
            false,
            "Comandos de prueba: ;whoami, $(id)",
            r"(?i)(?:[;|`]|&&|\$\()\s{0,10}(?:whoami|uname(?:\s{1,5}-a)?|ifconfig|ping\s{1,5}-[cn]\s{0,5}\d{1,4}\s{1,5}\S{1,80}|(?:/usr)?(?:/bin/)?cat\s{1,5}/\S{1,80}|nslookup\s{1,5}\S{1,80})\s{0,10}(?:$|[;|`)&#\n>])|[;|`]\s{0,5}(?:curl|wget)\s{1,5}[a-z0-9-]{1,60}\.[a-z0-9.-]{2,100}\s{0,5}[;|`]|(?:[;|&]|\$\()\s{0,5}(?:ls\s{1,3}-[a-z]{1,5}\s{1,3}/|dir\s{1,3}[a-z]:\\|(?:/usr)?/bin/id(?-u:\b)|nc(?:at)?\s{1,3}-l|ping\s{1,3}-[a-z]\s{1,3}\d)|\$\(\s{0,5}id\s{0,5}\)|\$(?:\{IFS\}|IFS[^a-z=\s]|IFS[A-Z]{3,10}\$)|(?-u:\b)echo(?-u:\b)[^\n]{0,20}\$\(\(\s{0,3}\d{1,6}\s{0,3}[-+*]\s{0,3}\d{1,6}\s{0,3}\)\)|(?-u:\b)(?:print|exec|system|passthru|popen|proc_open|shell_exec)\s{0,3}\(\s{0,3}`|`(?:/usr)?/s?bin/[a-z]|=\$\(\s{0,3}echo\s{1,3}[a-z0-9_]{1,20}\s{0,3}\)|^\$\(\s{0,3}printf(?-u:\b)",
        ),
        rule(
            "shellshock",
            Rce,
            true,
            "Shellshock: () { :; };",
            r"\([\x00\s]{0,3}\)[\s.]{0,5}\{[\s.]{0,5}[:_]\w{0,10}[\s.]{0,5};|(?:^|=)\(\)\s{1,3}\{\s",
        ),
        rule(
            "template-object",
            Rce,
            false,
            "Objetos de Python en plantillas",
            r"__(?:globals|builtins|subclasses|mro|import)__|\{\{[^{}]{0,80}(?:\.__class__|\bconfig\.items|\bself\._|request\.application)|<%=\s{0,5}\d{1,4}\s{0,5}\*",
        ),
        rule(
            "shell-chain",
            Rce,
            false,
            "Comandos encadenados: ; rm -rf /, $(sleep 5), ; bash -c",
            r#"(?i)(?:[;|`&\n]|\$\()\s{0,5}(?:rm\s{1,5}-[rf]{1,2}\s{1,5}[/~*.]|(?:ba|z|da|k)?sh\s{1,5}-c\s|python[23]?\s{1,5}-c\s|perl\s{1,5}-e\s|php\s{1,5}-r\s|node\s{1,5}-e\s|ruby\s{1,5}-e\s)|(?:[;|`&]|\$\()\s{0,5}sleep\s{1,5}\d{1,4}\s{0,5}(?:$|[;|`)&#\n"])|\b[a-z]{1,6}(?:''|\\)[a-z]{1,6}\s{1,3}/(?:etc|proc|var|home|root)/|\b(?:system|exec|eval|passthru|shell_exec|popen)\s?\(\s?['"`]\s?(?:touch|ping|curl|wget|id|cat|nc|sh|bash|whoami|sleep\s{1,3}\d|pwd|ls|uname|phpinfo)\b"#,
        ),
        rule(
            "shell-word",
            Rce,
            false,
            "Comandos cortos: ; ls, | id, && env",
            r#"(?i)(?:[;|`&]|\$\()\s{0,5}(?:ls(?:\s{1,3}-[a-z]{1,5})?(?:\s{1,3}/\S{0,80})?|id|env|dir|pwd|ps(?:\s{1,3}(?:aux|-ef))?|hostname|ipconfig|netstat(?:\s{1,3}-\w{1,6})?|dir\s{1,3}[a-z]:\\[^\n;|&]{0,80}|ping\s{1,3}\S{1,80})\s{0,5}(?:$|[;|`)&#\n"])|(?:^|")\n(?:id|whoami|ls|env)\n|^(?:ls\s{1,3}-[a-z]{1,5}\s{1,3}/\S{0,80}|ipconfig(?:\s{1,3}/all)?|cat\s{1,3}/\S{1,80})$"#,
        ),
        rule(
            "template-engine",
            Rce,
            true,
            "Motores de plantillas: Jinja, Velocity, Smarty, Vue",
            r#"(?i)\{\{[^{}]{0,80}(?:\.constructor\s{0,3}[.(]|\bconstructor\.constructor|\b(?:cycler|joiner|lipsum|namespace)\.|\.__init__)|\{\{\s{0,5}\d{1,6}\s{0,5}\*\s{0,5}['"]\d|#set\s{0,3}\(\s{0,3}\$\w{1,40}\s{0,3}=|\{/?php\}|\{%\s{0,5}(?:debug\s{0,5}%|print\s{0,3}\()|\{\{\s{0,5}(?:config(?:\.|\s{0,3}\}\})|self\.|settings\.SECRET|url_for\.|get_flashed_messages|get_user_file|_self|dump\s{0,3}\(|app\.request|\[\]\.|['"]{2}\.)|\{\{=?\s{0,3}\d{1,6}\s{0,3}[-+*/]\s{0,3}\d{1,6}\s{0,3}\}|@\(\s{0,3}\d{1,5}\s{0,3}[*+]\s{0,3}\d{1,5}\s{0,3}\)|<#assign\s|\?new\s{0,3}\(\s{0,3}\)|\[\[\$\{|__\$\{|\{\{#with\s{1,5}["']|\{%\s{0,5}(?:import|include|extends|for\s[^%]{1,60}\bin\b)[^%]{0,80}(?:\bos\b|__|/etc/|popen)|[*@~%]\{\s{0,3}\d{1,4}\s{0,3}\*\s{0,3}\d{1,4}\s{0,3}\}|\$\{\s{0,3}T\s{0,3}\("#,
        ),
        rule(
            "internal-address",
            Rce,
            false,
            "Datos internos de la nube: 169.254.169.254",
            r"(?i)169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|://(?:2852039166|0xa9fea9fe)\b",
        ),
        lean(
            "disguised-address",
            Rce,
            true,
            "Direcciones internas disfrazadas: 0x7f000001, [::ffff:127.0.0.1]",
            r#"(?i)://(?:[^/\s@]{0,60}@)?(?:0x(?:7f|a9|0a|c0a8)[0-9a-f]{4,6}|2130706433|2852039166|3232235\d{3}|0?17700000001|0?25177524776|(?:0x[0-9a-f]{1,2}|0[0-7]{2,4})(?:\.(?:0x[0-9a-f]{1,2}|[0-7]{1,4})){3}|(?:127|169)\.\d{1,8}|(?:127|169)\.\d{1,3}\.\d{3,5}|\[(?:0{0,4}:){2,7}(?:ffff:)?(?:127\.|10\.|169\.254|a9fe:|7f00:|0{0,3}1\])[0-9a-f:.]{0,12}\]?|\[fd00:ec2::254\]|(?:127\.0\.0\.1|169\.254\.169\.254|localhost)\.)(?:[:/?#\s"'&]|$)|(?:127\.0\.0\.1|169\.254\.169\.254|10\.\d{1,3}\.\d{1,3}\.\d{1,3})\.(?:nip|sslip|xip)\.io|\b(?:localtest|lvh|vcap)\.me\b|https?://\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?@|\binstance-data(?:\.ec2\.internal)?/|/computeMetadata/v1|/latest/(?:meta-data|user-data|api/token)\b|/metadata/(?:instance|identity)\b\?"#,
        ),
        lean(
            "local-address",
            Rce,
            false,
            "Una dirección de la misma máquina: http://localhost, http://127.0.0.1",
            r#"(?i)=\s{0,3}https?://(?:[^/\s@]{0,60}@)?(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|\[::1?\]|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?:[:/?&]|$)"#,
        ),
        lean(
            "callback-host",
            Rce,
            true,
            "Dominios con que se prueba si un ataque sirvió: oast.fun, interact.sh",
            r#"(?i)\b[\w-]{1,63}\.(?:oast\.(?:fun|pro|live|site|online|me)|oastify\.com|interact\.sh|interactsh\.com|burpcollaborator\.net|dnslog\.(?:cn|link|pw)|ceye\.io|requestrepo\.com|bxss\.(?:me|in)|xss\.(?:ht|report)|eyes\.sh|dnslog\.store|r87\.(?:me|com)|pipedream\.net/[\w-]{0,40}(?:ssrf|xxe|rce))\b"#,
        ),
        rule(
            "file-scheme",
            Traversal,
            false,
            "php://, gopher://, file:///etc",
            r"(?i)\b(?:php|phar|expect|gopher|dict|netdoc|zip|compress\.zlib|glob|ogg|ssh2(?:\.\w{1,8})?)://|(?:^|=)\s{0,3}(?:ldaps?|tftp|jar:https?|netdoc)://|=\s{0,3}file://[\w:.]{1,40}/|\bfile:/{1,3}(?:etc|proc|root|var|home)/",
        ),
        lean(
            "xml-doctype",
            Traversal,
            false,
            "XML que trae otro documento o crece sin fin: DOCTYPE SYSTEM, lol",
            r#"(?i)<!entity\s{1,5}%\s|<!doctype\s{1,5}[\w:.-]{1,60}\s{1,5}system\s{1,5}["']\s{0,3}(?:["']|https?:|ftp:|file:|/)|<!entity[^>]{1,100}["']\s{0,3}(?:&\w{1,20};\s{0,2}){3}|<xi:include\b[^>]{0,200}\bhref|<!entity[^>]{1,100}\bpublic\b[^>]{1,100}["'](?:file|ftp|php|expect):"#,
        ),
        rule(
            "xml-entity",
            Traversal,
            true,
            "XXE: entidades de XML que leen archivos",
            r"(?i)<!entity\b[^>]{1,200}\bsystem\b",
        ),
        rule(
            CRLF,
            Operator,
            true,
            "Encabezados metidos en la dirección",
            r"(?i)[\r\n\x{560a}\x{560d}]\s{0,5}(?:set-cookie|location|content-(?:type|length)|transfer-encoding|x-[a-z-]{1,40})\s{0,5}:",
        ),
        rule(
            "strange-charset",
            Tool,
            false,
            "Letras de otra época para esconder el texto: IBM037, UTF-7",
            r#"(?i)\bcharset\s{0,5}=\s{0,5}"?(?:ibm-?\d|cp-?(?:037|500|1047|1140)\b|x-ebcdic|utf-?7\b)"#,
        ),
        // --- XSS
        rule(
            "script-tag",
            Xss,
            false,
            "<script>, <iframe>",
            r"(?i)<\s{0,5}(?:\w{1,10}:)?(?:script|iframe|object|embed)\b(?:\s{0,10}>|[\s/][^<>]{0,300}(?:>|\bsrc\s{0,5}=|\bhref\s{0,5}=))|</\s{0,5}script\s{0,5}>",
        ),
        rule(
            "js-url",
            Xss,
            false,
            "javascript:",
            // `javascript:;` y `javascript:void(0)` son enlaces que no hacen nada
            r#"(?i)\bjavascript\s{0,5}:(?:[^\s;"'&,<>)\\v]|\s{1,10}[a-uw-z][\w.\[\]]{0,60}\s?[(`=]|v(?:[^o]|o[^i])|void\s?\(0\)\s{0,3}[;,]\s{0,3}[a-z]|["'][/+a-z(*\\])"#,
        ),
        rule(
            "event-handler",
            Xss,
            false,
            "onerror=, onload=",
            // `?onload=lista` es el nombre de un dato, no un atributo
            r#"(?i)[^&?\w.]on(?:error|load|mouseover|focus|click|toggle|animationstart|pointerenter)\s{0,10}=|<[a-z][^<>]{0,200}[\s/"']on[a-z]{3,20}\s{0,10}=|\bon[a-z]{3,30}\s{0,5}=\s{0,5}["']?\s{0,3}(?:alert|confirm|prompt|eval)\s{0,3}[(`]|<[a-z][^<>]{0,100}\bstyle\s{0,3}=\s{0,3}["']?[^"'<>]{0,60}expression\s{0,3}\("#,
        ),
        rule(
            "data-page",
            Xss,
            false,
            "Páginas metidas en un dato: data:text/html",
            r#"(?i)\bdata:(?:text/html|application/xhtml\+xml)\s{0,5}[;,]|<\s{0,5}base\s[^>]{0,80}\bhref\s{0,5}=|<\s{0,5}meta\s[^>]{0,80}http-equiv\s{0,5}=\s{0,5}["']?refresh"#,
        ),
        rule(
            "js-disguised",
            Xss,
            false,
            "javascript: escondido: java&#115;cript:, vbscript:",
            r"(?i)\bjava(?:&(?:#x?[0-9a-f]{1,6}|tab|newline);?|\t|\\t){1,5}s?cript\s{0,5}:|\bjavascript(?:&colon;|&#x?0{0,5}(?:58|3a);?)|\bvbscript\s{0,5}:\s{0,5}(?:\w{1,40}\s{0,3}\(|document\b)|\bADw(?:AIQ)?-\s?/?(?:DOCTYPE|ENTITY)|\bADw-/?(?:script|img|svg)\b",
        ),
        rule(
            "js-obfuscated",
            Xss,
            false,
            "JavaScript partido para esconderlo: window['al'+'ert']",
            r#"(?ix)
              \b(?:window|top|self|parent|frames|this|globalThis|document)\s{0,3}\[\s{0,3}(?:/\*[^*]{0,40}\*/\s{0,3})?
                (?:['"][^'"\n]{0,40}(?:['"][\s+]{1,5}['"]|\\(?:x[0-9a-f]{2}|u\{?[0-9a-f]{2}|[0-7]{2,3}))
                  |['"](?:alert|eval|prompt|confirm|atob)['"]|/\w{1,20}/\s{0,3}\.\s{0,3}source|\([\s+]{0,3}\{\s{0,3}\}[\s+]{0,3}\[\])
              |(?:'\\x[0-9a-f]{2}'\s{0,3}\+\s{0,3}){3}
              |\bconstructor\s{0,3}\.\s{0,3}constructor\s{0,3}\(
              |\beval\s{0,3}\(\s{0,3}atob\s{0,3}\(
              |<\s{0,3}animate\b[^>]{0,200}\battributeName\s{0,3}=\s{0,3}["']?(?:xlink:)?href"#,
        ),
        lean(
            "js-loose",
            Xss,
            false,
            "JavaScript suelto: alert(document.domain), document.cookie",
            r#"(?ix)
              (?:^|[=;"'>}()!,\s:?&|\[])(?:alert|confirm|prompt)\s{0,3}(?:\?\.)?\s{0,3}(?:\(|\x60)\s{0,3}(?:document|window|self|top|origin|location|string\.fromcharcode|atob|/\w{1,20}/|["'\x60]?\s{0,2}(?:xss\w{0,10}|\d{1,6})\s{0,2}["'\x60]?\s{0,3}[)\x60])
              |\bdocument\s{0,3}(?:\?\.|\.|\[\s{0,3}['"]{1,2})\s{0,3}(?:cookie|vulnerable)\b
              |\bdocument\s{0,3}\.\s{0,3}write(?:ln)?\s{0,3}(?:\x60|\(\s{0,3}(?:atob|["'\x60]\s{0,3}<\s{0,3}(?:script|img|iframe)|string\.fromcharcode))
              |\(\s{0,3}(?:alert|confirm|prompt)\s{0,3}\)\s{0,3}[(\x60]
              |["']\s{0,3}on[a-z]{3,20}\s{0,3}=\s{0,3}["']?\s{0,3}\(?\s{0,3}\w{1,30}\s{0,3}\)?\s{0,3}(?:\(\s{0,3}["'\x60]?\w{0,20}["'\x60]?\s{0,3}\)|\x60)\s{0,3}(?:&|$|//|>|["'])
              |\[[^\]\n]{0,10}\]\s{0,3}\.\s{0,3}(?:some|map|find|every|filter|foreach|findindex)\s{0,3}\(\s{0,3}(?:alert|confirm|prompt|eval)\b
              |(?:^|[^\w.])string\.fromcharcode\s{0,3}\(\s{0,3}(?:\d{1,3}\s{0,3},\s{0,3}){2}
              |\bexpression\s{0,3}\(\s{0,3}(?:alert|confirm|prompt|eval|document|\(\s{0,3}window)
              |["'=\s](?:livescript|mocha)\s{0,3}:\s{0,3}[\w\[]
              |\bjav\s{1,5}ascript\s{0,3}:|scrscriptipt|\bjavascript\#|java\\?s\\?c\\ript
              |-moz-binding\s{0,3}:|\bbehaviou?r\s{0,3}:\s{0,3}url\s{0,3}\(|\bbinding\s{0,3}:\s{0,3}url\s{0,3}\(
              |\bdatasrc\s{0,3}=\s{0,3}["']?\#
              |<\s{0,3}style\b[^>]{0,80}\btype\s{0,3}=\s{0,3}["']?text/javascript
              |@im\\port
              |<\s{0,3}(?:table|body|td|th|thead|tbody|tfoot|tr)\b[^>]{0,80}\bbackground\s{0,3}=\s{0,3}["']?\s{0,3}(?:https?:)?//
              |\.constructor\s{0,3}\.\s{0,3}prototype\s{0,3}[}.\[]|'constructor'\s{0,3};
              |\b(?:self|window|top|this|parent)\s{0,3}\[[^\]\n]{1,80}\]\s{0,3}\(\s{0,3}(?:\d|["'\x60/]|document|self)
              |\blocation\s{0,3}(?:\.\s{0,3}href\s{0,3})?=\s{0,3}["'\x60](?:\\x|\\u|javascript|data:)
              |\b(?:setTimeout|setInterval|Function|eval)\s{0,3}(?:\(|\x60)\s{0,3}["'\x60]\s{0,3}(?:alert|confirm|prompt|document|\\x|\\u|fetch\s{0,3}\()
              |\bimport\s{0,3}\(\s{0,3}["'\x60](?:https?:)?//
              |\bon[a-z]{3,30}\s{0,5}=\s{0,5}["']?\s{0,3}(?:(?:window|self|top|parent|globalthis|document|location|this)\s{0,3}[.\[=]|javascript\b|fetch\s{0,3}\(|import\s{0,3}\(|new\s{1,3}function|\\u|\[)"#,
        ),
        rule(
            "js-breakout",
            Xss,
            false,
            "Salirse de un texto en JavaScript: ';alert(1)//",
            r#"(?i)['"][;)}+*-]{1,4}(?:alert|confirm|prompt|eval)\s{0,3}[(`]|\b(?:alert|confirm|prompt)\.(?:call|apply)\s{0,3}\(|\$\{\s{0,3}(?:alert|confirm|prompt|eval)\s{0,3}\("#,
        ),
        rule(
            "html-remote",
            Xss,
            false,
            "HTML que trae cosas de otro sitio: <form>, <link>, @import",
            r#"(?i)<\s{0,3}form\b[^>]{0,200}\baction\s{0,3}=\s{0,3}["']?(?:https?:)?//|<\s{0,3}link\b[^>]{0,200}\bhref\s{0,3}=|<\s{0,3}style\b[^>]{0,80}>[^<]{0,200}@import|\bxlink:href\s{0,3}=\s{0,3}["']?data:|<\s{0,3}use\b[^>]{0,80}\bhref\s{0,3}=\s{0,3}["']?(?:data:|https?:)"#,
        ),
        // --- Números disfrazados
        rule(
            "encoded-sql",
            Sqli,
            false,
            "SQL en hexadecimal: OR 0x31=0x31",
            r"(?i)\b(?:or|and|xor|having)[\s(]{1,10}0(?:x[0-9a-f]{1,64}|b[01]{1,64})\s{0,10}(?:=|<|>|like\b)|\b(?:concat(?:_ws)?|char|unhex|group_concat)\s{0,5}\(\s{0,5}0x[0-9a-f]",
        ),
        rule(
            "encoded-number",
            Encoded,
            false,
            "Un número en hexadecimal, binario u octal: 0x1F, 0b101",
            &ENCODED,
        ),
        // --- Archivos que se suben
        file("file-virus", "Virus de prueba (EICAR)"),
        file(
            "file-program",
            "Programas: .exe, .msi, .jar, Linux, macOS, aunque digan ser una foto",
        ),
        file(
            "file-webshell",
            "Páginas de servidor: .php, .jsp, .asp, o su código en una imagen",
        ),
        file(
            "file-disguise",
            "Imágenes y PDF que por dentro son una página o un programa",
        ),
        file("file-svg", "Imágenes SVG con JavaScript"),
        file(
            "file-macro",
            "Documentos de Office con macros: .xlsm, .docm",
        ),
        file("file-script", "Scripts: .sh, .bat, .ps1"),
        file("file-zip", "Comprimidos con un programa adentro"),
        // --- Herramientas que se anuncian
        rule(
            "tool-user-agent",
            Tool,
            true,
            "sqlmap, nuclei, ffuf, nikto, Artex…",
            r"(?i)sqlmap|artex-assessment|fuzz faster|projectdiscovery|kiterunner|dirsearch|katana/|jwt_?tool|dalfox|x8/|whatweb|wapiti|burpcollaborator|\bbbot/|havij|sqlninja|jsql|nikto|acunetix|nessus|openvas|wpscan|joomscan|nuclei|zgrab|masscan|dirbuster|gobuster|feroxbuster|ffuf|wfuzz|nmap scripting|w3af|arachni|netsparker|appscan|commix|xsstrike|l9explore|l9tcpid|libredtail|hexstrike|pentest-?gpt|\bstrix/|\bzap/|owasp[ _-]?zap|burp ?suite|interactsh|subfinder|naabu|gospider|hakrawler|crlfuzz|tplmap|sstimap|ssrfmap|nosqlmap|paramspider|droopescan|cmsmap|metasploit|\bvega/|skipfish|whatwaf|wafw00f|jaeles|xray/|goby/|leakix|\bcairn-agent|\.nasl\b",
        ),
    ]
});

/// Los encabezados con su nombre, menos el `User-Agent`, que se revisa aparte. Van como llegaron, como los leería la app,
/// y con los tokens abiertos.
pub fn inspect_headers(
    headers: &HeaderMap,
    allowed: &dyn Fn(&'static Rule) -> bool,
) -> Option<Hit> {
    let host = headers.get("host").and_then(|h| h.to_str().ok());
    let (mut all, mut own) = (String::new(), String::new());
    for (name, value) in headers {
        if name == "user-agent" {
            continue;
        }
        let value = String::from_utf8_lossy(value.as_bytes());
        let mine = name == "referer" && host.is_some_and(|host| from_host(&value, host));
        let to = if mine { &mut own } else { &mut all };
        to.push_str(&format!("{name}: {value}\n"));
        if value.contains('%') {
            to.push_str(&decode(&value, false));
            to.push('\n');
        }
        for token in tokens(&value) {
            // en una cookie hay sitios que le dan uno sin firma a quien no ha entrado
            let guest = name == "cookie" && token.to_ascii_lowercase().contains("\"none\"");
            to.push_str(&format!(
                "{}: {token}\n",
                if guest { "guest" } else { "jwt" }
            ));
        }
    }
    let strict = |rule: &'static Rule| IN_HEADERS.contains(&rule.id) && allowed(rule);
    let foreign = |rule: &'static Rule| {
        (IN_FOREIGN.contains(&rule.id) || ONLY_HEADERS.contains(&rule.id)) && allowed(rule)
    };
    // un navegador no manda la consulta del sitio de donde viene: si trae un ataque, alguien la escribió
    let from = headers.get("referer").filter(|_| own.is_empty());
    let from = from.and_then(|v| v.to_str().ok()?.split_once('?'));
    scan(&all, Part::Headers, &|r| strict(r) || foreign(r))
        .or_else(|| scan(&own, Part::Headers, &strict))
        // un ataque en base64 dentro de una cookie
        .or_else(|| {
            base64_in(&all).find_map(|open| {
                scan(&decode(&open, false), Part::Headers, &|r| {
                    IN_FOREIGN.contains(&r.id)
                        && !["serialized", "sensitive-file"].contains(&r.id)
                        && allowed(r)
                })
            })
        })
        .or_else(|| {
            let hit = unwrapped(&decode(from?.1, true), Part::Query, &|r| {
                // `and 1=1` también lo busca quien quiere aprender
                unhideable(r) && r.id != "numeric-tautology" && allowed(r)
            })?;
            let part = Part::Headers;
            Some(Hit { part, ..hit })
        })
}

/// ¿Esta dirección es de este dominio?
fn from_host(url: &str, host: &str) -> bool {
    let rest = url.split_once("://").map_or("", |(_, rest)| rest);
    rest.split(['/', '?', '#']).next() == Some(host)
}

/// El comienzo de cada JWT que haya, abierto: dice con qué se firma y con cuál llave.
fn tokens(value: &str) -> Vec<String> {
    static TOKEN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\b(ey[JA-Z][A-Za-z0-9_-]{8,2000})\.[A-Za-z0-9_-]*\.")
            .expect("expresión válida")
    });
    let found = TOKEN.captures_iter(value).take(5);
    found
        .map(|c| unbase64url(&c[1]).replace(['\n', '\r'], " "))
        .collect()
}

pub(crate) fn unbase64url(text: &str) -> String {
    let (mut out, mut bits, mut have) = (vec![], 0u32, 0);
    for b in text.bytes() {
        let six = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            _ => 63,
        };
        bits = bits << 6 | u32::from(six);
        have += 6;
        if have >= 8 {
            have -= 8;
            out.push((bits >> have) as u8);
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Una ruta que no existe y que el proyecto puso para atrapar a quien la busque.
pub const TRAP: &str = "trap";

/// Como se guardan y se comparan: sin mayúsculas ni `/` al final.
pub fn trap_path(path: &str) -> String {
    path.trim_end_matches('/').to_lowercase()
}

/// `/viejo/*` es todo lo que cuelga de `/viejo`, y ella misma.
pub fn covers(trap: &str, path: &str) -> bool {
    match trap.strip_suffix("/*") {
        Some(folder) => {
            let rest = path.strip_prefix(folder);
            rest.is_some_and(|r| r.is_empty() || r.starts_with('/'))
        }
        None => path == trap,
    }
}

/// La de estas rutas en la que cae la petición.
pub fn within<'a>(uri: &str, list: &'a [String]) -> Option<&'a String> {
    if list.is_empty() {
        return None;
    }
    let path = decode(uri.split('?').next().unwrap_or(""), false).replace('\\', "/");
    let path = trap_path(&path);
    list.iter().find(|t| covers(t, &path))
}

pub fn trapped(uri: &str, traps: &[String]) -> Option<Hit> {
    within(uri, traps).map(|t| Hit {
        rule: find(TRAP).expect("está en la lista"),
        part: Part::Path,
        sample: t.clone(),
    })
}

/// ¿Cae esta ruta en esta regla? Para saber si una que la app sí usa quedaría por fuera.
pub fn hits_path(rule: &'static Rule, path: &str) -> bool {
    scan(path, Part::Path, &|r| r.id == rule.id).is_some()
}

/// El motor anota estos por su cuenta; no son patrones.
pub const FLOOD: &str = "flood";
/// Pedir a ciegas rutas que no existen (`Engine::wandered`).
pub const SCAN: &str = "scan";
/// Tipo de las tres que cuentan las respuestas de error de la app (`Engine::answered`).
pub const ERRORS: &str = "errors";
/// Cuáles, y qué respuesta cuenta cada una.
pub static ANSWERS: [(&str, u16, &str); 3] = [
    ("errors-401", 401, "Sin sesión o clave mala: 401"),
    ("errors-403", 403, "Sin permiso: 403"),
    ("errors-500", 500, "La app falla: 500"),
];
/// Cuerpos más grandes de tantos MB. Nadie sabe de antemano cuánto sube cada app: empieza solo registrando.
pub const SIZE: &str = "size";
/// Un tipo de contenido que la ruta no recibe, y alguien que no puede entrar a ella.
pub const TYPE: &str = "type";
pub const ONLY: &str = "only";
/// Lo que una ruta pone por su cuenta: cada uno rechaza o, si se escoge ahí, bloquea.
pub const ROUTE_LIMITS: [&str; 4] = ["limit", SIZE, TYPE, ONLY];
/// Una ruta recibe muchas más solicitudes de lo normal: solo avisa (`usage.rs`).
pub const SURGE: &str = "surge";
/// Bloqueo por país. Apagado hasta que el proyecto lo pida.
pub const COUNTRY: &str = "country";
/// Un campo que una ruta nunca había recibido (`fields.rs`): solo se registra
pub const FIELDS: &str = "fields";
/// Bloqueo por proveedor de internet, ASN o VPN. Sin ninguno elegido no hace nada.
pub const NETWORK: &str = "network";
/// Mala fama según el servicio de Garita (`reputation.rs`). Apagada: prenderla manda allá cada IP que llega.
pub const REPUTATION: &str = "reputation";
/// Seguirle la corriente a quien quedó bloqueado (`honeypot.rs`). Apagada: prenderla le cuenta a Garita lo nuevo que llegue.
pub const HONEYPOT: &str = "honeypot";
/// Las tres cosas del honeypot que quedan en Ataques: pidió una de sus rutas, usó una llave señuelo, mandó algo nuevo.
pub const BAIT: &str = "honeypot-route";
pub const DECOY: &str = "honeypot-key";
pub const NOVEL: &str = "honeypot-new";
/// Desde qué puntaje y con cuántos reportes se rechaza o se bloquea: hacen falta los dos.
pub const DENY_SCORE: &str = "reputation-deny";
pub const DENY_REPORTS: &str = "reputation-deny-reports";
pub const BLOCK_SCORE: &str = "reputation-block";
pub const BLOCK_REPORTS: &str = "reputation-block-reports";
/// Tipo de las reglas propias (`scripts.rs`).
pub const CUSTOM: &str = "custom";
/// Lo que la app pide de una cuenta: no dejarla entrar o su límite por minuto (`identity.rs`)
pub const IDENTITY: &str = "identity";
/// Una cuenta bloqueada a mano desde el panel
pub const ACCOUNT: &str = "account";
/// La respuesta la dio el código del proyecto (`hooks.rs`), o la dio el WAF porque ese código falló
pub const CODE: &str = "code";
pub const CODE_FAILED: &str = "code-failed";
/// No se supo de quién es, y el proyecto pide rechazar eso
pub const UNSURE: &str = "identity-failed";
pub const RISK: &str = "account-risk";
pub const TOKENS: &str = "account-tokens";
pub const IPS: &str = "account-ips";
pub const COUNTRIES: &str = "account-countries";

/// Una regla que necesita saber de quién es la sesión. Solo existe donde la app manda el dato que usa.
pub struct AccountRule {
    pub id: &'static str,
    /// Uno de los campos de `identity::Account::fields`; vacío = basta con `[identity]`
    pub needs: &'static [&'static str],
    pub about: &'static str,
    pub detail: &'static str,
    pub mode: Mode,
}

/// Dos solicitudes a la vez de un usuario o de un cliente (condición de carrera).
pub const RACE: &str = "account-race";

pub static ACCOUNTS: [AccountRule; 6] = [
    AccountRule {
        id: IDENTITY,
        needs: &["block", "limitPerMinute"],
        about: "Lo que pide tu app",
        detail: "Las cuentas que no deja entrar, y su límite por minuto",
        mode: Mode::Deny,
    },
    AccountRule {
        id: RISK,
        needs: &["risk"],
        about: "Riesgo alto",
        detail: "Cuentas que tu app marca con riesgo alto",
        mode: Mode::Monitor,
    },
    AccountRule {
        id: COUNTRIES,
        needs: &["userId"],
        about: "Un usuario en varios países",
        detail: "Tantos países en menos de una hora, sin contar VPN: puede ser una sesión robada",
        mode: Mode::Monitor,
    },
    AccountRule {
        id: IPS,
        needs: &["userId"],
        about: "Un usuario desde muchas IP",
        detail: "Más de tantas IP en una hora. Una integración también puede hacerlo",
        mode: Mode::Monitor,
    },
    AccountRule {
        id: RACE,
        needs: &["userId", "customerId"],
        about: "Solicitudes a la vez",
        detail: "Condiciones de carrera: en las rutas que elijas, un usuario o un cliente no puede mandar otra hasta que termine la anterior, desde cualquier IP",
        // solo vale en las rutas con `RouteSettings::single`
        mode: Mode::Off,
    },
    AccountRule {
        id: TOKENS,
        needs: &[],
        about: "Probar tokens",
        detail: "Tantos distintos en Authorization que tu app rechaza en 5 minutos",
        mode: Mode::Monitor,
    },
];
pub const MANUAL: &str = "manual";

/// La red neuronal que aprende cómo se usa cada proyecto (`neural.rs`). Raro no es malo: nunca bloquea la IP, y empieza
/// solo registrando. Su número es desde qué puntaje registra; el otro, desde cuál rechaza.
pub const BEHAVIOR: &str = "behavior";
pub const BEHAVIOR_DENY: &str = "behavior-deny";
/// Lo que puede gastar en cada proyecto: porcentaje de un núcleo mientras aprende, y MB en total.
pub const BEHAVIOR_CPU: &str = "behavior-cpu";
pub const BEHAVIOR_RAM: &str = "behavior-ram";

/// Las reglas que cuentan algo: desde cuánto actúan si nadie lo cambia en el panel, y hasta dónde se puede cambiar.
pub struct Amount {
    pub id: &'static str,
    pub normal: u32,
    pub min: u32,
    pub max: u32,
}
const fn amount(id: &'static str, normal: u32, min: u32, max: u32) -> Amount {
    Amount {
        id,
        normal,
        min,
        max,
    }
}
/// Cuántos ataques dudosos de una IP en una hora la bloquean.
pub const STRIKES: &str = "strikes";
/// Los que llegan en el cuerpo van aparte: ahí cabe el código que alguien pega en un chat.
pub const BODY_STRIKES: &str = "strikes-body";
/// De esos, los inconfundibles (los que en la URL bloquean a la primera). Nunca más que `BODY_STRIKES`.
pub const SURE_STRIKES: &str = "strikes-body-sure";
pub static AMOUNTS: [Amount; 19] = [
    amount("errors-401", 20, 3, 500),
    amount("errors-403", 50, 3, 500),
    amount("errors-500", 30, 3, 500),
    amount(SIZE, 50, 1, 10_000),
    amount(STRIKES, 3, 1, 20),
    amount(BODY_STRIKES, 10, 1, 100),
    amount(SURE_STRIKES, 100, 1, 100),
    amount(SCAN, 20, 5, 500),
    amount(COUNTRIES, 2, 2, 20),
    amount(IPS, 10, 1, 200),
    amount(TOKENS, 20, 3, 500),
    amount(DENY_SCORE, 75, 1, 100),
    amount(DENY_REPORTS, 0, 0, 10_000),
    amount(BLOCK_SCORE, 90, 1, 100),
    amount(BLOCK_REPORTS, 0, 0, 10_000),
    amount(BEHAVIOR, 90, 50, 100),
    amount(BEHAVIOR_DENY, 97, 50, 100),
    amount(BEHAVIOR_CPU, 20, 1, 100),
    amount(BEHAVIOR_RAM, 32, 8, 512),
];

pub fn amount_of(id: &str) -> Option<&'static Amount> {
    AMOUNTS.iter().find(|a| a.id == id)
}

/// De dónde llega la petición, con lo que se hace si nadie dice otra cosa (`lists.rs`).
pub struct Origin {
    pub id: &'static str,
    pub about: &'static str,
    pub mode: Mode,
}
pub const ORIGINS: [Origin; 2] = [
    Origin {
        id: "tor",
        about: "Red Tor",
        mode: Mode::Block,
    },
    // mucha gente navega con VPN sin mala intención: detenerla es decisión de cada proyecto
    Origin {
        id: "vpn",
        about: "VPN conocidas",
        mode: Mode::Monitor,
    },
];

/// Cómo está una regla mientras no se cambie en el panel. `None` = no existe.
pub fn default_mode(id: &str) -> Option<Mode> {
    if [COUNTRY, REPUTATION, HONEYPOT].contains(&id) {
        return Some(Mode::Off);
    }
    if [SIZE, FIELDS].contains(&id) {
        return Some(Mode::Monitor);
    }
    if [FLOOD, SCAN].contains(&id) || ANSWERS.iter().any(|a| a.0 == id) {
        return Some(Mode::Block);
    }
    // detrás de un proveedor hay mucha gente común
    if id == NETWORK {
        return Some(Mode::Deny);
    }
    // hay quien los manda por trabajo: que decida cada proyecto
    if ["file-macro", "file-script", "file-zip"].contains(&id) {
        return Some(Mode::Monitor);
    }
    // hay apps que los usan: colores, máscaras, contratos
    if id == "encoded-number" || DOUBTFUL.contains(&id) {
        return Some(Mode::Monitor);
    }
    if let Some(rule) = find(id) {
        return Some(match rule.kind {
            _ if rule.strict => Mode::Off,
            // es un dato mal escrito: no dice que la IP ataque
            Kind::Encoded => Mode::Deny,
            // también lo hacen los programas de quien desarrolla
            Kind::Graphql => Mode::Deny,
            _ => Mode::Block,
        });
    }
    if id == BEHAVIOR {
        return Some(Mode::Monitor);
    }
    if let Some(rule) = ACCOUNTS.iter().find(|r| r.id == id) {
        return Some(rule.mode);
    }
    let bot = || bots::get(id).map(|b| b.mode);
    ORIGINS
        .iter()
        .find(|o| o.id == id)
        .map(|o| o.mode)
        .or_else(bot)
}

/// Lo que decide cada proyecto sobre quién entra, y no un ataque: bloquea solo ahí, y repetirlo no lo alarga.
pub fn is_policy(kind: &str) -> bool {
    [
        COUNTRY,
        NETWORK,
        REPUTATION,
        SIZE,
        TYPE,
        ONLY,
        SURGE,
        FIELDS,
        IDENTITY,
        ERRORS,
        bots::KIND,
    ]
    .contains(&kind)
        || ORIGINS.iter().any(|o| o.id == kind)
}

/// Lo que ataca a cualquiera, y no lo que decidió un proyecto: es lo que se le cuenta al servicio de reputación.
pub fn is_attack(kind: &str) -> bool {
    kind == SCAN
        || RULES
            .iter()
            .any(|r| crate::store::kind_name(r.kind) == kind)
}

/// De dónde puede venir un rechazo, y hasta dónde se le puede dar al honeypot: un bloqueo a mano no rechaza sin bloquear, y
/// a quien no ha entrado a su cuenta hay que decirle que entre.
pub const REASONS: [(&str, Lured); 12] = [
    ("attack:critical", Lured::All),
    ("attack:high", Lured::All),
    ("attack:medium", Lured::All),
    ("attack:low", Lured::All),
    (REPUTATION, Lured::All),
    (NETWORK, Lured::All),
    (COUNTRY, Lured::All),
    ("bot", Lured::All),
    (FLOOD, Lured::All),
    (BEHAVIOR, Lured::All),
    (ACCOUNT, Lured::Blocked),
    (MANUAL, Lured::Blocked),
];

/// Cuál de `REASONS` es, o `CUSTOM`. Los ataques van por lo graves que son.
pub fn origin(rule: &str, kind: &str) -> &'static str {
    let attack = || match severity(rule, kind, false) {
        Severity::Critical => "attack:critical",
        Severity::High => "attack:high",
        Severity::Medium => "attack:medium",
        Severity::Low => "attack:low",
    };
    match kind {
        HONEYPOT => attack(),
        "tor" | "vpn" => NETWORK,
        ERRORS => FLOOD,
        CUSTOM | CODE => CUSTOM,
        IDENTITY => ACCOUNT,
        _ if is_attack(kind) => attack(),
        _ => {
            let known = REASONS.iter().find(|(id, _)| *id == kind);
            known.map_or(MANUAL, |(id, _)| id)
        }
    }
}

/// Sin que el proyecto escoja: a quien ataca o tiene mala fama, siempre; a los demás, si quedaron bloqueados.
pub fn lured(origin: &str) -> Lured {
    match origin {
        REPUTATION => Lured::All,
        _ if origin.starts_with("attack:") => Lured::All,
        _ => Lured::Blocked,
    }
}

/// Las que en "Bloquear" solo rechazaban, antes de que existiera `Mode::Deny`.
pub fn only_denied(id: &str) -> bool {
    id != "tor"
        && (is_policy(id)
            || id != TOKENS && ACCOUNTS.iter().any(|r| r.id == id)
            || bots::get(id).is_some()
            || find(id).is_some_and(|r| r.kind == Kind::Encoded))
}

/// Qué tan grave es lo que hizo, y de ahí cuánto dura su bloqueo (`store::Bans`, que cambia cada proyecto).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

/// Lo más grave es solo para lo que nadie hace sin querer: detrás de una IP hay más gente.
pub fn severity(rule: &str, kind: &str, body: bool) -> Severity {
    // en un cuerpo cabe el código que alguien pega en un chat
    if body && kind != "file" {
        return Severity::Low;
    }
    if rule == TRAP {
        return Severity::Critical;
    }
    match kind {
        "rce" | "tool" => Severity::Critical,
        "sqli" | "traversal" | "operator" | "mongo" | "redis" | "elastic" => Severity::High,
        // nadie tiene una sin habérsela llevado
        _ if rule == DECOY => Severity::High,
        "probe" | "xss" | "file" | "tor" => Severity::Medium,
        _ if rule == "bot-fake" => Severity::Medium,
        _ => Severity::Low,
    }
}

/// Lo que se le puede dejar de revisar a una ruta: un tipo de ataque, un origen o el límite general.
pub fn skippable(kind: &str) -> bool {
    [
        FLOOD,
        SCAN,
        SIZE,
        FIELDS,
        COUNTRY,
        NETWORK,
        REPUTATION,
        CUSTOM,
        IDENTITY,
        ERRORS,
        BEHAVIOR,
        bots::KIND,
    ]
    .contains(&kind)
        || ORIGINS.iter().any(|o| o.id == kind)
        || RULES
            .iter()
            .any(|r| crate::store::kind_name(r.kind) == kind)
}

pub fn find(id: &str) -> Option<&'static Rule> {
    RULES.iter().find(|r| r.id == id)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Part {
    Path,
    Query,
    Agent,
    Headers,
    Body,
}

#[derive(Clone)]
pub struct Hit {
    pub rule: &'static Rule,
    pub part: Part,
    /// El texto que coincidió, recortado: lo que se ve en el panel
    pub sample: String,
}

/// Hasta dos veces (doble codificación) y con `\` como `/`.
fn decode(text: &str, plus: bool) -> String {
    let mut out = if plus {
        text.replace('+', " ")
    } else {
        text.to_string()
    };
    for _ in 0..2 {
        if !out.contains('%') {
            break;
        }
        out = percent_decode_str(&out).decode_utf8_lossy().into_owned();
    }
    out
}

fn scan(text: &str, part: Part, allowed: &dyn Fn(&'static Rule) -> bool) -> Option<Hit> {
    RULES.iter().find_map(|rule| {
        let applies = match part {
            // `/color/0xff` es parte de la dirección, no un dato
            Part::Path => !matches!(rule.kind, Kind::Tool | Kind::Encoded),
            // `U; id;` en un navegador es el idioma, no un comando
            Part::Agent => {
                matches!(rule.kind, Kind::Tool | Kind::Rce)
                    && !["shell-word", "shell-value"].contains(&rule.id)
                    || IN_FOREIGN.contains(&rule.id)
            }
            Part::Headers => true,
            Part::Query => !rule.path_only && rule.kind != Kind::Tool,
            // quien pega una respuesta HTTP en un texto no está metiendo encabezados
            Part::Body => !rule.path_only && rule.kind != Kind::Tool && rule.id != CRLF,
        };
        // las rutas de Elasticsearch solo son eso en la ruta
        let applies = applies
            && (part == Part::Headers || !ONLY_HEADERS.contains(&rule.id))
            && (part == Part::Path || rule.id != "elastic-api")
            && rule.id != KNOWN_ADDRESS
            // hay apps de Java que guardan así la sesión en su cookie
            && (part != Part::Headers || rule.id != "serialized");
        if !applies || rule.kind == Kind::File || !allowed(rule) {
            return None;
        }
        let sample = cost::timed(rule.id, || sample(rule, text, part))?;
        Some(Hit { rule, part, sample })
    })
}

/// Lo que coincide con esta regla, recortado.
fn sample(rule: &'static Rule, text: &str, part: Part) -> Option<String> {
    if rule.kind == Kind::Graphql && rule.id != "graphql-introspection" {
        return graphql(rule, text);
    }
    // empieza por lo que sea: buscar primero la palabra cuesta diez veces menos
    static FIRST: LazyLock<HashMap<&str, Regex>> = LazyLock::new(|| {
        [
            ("union-select", "union"),
            (
                "mongo-code",
                r"accumulator|this\.|\|\||return|while|sleep|function|,\s?\$",
            ),
            (
                "ldap-xpath",
                r"objectclass|\*\)|\)\s?\(|:=|\(&\(|\]\s?\||(?:count|name|string-length|substring)\s?\(",
            ),
            (
                "redis-command",
                "flush|config|slaveof|replicaof|module|bgrewriteaof|redis",
            ),
            ("mail-injection", r"bcc|rcpt|from|[eh][eh]lo|quit|rset|capability|fetch|log|select|create|delete|examine|list|noop"),
            ("sql-condition", r"(?:or|and|xor|\|\||&&)\s"),
            ("sql-logic", r"\bor|\band|xor|\|\||&&|by\s"),
        ]
        .into_iter()
        .map(|(id, words)| {
            let re = Regex::new(&format!("(?i-u){words}"));
            (id, re.expect("expresión válida"))
        })
        .collect()
    });
    if FIRST.get(rule.id).is_some_and(|re| !re.is_match(text)) {
        return None;
    }
    // OR 1=1: el mismo número a los dos lados (`regex` no tiene referencias)
    let found = if rule.id == "numeric-tautology" {
        // `id=2 and 1=2`: con un número antes no hace falta que sean iguales
        static AFTER: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"(?i)(?:^|[=&"])-?\d{1,10}\s{1,10}(?:or|and)\s{1,10}\d{1,10}\s{0,10}=\s{0,10}\d{1,10}(?-u:\b)"#)
                .expect("expresión válida")
        });
        rule.re
            .captures_iter(text)
            .find(|c| c[1] == c[2])
            .map(|c| c.get(0).unwrap())
            .or_else(|| AFTER.find(text))
    } else {
        // `/.well-known/` es de certificados y apps, no algo escondido
        let mut all = rule.re.find_iter(text);
        // un `/../` suelto en medio de una dirección es una forma larga de escribirla: `/css/../img/a.png`
        let plain = |m: &regex::Match| {
            part == Part::Body
                && rule.id == "dot-dot-slash"
                && m.as_str() == "/../"
                && !text[m.end()..].starts_with("../")
        };
        // hay programas que mandan un byte nulo suelto: en un cuerpo solo cuenta junto al nombre de un archivo
        static CUT: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"[A-Za-z0-9_-]\.[A-Za-z0-9]{1,6}(?:\x00|\\u0000)|(?:\x00|\\u0000)\.[A-Za-z0-9]{2,5}")
                .expect("expresión válida")
        });
        if rule.id == "null-byte" && part == Part::Body && !CUT.is_match(text) {
            return None;
        }
        all.find(|m| !m.as_str().starts_with("/.well-known") && !plain(m))
    }?;
    Some(clip(found.as_str()))
}

/// Cuántas consultas en una solicitud, cuántas veces el mismo campo y cuántas llaves abiertas son demasiadas.
const GRAPHQL_MOST: usize = 10;
const GRAPHQL_ALIASES: usize = 20;
const GRAPHQL_DEPTH: usize = 15;

/// Lo de GraphQL que hay que contar. Solo en lo que parece una consulta: un JSON hondo o una lista larga son normales.
fn graphql(rule: &'static Rule, text: &str) -> Option<String> {
    static QUERY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?:^|"query"\s{0,5}:\s{0,5}"|(?-u:\b)query=)\s{0,20}(?:\\n|\s){0,20}(?:\{\s{0,10}[A-Za-z_]|(?:query|mutation|subscription)(?-u:\b)[^{]{0,300}\{)"#,
        )
        .expect("expresión válida")
    });
    if !QUERY.is_match(text) {
        return None;
    }
    match rule.id {
        "graphql-batch" => {
            let n = QUERY.find_iter(text).count();
            (text.trim_start().starts_with('[') && n > GRAPHQL_MOST)
                .then(|| format!("{n} consultas"))
        }
        "graphql-alias" => {
            let mut fields = std::collections::HashMap::<&str, usize>::new();
            for c in rule.re.captures_iter(text) {
                let n = fields.entry(c.get(1)?.as_str()).or_default();
                *n += 1;
                if *n > GRAPHQL_ALIASES {
                    return Some(clip(&c[1]));
                }
            }
            None
        }
        _ => {
            let mut open = 0usize;
            let deep = text.bytes().any(|b| {
                match b {
                    b'{' => open += 1,
                    b'}' => open = open.saturating_sub(1),
                    _ => {}
                }
                open > GRAPHQL_DEPTH
            });
            deep.then(|| format!("{GRAPHQL_DEPTH} niveles"))
        }
    }
}

fn clip(text: &str) -> String {
    let shown = text.chars().filter(|c| !c.is_control());
    shown.take(MAX_SAMPLE).collect()
}

/// Lo primero sospechoso en la ruta, la consulta o el `User-Agent`.
pub fn inspect(uri: &str, agent: &str, allowed: &dyn Fn(&'static Rule) -> bool) -> Option<Hit> {
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    let path = decode(path, false).replace('\\', "/");
    scan(agent, Part::Agent, allowed)
        .or_else(|| scan(&path, Part::Path, allowed))
        // un ataque en base64, o con sus letras en HTML, como un trozo de la ruta
        .or_else(|| hidden(&path, Part::Path, allowed, 1))
        .or_else(|| unwrapped(&decode(query, true), Part::Query, allowed))
        .or_else(|| {
            let rule = find(KNOWN_ADDRESS).filter(|r| allowed(r))?;
            let whole = format!("{path}?{}", decode(query, true));
            let sample = cost::timed(rule.id, || sample(rule, &whole, Part::Query))?;
            let part = Part::Path;
            Some(Hit { rule, part, sample })
        })
}

/// El texto que ya dejó limpio `body.rs`.
pub fn inspect_body(
    text: &str,
    form: bool,
    allowed: &dyn Fn(&'static Rule) -> bool,
) -> Option<Hit> {
    // un dato binario dentro de un texto trae bytes nulos sin mala intención
    let odd = |c: &char| *c == '\u{fffd}' || c.is_control() && !c.is_whitespace();
    let binary = text.chars().filter(odd).take(4).count() > 3;
    let allowed = |rule: &'static Rule| !(binary && rule.id == "null-byte") && allowed(rule);
    if form {
        unwrapped(&decode(text, true), Part::Body, &allowed)
    } else {
        unwrapped(text, Part::Body, &allowed)
    }
}

/// Un JSON dentro de otro dato, o un dato con `%27`: se mira como llegó y como lo leería la app al abrirlo.
fn unwrapped(text: &str, part: Part, allowed: &dyn Fn(&'static Rule) -> bool) -> Option<Hit> {
    deep(text, part, allowed).or_else(|| {
        let open = if text.contains(['%', '\\']) {
            unescape(&decode(text, false))
        } else {
            text.into()
        };
        let clean = || (open != text).then(|| deep(&open, part, allowed))?;
        clean()
            .or_else(|| disguised(&open, part, allowed))
            .or_else(|| hidden(&open, part, allowed, 3))
    })
}

/// El mismo ataque con adornos que se salta el programa que lo corre: letras anchas, comentarios, comillas vacías. Cada
/// forma se busca solo en lo suyo, y solo si el texto la trae.
fn disguised(text: &str, part: Part, allowed: &dyn Fn(&'static Rule) -> bool) -> Option<Hit> {
    let look = |plain: &str, kinds: &[Kind]| {
        (plain != text).then(|| {
            scan(plain, part, &|r| {
                unhideable(r) && kinds.contains(&r.kind) && allowed(r)
            })
        })?
    };
    use Kind::{Operator, Rce, Sqli, Traversal, Xss};
    // `＜script＞`, `SCRİPT` y los espacios que no se ven: la base o el navegador los leen como los de siempre
    let odd = |c: char| matches!(c, '\u{ff01}'..='\u{ff5e}' | 'İ' | 'ı' | '\u{a0}' | '\u{ad}' | '\u{200b}'..='\u{200f}' | '\u{2028}' | '\u{2029}' | '\u{2060}' | '\u{3000}' | '\u{feff}' | '\u{fffd}');
    if !text.is_ascii() && text.contains(odd) {
        let plain: String = text
            .chars()
            .filter_map(|c| match c {
                '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0),
                'İ' | 'ı' => Some('i'),
                // el byte A0 suelto es un espacio para MySQL
                '\u{a0}' | '\u{3000}' | '\u{2028}' | '\u{2029}' | '\u{fffd}' => Some(' '),
                c if odd(c) => None,
                c => Some(c),
            })
            .collect();
        if let Some(hit) = look(&plain, &[Sqli, Rce, Xss, Operator]) {
            return Some(hit);
        }
    }
    static SQL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?s)/\*\*/|/\*[^!].{0,200}?\*/|(?:#|--)[^\n]{0,200}\n")
            .expect("expresión válida")
    });
    let sql = || {
        static WORDS: LazyLock<Regex> =
            LazyLock::new(|| Regex::new("(?i-u)sel|union|sle").expect("expresión válida"));
        WORDS.is_match(text)
    };
    if (text.contains("/*") || text.contains('\n') && (text.contains('#') || text.contains("--")))
        && sql()
    {
        for with in [" ", ""] {
            if let Some(hit) = look(&SQL.replace_all(text, with), &[Sqli]) {
                return Some(hit);
            }
        }
    }
    static HTML: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?is)<!--.{0,60}?-->|<!-{0,2}\[cdata\[|<!\[|\]\]>?|/\*.{0,60}?\*/|\*/|\x00|\\0|</?[a-z]{1,10}/?>|\{\{|\}\}")
            .expect("expresión válida")
    });
    if text.contains('<') || text.contains("/*") || text.contains("{{") {
        let plain = HTML.replace_all(text, "");
        if let Some(hit) = look(&plain, &[Xss]) {
            return Some(hit);
        }
    }
    static SHELL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(\$\{?IFS\}?(?:\$\d)?)|'|\x22|\x60\x60|\$[@*]|\\([a-z/])|\$\{?[a-z_]{1,12}\}?(/|\s|$)")
            .expect("expresión válida")
    });
    if text.contains(['\\', '$', '`']) || text.contains(['\'', '"']) && text.contains('/') {
        let plain = SHELL.replace_all(text, |c: &regex::Captures| {
            let kept = c.get(2).or_else(|| c.get(3)).map_or("", |m| m.as_str());
            if c.get(1).is_some() { " " } else { kept }.to_string()
        });
        if let Some(hit) = look(&plain, &[Rce, Traversal]) {
            return Some(hit);
        }
    }
    None
}

/// Lo que se mira de un dato escondido: lo que en un texto cualquiera ya sería un ataque.
fn unhideable(rule: &Rule) -> bool {
    let plain = matches!(
        rule.kind,
        Kind::Sqli | Kind::Rce | Kind::Traversal | Kind::Operator | Kind::Xss
    ) || ["mongo-code", "mongo-command"].contains(&rule.id);
    plain && !["null-byte", CRLF].contains(&rule.id) && !DOUBTFUL.contains(&rule.id)
}

/// Un ataque en base64 o con sus letras en HTML (`j&#97;vascript:`). `left` es cuántas envolturas más se abren.
fn hidden(
    text: &str,
    part: Part,
    allowed: &dyn Fn(&'static Rule) -> bool,
    left: u8,
) -> Option<Hit> {
    let only = |rule: &'static Rule| unhideable(rule) && allowed(rule);
    let plain = letters(text);
    if let Some(hit) = plain.as_deref().and_then(|t| deep(t, part, &only)) {
        return Some(hit);
    }
    if left == 0 {
        return None;
    }
    base64_in(plain.as_deref().unwrap_or(text)).find_map(|open| {
        let open = unescape(&decode(&open, false));
        deep(&open, part, &only)
            .or_else(|| disguised(&open, part, &only))
            .or_else(|| hidden(&open, part, allowed, left - 1))
    })
}

/// `&#97;`, `&#x61` y `&#0000097`: letras para quien pinte el HTML, aunque les falte el `;`.
fn letters(text: &str) -> Option<String> {
    static LETTER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)&#(?:x0{0,8}([0-9a-f]{1,6})|0{0,8}(\d{1,7}));?|&(?:(colon)|(tab|newline)|(sol)|(bsol)|(equals)|(lpar)|(rpar)|(grave));?")
            .expect("expresión válida")
    });
    if !text.contains('&') || !LETTER.is_match(text) {
        return None;
    }
    let open = LETTER.replace_all(text, |c: &regex::Captures| {
        let code = |i: usize, base| c.get(i).map(|m| u32::from_str_radix(m.as_str(), base));
        match code(1, 16).or_else(|| code(2, 10)) {
            Some(n) => n
                .ok()
                .and_then(char::from_u32)
                // el navegador se salta un tabulador en medio de `javascript:`
                .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
                .map(String::from)
                .unwrap_or_default(),
            None if c.get(3).is_some() => ":".into(),
            None if c.get(5).is_some() => "/".into(),
            None if c.get(6).is_some() => "\\".into(),
            None if c.get(7).is_some() => "=".into(),
            None if c.get(8).is_some() => "(".into(),
            None if c.get(9).is_some() => ")".into(),
            None if c.get(10).is_some() => "`".into(),
            None => String::new(),
        }
    });
    Some(open.into_owned())
}

/// Los datos en base64 que por dentro son texto. Una foto o un archivo no lo son.
fn base64_in(text: &str) -> impl Iterator<Item = String> {
    /// Los que se abren de una solicitud, y lo que se lee de cada uno
    const MOST: usize = 20;
    const LONG: usize = 16 * 1024;
    static TOKEN: LazyLock<Regex> =
        LazyLock::new(|| Regex::new("[A-Za-z0-9+/_-]{12,}={0,2}").expect("expresión válida"));
    // en una dirección el `+` llega como espacio: solo si es todo el dato
    static SPACED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new("=[A-Za-z0-9+/_-]{4,}(?: [A-Za-z0-9+/_-]{1,}){1,40}={0,2}(?:&|$)")
            .expect("expresión válida")
    });
    SPACED
        .find_iter(text)
        .chain(TOKEN.find_iter(text))
        .filter(|m| {
            // una palabra o una frase no se confunde con esto: trae mayúsculas, minúsculas y nada más que un dato
            let t = m.as_str();
            t.bytes().any(|b| b.is_ascii_uppercase()) && t.bytes().any(|b| b.is_ascii_lowercase())
        })
        .take(MOST)
        .filter_map(|m| {
            // en la ruta viene tras un `/`, que también es una letra de base64
            let data = m.as_str().trim_matches(['=', '&']);
            let mut data = data.trim_start_matches('/').replace(' ', "+");
            data.truncate(LONG);
            let open = unbase64url(&data.replace('+', "-").replace('/', "_"));
            let odd = open
                .chars()
                .filter(|c| *c == '\u{fffd}' || c.is_control() && !c.is_whitespace())
                .count();
            (open.len() >= 6 && odd * 20 <= open.chars().count()).then_some(open)
        })
}

/// `UNION/**/SELECT` y `/*!50000UNION*/` son SQL igual: si hay comentarios se mira también sin ellos.
fn deep(text: &str, part: Part, allowed: &dyn Fn(&'static Rule) -> bool) -> Option<Hit> {
    static COMMENT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?s)/\*\*/|/\*[^!].{0,200}?\*/|/\*!\d{0,6}|\*/").expect("expresión válida")
    });
    scan(text, part, allowed).or_else(|| {
        let plain = text
            .contains("/*")
            .then(|| COMMENT.replace_all(text, " "))?;
        scan(&plain, part, &|r| r.kind == Kind::Sqli && allowed(r))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(uri: &str) -> Option<&'static str> {
        inspect(uri, "Mozilla/5.0", &|r| !r.strict).map(|h| h.rule.id)
    }

    #[test]
    fn detecta_ataques_en_la_url() {
        for (uri, rule) in [
            ("/.env", "dotfile"),
            ("/api/.env.production", "dotfile"),
            ("/.git/config", "dotfile"),
            ("/.env~", "dotfile"),
            ("/.env2", "dotfile"),
            ("/.environment", "dotfile"),
            ("/.pypirc", "dotfile"),
            ("/.my.cnf", "dotfile"),
            ("/.zsh_history", "dotfile"),
            ("/.gitmodules", "dotfile"),
            ("/terraform.tfstate.backup", "leaked-file"),
            ("/service-account.json", "leaked-file"),
            ("/gcp-credentials.json", "leaked-file"),
            ("/application.yml", "leaked-file"),
            ("/config/master.key", "leaked-file"),
            ("/server.key", "leaked-file"),
            ("/etc/postfix/sasl_passwd", "leaked-file"),
            ("/app/etc/local.xml", "leaked-file"),
            ("/sendgrid.env", "leaked-file"),
            ("/logs/error.log", "leaked-file"),
            ("/backup.tar.gz", "leaked-file"),
            ("/docker-compose.prod.yml", "leaked-file"),
            ("/config.php~", "leaked-file"),
            ("/___proxy_subdomain_whm/login", "appliance"),
            ("/.vite/manifest.json", "vite-dev"),
            (
                "/owa/(X(A))/:%E2%80%9D,1)%0AEnd%20Sub%20Shared%20Sub%20New%20Dim",
                "aspnet-path",
            ),
            ("/wp-login.php", "cms"),
            ("/info.php", "script-extension"),
            ("/backup.sql", "leaked-file"),
            ("/@id/__vite-browser-external:%60);%7D%7D;x", "vite-dev"),
            ("/%40id/__vite-optional-peer-dep:x:y", "vite-dev"),
            ("//@fs/root/x.txt", "vite-dev"),
            ("/@vite/client", "vite-dev"),
            ("/a/_sw_rpc", "vite-dev"),
            ("/admin/@id/__vite-browser-t=1", "vite-dev"),
            ("/.claude/settings.local.json", "ai-tools"),
            ("/root/.claude.json", "ai-tools"),
            ("/%2Ecodex/auth.json", "ai-tools"),
            ("/mcp-rest/test/connection", "ai-tools"),
            ("/cgi-bin/luci", "appliance"),
            ("/a/%2e%2e%2f%2e%2e%2fetc/x", "dot-dot-slash"),
            ("/x?f=/etc/passwd", "sensitive-file"),
            ("/x?id=1%27+OR+%271%27=%271", "quote-tautology"),
            ("/x?id=1+union+all+select+1", "union-select"),
            ("/x?id=1%2520union%2520select%25201", "union-select"),
            ("/x?id=5+and+7=7", "numeric-tautology"),
            ("/x?u[$ne]=1", "nosql-operator"),
            ("/x?q=${jndi:ldap://a}", "jndi"),
            ("/x?q=%3Cscript%3E", "script-tag"),
        ] {
            assert_eq!(hit(uri), Some(rule), "{uri}");
        }
    }

    #[test]
    fn deja_pasar_lo_normal() {
        for uri in [
            "/",
            "/api/execute/2/select.count.sum.transactions.tree",
            "/api/execute/4/bloqueos.lista.negra",
            "/assets/Select-B_GRzGaH.js",
            "/.well-known/security.txt",
            "/.well-known/oauth-authorization-server",
            "/v1/auth/google/callback?state=st_9f&code=4/0AX4",
            "/x?q=union+de+trabajadores&n=1",
            "/x?q=rock+and+2=3",
            "/docs/environments",
            "/config.json",
            "/(S(lit3py55t21z5v55vlm25s55))/pedidos",
            "/blog/la-%E2%80%9Cmejor%E2%80%9D-tienda",
            "/seguros?utm_term={{adset.name}}&utm_content={{ad.name}}",
            "/env.js",
            "/manifest.json",
            "/openapi.json",
            "/package.json",
            "/v1/keys",
            "/api/logs",
            "/docs/terraform",
            "/application",
            "/files/informe.zip",
            "/settings.json",
            "/v1/credentials-list",
            "/.well-known/jwks.json",
            "/@vite",
            "/@vite/fotos",
            "/@id/ana",
            "/@fs/mis-notas",
            "/npm/@vitejs/plugin-react",
            "/blog?q=/@vite/client",
            "/docs/claude",
            "/blog/claude.json",
            "/mcp",
            "/api/v1/validate/code",
            "/buscar?q=/.claude/settings.json",
            "/help/como-conectar-wordpress",
            "/blog?title=select+a+plan+from+the+list",
        ] {
            assert_eq!(hit(uri), None, "{uri}");
        }
    }

    #[test]
    fn nivel_exigente() {
        let strict = |uri: &str| inspect(uri, "x", &|r| r.strict).map(|h| h.rule.id);
        for (uri, rule) in [
            ("/.foo", "strict-hidden"),
            ("/a/.config-x/b", "strict-hidden"),
            ("/config.yaml", "strict-files"),
            ("/db.tar.gz", "strict-files"),
            ("/config.json", "strict-files"),
            ("/private.key", "strict-files"),
            ("/manage.py", "strict-scripts"),
            ("/index.action", "strict-scripts"),
            ("/solr/", "strict-panels"),
            ("/jenkins/login", "strict-panels"),
            ("/vercel.json", DEPLOY),
            ("/app/vercel%2Ejson", DEPLOY),
            ("/netlify.toml", "strict-files"),
            ("/config.prod.json", DEPLOY),
            ("/stripe-keys.json", DEPLOY),
            ("/terraform/terraform.tfvars.json", DEPLOY),
            ("/mcp.json", DEPLOY),
            ("/portal/redlion", DEPLOY),
        ] {
            assert_eq!(strict(uri), Some(rule), "{uri}");
            assert_eq!(default_mode(rule), Some(Mode::Off));
        }
        for uri in [
            "/.well-known/acme-challenge/abc",
            "/.well-known/assetlinks.json",
            "/.well-known/mcp.json",
            "/package.json",
            "/config.js",
            "/manifest.json",
            "/blog/vercel.json-explicado",
            "/mi-auth.json",
            "/api/v1/files/get?f=.env",
            "/v1/keys",
            "/v1/logs/list",
            "/sitemap.xml",
            "/robots.txt",
            "/assets/app.js",
            "/v1/users/ana.perez",
            "/news/create",
            "/administradores",
        ] {
            assert_eq!(strict(uri), None, "{uri}");
        }
    }

    #[test]
    fn rutas_trampa() {
        let traps = ["/api/v1/admin/export".to_string(), "/viejo/*".into()];
        let hit = |uri: &str| trapped(uri, &traps).is_some();
        assert!(hit("/api/v1/admin/export?x=1") && hit("/API/v1/admin/export/"));
        assert!(hit("/viejo") && hit("/viejo/a/b") && hit("/vie%6ao/a"));
        assert!(!hit("/api/v1/admin/exports") && !hit("/viejos/a") && !hit("/x?u=/viejo"));
        assert!(trapped("/viejo", &[]).is_none());
    }

    #[test]
    fn herramientas_y_cuerpos() {
        assert_eq!(
            inspect("/", "sqlmap/1.7", &|_| true).unwrap().rule.id,
            "tool-user-agent"
        );
        assert!(inspect("/", "curl/8.5.0", &|_| true).is_none());
        let body = |b: &str, form| inspect_body(b, form, &|_| true).map(|h| h.rule.id);
        assert_eq!(
            body(r#"{"a":"x" OR "1"="1"}"#, false),
            Some("quote-tautology")
        );
        assert_eq!(body("q=%3Cscript%3E", true), Some("script-tag"));
        assert_eq!(body(r#"{"note":"mira /wp-admin y .env"}"#, false), None);
    }

    /// Cada familia, con lo que debe caer y lo parecido que escribe cualquiera.
    #[test]
    fn disfraces() {
        let uri = |v: &str| {
            let sent = percent_encoding::utf8_percent_encode(v, percent_encoding::NON_ALPHANUMERIC);
            format!("/x?q={sent}")
        };
        for (value, kind) in [
            ("1+union+select+1,2,3--", Kind::Sqli),
            ("1 un/**/ion sel/**/ect 1,2", Kind::Sqli),
            ("1 union#x\nselect 1,2", Kind::Sqli),
            ("1\u{a0}union\u{a0}select 1", Kind::Sqli),
            ("select * from pg_shadow;", Kind::Sqli),
            ("' or 1.5=1.5", Kind::Sqli),
            (";id", Kind::Rce),
            ("/bin$u/cat$u /etc$u/passwd", Kind::Rce),
            ("; c'a't /et'c'/passwd", Kind::Rce),
            ("phpinfo();", Kind::Rce),
            ("<SCRİPT>alert(1)</SCRİPT>", Kind::Xss),
            ("＜script＞alert(1)", Kind::Xss),
            ("<scr<x>ipt>alert(1)</scr<x>ipt>", Kind::Xss),
            ("(alert)(1)", Kind::Xss),
            ("....//....//etc/issue", Kind::Traversal),
            ("http://2130706433/", Kind::Rce),
            ("http://0x7f000001/", Kind::Rce),
            ("x\r\nBcc: a@b.co", Kind::Operator),
        ] {
            let found = inspect(&uri(value), "x", &|r| {
                !r.strict && !DOUBTFUL.contains(&r.id)
            });
            let found = found.map(|h| h.rule.kind);
            // `/etc/passwd` escondido puede caer como ruta o como comando
            let same = found == Some(kind) || kind == Kind::Rce && found == Some(Kind::Traversal);
            assert!(same, "{value}: {found:?}");
        }
        for value in [
            "Chrome 99.0.0.0|Google|Windows",
            "el servidor 10.0.0.5; revisar mañana",
            "ordenar=nombre;id",
            "campos: nombre|id|correo",
            "tengo ${nombre} y ${apellido}",
            "precio: $5 && envío $3",
            "https://8018084441.co",
            "Juan \"El Duro\" Pérez && Cía",
            "drop de precios; update mañana",
            "file:///C:/Users/ana/foto.png",
            "www.localhost.co",
            "日本語（テスト）；確認",
            "{{nombre}} {{ cliente.correo }}",
        ] {
            let found = inspect(&uri(value), "x", &|r| {
                !r.strict && !DOUBTFUL.contains(&r.id)
            });
            assert!(found.is_none(), "{value}");
        }
    }

    /// `cargo test --release -- --ignored --nocapture cuanto`
    #[test]
    #[ignore]
    fn cuanto_tarda() {
        let line = r#"{"nombre":"Ana O'Brien","nota":"select a plan; (a|b) and c = 2 \u00f1 /* x */","id":123456789},"#;
        let text = line.repeat(1024 * 1024 / line.len());
        for size in [64, 256, 1024] {
            let part = &text[..text.floor_char_boundary(size * 1024)];
            let at = std::time::Instant::now();
            let hit = inspect_body(part, false, &|_| true).map(|h| h.rule.id);
            println!("{size} KB: {:?} {hit:?}", at.elapsed());
        }
        // las que más pesan, en microsegundos por 256 KB
        let text = unescape(&text);
        let part = &text[..text.floor_char_boundary(256 * 1024)];
        let mut each: Vec<_> = RULES
            .iter()
            .map(|r| {
                sample(r, part, Part::Body);
                let at = std::time::Instant::now();
                sample(r, part, Part::Body);
                (at.elapsed().as_micros(), r.id)
            })
            .collect();
        each.sort_unstable_by(|a, b| b.cmp(a));
        println!("{:?}", &each[..20]);
        println!("todas: {}", each.iter().map(|e| e.0).sum::<u128>());
    }

    #[test]
    fn encabezados() {
        let look = |name: &'static str, value: &str| {
            let mut h = HeaderMap::new();
            h.insert("host", "a.co".parse().unwrap());
            h.insert(name, value.parse().unwrap());
            inspect_headers(&h, &|r| !r.strict).map(|h| h.rule.id)
        };
        let jwt = |json: &str| {
            let abc = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let mut out = String::from("Bearer ");
            for c in json.as_bytes().chunks(3) {
                let n = c.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - c.len()));
                let part = (0..=c.len()).map(|i| abc[(n >> (18 - 6 * i) & 63) as usize] as char);
                out.extend(part);
            }
            out + ".e30.x"
        };
        for (name, value, rule) in [
            ("cookie", "s=1' OR '1'='1", "quote-tautology"),
            ("cookie", "s=1%27%20union%20select%201", "union-select"),
            ("cookie", "s=${jndi:ldap://x/a}", "jndi"),
            ("authorization", "Bearer ${jndi:ldap://x/a}", "jndi"),
            ("referer", "https://x.co/?q=%3Cscript%3E", "script-tag"),
            ("x-forwarded-for", "1' or sleep(5)-- ", "time-based"),
            ("x-original-url", "/admin", "url-override"),
            ("x-http-method-override", "DELETE", "method-override"),
            (
                "authorization",
                &jwt(r#"{"alg":"none","typ":"JWT"}"#),
                "jwt-none",
            ),
            (
                "cookie",
                &jwt(r#"{"alg":"HS256","kid":"../../dev/null"}"#),
                "jwt-key-id",
            ),
            (
                "authorization",
                &jwt(r#"{"alg":"RS256","jku":"https://x.co"}"#),
                "jwt-remote-key",
            ),
        ] {
            assert_eq!(look(name, value), Some(rule), "{name}: {value}");
        }
        for (name, value) in [
            (
                "cookie",
                "_ga=GA1.1.2; prefs={%22a%22:%22b%22}; n=O'Brien; t=a|b|c",
            ),
            (
                "referer",
                "https://a.co/editor?q=select%20a%20union%20select%201",
            ),
            ("referer", "https://google.com/search?q=select+a+plan;b=1"),
            (
                "sec-ch-ua",
                r#""Google Chrome";v="159", "Not)A;Brand";v="8""#,
            ),
            ("accept", "text/html,*/*;q=0.8"),
            (
                "authorization",
                &jwt(r#"{"alg":"RS256","typ":"JWT","kid":"a1/b2+c=="}"#),
            ),
            ("authorization", "Basic YTpi"),
        ] {
            assert_eq!(look(name, value), None, "{name}: {value}");
        }
        assert_eq!(hit("/x?q=x-original-url:+/a"), None);
    }

    #[test]
    fn cada_herramienta() {
        let body = |b: &str| inspect_body(b, false, &|r| !r.strict).map(|h| h.rule.id);
        let many = |one: &str, n: usize| vec![one; n].join(",");
        for (text, rule) in [
            (r#"{"a":{"$size":1}}"#.to_string(), "nosql-operator"),
            (r#"{"$set":{"admin":true}}"#.into(), "mongo-update"),
            (r#"[{"$lookup":{"from":"users"}}]"#.into(), "mongo-pipeline"),
            ("' || this.password.match(/a/)//".into(), "mongo-code"),
            ("db.users.drop()".into(), "mongo-command"),
            (
                r#"{"query":"{__schema{types{name}}}"}"#.into(),
                "graphql-introspection",
            ),
            (
                format!("[{}]", many(r#"{"query":"{a}"}"#, 11)),
                "graphql-batch",
            ),
            (
                format!(r#"{{"query":"{{{}}}"}}"#, many("x1:login(p:1){a}", 21)),
                "graphql-alias",
            ),
            (
                format!(r#"{{"query":"{}{}"}}"#, "{a".repeat(20), "}".repeat(20)),
                "graphql-depth",
            ),
            ("FLUSHALL".into(), "redis-command"),
            ("*1\r\n$8\r\nFLUSHALL\r\n".into(), "redis-protocol"),
            (r#"{"query":{"match_all":{}}}"#.into(), "elastic-script"),
        ] {
            assert_eq!(body(&text), Some(rule), "{text}");
        }
        assert_eq!(hit("/_search"), Some("elastic-api"));
        assert_eq!(hit("/logs-2026/_search?q=*"), Some("elastic-api"));
        for text in [
            format!("[{}]", many(r#"{"name":"a","query":"zapatos"}"#, 30)),
            "{\"a\":".repeat(40) + "1" + &"}".repeat(40),
            r#"{"query":"query A($id:ID!){user(id:$id){name posts{title}}}","variables":{"id":1}}"#
                .into(),
            r#"{"query":"zapatos rojos","filter":{"size":40}}"#.into(),
            "El precio es $set 20 y el grupo $group".into(),
            "Usamos redis y mongo, no hagas flushall en producción".into(),
        ] {
            assert_eq!(body(&text), None, "{text}");
        }
        assert_eq!(hit("/_next/static/a.js"), None);
        assert_eq!(hit("/x?u=/_search"), None);
    }

    #[test]
    fn respeta_las_reglas_apagadas() {
        assert!(inspect("/.env", "x", &|r| !r.strict && r.id != "dotfile").is_none());
    }
}
