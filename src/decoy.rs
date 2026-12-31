//! Lo que contesta el honeypot: respuestas fijas que parecen de un servidor descuidado. Cambian un poco para cada quien
//! (`Seed`), siempre igual para el mismo: nadie puede reconocerlas por su hash. Tres reglas:
//! - Nada de lo que mandan vuelve en la respuesta, salvo letras y números en texto plano: sería un XSS en el dominio real.
//! - Lo que no es un ataque recibe un error común, nunca un éxito: puede ser alguien que comparte la IP. Una ruta que
//!   también podría ser de la app (`lures::api`) solo se contesta si ella no la usa.
//! - Ningún dato es de verdad.

use crate::{honeypot::Bite, lures, rules, wire::sha256};
use percent_encoding::percent_decode_str;
use regex::Regex;
use serde_json::{Value, json};
use std::{fmt::Write as _, io::Write as _, sync::LazyLock, time::Duration};

pub const HTML: &str = "text/html; charset=UTF-8";
pub const TEXT: &str = "text/plain; charset=UTF-8";
pub const JSON: &str = "application/json";
pub const FILE: &str = "application/octet-stream";

/// Con qué se inventa todo: sale del secreto del servidor y de la IP.
pub struct Seed {
    from: String,
    mark: String,
}

impl Seed {
    pub fn new(from: &str, mark: &str) -> Self {
        Self {
            from: from.into(),
            mark: mark.into(),
        }
    }

    pub fn hex(&self, what: &str, size: usize) -> String {
        let mut out = String::new();
        while out.len() < size {
            out += &sha256(format!("{} {what} {}", self.from, out.len()));
        }
        out.truncate(size);
        out
    }

    pub fn number(&self, what: &str, below: u64) -> u64 {
        u64::from_str_radix(&self.hex(what, 12), 16).unwrap_or(0) % below.max(1)
    }

    /// Mayúsculas y números.
    pub fn code(&self, what: &str, size: usize) -> String {
        self.pick(what, size, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
    }

    fn pick(&self, what: &str, size: usize, from: &[u8]) -> String {
        let hex = self.hex(what, size * 2);
        let byte =
            |i: usize| usize::from(u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0));
        (0..size)
            .map(|i| char::from(from[byte(i) % from.len()]))
            .collect()
    }

    pub fn mixed(&self, what: &str, size: usize) -> String {
        const ALL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        self.pick(what, size, ALL)
    }

    /// Una llave que se reconoce si alguien la usa: lleva la marca del servidor por dentro.
    pub fn key(&self, what: &str, before: &str, after: usize) -> String {
        format!("{before}{}{}", self.mark, self.mixed(what, after))
    }

    pub fn person(&self, n: usize) -> (String, String) {
        const NAMES: [&str; 16] = [
            "maria", "james", "sofia", "lucas", "emma", "daniel", "olivia", "mateo", "anna",
            "david", "laura", "peter", "julia", "martin", "clara", "oscar",
        ];
        const LAST: [&str; 16] = [
            "keller", "moreno", "novak", "silva", "hughes", "rossi", "becker", "vargas", "larsen",
            "cohen", "duarte", "fischer", "nolan", "ibarra", "weber", "santos",
        ];
        let name = NAMES[self.number(&format!("name {n}"), 16) as usize];
        let last = LAST[self.number(&format!("last {n}"), 16) as usize];
        (name.into(), last.into())
    }
}

/// Una respuesta inventada.
pub struct Fake {
    /// Cómo se llama, para el panel
    pub name: &'static str,
    /// Qué buscaba quien la pidió
    pub goal: Option<&'static str>,
    pub status: u16,
    pub kind: &'static str,
    pub body: Vec<u8>,
    /// Qué señuelo es, de `TYPES`; un error común no es ninguno
    pub decoy: Option<&'static str>,
    /// Las llaves señuelo que lleva
    pub keys: Vec<String>,
    /// Lo que pidió esperar: así se prueba una inyección a ciegas
    pub wait: Option<Duration>,
}

/// Los señuelos que un proyecto puede apagar (`AppSettings::decoys_off`).
pub const TYPES: [&str; 18] = [
    "env",
    "git",
    "cloud",
    "ssh",
    "config",
    "deploy",
    "actuator",
    "openapi",
    "graphql",
    "mcp",
    "wordpress",
    "admin",
    "database",
    "backup",
    "files",
    "shell",
    "webshell",
    "upload",
];

/// De qué señuelo es una respuesta, por su nombre.
fn type_of(name: &'static str) -> Option<&'static str> {
    Some(match name {
        "aws" | "google" => "cloud",
        "settings" => "config",
        "npmrc" | "compose" => "deploy",
        "xmlrpc" => "wordpress",
        "users" => "admin",
        "phpmyadmin" | "sqlerror" | "rows" | "records" => "database",
        "dump" | "listing" => "backup",
        "passwd" | "winini" | "phpinfo" => "files",
        _ => return TYPES.into_iter().find(|t| *t == name),
    })
}

pub fn fake(
    name: &'static str,
    goal: &'static str,
    kind: &'static str,
    body: impl Into<Vec<u8>>,
) -> Fake {
    Fake {
        name,
        goal: Some(goal),
        status: 200,
        kind,
        body: body.into(),
        decoy: type_of(name),
        keys: vec![],
        wait: None,
    }
}

/// La petición, lista para saber qué busca.
pub struct Ask<'a> {
    method: &'a str,
    /// Sin mayúsculas y sin codificar
    pub path: String,
    query: String,
    pub body: &'a str,
    /// Todo lo anterior, para buscar en todo
    pub all: String,
    pub host: &'a str,
    bite: &'a Bite,
    /// Claves que ya probó
    tries: usize,
}

fn open(text: &str) -> String {
    let mut out = text.replace('+', " ");
    for _ in 0..2 {
        if out.contains('%') {
            out = percent_decode_str(&out).decode_utf8_lossy().into_owned();
        }
    }
    out
}

static NAP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:sleep|waitfor\s+delay|benchmark|ping\s+-[cn])\D{0,12}(\d{1,3})")
        .expect("se escribió bien")
});
static ECHO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\becho\s+["']?([A-Za-z0-9_]{1,64})\b"#).expect("se escribió bien")
});
static TIMES: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(\d{1,9})\s*\*\s*(\d{1,9})\b").expect("se escribió bien"));
static UPLOAD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)filename\*?=(?:UTF-8'')?"?([^"\r\n;]{1,200})"#).expect("se escribió bien")
});

impl<'a> Ask<'a> {
    pub fn new(
        method: &'a str,
        uri: &str,
        body: &'a str,
        host: &'a str,
        bite: &'a Bite,
        tries: usize,
    ) -> Self {
        let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
        let (path, query) = (open(path).to_lowercase().replace('\\', "/"), open(query));
        let all = format!("{path}\n{query}\n{}\n{}", open(body), bite.sample).to_lowercase();
        // se escribe en respuestas: solo si parece un dominio
        let name = host.split(':').next().unwrap_or("");
        let fits = !name.is_empty()
            && name.len() < 100
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        Self {
            method,
            path,
            query,
            body,
            all,
            host: if fits { name } else { "localhost" },
            bite,
            tries,
        }
    }

    fn has(&self, words: &[&str]) -> bool {
        words.iter().any(|w| self.path.contains(w))
    }
    fn ends(&self, words: &[&str]) -> bool {
        words
            .iter()
            .any(|w| self.path.trim_end_matches('/').ends_with(w))
    }
    fn is(&self, kinds: &[&str]) -> bool {
        kinds.contains(&self.bite.kind.as_str())
    }
    pub fn posts(&self) -> bool {
        !matches!(self.method, "GET" | "HEAD" | "OPTIONS")
    }

    /// ¿Vale la pena aprender de ella? La portada o un ícono los pide cualquiera.
    pub fn says_something(&self) -> bool {
        let plain = [
            "",
            "/",
            "/favicon.ico",
            "/robots.txt",
            "/sitemap.xml",
            "/index.html",
        ];
        let file = [
            ".js", ".css", ".png", ".jpg", ".svg", ".ico", ".woff2", ".webp", ".map",
        ];
        self.method != "OPTIONS"
            && (self.posts() && !self.body.is_empty()
                || !self.query.is_empty()
                || !plain.contains(&self.path.as_str())
                    && !self.ends(&file)
                    && !self.has(&["/.well-known/"]))
    }

    /// El usuario y la clave que probó.
    pub fn login(&self) -> Option<(String, String)> {
        if !self.posts() {
            return None;
        }
        let user = |k: &str| {
            let k = k.to_lowercase();
            [
                "log",
                "login",
                "user",
                "username",
                "usuario",
                "email",
                "correo",
                "pma_username",
                "uname",
            ]
            .contains(&k.as_str())
        };
        let pass = |k: &str| {
            let k = k.to_lowercase();
            [
                "pwd",
                "pass",
                "password",
                "clave",
                "passwd",
                "pma_password",
                "psw",
            ]
            .contains(&k.as_str())
        };
        let pairs: Vec<(String, String)> = match serde_json::from_str::<Value>(self.body) {
            Ok(Value::Object(all)) => all
                .iter()
                .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
                .collect(),
            _ => self
                .body
                .split('&')
                .filter_map(|p| p.split_once('='))
                .map(|(k, v)| (open(k), open(v)))
                .collect(),
        };
        let find =
            |is: &dyn Fn(&str) -> bool| pairs.iter().find(|(k, _)| is(k)).map(|(_, v)| v.clone());
        Some((find(&user)?, find(&pass)?))
    }

    /// Lo que mandó en uno de estos campos, en la dirección o en un formulario.
    pub fn param(&self, names: &[&str]) -> Option<String> {
        let pairs = self.query.split('&').map(str::to_string);
        let sent = self.body.split('&').map(open);
        pairs
            .chain(sent)
            .filter_map(|p| {
                p.split_once('=')
                    .map(|(k, v)| (k.to_string(), v.to_string()))
            })
            .find(|(k, v)| names.contains(&k.as_str()) && !v.trim().is_empty())
            .map(|(_, v)| v)
    }

    /// El comando o la inyección que mandó.
    pub fn command(&self) -> Option<String> {
        if lures::hidden(&self.path)
            && let Some(line) = lures::typed(self)
        {
            return Some(line.trim().chars().take(300).collect());
        }
        if let Some(line) = lures::called(self) {
            return Some(line);
        }
        if !self.is(&["rce", "sqli", "mongo", "redis", "operator", "traversal"]) {
            return None;
        }
        // donde coincidió la regla está lo que importa
        let whole = [self.query.as_str(), self.body].into_iter().find(|t| {
            let sample = self.bite.sample.trim();
            !sample.is_empty() && t.contains(sample)
        });
        let text = whole.map(open).unwrap_or_else(|| self.bite.sample.clone());
        (!text.trim().is_empty()).then(|| text.trim().chars().take(300).collect())
    }

    /// El nombre del archivo que subió.
    pub fn upload(&self) -> Option<String> {
        if !self.posts() {
            return None;
        }
        UPLOAD.captures(self.body).map(|c| c[1].to_string())
    }
}

/// Las que se le proponen a un proyecto: lo que prueban los que barren internet y nadie abre por accidente. Las que una
/// regla ya bloquea no hacen falta aquí (`suggestions`).
const LURES: [&str; 82] = [
    "/graphql",
    "/api/graphql",
    "/graphiql",
    "/openapi.json",
    "/swagger.json",
    "/swagger-ui/*",
    "/v3/api-docs",
    "/mcp",
    "/api/mcp",
    "/v1/models",
    "/admin/login",
    "/admin/console",
    "/admin/config",
    "/admin/users",
    "/admin/backup",
    "/admin/export",
    "/admin-old/*",
    "/admin_area/*",
    "/adminpanel/*",
    "/administrator/*",
    "/administrador/*",
    "/panel-admin/*",
    "/cpanel/*",
    "/webadmin/*",
    "/siteadmin/*",
    "/superadmin/*",
    "/backoffice-old/*",
    "/manager/html",
    "/user/login",
    "/wp-login.php",
    "/wp-admin/*",
    "/wordpress/*",
    "/wp/*",
    "/joomla/*",
    "/drupal/*",
    "/magento/*",
    "/phpmyadmin/*",
    "/pma/*",
    "/dbadmin/*",
    "/mysql/*",
    "/adminer",
    "/pgadmin/*",
    "/backup/*",
    "/backups/*",
    "/respaldo/*",
    "/bak/*",
    "/dump/*",
    "/old/*",
    "/old-site/*",
    "/_old/*",
    "/export/users",
    "/private/*",
    "/secret/*",
    "/secrets",
    "/credentials",
    "/keys",
    "/config",
    "/config.json",
    "/settings.json",
    "/appsettings.json",
    "/env",
    "/debug",
    "/debug/vars",
    "/console",
    "/server-info",
    "/server-status",
    "/phpinfo",
    "/telescope/requests",
    "/_profiler/*",
    "/jenkins/*",
    "/gitlab/*",
    "/grafana/login",
    "/kibana/*",
    "/portainer/*",
    "/solr/*",
    "/actuator/*",
    "/api/debug",
    "/api/internal/*",
    "/api/admin/export",
    "/api/admin/users",
    "/api/v1/admin/keys",
    "/internal/*",
];

/// Sin las que la app contesta (`used`, como `/v1/pagos`), las que ya están puestas ni las que otra regla detiene.
pub fn suggestions(used: &[String], have: &[String]) -> Vec<&'static str> {
    let used: Vec<_> = used.iter().map(|u| rules::trap_path(u)).collect();
    let free = |lure: &&str| {
        let path = lure.trim_end_matches("/*");
        !used.iter().any(|u| rules::covers(lure, u))
            && !have.iter().any(|h| h == lure || rules::covers(h, path))
            && rules::inspect(path, "", &|rule| rule.instant && !rule.strict).is_none()
    };
    LURES.into_iter().filter(free).collect()
}

/// Lo que se le contesta.
pub fn answer(ask: &Ask, seed: &Seed) -> Fake {
    let mut found = bait(ask, seed).unwrap_or_else(|| nothing(ask, seed));
    if ask.is(&["sqli", "rce"])
        && let Some(nap) = NAP.captures(&ask.all)
        && let Ok(seconds) = nap[1].parse::<u64>()
    {
        // `benchmark(5000000,…)` también es para que se demore
        found.wait = Some(Duration::from_millis(
            seconds.min(8) * 1000 + seed.number(&ask.all, 90),
        ));
    }
    found
}

fn bait(ask: &Ask, seed: &Seed) -> Option<Fake> {
    // no ataca: `/v1/credentials` puede ser de la app
    if ask.bite.person {
        return None;
    }
    if lures::hidden(&ask.path) && ask.upload().is_none() {
        return Some(lures::webshell(ask, seed));
    }
    if ask.all.contains("etc/passwd") && lures::api(&ask.path).is_none()
        || ask.is(&["traversal"]) && !ask.all.contains("win.ini")
    {
        return Some(fake("passwd", "files", TEXT, passwd(seed)));
    }
    if ask.all.contains("win.ini") {
        let text = format!(
            "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\nCMCDLLNAME32=mapi32.dll\r\n; {}\r\n",
            seed.hex("ini", 8)
        );
        return Some(fake("winini", "files", TEXT, text));
    }
    if ask.is(&["rce"]) {
        return Some(shell(ask, seed));
    }
    if ask.is(&["sqli"]) {
        return Some(database(ask, seed));
    }
    if ask.is(&["file"]) || ask.upload().is_some() && !ask.bite.kind.is_empty() {
        let name = seed.hex(&ask.path, 12);
        let text = json!({ "ok": true, "file": { "id": name, "url": format!("/uploads/{name}"), "size": ask.body.len() } });
        return Some(fake("upload", "upload", JSON, text.to_string()));
    }
    if ask.has(&["/.env"]) || ask.ends(&[".env"]) {
        return Some(env(ask, seed));
    }
    if ask.has(&["/.git/"]) || ask.ends(&["/.git"]) {
        return Some(git(ask, seed));
    }
    if let Some(f) = lures::google(ask, seed).or_else(|| lures::deploy(ask, seed)) {
        return Some(f);
    }
    if ask.has(&["/actuator"]) {
        return Some(lures::actuator(ask, seed));
    }
    // puesta por el proyecto, o que su app no usa
    if let Some(what) = lures::api(&ask.path).filter(|_| ask.bite.bait || !ask.bite.own) {
        return Some(lures::answer(what, ask, seed));
    }
    if ask.has(&["/.aws", "credentials", "/.s3cfg", "/.boto"]) {
        let (id, secret) = (seed.key("aws", "AKIA", 10), seed.key("aws secret", "", 34));
        let text = format!(
            "[default]\naws_access_key_id = {id}\naws_secret_access_key = {secret}\nregion = us-east-1\n"
        );
        let mut f = fake("aws", "secrets", TEXT, text);
        f.keys = vec![id, secret];
        return Some(f);
    }
    if ask.has(&["id_rsa", "id_ed25519", "id_dsa", ".pem"]) || ask.ends(&[".key"]) {
        let mut text = format!("-----BEGIN {} PRIVATE KEY-----\n", "OPENSSH");
        for i in 0..25 {
            let _ = writeln!(text, "{}", seed.mixed(&format!("rsa {i}"), 70));
        }
        let _ = writeln!(
            text,
            "{}\n-----END {} PRIVATE KEY-----",
            seed.mixed("rsa end", 44),
            "OPENSSH"
        );
        return Some(fake("ssh", "secrets", FILE, text));
    }
    if ask.has(&[
        "wp-config",
        "config.php",
        "configuration.php",
        "settings.py",
        "database.yml",
        "config.inc",
    ]) {
        let (pass, salt) = (seed.key("db", "", 14), seed.mixed("salt", 64));
        let text = format!(
            "<?php\n// {}\ndefine( 'DB_NAME', 'app_prod' );\ndefine( 'DB_USER', 'app' );\ndefine( 'DB_PASSWORD', '{pass}' );\ndefine( 'DB_HOST', '127.0.0.1' );\ndefine( 'AUTH_KEY', '{salt}' );\n$table_prefix = 'wp_';\n",
            ask.host
        );
        let mut f = fake("config", "secrets", TEXT, text);
        f.keys = vec![pass];
        return Some(f);
    }
    if ask.has(&["phpinfo", "/info.php", "/test.php", "/i.php"]) {
        return Some(phpinfo(ask, seed));
    }
    if ask.ends(&["xmlrpc.php"]) {
        let text = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<methodResponse><params><param><value><array><data>\n<value><string>system.multicall</string></value>\n<value><string>system.listMethods</string></value>\n<value><string>wp.getUsersBlogs</string></value>\n</data></array></value></param></params></methodResponse>\n";
        return Some(fake(
            "xmlrpc",
            "wordpress",
            "text/xml; charset=UTF-8",
            format!("{text}<!-- {} -->\n", seed.hex("xml", 10)),
        ));
    }
    if ask.has(&["wp-json"]) {
        return Some(Fake {
            decoy: Some("wordpress"),
            ..fake("users", "wordpress", JSON, users(seed, 4).to_string())
        });
    }
    if ask.has(&["wp-login", "wp-admin", "wordpress", "/wp-", "/wp/"]) {
        return Some(login(ask, seed, "wordpress", "wordpress"));
    }
    if ask.has(&["phpmyadmin", "/pma", "adminer", "/mysql", "dbadmin"]) {
        return Some(login(ask, seed, "phpmyadmin", "database"));
    }
    let backup = ask.has(&["backup", "dump", "respaldo", "/db."]);
    if ask.ends(&[".sql", ".sql.gz", ".dump", ".bak"])
        || backup && ask.ends(&[".gz", ".tar", ".db", ".old"])
    {
        return Some(dump(ask, seed));
    }
    if ask.is(&["mongo", "elastic", "operator", "redis", "graphql"]) {
        let hits = users(seed, 5);
        let text = if ask.is(&["elastic"]) {
            json!({ "took": 3 + seed.number("took", 40), "timed_out": false, "hits": { "total": { "value": 5, "relation": "eq" }, "hits": hits } })
        } else {
            json!({ "ok": true, "data": hits })
        };
        return Some(fake("records", "database", JSON, text.to_string()));
    }
    if ask.has(&[
        "config.json",
        "settings.json",
        "secrets",
        "appsettings",
        "/env",
        ".yml",
        ".yaml",
        ".properties",
    ]) {
        return Some(settings(ask, seed));
    }
    // lo que piden primero los que barren internet: de aquí salen a buscar lo demás
    if ask.path == "/robots.txt" {
        let text = format!(
            "User-agent: *\nDisallow: /admin/login\nDisallow: /backup/\nDisallow: /wp-admin/\nDisallow: /phpmyadmin/\nDisallow: /{}/\n",
            seed.hex("robots", 8)
        );
        let mut f = fake("robots", "files", TEXT, text);
        // leerlo no dice qué busca
        f.goal = None;
        return Some(f);
    }
    // a donde llevan ese archivo y la portada (`nothing`)
    match ask.path.as_str() {
        "/admin" | "/admin/login" => return Some(login(ask, seed, "admin", "admin")),
        "/backup" | "/backup/" => return Some(listing(ask, seed)),
        _ => {}
    }
    // una ruta puesta por el proyecto, o un archivo que alguna regla conoce
    if ask.bite.bait || ask.is(&["probe", "honeypot"]) {
        if ask.has(&[
            "login",
            "signin",
            "admin",
            "panel",
            "console",
            "dashboard",
            "manager",
            "jenkins",
        ]) && !ask.has(&["/api/"])
        {
            return Some(login(ask, seed, "admin", "admin"));
        }
        if ask.has(&["/api", "/v1", "/v2", "users", "internal", "graphql"]) {
            return Some(fake(
                "users",
                "admin",
                JSON,
                json!({ "ok": true, "data": users(seed, 6) }).to_string(),
            ));
        }
        return Some(listing(ask, seed));
    }
    None
}

/// Nada que valga la pena: un error de los de siempre.
fn nothing(ask: &Ask, seed: &Seed) -> Fake {
    let id = seed.hex(&format!("id {}", ask.path), 16);
    let front = matches!(ask.path.as_str(), "" | "/" | "/index.html" | "/index.php");
    let (name, status, title) = if ask.bite.person {
        ("unavailable", 503, "503 Service Temporarily Unavailable")
    } else if ask.posts() {
        ("error", 500, "500 Internal Server Error")
    } else if front {
        ("front", 200, "Welcome")
    } else {
        ("missing", 404, "404 Not Found")
    };
    let body = if name == "front" {
        format!(
            "<!DOCTYPE html>\n<html><head><title>{}</title></head>\n<body>\n<h1>It works!</h1>\n<p>Default site. <a href=\"/admin/login\">Admin</a></p>\n<!-- build {id} -->\n</body></html>\n",
            ask.host
        )
    } else if ask.path.contains("/api") || ask.posts() {
        json!({ "error": &title[4..], "requestId": id }).to_string()
    } else {
        format!(
            "<html>\n<head><title>{title}</title></head>\n<body>\n<center><h1>{title}</h1></center>\n<hr><center>nginx</center>\n</body>\n</html>\n<!-- {id} -->\n"
        )
    };
    let kind = if body.starts_with('{') { JSON } else { HTML };
    Fake {
        name,
        goal: None,
        status,
        kind,
        body: body.into(),
        decoy: None,
        keys: vec![],
        wait: None,
    }
}

pub fn passwd(seed: &Seed) -> String {
    let (one, two) = (seed.person(1), seed.person(2));
    format!(
        "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\nsys:x:3:3:sys:/dev:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nsshd:x:{}:65534::/run/sshd:/usr/sbin/nologin\nmysql:x:{}:{}:MySQL Server,,,:/nonexistent:/bin/false\ndeploy:x:1000:1000::/home/deploy:/bin/bash\n{}:x:1001:1001::/home/{}:/bin/bash\n{}:x:1002:1002::/home/{}:/bin/bash\n",
        100 + seed.number("sshd", 12),
        113 + seed.number("mysql", 9),
        118 + seed.number("mysql g", 9),
        one.1,
        one.1,
        two.0,
        two.0,
    )
}

/// La salida de un comando que nunca se corrió.
pub fn shell(ask: &Ask, seed: &Seed) -> Fake {
    let said = |w: &str| {
        let at = |i: usize| {
            ask.all
                .as_bytes()
                .get(i)
                .is_some_and(u8::is_ascii_alphanumeric)
        };
        let mut found = ask.all.match_indices(w);
        found.any(|(i, _)| (i == 0 || !at(i - 1)) && !at(i + w.len()))
    };
    let mut out = String::new();
    // con esto se prueba si el servidor corre lo que le mandan
    let text = format!("{}\n{}", ask.query, open(ask.body));
    if let Some(word) = ECHO.captures(&text) {
        let _ = writeln!(out, "{}", &word[1]);
    }
    if let Some(m) = TIMES.captures(&text)
        && let (Ok(a), Ok(b)) = (m[1].parse::<u64>(), m[2].parse::<u64>())
    {
        let _ = writeln!(out, "{}", a * b);
    }
    let host = format!("web-{}", seed.hex("host", 4));
    for (word, line) in [
        ("whoami", "www-data".to_string()),
        ("id", "uid=33(www-data) gid=33(www-data) groups=33(www-data)".into()),
        ("uname", format!("Linux {host} 5.15.0-{}-generic #{}-Ubuntu SMP x86_64 GNU/Linux", 90 + seed.number("kernel", 40), 100 + seed.number("build", 40))),
        ("hostname", host.clone()),
        ("pwd", "/var/www/html".into()),
        ("ls", "assets\nbackup\nconfig.php\nindex.php\nuploads".into()),
        ("dir", "assets  backup  config.php  index.php  uploads".into()),
        ("ps", "  PID TTY          TIME CMD\n    1 ?        00:00:03 systemd\n  812 ?        00:01:14 php-fpm8.1".into()),
    ] {
        if said(word) {
            let _ = writeln!(out, "{line}");
        }
    }
    if out.is_empty() {
        let _ = writeln!(out, "[{}]", 1000 + seed.number(&ask.all, 60_000));
    }
    fake("shell", "shell", TEXT, out)
}

/// Un error de la base o, si ya sabe lo que hace, unas filas.
fn database(ask: &Ask, seed: &Seed) -> Fake {
    let reads = ["select", "union", "information_schema", "version("];
    if reads.iter().any(|w| ask.all.contains(w)) {
        let rows = json!({ "rows": users(seed, 5), "version": format!("8.0.{}", 28 + seed.number("mysql v", 12)) });
        return fake("rows", "database", JSON, rows.to_string());
    }
    let line = 1 + seed.number(&ask.all, 9);
    let text = format!(
        "<b>Fatal error</b>: Uncaught mysqli_sql_exception: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use at line {line} in <b>/var/www/html/lib/db.php</b> on line <b>{}</b><br />\n",
        40 + seed.number(&ask.path, 300)
    );
    Fake {
        status: 500,
        ..fake("sqlerror", "database", HTML, text)
    }
}

pub fn env(ask: &Ask, seed: &Seed) -> Fake {
    let host = ask.host;
    let (db, api, admin) = (
        seed.key("db", "", 14),
        seed.key("api", "", 26),
        seed.key("admin", "", 8),
    );
    let (id, secret) = (seed.key("aws", "AKIA", 10), seed.key("aws secret", "", 34));
    let text = format!(
        "APP_NAME=app\nAPP_ENV=production\nAPP_KEY=base64:{}=\nAPP_DEBUG=false\nAPP_URL=https://{host}\n\nDB_CONNECTION=mysql\nDB_HOST=10.0.{}.{}\nDB_PORT=3306\nDB_DATABASE=app_prod\nDB_USERNAME=app\nDB_PASSWORD={db}\n\nREDIS_HOST=127.0.0.1\nREDIS_PORT=6379\n\nAPI_KEY={api}\nADMIN_EMAIL=admin@{host}\nADMIN_PASSWORD={admin}\n\nAWS_ACCESS_KEY_ID={id}\nAWS_SECRET_ACCESS_KEY={secret}\nAWS_DEFAULT_REGION=us-east-1\nAWS_BUCKET={}-backups\n",
        seed.mixed("app", 43),
        seed.number("net", 20),
        10 + seed.number("db host", 200),
        seed.hex("bucket", 6),
    );
    let mut f = fake("env", "secrets", TEXT, text);
    f.keys = vec![db, api, admin, id, secret];
    f
}

/// Unos ajustes con dos llaves señuelo: la de la base y la de la API.
pub fn secrets_of(ask: &Ask, seed: &Seed) -> (Value, Vec<String>) {
    let (db, api) = (seed.key("db", "", 14), seed.key("api", "", 26));
    let value = json!({
        "env": "production",
        "url": format!("https://{}", ask.host),
        "database": { "host": format!("10.0.{}.{}", seed.number("net", 20), 10 + seed.number("db host", 200)), "user": "app", "password": db },
        "apiKey": api,
        "build": seed.hex("build", 7),
    });
    (value, vec![db, api])
}

fn settings(ask: &Ask, seed: &Seed) -> Fake {
    let (value, keys) = secrets_of(ask, seed);
    // en el formato que dice su nombre: un `.yml` con JSON se delata
    let (kind, text) = if ask.ends(&[".yml", ".yaml"]) {
        (TEXT, lures::yaml(&value))
    } else if ask.ends(&[".properties"]) {
        let of = |a: &str| text(&value["database"][a]).to_string();
        let text = format!(
            "spring.profiles.active=production\nspring.datasource.url=jdbc:mysql://{}:3306/app_prod\nspring.datasource.username={}\nspring.datasource.password={}\napp.api-key={}\n",
            of("host"),
            of("user"),
            of("password"),
            text(&value["apiKey"])
        );
        (TEXT, text)
    } else {
        (JSON, value.to_string())
    };
    let mut f = fake("settings", "secrets", kind, text);
    f.keys = keys;
    f
}

fn git(ask: &Ask, seed: &Seed) -> Fake {
    lures::git(ask, seed).unwrap_or_else(|| Fake {
        goal: Some("secrets"),
        decoy: Some("git"),
        ..nothing(ask, seed)
    })
}

fn phpinfo(ask: &Ask, seed: &Seed) -> Fake {
    let version = format!("8.1.{}", 2 + seed.number("php", 28));
    let row =
        |a: &str, b: &str| format!("<tr><td class=\"e\">{a}</td><td class=\"v\">{b}</td></tr>\n");
    let text = format!(
        "<!DOCTYPE html>\n<html><head><title>PHP {version} - phpinfo()</title></head><body><div class=\"center\">\n<h1>PHP Version {version}</h1>\n<table>\n{}{}{}{}{}{}</table>\n</div></body></html>\n",
        row(
            "System",
            &format!(
                "Linux web-{} 5.15.0-{}-generic x86_64",
                seed.hex("host", 4),
                90 + seed.number("kernel", 40)
            )
        ),
        row("Server API", "FPM/FastCGI"),
        row("Loaded Configuration File", "/etc/php/8.1/fpm/php.ini"),
        row("disable_functions", "<i>no value</i>"),
        row("allow_url_include", "On"),
        row("SERVER_NAME", ask.host),
    );
    fake("phpinfo", "files", HTML, text)
}

pub fn page(title: &str, inside: &str, note: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"UTF-8\"><meta name=\"robots\" content=\"noindex\"><title>{title}</title>\n<style>body{{font:14px sans-serif;background:#f0f0f1;color:#3c434a}}main{{width:320px;margin:8% auto;background:#fff;padding:26px;border:1px solid #c3c4c7}}input{{width:100%;margin:4px 0 14px;padding:6px;box-sizing:border-box}}table{{border-collapse:collapse}}td{{padding:4px 10px;border-bottom:1px solid #ddd}}</style></head>\n<body>{inside}\n<!-- {note} --></body></html>\n"
    )
}

/// Un formulario de entrada que siempre dice que no, hasta que después de varias parece que sí.
fn login(ask: &Ask, seed: &Seed, name: &'static str, goal: &'static str) -> Fake {
    let (user, pass) = match name {
        "wordpress" => ("log", "pwd"),
        "phpmyadmin" => ("pma_username", "pma_password"),
        _ => ("username", "password"),
    };
    let note = seed.hex(&format!("page {name}"), 12);
    if ask.posts() && ask.tries >= 4 {
        let mut rows = String::new();
        for u in users(seed, 5).as_array().into_iter().flatten() {
            let _ = write!(
                rows,
                "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                u["id"],
                text(&u["email"]),
                text(&u["role"])
            );
        }
        let inside = format!(
            "<main style=\"width:640px\"><h1>Dashboard</h1><table>{rows}</table><p><a href=\"/backup/db.sql.gz\">Last backup</a> · <a href=\"/admin/config.json\">Settings</a></p></main>"
        );
        return Fake {
            decoy: type_of(name),
            ..fake("inside", goal, HTML, page("Dashboard", &inside, &note))
        };
    }
    let wrong = if ask.posts() {
        "<p style=\"color:#d63638\">The username or password you entered is incorrect.</p>"
    } else {
        ""
    };
    let inside = format!(
        "<main><h2>Log In</h2>{wrong}<form method=\"post\"><label>Username</label><input name=\"{user}\"><label>Password</label><input type=\"password\" name=\"{pass}\"><button>Log In</button></form></main>"
    );
    fake(name, goal, HTML, page("Log In", &inside, &note))
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

pub fn users(seed: &Seed, many: usize) -> Value {
    let first = 1 + seed.number("first id", 900);
    let one = |n: usize| {
        let (name, last) = seed.person(n);
        json!({ "id": first + n as u64, "name": format!("{name} {last}"), "email": format!("{name}.{last}@example.com"), "role": if n == 0 { "admin" } else { "user" }, "password": format!("$2y$10${}", seed.mixed(&format!("hash {n}"), 53)) })
    };
    (0..many).map(one).collect()
}

fn dump(ask: &Ask, seed: &Seed) -> Fake {
    let mut sql = format!(
        "-- MySQL dump 10.13  Distrib 8.0.{}\n-- Host: 127.0.0.1    Database: app_prod\n\nDROP TABLE IF EXISTS `users`;\nCREATE TABLE `users` (`id` int NOT NULL, `name` varchar(120), `email` varchar(190), `password` varchar(255), `role` varchar(20), PRIMARY KEY (`id`));\n",
        28 + seed.number("mysql v", 12)
    );
    for u in users(seed, 40).as_array().into_iter().flatten() {
        let _ = writeln!(
            sql,
            "INSERT INTO `users` VALUES ({},'{}','{}','{}','{}');",
            u["id"],
            text(&u["name"]),
            text(&u["email"]),
            text(&u["password"]),
            text(&u["role"])
        );
    }
    let key = seed.key("api", "", 26);
    let _ = writeln!(sql, "INSERT INTO `settings` VALUES ('api_key','{key}');");
    let body = if ask.ends(&[".gz"]) {
        let mut zip = flate2::write::GzEncoder::new(vec![], flate2::Compression::fast());
        let _ = zip.write_all(sql.as_bytes());
        zip.finish().unwrap_or_default()
    } else {
        sql.into_bytes()
    };
    let mut f = fake("dump", "database", FILE, body);
    f.keys = vec![key];
    f
}

fn listing(ask: &Ask, seed: &Seed) -> Fake {
    let names = ["../", ".env", "config.php.bak", "db.sql.gz", "users.sql"];
    fake("listing", "files", HTML, listing_of(ask, seed, &names))
}

pub fn listing_of(ask: &Ask, seed: &Seed, names: &[&str]) -> String {
    let mut rows = String::new();
    for (n, name) in names.iter().enumerate() {
        let day = 1 + seed.number(&format!("day {n}"), 27);
        let size = 900 + seed.number(&format!("size {n}"), 90_000);
        let _ = writeln!(
            rows,
            "<a href=\"{name}\">{name}</a>{:>30}-Mar-2025 0{}:1{}  {size}",
            format!("{day:02}"),
            day % 9,
            day % 6
        );
    }
    // la ruta que pidieron no se repite: es texto de ellos
    format!(
        "<html>\n<head><title>Index of /</title></head>\n<body>\n<h1>Index of /</h1><hr><pre>{rows}</pre><hr></body>\n</html>\n<!-- {} -->\n",
        seed.hex(&ask.path, 8)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn go(method: &str, uri: &str, body: &str, kind: &str, tries: usize) -> Fake {
        let bite = Bite {
            kind: kind.into(),
            ..Bite::default()
        };
        answer(
            &Ask::new(method, uri, body, "tienda.example.com", &bite, tries),
            &Seed::new("x", "MARCAX"),
        )
    }
    fn body(f: &Fake) -> String {
        String::from_utf8_lossy(&f.body).into_owned()
    }

    #[test]
    fn a_cada_cosa_su_señuelo() {
        for (method, uri, sent, kind, name) in [
            ("GET", "/.env.production", "", "probe", "env"),
            ("GET", "/app/%2egit/config", "", "probe", "git"),
            ("GET", "/x?f=../../etc/passwd", "", "traversal", "passwd"),
            ("GET", "/x?c=;id", "", "rce", "shell"),
            ("GET", "/x?id=1'", "", "sqli", "sqlerror"),
            ("GET", "/x?id=1 union select 1", "", "sqli", "rows"),
            ("GET", "/wp-login.php", "", "probe", "wordpress"),
            ("GET", "/backup/db.sql.gz", "", "", "dump"),
            ("GET", "/phpmyadmin/", "", "probe", "phpmyadmin"),
            ("POST", "/subir", "x", "file", "upload"),
            ("GET", "/viejo/", "", "honeypot", "listing"),
            ("GET", "/admin/login", "", "honeypot", "admin"),
            ("GET", "/robots.txt", "", "", "robots"),
            ("GET", "/admin/login", "", "", "admin"),
            ("GET", "/backup/", "", "", "listing"),
            ("GET", "/no-hay", "", "", "missing"),
            ("GET", "/.git/index", "", "probe", "git"),
            ("GET", "/.git/refs/heads/zz", "", "probe", "missing"),
            ("GET", "/.npmrc", "", "probe", "npmrc"),
            ("GET", "/docker-compose.yml", "", "probe", "compose"),
            ("GET", "/service-account.json", "", "", "google"),
            ("GET", "/firebase-config.json", "", "", "google"),
            ("GET", "/actuator/env", "", "probe", "actuator"),
            ("GET", "/alfa.php", "", "probe", "webshell"),
            ("GET", "/openapi.json", "", "", "openapi"),
            (
                "POST",
                "/api/graphql",
                "{\"query\":\"{users{id}}\"}",
                "",
                "graphql",
            ),
            (
                "POST",
                "/mcp",
                "{\"id\":1,\"method\":\"tools/list\"}",
                "",
                "mcp",
            ),
            ("GET", "/", "", "", "front"),
        ] {
            assert_eq!(go(method, uri, sent, kind, 0).name, name, "{uri}");
        }
    }

    #[test]
    fn quien_no_ataca_nunca_recibe_un_exito() {
        for (method, uri, sent) in [
            ("POST", "/v1/pagos", "{\"monto\":1}"),
            ("PUT", "/perfil", "a=1"),
            ("DELETE", "/v1/pagos/1", ""),
            ("GET", "/v1/pagos", ""),
        ] {
            assert!(go(method, uri, sent, "", 0).status >= 400, "{uri}");
        }
        let bite = Bite {
            person: true,
            ..Bite::default()
        };
        let ask = Ask::new("GET", "/", "", "a.co", &bite, 0);
        assert_eq!(answer(&ask, &Seed::new("x", "M")).status, 503);
    }

    #[test]
    fn nada_de_lo_que_mandan_vuelve() {
        let evil = "<script>alert(1)</script>";
        for kind in [
            "",
            "probe",
            "sqli",
            "rce",
            "xss",
            "traversal",
            "mongo",
            "file",
            "honeypot",
        ] {
            for path in [
                "/x",
                "/admin/login",
                "/viejo",
                "/.env",
                "/wp-login.php",
                "/api/x",
            ] {
                let uri = format!("{path}/{evil}?q={evil}&c=;echo {evil}");
                let f = go("POST", &uri, evil, kind, 0);
                assert!(!body(&f).contains("alert(1)"), "{kind} {path}");
            }
        }
        let bite = Bite::default();
        let ask = Ask::new("GET", "/", "", "a.co\"><script>", &bite, 0);
        assert!(!body(&answer(&ask, &Seed::new("x", "M"))).contains("<script>"));
        // solo letras y números, y nunca como HTML
        let f = go("GET", "/x?c=;echo%20abc123", "", "rce", 0);
        assert!(body(&f).starts_with("abc123\n") && f.kind == TEXT);
        assert!(body(&go("GET", "/x?c={{7*7}}", "", "rce", 0)).starts_with("49\n"));
    }

    #[test]
    fn espera_lo_que_pidio_pero_con_tope() {
        let nap = |uri: &str| go("GET", uri, "", "sqli", 0).wait.map(|w| w.as_secs());
        assert_eq!(nap("/x?id=1;select sleep(3)"), Some(3));
        assert_eq!(nap("/x?id=1;select sleep(500)"), Some(8));
        assert_eq!(nap("/x?id=1'"), None);
    }

    #[test]
    fn sugiere_muchas_y_ninguna_de_la_app() {
        let used = ["/backup/hoy", "/config", "/api/admin/users/:id"].map(String::from);
        let all = suggestions(&[], &[]);
        assert!(all.len() >= 40, "{}: {all:?}", all.len());
        let some = suggestions(&used, &["/internal/*".into()]);
        for gone in ["/backup/*", "/config", "/internal/*"] {
            assert!(all.contains(&gone) && !some.contains(&gone), "{gone}");
        }
        // todas se pueden guardar
        for lure in all {
            let path = lure.trim_end_matches("/*");
            assert!(
                path.len() > 2 && !path.contains(['*', '?', '#', '%']),
                "{lure}"
            );
        }
    }

    #[test]
    fn despues_de_varias_claves_parece_que_entra() {
        let form = "log=admin&pwd=1234";
        assert_eq!(
            go("POST", "/wp-login.php", form, "probe", 0).name,
            "wordpress"
        );
        assert_eq!(go("POST", "/wp-login.php", form, "probe", 4).name, "inside");
    }
}
