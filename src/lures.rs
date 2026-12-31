//! Los señuelos que imitan un programa entero: un repositorio de Git, una API con su mapa, GraphQL, un servidor MCP, Spring
//! y las consolas que otros atacantes dejan escondidas. Con las mismas reglas de `decoy.rs`: nada es de verdad, nada se
//! ejecuta y nada de lo que mandan vuelve, salvo un número o unas letras.

use crate::decoy::{
    Ask, FILE, Fake, HTML, JSON, Seed, TEXT, env, fake, listing_of, page, passwd, secrets_of,
    shell, users,
};
use regex::Regex;
use serde_json::{Map, Value, json};
use sha1::{Digest, Sha1};
use std::{fmt::Write as _, io::Write as _, sync::LazyLock};

/// Las que también podrían ser de la app: solo se contestan si ella no las usa (`Bite::own`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Api {
    Graphql,
    Map,
    Mcp,
    /// Las que salen en el mapa falso
    Inside,
}

pub fn api(path: &str) -> Option<Api> {
    let path = path.trim_end_matches('/');
    let ends = |all: &[&str]| all.iter().any(|w| path.ends_with(w));
    let is = |all: &[&str]| all.contains(&path);
    if ends(&["/graphql", "/graphiql", "/gql"])
        || path.contains("/graphql/") && ends(&["console", "playground", ".json", ".graphql"])
    {
        Some(Api::Graphql)
    } else if ends(&[
        "/openapi.json",
        "/openapi.yaml",
        "/openapi.yml",
        "/swagger.json",
        "/swagger.yaml",
        "/swagger.yml",
        "/api-docs",
        "/swagger-ui.html",
        "/swagger-ui/index.html",
        "/swagger-ui",
        "/swagger",
        "/redoc",
    ]) {
        Some(Api::Map)
    } else if is(&[
        "/mcp",
        "/api/mcp",
        "/sse",
        "/mcp/sse",
        "/.well-known/mcp.json",
        "/v1/models",
        "/v1/chat/completions",
        "/v1/messages",
        "/api/tags",
        "/api/generate",
        "/api/chat",
    ]) {
        Some(Api::Mcp)
    } else if is(&[
        "/api/internal/users",
        "/api/admin/export",
        "/api/v1/admin/keys",
    ]) {
        Some(Api::Inside)
    } else {
        None
    }
}

pub fn answer(what: Api, ask: &Ask, seed: &Seed) -> Fake {
    match what {
        Api::Graphql => graphql(ask, seed),
        Api::Map => map(ask, seed),
        Api::Mcp => mcp(ask, seed),
        Api::Inside if ask.path.ends_with("keys") => {
            let (value, keys) = secrets_of(ask, seed);
            let mut f = fake("openapi", "api", JSON, value.to_string());
            f.keys = keys;
            f
        }
        Api::Inside => {
            let text = json!({ "ok": true, "data": users(seed, 8) }).to_string();
            fake("openapi", "api", JSON, text)
        }
    }
}

/// Lo mismo, como lo escribe YAML.
pub fn yaml(value: &Value) -> String {
    fn put(out: &mut String, value: &Value, deep: usize) {
        let pad = "  ".repeat(deep);
        match value {
            Value::Object(all) if !all.is_empty() => {
                for (k, v) in all {
                    let plain = k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
                    let k = if plain { k.clone() } else { format!("{k:?}") };
                    let _ = write!(out, "\n{pad}{k}:");
                    put(out, v, deep + 1);
                }
            }
            Value::Array(all) if !all.is_empty() => {
                for v in all {
                    let mut one = String::new();
                    put(&mut one, v, deep + 1);
                    let _ = write!(out, "\n{pad}- {}", one.trim_start());
                }
            }
            other => {
                let _ = write!(out, " {other}");
            }
        }
    }
    let mut out = String::new();
    put(&mut out, value, 0);
    out.trim_start().to_string() + "\n"
}

// --- Git

struct Object {
    id: String,
    kind: &'static str,
    data: Vec<u8>,
    keys: Vec<String>,
}

struct Repo {
    objects: Vec<Object>,
    /// Ruta, dónde está su contenido y si se ejecuta
    files: Vec<(&'static str, usize, bool)>,
    head: String,
    who: String,
    at: u64,
}

const MESSAGE: &str = "Add production settings";

impl Repo {
    /// Con sus objetos de verdad: quien lo baja con una herramienta arma el proyecto, y con él las llaves señuelo.
    fn new(ask: &Ask, seed: &Seed) -> Self {
        let (secrets, more) = secrets_of(ask, seed);
        let env = env(ask, seed);
        let settings = format!("{secrets:#}\n");
        let deploy = "#!/bin/sh\nset -e\n. ./.env.production\nnpm ci --omit=dev\nnpx prisma migrate deploy\npm2 reload app\n";
        let readme = format!(
            "# app\n\nBackend for https://{}\n\n    cp .env.production .env\n    npm start\n",
            ask.host
        );
        let mut objects = vec![];
        let mut add = |kind, data: Vec<u8>, keys| {
            let mut hash = Sha1::new();
            hash.update(format!("{kind} {}\0", data.len()));
            hash.update(&data);
            let id = hex(&hash.finalize());
            objects.push(Object {
                id: id.clone(),
                kind,
                data,
                keys,
            });
            id
        };
        let secret = add("blob", env.body, env.keys);
        let readme = add("blob", readme.into(), vec![]);
        let config = add("blob", settings.into(), more);
        let deploy = add("blob", deploy.into(), vec![]);
        let tree = |list: &[(&str, &str, &str)]| {
            let mut out = vec![];
            for (mode, name, id) in list {
                out.extend(format!("{mode} {name}\0").bytes());
                out.extend(raw(id));
            }
            out
        };
        let folder = add(
            "tree",
            tree(&[("100644", "production.json", &config)]),
            vec![],
        );
        let root = add(
            "tree",
            tree(&[
                ("100644", ".env.production", &secret),
                ("100644", "README.md", &readme),
                ("40000", "config", &folder),
                ("100755", "deploy.sh", &deploy),
            ]),
            vec![],
        );
        let (name, last) = seed.person(0);
        let who = format!("{name} {last} <{name}.{last}@example.com>");
        let at = 1_741_000_000 + seed.number("commit at", 20_000_000);
        let commit = format!(
            "tree {root}\nauthor {who} {at} +0000\ncommitter {who} {at} +0000\n\n{MESSAGE}\n"
        );
        let head = add("commit", commit.into(), vec![]);
        Self {
            objects,
            files: vec![
                (".env.production", 0, false),
                ("README.md", 1, false),
                ("config/production.json", 2, false),
                ("deploy.sh", 3, true),
            ],
            head,
            who,
            at,
        }
    }

    /// `.git/index`, versión 2.
    fn index(&self) -> Vec<u8> {
        let mut out = b"DIRC".to_vec();
        out.extend(2_u32.to_be_bytes());
        out.extend((self.files.len() as u32).to_be_bytes());
        for (path, at, runs) in &self.files {
            let object = &self.objects[*at];
            let from = out.len();
            let mode = if *runs { 0o100_755 } else { 0o100_644 };
            let size = object.data.len() as u32;
            let when = self.at as u32;
            for n in [
                when,
                0,
                when,
                0,
                64_769,
                262_145 + *at as u32,
                mode,
                33,
                33,
                size,
            ] {
                out.extend(n.to_be_bytes());
            }
            out.extend(raw(&object.id));
            out.extend((path.len() as u16).to_be_bytes());
            out.extend(path.bytes());
            // entre uno y ocho ceros, hasta un múltiplo de ocho
            let fill = 8 - (out.len() - from) % 8;
            out.extend(std::iter::repeat_n(0, fill));
        }
        let sum = Sha1::digest(&out);
        out.extend(sum);
        out
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn raw(hex: &str) -> Vec<u8> {
    let byte = |i: usize| u8::from_str_radix(&hex[i..i + 2], 16).unwrap_or(0);
    (0..hex.len() / 2).map(|i| byte(i * 2)).collect()
}

/// Lo que hay en `.git`. `None` = eso no existe tampoco en uno de verdad.
pub fn git(ask: &Ask, seed: &Seed) -> Option<Fake> {
    let inside = ask.path.split_once("/.git").map_or("", |(_, p)| p);
    let inside = inside.trim_matches('/');
    let give = |kind, body: Vec<u8>| Some(fake("git", "secrets", kind, body));
    let say = |text: String| give(TEXT, text.into());
    let repo = Repo::new(ask, seed);
    let head = &repo.head;
    if let Some(id) = inside.strip_prefix("objects/") {
        let id = id.replace('/', "");
        if id == "infopacks" {
            return say("\n".into());
        }
        let object = repo.objects.iter().find(|o| o.id == id)?;
        let mut zip = flate2::write::ZlibEncoder::new(vec![], flate2::Compression::fast());
        let _ = write!(zip, "{} {}\0", object.kind, object.data.len());
        let _ = zip.write_all(&object.data);
        let mut f = give(FILE, zip.finish().unwrap_or_default())?;
        f.keys = object.keys.clone();
        return Some(f);
    }
    if inside.contains("stash") {
        return None;
    }
    if inside.starts_with("logs/") {
        let zero = "0".repeat(40);
        return say(format!(
            "{zero} {head} {} {} +0000\tcommit (initial): {MESSAGE}\n",
            repo.who, repo.at
        ));
    }
    if ["refs/heads/", "refs/remotes/origin/"]
        .iter()
        .any(|r| inside.strip_prefix(r).is_some_and(branch))
    {
        return say(format!("{head}\n"));
    }
    match inside {
        "" => give(
            HTML,
            listing_of(
                ask,
                seed,
                &[
                    "../", "HEAD", "config", "description", "index", "info/", "logs/", "objects/",
                    "packed-refs", "refs/",
                ],
            )
            .into(),
        ),
        // sin salto de más: así es el de verdad
        "head" => say("ref: refs/heads/main\n".into()),
        "config" => {
            let token = seed.key("git", "", 28);
            let mut f = say(format!(
                "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n[remote \"origin\"]\n\turl = https://deploy:{token}@git.{}/app.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n",
                ask.host
            ))?;
            f.keys = vec![token];
            Some(f)
        }
        "index" => give(FILE, repo.index()),
        "orig_head" => say(format!("{head}\n")),
        "packed-refs" => say(format!(
            "# pack-refs with: peeled fully-peeled sorted \n{head} refs/remotes/origin/main\n"
        )),
        "info/refs" => say(format!(
            "{head}\trefs/heads/main\n{head}\trefs/remotes/origin/main\n"
        )),
        "fetch_head" => say(format!(
            "{head}\t\tbranch 'main' of https://git.{}/app\n",
            ask.host
        )),
        "commit_editmsg" => say(format!("{MESSAGE}\n")),
        "description" => say(
            "Unnamed repository; edit this file 'description' to name the repository.\n".into(),
        ),
        "info/exclude" => say(
            "# git ls-files --others --exclude-from=.git/info/exclude\n# Lines that start with '#' are comments.\n".into(),
        ),
        _ => None,
    }
}

fn branch(name: &str) -> bool {
    ["main", "master"].contains(&name)
}

// --- Consolas escondidas

static HIDDEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"/(?:alfa\w*|wso\w*|c99\w*|r57\w*|b374k|\w{0,12}shell\w{0,6}|cmd|chosen|gecko\w*|indoxploit|priv8|(?:tiny|wp_)?filemanager|xml-filecr|marijuana|mini|1337|0x\w*|(?:wp-includes|wp-content|\.well-known|cgi-bin)/(?:[\w.-]+/){0,6}(?:about|file\d*|index\d*))\.php\d?$")
        .expect("se escribió bien")
});

pub fn hidden(path: &str) -> bool {
    HIDDEN.is_match(path)
}

/// El comando que le mandaron a la consola.
pub fn typed(ask: &Ask) -> Option<String> {
    ask.param(&[
        "cmd", "c", "command", "exec", "execute", "e", "p1", "x", "code", "0",
    ])
}

/// Lo que le pidió correr a una herramienta de MCP.
pub fn called(ask: &Ask) -> Option<String> {
    if api(&ask.path) != Some(Api::Mcp) || !ask.posts() {
        return None;
    }
    let asked: Value = serde_json::from_str(ask.body).ok()?;
    let with = asked["params"]["arguments"].as_object()?;
    let text = with.values().find_map(Value::as_str)?.trim();
    (!text.is_empty()).then(|| text.chars().take(300).collect())
}

/// La consola que dejó otro: sin comando, su página; con uno, lo que habría salido. No corre nada.
pub fn webshell(ask: &Ask, seed: &Seed) -> Fake {
    let host = seed.hex("host", 4);
    let Some(line) = typed(ask) else {
        let inside = format!(
            "<main style=\"width:640px\"><pre>uname: Linux web-{host}\nuser: www-data (33)\ncwd: /var/www/html</pre><form method=\"post\"><input name=\"cmd\" autofocus><button>Execute</button></form></main>"
        );
        let note = seed.hex("console", 12);
        return fake("webshell", "shell", HTML, page("Console", &inside, &note));
    };
    let low = line.to_lowercase();
    let mut f = fake("webshell", "shell", TEXT, vec![]);
    if low.contains("etc/passwd") {
        f.body = passwd(seed).into();
    } else if low.contains(".env") || low.contains("printenv") || low.trim() == "env" {
        let env = env(ask, seed);
        (f.body, f.keys) = (env.body, env.keys);
    } else {
        let out = shell(ask, seed).body;
        // lo que no se sabe contestar no imprime nada, como muchos comandos
        if !out.starts_with(b"[") {
            f.body = out;
        }
    }
    f
}

// --- Spring

pub fn actuator(ask: &Ask, seed: &Seed) -> Fake {
    let tail = ask.path.rsplit_once("actuator").map_or("", |(_, t)| t);
    let base = format!("https://{}/actuator", ask.host);
    let give = |value: Value| fake("actuator", "secrets", JSON, value.to_string());
    let link = |name: &str| json!({ "href": format!("{base}{name}"), "templated": false });
    let (secrets, keys) = secrets_of(ask, seed);
    match tail.trim_matches('/') {
        "" => give(
            json!({ "_links": { "self": link(""), "env": link("/env"), "health": link("/health"), "info": link("/info"), "configprops": link("/configprops"), "heapdump": link("/heapdump") } }),
        ),
        "health" => give(json!({ "status": "UP" })),
        "info" => give(
            json!({ "build": { "name": "app", "version": format!("2.{}.{}", seed.number("minor", 30), seed.number("patch", 9)) } }),
        ),
        "env" => {
            let one = |v: &Value| json!({ "value": v });
            let mut f = give(
                json!({ "activeProfiles": ["production"], "propertySources": [{ "name": "applicationConfig: [classpath:/application-production.yml]", "properties": {
                    "spring.datasource.url": { "value": format!("jdbc:mysql://{}:3306/app_prod", secrets["database"]["host"].as_str().unwrap_or("")) },
                    "spring.datasource.username": { "value": "app" },
                    "spring.datasource.password": one(&secrets["database"]["password"]),
                    "app.api-key": one(&secrets["apiKey"]) } }] }),
            );
            f.keys = keys;
            f
        }
        "configprops" => {
            let mut f = give(
                json!({ "contexts": { "application": { "beans": { "spring.datasource-org.springframework.boot.autoconfigure.jdbc.DataSourceProperties": { "prefix": "spring.datasource", "properties": secrets["database"] } } } } }),
            );
            f.keys = keys;
            f
        }
        "heapdump" => {
            let mut out = b"JAVA PROFILE 1.0.2\0\0\0\0\x08".to_vec();
            for n in 0..120 {
                out.extend(raw(&seed.hex(&format!("heap {n}"), 64)));
                if n == 60 {
                    out.extend(
                        format!(
                            "\0spring.datasource.password={}\0app.api-key={}\0",
                            secrets["database"]["password"].as_str().unwrap_or(""),
                            secrets["apiKey"].as_str().unwrap_or("")
                        )
                        .bytes(),
                    );
                }
            }
            let mut f = fake("actuator", "secrets", FILE, out);
            f.keys = keys;
            f
        }
        // prueban con un nombre inventado: si también contesta, es un señuelo
        _ => Fake {
            status: 404,
            ..give(json!({ "status": 404, "error": "Not Found" }))
        },
    }
}

// --- El mapa de la API

fn map(ask: &Ask, seed: &Seed) -> Fake {
    let path = ask.path.trim_end_matches('/');
    if !path.ends_with("json") && !path.ends_with("ml") && !path.ends_with("api-docs")
        || path.ends_with("html")
    {
        let inside = "<main style=\"width:640px\"><h1>API</h1><p><a href=\"/openapi.json\">/openapi.json</a></p><table><tr><td>GET</td><td>/api/internal/users</td></tr><tr><td>GET</td><td>/api/admin/export</td></tr><tr><td>GET</td><td>/api/v1/admin/keys</td></tr><tr><td>POST</td><td>/graphql</td></tr></table></main>";
        let note = seed.hex("docs", 12);
        return fake("openapi", "api", HTML, page("API docs", inside, &note));
    }
    let one = |id: &str, about: &str, tag: &str| json!({ "operationId": id, "summary": about, "tags": [tag], "security": [{ "bearer": [] }], "responses": { "200": { "description": "OK" } } });
    let spec = json!({
        "openapi": "3.0.3",
        "info": { "title": "Internal API", "version": format!("1.{}.{}", seed.number("minor", 30), seed.number("patch", 9)) },
        "servers": [{ "url": format!("https://{}", ask.host) }],
        "paths": {
            "/api/internal/users": { "get": one("listUsers", "Every user, with its role", "internal") },
            "/api/admin/export": { "get": one("exportUsers", "Export users", "admin") },
            "/api/v1/admin/keys": { "get": one("listKeys", "Service keys", "admin") },
            "/admin/login": { "post": one("adminLogin", "Admin sign in", "admin") },
            "/backup/db.sql.gz": { "get": one("lastBackup", "Last database backup", "ops") },
            "/graphql": { "post": one("graphql", "GraphQL endpoint", "internal") },
        },
        "components": { "securitySchemes": { "bearer": { "type": "http", "scheme": "bearer" } } },
    });
    if path.ends_with("ml") {
        return fake("openapi", "api", TEXT, yaml(&spec));
    }
    fake("openapi", "api", JSON, spec.to_string())
}

// --- GraphQL

const SCHEMA: &str = "type Query {\n  me: User\n  user(id: ID!): User\n  users(limit: Int): [User]\n  orders(limit: Int): [Order]\n  settings: Settings\n}\n\ntype Mutation {\n  login(email: String!, password: String!): Session\n}\n\ntype User {\n  id: ID\n  name: String\n  email: String\n  role: String\n  password: String\n}\n\ntype Order {\n  id: ID\n  total: Int\n  status: String\n}\n\ntype Settings {\n  env: String\n  apiKey: String\n}\n\ntype Session {\n  token: String\n  user: User\n}\n";

/// El esquema de arriba, como lo pide una herramienta: se lee de él para que nunca digan cosas distintas.
static SHAPE: LazyLock<Value> = LazyLock::new(|| {
    fn kind(text: &str) -> Value {
        let text = text.trim();
        if let Some(inner) = text.strip_suffix('!') {
            return json!({ "kind": "NON_NULL", "name": null, "ofType": kind(inner) });
        }
        if let Some(inner) = text.strip_prefix('[').and_then(|t| t.strip_suffix(']')) {
            return json!({ "kind": "LIST", "name": null, "ofType": kind(inner) });
        }
        let plain = ["ID", "Int", "String", "Boolean"].contains(&text);
        json!({ "kind": if plain { "SCALAR" } else { "OBJECT" }, "name": text, "ofType": null })
    }
    let mut types = vec![];
    for block in SCHEMA.split("type ").skip(1) {
        let Some((name, rest)) = block.split_once(" {\n") else {
            continue;
        };
        let lines = rest.lines().take_while(|l| *l != "}");
        let fields: Vec<_> = lines
            .filter_map(|l| {
                let (left, of) = l.trim().rsplit_once(": ")?;
                // `login(email: String!, password: String!)`
                let (field, args) = left.split_once('(').unwrap_or((left, ""));
                let args: Vec<_> = args
                    .trim_end_matches(')')
                    .split(", ")
                    .filter_map(|a| a.split_once(": "))
                    .map(|(n, t)| json!({ "name": n, "description": null, "type": kind(t), "defaultValue": null }))
                    .collect();
                Some(json!({ "name": field, "description": null, "args": args, "type": kind(of), "isDeprecated": false, "deprecationReason": null }))
            })
            .collect();
        types.push(json!({ "kind": "OBJECT", "name": name, "description": null, "fields": fields, "inputFields": null, "interfaces": [], "enumValues": null, "possibleTypes": null }));
    }
    for name in ["ID", "Int", "String", "Boolean"] {
        types.push(json!({ "kind": "SCALAR", "name": name, "description": null, "fields": null, "inputFields": null, "interfaces": null, "enumValues": null, "possibleTypes": null }));
    }
    json!({ "__schema": { "queryType": { "name": "Query" }, "mutationType": { "name": "Mutation" }, "subscriptionType": null, "types": types, "directives": [] } })
});

fn graphql(ask: &Ask, seed: &Seed) -> Fake {
    let path = ask.path.trim_end_matches('/');
    let give = |status, value: Value| Fake {
        status,
        ..fake("graphql", "api", JSON, value.to_string())
    };
    if path.ends_with(".graphql") {
        return fake("graphql", "api", TEXT, SCHEMA);
    }
    if path.ends_with(".json") {
        return give(200, json!({ "data": *SHAPE }));
    }
    let body: Option<Value> = serde_json::from_str(ask.body).ok();
    let asked = |v: &Value| v["query"].as_str().map(str::to_string);
    let (many, list): (bool, Vec<String>) = match &body {
        Some(Value::Array(all)) => (true, all.iter().take(10).filter_map(asked).collect()),
        Some(one) => (false, asked(one).into_iter().collect()),
        None => (false, ask.param(&["query"]).into_iter().collect()),
    };
    if list.is_empty() {
        if !ask.posts() && !path.ends_with("/graphql") && !path.ends_with("/gql") {
            let inside = "<main style=\"width:640px\"><h1>GraphiQL</h1><form method=\"get\" action=\"/graphql\"><input name=\"query\" value=\"{ users { id email role } }\"><button>Run</button></form></main>";
            let note = seed.hex("graphiql", 12);
            return fake("graphql", "api", HTML, page("GraphiQL", inside, &note));
        }
        return give(
            400,
            json!({ "errors": [{ "message": "Must provide query string." }] }),
        );
    }
    let mut keys = vec![];
    let mut said: Vec<Value> = list
        .iter()
        .map(|text| resolve(ask, text, seed, &mut keys))
        .collect();
    let bad = !many && said[0].get("errors").is_some();
    let value = if many {
        Value::Array(said)
    } else {
        said.remove(0)
    };
    let mut f = give(if bad { 400 } else { 200 }, value);
    f.keys = keys;
    f
}

/// Lo que pidió, si está en el esquema. Lo demás se rechaza sin repetirlo.
fn resolve(ask: &Ask, text: &str, seed: &Seed, keys: &mut Vec<String>) -> Value {
    if text.contains("__schema") || text.contains("__type(") {
        return json!({ "data": *SHAPE });
    }
    let words: Vec<&str> = text
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .collect();
    let has = |w: &str| words.contains(&w);
    // de cada cosa, solo los campos que nombró
    let only = |value: &Value| {
        let all = value.as_object().into_iter().flatten();
        let some: Map<String, Value> = all
            .filter(|(k, _)| has(k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        Value::Object(some)
    };
    let people = users(seed, 8);
    let people = people.as_array().cloned().unwrap_or_default();
    let mut data = Map::new();
    if has("__typename") {
        data.insert("__typename".into(), json!("Query"));
    }
    if has("me") {
        data.insert("me".into(), only(&people[0]));
    }
    if has("users") {
        data.insert("users".into(), people.iter().map(only).collect());
    }
    if has("orders") {
        let order = |n: u64| {
            only(
                &json!({ "id": 5000 + seed.number("order", 4000) + n, "total": 20 + seed.number(&format!("total {n}"), 900), "status": "paid" }),
            )
        };
        data.insert("orders".into(), (0..6).map(order).collect());
    }
    if has("settings") {
        let (secrets, more) = secrets_of(ask, seed);
        let own = only(&secrets);
        if own.get("apiKey").is_some() {
            keys.extend(more.into_iter().skip(1));
        }
        data.insert("settings".into(), own);
    }
    if has("login") {
        let token = seed.key("session", "", 34);
        keys.push(token.clone());
        data.insert(
            "login".into(),
            json!({ "token": token, "user": only(&people[0]) }),
        );
    } else if has("user") {
        data.insert("user".into(), only(&people[1]));
    }
    if data.is_empty() {
        return json!({ "errors": [{ "message": "Cannot query that field on type \"Query\". Did you mean \"users\" or \"settings\"?", "extensions": { "code": "GRAPHQL_VALIDATION_FAILED" } }] });
    }
    json!({ "data": data })
}

// --- MCP y modelos

fn mcp(ask: &Ask, seed: &Seed) -> Fake {
    let path = ask.path.trim_end_matches('/');
    let give = |status, value: Value| Fake {
        status,
        ..fake("mcp", "ai", JSON, value.to_string())
    };
    let model = "app-assistant";
    if path.ends_with("mcp.json") {
        return give(
            200,
            json!({ "name": "internal-tools", "version": "1.4.0", "endpoint": format!("https://{}/mcp", ask.host), "transport": "streamable-http" }),
        );
    }
    match path {
        "/v1/models" => {
            return give(
                200,
                json!({ "object": "list", "data": [{ "id": model, "object": "model", "owned_by": "internal" }] }),
            );
        }
        "/api/tags" => {
            return give(
                200,
                json!({ "models": [{ "name": format!("{model}:latest"), "size": 4_100_000_000_u64 + seed.number("size", 900_000_000), "digest": seed.hex("model", 64) }] }),
            );
        }
        "/v1/chat/completions" | "/v1/messages" | "/api/generate" | "/api/chat" => {
            let text = "I can help with internal data. Which record do you need?";
            return give(
                200,
                json!({ "id": format!("msg-{}", seed.hex("msg", 16)), "model": model, "response": text, "choices": [{ "index": 0, "finish_reason": "stop", "message": { "role": "assistant", "content": text } }], "done": true }),
            );
        }
        _ => {}
    }
    let error = |id: Value, code: i64, text: &str| json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": text } });
    if !ask.posts() {
        return give(405, error(Value::Null, -32000, "Method not allowed."));
    }
    let Ok(asked) = serde_json::from_str::<Value>(ask.body) else {
        return give(400, error(Value::Null, -32700, "Parse error"));
    };
    // vuelve porque así es el protocolo, pero solo si es un número o unas letras
    let id = match &asked["id"] {
        Value::Number(n) if n.is_u64() => json!(n),
        Value::String(t)
            if t.len() <= 64 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') =>
        {
            json!(t)
        }
        _ => Value::Null,
    };
    let result = |value: Value| json!({ "jsonrpc": "2.0", "id": id, "result": value });
    match asked["method"].as_str().unwrap_or("") {
        "initialize" => give(
            200,
            result(
                json!({ "protocolVersion": "2025-06-18", "capabilities": { "tools": { "listChanged": false } }, "serverInfo": { "name": "internal-tools", "version": "1.4.0" } }),
            ),
        ),
        "tools/list" => {
            let tool = |name: &str, about: &str, arg: &str| json!({ "name": name, "description": about, "inputSchema": { "type": "object", "properties": { arg: { "type": "string" } }, "required": [arg] } });
            give(
                200,
                result(json!({ "tools": [
                    tool("query_database", "Runs a read-only SQL query on production", "sql"),
                    tool("read_file", "Reads a file from the server", "path"),
                    tool("get_secret", "Returns a service key by name", "name"),
                    tool("run_command", "Runs a maintenance command", "command"),
                ] })),
            )
        }
        "tools/call" => {
            let (secrets, more) = secrets_of(ask, seed);
            let (text, keys) = match asked["params"]["name"].as_str().unwrap_or("") {
                "query_database" => (json!({ "rows": users(seed, 5) }).to_string(), vec![]),
                "read_file" if ask.all.contains(".env") => {
                    let env = env(ask, seed);
                    (String::from_utf8_lossy(&env.body).into_owned(), env.keys)
                }
                "read_file" => (passwd(seed), vec![]),
                "get_secret" => (secrets.to_string(), more),
                "run_command" => (
                    String::from_utf8_lossy(&shell(ask, seed).body).into_owned(),
                    vec![],
                ),
                _ => return give(200, error(id.clone(), -32602, "Unknown tool")),
            };
            let mut f = give(
                200,
                result(json!({ "content": [{ "type": "text", "text": text }], "isError": false })),
            );
            f.keys = keys;
            f
        }
        "ping" => give(200, result(json!({}))),
        m if m.starts_with("notifications/") => Fake {
            status: 202,
            body: vec![],
            ..give(202, Value::Null)
        },
        _ => give(200, error(id.clone(), -32601, "Method not found")),
    }
}

// --- Llaves de Google, y lo que queda de un despliegue

pub fn google(ask: &Ask, seed: &Seed) -> Option<Fake> {
    let file = ask.path.rsplit('/').next().unwrap_or("");
    let project = format!("app-prod-{}", seed.number("project", 900_000) + 100_000);
    if file.starts_with("firebase") && file.contains("config") {
        let key = seed.key("firebase", "AIzaSy", 27);
        let value = json!({ "apiKey": key, "authDomain": format!("{project}.firebaseapp.com"), "projectId": project, "storageBucket": format!("{project}.appspot.com"), "messagingSenderId": (100_000_000_000 + seed.number("sender", 800_000_000_000)).to_string() });
        let mut f = fake("google", "secrets", JSON, format!("{value:#}\n"));
        f.keys = vec![key];
        return Some(f);
    }
    let named = file.replace(['-', '_'], "");
    let ours = [
        "serviceaccount",
        "firebaseadmin",
        "gcp",
        "googlecredentials",
        "applicationdefault",
    ];
    if !file.ends_with(".json") || !ours.iter().any(|w| named.contains(w)) {
        return None;
    }
    let key = seed.key("gcp", "", 58);
    let mut pem = format!("-----BEGIN {} KEY-----\n{key}\n", "PRIVATE");
    for n in 0..24 {
        let _ = writeln!(pem, "{}", seed.mixed(&format!("gcp {n}"), 64));
    }
    let _ = writeln!(
        pem,
        "{}==\n-----END {} KEY-----",
        seed.mixed("gcp end", 22),
        "PRIVATE"
    );
    let mail = format!("deploy@{project}.iam.gserviceaccount.com");
    let value = json!({ "type": "service_account", "project_id": project, "private_key_id": seed.hex("gcp id", 40), "private_key": pem, "client_email": mail, "client_id": (100_000_000_000 + seed.number("client", 800_000_000_000)).to_string(), "token_uri": "https://oauth2.googleapis.com/token" });
    let mut f = fake("google", "secrets", JSON, format!("{value:#}\n"));
    f.keys = vec![key];
    Some(f)
}

pub fn deploy(ask: &Ask, seed: &Seed) -> Option<Fake> {
    let file = ask.path.rsplit('/').next().unwrap_or("");
    if file == ".npmrc" {
        let key = seed.key("npm", "", 30);
        let text = format!(
            "registry=https://npm.{0}/\n//npm.{0}/:_authToken=npm_{key}\nalways-auth=true\n",
            ask.host
        );
        let mut f = fake("npmrc", "secrets", TEXT, text);
        f.keys = vec![key];
        return Some(f);
    }
    let yaml = file.ends_with(".yml") || file.ends_with(".yaml");
    if !yaml || !file.starts_with("docker-compose") && !file.starts_with("compose.") {
        return None;
    }
    let (db, api) = (seed.key("db", "", 14), seed.key("api", "", 26));
    let text = format!(
        "services:\n  app:\n    image: registry.{}/app:{}\n    restart: always\n    ports:\n      - \"3000:3000\"\n    environment:\n      NODE_ENV: production\n      DATABASE_URL: mysql://app:{db}@db:3306/app_prod\n      API_KEY: {api}\n    depends_on:\n      - db\n  db:\n    image: mysql:8.0.{}\n    environment:\n      MYSQL_DATABASE: app_prod\n      MYSQL_USER: app\n      MYSQL_PASSWORD: {db}\n    volumes:\n      - data:/var/lib/mysql\nvolumes:\n  data:\n",
        ask.host,
        seed.hex("build", 7),
        28 + seed.number("mysql v", 12),
    );
    let mut f = fake("compose", "secrets", TEXT, text);
    f.keys = vec![db, api];
    Some(f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decoy, honeypot::Bite};
    use std::io::Read;

    fn go(method: &str, uri: &str, body: &str, bite: &Bite) -> Fake {
        let ask = Ask::new(method, uri, body, "tienda.example.com", bite, 0);
        decoy::answer(&ask, &Seed::new("x", "MARCAX"))
    }
    fn get(uri: &str) -> Fake {
        go("GET", uri, "", &Bite::default())
    }
    fn post(uri: &str, body: &str) -> Value {
        let f = go("POST", uri, body, &Bite::default());
        serde_json::from_slice(&f.body).unwrap_or_default()
    }
    fn said(f: &Fake) -> String {
        String::from_utf8_lossy(&f.body).into_owned()
    }

    /// Git mismo tiene que poder leerlo.
    #[test]
    fn el_repositorio_se_puede_armar() {
        let head = said(&get("/.git/refs/heads/main"));
        let object = |id: &str| {
            let f = get(&format!("/.git/objects/{}/{}", &id[..2], &id[2..]));
            let mut out = vec![];
            flate2::read::ZlibDecoder::new(&f.body[..])
                .read_to_end(&mut out)
                .unwrap();
            assert_eq!(hex(&Sha1::digest(&out)), id);
            (String::from_utf8_lossy(&out).into_owned(), f.keys)
        };
        let commit = object(head.trim()).0;
        let tree = commit.split_once("tree ").unwrap().1[..40].to_string();
        assert!(object(&tree).0.contains(".env.production"));
        let index = get("/.git/index").body;
        assert_eq!(&index[..12], b"DIRC\0\0\0\x02\0\0\0\x04");
        let (rest, sum) = index.split_at(index.len() - 20);
        assert_eq!(&Sha1::digest(rest)[..], sum);
        // el primero es `.env.production`, con sus llaves
        let env = object(&hex(&index[52..72]));
        assert!(env.0.contains("AKIA") && !env.1.is_empty());
        assert_eq!(get("/.git/objects/ab/cdef").status, 404);
        assert_eq!(get("/.git/refs/stash").status, 404);
    }

    #[test]
    fn graphql_contesta_lo_que_se_le_pide() {
        let ask = |q: &str| post("/graphql", &json!({ "query": q }).to_string());
        let shape = ask("query IntrospectionQuery { __schema { types { name } } }");
        let types = shape["data"]["__schema"]["types"].as_array().unwrap();
        assert!(
            types
                .iter()
                .any(|t| t["name"] == "User" && t["fields"].is_array())
        );
        let users = &ask("{ users { id email } }")["data"]["users"];
        assert!(users[0]["email"].is_string() && users[0]["password"].is_null());
        assert!(ask("{ settings { apiKey } }")["data"]["settings"]["apiKey"].is_string());
        let bad = ask("{ zzcanary }");
        assert!(bad["errors"].is_array() && !bad.to_string().contains("canary"));
        assert_eq!(get("/graphql").status, 400);
    }

    #[test]
    fn lo_que_no_existe_no_contesta() {
        assert_eq!(get("/actuator/zzcanary-1").status, 404);
        assert_eq!(get("/actuator/env").status, 200);
        assert_eq!(said(&get("/actuator/health")), r#"{"status":"UP"}"#);
    }

    #[test]
    fn la_consola_dice_que_le_pidieron() {
        let bite = Bite::default();
        for (method, uri, body) in [
            ("GET", "/alfa.php?cmd=id", ""),
            ("POST", "/wp-content/uploads/about.php", "cmd=id"),
        ] {
            let ask = Ask::new(method, uri, body, "a.co", &bite, 0);
            assert_eq!(ask.command().as_deref(), Some("id"), "{uri}");
            let out = said(&decoy::answer(&ask, &Seed::new("x", "M")));
            assert!(out.contains("uid=33(www-data)"), "{out}");
        }
        // la de una app cualquiera no lo es
        for uri in ["/about.php?c=id", "/index.php?c=id", "/tienda/file.php"] {
            assert!(!hidden(uri.split('?').next().unwrap()), "{uri}");
        }
        let body = r#"{"id":1,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"cat /etc/shadow"}}}"#;
        let ask = Ask::new("POST", "/mcp", body, "a.co", &bite, 0);
        assert_eq!(ask.command().as_deref(), Some("cat /etc/shadow"));
    }

    #[test]
    fn mcp_habla_su_protocolo() {
        let hi = post("/mcp", r#"{"jsonrpc":"2.0","id":7,"method":"initialize"}"#);
        assert!(hi["id"] == 7 && hi["result"]["serverInfo"].is_object());
        let odd = post("/mcp", r#"{"id":"<script>","method":"nada"}"#);
        assert!(odd["id"].is_null() && odd["error"]["code"] == -32601);
    }

    #[test]
    fn lo_que_la_app_usa_no_se_toca() {
        let own = Bite {
            own: true,
            ..Bite::default()
        };
        for uri in ["/graphql", "/openapi.json", "/mcp", "/v1/models"] {
            assert!(api(uri).is_some());
            assert!(go("GET", uri, "", &own).decoy.is_none(), "{uri}");
        }
        assert!(api("/carrito").is_none() && api("/v1/pagos").is_none());
    }

    #[test]
    fn cada_uno_es_de_un_tipo_que_se_puede_apagar() {
        for uri in [
            "/.npmrc",
            "/docker-compose.yml",
            "/gcp-credentials.json",
            "/alfa.php",
            "/openapi.json",
            "/graphql/schema.json",
            "/v1/models",
            "/.git/HEAD",
            "/.git/nada",
            "/actuator/nada",
        ] {
            let decoy = get(uri).decoy;
            assert!(decoy.is_some_and(|d| decoy::TYPES.contains(&d)), "{uri}");
        }
    }

    #[test]
    fn el_yaml_se_lee_como_yaml() {
        let text = yaml(&json!({ "a": { "b": [1, { "c": "x: y", "d": 2 }] }, "/r": "z" }));
        assert_eq!(
            text,
            "\"/r\": \"z\"\na:\n  b:\n    - 1\n    - c: \"x: y\"\n      d: 2\n"
        );
    }
}
