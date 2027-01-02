//! Lo que el panel ve y cambia. Solo se atiende por `<data_dir>/panel.sock`, a donde llega `waf connect` (`link.rs`):
//! quién puede entrar lo decide el cloud.

use crate::{
    accounts::{By, Person, Use},
    activity::Audit,
    alerts,
    audit::{Author, Log, Picture},
    bots,
    config::{Counted, Failure, Mode, Reach},
    decoy,
    engine::Engine,
    findings::Mark,
    geo::Place,
    grade, honeypot,
    identity::Who,
    ip,
    lists::VPNS,
    neural,
    proxy::{Out, full},
    rules::{self, RULES},
    scripts,
    stats::{Find, Perf, among, route_of},
    store::{
        AccountBlock, AccountTrust, Action, AppSettings, Bans, Block, Code, Custom, DAY, Event,
        Group, HOUR, Lured, MAX_ACCOUNTS, MINUTE, Member, RouteSettings, Traffic, Turns, kind_name,
        now,
    },
    usage,
};
use http_body_util::{BodyExt, Limited};
use hyper::{Request, StatusCode, body::Incoming};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::Arc,
};

const PAGE: usize = 50;
/// Visitas al honeypot en la lista; las demás se buscan.
const VISITS: usize = 200;
/// Los ataques que caben en una descarga.
const EXPORT: usize = 10_000;
/// Opciones de cada filtro, las más comunes.
const CHOICES: usize = 100;
/// Reglas propias por proyecto, y lo que puede medir cada una.
const CUSTOM: usize = 50;
/// Cuentas en la lista; las demás se buscan.
const ACCOUNTS: usize = 200;
const CODE: usize = 20_000;
/// Peticiones con las que se prueba una regla.
const TRIED: usize = 1000;
const GROUPS: usize = 100;
const MEMBERS: usize = 200;
const LIMITS: std::ops::RangeInclusive<u32> = 30..=1_000_000;

pub struct Admin {
    engine: Arc<Engine>,
    /// Probar una regla gasta CPU: de a una a la vez
    checking: tokio::sync::Semaphore,
    log: Log,
    /// De a un cambio a la vez: así cada uno se anota con quien lo hizo
    changing: tokio::sync::Mutex<()>,
}

type Reply = Result<Value, (StatusCode, &'static str)>;

/// Lo que queda en la auditoría.
const EDITS: [&str; 34] = [
    "block",
    "block-account",
    "clear-honeypot",
    "distrust",
    "distrust-account",
    "forget",
    "move-crowd",
    "remove-custom",
    "remove-group",
    "set-alerts",
    "set-amount",
    "set-app",
    "set-bans",
    "set-case",
    "set-code",
    "set-country",
    "set-crowd",
    "set-custom",
    "set-decoy",
    "set-finding",
    "set-group",
    "set-honeypot",
    "set-lured",
    "set-network",
    "set-normal",
    "set-route",
    "set-rule",
    "set-secret",
    "set-traps",
    "set-turns",
    "trust",
    "trust-account",
    "unblock",
    "unblock-account",
];

/// Lo que más mide el código de un proyecto, y cuántos dueños de memoria se muestran.
const PROJECT_CODE: usize = 64 * 1024;
const SHELVES: usize = 100;
/// Los que se pueden mover a mano en un proyecto.
const MOVED: usize = 5000;
const NO_CROWD: (StatusCode, &str) = (
    StatusCode::NOT_FOUND,
    "Ese grupo ya no existe: se rehacen cada día",
);
const BAD: (StatusCode, &str) = (StatusCode::BAD_REQUEST, "Datos inválidos");

#[derive(Deserialize)]
struct Net {
    app: String,
    /// En todos los proyectos, no solo en `app`
    #[serde(default)]
    all: bool,
    ip: String,
    #[serde(default)]
    note: String,
    minutes: Option<u64>,
}
#[derive(Deserialize)]
struct Period {
    app: String,
    hours: u64,
}
#[derive(Deserialize)]
struct Search {
    app: String,
    // tipo, resultado, país, proveedor y red pueden ser varios (`among`)
    #[serde(default)]
    kind: String,
    #[serde(default)]
    q: String,
    /// `blocked`, `denied` o `monitored`
    action: Option<String>,
    /// Sin lo que solo se registró, si no se pide un `action`
    #[serde(default)]
    stopped: bool,
    /// País: `CO`
    #[serde(default)]
    cc: String,
    #[serde(default)]
    isp: String,
    /// `tor` o `vpn`
    #[serde(default)]
    net: String,
    /// Lo que encontró una sola regla: su id o, si es del panel, su nombre
    #[serde(default)]
    rule: String,
    /// Solo las últimas horas
    hours: Option<u64>,
    /// Un tramo, en milisegundos: desde `from`, sin llegar a `to`
    from: Option<u64>,
    to: Option<u64>,
    before: Option<u64>,
    /// Para descargar: hasta `EXPORT`, no una página
    #[serde(default)]
    all: bool,
}

/// Lo que se sabe de una IP sin preguntarle a nadie.
struct Origin {
    nets: Vec<&'static str>,
    place: Option<Place>,
    isp: Option<String>,
    asn: Option<u32>,
    vpn: Option<&'static str>,
}
/// Quién llega por proveedor, ASN o VPN; con `ip`, solo los de ella.
/// Lo que se sabe de unas IP en el servicio de reputación
#[derive(Deserialize)]
struct Ips {
    app: String,
    ips: Vec<String>,
}
#[derive(Deserialize)]
struct Networks {
    app: String,
    ip: Option<String>,
}
#[derive(Deserialize)]
struct SetNetwork {
    app: String,
    /// `isp:Comcast Cable`, `AS7922` o `vpn-nord`
    id: String,
    out: bool,
}
#[derive(Deserialize)]
struct Country {
    app: String,
    /// `CO`
    cc: String,
}
#[derive(Deserialize)]
struct CountryIps {
    app: String,
    cc: String,
    #[serde(default)]
    q: String,
    limit: usize,
}
#[derive(Deserialize)]
struct SetCountry {
    app: String,
    cc: String,
    out: bool,
}
#[derive(Default)]
struct Coming {
    name: String,
    requests: u64,
    ips: u64,
}
#[derive(Deserialize)]
struct SetApp {
    id: String,
    /// Lo que no llega queda igual
    mode: Option<Mode>,
    body: Option<Mode>,
    flood_per_minute: Option<u32>,
    flood_by: Option<Counted>,
    on_failure: Option<Failure>,
    block_reach: Option<Reach>,
    countries: Option<Vec<String>>,
    countries_only: Option<bool>,
}
#[derive(Deserialize)]
struct SetCode {
    app: String,
    /// Vacío = quitarlo
    code: String,
    on: bool,
}
#[derive(Deserialize)]
struct SetSecret {
    app: String,
    name: String,
    /// Sin él, se quita
    value: Option<String>,
}
#[derive(Deserialize)]
struct Remembered {
    app: String,
    #[serde(default)]
    q: String,
}
#[derive(Deserialize)]
struct Forget {
    app: String,
    /// `ip 1.2.3.4`, `user 12`, `client c1` o `key celular 300`
    owner: String,
    /// Sin él, todo lo de ese dueño
    name: Option<String>,
}
#[derive(Deserialize)]
struct SetCustom {
    app: String,
    /// Sin él, es nueva
    id: Option<String>,
    name: String,
    code: String,
    #[serde(default)]
    conditions: Value,
    mode: Mode,
    /// Sin él, queda como estaba
    trusted: Option<bool>,
    /// De qué solicitud del honeypot salió: así Garita aprende la regla
    #[serde(default)]
    from: Option<FromHoneypot>,
}
#[derive(Deserialize)]
struct FromHoneypot {
    visit: String,
    /// Cuál de las de esa visita
    at: u64,
}
#[derive(Deserialize)]
struct TryCustom {
    app: String,
    code: String,
}
#[derive(Deserialize)]
struct One {
    app: String,
}
#[derive(Deserialize)]
struct ListAccounts {
    app: String,
    by: By,
    #[serde(default)]
    q: String,
    /// Solo quienes han llegado desde este país, contando lo que hicieron desde ahí: `CO`
    #[serde(default)]
    cc: String,
}
#[derive(Deserialize)]
struct OneAccount {
    app: String,
    by: By,
    id: String,
}
#[derive(Deserialize)]
struct SetAccount {
    app: String,
    by: By,
    id: String,
    name: Option<String>,
    #[serde(default)]
    note: String,
    /// `None` = hasta que alguien lo quite
    minutes: Option<u64>,
    /// También cada IP desde donde aparezca
    #[serde(default)]
    ips: bool,
}
#[derive(Deserialize)]
struct After {
    app: String,
    after: u64,
    #[serde(default)]
    find: Find,
    /// Para descargar: hasta `EXPORT`
    #[serde(default)]
    all: bool,
}
#[derive(Deserialize)]
struct Past {
    app: String,
    ip: String,
    /// Cuándo fue el ataque o el bloqueo
    at: u64,
}
#[derive(Deserialize)]
struct InApp {
    app: String,
}
#[derive(Deserialize)]
struct SetFinding {
    app: String,
    id: String,
    #[serde(default)]
    place: String,
    state: String,
}
#[derive(Deserialize)]
struct OneRoute {
    app: String,
    route: String,
}
#[derive(Deserialize)]
struct SetRoute {
    app: String,
    route: String,
    /// Sin él, vuelve a lo normal
    settings: Option<RouteSettings>,
}
#[derive(Deserialize)]
struct SetGroup {
    app: String,
    /// Sin él, es nuevo
    id: Option<String>,
    name: String,
    full: bool,
    /// En todos los proyectos, no solo en `app`
    all: bool,
    members: Vec<SetMember>,
}
#[derive(Deserialize)]
struct SetMember {
    ip: String,
    #[serde(default)]
    note: String,
}
#[derive(Deserialize)]
struct Remove {
    app: String,
    id: String,
}
#[derive(Deserialize)]
struct SetTurns {
    app: String,
    #[serde(flatten)]
    turns: Turns,
}
/// Minutos; 0 = definitivo. Lo que no llega queda igual.
#[derive(Deserialize)]
struct SetBans {
    app: String,
    low: Option<u32>,
    medium: Option<u32>,
    high: Option<u32>,
    critical: Option<u32>,
}
#[derive(Deserialize)]
struct SetTraps {
    app: String,
    traps: Vec<String>,
}
#[derive(Deserialize)]
struct SetHoneypot {
    app: String,
    routes: Vec<String>,
}
#[derive(Deserialize)]
struct SetLured {
    app: String,
    /// Uno de `rules::REASONS`, o `custom:<id>`
    id: String,
    /// `null` = lo normal
    to: Option<Lured>,
}
#[derive(Deserialize)]
struct SetDecoy {
    app: String,
    /// Uno de `decoy::TYPES`
    id: String,
    on: bool,
}
#[derive(Deserialize)]
struct SearchVisits {
    app: String,
    #[serde(default)]
    q: String,
    /// Qué buscaban: `secrets`, `wordpress`…
    #[serde(default)]
    goal: String,
    /// Solo quien no atacó, o solo quien sí; sin decirlo, todos
    quiet: Option<bool>,
    /// La gráfica se acerca si todo es reciente
    #[serde(default)]
    fit: bool,
    /// Cuánto muestra la gráfica: 24, 168 o 720
    hours: Option<u64>,
    /// Para el archivo: todas
    #[serde(default)]
    all: bool,
}
#[derive(Deserialize)]
struct OneVisit {
    app: String,
    id: String,
}
#[derive(Deserialize)]
struct SetCase {
    app: String,
    /// El del ataque
    id: u64,
    closed: Option<bool>,
    note: Option<String>,
    /// Cerrar o abrir también los demás de su IP
    #[serde(default)]
    same: bool,
    /// Lo pone `noted`
    #[serde(default)]
    by: String,
}
#[derive(Deserialize)]
struct SetAmount {
    app: String,
    id: String,
    /// `null` = la normal
    amount: Option<u32>,
}
#[derive(Deserialize)]
struct Crowds {
    app: String,
    id: Option<String>,
    #[serde(default)]
    q: String,
}
#[derive(Deserialize)]
struct SetCrowd {
    app: String,
    id: String,
    /// Vacío vuelve al que se le puso solo
    #[serde(default)]
    name: String,
}
#[derive(Deserialize)]
struct MoveCrowd {
    app: String,
    ids: Vec<String>,
    to: Option<String>,
}
#[derive(Deserialize)]
struct SetNormal {
    app: String,
    /// `user 12`, `customer 5` o `ip 1.2.3.4`
    id: String,
    on: bool,
}
#[derive(Deserialize)]
struct SetRule {
    app: String,
    id: String,
    mode: Mode,
}

/// Una ruta como se cuenta (`/users/12` es `/users/:id`), o `None` si está mal escrita.
fn route_named(text: &str) -> Option<String> {
    let text = text.trim();
    let (method, path) = text.split_once(' ').unwrap_or(("*", text));
    let (method, path) = (method.to_ascii_uppercase(), path.trim());
    let known =
        ["*", "GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].contains(&method.as_str());
    let fits = path.starts_with('/')
        && path.len() <= 300
        && !path.contains(['?', '#', ' '])
        && path
            .split('/')
            .all(|p| !p.contains(['{', '}']) || crate::engine::slot(p).is_some());
    (known && fits).then(|| route_of(&method, path))
}

fn read<T: DeserializeOwned>(body: &[u8]) -> Result<T, (StatusCode, &'static str)> {
    serde_json::from_slice(body).map_err(|_| BAD)
}

impl Admin {
    pub fn new(engine: Arc<Engine>) -> Self {
        Self {
            log: Log::open(&engine.config.data_dir),
            engine,
            checking: tokio::sync::Semaphore::new(1),
            changing: tokio::sync::Mutex::default(),
        }
    }

    /// `/<acción>`, con la IP de quien usa el panel en `x-client`; quién es y por dónde entró, en `x-by` y `x-via`.
    pub async fn handle(&self, req: Request<Incoming>) -> Out {
        let action = req.uri().path().trim_start_matches('/').to_string();
        let client = req.headers().get("x-client");
        let client = client.and_then(|v| v.to_str().ok()?.parse().ok());
        let text = |name: &str| {
            let value = req.headers().get(name).map(|v| v.as_bytes());
            String::from_utf8_lossy(value.unwrap_or_default()).into_owned()
        };
        let author = Author {
            by: text("x-by"),
            via: text("x-via"),
            ip: text("x-client"),
        };
        let most = if action == "import" {
            4 << 20
        } else {
            256 << 10
        };
        let body = Limited::new(req.into_body(), most).collect().await;
        let reply = match body {
            Ok(body) => {
                let client = client.unwrap_or(IpAddr::from([127, 0, 0, 1]));
                self.noted(&action, &body.to_bytes(), client, author).await
            }
            Err(_) => Err(BAD),
        };
        let (status, body) = match reply {
            Ok(value) => (StatusCode::OK, value),
            Err((status, message)) => (status, json!({ "error": message })),
        };
        full(status, "application/json; charset=utf-8", body.to_string())
    }

    /// Lo que pide, y si con eso cambió algo, queda en la auditoría.
    async fn noted(&self, action: &str, body: &[u8], client: IpAddr, author: Author) -> Reply {
        // solo desde el servidor: mientras tanto nada se revisa
        if action == "drain" && author.via == "cli" {
            crate::drain::hold(read::<Value>(body)?["on"] == true);
            let (connections, sockets) = crate::drain::left();
            return Ok(json!({ "connections": connections, "sockets": sockets }));
        }
        // con otro programa en el mismo puerto: tampoco desde el cloud
        if action == "handoff" && author.via == "cli" {
            if let Some(why) = crate::handoff::unable() {
                return Ok(json!({ "unable": why }));
            }
            return Ok(match crate::handoff::ask().await {
                Ok(()) => json!({}),
                Err(why) => json!({ "failed": why }),
            });
        }
        // un archivo del servidor, no algo que se mande desde el panel
        if action == "import" && author.via == "cli" {
            let input: crate::import::Import = read(body)?;
            let has = self.known(&input.app)?.identity.is_some();
            let app = input.app.clone();
            let done = crate::import::run(&mut self.engine.store(), input, has, wide_enough);
            return Ok(match done {
                Ok(done) => {
                    let sum = |a: &str, b: &str| {
                        json!(done[a].as_u64().unwrap_or(0) + done[b].as_u64().unwrap_or(0))
                    };
                    let mut after = Picture::default();
                    after
                        .fields
                        .insert("blocks".into(), sum("blocks", "accounts"));
                    let trusts = sum("trusted", "trusted_accounts");
                    after.fields.insert("trusts".into(), trusts);
                    self.log
                        .add(author, "import", &app, Picture::default(), after);
                    done
                }
                Err(why) => json!({ "failed": why }),
            });
        }
        // los secretos no pasan por el cloud: solo se ponen desde el servidor
        if action == "set-secret" && author.via != "cli" {
            return Err(BAD);
        }
        if !EDITS.contains(&action) {
            return self.api(action, body, client).await;
        }
        let _one = self.changing.lock().await;
        let mut input: Value = read(body)?;
        let signed;
        let body = if action == "set-case" && input.is_object() {
            // quién es no lo dice lo que llega
            input["by"] = json!(author.by);
            signed = input.to_string();
            signed.as_bytes()
        } else {
            body
        };
        let before = self.picture(action, &input);
        let said = self.api(action, body, client).await?;
        // uno nuevo: ya tiene id
        if said["id"].is_string() {
            input["id"] = said["id"].clone();
        }
        let mut after = self.picture(action, &input);
        // por qué se dejó entrar: solo queda en la auditoría, y solo si de verdad estaba bloqueado
        let reason = note(input["reason"].as_str().unwrap_or_default());
        if matches!(action, "unblock" | "unblock-account")
            && before.fields.get("blocked") == Some(&json!(true))
            && !reason.is_empty()
        {
            after.fields.insert("reason".into(), json!(reason));
        }
        let app = if action == "set-app" { "id" } else { "app" };
        let app = input[app].as_str().unwrap_or_default();
        self.log.add(author, action, app, before, after);
        Ok(said)
    }

    /// Cómo está ahora lo que `action` cambia.
    fn picture(&self, action: &str, input: &Value) -> Picture {
        let text = |name: &str| input[name].as_str().unwrap_or_default();
        let app = text(if action == "set-app" { "id" } else { "app" });
        let id = text("id").trim();
        // antes del candado: `settings` también lo pide
        let project = self.known(app).ok().map(|a| self.engine.settings(a));
        let store = self.engine.store();
        let none = AppSettings::default();
        let own = store.state.apps.get(app).unwrap_or(&none);
        let ends = |until: Option<u64>| until.map_or(json!("forever"), |u| json!(u));
        let mode = |id: &str| own.rules.get(id).copied().or(rules::default_mode(id));
        let mut all = false;
        let mut target = id.to_string();
        let fields = match action {
            "block" | "unblock" | "trust" | "distrust" => {
                let net = ip::parse_net(text("ip"));
                target = net.map(|n| ip::show(&n)).unwrap_or_default();
                let blocks = store.state.blocks.iter().rev();
                let block = blocks
                    .filter(|b| Some(b.net) == net && b.until.is_none_or(|u| u > now()))
                    .find(|b| b.scope.as_deref().is_none_or(|s| s == app));
                let trusted = store.state.trusted.iter().rev();
                let trust = trusted
                    .filter(|t| Some(t.net) == net)
                    .find(|t| t.serves(app));
                all = block.is_some_and(|b| b.scope.is_none())
                    || trust.is_some_and(|t| t.scope.is_none());
                let mut fields = json!({ "blocked": block.is_some(), "trusted": trust.is_some() });
                if let Some(b) = block {
                    fields["until"] = ends(b.until);
                    fields["rule"] = json!(b.rule);
                }
                if let Some(t) = trust {
                    fields["until"] = ends(t.until);
                }
                if let Some(note) = trust.map(|t| &t.note).or(block.map(|b| &b.detail)) {
                    fields["note"] = json!(note);
                }
                fields
            }
            "block-account" | "unblock-account" | "trust-account" | "distrust-account" => {
                let same = |of: &str, by: By, has: &str| {
                    of == app && has == id && input["by"] == json!(by)
                };
                let mut blocks = store.state.accounts.iter();
                let block = blocks.find(|b| same(&b.app, b.by, &b.id));
                let mut trusted = store.state.trusted_accounts.iter();
                let trust = trusted.find(|t| same(&t.app, t.by, &t.id));
                let name = block.map(|b| &b.name).or(trust.map(|t| &t.name));
                if let Some(name) = name.cloned().flatten() {
                    target = format!("{name} ({id})");
                }
                let mut fields = json!({ "blocked": block.is_some(), "trusted": trust.is_some() });
                if let Some(b) = block {
                    fields["until"] = ends(b.until);
                    fields["ips"] = json!(b.ips);
                }
                if let Some(note) = block.map(|b| &b.note).or(trust.map(|t| &t.note)) {
                    fields["note"] = json!(note);
                }
                fields
            }
            "set-group" | "remove-group" => {
                let mut groups = store.state.groups.iter();
                match groups.find(|g| g.id == id && g.serves(app)) {
                    Some(g) => {
                        target.clone_from(&g.name);
                        all = g.scope.is_none();
                        let member = |m: &Member| match m.note.as_str() {
                            "" => ip::show(&m.net),
                            note => format!("{} ({note})", ip::show(&m.net)),
                        };
                        let members: Vec<_> = g.members.iter().map(member).collect();
                        json!({ "name": g.name, "full": g.full, "all": all, "members": members })
                    }
                    None => {
                        target.clear();
                        json!({})
                    }
                }
            }
            "set-app" => {
                target.clear();
                let project = json!(project);
                json!({ "mode": project[0], "body": project[1], "flood_per_minute": project[2], "flood_by": own.flood_by, "on_failure": own.on_failure, "block_reach": own.block_reach, "countries": own.countries, "countries_only": own.countries_only })
            }
            "set-country" => {
                target = text("cc").into();
                json!({ "countries": own.countries, "countries_only": own.countries_only, "mode": mode(rules::COUNTRY) })
            }
            "set-network" => json!({ "out": own.networks.iter().any(|n| n == id) }),
            "set-custom" | "remove-custom" => match own.custom.iter().find(|c| c.id == id) {
                Some(c) => {
                    target.clone_from(&c.name);
                    json!({ "name": c.name, "mode": c.mode, "code": c.code, "for_trusted": c.trusted })
                }
                None => {
                    target.clear();
                    json!({})
                }
            },
            "set-code" => match &own.code {
                Some(c) => json!({ "on": c.on, "code": c.text }),
                None => json!({}),
            },
            "set-secret" => {
                target = text("name").into();
                let has = self.engine.secrets.names(app).contains(&target);
                json!({ "set": has, "at": has.then(now) })
            }
            "forget" => {
                target = format!("{} {}", text("owner"), text("name")).trim().into();
                let shelf = self.engine.kept.of(app, text("owner"));
                json!({ "items": shelf })
            }
            "set-finding" => {
                let place = text("place");
                target = format!("{id} {place}").trim().into();
                let mark = self.engine.findings.marked(app, id, place);
                json!({ "state": mark.map_or(json!("open"), |m| json!(m)) })
            }
            "set-rule" => json!({ "mode": mode(id) }),
            "set-amount" => {
                let normal = rules::amount_of(id).map(|a| a.normal);
                json!({ "amount": own.amounts.get(id).copied().or(normal) })
            }
            "set-case" => {
                let id = input["id"].as_u64().unwrap_or_default();
                let mut events = store.events.iter();
                let event = events.find(|e| e.id == id && e.app == app);
                target = event.map_or(String::new(), |e| {
                    format!("{} {} {}", e.ip, e.method, e.path).trim().into()
                });
                let case = store.state.cases.get(&id).filter(|_| event.is_some());
                let case = case.cloned().unwrap_or_default();
                let mut fields = json!({ "closed": case.closed, "note": case.note });
                if input["same"] == true
                    && let Some(event) = event
                {
                    let ids = same_ip(&store, event);
                    let cases = &store.state.cases;
                    let closed = |id: &&u64| cases.get(*id).is_some_and(|c| c.closed);
                    fields["cases"] = json!(ids.iter().filter(closed).count());
                }
                fields
            }
            "set-crowd" => json!({ "name": own.crowds.get(id) }),
            "move-crowd" => {
                let ids: Vec<_> = input["ids"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect();
                target = match ids[..] {
                    [one] => one.into(),
                    _ => format!("{} cuentas o IP", ids.len()),
                };
                let to = ids.first().and_then(|id| own.moved.get(*id));
                json!({ "crowd": to.map(|to| own.crowds.get(to).unwrap_or(to)) })
            }
            "set-normal" => json!({ "normal": own.normal.contains(id) }),
            "set-traps" => json!({ "traps": own.traps }),
            "set-turns" => {
                target = rules::RACE.into();
                json!({ "turn_by": own.turns.by, "shared": own.turns.shared, "linger": own.turns.linger })
            }
            "set-bans" => {
                target.clear();
                json!(own.bans)
            }
            "set-honeypot" => json!({ "routes": own.honeypot }),
            "set-lured" => json!({ "lured": own.lured.get(id) }),
            "set-decoy" => json!({ "on": !own.decoys_off.iter().any(|d| d == id) }),
            "clear-honeypot" => json!({ "visits": self.engine.honeypot.count(app) }),
            "set-route" => {
                target = route_named(text("route")).unwrap_or_default();
                let set = own.routes.get(&target).cloned().unwrap_or_default();
                let mut fields = json!(set);
                // por su nombre: el id no le dice nada a nadie
                let named = |id: &String| {
                    let mut groups = store.state.groups.iter();
                    groups
                        .find(|g| g.id == *id)
                        .map_or(id.clone(), |g| g.name.clone())
                };
                fields["groups"] = set.groups.iter().map(named).collect();
                fields
            }
            "set-alerts" => {
                all = true;
                json!(store.state.alerts)
            }
            _ => json!({}),
        };
        let Value::Object(fields) = fields else {
            unreachable!("siempre se arma con llaves")
        };
        Picture {
            target,
            all,
            fields,
        }
    }

    async fn api(&self, action: &str, body: &[u8], client: IpAddr) -> Reply {
        match action {
            "apps" => Ok(self.apps()),
            "overview" => Ok(self.overview(read(body)?)),
            "traffic" => Ok(self.traffic(read(body)?)),
            "stream" => {
                let input: After = read(body)?;
                let live = json!(self.engine.stats().live(
                    &input.app,
                    input.after,
                    if input.all { EXPORT } else { 1000 },
                    &input.find
                ));
                Ok(json!({ "requests": self.with_origin(live) }))
            }
            "map" => Ok(self.map(&read::<One>(body)?.app)),
            "events" => {
                let input = read(body)?;
                // con muchas IP distintas, buscarlas todas toma su tiempo
                Ok(tokio::task::block_in_place(|| self.events(input)))
            }
            "activity" => self.activity(read(body)?),
            "audit" => Ok(self.log.find(&read(body)?)),
            "blocks" => Ok(self.blocks(&read::<One>(body)?.app)),
            "block" => self.block(read(body)?, client),
            "accounts" => self.accounts(read(body)?),
            "account" => {
                let input = read(body)?;
                tokio::task::block_in_place(|| self.account(input))
            }
            "block-account" => self.block_account(read(body)?),
            "unblock-account" => {
                let input: OneAccount = read(body)?;
                let mut store = self.engine.store();
                store.unblock_account(&input.app, input.by, &input.id);
                Ok(json!({}))
            }
            "trust-account" => self.trust_account(read(body)?),
            "distrust-account" => {
                let input: OneAccount = read(body)?;
                let mut store = self.engine.store();
                store.distrust_account(&input.app, input.by, &input.id);
                Ok(json!({}))
            }
            "alerts" => Ok(self.alerts()),
            "set-alerts" => self.set_alerts(read(body)?),
            "unblock" => {
                let (input, net) = self.net(body)?;
                self.engine.store().unblock(&net, &input.app);
                Ok(json!({}))
            }
            "trusted" => Ok(self.trusted(&read::<One>(body)?.app, client)),
            "trust" => {
                let (input, net) = self.net(body)?;
                let scope = (!input.all).then_some(input.app);
                let until = input.minutes.map(|m| now() + m.min(365 * 24 * 60) * MINUTE);
                let mut store = self.engine.store();
                store.trust(net, scope, note(&input.note), until);
                Ok(json!({}))
            }
            "distrust" => {
                let (input, net) = self.net(body)?;
                self.engine.store().distrust(&net, &input.app);
                Ok(json!({}))
            }
            "set-group" => self.set_group(read(body)?),
            "remove-group" => {
                let input: Remove = read(body)?;
                let mut store = self.engine.store();
                let mut groups = store.state.groups.iter();
                if !groups.any(|g| g.id == input.id && g.serves(&input.app)) {
                    return Err(BAD);
                }
                store.remove_group(&input.id);
                Ok(json!({}))
            }
            "set-app" => {
                let input: SetApp = read(body)?;
                self.known(&input.id)?;
                if input.flood_per_minute.is_some_and(|n| !LIMITS.contains(&n)) {
                    return Err(BAD);
                }
                let mut store = self.engine.store();
                let own = store.state.apps.entry(input.id).or_default();
                own.mode = input.mode.or(own.mode);
                own.body = input.body.or(own.body);
                own.flood_per_minute = input.flood_per_minute.or(own.flood_per_minute);
                own.flood_by = input.flood_by.or(own.flood_by);
                own.on_failure = input.on_failure.or(own.on_failure);
                own.block_reach = input.block_reach.or(own.block_reach);
                if let Some(only) = input.countries_only {
                    own.countries_only = only;
                }
                if let Some(mut list) = input.countries {
                    list.retain(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()));
                    list.sort();
                    list.dedup();
                    own.countries = list;
                }
                store.touch();
                Ok(json!({}))
            }
            "country" => {
                let input = read(body)?;
                tokio::task::block_in_place(|| self.country(input))
            }
            "country-ips" => {
                let input = read(body)?;
                tokio::task::block_in_place(|| self.country_ips(input))
            }
            "set-country" => self.set_country(read(body)?),
            "reputation" => self.reputation(read(body)?).await,
            "networks" => self.networks(read(body)?),
            "set-network" => {
                let input: SetNetwork = read(body)?;
                self.known(&input.app)?;
                let asn = input.id.strip_prefix("AS").map(str::parse::<u32>);
                let isp = input.id.strip_prefix("isp:").map(str::len);
                let fits = matches!(asn, Some(Ok(1..)))
                    || isp.is_some_and(|n| (1..=200).contains(&n))
                    || VPNS.iter().any(|v| v.0 == input.id);
                if !fits {
                    return Err(BAD);
                }
                let mut store = self.engine.store();
                let own = store.state.apps.entry(input.app).or_default();
                own.networks.retain(|n| *n != input.id);
                if input.out {
                    own.networks.push(input.id);
                }
                store.touch();
                Ok(json!({}))
            }
            "code" => self.code(&read::<One>(body)?.app),
            "set-code" => self.set_code(read(body)?),
            "set-secret" => {
                let input: SetSecret = read(body)?;
                self.known(&input.app)?;
                let value = input.value.as_deref();
                match self.engine.secrets.set(&input.app, &input.name, value) {
                    Ok(()) => Ok(json!({})),
                    // lo lee quien lo escribió, en su terminal
                    Err(why) => Ok(json!({ "why": why })),
                }
            }
            "memory" => {
                let input: Remembered = read(body)?;
                let private = self.known(&input.app)?.private;
                let found = self
                    .engine
                    .kept
                    .find(&input.app, &input.q, SHELVES, private);
                Ok(found)
            }
            "forget" => {
                let input: Forget = read(body)?;
                self.known(&input.app)?;
                let (owner, name) = (&input.owner, input.name.as_deref());
                let gone = self.engine.kept.remove(&input.app, owner, name);
                Ok(json!({ "gone": gone }))
            }
            "set-custom" => self.set_custom(read(body)?),
            "remove-custom" => {
                let input: Remove = read(body)?;
                self.known(&input.app)?;
                let mut store = self.engine.store();
                let own = store.state.apps.entry(input.app.clone()).or_default();
                own.custom.retain(|c| c.id != input.id);
                own.lured.remove(&format!("custom:{}", input.id));
                self.engine.scripts.set(&input.app, &own.custom);
                self.engine.scripts.forgive(&input.id);
                store.touch();
                Ok(json!({}))
            }
            "try-custom" => self.try_custom(read(body)?).await,
            "rules" => Ok(self.rules(&read::<One>(body)?.app)),
            "set-rule" => {
                let input: SetRule = read(body)?;
                self.known(&input.app)?;
                let normal = rules::default_mode(&input.id).ok_or(BAD)?;
                // se sabe con la respuesta: ya no hay qué rechazar
                let late =
                    input.id == rules::SCAN || rules::ANSWERS.iter().any(|a| a.0 == input.id);
                if late && input.mode == Mode::Deny {
                    return Err(BAD);
                }
                if input.mode == Mode::Block && input.id == rules::BEHAVIOR {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "Esta regla puede rechazar, pero no bloquear la IP",
                    ));
                }
                if input.mode.stops() && input.id == rules::FIELDS {
                    return Err((StatusCode::BAD_REQUEST, "Esta regla solo registra"));
                }
                if input.id == rules::HONEYPOT {
                    self.known(&input.app)?;
                    if ![Mode::Block, Mode::Off].contains(&input.mode) {
                        return Err(BAD);
                    }
                }
                let mut store = self.engine.store();
                let own = store.state.apps.entry(input.app).or_default();
                if input.mode == normal {
                    own.rules.remove(&input.id);
                } else {
                    own.rules.insert(input.id, input.mode);
                }
                store.touch();
                Ok(json!({}))
            }
            "set-amount" => {
                let input: SetAmount = read(body)?;
                self.known(&input.app)?;
                let amount = rules::amount_of(&input.id).ok_or(BAD)?;
                let n = input.amount.unwrap_or(amount.normal);
                if !(amount.min..=amount.max).contains(&n) {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "Ese número no se puede en esta regla",
                    ));
                }
                let mut store = self.engine.store();
                let own = store.state.apps.entry(input.app).or_default();
                if n == amount.normal {
                    own.amounts.remove(&input.id);
                } else {
                    own.amounts.insert(input.id, n);
                }
                store.touch();
                Ok(json!({}))
            }
            "set-case" => self.set_case(read(body)?),
            "crowds" => self.crowds(read(body)?),
            "set-crowd" => self.set_crowd(read(body)?),
            "move-crowd" => self.move_crowd(read(body)?),
            "behavior" => self.behavior(&read::<One>(body)?.app),
            "set-normal" => {
                let input: SetNormal = read(body)?;
                self.known(&input.app)?;
                if !is_subject(&input.id) {
                    return Err(BAD);
                }
                let mut store = self.engine.store();
                let own = store.state.apps.entry(input.app).or_default();
                if !input.on {
                    own.normal.remove(&input.id);
                } else if own.normal.len() >= 500 {
                    return Err((
                        StatusCode::CONFLICT,
                        "Ya hay demasiados marcados como normales",
                    ));
                } else {
                    own.normal.insert(input.id);
                }
                store.touch();
                Ok(json!({}))
            }
            "set-traps" => self.set_traps(read(body)?),
            "set-turns" => {
                let SetTurns { app, turns } = read(body)?;
                self.known(&app)?;
                if turns.linger >= Turns::MOST {
                    return Err(BAD);
                }
                let mut store = self.engine.store();
                store.state.apps.entry(app).or_default().turns = turns;
                store.touch();
                Ok(json!({}))
            }
            "set-bans" => {
                let input: SetBans = read(body)?;
                self.known(&input.app)?;
                let mut store = self.engine.store();
                let mut bans = store.state.apps.get(&input.app).map(|o| o.bans);
                let bans = bans.get_or_insert_default();
                for (own, new) in [
                    (&mut bans.low, input.low),
                    (&mut bans.medium, input.medium),
                    (&mut bans.high, input.high),
                    (&mut bans.critical, input.critical),
                ] {
                    let Some(new) = new else { continue };
                    if new != Bans::FOREVER && !Bans::RANGE.contains(&new) {
                        return Err(BAD);
                    }
                    *own = new;
                }
                store.state.apps.entry(input.app).or_default().bans = *bans;
                store.touch();
                Ok(json!({}))
            }
            "honeypot" => self.honeypot(read(body)?),
            "honeypot-visit" => {
                let input: OneVisit = read(body)?;
                let one = || self.engine.honeypot.one(&input.app, &input.id);
                let found = tokio::task::block_in_place(one);
                Ok(self.with_place(
                    found.ok_or((StatusCode::NOT_FOUND, "Esa visita ya no está guardada"))?,
                ))
            }
            "set-honeypot" => {
                let input: SetHoneypot = read(body)?;
                let routes = self.fake_routes(&input.app, &input.routes)?;
                let mut store = self.engine.store();
                store.state.apps.entry(input.app).or_default().honeypot = routes;
                store.touch();
                Ok(json!({}))
            }
            "set-lured" => {
                let SetLured { app, id, to } = read(body)?;
                self.known(&app)?;
                let mut store = self.engine.store();
                let own = store.state.apps.entry(app).or_default();
                let mine = id.strip_prefix("custom:");
                let most = match mine {
                    Some(of) => own.custom.iter().any(|c| c.id == of).then_some(Lured::All),
                    None => {
                        let known = rules::REASONS.iter().find(|(o, _)| *o == id);
                        known.map(|(_, most)| *most)
                    }
                };
                if most.is_none_or(|most| to.is_some_and(|to| to > most)) {
                    return Err(BAD);
                }
                match to {
                    Some(to) => own.lured.insert(id, to),
                    None => own.lured.remove(&id),
                };
                store.touch();
                Ok(json!({}))
            }
            "set-decoy" => {
                let input: SetDecoy = read(body)?;
                self.known(&input.app)?;
                if !decoy::TYPES.contains(&input.id.as_str()) {
                    return Err(BAD);
                }
                let mut store = self.engine.store();
                let own = store.state.apps.entry(input.app).or_default();
                own.decoys_off.retain(|d| *d != input.id);
                if !input.on {
                    own.decoys_off.push(input.id);
                }
                store.touch();
                Ok(json!({}))
            }
            "clear-honeypot" => {
                let app = read::<One>(body)?.app;
                self.known(&app)?;
                let clear = || self.engine.honeypot.clear(&app);
                Ok(json!({ "gone": tokio::task::block_in_place(clear) }))
            }
            "routes" => Ok(self.routes(&read::<One>(body)?.app)),
            "findings" => {
                let input: InApp = read(body)?;
                self.known(&input.app)?;
                Ok(self.findings(&input.app))
            }
            "set-finding" => self.set_finding(read(body)?),
            "route-people" => self.route_people(read(body)?),
            "set-route" => self.set_route(read(body)?),
            _ => Err((StatusCode::NOT_FOUND, "No existe")),
        }
    }

    fn known(&self, app: &str) -> Result<&crate::config::App, (StatusCode, &'static str)> {
        let mut apps = self.engine.config.apps.iter();
        apps.find(|a| a.id == app).ok_or(BAD)
    }

    fn net(&self, body: &[u8]) -> Result<(Net, ipnet::IpNet), (StatusCode, &'static str)> {
        let input: Net = read(body)?;
        self.known(&input.app)?;
        let net = ip::parse_net(&input.ip)
            .ok_or((StatusCode::BAD_REQUEST, "Escribe una IP o un rango"))?;
        if !wide_enough(&net) {
            return Err((StatusCode::BAD_REQUEST, "Ese rango es demasiado grande"));
        }
        Ok((input, net))
    }

    fn overview(&self, p: Period) -> Value {
        let hours = p.hours.clamp(1, 30 * 24);
        // barras: por hora hasta 2 días, luego cada 6 horas o por día
        let step = if hours <= 48 {
            1
        } else if hours <= 24 * 7 {
            6
        } else {
            24
        };
        let count = hours / step;
        let end = now() / HOUR + 1;
        let from = end - count * step;
        let mut attackers = HashMap::<String, u64>::new();
        for s in self
            .engine
            .stats()
            .detail(&p.app, from * HOUR)
            .spots
            .into_values()
        {
            if s.bad > 0 {
                *attackers.entry(s.cc).or_default() += s.bad;
            }
        }
        let store = self.engine.store();
        let mine = |app: &str| p.app == app;
        let mut series = vec![Traffic::default(); count as usize];
        let mut total = Traffic::default();
        let mut before = Traffic::default();
        for apps in store
            .state
            .traffic
            .range(from - (end - from)..from)
            .map(|(_, a)| a)
        {
            for t in apps.iter().filter(|(a, _)| mine(a)).map(|(_, t)| t) {
                before.requests += t.requests;
                before.stopped += t.stopped;
                before.attacks += t.attacks;
            }
        }
        for (hour, apps) in store.state.traffic.range(from..end) {
            for t in apps.iter().filter(|(a, _)| mine(a)).map(|(_, t)| t) {
                for sum in [&mut series[((hour - from) / step) as usize], &mut total] {
                    sum.requests += t.requests;
                    sum.stopped += t.stopped;
                    sum.attacks += t.attacks;
                }
            }
        }
        let mut kinds = HashMap::<&str, u64>::new();
        let mut ips = HashMap::<&str, (u64, u64)>::new();
        let mut paths = HashMap::<&str, u64>::new();
        for e in store
            .events
            .iter()
            .rev()
            .take_while(|e| e.at >= from * HOUR)
            .filter(|e| mine(&e.app))
        {
            *kinds.entry(&e.kind).or_default() += 1;
            if !e.ip.is_empty() {
                ips.entry(&e.ip).or_insert((0, e.at)).0 += 1;
            }
            *paths.entry(&e.path).or_default() += 1;
        }
        let mut ips: Vec<_> = ips
            .into_iter()
            .map(|(ip, (n, last))| json!({ "ip": ip, "count": n, "last": last }))
            .collect();
        ips.sort_by_key(|v| std::cmp::Reverse(v["count"].as_u64()));
        ips.truncate(8);
        let recent: Vec<_> = store
            .events
            .iter()
            .rev()
            .filter(|e| mine(&e.app))
            .take(6)
            .collect();
        let top = |map: HashMap<&str, u64>, max| {
            let mut list: Vec<_> = map.into_iter().collect();
            list.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
            list.into_iter()
                .take(max)
                .map(|(k, n)| json!({ "name": k, "count": n }))
                .collect::<Vec<_>>()
        };
        json!({
            "from": from * HOUR,
            "step": step * HOUR,
            // esta versión busca los ataques de un tramo
            "spans": true,
            "series": series,
            "total": total,
            "before": before,
            "countries": top(attackers.iter().map(|(k, n)| (k.as_str(), *n)).collect(), 8),
            "recent": self.with_origin(json!(recent)),
            "blocks": store.state.blocks.iter().filter(|b| mine(&b.app)).count(),
            "kinds": top(kinds, 10),
            "ips": ips,
            "paths": top(paths, 8),
        })
    }

    /// De un rango solo se sabe si está en las listas: su gente puede estar en cualquier parte.
    fn origin(&self, ip: &str) -> Origin {
        let net = ip::parse_net(ip);
        let one = net.filter(ip::is_single).map(|n| n.addr());
        let isp = one.and_then(|ip| self.engine.geo.network(ip));
        Origin {
            nets: net.map_or(vec![], |n| self.engine.lists.find(n.addr())),
            place: one.and_then(|ip| self.engine.geo.find(ip)),
            asn: isp.as_ref().map(|i| i.0),
            isp: isp.map(|i| i.1),
            vpn: net
                .and_then(|n| self.engine.lists.vpn(n.addr()))
                .map(|v| v.1),
        }
    }

    /// A cada uno, de dónde es su IP: listas (Tor o VPN), lugar y proveedor de internet.
    fn with_origin(&self, mut list: Value) -> Value {
        for item in list.as_array_mut().into_iter().flatten() {
            let origin = self.origin(item["ip"].as_str().unwrap_or(""));
            item["nets"] = json!(origin.nets);
            item["place"] = json!(origin.place);
            item["isp"] = json!(origin.isp);
            item["asn"] = json!(origin.asn);
            item["vpn"] = json!(origin.vpn);
        }
        list
    }

    /// Quién llega de un país, y si puede entrar.
    fn country(&self, input: Country) -> Reply {
        self.known(&input.app)?;
        let own = self.engine.store().state.apps.get(&input.app).cloned();
        let own = own.unwrap_or_default();
        let mode = own.rules.get(rules::COUNTRY).copied();
        let mode = mode.or(rules::default_mode(rules::COUNTRY));
        let out = mode.is_some_and(Mode::stops)
            && !own.countries.is_empty()
            && own.countries.contains(&input.cc) != own.countries_only;
        let here = |ip: &str| {
            let ip = ip::parse_net(ip)?.addr();
            let place = self.engine.geo.find(ip)?;
            (place.cc == input.cc).then_some(ip)
        };
        let detail = self.engine.stats().detail(&input.app, now() - DAY);
        let total: u64 = detail.spots.values().map(|s| s.n).sum();
        let (mut requests, mut stopped) = (0, 0);
        let mut cities = HashMap::<String, u64>::new();
        for s in detail.spots.into_values().filter(|s| s.cc == input.cc) {
            requests += s.n;
            stopped += s.bad;
            *cities.entry(s.city).or_default() += s.n;
        }
        let mut ips = 0;
        let mut isps = HashMap::<String, u64>::new();
        for (ip, n) in &detail.ips {
            let Some(ip) = here(ip) else { continue };
            ips += 1;
            if let Some((_, name)) = self.engine.geo.network(ip) {
                *isps.entry(name).or_default() += n;
            }
        }
        // las IP se buscan sin el candado: el tráfico no espera por el panel
        let events: Vec<_> = {
            let store = self.engine.store();
            let mine = store.events.iter().filter(|e| e.app == input.app);
            mine.map(|e| (e.ip.clone(), e.kind.clone(), e.at)).collect()
        };
        let mut known = HashMap::<String, bool>::new();
        let mut attacks = HashMap::<String, u64>::new();
        let mut last = None;
        for (ip, kind, at) in events {
            if *known.entry(ip).or_insert_with_key(|ip| here(ip).is_some()) {
                *attacks.entry(kind).or_default() += 1;
                last = last.max(Some(at));
            }
        }
        let from = self.account_ips(&input.app, &input.cc);
        let users: HashSet<_> = {
            let stats = self.engine.stats();
            let mine = stats.accounts.of(&input.app);
            mine.filter(|p| p.ips.keys().any(|ip| from.contains(ip)))
                .filter_map(|p| p.who.user_id.clone())
                .collect()
        };
        Ok(json!({
            "requests": requests, "total": total, "stopped": stopped, "ips": ips, "last": last, "users": users.len(),
            "cities": top(cities, 5), "isps": top(isps, 8), "networks": own.networks, "network_mode": own.rules.get(rules::NETWORK).copied().or(rules::default_mode(rules::NETWORK)), "attacks": top(attacks, 6),
            "out": out, "mode": mode, "chosen": own.countries.len(),
        }))
    }

    /// Las IP de un país en 24 h, de la que más pide a la que menos.
    fn country_ips(&self, input: CountryIps) -> Reply {
        self.known(&input.app)?;
        let q = input.q.trim().to_lowercase();
        let detail = self.engine.stats().detail(&input.app, now() - DAY);
        let mut found: Vec<_> = detail
            .ips
            .into_iter()
            .map(|(ip, n)| (self.origin(&ip), ip, n))
            .filter(|(o, ip, _)| {
                let Some(place) = o.place.as_ref().filter(|p| p.cc == input.cc) else {
                    return false;
                };
                let has = |text: &str| text.to_lowercase().contains(&q);
                q.is_empty()
                    || has(ip)
                    || has(&place.city)
                    || o.isp.as_deref().is_some_and(has)
                    || o.vpn.is_some_and(has)
                    || o.nets.iter().any(|n| has(n))
            })
            .collect();
        found.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.1.cmp(&b.1)));
        let total = found.len();
        found.truncate(input.limit.min(1000));
        let at = now();
        let nets: Vec<_> = {
            let store = self.engine.store();
            let mine = store.state.blocks.iter().filter(|b| {
                b.until.is_none_or(|u| u > at) && b.scope.as_deref().is_none_or(|s| s == input.app)
            });
            mine.map(|b| b.net).collect()
        };
        let list: Vec<_> = found
            .into_iter()
            .map(|(o, ip, n)| {
                let net = ip::parse_net(&ip);
                let blocked = net.is_some_and(|n| nets.iter().any(|b| b.contains(&n)));
                let trusted = net.is_some_and(|n| self.engine.is_trusted(&n, &input.app));
                json!({ "ip": ip, "count": n, "nets": o.nets, "place": o.place, "isp": o.isp, "asn": o.asn, "vpn": o.vpn, "blocked": blocked, "trusted": trusted })
            })
            .collect();
        Ok(json!({ "total": total, "ips": list }))
    }

    /// La fama de estas IP. Solo pregunta por ellas si el proyecto tiene la regla prendida.
    async fn reputation(&self, input: Ips) -> Reply {
        self.known(&input.app)?;
        let service = &self.engine.reputation;
        if !self.engine.asks_reputation(&input.app) {
            return Ok(json!({ "on": false, "online": service.online(), "ips": {} }));
        }
        let nets = input.ips.iter().take(200).filter_map(|text| {
            let net = ip::parse_net(text).filter(ip::is_single)?;
            Some((text, net))
        });
        let nets: Vec<_> = nets.collect();
        let wait = std::time::Duration::from_secs(1);
        futures_util::future::join_all(nets.iter().map(|(_, net)| service.learn(*net, wait))).await;
        let found = nets
            .into_iter()
            .filter_map(|(text, net)| Some((text.clone(), json!(*service.of(&net)?))));
        let found: serde_json::Map<_, _> = found.collect();
        Ok(json!({ "on": true, "online": service.online(), "ips": found }))
    }

    /// Deja un país por fuera o adentro, sin cambiar cómo quedan los demás.
    fn set_country(&self, input: SetCountry) -> Reply {
        self.known(&input.app)?;
        let SetCountry { app, cc, out } = input;
        if cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(BAD);
        }
        let mut store = self.engine.store();
        let own = store.state.apps.entry(app).or_default();
        let mode = own.rules.get(rules::COUNTRY).copied();
        let stops = mode.is_some_and(Mode::stops);
        if !stops && !own.countries.is_empty() {
            return Err((
                StatusCode::CONFLICT,
                "Pon la regla Países en Rechazar o Bloquear: tiene una lista guardada",
            ));
        }
        if own.countries.is_empty() {
            own.countries_only = false;
        }
        let listed = out != own.countries_only;
        if own.countries_only && own.countries == [cc.as_str()] && !listed {
            // la lista vacía no deja por fuera a nadie: haría lo contrario
            return Err((StatusCode::CONFLICT, "Es el único país que entra"));
        }
        own.countries.retain(|c| *c != cc);
        if listed {
            own.countries.push(cc);
            own.countries.sort();
            if !stops {
                own.rules.insert(rules::COUNTRY.into(), Mode::Deny);
            }
        }
        store.touch();
        Ok(json!({}))
    }

    /// Los elegidos y los que más llegaron en 24 h, con cuánto: para saber a quién se dejaría por fuera.
    fn networks(&self, input: Networks) -> Reply {
        self.known(&input.app)?;
        let only = match &input.ip {
            Some(ip) => {
                let net = ip::parse_net(ip).ok_or(BAD)?;
                Some(self.engine.networks_of(net.addr()))
            }
            None => None,
        };
        let (out, mode) = {
            let store = self.engine.store();
            let own = store.state.apps.get(&input.app);
            let mode = own.and_then(|o| o.rules.get(rules::NETWORK).copied());
            let out = own.map(|o| o.networks.clone()).unwrap_or_default();
            (out, mode.or(rules::default_mode(rules::NETWORK)))
        };
        let since = now().saturating_sub(24 * HOUR);
        let ips = self.engine.stats().detail(&input.app, since).ips;
        let mut all = HashMap::<String, Coming>::new();
        for (ip, requests) in ips {
            let Some(net) = ip::parse_net(&ip) else {
                continue;
            };
            for (id, name) in self.engine.networks_of(net.addr()) {
                let coming = all.entry(id).or_default();
                coming.name = name;
                coming.requests += requests;
                coming.ips += 1;
            }
        }
        for (id, name) in VPNS {
            all.entry(id.into()).or_default().name = name.into();
        }
        for id in &out {
            let coming = all.entry(id.clone()).or_default();
            if coming.name.is_empty() {
                coming.name = id.strip_prefix("isp:").unwrap_or(id).into();
            }
        }
        for (id, name) in only.iter().flatten() {
            all.entry(id.clone()).or_default().name = name.clone();
        }
        let mut list: Vec<_> = all
            .into_iter()
            .filter(|(id, _)| match &only {
                Some(own) => own.iter().any(|(o, _)| o == id),
                // un ASN suelto solo si lo eligieron: en la lista ya está su proveedor
                None => !id.starts_with("AS") || out.contains(id),
            })
            .map(|(id, c)| (out.contains(&id), id, c))
            .collect();
        list.sort_by(|a, b| {
            (b.0, b.2.requests)
                .cmp(&(a.0, a.2.requests))
                .then_with(|| a.2.name.cmp(&b.2.name))
        });
        let (mut kept, mut isps) = (vec![], 0);
        for (out, id, c) in list {
            isps += usize::from(!out && id.starts_with("isp:"));
            if out || isps <= CHOICES || !id.starts_with("isp:") {
                kept.push(json!({ "id": id, "name": c.name, "requests": c.requests, "ips": c.ips, "out": out }));
            }
        }
        Ok(json!({ "networks": kept, "mode": mode }))
    }

    fn events(&self, s: Search) -> Value {
        let q = s.q.trim().to_lowercase();
        let today = now();
        let since = s.hours.map_or(0, |h| today.saturating_sub(h * HOUR));
        let since = since.max(s.from.unwrap_or(0));
        // las IP se buscan sin el candado: el tráfico no espera por el panel
        let seen: HashSet<String> = {
            let store = self.engine.store();
            let mine = store.events.iter().filter(|e| e.app == s.app);
            let ips: HashSet<&String> = mine.map(|e| &e.ip).filter(|ip| !ip.is_empty()).collect();
            ips.into_iter().cloned().collect()
        };
        let mut origins = HashMap::new();
        for ip in seen {
            let origin = self.origin(&ip);
            origins.insert(ip, origin);
        }
        // de cada opción de un filtro, cuántos quedarían con los demás filtros puestos
        let mut counts: [HashMap<String, u64>; 5] = Default::default();
        let mut more = false;
        let mut trend = None;
        let max = if s.all { EXPORT } else { PAGE };
        let mut found: Vec<Event> = vec![];
        {
            let store = self.engine.store();
            // ni al pasar de página ni al bajar el archivo se vuelve a dibujar
            if s.before.is_none() && !s.all {
                let from = since.max(today.saturating_sub(crate::store::KEEP));
                let to = s.to.unwrap_or(today).min(today);
                trend = Some(crate::trend::Trend::new(
                    from,
                    to,
                    store.known_since(&s.app),
                ));
            }
            let oldest = trend.as_ref().map_or(since, |t| t.start().min(since));
            for e in store.events.iter().rev().filter(|e| e.app == s.app) {
                if e.at < oldest {
                    break;
                }
                if s.to.is_some_and(|to| e.at >= to) {
                    continue;
                }
                let text = q.is_empty()
                    || e.ip.contains(&q)
                    || [&e.path, &e.rule, &e.sample, &e.agent]
                        .iter()
                        .any(|t| t.to_lowercase().contains(&q))
                    || e.who.as_ref().is_some_and(|w| w.has(&q));
                if !text || (!s.rule.is_empty() && e.rule != s.rule) {
                    continue;
                }
                let origin = origins.get(&e.ip);
                let cc = origin.and_then(|o| o.place.as_ref()).map(|p| p.cc.as_str());
                let isp = origin.and_then(|o| o.isp.as_deref());
                let nets = origin.map_or(&[][..], |o| &o.nets);
                let action = match e.action {
                    Action::Blocked => "blocked",
                    Action::Denied => "denied",
                    Action::Monitored => "monitored",
                };
                let fits = [
                    among(&s.kind, &e.kind),
                    match &s.action {
                        Some(a) => among(a, action),
                        None => !s.stopped || e.action != Action::Monitored,
                    },
                    s.cc.is_empty() || cc.is_some_and(|cc| among(&s.cc, cc)),
                    s.isp.is_empty() || isp.is_some_and(|isp| among(&s.isp, isp)),
                    s.net.is_empty() || nets.iter().any(|n| among(&s.net, n)),
                ];
                let missing = fits.iter().filter(|f| !**f).count();
                if let Some(trend) = &mut trend
                    && missing <= usize::from(!fits[0])
                {
                    trend.add(e.at, &e.kind, missing == 0);
                }
                // del período anterior, solo la cuenta
                if e.at < since {
                    continue;
                }
                let values = [Some(e.kind.as_str()), Some(action), cc, isp];
                for (i, map) in counts.iter_mut().enumerate() {
                    if missing > usize::from(!fits[i]) {
                        continue;
                    }
                    let own = values.get(i).copied().flatten();
                    for value in own
                        .into_iter()
                        .chain(if i == 4 { nets } else { &[] }.iter().copied())
                    {
                        match map.get_mut(value) {
                            Some(n) => *n += 1,
                            None => {
                                map.insert(value.into(), 1);
                            }
                        }
                    }
                }
                if missing > 0 || s.before.is_some_and(|b| e.id >= b) {
                    continue;
                }
                if found.len() < max {
                    found.push(e.clone());
                } else {
                    more = true;
                }
            }
        }
        let [kind, action, cc, isp, net] = counts.map(|m| top(m, CHOICES));
        let mut events = self.with_origin(json!(found));
        let store = self.engine.store();
        for (e, found) in events.as_array_mut().into_iter().flatten().zip(&found) {
            if let Some(case) = store.state.cases.get(&found.id) {
                e["case"] = json!(case);
            }
        }
        drop(store);
        // lo que hizo después, si el honeypot lo atendió
        let asked: Vec<_> = found.iter().map(|e| (e.ip.as_str(), e.at)).collect();
        let visits = self.engine.honeypot.find(&s.app, &asked);
        for (e, visit) in events.as_array_mut().into_iter().flatten().zip(visits) {
            if let Some(visit) = visit {
                e["visit"] = json!(visit);
            }
        }
        json!({
            "events": events,
            // esta versión guarda notas y casos
            "cases": true,
            "more": more,
            "trend": trend.map(crate::trend::Trend::told),
            "counts": { "kind": kind, "action": action, "cc": cc, "isp": isp, "net": net },
        })
    }

    /// Qué venía haciendo una IP cuando atacó o quedó bloqueada: lo que se guardó o, si no, lo que aún está en memoria.
    fn activity(&self, input: Past) -> Reply {
        self.known(&input.app)?;
        let net = ip::parse_net(&input.ip).ok_or(BAD)?;
        let of = Audit {
            net,
            at: input.at,
            block: true,
        };
        let kept = |found: Value, kept: bool| {
            let mut found = found;
            found["kept"] = json!(kept);
            Ok(json!({ "activity": found }))
        };
        tokio::task::block_in_place(|| {
            if let Some(found) = self.engine.activity.find(&net, input.at) {
                return kept(found, true);
            }
            let live = self.engine.stats().activity(&[of]).pop();
            // lo que hizo mucho después no dice nada de ese momento
            if let Some(live) = live.filter(|c| c.requests[0].live.at <= input.at + 1000) {
                return kept(json!(live), false);
            }
            match self.engine.activity.before(&net, input.at) {
                Some(found) => kept(found, true),
                None => Ok(json!({ "activity": null })),
            }
        })
    }

    fn traffic(&self, p: Period) -> Value {
        let (minutes, step, count) = match p.hours {
            0..=1 => (true, 1, 60),
            2..=24 => (false, 1, 24),
            25..=168 => (false, 6, 28),
            _ => (false, 24, 30),
        };
        let stats = self.engine.stats();
        let (from, series) = stats.series(&p.app, minutes, step, count);
        let mut total = Perf::default();
        series.iter().for_each(|s| total.add(s));
        let detail = stats.detail(&p.app, from);
        let timed: u64 = total.times.iter().sum();
        let mut routes: Vec<_> = detail.routes.into_iter().collect();
        routes.sort_by(|a, b| b.1.n.cmp(&a.1.n).then(a.0.cmp(&b.0)));
        let routes: Vec<_> = routes
            .into_iter()
            .take(300)
            .map(|(route, r)| json!({ "route": route, "count": r.n, "bad": r.bad, "errors": r.errors, "ms": average(r.ms, r.timed), "max": r.max }))
            .collect();
        let unique = detail.ips.len();
        let mut countries = HashMap::<String, u64>::new();
        for s in detail.spots.into_values() {
            *countries.entry(s.cc).or_default() += s.n;
        }
        json!({
            "from": from,
            "step": step * if minutes { MINUTE } else { HOUR },
            "series": series.iter().map(|s| json!({ "requests": s.requests, "errors": s.status[3], "ms": average(s.ms, s.times.iter().sum()) })).collect::<Vec<_>>(),
            "requests": total.requests,
            "stopped": total.stopped,
            "status": total.status,
            "ms": average(total.ms, timed),
            "p50": total.quantile(0.5),
            "p95": total.quantile(0.95),
            "unique": unique,
            "ips": top(detail.ips, 10),
            "countries": top(countries, 10),
            "clients": top(detail.clients, 10),
            "routes": routes,
            "failures": stats.failures(&p.app, from).into_iter().take(50).collect::<Vec<_>>(),
        })
    }

    /// Desde dónde llega el tráfico de las últimas 24 h.
    fn map(&self, app: &str) -> Value {
        let detail = self.engine.stats().detail(app, now() - DAY);
        let mut spots: Vec<_> = detail.spots.into_values().collect();
        spots.sort_by_key(|s| std::cmp::Reverse(s.n));
        json!({ "server": self.engine.config.location, "spots": spots })
    }

    /// Las rutas que el proyecto ha contestado en 30 días, y las que tienen algo especial aunque nadie las pida.
    fn routes(&self, app: &str) -> Value {
        let detail = self.engine.stats().detail(app, now() - 30 * DAY);
        let own = self.engine.store().state.apps.get(app).cloned();
        let own = own.unwrap_or_default();
        let mut special = own.routes.clone();
        let project = self.known(app).ok();
        let mut list: Vec<_> = detail
            .routes
            .into_iter()
            .map(|(route, r)| {
                let settings = special.remove(&route);
                let mut said = json!({ "route": route, "count": r.n, "errors": r.errors, "ms": average(r.ms, r.timed), "last": r.last, "sends": r.format(), "settings": settings });
                if let Some(project) = project {
                    let counted = self.engine.flood_by(project).id();
                    let known = self.engine.usage.known(app, &route, counted, now());
                    let rules = self.engine.rules_at(project, &own, &route);
                    let g = grade::grade(&route, &rules, known.as_ref(), r.n, r.errors);
                    // con pocas no se sabe nada
                    said["score"] = (r.n >= grade::FEW).then_some(g.score).into();
                    said["best"] = g.best.into();
                    said["sensitive"] = g.sensitive.into();
                    said["fixes"] = g.fixes.into();
                    said["lacks"] = g.lacks.into();
                    said["good"] = json!(g.good);
                    said["usual"] = self.engine.usage.usual(app, &route, now()).into();
                    said["learned"] = known.map_or(0, |k| k.n).into();
                }
                (r.n, said)
            })
            .collect();
        list.sort_by_key(|(n, _)| std::cmp::Reverse(*n));
        let never = special.into_iter().map(|(route, settings)| json!({ "route": route, "count": 0, "errors": 0, "ms": null, "last": null, "settings": settings }));
        // lo que sabe esta versión: `Access::Open`, y rutas con `{token:24+}`
        json!({ "open": true, "slots": true, "grades": true, "routes": never.chain(list.into_iter().map(|(_, v)| v)).collect::<Vec<_>>() })
    }

    /// Lo que le falta a la app, no al WAF.
    fn findings(&self, app: &str) -> Value {
        let mut said = self.engine.findings.report(app, now());
        said["proxied"] = (self.known(app).is_ok_and(|a| a.upstream.is_some())).into();
        said
    }

    fn set_finding(&self, input: SetFinding) -> Reply {
        self.known(&input.app)?;
        let mark = match input.state.as_str() {
            "open" => None,
            "solved" => Some(Mark::Solved),
            "fine" => Some(Mark::Fine),
            _ => return Err(BAD),
        };
        let done = (self.engine.findings).mark(&input.app, &input.id, &input.place, mark, now());
        if done {
            Ok(json!({}))
        } else {
            Err((StatusCode::NOT_FOUND, "No existe"))
        }
    }

    /// Las últimas IP y cuentas que usaron una ruta. Cuántas lleva cada una se sabe de lo que está en memoria (`since`).
    fn route_people(&self, input: OneRoute) -> Reply {
        self.known(&input.app)?;
        let (since, recent) = self.engine.stats().used_by(&input.app, &input.route);
        let (ips, accounts) = self.engine.usage.people(&input.app, &input.route);
        let [ips, accounts] = [(ips, 0), (accounts, 1)].map(|(old, i)| {
            let mut all = recent[i].clone();
            for p in old {
                if !all.iter().any(|(q, _)| q.by == p.by && q.id == p.id) {
                    all.push((p, 0));
                }
            }
            all.sort_by_key(|(p, _)| std::cmp::Reverse(p.last));
            all.truncate(usage::PEOPLE);
            let all = all.into_iter().map(|(p, n)| {
                let mut said = json!(p);
                said["count"] = n.into();
                said
            });
            all.collect::<Vec<_>>()
        });
        Ok(json!({ "since": since, "ips": ips, "accounts": accounts }))
    }

    /// Las rutas que la app sí respondió bien en 30 días. De un sitio estático no se sabe: el WAF no ve la respuesta.
    fn used(&self, app: &str) -> Vec<String> {
        if self.known(app).is_ok_and(|a| a.upstream.is_none()) {
            return vec![];
        }
        self.asked(app)
    }

    /// Lo mismo, pero en un estático trae todo lo que se ha pedido sin que se rechace.
    fn asked(&self, app: &str) -> Vec<String> {
        let detail = self.engine.stats().detail(app, now() - 30 * DAY);
        let routes = detail.routes.into_iter();
        let good = routes.filter(|(_, r)| r.n > r.bad + r.errors);
        good.map(|(route, _)| route).collect()
    }

    /// Cierra un ataque, lo abre otra vez o le deja una nota. Lo que no llega queda igual.
    fn set_case(&self, input: SetCase) -> Reply {
        self.known(&input.app)?;
        let mut store = self.engine.store();
        let event = store.events.iter().find(|e| e.id == input.id);
        let event = event
            .filter(|e| e.app == input.app)
            .ok_or((StatusCode::NOT_FOUND, "Ese ataque ya no está"))?;
        let ids = if input.same {
            same_ip(&store, event)
        } else {
            vec![input.id]
        };
        let mut changed = 0;
        for id in ids {
            let old = store.state.cases.get(&id).cloned().unwrap_or_default();
            let mut case = old.clone();
            case.closed = input.closed.unwrap_or(case.closed);
            // la nota es de uno solo
            if let Some(text) = input.note.as_deref().filter(|_| id == input.id) {
                case.note = text
                    .trim()
                    .chars()
                    .filter(|c| !c.is_control() || *c == '\n')
                    .take(1000)
                    .collect();
            }
            if case == old {
                continue;
            }
            changed += 1;
            if !case.closed && case.note.is_empty() {
                store.state.cases.remove(&id);
            } else {
                case.by.clone_from(&input.by);
                case.at = now();
                store.state.cases.insert(id, case);
            }
        }
        store.touch();
        Ok(json!({ "changed": changed }))
    }

    fn honeypot(&self, input: SearchVisits) -> Reply {
        let on = self.engine.lures(self.known(&input.app)?);
        let mut said = (self.engine.honeypot).list(
            &input.app,
            &input.q,
            &input.goal,
            input.quiet,
            if input.all { EXPORT } else { VISITS },
            input.hours.or((!input.fit).then_some(720)),
        );
        said["visits"] = self.with_origin(said["visits"].take());
        said["on"] = json!(on);
        let own = self.engine.store().state.apps.get(&input.app).cloned();
        let own = own.unwrap_or_default();
        let fell = said["decoys"].take();
        let kinds = decoy::TYPES.iter().map(|id| json!({ "id": id, "on": !own.decoys_off.iter().any(|d| d == id), "count": fell[id].as_u64().unwrap_or(0) }));
        said["decoys"] = kinds.collect();
        let goes = |id: &str, normal: Lured| own.lured.get(id).copied().unwrap_or(normal);
        let who = rules::REASONS
            .iter()
            .map(|(id, most)| json!({ "id": id, "to": goes(id, rules::lured(id)), "most": most }));
        let customs = own.custom.iter().map(|c| {
            let id = format!("custom:{}", c.id);
            json!({ "to": goes(&id, Lured::Blocked), "id": id, "name": c.name, "mode": c.mode, "most": Lured::All })
        });
        said["who"] = who.chain(customs).collect();
        let routes = own.honeypot;
        let asked = self.asked(&input.app);
        let paths = asked
            .iter()
            .filter_map(|r| Some(r.split_once(' ')?.1.to_string()));
        said["suggested"] = json!(decoy::suggestions(&paths.collect::<Vec<_>>(), &routes));
        said["routes"] = json!(routes);
        Ok(said)
    }

    /// De dónde es una sola.
    fn with_place(&self, one: Value) -> Value {
        self.with_origin(json!([one]))[0].take()
    }

    /// Una regla que salió del honeypot: lo que la causó, con su código, se le cuenta a Garita.
    fn learned(&self, app: &str, from: &FromHoneypot, code: &str) {
        let Some(app) = self.known(app).ok().filter(|a| self.engine.lures(a)) else {
            return;
        };
        let one = || self.engine.honeypot.one(&app.id, &from.visit);
        let Some(visit) = tokio::task::block_in_place(one) else {
            return;
        };
        let mut requests = visit["requests"].as_array().into_iter().flatten();
        let Some(r) = requests.find(|r| r["at"] == from.at) else {
            return;
        };
        let text = |name: &str| r[name].as_str().unwrap_or_default();
        let agent = visit["agent"].as_str().unwrap_or_default();
        let mut lesson = honeypot::lesson(text("method"), text("url"), text("body"), agent);
        lesson.code = code.into();
        self.engine.honeypot.taught(&app.id, lesson);
    }

    /// Las rutas trampa. Bloquean a la primera y en todos los proyectos: una que la app use no se puede poner.
    fn set_traps(&self, input: SetTraps) -> Reply {
        let traps = self.fake_routes(&input.app, &input.traps)?;
        let mut store = self.engine.store();
        store.state.apps.entry(input.app).or_default().traps = traps;
        store.touch();
        Ok(json!({}))
    }

    /// Unas rutas que la app no tiene, escritas en el panel.
    fn fake_routes(
        &self,
        app: &str,
        list: &[String],
    ) -> Result<Vec<String>, (StatusCode, &'static str)> {
        self.known(app)?;
        let mut traps = vec![];
        for path in list.iter().map(|t| t.trim()).filter(|t| !t.is_empty()) {
            let trap = rules::trap_path(path);
            let folder = trap.strip_suffix("/*").unwrap_or(&trap);
            if !folder.starts_with('/')
                || folder.len() < 3
                || folder.len() > 200
                || folder.contains(['?', '#', '*', '%', '\\'])
                || folder.contains(char::is_whitespace)
            {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "Escribe cada ruta así: /api/v1/admin/export, o /viejo/* para una carpeta",
                ));
            }
            if !traps.contains(&trap) {
                traps.push(trap);
            }
        }
        if traps.len() > 100 {
            return Err((StatusCode::BAD_REQUEST, "Son máximo 100 rutas"));
        }
        let used = self.used(app);
        let paths = used.iter().filter_map(|r| r.split_once(' '));
        let mut paths = paths.map(|(_, path)| rules::trap_path(path));
        if paths.any(|p| traps.iter().any(|t| rules::covers(t, &p))) {
            return Err((
                StatusCode::CONFLICT,
                "Una de esas rutas la usa tu app: dejaría por fuera a tu gente",
            ));
        }
        Ok(traps)
    }

    fn set_route(&self, input: SetRoute) -> Reply {
        self.known(&input.app)?;
        let bad = (
            StatusCode::BAD_REQUEST,
            "Escríbela así: POST /v1/auth/login, /v1/auth/* para todo lo que cuelga, o /pago/{token} para un solo tramo",
        );
        let route = route_named(&input.route).ok_or(bad)?;
        let mut store = self.engine.store();
        let mine = store.state.groups.iter().filter(|g| g.serves(&input.app));
        let groups: Vec<String> = mine.map(|g| g.id.clone()).collect();
        let own = store.state.apps.entry(input.app).or_default();
        match input.settings.filter(|s| *s != RouteSettings::default()) {
            Some(s) => {
                if s.limit.is_some_and(|n| !(1..=1_000_000).contains(&n))
                    || s.max_mb.is_some_and(|n| !(1..=10_000).contains(&n))
                    || !s.groups.iter().all(|id| groups.contains(id))
                    || !s.skip.iter().all(|k| rules::skippable(k))
                    || !s
                        .accepts
                        .iter()
                        .all(|k| crate::body::KINDS.contains(&k.as_str()))
                    || !s
                        .block
                        .iter()
                        .all(|k| rules::ROUTE_LIMITS.contains(&k.as_str()))
                    || s.surge.is_some_and(|n| !(2..=100).contains(&n))
                    || s.customers.len() > 50
                    || s.customers.iter().any(|id| id.is_empty() || id.len() > 200)
                {
                    return Err(BAD);
                }
                if own.routes.len() >= 500 && !own.routes.contains_key(&route) {
                    return Err((StatusCode::BAD_REQUEST, "Ya hay 500 rutas con ajustes"));
                }
                own.routes.insert(route.clone(), s);
            }
            None => {
                own.routes.remove(&route);
            }
        }
        store.touch();
        Ok(json!({ "route": route }))
    }

    fn set_group(&self, input: SetGroup) -> Reply {
        self.known(&input.app)?;
        let name = note(&input.name);
        if name.is_empty() {
            return Err((StatusCode::BAD_REQUEST, "Ponle un nombre"));
        }
        if input.members.len() > MEMBERS {
            return Err((StatusCode::BAD_REQUEST, "Son demasiadas: usa rangos"));
        }
        let mut members = Vec::with_capacity(input.members.len());
        for m in &input.members {
            let net = ip::parse_net(&m.ip)
                .ok_or((StatusCode::BAD_REQUEST, "Hay una IP o un rango mal escrito"))?;
            if !wide_enough(&net) {
                return Err((StatusCode::BAD_REQUEST, "Hay un rango demasiado grande"));
            }
            members.push(Member {
                net,
                note: note(&m.note),
            });
        }
        let mut store = self.engine.store();
        let id = match input.id {
            Some(id) => {
                let mut groups = store.state.groups.iter();
                if !groups.any(|g| g.id == id && g.serves(&input.app)) {
                    return Err(BAD);
                }
                id
            }
            None => {
                if store.state.groups.len() >= GROUPS {
                    return Err((StatusCode::BAD_REQUEST, "Ya hay demasiados grupos"));
                }
                crate::random::<4>()
            }
        };
        let group = Group {
            id: id.clone(),
            name,
            scope: (!input.all).then_some(input.app),
            full: input.full,
            members,
        };
        match store.state.groups.iter_mut().find(|g| g.id == id) {
            Some(old) => *old = group,
            None => store.state.groups.push(group),
        }
        store.touch();
        Ok(json!({ "id": id }))
    }

    /// El código del proyecto, cómo va y los nombres de sus secretos.
    fn code(&self, app: &str) -> Reply {
        // un sitio estático no manda por aquí ni su cuerpo ni su respuesta
        let fits = self.known(app)?.upstream.is_some();
        let failing = self.engine.hooks.failure(app);
        let secrets = self.engine.secrets.names(app);
        let store = self.engine.store();
        let code = store.state.apps.get(app).and_then(|o| o.code.as_ref());
        Ok(json!({ "fits": fits, "code": code, "failing": failing, "secrets": secrets }))
    }

    fn set_code(&self, input: SetCode) -> Reply {
        if self.known(&input.app)?.upstream.is_none() {
            return Err((StatusCode::BAD_REQUEST, "Un sitio estático no puede"));
        }
        if input.code.len() > PROJECT_CODE {
            return Err((StatusCode::BAD_REQUEST, "El código es demasiado largo"));
        }
        let code = (!input.code.trim().is_empty()).then_some(input.code);
        if let Some(code) = &code
            && let Err(fault) = crate::hooks::check(code)
        {
            return Ok(json!({ "fault": fault }));
        }
        let mut store = self.engine.store();
        let own = store.state.apps.entry(input.app.clone()).or_default();
        let running = code.as_deref().filter(|_| input.on);
        self.engine.hooks.set(&input.app, running);
        own.code = code.map(|text| Code {
            text,
            on: input.on,
            at: now(),
        });
        store.touch();
        Ok(json!({}))
    }

    fn set_custom(&self, input: SetCustom) -> Reply {
        self.known(&input.app)?;
        let name = note(&input.name);
        if name.is_empty() {
            return Err((StatusCode::BAD_REQUEST, "Ponle un nombre"));
        }
        if input.code.len() > CODE || input.conditions.to_string().len() > CODE {
            return Err((StatusCode::BAD_REQUEST, "La regla es demasiado larga"));
        }
        if let Err(fault) = scripts::check(&input.code) {
            return Ok(json!({ "fault": fault }));
        }
        let mut store = self.engine.store();
        let own = store.state.apps.entry(input.app.clone()).or_default();
        // su nombre la identifica en Ataques
        if own
            .custom
            .iter()
            .any(|c| c.name == name && Some(&c.id) != input.id.as_ref())
        {
            return Err((StatusCode::BAD_REQUEST, "Ya hay una con ese nombre"));
        }
        if input.id.is_none() && own.custom.len() >= CUSTOM {
            return Err((StatusCode::BAD_REQUEST, "Ya hay demasiadas reglas"));
        }
        let (id, code) = (input.id.unwrap_or_else(crate::random::<4>), input.code);
        let old = own.custom.iter().find(|c| c.id == id);
        let trusted = input.trusted.unwrap_or(old.is_some_and(|c| c.trusted));
        let rule = Custom {
            id: id.clone(),
            name,
            code: code.clone(),
            conditions: input.conditions,
            mode: input.mode,
            trusted,
            at: now(),
        };
        match own.custom.iter_mut().find(|c| c.id == id) {
            Some(old) => *old = rule,
            None => own.custom.push(rule),
        }
        self.engine.scripts.set(&input.app, &own.custom);
        self.engine.scripts.forgive(&id);
        store.touch();
        drop(store);
        if let Some(from) = &input.from {
            self.learned(&input.app, from, &code);
        }
        Ok(json!({ "id": id }))
    }

    /// Qué habría hecho una regla con las últimas peticiones. De ellas no se guardó ni el cuerpo ni los encabezados.
    async fn try_custom(&self, input: TryCustom) -> Reply {
        self.known(&input.app)?;
        if input.code.len() > CODE {
            return Err((StatusCode::BAD_REQUEST, "La regla es demasiado larga"));
        }
        let live: Vec<_> = {
            let stats = self.engine.stats();
            let found = stats.live(&input.app, 0, TRIED, &Find::default());
            found.into_iter().rev().cloned().collect()
        };
        let requests: Vec<_> = live
            .iter()
            .map(|l| {
                let ip = ip::parse_net(&l.ip).map_or(IpAddr::from([0, 0, 0, 0]), |n| n.addr());
                let user = l.who.as_ref().map(|w| {
                    let mut user = json!(w);
                    user["extra"] = json!({});
                    user
                });
                let request = json!({ "method": l.method, "url": l.url, "headers": { "user-agent": l.agent }, "body": null, "requests": 1, "user": user, "session": l.who.as_ref().map(|_| "valid") });
                self.engine.described(request, ip, &l.agent)
            })
            .collect();
        let _one = self.checking.acquire().await.map_err(|_| BAD)?;
        let said = tokio::task::spawn_blocking(move || {
            scripts::rehearse(&input.code, &requests, std::time::Duration::from_secs(1))
        })
        .await
        .map_err(|_| BAD)?;
        let said = match said {
            Ok(said) => said,
            Err(fault) => return Ok(json!({ "fault": fault })),
        };
        let total = said.len();
        let (mut hits, mut count, mut faults, mut last) = (vec![], 0, 0, None);
        for (l, said) in live.iter().zip(said) {
            match said {
                Ok(Some((act, reason))) => {
                    count += 1;
                    if hits.len() < 20 {
                        hits.push(json!({ "at": l.at, "ip": l.ip, "method": l.method, "url": l.url, "act": act, "reason": reason }));
                    }
                }
                Ok(None) => {}
                Err(fault) => {
                    faults += 1;
                    last = Some(fault);
                }
            }
        }
        Ok(json!({ "total": total, "count": count, "hits": hits, "faults": faults, "last": last }))
    }

    fn blocks(&self, app: &str) -> Value {
        let list: Vec<_> = self
            .engine
            .store()
            .state
            .blocks
            .iter()
            .rev()
            .filter(|b| b.until.is_none_or(|u| u > now()) && b.scope.as_deref().is_none_or(|s| s == app))
            .map(|b| json!({ "ip": ip::show(&b.net), "rule": b.rule, "kind": b.kind, "app": b.app, "all": b.scope.is_none(), "detail": b.detail, "at": b.at, "until": b.until, "hits": b.hits }))
            .collect();
        // esta versión anota por qué se desbloqueó
        json!({ "blocks": self.with_origin(json!(list)), "reasons": true })
    }

    fn block(&self, input: Net, client: IpAddr) -> Reply {
        self.known(&input.app)?;
        let net = ip::parse_net(&input.ip)
            .ok_or((StatusCode::BAD_REQUEST, "Escribe una IP o un rango"))?;
        if !wide_enough(&net) {
            return Err((StatusCode::BAD_REQUEST, "Ese rango es demasiado grande"));
        }
        if net.contains(&ip::client_net(client)) {
            return Err((StatusCode::CONFLICT, "Esa es tu propia IP"));
        }
        if self.engine.is_trusted(&net, &input.app) {
            return Err((
                StatusCode::CONFLICT,
                "Es de confianza: quítala de esa lista primero",
            ));
        }
        let at = now();
        let block = Block {
            net,
            rule: rules::MANUAL.into(),
            kind: rules::MANUAL.into(),
            app: input.app.clone(),
            scope: (!input.all).then_some(input.app),
            detail: note(&input.note),
            at,
            until: input.minutes.map(|m| at + m.min(365 * 24 * 60) * MINUTE),
            hits: 0,
            account: None,
        };
        self.engine.block(block, None);
        Ok(json!({}))
    }

    /// De las IP que han usado las cuentas, las de un país. Se buscan sin el candado: el tráfico no espera por el panel.
    fn account_ips(&self, app: &str, cc: &str) -> HashSet<String> {
        let mut ips: HashSet<String> = {
            let stats = self.engine.stats();
            let people = stats.accounts.of(app);
            people.flat_map(|p| p.ips.keys().cloned()).collect()
        };
        ips.retain(|ip| {
            let ip = ip::parse_net(ip).map(|n| n.addr());
            ip.and_then(|ip| self.engine.geo.find(ip))
                .is_some_and(|p| p.cc == cc)
        });
        ips
    }

    /// `user 12` → de quién es.
    fn subjects(&self, app: &str) -> HashMap<String, Who> {
        let stats = self.engine.stats();
        let mut names = HashMap::new();
        for p in stats.accounts.of(app) {
            for (kind, by) in [("user", By::User), ("customer", By::Customer)] {
                if let Some(id) = by.id(&p.who) {
                    names.insert(format!("{kind} {id}"), p.who.clone());
                }
            }
        }
        names
    }

    /// Los grupos que hizo la red, y con `id` quiénes están en ese (vacío = los que no están en ninguno).
    fn crowds(&self, input: Crowds) -> Reply {
        self.known(&input.app)?;
        let (crowds, changes, loose) = self.engine.behavior().crowds(&input.app);
        let (own, moved) = {
            let store = self.engine.store();
            let own = store.state.apps.get(&input.app);
            own.map(|o| (o.crowds.clone(), o.moved.clone()))
                .unwrap_or_default()
        };
        let list: Vec<_> = crowds
            .iter()
            .map(|c| {
                let [n, items, routes, writes] = c.usual;
                json!({ "id": c.id, "name": own.get(&c.id), "traits": c.traits, "count": c.members.len(), "usual": { "requests": n, "items": items, "routes": routes, "writes": writes } })
            })
            .collect();
        let mut said = json!({ "crowds": list, "loose": loose.len() });
        let Some(id) = input.id else { return Ok(said) };
        let members = if id.is_empty() {
            &loose
        } else {
            &crowds.iter().find(|c| c.id == id).ok_or(BAD)?.members
        };
        let names = self.subjects(&input.app);
        let q = input.q.trim();
        let mut found: Vec<_> = members
            .iter()
            .filter(|m| {
                q.is_empty()
                    || m.of.to_lowercase().contains(&q.to_lowercase())
                    || names.get(&m.of).is_some_and(|w| w.has(q))
            })
            .collect();
        found.sort_by(|a, b| b.hours.cmp(&a.hours).then(a.of.cmp(&b.of)));
        said["total"] = json!(found.len());
        // todos sus id, para moverlos juntos aunque no se vean
        said["ids"] = json!(found.iter().take(MOVED).map(|m| &m.of).collect::<Vec<_>>());
        said["members"] = found
            .iter()
            .take(100)
            .map(|m| {
                let change = changes.iter().find(|c| c.of == m.of);
                let change = change.map(|c| json!({ "from": c.from, "at": c.at }));
                json!({ "id": m.of, "who": names.get(&m.of), "hours": m.hours, "requests": m.n, "hand": moved.contains_key(&m.of), "change": change })
            })
            .collect();
        Ok(said)
    }

    fn set_crowd(&self, input: SetCrowd) -> Reply {
        self.known(&input.app)?;
        if !self.engine.behavior().has_crowd(&input.app, &input.id) {
            return Err(NO_CROWD);
        }
        let name: String = note(&input.name).chars().take(60).collect();
        let mut store = self.engine.store();
        let own = store.state.apps.entry(input.app).or_default();
        if name.is_empty() {
            own.crowds.remove(&input.id);
        } else {
            own.crowds.insert(input.id, name);
        }
        store.touch();
        Ok(json!({}))
    }

    /// `to`: un grupo, vacío para sacarlos de todos, o nada para que decida el sistema.
    fn move_crowd(&self, input: MoveCrowd) -> Reply {
        self.known(&input.app)?;
        if input.ids.is_empty()
            || input.ids.len() > MOVED
            || !input.ids.iter().all(|id| is_subject(id))
        {
            return Err(BAD);
        }
        let to = input.to.as_deref();
        if to.is_some_and(|to| !to.is_empty() && !self.engine.behavior().has_crowd(&input.app, to))
        {
            return Err(NO_CROWD);
        }
        {
            let mut store = self.engine.store();
            let own = store.state.apps.entry(input.app.clone()).or_default();
            let new = input.ids.iter().filter(|id| !own.moved.contains_key(*id));
            if to.is_some() && own.moved.len() + new.count() > MOVED {
                return Err((StatusCode::CONFLICT, "Ya hay demasiados movidos a mano"));
            }
            for id in &input.ids {
                match to {
                    Some(to) => own.moved.insert(id.clone(), to.into()),
                    None => own.moved.remove(id),
                };
            }
            store.touch();
        }
        self.engine.behavior().put(&input.app, &input.ids, to);
        Ok(json!({}))
    }

    /// Qué ha aprendido la red neuronal y quién ha sido lo más raro en un día.
    fn behavior(&self, app: &str) -> Reply {
        self.known(app)?;
        // se copia con el candado y se puntúa sin él
        let copy = self.engine.behavior().snapshot(app);
        let mut report = tokio::task::block_in_place(|| copy.report());
        report.odd.truncate(30);
        let names = self.subjects(app);
        let store = self.engine.store();
        let none = AppSettings::default();
        let own = store.state.apps.get(app).unwrap_or(&none);
        let amount = |id: &str| {
            own.amounts
                .get(id)
                .copied()
                .or(rules::amount_of(id).map(|a| a.normal))
        };
        let odd: Vec<_> = report
            .odd
            .iter()
            .map(|o| {
                let (of, row) = (&o.of, &o.row);
                let why: Vec<_> = o
                    .why
                    .iter()
                    .map(|r| json!({ "about": r.name, "value": r.value.round(), "usual": r.usual.round(), "percent": r.percent }))
                    .collect();
                json!({ "id": of, "who": names.get(of), "at": row.at, "requests": row.n, "stopped": row.stopped, "score": o.score, "why": why, "crowd": o.crowd, "grouped": o.grouped, "normal": own.normal.contains(of) })
            })
            .collect();
        let learned = report
            .learned
            .map(|(hours, at)| json!({ "hours": hours, "at": at }));
        let mode = own
            .rules
            .get(rules::BEHAVIOR)
            .copied()
            .or(rules::default_mode(rules::BEHAVIOR));
        Ok(
            json!({ "mode": mode, "log": amount(rules::BEHAVIOR), "deny": amount(rules::BEHAVIOR_DENY), "learned": learned, "hours": report.hours, "days": report.days, "enough": { "hours": neural::ENOUGH, "days": neural::ENOUGH_DAYS }, "spread": report.spread, "cpu": amount(rules::BEHAVIOR_CPU), "ram": amount(rules::BEHAVIOR_RAM), "used": report.used, "took": report.took, "cores": std::thread::available_parallelism().map_or(1, usize::from), "normal": own.normal.len(), "odd": odd }),
        )
    }

    /// Las cuentas de los últimos 30 días, por usuario o por cliente: primero las bloqueadas.
    fn accounts(&self, input: ListAccounts) -> Reply {
        self.known(&input.app)?;
        let q = input.q.trim().to_lowercase();
        let blocked: Vec<_> = {
            let store = self.engine.store();
            let mine = store.state.accounts.iter();
            mine.filter(|b| b.app == input.app && b.by == input.by)
                .cloned()
                .collect()
        };
        let here = (!input.cc.is_empty()).then(|| self.account_ips(&input.app, &input.cc));
        let mut found = HashMap::<String, (Person, HashSet<String>)>::new();
        {
            let stats = self.engine.stats();
            for p in stats.accounts.of(&input.app) {
                let Some(id) = input.by.id(&p.who) else {
                    continue;
                };
                if here
                    .as_ref()
                    .is_some_and(|h| !p.ips.keys().any(|ip| h.contains(ip)))
                {
                    continue;
                }
                let (all, users) = found.entry(id.clone()).or_default();
                all.merge(p);
                users.extend(p.who.user_id.clone());
            }
        }
        if let Some(here) = &here {
            for (p, _) in found.values_mut() {
                p.ips.retain(|ip, _| here.contains(ip));
                p.requests = p.ips.values().map(|u| u.n).sum();
                p.last = p.ips.values().map(|u| u.last).max().unwrap_or(0);
            }
        }
        // bloqueada y sin actividad reciente: igual se tiene que poder quitar
        for b in blocked.iter().filter(|_| here.is_none()) {
            found.entry(b.id.clone()).or_insert_with(|| {
                let mut p = Person::default();
                match b.by {
                    By::User => {
                        (p.who.user_id, p.who.user_name) = (Some(b.id.clone()), b.name.clone())
                    }
                    By::Customer => {
                        (p.who.customer_id, p.who.customer_name) =
                            (Some(b.id.clone()), b.name.clone())
                    }
                }
                (p, HashSet::new())
            });
        }
        let mut list: Vec<_> = found
            .into_iter()
            .filter(|(_, (p, _))| {
                q.is_empty() || p.who.has(&q) || p.ips.keys().any(|ip| ip.contains(&q))
            })
            .map(|(id, (p, users))| (blocked.iter().any(|b| b.id == id), id, p, users.len()))
            .collect();
        list.sort_by_key(|(out, _, p, _)| (!*out, std::cmp::Reverse(p.requests)));
        let total = list.len();
        let list: Vec<_> = list
            .into_iter()
            .take(ACCOUNTS)
            .map(|(out, id, p, users)| json!({ "id": id, "who": p.who, "users": users, "requests": p.requests, "stopped": p.stopped, "ips": p.ips.len(), "last": p.last, "blocked": out }))
            .collect();
        Ok(json!({ "total": total, "accounts": list }))
    }

    /// Todo lo que se sabe de un usuario o de un cliente.
    fn account(&self, input: OneAccount) -> Reply {
        self.known(&input.app)?;
        let mut all = Person::default();
        let mut people: Vec<Person> = vec![];
        {
            let stats = self.engine.stats();
            let mine = stats.accounts.of(&input.app);
            for p in mine.filter(|p| input.by.id(&p.who) == Some(&input.id)) {
                all.merge(p);
                people.push(p.clone());
            }
        }
        people.sort_by_key(|p| std::cmp::Reverse(p.last));
        let (trusts, blocks, attacks) = {
            let store = self.engine.store();
            let mut attacks = HashMap::<String, u64>::new();
            let mine = store.events.iter().filter(|e| e.app == input.app);
            for e in mine.filter(|e| {
                e.who
                    .as_ref()
                    .is_some_and(|w| input.by.id(w) == Some(&input.id))
            }) {
                *attacks.entry(e.kind.clone()).or_default() += 1;
            }
            // al usuario también lo cubre lo que se diga de su cliente
            let trusts: Vec<_> = store
                .state
                .trusted_accounts
                .iter()
                .filter(|t| t.app == input.app)
                .filter(|t| {
                    (t.by == input.by && t.id == input.id)
                        || (input.by == By::User && t.by.id(&all.who) == Some(&t.id))
                })
                .cloned()
                .collect();
            let blocks: Vec<_> = store
                .state
                .accounts
                .iter()
                .filter(|b| b.app == input.app)
                .filter(|b| {
                    (b.by == input.by && b.id == input.id)
                        || (input.by == By::User && b.by.id(&all.who) == Some(&b.id))
                })
                .cloned()
                .collect();
            (trusts, blocks, attacks)
        };
        let uses = |map: &HashMap<String, Use>, name: &str| {
            let mut list: Vec<_> = map.iter().collect();
            list.sort_by_key(|(_, u)| std::cmp::Reverse((u.last, u.n)));
            json!(
                list.iter()
                    .take(CHOICES)
                    .map(|(k, u)| json!({ name: k, "count": u.n, "last": u.last }))
                    .collect::<Vec<_>>()
            )
        };
        let mut countries = HashMap::<String, u64>::new();
        for (ip, u) in &all.ips {
            if let Some(p) = self.origin(ip).place {
                *countries.entry(p.cc).or_default() += u.n;
            }
        }
        let others = |by: By| {
            let mut seen = HashSet::new();
            let list: Vec<_> = people
                .iter()
                .filter_map(|p| Some((by.id(&p.who)?, p)))
                .filter(|(id, _)| seen.insert((*id).clone()))
                .take(CHOICES)
                .map(|(id, p)| json!({ "id": id, "name": by.name(&p.who), "requests": p.requests, "last": p.last }))
                .collect();
            json!(list)
        };
        Ok(json!({
            "who": all.who,
            "first": all.first,
            "last": all.last,
            "requests": all.requests,
            "stopped": all.stopped,
            "errors": all.errors,
            "ips": self.with_origin(uses(&all.ips, "ip")),
            "routes": uses(&all.routes, "name"),
            "devices": uses(&all.devices, "name"),
            "countries": top(countries, CHOICES),
            "attacks": top(attacks, CHOICES),
            "users": others(By::User),
            "customers": others(By::Customer),
            "trusts": trusts, "blocks": blocks,
        }))
    }

    fn block_account(&self, input: SetAccount) -> Reply {
        let app = self.known(&input.app)?;
        let id = input.id.trim();
        if app.identity.is_none() || id.is_empty() || id.chars().count() > 120 {
            return Err(BAD);
        }
        let mut store = self.engine.store();
        if store.state.accounts.len() >= MAX_ACCOUNTS {
            return Err((StatusCode::CONFLICT, "Ya hay demasiadas cuentas bloqueadas"));
        }
        let at = now();
        store.block_account(AccountBlock {
            app: input.app,
            by: input.by,
            id: id.into(),
            name: input.name.map(|n| note(&n)).filter(|n| !n.is_empty()),
            note: note(&input.note),
            at,
            until: input.minutes.map(|m| at + m.min(365 * 24 * 60) * MINUTE),
            ips: input.ips,
            hits: 0,
            nets: vec![],
            own: false,
        });
        Ok(json!({}))
    }

    fn trust_account(&self, input: SetAccount) -> Reply {
        let app = self.known(&input.app)?;
        let id = input.id.trim();
        if app.identity.is_none() || id.is_empty() || id.chars().count() > 120 {
            return Err(BAD);
        }
        let mut store = self.engine.store();
        if store.state.trusted_accounts.len() >= 1000 {
            return Err((
                StatusCode::CONFLICT,
                "Ya hay demasiadas cuentas de confianza",
            ));
        }
        store.trust_account(AccountTrust {
            app: input.app,
            by: input.by,
            id: id.into(),
            name: input.name.map(|n| note(&n)).filter(|n| !n.is_empty()),
            note: note(&input.note),
            at: now(),
        });
        Ok(json!({}))
    }

    /// Los avisos por correo. `available` = el servidor tiene con qué mandarlos.
    fn alerts(&self) -> Value {
        let mut value = json!(self.engine.store().state.alerts);
        value["last"] = alerts::last(&self.engine.config.data_dir);
        value
    }

    fn set_alerts(&self, mut input: alerts::Settings) -> Reply {
        input.off.retain(|id| self.known(id).is_ok());
        let mut store = self.engine.store();
        store.state.alerts = input;
        store.touch();
        Ok(json!({}))
    }

    fn trusted(&self, app: &str, client: IpAddr) -> Value {
        let store = self.engine.store();
        let own: Vec<_> = store
            .state
            .trusted
            .iter()
            .rev()
            .filter(|t| t.serves(app))
            .map(|t| json!({ "ip": ip::show(&t.net), "note": t.note, "at": t.at, "all": t.scope.is_none(), "until": t.until, "used": t.used }))
            .collect();
        let routes = store.state.apps.get(app).map(|o| &o.routes);
        let uses = |id: &String| {
            routes.map_or(0, |r| r.values().filter(|s| s.groups.contains(id)).count())
        };
        let groups: Vec<_> = store
            .state
            .groups
            .iter()
            .filter(|g| g.serves(app))
            .map(|g| json!({ "id": g.id, "name": g.name, "full": g.full, "all": g.scope.is_none(), "routes": uses(&g.id), "members": g.members.iter().map(|m| json!({ "ip": ip::show(&m.net), "note": m.note })).collect::<Vec<_>>() }))
            .collect();
        let fixed: Vec<_> = self.engine.builtin().iter().map(ip::show).collect();
        let accounts: Vec<_> = store
            .state
            .trusted_accounts
            .iter()
            .rev()
            .filter(|t| t.app == app)
            .collect();
        // `expires`: esta versión sabe confiar por un tiempo
        json!({ "expires": true, "accounts": accounts, "trusted": own, "groups": groups, "fixed": fixed, "you": ip::show(&ip::client_net(client)) })
    }

    fn apps(&self) -> Value {
        let list: Vec<_> = self
            .engine
            .config
            .apps
            .iter()
            .map(|a| {
                let (mode, body, flood) = self.engine.settings(a);
                let (day, hours) = self.engine.stats().day(&a.id);
                let max_mb = self.engine.max_mb(&a.id);
                json!({ "id": a.id, "name": a.name, "icon": a.icon, "hosts": a.hosts, "private": a.private, "proxied": a.upstream.is_some(), "honeypot": self.engine.lures(a), "mode": mode, "body": body, "flood_per_minute": flood, "flood_by": self.engine.flood_by(a), "on_failure": if self.engine.strict(a) { "reject" } else { "pass" }, "block_reach": self.engine.reach(a), "max_mb": max_mb, "identity": a.identity.as_ref().map(|_| self.engine.identities.health(&a.id)), "day": { "requests": day.requests, "stopped": day.stopped, "attacks": day.attacks, "errors": day.status[3], "hours": hours } })
            })
            .collect();
        json!({ "version": env!("CARGO_PKG_VERSION"), "apps": list })
    }

    fn rules(&self, app: &str) -> Value {
        let limit = self
            .known(app)
            .map(|a| self.engine.settings(a).2)
            .unwrap_or_default();
        let used = self.used(app);
        let learned = self.engine.behavior().knows(app);
        let store = self.engine.store();
        let mut seen = HashMap::<&str, u64>::new();
        for e in store.events.iter().filter(|e| e.app == app) {
            *seen.entry(&e.rule).or_default() += 1;
        }
        let settings = store.state.apps.get(app).cloned().unwrap_or_default();
        let own = &settings.rules;
        // un panel anterior a la 1.18.0 solo entiende días
        let blocks = |rule: &mut Value, id: &str, kind: &str| {
            let severity = rules::severity(id, kind, false);
            let days = settings.bans.lasts(severity).map(|ms| ms.div_ceil(DAY));
            rule["severity"] = json!(severity);
            rule["days"] = json!(days);
        };
        let row = |id: &str, kind: &str, about: &str| {
            let mode = own.get(id).copied().or(rules::default_mode(id));
            let amount = rules::amount_of(id).map(|a| {
                let value = settings.amounts.get(id).copied().unwrap_or(a.normal);
                json!({ "value": value, "normal": a.normal, "min": a.min, "max": a.max })
            });
            let mut rule = json!({ "id": id, "kind": kind, "about": about, "mode": mode, "amount": amount, "count": seen.get(id).copied().unwrap_or(0) });
            blocks(&mut rule, id, kind);
            rule
        };
        let mut flood = row(rules::FLOOD, rules::FLOOD, "Máximo por minuto");
        flood["limit"] = json!(limit);
        let mut list = vec![flood];
        let mut scan = row(rules::SCAN, rules::SCAN, "Buscar rutas a ciegas");
        scan["detail"] = json!("Tantas que no existen en 5 minutos");
        list.push(scan);
        if self.known(app).is_ok_and(|a| a.upstream.is_some()) {
            let about = "Tamaño máximo de lo que se envía, en MB";
            let mut size = row(rules::SIZE, rules::SIZE, about);
            size["detail"] = json!("Responde 413. En Rutas se puede cambiar para una sola");
            list.push(size);
            let mut fields = row(rules::FIELDS, rules::FIELDS, "Campos nuevos en una ruta");
            fields["detail"] = json!(
                "Aprende qué recibe cada ruta y avisa si llega un campo nuevo, o de otro tipo"
            );
            fields["routes"] = json!(self.engine.fields.known(app));
            list.push(fields);
            // sin ser el proxy no se ve la respuesta
            for (id, _, about) in &rules::ANSWERS {
                list.push(row(id, rules::ERRORS, about));
            }
        }
        list.push(row(rules::HONEYPOT, rules::HONEYPOT, "Honeypot"));
        list.push(row(rules::COUNTRY, rules::COUNTRY, "Países"));
        list.push(row(
            rules::NETWORK,
            rules::NETWORK,
            "Proveedores de internet",
        ));
        list.push(row(
            rules::REPUTATION,
            rules::REPUTATION,
            "Reputación de la IP",
        ));
        let has = self.known(app).is_ok_and(|a| a.identity.is_some());
        for r in rules::ACCOUNTS.iter().filter(|_| has) {
            // sin el dato que usa no serviría de nada
            if r.needs.is_empty() || r.needs.iter().any(|f| settings.fields.contains(*f)) {
                let mut account = row(r.id, rules::IDENTITY, r.about);
                account["detail"] = json!(r.detail);
                list.push(account);
            }
        }
        let mut behavior = row(rules::BEHAVIOR, rules::BEHAVIOR, "Red neuronal");
        behavior["detail"] = json!(
            "Aprende sola cómo se usa tu app y le pone a cada cuenta o IP un puntaje de rareza, de 0 a 100. Rechaza hasta que acabe la hora; nunca bloquea la IP"
        );
        behavior["learned"] = json!(learned);
        list.push(behavior);
        for o in &rules::ORIGINS {
            let mut origin = row(o.id, "origin", o.about);
            blocks(&mut origin, o.id, o.id);
            origin["size"] = json!(self.engine.lists.size(o.id));
            list.push(origin);
        }
        for b in &bots::BOTS {
            let mut bot = row(b.id, bots::KIND, b.about);
            bot["detail"] = json!(b.detail);
            bot["sure"] = json!(b.sure);
            list.push(bot);
        }
        for r in RULES.iter() {
            let mut rule = row(r.id, &kind_name(r.kind), r.about);
            rule["instant"] = json!(r.instant);
            rule["strict"] = json!(r.strict);
            if r.strict {
                // las que la app sí sirve y quedarían por fuera
                let path = |route: &str| route.split_once(' ').map(|(_, p)| p.to_string());
                let hurt = used.iter().filter_map(|u| path(u));
                let hurt: std::collections::BTreeSet<_> =
                    hurt.filter(|p| rules::hits_path(r, p)).collect();
                rule["uses"] = json!(hurt.into_iter().take(20).collect::<Vec<_>>());
            }
            list.push(rule);
        }
        let custom: Vec<_> = settings
            .custom
            .iter()
            .map(|c| json!({ "id": c.id, "name": c.name, "code": c.code, "conditions": c.conditions, "mode": c.mode, "trusted": c.trusted, "count": seen.get(c.name.as_str()).copied().unwrap_or(0), "failing": self.engine.scripts.failure(&c.id) }))
            .collect();
        let strikes = |id: &str| {
            rules::amount_of(id).map(|a| {
                let value = settings.amounts.get(a.id).copied().unwrap_or(a.normal);
                json!({ "value": value, "normal": a.normal, "min": a.min, "max": a.max })
            })
        };
        let single: Vec<_> = settings
            .routes
            .iter()
            .filter(|(_, r)| r.single)
            .map(|(route, _)| route)
            .collect();
        json!({ "rules": list, "custom": custom, "countries": settings.countries, "countries_only": settings.countries_only, "networks": settings.networks, "single": single, "turns": settings.turns, "bans": settings.bans, "traps": settings.traps, "honeypot": settings.honeypot, "strikes": strikes(rules::STRIKES), "strikes_body": strikes(rules::BODY_STRIKES), "strikes_sure": strikes(rules::SURE_STRIKES), "reputation": { "online": self.engine.reputation.online(), "deny": strikes(rules::DENY_SCORE), "deny_reports": strikes(rules::DENY_REPORTS), "block": strikes(rules::BLOCK_SCORE), "block_reports": strikes(rules::BLOCK_REPORTS) }, "code": self.engine.hooks.functions(app), "costs": self.engine.costs.of(app), "fields": has.then_some(settings.fields) })
    }
}

/// `user 12`, `customer 5` o `ip 1.2.3.4`.
fn is_subject(id: &str) -> bool {
    let of = id.split_once(' ');
    of.is_some_and(|(by, id)| {
        ["user", "customer", "ip"].contains(&by) && !id.is_empty() && id.len() <= 200
    })
}

fn average(sum: u64, n: u64) -> Option<u64> {
    (n > 0).then(|| sum / n)
}

fn top(map: HashMap<String, u64>, max: usize) -> Vec<Value> {
    let mut list: Vec<_> = map.into_iter().collect();
    list.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let list = list.into_iter().take(max);
    list.map(|(k, n)| json!({ "name": k, "count": n }))
        .collect()
}

/// Un rango enorme por error dejaría a medio internet por fuera (o por dentro).
fn wide_enough(net: &ipnet::IpNet) -> bool {
    net.prefix_len()
        >= if matches!(net, ipnet::IpNet::V4(_)) {
            8
        } else {
            24
        }
}

/// Los ataques de la misma IP en el mismo proyecto, con él. En un proyecto privado no se sabe de quién son: solo él.
fn same_ip(store: &crate::store::Store, event: &Event) -> Vec<u64> {
    if event.ip.is_empty() {
        return vec![event.id];
    }
    let events = store.events.iter();
    let same = events.filter(|e| e.ip == event.ip && e.app == event.app);
    same.map(|e| e.id).collect()
}

fn note(text: &str) -> String {
    text.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect()
}
