//! Lo que el WAF recuerda. En memoria, con copia en disco: `state.json` (bloqueos, confianza, ajustes, sesiones y
//! tráfico por hora) y `events.jsonl` (los ataques, uno por línea). Sin base de datos: un WAF no puede depender de otra
//! pieza para arrancar.

use crate::{
    accounts::By,
    activity::Audit,
    alerts::{self, News},
    config::{Counted, Failure, Mode, Reach},
    identity::Who,
    ip,
    rules::{self, Kind, Part, Severity},
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

pub const MINUTE: u64 = 60_000;
pub const HOUR: u64 = 60 * MINUTE;
pub const DAY: u64 = 24 * HOUR;
pub const KEEP: u64 = 30 * DAY;
const MAX_EVENTS: usize = 50_000;
/// Cuentas bloqueadas a la vez.
pub const MAX_ACCOUNTS: usize = 5000;

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Qué se hizo con lo detectado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Rechazada y la IP quedó bloqueada
    Blocked,
    /// Rechazada; la IP suma un intento
    Denied,
    /// Pasó: el proyecto, el cuerpo o la regla están en "solo registrar"
    Monitored,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub id: u64,
    pub at: u64,
    pub app: String,
    pub ip: String,
    pub method: String,
    /// Sin la consulta: puede traer datos personales o llaves
    pub path: String,
    pub agent: String,
    pub rule: String,
    pub kind: String,
    #[serde(rename = "where")]
    pub part: String,
    pub sample: String,
    pub action: Action,
    /// De quién era la sesión, si se sabe
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub who: Option<Arc<Who>>,
}

/// Lo que el equipo dice de un ataque. No cambia lo que hace el WAF.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Case {
    pub closed: bool,
    pub note: String,
    /// Quién lo tocó de último, y cuándo
    pub by: String,
    pub at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Block {
    pub net: IpNet,
    pub rule: String,
    pub kind: String,
    /// El proyecto donde pasó
    pub app: String,
    /// Dónde no puede entrar; `None` = en ninguno
    #[serde(default)]
    pub scope: Option<String>,
    pub detail: String,
    pub at: u64,
    /// `None` = hasta que alguien lo quite
    pub until: Option<u64>,
    /// Peticiones rechazadas desde el bloqueo
    #[serde(default)]
    pub hits: u64,
    /// La cuenta bloqueada que la usaba: al dejarla entrar, la IP también
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
}

/// Un usuario o un cliente que no entra a un proyecto, use la IP que use.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountBlock {
    pub app: String,
    pub by: By,
    pub id: String,
    pub name: Option<String>,
    pub note: String,
    pub at: u64,
    /// `None` = hasta que alguien lo quite
    pub until: Option<u64>,
    /// También se bloquea en el proyecto cada IP desde donde aparezca
    pub ips: bool,
    #[serde(default)]
    pub hits: u64,
    /// Las IP bloqueadas que la dejaron por fuera: al dejarlas entrar, entra. Vacío = la bloqueó alguien a mano
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nets: Vec<IpNet>,
    /// Atacó estando bloqueada: su tiempo ya es suyo, y no se acaba con el de la IP
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own: bool,
}

impl AccountBlock {
    pub fn key(by: By, id: &str) -> String {
        match by {
            By::User => format!("user {id}"),
            By::Customer => format!("customer {id}"),
        }
    }

    pub fn is(&self, app: &str, by: By, id: &str) -> bool {
        self.app == app && self.by == by && self.id == id
    }
}

/// Un usuario o un cliente que no se revisa ni se bloquea en un proyecto, use la IP que use.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountTrust {
    pub app: String,
    pub by: By,
    pub id: String,
    pub name: Option<String>,
    pub note: String,
    pub at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Trusted {
    pub net: IpNet,
    /// Dónde es de confianza; `None` = en todos
    #[serde(default)]
    pub scope: Option<String>,
    pub note: String,
    pub at: u64,
    /// Hasta cuándo; `None` = hasta que se quite
    #[serde(default)]
    pub until: Option<u64>,
    /// La última vez que entró, con una hora de margen, o desde cuándo se cuenta si no ha entrado
    #[serde(default)]
    pub used: Option<u64>,
}

impl Trusted {
    pub fn serves(&self, app: &str) -> bool {
        self.scope.as_deref().is_none_or(|s| s == app) && self.until.is_none_or(|u| u > now())
    }
}

/// IP y redes con nombre: "Oficina". Sirve para dejar entrar solo a su gente a una ruta.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Group {
    pub id: String,
    pub name: String,
    /// Dónde se puede usar; `None` = en todos los proyectos
    pub scope: Option<String>,
    /// Confianza total: entra a todo y no se revisa ni se bloquea. Si no, solo cuenta en las rutas que lo piden
    pub full: bool,
    pub members: Vec<Member>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Member {
    pub net: IpNet,
    pub note: String,
}

impl Group {
    pub fn serves(&self, app: &str) -> bool {
        self.scope.as_deref().is_none_or(|s| s == app)
    }

    fn has(&self, client: &IpNet) -> bool {
        self.members.iter().any(|m| m.net.contains(client))
    }
}

/// De los que rechaza una regla, a quiénes les contesta el honeypot; a los demás, el 403.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lured {
    None,
    /// A los que dejó bloqueados
    Blocked,
    /// También a los que solo rechaza
    All,
}

/// Lo que se cambia desde el panel por encima de `waf.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub mode: Option<Mode>,
    pub body: Option<Mode>,
    pub flood_per_minute: Option<u32>,
    pub flood_by: Option<Counted>,
    pub on_failure: Option<Failure>,
    pub block_reach: Option<Reach>,
    /// Reglas cambiadas; las demás, como en `rules::default_mode`
    pub rules: HashMap<String, Mode>,
    /// Desde cuánto actúan las de `rules::AMOUNTS`, si se cambió
    pub amounts: HashMap<String, u32>,
    /// Rutas falsas: quien pida una queda bloqueado (`rules::trapped`)
    pub traps: Vec<String>,
    /// Las que contesta el honeypot en vez de la app, si está prendido (`rules::HONEYPOT`)
    pub honeypot: Vec<String>,
    /// Los señuelos apagados (`decoy::TYPES`): uno nuevo queda prendido
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub decoys_off: Vec<String>,
    /// A quién contesta el honeypot, por lo que lo rechazó (`rules::origin`, o `custom:<id>`). Lo que no está, lo normal
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub lured: BTreeMap<String, Lured>,
    /// `POST /v1/auth/*` → lo especial de esa ruta
    pub routes: BTreeMap<String, RouteSettings>,
    /// Cómo se turnan en las rutas con `RouteSettings::single`
    #[serde(skip_serializing_if = "Turns::is_normal")]
    pub turns: Turns,
    #[serde(skip_serializing_if = "Bans::is_normal")]
    pub bans: Bans,
    pub custom: Vec<Custom>,
    /// El código del proyecto (`hooks.rs`)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<Code>,
    /// Países de la regla `rules::COUNTRY`: los que no entran o, con `countries_only`, los únicos que entran
    pub countries: Vec<String>,
    pub countries_only: bool,
    /// Los que no entran por la regla `rules::NETWORK`: `isp:Comcast Cable`, `AS7922` o `vpn-nord`
    pub networks: Vec<String>,
    /// Quién es así siempre, según el panel (`user 12`, `ip 1.2.3.4`): la red neuronal no lo señala
    pub normal: BTreeSet<String>,
    /// Los grupos de `crowds.rs` con nombre propio, y a quién se movió a mano (vacío = a ninguno)
    pub crowds: BTreeMap<String, String>,
    pub moved: BTreeMap<String, String>,
    /// Qué datos de la cuenta ha mandado la app (`identity::Account::fields`)
    pub fields: BTreeSet<String>,
}

/// La regla `rules::RACE`: quién espera a quién, y cuánto.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Turns {
    /// Un turno por usuario, o uno solo para toda la gente del cliente
    pub by: Reach,
    /// El mismo turno en todas las rutas elegidas, y no uno en cada una
    pub shared: bool,
    /// Segundos que sigue ocupado después de responder: contra el doble toque
    pub linger: u32,
}

impl Turns {
    /// Lo que puede durar un turno, responda o no la app, en segundos.
    pub const MOST: u32 = 60;

    fn is_normal(&self) -> bool {
        *self == Self::default()
    }
}

/// Cuántos minutos dura un bloqueo según lo grave que fue; `Bans::FOREVER` = hasta que alguien lo quite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Bans {
    pub low: u32,
    pub medium: u32,
    pub high: u32,
    pub critical: u32,
}

impl Default for Bans {
    fn default() -> Self {
        Self {
            low: 24 * 60,
            medium: 7 * 24 * 60,
            high: 30 * 24 * 60,
            critical: Self::FOREVER,
        }
    }
}

impl Bans {
    pub const FOREVER: u32 = 0;
    /// Lo que se puede poner, además de `FOREVER`: de 10 minutos a un año.
    pub const RANGE: std::ops::RangeInclusive<u32> = 10..=365 * 24 * 60;

    fn is_normal(&self) -> bool {
        *self == Self::default()
    }

    pub fn minutes(&self, severity: Severity) -> u32 {
        [self.low, self.medium, self.high, self.critical][severity as usize]
    }

    /// Cuánto dura, en milisegundos; `None` = definitivo.
    pub fn lasts(&self, severity: Severity) -> Option<u64> {
        let minutes = self.minutes(severity);
        (minutes != Self::FOREVER).then(|| u64::from(minutes) * MINUTE)
    }

    /// Lo mismo para quien ya cayó `again` veces: sube un nivel cada vez, sin pasar de `High`. Repetir no lo vuelve
    /// definitivo ni lo acorta: detrás de una IP de celular o de oficina hay más gente.
    pub fn repeated(&self, severity: Severity, again: usize) -> Option<u64> {
        let first = self.lasts(severity)?;
        let steps = [Severity::Low, Severity::Medium, Severity::High];
        let above = steps.iter().skip(severity as usize + 1).take(again);
        Some(above.filter_map(|s| self.lasts(*s)).fold(first, u64::max))
    }
}

/// Lo que el proyecto le hace a cada petición y a cada respuesta.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Code {
    pub text: String,
    pub on: bool,
    pub at: u64,
}

/// Una regla escrita en el panel (`scripts.rs`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Custom {
    pub id: String,
    pub name: String,
    pub code: String,
    /// Las condiciones de donde el panel sacó el código; `null` si se escribió a mano
    pub conditions: serde_json::Value,
    /// También a los de confianza: para pausar algo de verdad
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub trusted: bool,
    pub mode: Mode,
    pub at: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    /// Como la carpeta de arriba; si ninguna dice nada, todos
    #[default]
    All,
    /// Todos, aunque la carpeta de arriba sea solo de unos grupos
    Open,
    /// Solo los grupos de `RouteSettings::groups` y quien tenga confianza total
    Trusted,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RouteSettings {
    /// Peticiones por minuto a esta ruta, de una IP o de quien diga `flood_by`
    pub limit: Option<u32>,
    pub access: Access,
    /// Apagada: nadie entra, ni los de confianza, y la app no se entera
    pub off: bool,
    /// Ids de los grupos que entran con `Access::Trusted`
    pub groups: Vec<String>,
    /// `None` = como el proyecto
    pub mode: Option<Mode>,
    pub body: Option<Mode>,
    /// Lo que no se le revisa (`rules::skippable`)
    pub skip: Vec<String>,
    /// Aquí vale la regla `rules::RACE`: una a la vez
    pub single: bool,
    /// Menos para las cuentas que la app deja mandar varias (`limits.parallel`)
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub parallel: bool,
    /// Lo que puede medir el cuerpo aquí, en MB. Con él vale siempre, esté como esté la regla `rules::SIZE`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_mb: Option<u32>,
    /// Los únicos tipos de contenido que recibe (`body::KINDS`); vacío = cualquiera
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub accepts: Vec<String>,
    /// Solo entran las cuentas de estos clientes (el `customerId` que da la app); vacío = todos
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub customers: Vec<String>,
    /// Cuáles de sus propios límites bloquean a quien no los cumple (`rules::ROUTE_LIMITS`); los demás solo rechazan
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub block: Vec<String>,
    /// Avisa cuando en una hora recibe tantas veces lo normal; sin él, no avisa
    #[serde(skip_serializing_if = "Option::is_none")]
    pub surge: Option<u32>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct Traffic {
    pub requests: u64,
    pub stopped: u64,
    pub attacks: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// Ya se separó "Rechazar" de "Bloquear" (`Store::split`)
    pub split: bool,
    /// Ya se separó lo de cada herramienta de "Operadores" (`Store::tools`)
    pub tools: bool,
    /// Ya se decidió qué pasa con los proyectos de antes de que el cuerpo se rechazara de fábrica (`Store::keep_body`)
    pub firm: bool,
    pub blocks: Vec<Block>,
    pub accounts: Vec<AccountBlock>,
    pub trusted_accounts: Vec<AccountTrust>,
    pub alerts: alerts::Settings,
    pub trusted: Vec<Trusted>,
    pub groups: Vec<Group>,
    pub apps: HashMap<String, AppSettings>,
    /// Id del ataque → su caso
    pub cases: BTreeMap<u64, Case>,
    /// Bloqueos previos de cada red: el siguiente dura más
    pub incidences: HashMap<String, (u32, u64)>,
    /// hora → proyecto → tráfico
    pub traffic: BTreeMap<u64, HashMap<String, Traffic>>,
}

pub struct Store {
    dir: PathBuf,
    pub state: State,
    /// Las redes de un solo cliente, para no recorrer la lista en cada petición
    single: HashMap<IpNet, Vec<usize>>,
    /// Hay redes bloqueadas
    ranges: bool,
    pub events: VecDeque<Event>,
    /// Eventos sin escribir a disco
    pending: Vec<Event>,
    /// Ataques y bloqueos cuya actividad falta guardar (`activity.rs`)
    audits: Vec<Audit>,
    /// Ataques por avisar (`alerts.rs`)
    pub news: News,
    next_id: u64,
    dirty: bool,
}

impl Store {
    pub fn open(dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let state = match fs::read(dir.join("state.json")) {
            // un estado ilegible detiene el arranque: seguir borraría los bloqueos (nginx deja pasar mientras tanto)
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("state.json: {e}"))?,
            Err(_) => State {
                firm: true,
                ..State::default()
            },
        };
        let since = now().saturating_sub(KEEP);
        let text = fs::read_to_string(dir.join("events.jsonl")).unwrap_or_default();
        let mut events: VecDeque<Event> = text
            .lines()
            .filter_map(|l| serde_json::from_str::<Event>(l).ok())
            .filter(|e| e.at >= since)
            .collect();
        while events.len() > MAX_EVENTS {
            events.pop_front();
        }
        let next_id = events.back().map_or(1, |e| e.id + 1);
        let news = News::known(events.iter());
        let mut store = Self {
            news,
            dir: dir.into(),
            state,
            single: HashMap::new(),
            ranges: false,
            events,
            pending: vec![],
            audits: vec![],
            next_id,
            dirty: true,
        };
        store.compact().map_err(|e| e.to_string())?;
        store.split();
        store.tools();
        store.sweep();
        Ok(store)
    }

    /// Lo guardado como "Bloquear" donde solo se rechazaba pasa a "Rechazar", una vez: actualizar no deja a nadie más por
    /// fuera.
    fn split(&mut self) {
        if std::mem::replace(&mut self.state.split, true) {
            return;
        }
        for own in self.state.apps.values_mut() {
            for (id, mode) in &mut own.rules {
                if *mode == Mode::Block && rules::only_denied(id) {
                    *mode = Mode::Deny;
                }
            }
        }
    }

    /// Antes, lo que se detectaba en el cuerpo solo se registraba de fábrica. Quien ya estaba sigue así, una vez:
    /// actualizar no le rechaza nada a su app. Cambiarlo es decisión suya, en Reglas.
    pub fn keep_body(&mut self, apps: &[crate::config::App]) {
        if std::mem::replace(&mut self.state.firm, true) {
            return;
        }
        for app in apps.iter().filter(|a| a.body.is_none()) {
            let own = self.state.apps.entry(app.id.clone()).or_default();
            own.body.get_or_insert(Mode::Monitor);
        }
        self.dirty = true;
    }

    /// Una ruta que no revisaba "Operadores" tampoco revisa lo de Mongo, que salió de ahí, ni lo de las demás
    /// herramientas: recibe código a propósito.
    fn tools(&mut self) {
        if std::mem::replace(&mut self.state.tools, true) {
            return;
        }
        for own in self.state.apps.values_mut() {
            for route in own.routes.values_mut() {
                if !route.skip.iter().any(|k| k == "operator") {
                    continue;
                }
                for kind in rules::TOOLS.map(kind_name) {
                    if !route.skip.contains(&kind) {
                        route.skip.push(kind);
                    }
                }
            }
        }
    }

    pub fn reindex(&mut self) {
        self.dirty = true;
        self.single.clear();
        self.ranges = false;
        for (i, b) in self.state.blocks.iter().enumerate() {
            if ip::is_single(&b.net) {
                self.single.entry(b.net).or_default().push(i);
            } else {
                self.ranges = true;
            }
        }
    }

    /// Quita lo vencido. Cada minuto.
    pub fn sweep(&mut self) {
        let (now, s) = (now(), &mut self.state);
        s.blocks.retain(|b| b.until.is_none_or(|u| u > now));
        s.accounts.retain(|b| b.until.is_none_or(|u| u > now));
        s.trusted.retain(|t| t.until.is_none_or(|u| u > now));
        for t in &mut s.trusted {
            t.used.get_or_insert(now);
        }
        self.news.sweep(now);
        // con todo como el proyecto no es un ajuste: el panel la marcaría sin tener nada
        for own in s.apps.values_mut() {
            own.routes.retain(|_, r| *r != RouteSettings::default());
        }
        s.incidences.retain(|_, (_, last)| now - *last < KEEP);
        s.traffic = s.traffic.split_off(&(now.saturating_sub(KEEP) / HOUR));
        while self.events.front().is_some_and(|e| now - e.at > KEEP) {
            self.events.pop_front();
        }
        // sin su ataque no sirve, y el id se podría repetir
        let kept: HashSet<u64> = if self.state.cases.is_empty() {
            HashSet::new()
        } else {
            self.events.iter().map(|e| e.id).collect()
        };
        self.state.cases.retain(|id, _| kept.contains(id));
        self.release(None);
        self.reindex();
    }

    pub fn block_of(&mut self, client: &IpNet, app: &str) -> Option<&mut Block> {
        let now = now();
        let applies = |b: &Block| {
            b.until.is_none_or(|u| u > now) && b.scope.as_deref().is_none_or(|s| s == app)
        };
        let blocks = &mut self.state.blocks;
        let single = self.single.get(client).into_iter().flatten();
        let mut found = single.copied().find(|i| applies(&blocks[*i]));
        if found.is_none() && self.ranges {
            found = blocks
                .iter()
                .position(|b| !ip::is_single(&b.net) && b.net.contains(client) && applies(b));
        }
        blocks.get_mut(found?)
    }

    /// El bloqueo de la cuenta, por su usuario o por su cliente.
    pub fn account_block(&mut self, app: &str, who: &Who) -> Option<&mut AccountBlock> {
        let now = now();
        let accounts = self.state.accounts.iter_mut();
        accounts
            .filter(|b| {
                b.app == app && b.by.id(who) == Some(&b.id) && b.until.is_none_or(|u| u > now)
            })
            // con su usuario y su cliente bloqueados manda el que también cierra las IP
            .max_by_key(|b| b.ips)
    }

    pub fn block_account(&mut self, block: AccountBlock) {
        self.state
            .accounts
            .retain(|b| !b.is(&block.app, block.by, &block.id));
        self.distrust_account(&block.app, block.by, &block.id);
        self.state.accounts.push(block);
        self.dirty = true;
    }

    /// Deja por fuera la cuenta que usa una IP bloqueada, mientras dure ese bloqueo. Con su usuario si se sabe, y si no
    /// con su cliente: por uno no cae toda una empresa, salvo que el proyecto lo pida.
    pub fn shut_with(
        &mut self,
        app: &str,
        who: &Who,
        reach: Reach,
        net: IpNet,
        until: Option<u64>,
    ) {
        let order = match reach {
            Reach::User => [By::User, By::Customer],
            Reach::Customer => [By::Customer, By::User],
        };
        let known = order
            .into_iter()
            .find_map(|by| Some((by, by.id(who)?.clone())));
        let Some((by, id)) = known else { return };
        if self.is_trusted_account(app, who) {
            return;
        }
        self.dirty = true;
        if let Some(old) = self.state.accounts.iter_mut().find(|b| b.is(app, by, &id)) {
            // la que alguien bloqueó a mano queda como la dejó
            if !old.nets.is_empty() {
                if !old.nets.contains(&net) {
                    old.nets.push(net);
                }
                old.until = old.until.zip(until).map(|(a, b)| a.max(b));
            }
            return;
        }
        if self.state.accounts.len() >= MAX_ACCOUNTS {
            return;
        }
        self.state.accounts.push(AccountBlock {
            app: app.into(),
            by,
            id,
            name: by.name(who).cloned(),
            note: String::new(),
            at: now(),
            until,
            ips: false,
            hits: 0,
            nets: vec![net],
            own: false,
        });
    }

    /// Deja entrar las cuentas que cayeron por una IP que ya no está bloqueada. `freed` = la que alguien dejó entrar;
    /// `None` = solo venció, y eso no le quita a una cuenta lo que se ganó ella.
    fn release(&mut self, freed: Option<&IpNet>) {
        let State {
            accounts, blocks, ..
        } = &mut self.state;
        accounts.retain_mut(|a| {
            if a.nets.is_empty() {
                return true;
            }
            let (app, own) = (&a.app, a.own);
            a.nets.retain(|net| {
                let held = |b: &Block| b.net == *net && b.scope.as_ref().is_none_or(|s| s == app);
                own && !freed.is_some_and(|f| f.contains(net)) || blocks.iter().any(held)
            });
            !a.nets.is_empty()
        });
    }

    /// Confiar también la deja entrar si estaba bloqueada.
    pub fn trust_account(&mut self, trust: AccountTrust) {
        self.unblock_account(&trust.app, trust.by, &trust.id);
        self.distrust_account(&trust.app, trust.by, &trust.id);
        self.state.trusted_accounts.push(trust);
    }

    pub fn distrust_account(&mut self, app: &str, by: By, id: &str) {
        self.state
            .trusted_accounts
            .retain(|t| t.app != app || t.by != by || t.id != id);
        self.dirty = true;
    }

    /// ¿Hay cuentas de confianza en el proyecto?
    pub fn trusts_accounts(&self, app: &str) -> bool {
        self.state.trusted_accounts.iter().any(|t| t.app == app)
    }

    /// Un usuario bloqueado no entra aunque su cliente sea de confianza.
    pub fn is_trusted_account(&mut self, app: &str, who: &Who) -> bool {
        let mut mine = self.state.trusted_accounts.iter();
        mine.any(|t| t.app == app && t.by.id(who) == Some(&t.id))
            && self.account_block(app, who).is_none()
    }

    /// Y las IP que cayeron por ella.
    pub fn unblock_account(&mut self, app: &str, by: By, id: &str) {
        self.state.accounts.retain(|b| !b.is(app, by, id));
        let key = AccountBlock::key(by, id);
        self.state.blocks.retain(|b| {
            b.scope.as_deref() != Some(app) || b.account.as_deref() != Some(key.as_str())
        });
        self.reindex();
    }

    /// Anota los datos que manda la app. Casi siempre ya estaban.
    pub fn learn(&mut self, app: &str, fields: &[String]) {
        let known = self.state.apps.get(app).map(|o| &o.fields);
        if fields
            .iter()
            .all(|f| known.is_some_and(|k| k.contains(f) || k.len() >= 100))
        {
            return;
        }
        let own = self.state.apps.entry(app.into()).or_default();
        own.fields.extend(fields.iter().cloned());
        self.dirty = true;
    }

    pub fn is_trusted(&self, client: &IpNet, app: &str) -> bool {
        self.state
            .trusted
            .iter()
            .any(|t| t.net.contains(client) && t.serves(app))
            || self
                .state
                .groups
                .iter()
                .any(|g| g.full && g.serves(app) && g.has(client))
    }

    /// Anota que entró una de confianza. Una vez por hora: no hace falta guardar por cada solicitud.
    pub fn saw(&mut self, client: &IpNet, app: &str) {
        let now = now();
        for t in &mut self.state.trusted {
            if t.used.is_none_or(|u| now.saturating_sub(u) >= HOUR)
                && t.net.contains(client)
                && t.serves(app)
            {
                t.used = Some(now);
                self.dirty = true;
            }
        }
    }

    /// ¿Está en alguno de estos grupos?
    pub fn in_groups(&self, client: &IpNet, app: &str, ids: &[String]) -> bool {
        self.state
            .groups
            .iter()
            .any(|g| ids.contains(&g.id) && g.serves(app) && g.has(client))
    }

    /// Las rutas que lo pedían quedan solo para los demás grupos: nunca se abren a todos.
    pub fn remove_group(&mut self, id: &str) {
        self.state.groups.retain(|g| g.id != id);
        for own in self.state.apps.values_mut() {
            for route in own.routes.values_mut() {
                route.groups.retain(|g| g != id);
            }
        }
        self.dirty = true;
    }

    pub fn block(&mut self, block: Block) {
        self.audits.push(Audit {
            net: block.net,
            at: block.at,
            block: true,
        });
        self.state
            .blocks
            .retain(|b| b.net != block.net || b.scope != block.scope);
        self.state.blocks.push(block);
        self.reindex();
    }

    /// La cuenta bloqueada volvió a atacar: queda hasta `until`, le pase lo que le pase a la IP.
    pub fn lengthen_account(&mut self, app: &str, who: &Who, until: Option<u64>) {
        if let Some(block) = self.account_block(app, who) {
            (block.until, block.own) = (until, true);
            self.dirty = true;
        }
    }

    /// La IP bloqueada volvió a atacar: queda hasta `until`, y con ella las cuentas que cayeron por su culpa. Lo que
    /// alguien bloqueó a mano conserva su motivo. De un rango solo cambia la que atacó.
    pub fn lengthen(&mut self, new: Block) {
        let Some(old) = self.block_of(&new.net, &new.app).cloned() else {
            return;
        };
        let same = old.net == new.net;
        let mut block = Block {
            hits: old.hits,
            // afuera de donde ya estaba solo llega lo que vale en todos
            scope: old.scope.clone().and(new.scope.clone()),
            ..new
        };
        if same {
            block.at = old.at;
            if old.kind == crate::rules::MANUAL {
                (block.rule, block.kind, block.detail) = (old.rule, old.kind, old.detail);
            }
            let blocks = &mut self.state.blocks;
            blocks.retain(|b| b.net != old.net || b.scope != old.scope);
            for a in &mut self.state.accounts {
                let here = block.scope.as_ref().is_none_or(|s| *s == a.app);
                if here && a.nets.contains(&block.net) {
                    a.until = a.until.zip(block.until).map(|(a, b)| a.max(b));
                }
            }
        }
        self.block(block);
    }

    /// Quita lo que no la deja entrar a `app`.
    pub fn unblock(&mut self, net: &IpNet, app: &str) -> bool {
        let before = self.state.blocks.len();
        self.state
            .blocks
            .retain(|b| b.net != *net || b.scope.as_deref().is_some_and(|s| s != app));
        self.release(Some(net));
        self.reindex();
        before != self.state.blocks.len()
    }

    /// Confiar también levanta lo que la tenga bloqueada en el mismo alcance. De una que ya estaba solo cambia la nota y
    /// hasta cuándo.
    pub fn trust(&mut self, net: IpNet, scope: Option<String>, note: String, until: Option<u64>) {
        self.state
            .blocks
            .retain(|b| !net.contains(&b.net) || (scope.is_some() && b.scope != scope));
        let mut old = self.state.trusted.iter_mut();
        if let Some(old) = old.find(|t| t.net == net && t.scope == scope) {
            (old.note, old.until) = (note, until);
        } else {
            self.state.trusted.push(Trusted {
                net,
                scope,
                note,
                at: now(),
                until,
                used: Some(now()),
            });
        }
        self.release(Some(&net));
        self.reindex();
    }

    pub fn distrust(&mut self, net: &IpNet, app: &str) {
        self.state
            .trusted
            .retain(|t| t.net != *net || t.scope.as_deref().is_some_and(|s| s != app));
        self.dirty = true;
    }

    /// Anota que cayó, y dice cuántas veces había caído ya en los últimos 30 días.
    pub fn fell(&mut self, net: &IpNet) -> usize {
        let entry = self
            .state
            .incidences
            .entry(net.to_string())
            .or_insert((0, 0));
        *entry = (entry.0 + 1, now());
        self.dirty = true;
        entry.0.saturating_sub(1) as usize
    }

    pub fn count(&mut self, app: &str, stopped: bool, attack: bool) {
        let hour = self.state.traffic.entry(now() / HOUR).or_default();
        if !hour.contains_key(app) {
            hour.insert(app.into(), Traffic::default());
        }
        if let Some(t) = hour.get_mut(app) {
            t.requests += 1;
            t.stopped += u64::from(stopped);
            t.attacks += u64::from(attack);
        }
        self.dirty = true;
    }

    /// Desde cuándo están todos los ataques de un proyecto: los más viejos se sueltan al llenarse.
    pub fn known_since(&self, app: &str) -> u64 {
        let seen = self
            .state
            .traffic
            .iter()
            .find(|(_, apps)| apps.contains_key(app));
        let full = self.events.len() >= MAX_EVENTS;
        let first = self.events.front().filter(|_| full).map_or(0, |e| e.at);
        seen.map_or(u64::MAX, |(hour, _)| hour * HOUR).max(first)
    }

    pub fn push(&mut self, mut event: Event) {
        event.id = self.next_id;
        self.next_id += 1;
        self.news.add(&self.state.alerts, &event);
        if self.events.len() >= MAX_EVENTS {
            self.events.pop_front();
        }
        if let Some(net) = ip::parse_net(&event.ip) {
            self.audits.push(Audit {
                net,
                at: event.at,
                block: false,
            });
        }
        self.pending.push(event.clone());
        self.events.push_back(event);
    }

    pub fn take_audits(&mut self) -> Vec<Audit> {
        std::mem::take(&mut self.audits)
    }

    pub fn touch(&mut self) {
        self.dirty = true;
    }

    /// Lo que falta escribir: se arma con el candado y se escribe sin él.
    pub fn take_unsaved(&mut self) -> Unsaved {
        let state = std::mem::take(&mut self.dirty)
            .then(|| serde_json::to_vec(&self.state).unwrap_or_default());
        Unsaved {
            dir: self.dir.clone(),
            state,
            events: std::mem::take(&mut self.pending),
        }
    }

    /// Reescribe los eventos sin los vencidos (al arrancar).
    fn compact(&self) -> std::io::Result<()> {
        let lines: String = self.events.iter().map(|e| line(e)).collect();
        replace(&self.dir.join("events.jsonl"), lines.as_bytes())
    }
}

pub struct Unsaved {
    dir: PathBuf,
    state: Option<Vec<u8>>,
    events: Vec<Event>,
}

impl Unsaved {
    pub fn save(self) -> std::io::Result<()> {
        if let Some(state) = self.state.filter(|s| !s.is_empty()) {
            replace(&self.dir.join("state.json"), &state)?;
        }
        if !self.events.is_empty() {
            let lines: String = self.events.iter().map(line).collect();
            let mut file = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.dir.join("events.jsonl"))?;
            file.write_all(lines.as_bytes())?;
        }
        Ok(())
    }
}

fn line(event: &Event) -> String {
    serde_json::to_string(event).unwrap_or_default() + "\n"
}

/// Escribe al lado y renombra: un corte a mitad no deja el archivo roto.
pub fn replace(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let temp = path.with_extension("tmp");
    fs::write(&temp, bytes)?;
    fs::rename(temp, path)
}

pub fn kind_name(kind: Kind) -> String {
    format!("{kind:?}").to_lowercase()
}

pub fn part_name(part: Part) -> String {
    format!("{part:?}").to_lowercase()
}
