//! Avisos por correo de los ataques nuevos. El WAF no sale a internet: deja el aviso en `<data_dir>/outbox`, lo lleva
//! `waf connect` y lo manda el cloud, al correo de la cuenta. Dice qué pasó, desde dónde, contra qué ruta y cómo terminó;
//! nunca lo que mandaron, que puede traer datos personales, ni de quién era la sesión.

use crate::{
    engine::Engine,
    ip, rules,
    store::{Action, DAY, Event, MINUTE, replace},
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use std::{collections::HashMap, fs, path::Path};

/// Entre un correo y otro: lo que llegue mientras tanto va junto en el siguiente.
const EVERY: u64 = 10 * MINUTE;
/// Los que se detallan en un correo; de los demás se dice cuántos son.
const SHOWN: usize = 20;
/// De cada cosa, los que se cuentan uno por uno.
const EACH: usize = 5;
/// Lo que se escoge en el panel.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Antes era la lista de correos (`to`)
    #[serde(alias = "to", deserialize_with = "on")]
    pub on: bool,
    /// También los escaneos de rutas: llegan todo el día a cualquier dominio
    pub all: bool,
    /// Proyectos sin avisos
    pub off: Vec<String>,
}

fn on<'de, D: Deserializer<'de>>(from: D) -> Result<bool, D::Error> {
    Ok(match Value::deserialize(from)? {
        Value::Array(list) => !list.is_empty(),
        other => other == true,
    })
}

impl Settings {
    /// ¿Vale la pena avisar de esto? De Tor, VPN, países y bots nunca: son visitas, no ataques.
    fn wants(&self, e: &Event) -> bool {
        if !self.on || self.off.contains(&e.app) {
            return false;
        }
        match e.kind.as_str() {
            "sqli" | "rce" | "traversal" | "operator" | "xss" | "tool" | "mongo" | "redis"
            | "elastic" => true,
            "file" => e.action != Action::Monitored,
            "flood" => e.action == Action::Blocked,
            // cada uno sale una sola vez
            "fields" | rules::SURGE => true,
            "custom" | "behavior" => e.action != Action::Monitored,
            // un doble toque lo hace cualquiera
            "identity" => {
                e.rule == rules::TOKENS
                    || (self.all && e.rule == rules::RACE && e.action != Action::Monitored)
            }
            "errors" => e.action == Action::Blocked,
            // de lo mucho que pasa ahí, solo lo que vale la pena
            "honeypot" => e.rule != rules::BAIT,
            "graphql" | "probe" | "scan" => self.all,
            _ => false,
        }
    }
}

/// Lo que falta avisar.
#[derive(Default)]
pub struct News {
    /// (proyecto, IP, tipo) → la última vez: lo mismo no se repite en un día
    told: HashMap<(String, String, String), u64>,
    waiting: Vec<Event>,
    more: usize,
    last: u64,
}

impl News {
    /// Al arrancar: lo que ya pasó no es nuevo.
    pub fn known<'a>(events: impl Iterator<Item = &'a Event>) -> Self {
        let told = events.map(|e| (key(e), e.at)).collect();
        Self {
            told,
            ..Self::default()
        }
    }

    pub fn add(&mut self, settings: &Settings, e: &Event) {
        if !settings.wants(e) {
            return;
        }
        let before = self.told.insert(key(e), e.at);
        if before.is_some_and(|at| e.at.saturating_sub(at) < DAY) {
            return;
        }
        if self.waiting.len() < SHOWN {
            self.waiting.push(e.clone());
        } else {
            self.more += 1;
        }
    }

    pub fn sweep(&mut self, now: u64) {
        self.told.retain(|_, at| now.saturating_sub(*at) < DAY);
    }

    /// Lo que ya se puede mandar: el primero sale de una vez, los que siguen esperan.
    pub fn take(&mut self, now: u64) -> Option<(Vec<Event>, usize)> {
        if self.waiting.is_empty() || now.saturating_sub(self.last) < EVERY {
            return None;
        }
        self.last = now;
        Some((
            std::mem::take(&mut self.waiting),
            std::mem::take(&mut self.more),
        ))
    }
}

fn key(e: &Event) -> (String, String, String) {
    // que use una llave señuelo no queda tapado por algo nuevo que mandó antes
    let kind = if e.kind == rules::HONEYPOT {
        &e.rule
    } else {
        &e.kind
    };
    // esta no es de una IP: la ruta ya espera unas horas entre una y otra
    if e.kind == rules::SURGE {
        return (
            e.app.clone(),
            format!("{} {}", e.method, e.path),
            e.at.to_string(),
        );
    }
    (e.app.clone(), e.ip.clone(), kind.clone())
}

fn name_of(e: &Event) -> String {
    match e.kind.as_str() {
        // el nombre que le puso el equipo dice más que el tipo
        "custom" => format!("Regla propia: {}", e.rule),
        // dice la ruta y los números: los puso Garita
        rules::SURGE => e.sample.clone(),
        _ => what(e).into(),
    }
}

fn what(e: &Event) -> &'static str {
    match e.kind.as_str() {
        "sqli" => "Inyección SQL",
        "rce" => "Ejecución remota",
        "traversal" => "Salir de la carpeta",
        "operator" => "Operadores",
        "xss" => "XSS",
        "mongo" => "MongoDB",
        "graphql" => "GraphQL",
        "redis" => "Redis",
        "elastic" => "Elasticsearch",
        "errors" => "Muchos errores",
        "behavior" => "Comportamiento raro",
        "tool" => "Herramienta de ataque",
        "file" => "Archivo peligroso",
        "flood" => "Exceso de solicitudes",
        "custom" => "Regla propia",
        "fields" => "Campo que una ruta nunca había recibido",
        rules::SURGE => "Una ruta recibe más de lo normal",
        "identity" if e.rule == rules::RACE => "Solicitudes a la vez",
        "identity" => "Prueba de tokens",
        "scan" => "Rutas a ciegas",
        "honeypot" if e.rule == rules::DECOY => "Usaron una llave señuelo del honeypot",
        "honeypot" => "Algo nuevo en el honeypot",
        _ => "Escaneo de rutas",
    }
}

fn result(action: Action) -> &'static str {
    match action {
        Action::Blocked => "IP bloqueada",
        Action::Denied => "Rechazado",
        Action::Monitored => "Pasó: solo se registró",
    }
}

/// Lo nuevo de un proyecto, junto si es lo mismo.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Line {
    pub app: String,
    pub name: String,
    pub what: String,
    pub result: String,
    pub count: usize,
    // lo de aquí abajo no lo manda un agente de antes de la 1.13.0
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub action: Option<Action>,
    #[serde(default)]
    pub hits: Vec<Hit>,
}

/// Uno de los ataques de una línea.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Hit {
    pub ip: String,
    /// `Ámsterdam, NL`
    pub place: String,
    pub method: String,
    pub path: String,
    /// Las veces que se detuvo a esa IP en ese proyecto en el último día, y esta
    pub tries: usize,
    /// Venía con una sesión de alguien
    pub signed: bool,
    pub block: Option<Ban>,
}

/// Cómo quedó bloqueada la IP.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ban {
    /// Días; `None` = hasta que alguien la quite
    pub days: Option<u64>,
    /// Si dura menos de un día; un agente anterior a la 1.18.0 no lo dice
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minutes: Option<u64>,
    /// En todos los proyectos del servidor
    pub all: bool,
}

/// Qué tan grave es, de más a menos.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Un ataque de los serios llegó a la app
    Grave,
    /// No se sabe solo con esto: alguien debe mirarlo
    Review,
    /// Garita lo detuvo
    Stopped,
}

impl Line {
    /// `None` si lo mandó un agente que no dice lo suficiente.
    pub fn level(&self) -> Option<Level> {
        let passed = self.action? == Action::Monitored;
        let serious = matches!(
            self.kind.as_str(),
            "sqli" | "rce" | "traversal" | "operator" | "mongo" | "redis" | "elastic"
        ) || self.rule == rules::DECOY;
        // una cuenta de verdad atacando, o una llave que alguien se llevó: aunque se detuvo, no es un bot más
        let odd = matches!(
            self.kind.as_str(),
            "fields" | rules::SURGE | "identity" | "behavior"
        ) || self.rule == rules::DECOY
            || self.hits.iter().any(|h| h.signed);
        Some(match (passed, serious) {
            (true, true) => Level::Grave,
            (true, false) => Level::Review,
            _ if odd => Level::Review,
            _ => Level::Stopped,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Alert {
    pub lines: Vec<Line>,
    /// Los que no se cuentan arriba
    pub more: usize,
}

/// El aviso pendiente, si lo hay.
pub fn due(engine: &Engine, now: u64) -> Option<Alert> {
    let (events, more) = {
        let mut store = engine.store();
        let found = store.news.take(now)?;
        if !store.state.alerts.on {
            return None;
        }
        found
    };
    let mut lines: Vec<Line> = vec![];
    for e in &events {
        let (what, result) = (name_of(e), result(e.action));
        let same = |l: &Line| l.app == e.app && l.what == what && l.result == result;
        let at = lines.iter().position(same).unwrap_or_else(|| {
            let app = engine.config.apps.iter().find(|a| a.id == e.app);
            lines.push(Line {
                app: e.app.clone(),
                name: app.map_or(&e.app, |a| &a.name).clone(),
                what,
                result: result.into(),
                count: 0,
                kind: e.kind.clone(),
                rule: e.rule.clone(),
                action: Some(e.action),
                hits: vec![],
            });
            lines.len() - 1
        });
        lines[at].count += 1;
        if lines[at].hits.len() < EACH {
            let hit = hit(engine, e, now);
            lines[at].hits.push(hit);
        }
    }
    Some(Alert { lines, more })
}

fn hit(engine: &Engine, e: &Event, now: u64) -> Hit {
    let net = ip::parse_net(&e.ip);
    let place = net.and_then(|n| engine.geo.find(n.addr()));
    let place = place.map(|p| match p.city.as_str() {
        "" => p.cc,
        city => format!("{city}, {}", p.cc),
    });
    let mut store = engine.store();
    let recent = store.events.iter().rev();
    let recent = recent.take_while(|x| now.saturating_sub(x.at) < DAY);
    let tries = recent.filter(|x| {
        x.app == e.app && x.ip == e.ip && x.action != Action::Monitored || x.id == e.id
    });
    let tries = tries.count();
    let block = net.and_then(|n| {
        let b = store.block_of(&n, &e.app)?;
        let lasts = b.until.map(|u| u.saturating_sub(b.at));
        Some(Ban {
            days: lasts.map(|ms| (ms + DAY / 2) / DAY),
            minutes: lasts.filter(|ms| *ms < DAY).map(|ms| ms / MINUTE),
            all: b.scope.is_none(),
        })
    });
    Hit {
        ip: e.ip.clone(),
        place: place.unwrap_or_default(),
        method: e.method.clone(),
        path: crate::stats::clip(&e.path, 120),
        tries,
        signed: e.who.is_some(),
        block,
    }
}

/// Lo deja para que lo recoja `waf connect`.
pub fn send(dir: &Path, now: u64, alert: &Alert) -> std::io::Result<()> {
    let out = dir.join("outbox");
    fs::create_dir_all(&out)?;
    replace(
        &out.join(format!("{now}.json")),
        &serde_json::to_vec(alert)?,
    )
}

/// Anota cómo le fue al último.
pub fn note(dir: &Path, now: u64, error: Option<&str>) -> std::io::Result<()> {
    let text = format!("{} {}", now / 1000, error.unwrap_or("ok"));
    replace(&dir.join("mail.status"), text.as_bytes())
}

/// Cómo le fue al último: `{at, error}`.
pub fn last(dir: &Path) -> Value {
    let text = fs::read_to_string(dir.join("mail.status")).unwrap_or_default();
    let (at, said) = text.trim().split_once(' ').unwrap_or_default();
    match at.parse::<u64>() {
        Ok(at) => json!({ "at": at * 1000, "error": (said != "ok").then_some(said) }),
        Err(_) => Value::Null,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(kind: &str, ip: &str, at: u64, action: Action) -> Event {
        serde_json::from_value(json!({ "id": 1, "at": at, "app": "a", "ip": ip, "method": "GET", "path": "/x", "agent": "", "rule": "r", "kind": kind, "where": "path", "sample": "", "action": action })).unwrap()
    }

    #[test]
    fn avisa_una_vez_y_junta_lo_demas() {
        let me = Settings {
            on: true,
            ..Settings::default()
        };
        let (mut news, t) = (News::default(), 100 * DAY);
        fn bad(ip: &str, at: u64) -> Event {
            event("sqli", ip, at, Action::Denied)
        }
        news.add(&me, &bad("1.1.1.1", t));
        assert_eq!(news.take(t).unwrap().0.len(), 1);
        // lo mismo no se repite; otra IP espera al siguiente correo
        news.add(&me, &bad("1.1.1.1", t + 1));
        news.add(&me, &bad("2.2.2.2", t + 1));
        assert!(news.take(t + MINUTE).is_none());
        assert_eq!(news.take(t + EVERY).unwrap().0[0].ip, "2.2.2.2");
        for i in 0..25 {
            let ip = format!("3.3.3.{i}");
            news.add(&me, &bad(&ip, t + EVERY));
        }
        let (shown, more) = news.take(t + 2 * EVERY).unwrap();
        assert_eq!((shown.len(), more), (SHOWN, 5));
        // lo que ya estaba al arrancar tampoco es nuevo
        let old = [bad("4.4.4.4", t)];
        let mut news = News::known(old.iter());
        news.add(&me, &bad("4.4.4.4", t + 5));
        assert!(news.take(t + 5).is_none());
        news.add(&me, &bad("4.4.4.4", t + 2 * DAY));
        assert!(news.take(t + 2 * DAY).is_some());
    }

    #[test]
    fn que_tan_grave() {
        let line = |kind: &str, action, signed| Line {
            app: "a".into(),
            name: "A".into(),
            what: "x".into(),
            result: "x".into(),
            count: 1,
            kind: kind.into(),
            rule: "r".into(),
            action,
            hits: vec![Hit {
                signed,
                ..Hit::default()
            }],
        };
        let of = |kind, action, signed| line(kind, Some(action), signed).level();
        assert_eq!(of("sqli", Action::Monitored, false), Some(Level::Grave));
        assert_eq!(of("xss", Action::Monitored, false), Some(Level::Review));
        assert_eq!(of("fields", Action::Monitored, false), Some(Level::Review));
        assert_eq!(of("sqli", Action::Blocked, false), Some(Level::Stopped));
        // la misma, desde la sesión de alguien
        assert_eq!(of("sqli", Action::Denied, true), Some(Level::Review));
        assert!(Level::Grave < Level::Review && Level::Review < Level::Stopped);
        // el aviso de un agente de antes se entiende igual
        let old = r#"{"lines":[{"app":"a","name":"A","what":"XSS","result":"Rechazado","count":2}],"more":0}"#;
        let old: Alert = serde_json::from_str(old).unwrap();
        assert_eq!((old.lines[0].count, old.lines[0].level()), (2, None));
    }

    #[test]
    fn solo_lo_que_importa() {
        let mut s = Settings::default();
        let sql = event("sqli", "1.1.1.1", 1, Action::Monitored);
        let scan = event("probe", "1.1.1.1", 1, Action::Blocked);
        assert!(!s.wants(&sql));
        s.on = true;
        assert!(s.wants(&sql) && !s.wants(&scan));
        assert!(!s.wants(&event("vpn", "1.1.1.1", 1, Action::Denied)));
        s.all = true;
        assert!(s.wants(&scan));
        s.off = vec!["a".into()];
        assert!(!s.wants(&sql));
    }
}
