//! De quién es cada sesión. Si el proyecto lo pide (`[identity]` en su archivo), el WAF le pregunta a su app con el token
//! y la IP, y guarda la respuesta un rato. El contrato de esa ruta: `docs/identidad.md`.
//!
//! Si la app no contesta, la petición sigue como si no se supiera de quién es, salvo que el proyecto pida rechazarla
//! (`Failure::Reject`).

use crate::{
    config::{App, Config, Identity as Ask, TokenIn},
    stats::clip,
    store::{HOUR, now},
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{HeaderMap, Method, Request, header};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    io::Write,
    net::IpAddr,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use tokio::sync::OnceCell;

/// Con qué demuestra el WAF que es él quien pregunta.
pub const SECRET_HEADER: &str = "x-waf-secret";
/// Cuánto vale una respuesta si la app no dice (`ttlSeconds`), y lo máximo que puede pedir.
const TTL: u64 = 5 * 60_000;
const MAX_TTL: u64 = 6 * HOUR;
/// Un token que no abre ninguna sesión.
const INVALID_TTL: u64 = 60_000;
/// Tras no poder preguntar: cuánto se espera para volver a hacerlo.
const RETRY: u64 = 10_000;
/// Fallas seguidas con que se deja de preguntar por `RETRY`: una app caída no puede demorar cada petición.
const FAILURES: u32 = 3;
/// Respuestas guardadas de cada clase. Quien mande tokens inventados solo llena la de los que no sirven.
const MAX: usize = 50_000;
const MAX_TOKEN: usize = 8192;
const MAX_ANSWER: usize = 64 * 1024;

/// De quién es una petición: lo que se ve en el panel.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Who {
    pub user_id: Option<String>,
    pub user_name: Option<String>,
    pub customer_id: Option<String>,
    pub customer_name: Option<String>,
    pub role: Option<String>,
    /// Del equipo del proyecto
    pub staff: bool,
    pub risk: Option<String>,
    pub risk_reasons: Vec<String>,
}

impl Who {
    /// ¿Alguno de sus datos contiene esto? Sin fijarse en mayúsculas ni tildes.
    pub fn has(&self, q: &str) -> bool {
        let q = plain(q);
        [
            &self.user_id,
            &self.user_name,
            &self.customer_id,
            &self.customer_name,
        ]
        .into_iter()
        .flatten()
        .any(|v| plain(v).contains(&q))
    }
}

/// `Marín` como `marin`.
fn plain(text: &str) -> String {
    let same = |c: char| match c {
        'á' | 'à' | 'ä' | 'â' | 'ã' => 'a',
        'é' | 'è' | 'ë' | 'ê' => 'e',
        'í' | 'ì' | 'ï' | 'î' => 'i',
        'ó' | 'ò' | 'ö' | 'ô' | 'õ' => 'o',
        'ú' | 'ù' | 'ü' | 'û' => 'u',
        'ñ' => 'n',
        'ç' => 'c',
        c => c,
    };
    text.to_lowercase().chars().map(same).collect()
}

/// Un límite de esta cuenta, en vez del general del proyecto.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Cap {
    /// La app no dijo: vale el del proyecto
    #[default]
    General,
    At(u32),
    /// `false`: sin límite
    Never,
}

impl Cap {
    fn read(value: &Value) -> Self {
        match value {
            Value::Bool(false) => Self::Never,
            _ => value
                .as_u64()
                .filter(|n| *n > 0)
                .map_or(Self::General, |n| Self::At(n.min(u32::MAX.into()) as u32)),
        }
    }
}

/// `limits`, en la respuesta de la app.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    /// Peticiones por minuto: de cada IP y de todo el cliente, por aparte
    pub requests: Cap,
    /// Ataques en una hora con que se bloquea la IP
    pub attacks: Cap,
    /// Una integración: manda varias a la vez donde la ruta lo permite, y no espera después de la respuesta
    pub parallel: bool,
}

#[derive(Debug, PartialEq)]
pub struct Account {
    pub who: Arc<Who>,
    /// La app pide no dejarla entrar, y por qué
    pub block: Option<String>,
    /// Peticiones por minuto de todo el cliente, desde cualquier IP
    pub limit: Option<u32>,
    pub limits: Limits,
    /// `request.user` en las reglas propias
    pub shown: Value,
    /// Qué datos mandó la app: con ellos se sabe qué reglas y condiciones ofrecer (`extra.plan` es uno)
    pub fields: Vec<String>,
}

impl Account {
    /// Por quién se cuenta el límite.
    pub fn key(&self) -> String {
        match (&self.who.customer_id, &self.who.user_id) {
            (Some(id), _) => format!("customer {id}"),
            (_, id) => format!("user {}", id.as_deref().unwrap_or("")),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub enum Session {
    /// Sin token, o el proyecto no tiene `[identity]`
    #[default]
    None,
    Valid(Arc<Account>),
    /// El token no abre ninguna sesión
    Invalid,
    /// No se pudo preguntar
    Unknown,
}

impl Session {
    pub fn account(&self) -> Option<&Arc<Account>> {
        match self {
            Self::Valid(account) => Some(account),
            _ => None,
        }
    }

    /// `request.session` en las reglas propias.
    pub fn name(&self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Valid(_) => Some("valid"),
            Self::Invalid => Some("invalid"),
            Self::Unknown => Some("unknown"),
        }
    }
}

type Key = [u8; 32];

#[derive(Clone)]
struct Kept {
    session: Session,
    until: u64,
}

/// Cómo ha ido la ruta de un proyecto desde que arrancó el WAF.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Health {
    pub asked: u64,
    pub failed: u64,
    /// Lleva varias fallas seguidas: ahora mismo no se sabe de quién es cada sesión
    pub failing: bool,
    /// La última falla
    pub message: Option<String>,
    #[serde(skip)]
    streak: u32,
    #[serde(skip)]
    paused: u64,
}

#[derive(Default)]
struct Memory {
    known: HashMap<Key, Kept>,
    invalid: HashMap<Key, Kept>,
    /// Preguntas en camino: varias peticiones con el mismo token esperan la misma respuesta
    asking: HashMap<Key, Arc<OnceCell<Kept>>>,
    health: HashMap<String, Health>,
}

pub struct Identities {
    client: Client<HttpConnector, Full<Bytes>>,
    secrets: HashMap<String, String>,
    memory: Mutex<Memory>,
}

/// Lo que se le manda a la app, listo para enviar desde otra tarea.
struct Question {
    app: String,
    url: String,
    host: String,
    secret: String,
    timeout: Duration,
    body: String,
}

/// El secreto de un proyecto: se crea la primera vez y queda en `<data_dir>/identity/<id>.key`.
fn secret(dir: &Path, app: &str) -> std::io::Result<String> {
    let path = dir.join("identity").join(format!("{app}.key"));
    if let Ok(text) = fs::read_to_string(&path)
        && !text.trim().is_empty()
    {
        return Ok(text.trim().into());
    }
    fs::create_dir_all(dir.join("identity"))?;
    let made = crate::random::<32>();
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)?;
    writeln!(file, "{made}")?;
    Ok(made)
}

/// El token de una petición: el primero que aparezca de los lugares donde lo busca el proyecto.
fn token_of(places: &[TokenIn], headers: &HeaderMap, uri: &str) -> Option<String> {
    let text = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let found = places.iter().find_map(|place| {
        let value = match place {
            TokenIn::Bearer => {
                let (scheme, token) = text("authorization")?.trim().split_once(' ')?;
                scheme.eq_ignore_ascii_case("bearer").then(|| token.into())
            }
            TokenIn::Header(name) => text(name).map(String::from),
            TokenIn::Cookie(name) => headers
                .get_all(header::COOKIE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|v| v.split(';'))
                .filter_map(|pair| pair.trim().split_once('='))
                .find(|(key, _)| key == name)
                .map(|(_, v)| v.trim_matches('"').to_string()),
            TokenIn::Query(name) => uri
                .split_once('?')?
                .1
                .split('&')
                .filter_map(|pair| pair.split_once('='))
                .find(|(key, _)| key == name)
                .map(|(_, v)| {
                    let v = v.replace('+', " ");
                    percent_encoding::percent_decode_str(&v)
                        .decode_utf8_lossy()
                        .into_owned()
                }),
        }?;
        let value = value.trim();
        (!value.is_empty()).then(|| value.to_string())
    })?;
    (found.len() <= MAX_TOKEN).then_some(found)
}

/// La respuesta de la app, suelta o dentro de `data`. Lo opcional que venga mal escrito se ignora.
fn parse(answer: &[u8]) -> Result<(Session, u64), String> {
    let answer: Value =
        serde_json::from_slice(answer).map_err(|_| String::from("La respuesta no es JSON"))?;
    let a = match answer.get("data") {
        Some(data) if data.is_object() => data,
        _ => &answer,
    };
    let ttl = a["ttlSeconds"]
        .as_f64()
        .filter(|s| *s >= 1.0)
        .map(|s| ((s * 1000.0) as u64).min(MAX_TTL));
    match a["found"].as_bool() {
        Some(true) => {}
        Some(false) => {
            let ttl = ttl.unwrap_or(INVALID_TTL).min(INVALID_TTL);
            return Ok((Session::Invalid, ttl));
        }
        None => return Err("La respuesta no dice `found`".into()),
    }
    let text = |name: &str| match &a[name] {
        Value::String(s) if !s.trim().is_empty() => Some(clip(s.trim(), 120)),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    };
    let reasons = a["riskReasons"].as_array().into_iter().flatten();
    let who = Who {
        user_id: text("userId"),
        user_name: text("userName"),
        customer_id: text("customerId"),
        customer_name: text("customerName"),
        role: text("role"),
        staff: a["staff"] == true,
        risk: text("risk"),
        risk_reasons: reasons
            .filter_map(Value::as_str)
            .take(10)
            .map(|r| clip(r, 80))
            .collect(),
    };
    if who.user_id.is_none() && who.customer_id.is_none() {
        return Err("La respuesta no trae `userId` ni `customerId`".into());
    }
    let mut shown = json!(who);
    let said = |v: &Value| match v {
        Value::Null => false,
        Value::Array(list) => !list.is_empty(),
        // `staff: false` también dice algo
        _ => true,
    };
    let own = shown.as_object().into_iter().flatten();
    let mut fields: Vec<String> = own
        .filter(|(name, v)| said(v) && !a[name.as_str()].is_null())
        .map(|(name, _)| name.clone())
        .collect();
    let more = a["extra"].as_object().into_iter().flatten().take(30);
    fields.extend(
        more.filter(|(_, v)| said(v))
            .map(|(name, _)| format!("extra.{}", clip(name, 40))),
    );
    for name in ["block", "limitPerMinute", "limits"] {
        if !a[name].is_null() {
            fields.push(name.into());
        }
    }
    shown["extra"] = match &a["extra"] {
        extra @ Value::Object(_) => extra.clone(),
        _ => json!({}),
    };
    let block = match &a["block"] {
        Value::Bool(true) => Some(String::new()),
        Value::String(reason) if !reason.trim().is_empty() => Some(clip(reason.trim(), 120)),
        _ => None,
    };
    let account = Account {
        who: Arc::new(who),
        block,
        limit: a["limitPerMinute"]
            .as_u64()
            .filter(|n| *n > 0)
            .map(|n| n.min(u32::MAX.into()) as u32),
        limits: Limits {
            requests: Cap::read(&a["limits"]["requestsPerMinute"]),
            attacks: Cap::read(&a["limits"]["attacksBeforeBlock"]),
            parallel: a["limits"]["parallel"] == true,
        },
        shown,
        fields,
    };
    Ok((Session::Valid(Arc::new(account)), ttl.unwrap_or(TTL)))
}

/// Guarda sin pasar del tope: primero salen las vencidas y, si no alcanza, todas (se vuelven a preguntar).
fn keep(map: &mut HashMap<Key, Kept>, key: Key, kept: Kept) {
    if map.len() >= MAX && !map.contains_key(&key) {
        let at = now();
        map.retain(|_, k| k.until > at);
        if map.len() >= MAX {
            map.clear();
        }
    }
    map.insert(key, kept);
}

impl Identities {
    pub fn new(config: &Config) -> Self {
        let mut secrets = HashMap::new();
        for app in config
            .apps
            .iter()
            .filter(|a| a.identity.is_some() || a.sign)
        {
            match secret(&config.data_dir, &app.id) {
                Ok(secret) => {
                    secrets.insert(app.id.clone(), secret);
                }
                Err(e) => eprintln!(
                    "{{\"level\":\"error\",\"app\":\"{}\",\"msg\":\"sin secreto de identidad: {e}\"}}",
                    app.id
                ),
            }
        }
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        Self {
            client: Client::builder(TokioExecutor::new())
                .pool_idle_timeout(Duration::from_secs(3))
                .build(connector),
            secrets,
            memory: Mutex::default(),
        }
    }

    fn memory(&self) -> MutexGuard<'_, Memory> {
        self.memory.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Con qué prueba el WAF que es él ante la app.
    pub fn secret(&self, app: &str) -> Option<&str> {
        self.secrets.get(app).map(String::as_str)
    }

    pub fn health(&self, app: &str) -> Health {
        self.memory().health.get(app).cloned().unwrap_or_default()
    }

    /// De quién es la petición. `about` = lo que el WAF sabe de su IP, para la app; solo se calcula si hay que preguntar.
    /// `strict` = quien no se sabe no pasa: ahí no sirve lo último que se supo, y se vuelve a preguntar cada vez.
    pub async fn of(
        self: &Arc<Self>,
        app: &App,
        ip: IpAddr,
        uri: &str,
        headers: &HeaderMap,
        strict: bool,
        about: impl FnOnce() -> Value,
    ) -> Session {
        let (Some(ask), Some(upstream)) = (&app.identity, &app.upstream) else {
            return Session::None;
        };
        let Some(token) = token_of(&ask.token, headers, uri) else {
            return Session::None;
        };
        // el token nunca queda en memoria en claro
        let key: Key = Sha256::digest(format!("{}\n{ip}\n{token}", app.id)).into();
        let cell = {
            let mut m = self.memory();
            let at = now();
            for map in [&m.known, &m.invalid] {
                if let Some(kept) = map.get(&key).filter(|k| k.until > at) {
                    return kept.session.clone();
                }
            }
            if !m.asking.contains_key(&key) {
                let old = m.known.get(&key).map(|k| k.session.clone());
                let health = m.health.entry(app.id.clone()).or_default();
                if health.streak >= FAILURES && !strict {
                    if health.paused > at {
                        return old.unwrap_or(Session::Unknown);
                    }
                    // solo esta prueba si ya volvió
                    health.paused = at + RETRY;
                }
            }
            m.asking.entry(key).or_default().clone()
        };
        let Some(secret) = self.secrets.get(&app.id) else {
            self.memory().asking.remove(&key);
            return Session::Unknown;
        };
        let mut body = about();
        body["token"] = json!(token);
        body["ip"] = json!(ip.to_canonical().to_string());
        let question = Question {
            app: app.id.clone(),
            url: format!("http://{upstream}{}", ask.path),
            host: host_of(app),
            secret: secret.clone(),
            timeout: Duration::from_millis(ask.timeout_ms),
            body: body.to_string(),
        };
        // en su propia tarea: si quien pidió se va, la respuesta les sirve a los demás
        let me = self.clone();
        let asked = tokio::spawn(async move {
            let kept = cell
                .get_or_init(|| async {
                    let answer = me.ask(&question).await;
                    me.settle(key, answer, &question.app, strict)
                })
                .await;
            kept.session.clone()
        });
        asked.await.unwrap_or(Session::Unknown)
    }

    async fn ask(&self, q: &Question) -> Result<(Session, u64), String> {
        let request = Request::builder()
            .method(Method::POST)
            .uri(&q.url)
            .header(header::HOST, &q.host)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json")
            .header(header::USER_AGENT, "waf")
            .header(SECRET_HEADER, &q.secret)
            .body(Full::new(Bytes::from(q.body.clone())))
            .map_err(|_| String::from("La dirección de la ruta no es válida"))?;
        let answer = async {
            let res = self
                .client
                .request(request)
                .await
                .map_err(|_| String::from("No se pudo conectar con la app"))?;
            if !res.status().is_success() {
                return Err(format!("La ruta respondió {}", res.status().as_u16()));
            }
            let body = Limited::new(res.into_body(), MAX_ANSWER).collect().await;
            let body = body.map_err(|_| String::from("La respuesta se cortó o es muy grande"))?;
            parse(&body.to_bytes())
        };
        tokio::time::timeout(q.timeout, answer)
            .await
            .unwrap_or_else(|_| Err("La ruta no respondió a tiempo".into()))
    }

    /// Anota la respuesta, o la falla.
    fn settle(
        &self,
        key: Key,
        answer: Result<(Session, u64), String>,
        app: &str,
        strict: bool,
    ) -> Kept {
        let mut m = self.memory();
        m.asking.remove(&key);
        let at = now();
        let health = m.health.entry(app.into()).or_default();
        health.asked += 1;
        let (session, ttl) = match answer {
            Ok((session, ttl)) => {
                health.streak = 0;
                health.failing = false;
                (session, ttl)
            }
            Err(message) => {
                health.failed += 1;
                health.streak += 1;
                if health.streak == FAILURES {
                    health.failing = true;
                    health.paused = at + RETRY;
                    eprintln!(
                        "{}",
                        json!({ "level": "error", "app": app, "msg": format!("identidad: {message}") })
                    );
                }
                health.message = Some(message);
                if strict {
                    m.known.remove(&key);
                    return Kept {
                        session: Session::Unknown,
                        until: at,
                    };
                }
                // lo último que dijo la app vale más que no saber
                let old = m.known.get(&key).map(|k| k.session.clone());
                (old.unwrap_or(Session::Unknown), RETRY)
            }
        };
        let kept = Kept {
            session,
            until: at + ttl,
        };
        match kept.session {
            Session::Valid(_) => {
                m.invalid.remove(&key);
                keep(&mut m.known, key, kept.clone());
            }
            _ => {
                m.known.remove(&key);
                keep(&mut m.invalid, key, kept.clone());
            }
        }
        kept
    }
}

/// Con qué `Host` se le habla a la app: su primer dominio sin comodín.
fn host_of(app: &App) -> String {
    let names = app.hosts.iter().map(|h| h.split('/').next().unwrap_or(h));
    names
        .clone()
        .find(|h| !h.starts_with('*'))
        .or_else(|| names.clone().next())
        .unwrap_or("localhost")
        .trim_start_matches("*.")
        .into()
}

/// ¿Alguien de afuera pide la ruta de identidad? Es solo para el WAF.
pub fn is_private(ask: &Ask, uri: &str) -> bool {
    crate::config::clean(uri) == crate::config::clean(&ask.path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn busca_sin_tildes() {
        let who = Who {
            user_name: Some("Leo Marín Ñáñez".into()),
            ..Who::default()
        };
        for q in ["marin", "marín", "nanez"] {
            assert!(who.has(q));
        }
        assert!(!who.has("mora"));
    }

    #[test]
    fn saca_el_token() {
        let mut h = HeaderMap::new();
        h.insert("authorization", "bearer abc".parse().unwrap());
        h.insert("cookie", "a=1; sid=\"xyz\"".parse().unwrap());
        let at = |place: &str| token_of(&[place.parse().unwrap()], &h, "/x?t=a%2Bb&token=q");
        assert_eq!(at("bearer").as_deref(), Some("abc"));
        assert_eq!(at("header:authorization").as_deref(), Some("bearer abc"));
        assert_eq!(at("cookie:sid").as_deref(), Some("xyz"));
        assert_eq!(at("cookie:si"), None);
        assert_eq!(at("query:t").as_deref(), Some("a+b"));
        // manda el orden en que se escribieron
        let both = ["query:token".parse().unwrap(), TokenIn::Bearer];
        assert_eq!(token_of(&both, &h, "/?token=q").as_deref(), Some("q"));
        assert_eq!(token_of(&both, &h, "/?token=").as_deref(), Some("abc"));
        h.insert("authorization", "Basic abc".parse().unwrap());
        assert_eq!(token_of(&[TokenIn::Bearer], &h, "/"), None);
    }

    #[test]
    fn lee_la_respuesta() {
        let (session, ttl) = parse(
            br#"{"ok":true,"data":{"found":true,"userId":7,"customerId":"c1","customerName":"Tienda","staff":true,"risk":"high","block":"Mora","limitPerMinute":60,"ttlSeconds":30,"extra":{"plan":"pro"},"role":{"mal":1}}}"#,
        )
        .unwrap();
        let account = session.account().unwrap();
        assert_eq!(ttl, 30_000);
        assert_eq!(account.who.user_id.as_deref(), Some("7"));
        assert_eq!(account.who.role, None);
        assert_eq!(account.block.as_deref(), Some("Mora"));
        assert_eq!(account.limit, Some(60));
        assert_eq!(account.limits, Limits::default());
        assert_eq!(account.key(), "customer c1");
        assert_eq!(account.shown["extra"]["plan"], "pro");
        assert_eq!(account.shown["customerName"], "Tienda");
        let mut fields = account.fields.clone();
        fields.sort();
        assert_eq!(
            fields.join(" "),
            "block customerId customerName extra.plan limitPerMinute risk staff userId"
        );

        let plain = parse(br#"{"found":true,"userId":"u","ttlSeconds":999999,"block":false}"#);
        let (session, ttl) = plain.unwrap();
        assert_eq!(ttl, MAX_TTL);
        assert_eq!(session.account().unwrap().block, None);
        assert_eq!(
            parse(br#"{"found":false}"#),
            Ok((Session::Invalid, INVALID_TTL))
        );
        let own = br#"{"found":true,"userId":1,"limits":{"requestsPerMinute":false,"attacksBeforeBlock":2}}"#;
        let limits = parse(own).unwrap().0.account().unwrap().limits;
        assert_eq!((limits.requests, limits.attacks), (Cap::Never, Cap::At(2)));
        assert!(!limits.parallel);
        let many = parse(br#"{"found":true,"userId":1,"limits":{"parallel":true}}"#).unwrap();
        assert!(many.0.account().unwrap().limits.parallel);
        for wrong in ["0", "-1", "true", "\"9\"", "null", "{}"] {
            assert_eq!(
                Cap::read(&serde_json::from_str(wrong).unwrap()),
                Cap::General
            );
        }
        for wrong in [&b"<html>"[..], b"{}", br#"{"found":true}"#] {
            assert!(parse(wrong).is_err());
        }
    }
}
