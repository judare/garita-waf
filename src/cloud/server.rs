//! Las puertas del cloud: el panel y su API (`/api/…`), para quien inició sesión, `/agent/connect`, para los
//! agentes, y `/mcp`, para los asistentes de IA (`mcp.rs`).

use super::{
    Cloud, chat,
    files::{BANKS, BREACHES, FILES, FLAGS, HTML, LANDING, LANDING_EN, PHISHING, VERSUS},
    hub::{Failed, Line},
    lessons::Input,
    mail, mfa, pages, places,
    team::{self, Role},
    users,
};
use crate::{
    alerts::Alert,
    audit::Author,
    proxy::{Out, full},
    store::{HOUR, MINUTE},
    wire::{OFFERS, Order, Said, sha256},
};
use http_body_util::{BodyExt, Limited};
use hyper::{
    HeaderMap, Method, Request, StatusCode,
    body::Incoming,
    header::{self, HeaderValue},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::sync::Semaphore;

const JSON: &str = "application/json; charset=utf-8";
/// Lo que sabe hacer este cloud (`wire::REPUTATION`, `wire::LESSONS`).
const CAN: &str = "reputation,lessons";
/// Dónde sale en el mapa un servidor que no se sabe dónde está: en el mar, al norte de República Dominicana.
const AT_SEA: [f64; 2] = [20.5, -68.0];
/// Lo que un agente cuenta de su honeypot en una hora.
const LESSONS: usize = 60;
/// Lo que un panel pide en un minuto. Stream pregunta cada segundo o dos.
pub(super) const ASKS: usize = 1200;
pub const BAD: (StatusCode, &str) = (StatusCode::BAD_REQUEST, "Datos inválidos");

pub type Reply = Result<Value, (StatusCode, &'static str)>;

pub struct Server {
    pub cloud: Arc<Cloud>,
    /// argon2 gasta CPU y memoria a propósito: pocas contraseñas a la vez
    checking: Arc<Semaphore>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Entry {
    email: String,
    password: String,
    code: String,
    /// El de su MFA, o uno de respaldo
    second: String,
    /// Lo del enlace de una invitación
    invite: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Mine {
    /// La que se cierra con `close-session`
    session: String,
    password: String,
    new: String,
    code: String,
    /// De una llave de MCP
    name: String,
    write: bool,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct About {
    id: String,
    name: String,
    watch: bool,
    /// De un chat: cuál es, y su token o su dirección
    kind: Option<chat::Kind>,
    key: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Team {
    agent: String,
    app: String,
    /// De la persona o de la invitación
    id: String,
    email: String,
    role: Role,
    /// Lo del enlace
    invite: String,
}

#[derive(Deserialize)]
struct SetIcon {
    agent: String,
    app: String,
    /// En base64; `null` = la que dice su servidor
    image: Option<String>,
}

/// El panel la manda reducida a 192 px.
const ICON: usize = 40 * 1024;

/// Lo que de verdad es, por sus primeros bytes. Un SVG no: puede traer código.
fn picture(bytes: &[u8]) -> Option<&'static str> {
    match bytes {
        [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', ..] => Some("image/png"),
        [0xff, 0xd8, 0xff, ..] => Some("image/jpeg"),
        [
            b'R',
            b'I',
            b'F',
            b'F',
            _,
            _,
            _,
            _,
            b'W',
            b'E',
            b'B',
            b'P',
            ..,
        ] => Some("image/webp"),
        _ => None,
    }
}

pub(super) fn bearer(headers: &HeaderMap) -> &str {
    let value = headers.get(header::AUTHORIZATION);
    let value = value.and_then(|v| v.to_str().ok());
    value.and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("")
}

fn read<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, (StatusCode, &'static str)> {
    serde_json::from_slice(body).map_err(|_| BAD)
}

fn told(e: String) -> (StatusCode, &'static str) {
    eprintln!("{}", json!({ "level": "error", "msg": e }));
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "Algo falló. Intenta otra vez",
    )
}

/// Lo que toca el disco o gasta CPU, fuera de los hilos que atienden.
async fn aside<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, (StatusCode, &'static str)> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| told(e.to_string()))
}

fn answer(reply: Reply) -> Out {
    let (status, body) = match reply {
        Ok(value) => (StatusCode::OK, value),
        Err((status, message)) => (status, json!({ "error": message })),
    };
    full(status, JSON, body.to_string())
}

fn moved(status: StatusCode, to: &str) -> Out {
    let mut res = full(status, "text/plain", "");
    if let Ok(to) = HeaderValue::from_str(to) {
        res.headers_mut().insert(header::LOCATION, to);
    }
    res
}

/// ¿Empieza por el id de un servidor? Son 12 letras hexadecimales.
fn is_agent(path: &str) -> bool {
    let id = path.split('/').nth(1).unwrap_or("");
    id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Los archivos se piden desde la raíz: la página puede estar varias carpetas adentro (`/app/<servidor>/tienda`).
/// `/vs/aws-waf` y `/en/vs/aws-waf`: la comparación con ese WAF, si la hay.
fn versus(path: &str) -> Option<&'static str> {
    let (id, lang) = match path.strip_prefix("/en/vs/") {
        Some(id) => (id, "-en"),
        None => (path.strip_prefix("/vs/")?, ""),
    };
    // `aws-waf-en` no es otra dirección de la misma página
    if id.ends_with("-en") {
        return None;
    }
    VERSUS.get_file(format!("{id}{lang}.html"))?.contents_utf8()
}

fn page(html: &str, base: &str) -> Out {
    let html = html.replace("=\"./", &format!("=\"{base}/"));
    full(StatusCode::OK, "text/html; charset=utf-8", html)
}

/// El aviso de un agente va a su cuenta: a su correo, que está confirmado, y a los chats que conectó. Y lo de cada proyecto,
/// a los otros correos que lo aceptaron.
fn send_alert(cloud: &Arc<Cloud>, agent: &str, line: Arc<Line>, once: String, alert: Alert) {
    let agents = cloud.users.all_agents();
    let Some(agent) = agents.into_iter().find(|a| a.id == agent) else {
        return;
    };
    let Some(user) = cloud.users.by_id(&agent.user) else {
        return;
    };
    let cloud = cloud.clone();
    tokio::spawn(async move {
        let error = if cloud.users.gate("aviso", &user.id, 20, HOUR).is_err() {
            Some("Demasiados avisos en una hora".to_string())
        } else {
            let panel = format!("{}/{}", cloud.config.panel(), agent.id);
            let mail = mail::attacks(cloud.sender(), &user.email, &agent.name, &alert, &panel);
            let only = sha256(format!("{} {once}", agent.id));
            if let Some(mailer) = cloud.mailer.clone() {
                let all = cloud.users.watching(&agent.id).into_iter();
                let mails: Vec<_> = all
                    .filter_map(|w| {
                        let leave = format!("{}/aviso/{}", cloud.config.panel(), w.key);
                        let to = (w.email.as_str(), w.app.as_str());
                        let mail =
                            mail::shared(&mailer.from, to, &agent.name, &alert, &panel, &leave)?;
                        Some((mail, sha256(format!("{only} {}", w.id))))
                    })
                    .collect();
                // aparte: si uno de esos falla o demora, el de la cuenta sale igual
                tokio::task::spawn_blocking(move || {
                    for (mail, once) in mails {
                        if let Err(e) = mailer.send(&mail, &once) {
                            told(format!("correo: {e}"));
                        }
                    }
                });
            }
            match aside(move || cloud.tell(&user.id, &mail, &only)).await {
                Ok(error) => error,
                Err(_) => return,
            }
        };
        line.tell(Order::Alerted { id: once, error }).await;
    });
}

impl Server {
    pub fn new(cloud: Arc<Cloud>) -> Self {
        Self {
            cloud,
            checking: Arc::new(Semaphore::new(2)),
        }
    }

    pub async fn handle(&self, req: Request<Incoming>, peer: IpAddr) -> Out {
        let base = self.cloud.config.base();
        let path = req.uri().path();
        let path = path.strip_prefix(base).unwrap_or("-").to_string();
        let landing = self.cloud.config.landing;
        // las fichas públicas: de la base, no del binario
        let flaw = if landing && req.method() == Method::GET {
            let site = &self.cloud.config.url;
            let catalog = &self.cloud.catalog;
            catalog.with(|flaws, seen| pages::find(&path, site, flaws, seen))
        } else {
            None
        };
        let public = flaw.is_some();
        let mut res = match (req.method(), path.as_str()) {
            (&Method::GET, "") => moved(StatusCode::PERMANENT_REDIRECT, &format!("{base}/")),
            (&Method::GET, "/") if landing => page(LANDING, base),
            (&Method::GET, "/en") if landing => page(LANDING_EN, base),
            (&Method::GET, "/brechas") if landing => page(BREACHES, base),
            (&Method::GET, "/brechas/bancos") if landing => page(BANKS, base),
            (&Method::GET, "/brechas/phishing") if landing => page(PHISHING, base),
            (&Method::GET, p) if landing && versus(p).is_some() => {
                page(versus(p).unwrap_or_default(), base)
            }
            (&Method::GET, "/sitemap.xml") if landing => {
                let site = &self.cloud.config.url;
                let map = self
                    .cloud
                    .catalog
                    .with(|flaws, _| pages::sitemap(site, flaws));
                full(StatusCode::OK, "application/xml; charset=utf-8", map)
            }
            (&Method::GET, "/robots.txt") if landing => {
                let map = format!(
                    "User-agent: *\nAllow: /\n\nSitemap: {}/sitemap.xml\n",
                    self.cloud.config.url
                );
                full(StatusCode::OK, "text/plain", map)
            }
            (&Method::GET, _) if flaw.is_some() => match flaw {
                Some(pages::Found::Page(html)) => page(&html, base),
                Some(pages::Found::Move(to)) => {
                    moved(StatusCode::MOVED_PERMANENTLY, &format!("{base}{to}"))
                }
                None => unreachable!(),
            },
            // el navegador conserva lo que iba tras el `#` en los enlaces de antes, y el panel lo entiende
            (&Method::GET, "/") => moved(StatusCode::FOUND, &format!("{base}/app")),
            // qué parte del panel es lo decide él (`ui/src/path.ts`)
            (&Method::GET, p) if p == "/app" || p.starts_with("/app/") => page(HTML, base),
            // la misma dirección sin `/app`: `/<servidor>/tienda/stream?cc=CO`
            (&Method::GET, p) if is_agent(p) => {
                let query = req.uri().query().map_or(String::new(), |q| format!("?{q}"));
                moved(StatusCode::FOUND, &format!("{base}/app{p}{query}"))
            }
            (&Method::GET, p) if FILES.iter().any(|f| f.0 == p) => {
                let (_, kind, text) = FILES[FILES.iter().position(|f| f.0 == p).unwrap_or(0)];
                // un nombre fijo cambia con cada versión: el navegador pregunta siempre, y si no cambió no baja nada
                let tag = format!("\"{}\"", &sha256(text)[..16]);
                let same = req.headers().get(header::IF_NONE_MATCH);
                let same = same.is_some_and(|v| v.to_str().is_ok_and(|v| v.contains(&tag[1..17])));
                let mut res = if same {
                    full(StatusCode::NOT_MODIFIED, kind, "")
                } else {
                    full(StatusCode::OK, kind, text)
                };
                if let Ok(tag) = HeaderValue::from_str(&tag) {
                    res.headers_mut().insert(header::ETAG, tag);
                }
                res
            }
            (&Method::GET, p) if p.starts_with("/flags/") => {
                match FLAGS.get_file(&p["/flags/".len()..]) {
                    Some(f) => full(StatusCode::OK, "image/svg+xml", f.contents()),
                    None => full(StatusCode::NOT_FOUND, "text/plain", "Not found\n"),
                }
            }
            (&Method::GET, p) if p.starts_with("/icons/") => {
                let (cloud, id) = (self.cloud.clone(), p["/icons/".len()..].to_string());
                let found = aside(move || cloud.users.read_icon(&id)).await;
                let found = found.ok().flatten();
                match found.and_then(|b| picture(&b).map(|kind| (kind, b))) {
                    Some((kind, bytes)) => full(StatusCode::OK, kind, bytes),
                    None => full(StatusCode::NOT_FOUND, "text/plain", "Not found\n"),
                }
            }
            // de dónde es quien abre la presentación: sale de la base local, y su IP no se guarda ni va a ninguna parte
            (&Method::GET, "/here") if landing => {
                let place = self.cloud.geo.find(self.client(req.headers(), peer));
                let near = |x: f64| (x * 10.0).round() / 10.0;
                let place =
                    place.map(|p| json!({ "cc": p.cc, "lat": near(p.lat), "lon": near(p.lon) }));
                full(StatusCode::OK, JSON, json!(place).to_string())
            }
            (&Method::GET, "/health") => full(StatusCode::OK, "text/plain", "ok"),
            (&Method::GET, "/agent/connect") => return self.connect(req, peer),
            (&Method::POST, "/mcp") => {
                let client = self.client(req.headers(), peer).to_string();
                self.mcp(req, client).await
            }
            // sin estado: no hay nada que escuchar ni cerrar
            (_, "/mcp") => full(StatusCode::METHOD_NOT_ALLOWED, "text/plain", ""),
            (&Method::POST, p) if p.starts_with("/api/") => {
                let action = p["/api/".len()..].to_string();
                match self.api(&action, req, peer).await {
                    Ok(res) => res,
                    Err(e) => answer(Err(e)),
                }
            }
            _ => full(StatusCode::NOT_FOUND, "text/plain", "Not found\n"),
        };
        for (name, value) in [
            (
                "cache-control",
                if path.starts_with("/flags/") {
                    "public, max-age=604800"
                } else if path.starts_with("/icons/") && res.status() == StatusCode::OK {
                    // otra foto es otra dirección
                    "private, max-age=31536000, immutable"
                } else if FILES.iter().any(|f| f.0 == path) {
                    "no-cache"
                } else if public {
                    "public, max-age=300"
                } else {
                    "no-store"
                },
            ),
            (
                "content-security-policy",
                "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self' https://tiles.openfreemap.org; worker-src blob:; img-src 'self' data: blob: https:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            ),
            ("x-content-type-options", "nosniff"),
            ("x-frame-options", "DENY"),
            ("referrer-policy", "no-referrer"),
            // la presentación sí se busca; el panel no
            (
                "x-robots-tag",
                if landing
                    && (path == "/"
                        || path == "/en"
                        || path == "/brechas"
                        || path == "/brechas/bancos"
                        || path == "/brechas/phishing"
                        || public
                        || path == "/sitemap.xml"
                        || path.starts_with("/og-")
                        || versus(&path).is_some())
                {
                    "all"
                } else {
                    "noindex, nofollow"
                },
            ),
        ] {
            res.headers_mut()
                .insert(name, HeaderValue::from_static(value));
        }
        res
    }

    /// Un agente que se conecta. Queda así hasta que se corte: por ahí se le pregunta todo.
    fn connect(&self, mut req: Request<Incoming>, peer: IpAddr) -> Out {
        let headers = req.headers();
        let ip = self.client(headers, peer);
        let text = |name: &str| {
            let value = headers.get(name).and_then(|v| v.to_str().ok());
            crate::stats::clip(value.unwrap_or(""), 100)
        };
        let (instance, version, key) = (
            text("x-instance"),
            text("x-version"),
            text("sec-websocket-key"),
        );
        if key.is_empty() || instance.is_empty() {
            return answer(Err(BAD));
        }
        let Some(agent) = self.cloud.users.agent_of(bearer(headers)) else {
            return answer(Err((StatusCode::UNAUTHORIZED, "Esa llave no sirve")));
        };
        if self.cloud.hub.taken(&agent.id, &instance) {
            return answer(Err((
                StatusCode::CONFLICT,
                "Otro servidor está usando esta llave",
            )));
        }
        let (cloud, upgrade) = (self.cloud.clone(), hyper::upgrade::on(&mut req));
        tokio::spawn(async move {
            let Ok(io) = upgrade.await else { return };
            let (id, send) = (agent.id.clone(), cloud.clone());
            let (reputation, user) = (cloud.reputation.clone(), agent.user.clone());
            let heard = cloud.clone();
            let alert = move |line, once, alert| send_alert(&send, &agent.id, line, once, alert);
            let about_ip = move |said| match said {
                Said::Reputation { ip } => reputation.of(&ip).map(Order::Reputation),
                Said::Report { ip, kind } => {
                    reputation.report(&user, &ip, &kind);
                    None
                }
                Said::Lesson(lesson) => {
                    if (heard.users.gate("lección", &user, LESSONS, HOUR)).is_ok() {
                        heard.lessons.hear(&user, lesson);
                    }
                    None
                }
                _ => None,
            };
            let corrected = cloud.clone();
            let places = move || {
                [
                    Order::Places(corrected.places.all()),
                    Order::Areas(corrected.areas.all()),
                ]
            };
            cloud.users.seen(std::slice::from_ref(&id), None);
            (cloud.hub)
                .serve(&id, (instance, version, ip), io, alert, about_ip, places)
                .await;
            cloud.users.seen(&[id], None);
        });
        let mut res = full(StatusCode::SWITCHING_PROTOCOLS, "text/plain", "");
        let headers = res.headers_mut();
        headers.clear();
        let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes());
        for (name, value) in [
            (header::CONNECTION, "upgrade"),
            (header::UPGRADE, "websocket"),
            (header::SEC_WEBSOCKET_ACCEPT, accept.as_str()),
        ] {
            if let Ok(value) = HeaderValue::from_str(value) {
                headers.insert(name, value);
            }
        }
        headers.insert(OFFERS, HeaderValue::from_static(CAN));
        res
    }

    async fn api(
        &self,
        action: &str,
        req: Request<Incoming>,
        peer: IpAddr,
    ) -> Result<Out, (StatusCode, &'static str)> {
        let header = |name: &str| {
            let value = req.headers().get(name);
            value
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string()
        };
        let client = self.client(req.headers(), peer);
        let from = users::From {
            ip: client.to_string(),
            agent: crate::stats::clip(&header("user-agent"), 200),
        };
        let (token, wanted) = (bearer(req.headers()).to_string(), header("x-agent"));
        let body = Limited::new(req.into_body(), 64 * 1024).collect().await;
        let body = body.map_err(|_| BAD)?.to_bytes();
        let users = &self.cloud.users;
        match action {
            "login" | "signup" | "verify" | "forgot" | "reset" => {
                let entry = read(&body)?;
                return Ok(answer(self.enter(action, entry, client, from).await));
            }
            "invited" => {
                let input: Team = read(&body)?;
                let ip = crate::ip::client_net(client).to_string();
                users.gate("invitación", &ip, 60, HOUR)?;
                return Ok(answer(self.invited(&input.invite).await));
            }
            "alert-mail" | "alert-mail-on" | "alert-mail-off" => {
                let input: Team = read(&body)?;
                let ip = crate::ip::client_net(client).to_string();
                users.gate("invitación", &ip, 60, HOUR)?;
                return Ok(answer(self.watcher(action, &input.invite).await));
            }
            "start" => return Ok(answer(Ok(json!({ "signup": self.cloud.config.signup })))),
            _ => {}
        }
        let user = users.who(&token);
        let user = user.ok_or((StatusCode::UNAUTHORIZED, "Inicia sesión"))?;
        if matches!(
            action,
            "lessons"
                | "publish-suggestion"
                | "drop-lesson"
                | "withdraw-suggestion"
                | "suggestions"
                | "accept-suggestion"
                | "dismiss-suggestion"
        ) {
            users.gate("panel", &user.id, ASKS, MINUTE)?;
            let said = self.lessons(action, read(&body)?, &user, client.to_string());
            return Ok(answer(said.await));
        }
        if matches!(action, "catalog" | "flaw") {
            users.gate("panel", &user.id, ASKS, MINUTE)?;
            let input: About = read(&body)?;
            return Ok(answer(match action {
                "catalog" => Ok(self.cloud.catalog.list()),
                _ => {
                    let one = self.cloud.catalog.one(&input.id);
                    one.ok_or((StatusCode::NOT_FOUND, "Garita no tiene esa ficha"))
                }
            }));
        }
        if matches!(action, "places" | "set-place") {
            users.gate("panel", &user.id, ASKS, MINUTE)?;
            return Ok(answer(self.places(action, read(&body)?, &user).await));
        }
        if let Some(reply) = self.own(action, &body, &user, token).await {
            return Ok(answer(reply));
        }
        // lo demás lo contesta el agente, que debe ser suyo
        users.gate("panel", &user.id, ASKS, MINUTE)?;
        let body = String::from_utf8(body.to_vec()).map_err(|_| BAD)?;
        let (status, body) = self
            .ask(&user, &wanted, action, body, client.to_string(), "panel")
            .await?;
        // un 401 suyo cerraría la sesión del panel
        let status = StatusCode::from_u16(status).ok();
        let fits = status.filter(|s| matches!(s.as_u16(), 200 | 400 | 404 | 409 | 429 | 503));
        Ok(full(fits.unwrap_or(StatusCode::BAD_GATEWAY), JSON, body))
    }

    /// La IP de quien pregunta.
    fn client(&self, headers: &HeaderMap, peer: IpAddr) -> IpAddr {
        let value = headers.get(&self.cloud.config.client_ip_header);
        let value = value.and_then(|v| v.to_str().ok());
        value.and_then(|v| v.trim().parse().ok()).unwrap_or(peer)
    }

    /// Le pregunta algo a un agente, que debe ser suyo.
    pub(super) async fn ask(
        &self,
        user: &users::User,
        agent: &str,
        action: &str,
        body: String,
        client: String,
        via: &str,
    ) -> Result<(u16, String), (StatusCode, &'static str)> {
        let author = Author {
            by: user.email.clone(),
            via: via.into(),
            ip: client,
        };
        // ese código ve cada solicitud en claro: con la clave sola no alcanza
        if action == "set-code" && user.mfa.is_none() {
            return Err((
                StatusCode::FORBIDDEN,
                "Para cambiar el código activa primero la verificación en dos pasos",
            ));
        }
        let mut mine = self.cloud.users.reach(&user.id).into_iter();
        let (agent, guest) = mine.find(|(a, _)| a.id == agent).ok_or(BAD)?;
        let safe = |b: u8| b.is_ascii_lowercase() || b == b'-';
        if !action.bytes().all(safe) || action.is_empty() {
            return Err(BAD);
        }
        let Some(guest) = guest else {
            return self.pass(&agent.id, action, body, author).await;
        };
        let (body, app) = team::allowed(action, &body, &guest)?;
        if let Some(what) = team::first(action) {
            let about = json!({ "app": app }).to_string();
            let (status, said) = self.pass(&agent.id, what, about, Author::default()).await?;
            if status != 200 {
                return Ok((status, said));
            }
            let said = serde_json::from_str(&said).map_err(|_| BAD)?;
            team::only_here(action, &body, &app, &said)?;
        }
        let asked = self.pass(&agent.id, action, body.to_string(), author);
        let (status, said) = asked.await?;
        if status != 200 || !team::TRIMMED.contains(&action) {
            return Ok((status, said));
        }
        let mut said = serde_json::from_str(&said).map_err(|_| BAD)?;
        team::shown(action, &app, &guest, &mut said);
        Ok((status, said.to_string()))
    }

    /// Pone el servidor en el mapa, si en su `waf.toml` no dice dónde está: por la IP con la que se conecta.
    fn located(&self, agent: &str, said: String) -> String {
        let Ok(mut map) = serde_json::from_str::<Value>(&said) else {
            return said;
        };
        if map["server"] != json!([0.0, 0.0]) {
            return said;
        }
        let ip = self.cloud.hub.line(agent).map(|l| l.ip);
        let place = ip.and_then(|ip| self.cloud.geo.find(ip));
        map["server"] = json!(place.map_or(AT_SEA, |p| [p.lat, p.lon]));
        map.to_string()
    }

    /// Sin revisar de quién es.
    async fn pass(
        &self,
        agent: &str,
        action: &str,
        body: String,
        author: Author,
    ) -> Result<(u16, String), (StatusCode, &'static str)> {
        let limit = Duration::from_secs(30);
        let asked = self.cloud.hub.ask(agent, action, body, author, limit);
        let map = action == "map";
        let (status, said) = asked.await.map_err(|failed| match failed {
            Failed::Offline => (
                StatusCode::SERVICE_UNAVAILABLE,
                "El servidor está sin conexión",
            ),
            Failed::Busy => (
                StatusCode::TOO_MANY_REQUESTS,
                "Demasiados intentos. Espera un rato.",
            ),
            Failed::Late => (StatusCode::GATEWAY_TIMEOUT, "El servidor no contestó"),
        })?;
        if map && status == 200 {
            return Ok((status, self.located(agent, said)));
        }
        Ok((status, said))
    }

    /// Cómo se llama un proyecto: aquí no se guarda. `None` si el servidor no tiene ese.
    async fn project(
        &self,
        agent: &str,
        app: &str,
    ) -> Result<Option<String>, (StatusCode, &'static str)> {
        let (status, said) = self
            .pass(agent, "apps", "{}".into(), Author::default())
            .await?;
        if status != 200 {
            return Err((StatusCode::SERVICE_UNAVAILABLE, "El servidor no contestó"));
        }
        let said: Value = serde_json::from_str(&said).map_err(|_| BAD)?;
        let mut apps = said["apps"].as_array().into_iter().flatten();
        let name = apps.find(|a| a["id"] == app).map(|a| &a["name"]);
        Ok(name
            .and_then(Value::as_str)
            .map(|n| crate::stats::clip(n, 60)))
    }

    /// Lo que ve quien abre el enlace, antes de entrar.
    async fn invited(&self, key: &str) -> Reply {
        let (invite, known) = self.cloud.users.invited(key)?;
        let name = self.project(&invite.agent, &invite.app).await;
        // sin conexión también se puede aceptar
        let name = name.ok().flatten().unwrap_or_else(|| invite.app.clone());
        Ok(
            json!({ "email": invite.email, "by": invite.by, "role": invite.role, "project": name, "known": known }),
        )
    }

    /// Quien recibe los avisos, desde el enlace de su correo y sin cuenta: los acepta o los deja.
    async fn watcher(&self, action: &str, key: &str) -> Reply {
        let users = &self.cloud.users;
        if action != "alert-mail" {
            users.answer_watcher(key, action == "alert-mail-on")?;
            return Ok(json!({}));
        }
        let w = users.watcher(key)?;
        let name = self.project(&w.agent, &w.app).await.ok().flatten();
        let name = name.unwrap_or(w.app);
        Ok(json!({ "email": w.email, "by": w.by, "project": name, "on": w.on }))
    }

    /// Los otros correos que reciben los avisos de un proyecto.
    async fn watchers(&self, action: &str, input: &Team, user: &users::User) -> Reply {
        let users = &self.cloud.users;
        let Team { agent, app, id, .. } = input;
        match action {
            "alert-mails" => {
                let all = users.watchers(&user.id, agent, app)?.into_iter();
                let all = all
                    .map(|w| json!({ "id": w.id, "email": w.email, "at": w.at, "on": w.on }))
                    .collect::<Vec<_>>();
                return Ok(json!({ "mails": all }));
            }
            "remove-alert-mail" => {
                users.remove_watcher(&user.id, agent, app, id)?;
                return Ok(json!({}));
            }
            _ => {}
        }
        let email = users::clean(&input.email)?;
        // antes de preguntarle al servidor: que sea suyo
        users.watchers(&user.id, agent, app)?;
        let mailer = self.cloud.mailer.clone();
        let mailer = mailer.ok_or((StatusCode::CONFLICT, "Este panel no manda correos"))?;
        let name = self.project(agent, app).await?.ok_or(BAD)?;
        // los mismos topes de las invitaciones: cada uno manda un correo
        users.gate("invitar", &user.id, 20, HOUR)?;
        users.gate("invitado", &email, 5, HOUR)?;
        users.gate("correos", "", 200, HOUR)?;
        let (id, key) = users.add_watcher(user, agent, app, &email)?;
        let link = format!("{}/aviso/{key}", self.cloud.config.panel());
        let mail = mail::offer(&mailer.from, &email, &user.email, &name, &link);
        let sent = aside(move || mailer.send(&mail, &crate::random::<12>())).await?;
        if let Err(e) = sent {
            told(format!("correo: {e}"));
            users.remove_watcher(&user.id, agent, app, &id)?;
            return Err((StatusCode::BAD_GATEWAY, "No se pudo mandar el correo"));
        }
        Ok(json!({}))
    }

    /// El equipo de un proyecto.
    async fn team(&self, action: &str, input: Team, user: &users::User) -> Reply {
        let users = &self.cloud.users;
        let Team {
            agent,
            app,
            id,
            role,
            ..
        } = &input;
        let done = |()| json!({});
        let said = match action {
            "team" => {
                let role = users.role(&user.id, agent, app)?;
                let all = users.all_agents().into_iter();
                let owner = all
                    .filter(|a| a.id == *agent)
                    .find_map(|a| users.by_id(&a.user));
                let (people, invites) = users.team(agent, app);
                let people = people
                    .into_iter()
                    .map(|(m, email)| json!({ "id": m.user, "email": email, "role": m.role, "by": m.by, "at": m.at, "you": m.user == user.id }))
                    .collect();
                return team::list(&owner.ok_or(BAD)?.email, role, people, invites);
            }
            "join" => {
                let invite = users.join(user, &input.invite)?;
                Ok(json!({ "agent": invite.agent, "app": invite.app }))
            }
            "team-role" => users.set_role(&user.id, agent, app, id, *role).map(done),
            "team-remove" => users.remove_member(&user.id, agent, app, id).map(done),
            "team-cancel" => users.cancel_invite(&user.id, agent, app, id).map(done),
            _ => self.send_invite(&input, user).await,
        };
        let line = json!({ "level": "info", "msg": "cambio de equipo", "action": action, "user": user.id, "agent": agent, "app": app, "ok": said.is_ok() });
        println!("{line}");
        said
    }

    /// La foto de un proyecto. Se queda aquí: al agente solo se le pregunta si lo tiene.
    async fn set_icon(&self, input: SetIcon, user: &users::User) -> Reply {
        let SetIcon { agent, app, image } = input;
        let users = &self.cloud.users;
        if users
            .role(&user.id, &agent, &app)?
            .is_some_and(|r| r < Role::Edit)
        {
            return Err(team::VIEWER);
        }
        users.gate("foto", &user.id, 30, HOUR)?;
        let image = match image {
            None => None,
            Some(text) => {
                let bytes = data_encoding::BASE64.decode(text.as_bytes());
                let bytes = bytes.map_err(|_| BAD)?;
                if picture(&bytes).is_none() || bytes.len() > ICON {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "La foto debe ser PNG, JPG o WebP, de máximo 40 KB",
                    ));
                }
                self.project(&agent, &app).await?.ok_or(BAD)?;
                Some(bytes)
            }
        };
        let cloud = self.cloud.clone();
        aside(move || cloud.users.set_icon(&agent, &app, image.as_deref())).await??;
        Ok(json!({}))
    }

    /// ¿Publica reglas para todos?
    fn reviews(&self, user: &users::User) -> bool {
        let mut all = self.cloud.config.reviewers.iter();
        all.any(|r| r.trim().eq_ignore_ascii_case(&user.email))
    }

    /// Las redes que la base de ubicación pone en otro país: se corrigen para todos los servidores.
    async fn places(&self, action: &str, input: places::Input, user: &users::User) -> Reply {
        let cloud = &self.cloud;
        if !self.reviews(user) {
            return Err((StatusCode::FORBIDDEN, "Solo lo ve quien revisa las reglas"));
        }
        if action == "set-place" {
            let said = json!({ "level": "info", "msg": "país corregido", "user": user.id, "ip": input.ip, "cc": input.cc });
            cloud.places.set(input)?;
            println!("{said}");
            cloud.geo.correct();
            // sin esperar: un servidor lento no demora al panel
            let cloud = cloud.clone();
            tokio::spawn(async move {
                let all = Order::Places(cloud.places.all());
                cloud.hub.tell_all(&all).await;
            });
        }
        let places = cloud.places.all().into_iter();
        let places: Vec<_> = places
            .map(|f| json!({ "ip": crate::ip::show(&f.net), "cc": f.cc }))
            .collect();
        Ok(json!({ "places": places, "lists": cloud.areas.told() }))
    }

    /// Lo que se aprende de los honeypots: quien revisa lo publica, y quien administra un proyecto lo acepta.
    async fn lessons(&self, action: &str, input: Input, user: &users::User, ip: String) -> Reply {
        let lessons = &self.cloud.lessons;
        let done = |()| json!({});
        if matches!(
            action,
            "lessons" | "publish-suggestion" | "drop-lesson" | "withdraw-suggestion"
        ) {
            if !self.reviews(user) {
                return Err((StatusCode::FORBIDDEN, "Solo lo ve quien revisa las reglas"));
            }
            return match action {
                "lessons" => Ok(lessons.review()),
                "drop-lesson" => lessons.drop_lesson(&input.id).map(done),
                "withdraw-suggestion" => lessons.withdraw(&input.id).map(done),
                _ => {
                    let code = input.code.clone();
                    if code.len() > 20_000 {
                        return Err(BAD);
                    }
                    if let Err(fault) = aside(move || crate::scripts::check(&code)).await? {
                        return Ok(json!({ "fault": fault }));
                    }
                    let id = lessons.publish(input)?;
                    println!(
                        "{}",
                        json!({ "level": "info", "msg": "regla sugerida", "user": user.id, "id": id })
                    );
                    Ok(json!({ "id": id }))
                }
            };
        }
        let role = self.cloud.users.role(&user.id, &input.agent, &input.app)?;
        let manages = role.is_none_or(|r| r == Role::Admin);
        if action == "suggestions" {
            let list = match manages {
                true => lessons.waiting(&input.agent, &input.app),
                false => vec![],
            };
            return Ok(json!({ "suggestions": list }));
        }
        if !manages {
            return Err((
                StatusCode::FORBIDDEN,
                "Solo lo decide quien administra el proyecto",
            ));
        }
        let found = lessons
            .get(&input.id)
            .ok_or((StatusCode::NOT_FOUND, "Esa sugerencia ya no está"))?;
        if action == "dismiss-suggestion" {
            return lessons.choose(&input, false).map(done);
        }
        let author = Author {
            by: user.email.clone(),
            via: "panel".into(),
            ip,
        };
        // empieza sin detener nada: lo que en otra parte es un ataque, aquí puede ser de la app
        let mode = input.mode.unwrap_or(crate::config::Mode::Monitor);
        let body = json!({ "app": input.app, "name": found.name, "code": found.code, "conditions": null, "mode": mode });
        let (status, said) = self
            .pass(&input.agent, "set-custom", body.to_string(), author)
            .await?;
        let said: Value = serde_json::from_str(&said).unwrap_or_default();
        if status != 200 || !said["id"].is_string() {
            return Err((
                StatusCode::CONFLICT,
                "El servidor no la recibió: puede que ya haya una regla con ese nombre, o demasiadas",
            ));
        }
        lessons.choose(&input, true)?;
        Ok(json!({ "id": said["id"] }))
    }

    async fn send_invite(&self, input: &Team, user: &users::User) -> Reply {
        let users = &self.cloud.users;
        let Team {
            agent, app, role, ..
        } = input;
        let email = users::clean(&input.email)?;
        // antes de preguntarle al servidor: que sea quien lo administra
        if users
            .role(&user.id, agent, app)?
            .is_some_and(|r| r < Role::Admin)
        {
            return Err((StatusCode::FORBIDDEN, "No administras ese equipo"));
        }
        let name = self.project(agent, app).await?.ok_or(BAD)?;
        // cada una manda un correo
        users.gate("invitar", &user.id, 20, HOUR)?;
        users.gate("invitado", &email, 5, HOUR)?;
        users.gate("correos", "", 200, HOUR)?;
        let (id, key) = users.invite(user, agent, app, &email, *role)?;
        let link = format!("{}/invitacion/{key}", self.cloud.config.panel());
        let Some(mailer) = self.cloud.mailer.clone() else {
            // aquí nadie confirma su correo: el enlace lo entrega quien invita
            return Ok(json!({ "link": link }));
        };
        let may = match role {
            Role::View => "ver el tráfico, los ataques y las reglas, sin cambiar nada",
            Role::Edit => "ver el tráfico y los ataques, bloquear y cambiar las reglas",
            Role::Admin => "ver y cambiar todo lo del proyecto, y manejar su equipo",
        };
        let mail = mail::invite(&mailer.from, &email, &user.email, &name, may, &link);
        let sent = aside(move || mailer.send(&mail, &crate::random::<12>())).await?;
        if let Err(e) = sent {
            told(format!("correo: {e}"));
            // una que no llegó no se queda esperando
            users.cancel_invite(&user.id, agent, app, &id)?;
            return Err((StatusCode::BAD_GATEWAY, "No se pudo mandar el correo"));
        }
        Ok(json!({}))
    }

    /// Lo de la cuenta. `None` = no es de aquí, sino del agente.
    async fn own(
        &self,
        action: &str,
        body: &[u8],
        user: &users::User,
        token: String,
    ) -> Option<Reply> {
        let (users, hub) = (&self.cloud.users, &self.cloud.hub);
        if matches!(
            action,
            "me" | "set-password"
                | "close-others"
                | "close-session"
                | "mfa-start"
                | "mfa-on"
                | "mfa-off"
                | "remove-me"
                | "add-mcp-key"
        ) {
            return Some(match read(body) {
                Ok(input) => self.account(action, input, user.clone(), token).await,
                Err(e) => Err(e),
            });
        }
        if matches!(
            action,
            "team" | "team-invite" | "team-role" | "team-remove" | "team-cancel" | "join"
        ) {
            return Some(match read(body) {
                Ok(input) => self.team(action, input, user).await,
                Err(e) => Err(e),
            });
        }
        if matches!(
            action,
            "alert-mails" | "add-alert-mail" | "remove-alert-mail"
        ) {
            return Some(match read(body) {
                Ok(input) => self.watchers(action, &input, user).await,
                Err(e) => Err(e),
            });
        }
        if action == "set-icon" {
            return Some(match read(body) {
                Ok(input) => self.set_icon(input, user).await,
                Err(e) => Err(e),
            });
        }
        if !matches!(
            action,
            "logout"
                | "agents"
                | "add-agent"
                | "rename-agent"
                | "watch-agent"
                | "new-key"
                | "remove-agent"
                | "test-alert"
                | "chats"
                | "add-chat"
                | "remove-chat"
                | "mcp-keys"
                | "remove-mcp-key"
        ) {
            return None;
        }
        let work = async {
            let input: About = read(body)?;
            let done = |()| json!({});
            match action {
                "logout" => users.logout(&token).map(done),
                "mcp-keys" => {
                    let keys = users.keys(&user.id).into_iter();
                    let keys = keys.map(|k| json!({ "id": k.id, "name": k.name, "write": k.write, "at": k.at, "used": k.used }));
                    let url = format!("{}/mcp", self.cloud.config.url);
                    Ok(json!({ "url": url, "keys": keys.collect::<Vec<_>>() }))
                }
                "chats" => {
                    let chats = users.chats(&user.id).into_iter();
                    let chats = chats.map(|c| json!({ "id": c.id, "kind": c.kind, "name": c.name, "failed": c.failed }));
                    Ok(json!({ "chats": chats.collect::<Vec<_>>() }))
                }
                "add-chat" => {
                    let kind = input.kind.ok_or(BAD)?;
                    users.room(&user.id)?;
                    users.gate("chat", &user.id, 20, HOUR)?;
                    let cloud = self.cloud.clone();
                    let made = aside(move || cloud.chats.connect(kind, &input.key)).await?;
                    let made = made.map_err(|e| (StatusCode::BAD_REQUEST, e))?;
                    users.add_chat(&user.id, made).map(done)
                }
                "remove-chat" => users.remove_chat(&user.id, &input.id).map(done),
                "remove-mcp-key" => users.remove_key(&user.id, &input.id).map(done),
                "agents" => self.agents(user).await,
                "add-agent" => {
                    let most = self.cloud.config.agents_per_user;
                    let (id, key) = users.add_agent(&user.id, &input.name, most)?;
                    Ok(json!({ "id": id, "key": key }))
                }
                "rename-agent" => users
                    .rename_agent(&user.id, &input.id, &input.name)
                    .map(done),
                "watch-agent" => users
                    .watch_agent(&user.id, &input.id, input.watch)
                    .map(done),
                "new-key" => {
                    let key = users.new_key(&user.id, &input.id)?;
                    hub.close(&input.id);
                    Ok(json!({ "key": key }))
                }
                "remove-agent" => {
                    users.remove_agent(&user.id, &input.id)?;
                    hub.close(&input.id);
                    Ok(json!({}))
                }
                _ => {
                    users.gate("prueba", &user.id, 5, HOUR)?;
                    let (cloud, id) = (self.cloud.clone(), user.id.clone());
                    let mail = mail::trial(cloud.sender(), &user.email, &cloud.config.panel());
                    let sent = aside(move || cloud.tell(&id, &mail, &crate::random::<12>()));
                    sent.await?.map_or(Ok(json!({})), |e| Err(told(e)))
                }
            }
        };
        Some(work.await)
    }

    /// Sus agentes y los de quienes lo invitaron, con los proyectos que ve de cada uno.
    pub(super) async fn agents(&self, user: &users::User) -> Reply {
        let mut asking = tokio::task::JoinSet::new();
        for (i, (a, guest)) in self.cloud.users.reach(&user.id).into_iter().enumerate() {
            let cloud = self.cloud.clone();
            asking.spawn(async move {
                let line = cloud.hub.line(&a.id);
                let limit = Duration::from_secs(5);
                let said = cloud
                    .hub
                    .ask(&a.id, "apps", "{}".into(), Author::default(), limit);
                let said = said.await.ok().filter(|r| r.0 == 200);
                let mut said: Value = said
                    .and_then(|(_, body)| serde_json::from_str(&body).ok())
                    .unwrap_or_default();
                if let Some(mine) = &guest {
                    team::shown("apps", "", mine, &mut said);
                }
                for app in said["apps"].as_array_mut().into_iter().flatten() {
                    let id = app["id"].as_str().unwrap_or_default();
                    // con el dueño
                    let people = json!(1 + cloud.users.team(&a.id, id).0.len());
                    let photo = cloud.users.icon(&a.id, id);
                    app["photo"] = json!(photo.is_some());
                    if let Some(photo) = photo {
                        app["icon"] = json!(format!("icons/{photo}"));
                    }
                    app["people"] = people;
                }
                let owner = guest.and_then(|_| cloud.users.by_id(&a.user));
                let agent = json!({
                    // de quién es, si no es suyo
                    "owner": owner.map(|u| u.email),
                    "id": a.id,
                    "name": a.name,
                    "at": a.at,
                    "seen": a.seen,
                    "watch": a.watch,
                    "online": line.is_some(),
                    "version": line.map(|l| l.version.clone()),
                    // conectado y sin proyectos no es lo mismo que sin respuesta
                    "apps": said.get("apps"),
                });
                (i, agent)
            });
        }
        let mut list = asking.join_all().await;
        list.sort_by_key(|(i, _)| *i);
        let list: Vec<_> = list.into_iter().map(|(_, a)| a).collect();
        Ok(json!({
            "email": user.email,
            "mail": self.cloud.mailer.is_some(),
            "agents": list,
            "most": self.cloud.config.agents_per_user,
            "latest": self.cloud.latest(),
        }))
    }

    /// Registrarse, entrar y recuperar la contraseña. Nunca dice si un correo tiene cuenta.
    async fn enter(&self, action: &str, input: Entry, client: IpAddr, from: users::From) -> Reply {
        let users = &self.cloud.users;
        let ip = crate::ip::client_net(client).to_string();
        let email = users::clean(&input.email)?;
        if input.password.len() > 1000 {
            return Err(BAD);
        }
        let guest = action == "signup" && !input.invite.is_empty();
        let sends = matches!(action, "signup" | "forgot") && !guest;
        if sends {
            if action == "signup" && !self.cloud.config.signup {
                return Err((StatusCode::FORBIDDEN, "Aquí no se pueden crear cuentas"));
            }
            // cada uno manda un correo: ni a una persona muchos, ni muchos entre todos
            users.gate("correo por ip", &ip, 10, HOUR)?;
            users.gate("correo", &email, 4, HOUR)?;
            users.gate("correos", "", 200, HOUR)?;
        } else {
            users.gate("entrar", &ip, 10, 15 * MINUTE)?;
            users.gate("cuenta", &email, 50, HOUR)?;
        }
        if matches!(action, "signup" | "reset") {
            users::strong(&input.password)?;
        }
        let _few = self
            .checking
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| BAD)?;
        let (cloud, doing) = (self.cloud.clone(), action.to_string());
        let mailer = self.cloud.mailer.clone();
        let (known, address) = (ip.clone(), email.clone());
        let (token, letter) = aside(move || {
            let users = &cloud.users;
            let sender = mailer.as_ref().map_or("", |m| &m.from);
            Ok::<_, (StatusCode, &'static str)>(match doing.as_str() {
                "signup" if guest => {
                    let token = users.signup_invited(&email, &input.password, &input.invite, from)?;
                    (Some(token), None)
                }
                "signup" => match users.signup(&email, &input.password)? {
                    Some(code) if mailer.is_none() => {
                        (Some(users.verify(&email, &input.password, &code, from)?), None)
                    }
                    Some(code) => (None, Some(mail::code(sender, &email, &code, false))),
                    None => (None, Some(mail::already(sender, &email, &cloud.config.panel()))),
                },
                "forgot" => {
                    let code = users.forgot(&email)?;
                    (None, code.map(|c| mail::code(sender, &email, &c, true)))
                }
                "verify" => {
                    let token = users.verify(&email, &input.password, &input.code, from)?;
                    (Some(token), None)
                }
                "reset" => {
                    let second = &input.second;
                    (users.reset(&email, &input.password, &input.code, second, from)?, None)
                }
                _ => (users.login(&email, &input.password, &input.second, from)?, None),
            })
        })
        .await?
        .inspect_err(|e| {
            if e.0 == StatusCode::UNAUTHORIZED {
                println!("{{\"level\":\"warn\",\"msg\":\"login fallido en el panel\",\"ip\":\"{client}\"}}");
            }
        })?;
        if let (Some(letter), Some(mailer)) = (letter, self.cloud.mailer.clone()) {
            // sin esperar: lo que tarda no dice si la cuenta existe
            tokio::task::spawn_blocking(move || {
                if let Err(e) = mailer.send(&letter, &crate::random::<12>()) {
                    told(format!("correo: {e}"));
                }
            });
        }
        if token.is_some() {
            users.forget("entrar", &known);
            users.forget("cuenta", &address);
        }
        // sin token: falta el código del correo, o el de su app
        let mfa = token.is_none() && matches!(action, "login" | "reset");
        Ok(json!({ "token": token, "mfa": mfa }))
    }

    /// La cuenta de quien está adentro. Lo delicado pide la contraseña otra vez.
    async fn account(&self, action: &str, input: Mine, user: users::User, token: String) -> Reply {
        let users = &self.cloud.users;
        let id = user.id.clone();
        if action == "me" {
            let sessions: Vec<_> = users
                .sessions(&id, &token)
                .into_iter()
                .map(|(key, s, this)| json!({ "id": key, "at": s.at, "ip": s.from.ip, "agent": s.from.agent, "this": this }))
                .collect();
            return Ok(json!({
                "email": user.email,
                "at": user.at,
                "reviewer": self.reviews(&user),
                "mfa": user.mfa.as_ref().map(|m| m.backup.len()),
                "sessions": sessions,
            }));
        }
        if action == "close-others" {
            return users.close_others(&id, &token).map(|()| json!({}));
        }
        if action == "close-session" {
            return users.close(&id, &input.session).map(|()| json!({}));
        }
        users.gate("cuenta", &user.email, 50, HOUR)?;
        if action == "set-password" {
            users::strong(&input.new)?;
        }
        let _few = self
            .checking
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| BAD)?;
        let (cloud, action) = (self.cloud.clone(), action.to_string());
        aside(move || {
            let users = &cloud.users;
            // el código de la app ya demuestra que es quien pidió activarlo
            if action != "mfa-on" {
                users.confirm(&id, &input.password)?;
            }
            Ok(match action.as_str() {
                "set-password" => {
                    users.change_password(&id, &input.new, &token)?;
                    json!({})
                }
                "add-mcp-key" => {
                    let (id, key) = users.add_key(&id, &input.name, input.write)?;
                    json!({ "id": id, "key": key })
                }
                "mfa-start" => {
                    let new = users.mfa_start(&id)?;
                    let (path, size) = mfa::qr(&new.uri(&user.email)).ok_or(BAD)?;
                    json!({ "secret": new.shown(), "qr": path, "size": size })
                }
                "mfa-on" => json!({ "backup": users.mfa_on(&id, &input.code, &token)? }),
                "mfa-off" => {
                    users.mfa_off(&id, &input.code)?;
                    json!({})
                }
                _ => {
                    for agent in users.remove(&id, &input.code)? {
                        cloud.hub.close(&agent.id);
                    }
                    json!({})
                }
            })
        })
        .await?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn las_brechas_con_sus_casos() {
        assert!(BREACHES.contains("<title>Brechas en Colombia"));
        assert!(
            BREACHES.contains("<li id=")
                && BREACHES.contains("<dialog")
                && !BREACHES.contains("<!--body-->")
        );
        assert!(BREACHES.contains("./brechas/bancos\"") && BANKS.contains("./brechas\""));
        assert!(BANKS.contains("class=\"card where\"") && !BANKS.contains("<!--body-->"));
        let to = "./brechas/phishing\"";
        assert!(BREACHES.contains(to) && BANKS.contains(to) && !PHISHING.contains("<!--body-->"));
        // ninguna dirección falsa va completa
        assert!(PHISHING.contains("negui[.]com[.]co") && !PHISHING.contains("negui.com.co"));
        assert!(LANDING.contains("./cve\"") && LANDING_EN.contains("./en/cve\""));
        assert!(LANDING.contains("./brechas\"") && LANDING_EN.contains("./brechas\""));
    }

    #[test]
    fn las_comparaciones_en_los_dos_idiomas() {
        let title = "<title>Garita vs AWS WAF</title>";
        let es = versus("/vs/aws-waf").unwrap();
        assert!(es.contains(title) && es.contains("lang=\"es\"") && es.contains("Mil ataques"));
        let en = versus("/en/vs/aws-waf").unwrap();
        assert!(en.contains(title) && en.contains("lang=\"en\"") && !en.contains("Mil ataques"));
        // todas están enlazadas en el pie de la presentación
        for page in VERSUS.files().filter_map(|f| f.path().to_str()) {
            let id = page.trim_end_matches(".html");
            match id.strip_suffix("-en") {
                Some(id) => assert!(LANDING_EN.contains(&format!("./en/vs/{id}\"")), "{id}"),
                None => assert!(LANDING.contains(&format!("./vs/{id}\"")), "{id}"),
            }
        }
        for no in ["/vs/", "/vs/aws-waf-en", "/vs/../index", "/vs/nadie"] {
            assert!(versus(no).is_none(), "{no}");
        }
    }
}
