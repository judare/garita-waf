//! El cloud: donde se registra la gente, saca la llave de cada agente y abre su panel. Lo que ese panel muestra vive en
//! el servidor del agente: aquí pasa (`hub.rs`), pero no se guarda. Si el cloud se cae, los agentes protegen igual.

pub mod areas;
pub mod catalog;
pub mod chat;
pub mod db;
pub mod files;
pub mod hub;
pub mod lessons;
pub mod mail;
pub mod mcp;
pub mod mfa;
pub mod pages;
pub mod places;
pub mod reputation;
pub mod server;
pub mod story;
pub mod team;
pub mod users;

use crate::{
    geo::Geo,
    store::{HOUR, MINUTE, now},
    wire::Order,
};
use hub::Hub;
use mail::Mailer;
use serde::Deserialize;
use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use users::Users;

/// Sin conectarse todo este tiempo, se avisa: un reinicio no es noticia.
const AWAY: u64 = 5 * MINUTE;

/// `garita.toml`
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: String,
    pub data_dir: PathBuf,
    /// Dónde se ve desde afuera: `https://garita.dominio.com`, o una carpeta: `https://dominio.com/garita`. Es lo que debe mandar nginx
    pub url: String,
    #[serde(default = "real_ip")]
    pub client_ip_header: String,
    /// En `/`, la página de presentación de Garita; sin ella, lleva al panel (`/app`)
    #[serde(default)]
    pub landing: bool,
    /// Base de ubicación de las IP (`.mmdb` de ciudades): la presentación pone el servidor en el país de quien la abre
    pub geo_db: Option<PathBuf>,
    /// ¿Cualquiera puede registrarse?
    #[serde(default = "yes")]
    pub signup: bool,
    #[serde(default = "five")]
    pub agents_per_user: usize,
    /// Sin esto no hay avisos, y las cuentas entran sin confirmar el correo
    pub mail: Option<Mail>,
    /// Para las pruebas: a dónde se manda lo de Telegram, Slack y Discord, en vez de `https://`
    #[serde(default)]
    pub chats: String,
    /// De dónde sale la última versión del agente. Vacío: no se busca
    #[serde(default = "releases")]
    pub releases: String,
    /// De dónde salen las listas de IP malas
    #[serde(default)]
    pub reputation: ReputationConfig,
    /// De dónde salen las listas de quien reparte sus IP entre países (`areas.rs`)
    #[serde(default)]
    pub location: LocationConfig,
    /// Los correos de quienes revisan lo que llega de los honeypots y publican reglas para todos (`lessons.rs`). Sin
    /// `mail` nadie confirma su correo: crea esa cuenta antes de abrir el registro
    #[serde(default)]
    pub reviewers: Vec<String>,
}

/// Cada lista con su dirección; vacía = no se usa.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ReputationConfig {
    pub abuseipdb: String,
    pub ipsum: String,
}

impl Default for ReputationConfig {
    fn default() -> Self {
        let from = |path: &str| format!("https://raw.githubusercontent.com/{path}");
        Self {
            abuseipdb: from("borestad/blocklist-abuseipdb/main/abuseipdb-s100-7d.ipv4"),
            ipsum: from("stamparm/ipsum/master/ipsum.txt"),
        }
    }
}

/// Cada lista con su dirección (RFC 8805); vacía = no se usa.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LocationConfig {
    pub cloudflare: String,
    pub apple: String,
    pub starlink: String,
}

impl Default for LocationConfig {
    fn default() -> Self {
        Self {
            cloudflare: "https://api.cloudflare.com/local-ip-ranges.csv".into(),
            apple: "https://mask-api.icloud.com/egress-ip-ranges.csv".into(),
            starlink: "https://geoip.starlinkisp.net/feed.csv".into(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mail {
    /// `Garita <garita@dominio.com>`, de un dominio verificado en Resend
    pub from: String,
    #[serde(default = "resend")]
    pub url: String,
}

fn real_ip() -> String {
    "x-real-ip".into()
}
fn resend() -> String {
    "https://api.resend.com/emails".into()
}
fn releases() -> String {
    "https://github.com/judare/garita-waf/releases/latest".into()
}
fn yes() -> bool {
    true
}
fn five() -> usize {
    5
}

impl Config {
    pub fn load(path: &str) -> Result<Self, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let config: Self = toml::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
        if !config.url.starts_with("http") || config.url.ends_with('/') {
            return Err("url: como https://garita.dominio.com, sin / al final".into());
        }
        Ok(config)
    }

    /// La dirección del panel, sin la barra
    pub fn panel(&self) -> String {
        format!("{}/app", self.url)
    }

    /// `/garita`, o nada si es todo el dominio.
    pub fn base(&self) -> &str {
        let rest = self.url.split_once("://").map_or("", |(_, r)| r);
        rest.find('/').map_or("", |i| &rest[i..])
    }
}

pub struct Cloud {
    pub config: Config,
    pub users: Users,
    pub hub: Hub,
    pub mailer: Option<Arc<Mailer>>,
    pub chats: chat::Chats,
    pub reputation: Arc<reputation::Reputation>,
    pub lessons: lessons::Lessons,
    pub catalog: Arc<catalog::Catalog>,
    pub places: places::Places,
    pub areas: areas::Areas,
    pub geo: Geo,
    /// La última versión publicada; `None` mientras no se sepa
    latest: Arc<Mutex<Option<String>>>,
    /// Cuándo se buscó
    looked: AtomicU64,
    /// Desde cuándo está prendido
    since: u64,
}

impl Cloud {
    pub fn new(config: Config) -> Result<Self, String> {
        let mailer = match &config.mail {
            None => None,
            Some(mail) => {
                let dir = std::env::var_os("CREDENTIALS_DIRECTORY");
                let path = dir
                    .map_or("/etc/garita".into(), PathBuf::from)
                    .join("resend.key");
                let key = fs::read_to_string(&path);
                let key = key.map_err(|e| format!("{}: {e}", path.display()))?;
                let mailer = Mailer::new(mail.from.clone(), key.trim().into(), mail.url.clone());
                Some(Arc::new(mailer))
            }
        };
        let db = db::find()?;
        if let Some(db) = &db {
            db::ready(db)?;
        }
        let db = db.as_ref();
        Ok(Self {
            users: Users::open(&config.data_dir, db)?,
            hub: Hub::default(),
            chats: chat::Chats::new(&config.chats),
            mailer,
            reputation: Arc::new(reputation::Reputation::open(
                &config.data_dir,
                &config.reputation,
            )),
            lessons: lessons::Lessons::open(&config.data_dir, db)?,
            catalog: Arc::new(catalog::Catalog::open(db)),
            places: places::Places::open(&config.data_dir, db)?,
            areas: areas::Areas::open(&config.data_dir, &config.location),
            geo: Geo::new(config.geo_db.clone(), &config.data_dir),
            latest: Arc::default(),
            looked: AtomicU64::new(0),
            since: now(),
            config,
        })
    }

    pub fn latest(&self) -> Option<String> {
        self.latest.lock().unwrap().clone()
    }

    /// De quién salen los correos.
    pub fn sender(&self) -> &str {
        self.mailer.as_ref().map_or("", |m| &m.from)
    }

    /// Le avisa a una cuenta, por correo y en los chats que conectó. Devuelve qué falló. Bloquea.
    pub fn tell(&self, user: &str, mail: &serde_json::Value, once: &str) -> Option<String> {
        let chats = self.users.chats(user);
        if self.mailer.is_none() && chats.is_empty() {
            return Some("Este panel no manda correos, y no hay un chat conectado".into());
        }
        let part = |key: &str| mail[key].as_str().unwrap_or_default();
        let text = format!("{}\n\n{}", part("subject"), part("text"));
        let (sent, came) = std::thread::scope(|s| {
            let sending: Vec<_> = chats
                .iter()
                .map(|c| (c, s.spawn(|| self.chats.send(c, &text))))
                .collect();
            let sent = self.mailer.as_ref().map(|m| m.send(mail, once));
            let came = sending
                .into_iter()
                .map(|(c, sent)| (c, sent.join().unwrap_or(false)));
            (sent, came.collect::<Vec<_>>())
        });
        for (chat, came) in &came {
            if chat.failed == *came {
                self.users.chat_failed(user, &chat.id, !came);
            }
        }
        match sent {
            Some(sent) => sent.err(),
            None => (!came.iter().any(|c| c.1)).then(|| "No llegó a ningún chat".into()),
        }
    }

    /// Una vez por hora, y en su hilo: si GitHub demora, lo demás sigue. Si falla, vale la que ya se sabía.
    fn look(&self) {
        let url = self.config.releases.clone();
        if url.is_empty() || now().saturating_sub(self.looked.load(Ordering::Relaxed)) < HOUR {
            return;
        }
        self.looked.store(now(), Ordering::Relaxed);
        let latest = self.latest.clone();
        std::thread::spawn(move || {
            if let Some(version) = published(&url) {
                *latest.lock().unwrap() = Some(version);
            }
        });
    }

    /// Cada 6 horas, y en su hilo: las listas de ubicación, y lo que cambie, a todos los servidores.
    fn locate(self: &Arc<Self>) {
        // al apagarse también hay `tick`, y ya nadie escucha
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if !self.areas.due() {
            return;
        }
        let me = self.clone();
        std::thread::spawn(move || {
            if me.areas.refresh(|ip| me.geo.base(ip)) {
                me.geo.correct();
                runtime.block_on(me.hub.tell_all(&Order::Areas(me.areas.all())));
            }
        });
    }

    /// Cada minuto: limpia lo vencido, y avisa quién se apagó o volvió.
    pub fn tick(self: &Arc<Self>) {
        self.users.sweep();
        self.look();
        self.reputation.tick();
        self.lessons.tick();
        self.catalog.tick();
        self.geo.refresh();
        self.locate();
        let (mut here, mut gone, mut back) = (vec![], vec![], vec![]);
        // recién prendido, nadie ha alcanzado a conectarse
        let settled = now().saturating_sub(self.since) > AWAY;
        for a in self.users.all_agents() {
            let online = self.hub.line(&a.id).is_some();
            if online {
                here.push(a.id.clone());
            }
            let away = settled && a.seen > 0 && now().saturating_sub(a.seen) > AWAY;
            let turned = if online && a.told {
                back.push(a.id.clone());
                true
            } else if !online && away && !a.told {
                gone.push(a.id.clone());
                true
            } else {
                false
            };
            if turned
                && a.watch
                && let Some(user) = self.users.by_id(&a.user)
            {
                let mail = mail::turned(
                    self.sender(),
                    &user.email,
                    &a.name,
                    online,
                    &self.config.panel(),
                );
                let cloud = self.clone();
                std::thread::spawn(move || {
                    if let Some(e) = cloud.tell(&user.id, &mail, &crate::random::<12>()) {
                        eprintln!(
                            "{}",
                            serde_json::json!({ "level": "error", "msg": format!("aviso: {e}") })
                        );
                    }
                });
            }
        }
        self.users.seen(&here, None);
        self.users.seen(&gone, Some(true));
        self.users.seen(&back, Some(false));
    }
}

/// `releases/latest` de GitHub lleva a `…/tag/v1.2.3`: con eso basta, sin su API ni su límite.
fn published(url: &str) -> Option<String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .max_redirects(0)
        .max_redirects_will_error(false)
        .http_status_as_error(false)
        .build()
        .into();
    let res = agent.head(url).call().ok()?;
    version(res.headers().get("location")?.to_str().ok()?)
}

fn version(tag: &str) -> Option<String> {
    let version = tag.rsplit_once("/v")?.1;
    let parts: Vec<_> = version.split('.').collect();
    (parts.len() == 3 && parts.iter().all(|p| p.parse::<u32>().is_ok())).then(|| version.into())
}

#[cfg(test)]
mod tests {
    use super::version;

    #[test]
    fn lee_la_ultima_version() {
        let of = |tag: &str| version(&format!("https://github.com/x/y/releases/{tag}"));
        assert_eq!(of("tag/v1.12.3").as_deref(), Some("1.12.3"));
        for bad in ["", "tag/v1.2", "tag/v1.2.x", "tag/v1.2.3-beta", "tag/nueva"] {
            assert_eq!(of(bad), None, "{bad}");
        }
    }
}
