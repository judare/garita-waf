//! El cloud: donde se registra la gente, saca la llave de cada agente y abre su panel. Lo que ese panel muestra vive en
//! el servidor del agente: aquí pasa (`hub.rs`), pero no se guarda. Si el cloud se cae, los agentes protegen igual.

pub mod files;
pub mod hub;
pub mod mail;
pub mod mcp;
pub mod mfa;
pub mod server;
pub mod users;

use crate::store::{MINUTE, now};
use hub::Hub;
use mail::Mailer;
use serde::Deserialize;
use std::{fs, path::PathBuf, sync::Arc};
use users::Users;

/// Sin conectarse todo este tiempo, se avisa: un reinicio no es noticia.
const AWAY: u64 = 5 * MINUTE;

/// `garita.toml`
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: String,
    pub data_dir: PathBuf,
    /// Dónde se ve desde afuera: `https://dominio.com/garita`. Su carpeta es la que debe mandar nginx
    pub url: String,
    #[serde(default = "real_ip")]
    pub client_ip_header: String,
    /// ¿Cualquiera puede registrarse?
    #[serde(default = "yes")]
    pub signup: bool,
    #[serde(default = "five")]
    pub agents_per_user: usize,
    /// Sin esto no hay avisos, y las cuentas entran sin confirmar el correo
    pub mail: Option<Mail>,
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
            return Err("url: como https://dominio.com/garita, sin / al final".into());
        }
        Ok(config)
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
        Ok(Self {
            users: Users::open(&config.data_dir)?,
            hub: Hub::default(),
            mailer,
            since: now(),
            config,
        })
    }

    /// Cada minuto: limpia lo vencido, y avisa quién se apagó o volvió.
    pub fn tick(&self) {
        self.users.sweep();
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
                && let Some(mailer) = self.mailer.clone()
                && let Some(user) = self.users.by_id(&a.user)
            {
                let mail =
                    mail::turned(&mailer.from, &user.email, &a.name, online, &self.config.url);
                std::thread::spawn(move || {
                    if let Err(e) = mailer.send(&mail, &crate::random::<12>()) {
                        eprintln!(
                            "{}",
                            serde_json::json!({ "level": "error", "msg": format!("correo: {e}") })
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
