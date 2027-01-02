//! `waf.toml`: qué proyectos protege. Un proyecto nuevo es un bloque `[[apps]]` más.

use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize, de::Error};
use std::{
    collections::{BTreeSet, HashSet},
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Proxy: recibe la petición y la pasa al `upstream` del proyecto según su `Host`
    pub proxy_listen: String,
    /// Consulta: solo responde 204 o 403 (`auth_request` de nginx), para sitios estáticos sin `upstream`
    pub check_listen: String,
    pub data_dir: PathBuf,
    /// Cabecera con la IP real. La pone el proxy de adelante; los puertos del WAF nunca se exponen a internet
    #[serde(default = "real_ip")]
    pub client_ip_header: String,
    /// IP o redes que nunca se bloquean (el propio servidor). Las demás se agregan desde el panel
    #[serde(default)]
    pub trusted: Vec<String>,
    /// Base de ubicación de las IP (`.mmdb` de ciudades). Sin ella el mapa queda vacío
    pub geo_db: Option<PathBuf>,
    /// Carpeta con las listas de Tor y VPN (`lists.rs`). Sin ellas, esas reglas no hacen nada
    #[serde(default = "lists")]
    pub lists: PathBuf,
    /// Dónde está el servidor en el mapa: `[latitud, longitud]`. Sin esto, el cloud lo ubica por su IP
    #[serde(default)]
    pub location: [f64; 2],
    /// El panel. Sin esto el WAF protege igual, pero nadie lo ve ni lo ajusta
    pub cloud: Option<Cloud>,
    /// De cuando el panel iba aquí: se aceptan para no detener una actualización, y no hacen nada
    #[serde(default, rename = "mail")]
    _mail: serde::de::IgnoredAny,
    #[serde(default, rename = "admin_listen")]
    _admin: serde::de::IgnoredAny,
    /// Cada proyecto trae su archivo: `apps/<id>.toml`, al lado de este
    #[serde(default)]
    pub apps: Vec<App>,
}

/// El panel: `waf connect` se conecta a él, y por ahí llega lo que se ve y se ajusta. La llave va aparte, en `/etc/waf/cloud.key` (de root, modo 600).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cloud {
    /// `https://garita.run`, o donde esté el tuyo
    pub url: String,
    /// Otro archivo para la llave
    pub key: Option<PathBuf>,
}

fn lists() -> PathBuf {
    "/opt/waf/lists".into()
}

fn real_ip() -> String {
    "x-real-ip".into()
}

/// Qué hace el WAF con lo que detecta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Rechaza y bloquea la IP, con las cuentas que la usan
    Block,
    /// Solo rechaza: la IP puede seguir pidiendo otras cosas
    Deny,
    /// Pasa, pero queda registrada: para estrenar un proyecto sin arriesgar tráfico bueno
    Monitor,
    Off,
}

impl Mode {
    /// ¿La petición no pasa?
    pub fn stops(self) -> bool {
        matches!(self, Self::Block | Self::Deny)
    }

    /// Lo que de verdad se hace: si el proyecto no detiene nada, solo se anota.
    pub fn when(self, stop: bool) -> Self {
        if stop { self } else { Self::Monitor }
    }
}

/// Qué pasa con una petición cuando no se sabe de quién es, o falla el código del proyecto.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Failure {
    /// Sigue: el WAF nunca tumba nada
    #[default]
    Pass,
    /// 503: nada llega a la app sin revisar
    Reject,
}

/// Quién más queda por fuera al bloquear una IP.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Reach {
    /// Los usuarios que la han usado en 30 días
    #[default]
    User,
    /// El último cliente visto en ella, con toda su gente
    Customer,
}

/// Por quién se cuentan las solicitudes de un minuto. Sin sesión, o si la app no dice ese dato, se usa el siguiente:
/// cliente, usuario y, al final, siempre la IP.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Counted {
    #[default]
    Ip,
    User,
    Customer,
}

impl Counted {
    pub fn id(self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::User => "user",
            Self::Customer => "customer",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct App {
    pub id: String,
    pub name: String,
    /// `dominio.com`, `*.dominio.com` o solo una carpeta: `dominio.com/tienda`
    pub hosts: Vec<String>,
    /// Dónde está la app: `4200` (en esta máquina) o `10.0.0.5:4200` (en otra). Sin él, el proyecto solo usa la consulta
    #[serde(default, deserialize_with = "upstream")]
    pub upstream: Option<String>,
    /// Ícono en el panel: una URL https
    pub icon: Option<String>,
    /// Protege igual, pero no guarda la IP, la ubicación ni el navegador de quien visita. Solo queda la IP que se bloquea
    #[serde(default)]
    pub private: bool,
    #[serde(default = "block")]
    pub mode: Mode,
    /// Lo que se detecta en el cuerpo. Aparte porque es donde viven los falsos positivos: un editor de SQL o un correo
    /// en HTML mandan a propósito lo mismo que un ataque. Sin decirlo, se rechaza (`BODY`)
    pub body: Option<Mode>,
    /// Peticiones por minuto de una IP, o de quien diga `flood_by`, antes de frenarla
    #[serde(default = "flood")]
    pub flood_per_minute: u32,
    #[serde(default)]
    pub flood_by: Counted,
    #[serde(default)]
    pub on_failure: Failure,
    #[serde(default)]
    pub block_reach: Reach,
    /// Le manda a la app `x-waf-secret` en cada petición: así ella sabe que pasó por aquí, y puede rechazar lo demás
    #[serde(default)]
    pub sign: bool,
    /// Una ruta de su app que dice de quién es cada sesión (`identity.rs`). Sin ella no se pregunta nada
    pub identity: Option<Identity>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    /// En el `upstream` del proyecto: `/internal/waf/identity`. Desde afuera responde 404
    pub path: String,
    /// Dónde viene el token, en orden: `bearer`, `cookie:nombre`, `header:nombre` o `query:nombre`
    #[serde(default = "bearer")]
    pub token: Vec<TokenIn>,
    /// Lo que se espera a la app antes de seguir sin saber
    #[serde(default = "timeout")]
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub enum TokenIn {
    /// `Authorization: Bearer …`
    Bearer,
    Header(String),
    Cookie(String),
    Query(String),
}

impl std::str::FromStr for TokenIn {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, String> {
        let wrong = || format!("token: {text} no es bearer, cookie:…, header:… ni query:…");
        if text == "bearer" {
            return Ok(Self::Bearer);
        }
        let (place, name) = text.split_once(':').ok_or_else(wrong)?;
        if name.is_empty() || name.contains(char::is_whitespace) {
            return Err(wrong());
        }
        match place {
            "header" => Ok(Self::Header(name.to_ascii_lowercase())),
            "cookie" => Ok(Self::Cookie(name.into())),
            "query" => Ok(Self::Query(name.into())),
            _ => Err(wrong()),
        }
    }
}

impl TryFrom<String> for TokenIn {
    type Error = String;
    fn try_from(text: String) -> Result<Self, String> {
        text.parse()
    }
}

impl Identity {
    fn check(&self, app: &App) -> Result<(), String> {
        let id = &app.id;
        if app.upstream.is_none() {
            return Err(format!("{id}: identity necesita upstream"));
        }
        let odd = |c: char| c.is_whitespace() || c.is_control() || "?#%".contains(c);
        if !self.path.starts_with('/') || self.path.len() < 2 || self.path.contains(odd) {
            return Err(format!(
                "{id}: identity.path debe ser como /internal/waf/identity"
            ));
        }
        if self.token.is_empty() {
            return Err(format!("{id}: identity.token está vacío"));
        }
        if !(50..=5000).contains(&self.timeout_ms) {
            return Err(format!("{id}: identity.timeout_ms va de 50 a 5000"));
        }
        Ok(())
    }
}

fn bearer() -> Vec<TokenIn> {
    vec![TokenIn::Bearer]
}
fn timeout() -> u64 {
    1000
}

fn block() -> Mode {
    Mode::Block
}
/// Lo que se detecta en el cuerpo, mientras nadie diga otra cosa: no pasa, pero no bloquea la IP.
pub const BODY: Mode = Mode::Deny;
fn flood() -> u32 {
    1200
}

/// Los proyectos instalados, por orden de nombre. Sin carpeta, ninguno.
fn app_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(vec![]);
    };
    let mut files: Vec<_> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "toml"))
        .collect();
    files.sort();
    Ok(files)
}

/// Un puerto solo es de esta máquina. En otra se pide la IP y no un nombre: el servicio solo puede hablar con las
/// IP que `project.sh` le abre, y un nombre puede cambiar de IP.
fn address(text: &str) -> Result<String, String> {
    if let Ok(port @ 1..) = text.parse::<u16>() {
        return Ok(format!("127.0.0.1:{port}"));
    }
    let port = text.strip_prefix("localhost:").map(str::parse::<u16>);
    let known = matches!(port, Some(Ok(1..)))
        || text
            .parse::<SocketAddr>()
            .is_ok_and(|a| a.port() > 0 && !a.ip().is_unspecified() && !a.ip().is_multicast());
    known.then(|| text.to_string()).ok_or(format!(
        "upstream: \"{text}\" no sirve; es un puerto de esta máquina (5000) o la IP y el puerto de otra (10.0.0.5:5000), sin http://"
    ))
}

fn upstream<'de, D: Deserializer<'de>>(from: D) -> Result<Option<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Written {
        Port(u16),
        Text(String),
    }
    let text = match Written::deserialize(from)? {
        Written::Port(port) => port.to_string(),
        Written::Text(text) => text,
    };
    address(&text).map(Some).map_err(D::Error::custom)
}

impl Config {
    /// Las apps que viven en otra máquina. `project.sh` le abre al servicio esas IP y ninguna más
    pub fn remotes(&self) -> BTreeSet<SocketAddr> {
        let all = self.apps.iter().filter_map(|a| a.upstream.as_ref());
        all.filter_map(|u| u.parse::<SocketAddr>().ok())
            .filter(|a| !a.ip().is_loopback())
            .collect()
    }

    pub fn load(path: &str) -> Result<Self, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let mut config: Self = toml::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
        for file in app_files(&Path::new(path).with_file_name("apps"))? {
            let name = file.display();
            let text = fs::read_to_string(&file).map_err(|e| format!("{name}: {e}"))?;
            let app: App = toml::from_str(&text).map_err(|e| format!("{name}: {e}"))?;
            // así se sabe qué archivo quitar para sacar un proyecto
            if file.file_stem().and_then(|n| n.to_str()) != Some(&app.id) {
                return Err(format!("{name}: debe llamarse {}.toml", app.id));
            }
            config.apps.push(app);
        }
        config.checked()
    }

    #[cfg(test)]
    pub fn parse(text: &str) -> Result<Self, String> {
        toml::from_str::<Self>(text)
            .map_err(|e| e.to_string())?
            .checked()
    }

    fn checked(self) -> Result<Self, String> {
        let config = self;
        let (mut ids, mut hosts) = (HashSet::new(), HashSet::new());
        for app in &config.apps {
            if !ids.insert(&app.id) {
                return Err(format!("proyecto repetido: {}", app.id));
            }
            if app.hosts.is_empty() {
                return Err(format!("{}: sin hosts", app.id));
            }
            if app.sign && app.upstream.is_none() {
                return Err(format!("{}: sign necesita upstream", app.id));
            }
            if let Some(identity) = &app.identity {
                identity.check(app)?;
            }
            for host in &app.hosts {
                if !hosts.insert(host) {
                    return Err(format!("dominio en dos proyectos: {host}"));
                }
            }
        }
        if let Some(cloud) = &config.cloud {
            let local = ["http://127.0.0.1:", "http://localhost:"];
            // la llave no viaja en claro
            if !cloud.url.starts_with("https://") && !local.iter().any(|l| cloud.url.starts_with(l))
            {
                return Err("cloud.url debe empezar por https://".into());
            }
            if cloud.url.ends_with('/') {
                return Err("cloud.url va sin / al final".into());
            }
        }
        for ip in &config.trusted {
            crate::ip::parse_net(ip).ok_or(format!("trusted: {ip} no es una IP"))?;
        }
        Ok(config)
    }

    pub fn trusted_nets(&self) -> Vec<IpNet> {
        self.trusted
            .iter()
            .filter_map(|t| crate::ip::parse_net(t))
            .collect()
    }

    /// El proyecto de una petición. Gana el dominio exacto sobre el comodín, y en él la carpeta más larga.
    pub fn app_of(&self, host: &str, uri: &str) -> Option<&App> {
        let host = host
            .split(':')
            .next()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let path = clean(uri);
        self.apps
            .iter()
            .flat_map(|a| a.hosts.iter().map(move |h| (a, h.as_str())))
            .filter_map(|(app, place)| {
                let (domain, folder) = place.split_once('/').unwrap_or((place, ""));
                let exact = domain == host;
                let wild = || domain.strip_prefix('*').is_some_and(|s| host.ends_with(s));
                let inside = folder.is_empty()
                    || path
                        .strip_prefix(&folder.to_ascii_lowercase())
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
                (inside && (exact || wild())).then_some((exact, domain.len(), folder.len(), app))
            })
            .max_by_key(|(exact, domain, folder, _)| (*exact, *domain, *folder))
            .map(|(.., app)| app)
    }
}

/// La ruta como la entiende nginx, sin la primera barra: `//a/../%62` es `b`.
pub fn clean(uri: &str) -> String {
    let path = uri.split(['?', '#']).next().unwrap_or("");
    let path = percent_encoding::percent_decode_str(path).decode_utf8_lossy();
    let mut parts = vec![];
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    parts.join("/").to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identidad_bien_escrita() {
        let load = |app: &str| {
            Config::parse(&format!(
                "proxy_listen=''\ncheck_listen=''\ndata_dir=''\n[[apps]]\nid='a'\nname='A'\nhosts=['a.co']\n{app}"
            ))
        };
        let up = "upstream='127.0.0.1:1'\n[apps.identity]\n";
        let ok = load(&format!("{up}path='/waf/who'")).unwrap();
        let identity = ok.apps[0].identity.as_ref().unwrap();
        assert_eq!((&identity.token, identity.timeout_ms), (&bearer(), 1000));
        assert!(load(&format!("{up}path='/w'\ntoken=['cookie:sid','query:t']")).is_ok());
        for wrong in [
            "path='w'",
            "path='/w?x'",
            "path='/w'\ntoken=['sid']",
            "path='/w'\ntoken=[]",
            "path='/w'\ntimeout_ms=0",
            "path='/w'\nsecret='x'",
        ] {
            assert!(load(&format!("{up}{wrong}")).is_err(), "{wrong}");
        }
        assert!(load("[apps.identity]\npath='/w'").is_err());
    }

    #[test]
    fn la_app_en_esta_maquina_o_en_otra() {
        let load = |upstream: &str| {
            Config::parse(&format!(
                "proxy_listen=''\ncheck_listen=''\ndata_dir=''\n[[apps]]\nid='a'\nname='A'\nhosts=['a.co']\nupstream={upstream}"
            ))
        };
        for (written, address, remote) in [
            ("5000", "127.0.0.1:5000", false),
            ("'5000'", "127.0.0.1:5000", false),
            ("'127.0.0.1:5000'", "127.0.0.1:5000", false),
            ("'localhost:5000'", "localhost:5000", false),
            ("'[::1]:5000'", "[::1]:5000", false),
            ("'10.0.0.5:5000'", "10.0.0.5:5000", true),
            ("'[2001:db8::5]:80'", "[2001:db8::5]:80", true),
        ] {
            let config = load(written).unwrap();
            assert_eq!(config.apps[0].upstream.as_deref(), Some(address));
            assert_eq!(config.remotes().len(), remote as usize, "{written}");
        }
        for wrong in [
            "0",
            "70000",
            "''",
            "'10.0.0.5'",
            "'10.0.0.5:0'",
            "'0.0.0.0:80'",
            "'http://10.0.0.5:80'",
            "'10.0.0.5:80/x'",
            "'app.co:80'",
            "'localhost'",
        ] {
            assert!(load(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn cada_proyecto_en_su_archivo() {
        let dir = std::env::temp_dir().join(format!("waf-apps-{}", std::process::id()));
        fs::create_dir_all(dir.join("apps")).unwrap();
        let main = dir.join("waf.toml");
        fs::write(&main, include_str!("../deploy/waf.example.toml")).unwrap();
        let load = || Config::load(main.to_str().unwrap());
        assert!(load().unwrap().apps.is_empty());

        let app = include_str!("../deploy/app.example.toml");
        fs::write(dir.join("apps/tienda.toml"), app).unwrap();
        let config = load().unwrap();
        assert_eq!(config.app_of("api.tienda.co", "/").unwrap().id, "tienda");

        fs::write(dir.join("apps/otro.toml"), app).unwrap();
        assert!(load().unwrap_err().contains("debe llamarse tienda.toml"));
        fs::remove_dir_all(dir).unwrap();
    }
}
