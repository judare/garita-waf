//! Las cuentas del cloud, sus agentes y sus sesiones, en `users.json`. De las contraseñas queda el hash; de las llaves,
//! los códigos y las sesiones, su sha256.

use super::{mfa::Mfa, server::BAD};
use crate::{
    store::{DAY, HOUR, MINUTE, now, replace},
    wire::sha256,
};
use argon2::{
    Argon2, PasswordHash, PasswordHasher, PasswordVerifier,
    password_hash::{SaltString, rand_core::OsRng},
};
use hyper::StatusCode;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
};

type Said<T> = Result<T, (StatusCode, &'static str)>;

const SESSION: u64 = 7 * DAY;
const CODE: u64 = 15 * MINUTE;
/// Veces que se puede escribir mal un código.
const TRIES: u8 = 5;
/// Llaves de MCP por cuenta.
const KEYS: usize = 10;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: String,
    pub email: String,
    hash: String,
    pub verified: bool,
    pub at: u64,
    #[serde(default)]
    code: Option<Code>,
    #[serde(default)]
    pub mfa: Option<Mfa>,
    /// El que está activando y aún no confirma
    #[serde(default)]
    mfa_new: Option<Mfa>,
}

/// Desde dónde se abrió una sesión.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct From {
    pub ip: String,
    pub agent: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    user: String,
    until: u64,
    pub at: u64,
    #[serde(flatten)]
    pub from: From,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Code {
    hash: String,
    until: u64,
    tries: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Agent {
    pub id: String,
    pub user: String,
    pub name: String,
    key: String,
    pub at: u64,
    /// Cuándo se desconectó, o la última vez que se le vio; 0 = nunca
    #[serde(default)]
    pub seen: u64,
    /// Avisar por correo si se apaga
    #[serde(default = "yes")]
    pub watch: bool,
    /// Ya se avisó que está apagado
    #[serde(default)]
    pub told: bool,
}

/// Con la que un asistente entra por MCP (`mcp.rs`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Key {
    pub id: String,
    user: String,
    pub name: String,
    key: String,
    /// También puede cambiar, no solo ver
    pub write: bool,
    pub at: u64,
    /// La última vez que se usó, con una hora de precisión; 0 = nunca
    #[serde(default)]
    pub used: u64,
}

fn yes() -> bool {
    true
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Data {
    users: Vec<User>,
    agents: Vec<Agent>,
    keys: Vec<Key>,
    /// sha256 del token → de quién es
    sessions: HashMap<String, Session>,
}

pub struct Users {
    path: PathBuf,
    data: Mutex<Data>,
    /// (qué, de quién) → cuándo lo intentó
    tries: Mutex<HashMap<(&'static str, String), Vec<u64>>>,
}

pub fn hash(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default().hash_password(password.as_bytes(), &salt);
    hash.map(|h| h.to_string()).map_err(|e| e.to_string())
}

fn matches(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|h| {
        Argon2::default()
            .verify_password(password.as_bytes(), &h)
            .is_ok()
    })
}

pub fn clean(email: &str) -> Said<String> {
    let email = email.trim().to_lowercase();
    if super::mail::is_mail(&email) {
        Ok(email)
    } else {
        Err((StatusCode::BAD_REQUEST, "Ese correo está mal escrito"))
    }
}

pub fn strong(password: &str) -> Said<()> {
    if (10..=200).contains(&password.chars().count()) {
        Ok(())
    } else {
        Err((
            StatusCode::BAD_REQUEST,
            "La contraseña lleva mínimo 10 caracteres",
        ))
    }
}

const WRONG_SECOND: (StatusCode, &str) = (
    StatusCode::BAD_REQUEST,
    "Ese código de tu app no sirve o ya se usó",
);
const WRONG_CODE: (StatusCode, &str) = (StatusCode::BAD_REQUEST, "Ese código no sirve o ya venció");

impl Users {
    pub fn open(dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let path = dir.join("users.json");
        let data = match fs::read(&path) {
            // ilegible: seguir borraría las cuentas
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("users.json: {e}"))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Data::default(),
            Err(e) => return Err(format!("users.json: {e}")),
        };
        Ok(Self {
            path,
            data: Mutex::new(data),
            tries: Mutex::default(),
        })
    }

    fn data(&self) -> MutexGuard<'_, Data> {
        self.data.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Cambia algo y lo escribe antes de responder.
    fn change<T>(&self, change: impl FnOnce(&mut Data) -> Said<T>) -> Said<T> {
        let mut data = self.data();
        let done = change(&mut data);
        let saved = serde_json::to_vec(&*data).map_err(std::io::Error::other);
        match saved.and_then(|bytes| replace(&self.path, &bytes)) {
            Ok(()) => done,
            Err(e) => {
                eprintln!("{{\"level\":\"error\",\"msg\":\"no se guardaron las cuentas: {e}\"}}");
                Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "No se pudo guardar. Intenta otra vez",
                ))
            }
        }
    }

    /// Se anota antes de comparar: muchos a la vez no prueban más de los permitidos.
    pub fn gate(&self, what: &'static str, who: &str, most: usize, window: u64) -> Said<()> {
        let mut tries = self.tries.lock().unwrap_or_else(PoisonError::into_inner);
        if tries.len() > 10_000 {
            tries.retain(|_, t| t.last().is_some_and(|t| now() - t < DAY));
        }
        let mine = tries.entry((what, who.into())).or_default();
        mine.retain(|t| now() - t < window);
        if mine.len() >= most {
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                "Demasiados intentos. Espera un rato.",
            ));
        }
        mine.push(now());
        Ok(())
    }

    pub fn forget(&self, what: &'static str, who: &str) {
        let mut tries = self.tries.lock().unwrap_or_else(PoisonError::into_inner);
        tries.remove(&(what, who.into()));
    }

    /// Crea la cuenta sin confirmar. `Ok(None)` = ese correo ya tiene una confirmada.
    /// Quien repite antes de confirmar deja su contraseña: por eso `verify` la pide otra vez.
    pub fn signup(&self, email: &str, password: &str) -> Said<Option<String>> {
        let hash = hash(password).map_err(|_| BAD)?;
        self.change(|d| {
            let code = code();
            match d.users.iter_mut().find(|u| u.email == email) {
                Some(u) if u.verified => return Ok(None),
                Some(u) => (u.hash, u.code) = (hash, Some(Code::new(&code))),
                None => d.users.push(User {
                    id: crate::random::<8>(),
                    email: email.into(),
                    hash,
                    verified: false,
                    at: now(),
                    code: Some(Code::new(&code)),
                    mfa: None,
                    mfa_new: None,
                }),
            }
            Ok(Some(code))
        })
    }

    /// Un código para poner otra contraseña, si ese correo tiene cuenta.
    pub fn forgot(&self, email: &str) -> Said<Option<String>> {
        self.change(|d| {
            let Some(user) = d.users.iter_mut().find(|u| u.email == email) else {
                return Ok(None);
            };
            let code = code();
            user.code = Some(Code::new(&code));
            Ok(Some(code))
        })
    }

    /// Confirma el correo. La contraseña debe ser la de la cuenta.
    pub fn verify(&self, email: &str, password: &str, code: &str, from: From) -> Said<String> {
        let stored = self.find(email).ok_or(WRONG_CODE)?;
        if !matches(password, &stored.hash) {
            return Err(WRONG_CODE);
        }
        self.change(|d| {
            let user = d.users.iter_mut().find(|u| u.email == email);
            let user = user.filter(|u| u.hash == stored.hash).ok_or(WRONG_CODE)?;
            user.spend(code)?;
            user.verified = true;
            let id = user.id.clone();
            Ok(d.session(&id, from))
        })
    }

    /// Cambia la contraseña con el código del correo y cierra las demás sesiones. Con MFA también lo pide (`None`): quien
    /// lea el correo de alguien no entra solo con eso.
    pub fn reset(
        &self,
        email: &str,
        password: &str,
        code: &str,
        second: &str,
        from: From,
    ) -> Said<Option<String>> {
        let hash = hash(password).map_err(|_| BAD)?;
        self.change(|d| {
            let user = d.users.iter_mut().find(|u| u.email == email);
            let user = user.ok_or(WRONG_CODE)?;
            user.check(code)?;
            if !user.second(second)? {
                return Ok(None);
            }
            user.code = None;
            user.hash = hash;
            user.verified = true;
            let id = user.id.clone();
            d.sessions.retain(|_, s| s.user != id);
            // quien la recupera quizás la perdió: tampoco quedan las llaves que otro haya sacado
            d.keys.retain(|k| k.user != id);
            Ok(Some(d.session(&id, from)))
        })
    }

    /// `None` = la contraseña está bien, pero falta el código de su MFA.
    pub fn login(
        &self,
        email: &str,
        password: &str,
        second: &str,
        from: From,
    ) -> Said<Option<String>> {
        // siempre se calcula un hash: el tiempo no dice si la cuenta existe
        const NOBODY: &str = "$argon2id$v=19$m=19456,t=2,p=1$bmFkaWVuYWRpZW5hZGll$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let user = self.find(email);
        let good = matches(password, user.as_ref().map_or(NOBODY, |u| &u.hash));
        let user = user
            .filter(|_| good)
            .ok_or((StatusCode::UNAUTHORIZED, "Correo o contraseña incorrectos"))?;
        if !user.verified {
            return Err((StatusCode::FORBIDDEN, "Falta confirmar tu correo"));
        }
        self.change(|d| {
            let mine = d.user(&user.id)?;
            // la cambiaron mientras se comparaba
            if mine.hash != user.hash {
                return Err(BAD);
            }
            if !mine.second(second)? {
                return Ok(None);
            }
            Ok(Some(d.session(&user.id, from)))
        })
    }

    /// Lo delicado de la cuenta pide otra vez la contraseña: una sesión abierta en otra parte no alcanza.
    pub fn confirm(&self, id: &str, password: &str) -> Said<()> {
        let user = self.by_id(id).ok_or(BAD)?;
        if matches(password, &user.hash) {
            Ok(())
        } else {
            Err((StatusCode::BAD_REQUEST, "Esa no es tu contraseña"))
        }
    }

    /// Cambia la contraseña y cierra las demás sesiones.
    pub fn change_password(&self, id: &str, new: &str, token: &str) -> Said<()> {
        let hash = hash(new).map_err(|_| BAD)?;
        self.change(|d| {
            d.user(id)?.hash = hash;
            d.close_others(id, token);
            Ok(())
        })
    }

    pub fn close_others(&self, id: &str, token: &str) -> Said<()> {
        self.change(|d| {
            d.close_others(id, token);
            Ok(())
        })
    }

    /// Las sesiones abiertas de una cuenta, la última primero; `true` = esta.
    pub fn sessions(&self, id: &str, token: &str) -> Vec<(Session, bool)> {
        let (data, this) = (self.data(), sha256(token));
        let mine = data
            .sessions
            .iter()
            .filter(|(_, s)| s.user == id && s.until > now());
        let mut list: Vec<_> = mine.map(|(k, s)| (s.clone(), *k == this)).collect();
        list.sort_by_key(|(s, this)| (!this, std::cmp::Reverse(s.at)));
        list
    }

    /// Prepara el MFA: no se exige hasta `mfa_on`.
    pub fn mfa_start(&self, id: &str) -> Said<Mfa> {
        self.change(|d| {
            let mfa = Mfa::new();
            d.user(id)?.mfa_new = Some(mfa.clone());
            Ok(mfa)
        })
    }

    /// Lo activa si la app da el código correcto, y entrega los de respaldo.
    pub fn mfa_on(&self, id: &str, code: &str, token: &str) -> Said<Vec<String>> {
        self.change(|d| {
            let user = d.user(id)?;
            let mut mfa = user.mfa_new.clone().ok_or(BAD)?;
            if !mfa.spend(code) {
                return Err(WRONG_SECOND);
            }
            let backup = mfa.renew();
            (user.mfa, user.mfa_new) = (Some(mfa), None);
            d.close_others(id, token);
            Ok(backup)
        })
    }

    pub fn mfa_off(&self, id: &str, code: &str) -> Said<()> {
        self.change(|d| {
            let user = d.user(id)?;
            if user.mfa.is_none() || !user.second(code)? {
                return Err(WRONG_SECOND);
            }
            user.mfa = None;
            Ok(())
        })
    }

    /// Para borrar la cuenta también se pide el MFA. Devuelve sus agentes, que falta borrar.
    pub fn remove(&self, id: &str, code: &str) -> Said<Vec<Agent>> {
        self.change(|d| {
            if !d.user(id)?.second(code)? {
                return Err(WRONG_SECOND);
            }
            let (gone, left) = std::mem::take(&mut d.agents)
                .into_iter()
                .partition(|a| a.user == id);
            d.agents = left;
            d.users.retain(|u| u.id != id);
            d.sessions.retain(|_, s| s.user != id);
            d.keys.retain(|k| k.user != id);
            Ok(gone)
        })
    }

    fn find(&self, email: &str) -> Option<User> {
        self.data().users.iter().find(|u| u.email == email).cloned()
    }

    pub fn by_id(&self, id: &str) -> Option<User> {
        self.data().users.iter().find(|u| u.id == id).cloned()
    }

    /// La cuenta de una sesión abierta.
    pub fn who(&self, token: &str) -> Option<User> {
        let id = {
            let data = self.data();
            let session = data.sessions.get(&sha256(token))?;
            (session.until > now()).then(|| session.user.clone())?
        };
        self.by_id(&id)
    }

    pub fn logout(&self, token: &str) -> Said<()> {
        self.change(|d| {
            d.sessions.remove(&sha256(token));
            Ok(())
        })
    }

    pub fn agents(&self, user: &str) -> Vec<Agent> {
        let data = self.data();
        let mine = data.agents.iter().filter(|a| a.user == user);
        mine.cloned().collect()
    }

    pub fn all_agents(&self) -> Vec<Agent> {
        self.data().agents.clone()
    }

    /// El agente de esta llave.
    pub fn agent_of(&self, key: &str) -> Option<Agent> {
        let key = sha256(key);
        let data = self.data();
        data.agents.iter().find(|a| a.key == key).cloned()
    }

    /// Un agente nuevo y su llave, que no se vuelve a mostrar.
    pub fn add_agent(&self, user: &str, name: &str, most: usize) -> Said<(String, String)> {
        let name = named(name)?;
        self.change(|d| {
            if d.agents.iter().filter(|a| a.user == user).count() >= most {
                return Err((StatusCode::CONFLICT, "Ya tienes el máximo de servidores"));
            }
            let (id, key) = (crate::random::<6>(), new_key("gk"));
            d.agents.push(Agent {
                id: id.clone(),
                user: user.into(),
                name,
                key: sha256(&key),
                at: now(),
                seen: 0,
                watch: true,
                told: false,
            });
            Ok((id, key))
        })
    }

    pub fn rename_agent(&self, user: &str, id: &str, name: &str) -> Said<()> {
        let name = named(name)?;
        self.change(|d| {
            d.agent(user, id)?.name = name;
            Ok(())
        })
    }

    pub fn watch_agent(&self, user: &str, id: &str, watch: bool) -> Said<()> {
        self.change(|d| {
            d.agent(user, id)?.watch = watch;
            Ok(())
        })
    }

    /// Anota que se le vio, y si se avisó que está apagado.
    pub fn seen(&self, ids: &[String], told: Option<bool>) {
        if ids.is_empty() {
            return;
        }
        let _ = self.change(|d| {
            for a in d.agents.iter_mut().filter(|a| ids.contains(&a.id)) {
                match told {
                    Some(told) => a.told = told,
                    None => a.seen = now(),
                }
            }
            Ok(())
        });
    }

    /// Otra llave: la anterior deja de servir ya.
    pub fn new_key(&self, user: &str, id: &str) -> Said<String> {
        self.change(|d| {
            let key = new_key("gk");
            d.agent(user, id)?.key = sha256(&key);
            Ok(key)
        })
    }

    pub fn remove_agent(&self, user: &str, id: &str) -> Said<()> {
        self.change(|d| {
            d.agent(user, id)?;
            d.agents.retain(|a| a.id != id);
            Ok(())
        })
    }

    /// Las llaves de MCP de una cuenta.
    pub fn keys(&self, user: &str) -> Vec<Key> {
        let data = self.data();
        data.keys
            .iter()
            .filter(|k| k.user == user)
            .cloned()
            .collect()
    }

    /// Una llave de MCP, que no se vuelve a mostrar.
    pub fn add_key(&self, user: &str, name: &str, write: bool) -> Said<(String, String)> {
        let name = named(name)?;
        self.change(|d| {
            d.user(user)?;
            if d.keys.iter().filter(|k| k.user == user).count() >= KEYS {
                return Err((StatusCode::CONFLICT, "Ya tienes el máximo de llaves"));
            }
            let (id, key) = (crate::random::<6>(), new_key("gm"));
            d.keys.push(Key {
                id: id.clone(),
                user: user.into(),
                name,
                key: sha256(&key),
                write,
                at: now(),
                used: 0,
            });
            Ok((id, key))
        })
    }

    pub fn remove_key(&self, user: &str, id: &str) -> Said<()> {
        self.change(|d| {
            let before = d.keys.len();
            d.keys.retain(|k| k.user != user || k.id != id);
            if d.keys.len() < before {
                Ok(())
            } else {
                Err(BAD)
            }
        })
    }

    /// De quién es una llave de MCP.
    pub fn key_of(&self, key: &str) -> Option<(User, Key)> {
        let hash = sha256(key);
        let found = self.data().keys.iter().find(|k| k.key == hash).cloned()?;
        let user = self.by_id(&found.user)?;
        // una escritura por hora, no por llamada
        if now().saturating_sub(found.used) > HOUR {
            let _ = self.change(|d| {
                let mine = d.keys.iter_mut().find(|k| k.id == found.id);
                mine.ok_or(BAD)?.used = now();
                Ok(())
            });
        }
        Some((user, found))
    }

    /// Quita lo vencido, y las cuentas que nadie confirmó en un día.
    pub fn sweep(&self) {
        let old = |d: &Data| {
            let now = now();
            d.sessions.values().any(|s| s.until <= now)
                || d.users.iter().any(|u| !u.verified && now - u.at > DAY)
        };
        if old(&self.data()) {
            let _ = self.change(|d| {
                d.sessions.retain(|_, s| s.until > now());
                d.users.retain(|u| u.verified || now() - u.at <= DAY);
                Ok(())
            });
        }
        let mut tries = self.tries.lock().unwrap_or_else(PoisonError::into_inner);
        tries.retain(|_, t| t.last().is_some_and(|t| now() - t < HOUR));
    }
}

impl Data {
    fn session(&mut self, user: &str, from: From) -> String {
        let token = crate::random::<32>();
        let session = Session {
            user: user.into(),
            until: now() + SESSION,
            at: now(),
            from,
        };
        self.sessions.insert(sha256(&token), session);
        token
    }

    fn close_others(&mut self, user: &str, token: &str) {
        let this = sha256(token);
        self.sessions.retain(|k, s| s.user != user || *k == this);
    }

    fn user(&mut self, id: &str) -> Said<&mut User> {
        self.users.iter_mut().find(|u| u.id == id).ok_or(BAD)
    }

    /// Solo los suyos.
    fn agent(&mut self, user: &str, id: &str) -> Said<&mut Agent> {
        let mut mine = self.agents.iter_mut();
        mine.find(|a| a.id == id && a.user == user).ok_or(BAD)
    }
}

impl Code {
    fn new(code: &str) -> Self {
        Self {
            hash: sha256(code),
            until: now() + CODE,
            tries: 0,
        }
    }
}

impl User {
    /// Un código sirve una vez.
    fn spend(&mut self, code: &str) -> Said<()> {
        self.check(code)?;
        self.code = None;
        Ok(())
    }

    /// El segundo paso: `false` = lo tiene y no lo mandó.
    fn second(&mut self, code: &str) -> Said<bool> {
        match &mut self.mfa {
            None => Ok(true),
            Some(_) if code.trim().is_empty() => Ok(false),
            Some(mfa) => mfa.spend(code).then_some(true).ok_or(WRONG_SECOND),
        }
    }

    fn check(&mut self, code: &str) -> Said<()> {
        let mine = self.code.as_mut().ok_or(WRONG_CODE)?;
        mine.tries += 1;
        if mine.until < now() || mine.tries > TRIES {
            self.code = None;
            return Err(WRONG_CODE);
        }
        if mine.hash != sha256(code.trim()) {
            return Err(WRONG_CODE);
        }
        // volver a pedir el MFA no gasta los intentos
        mine.tries -= 1;
        Ok(())
    }
}

fn code() -> String {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).expect("el sistema da números al azar");
    format!("{:06}", u64::from_le_bytes(bytes) % 1_000_000)
}

/// `gk_…` de un agente, `gm_…` de MCP: el prefijo deja reconocerla si se filtra.
fn new_key(kind: &str) -> String {
    format!("{kind}_{}", crate::random::<24>())
}

fn named(name: &str) -> Said<String> {
    let name: String = name.trim().chars().filter(|c| !c.is_control()).collect();
    if (1..=60).contains(&name.chars().count()) {
        Ok(name)
    } else {
        Err((StatusCode::BAD_REQUEST, "Ponle un nombre"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn users(name: &str) -> Users {
        let dir = std::env::temp_dir().join(format!("garita-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Users::open(&dir).unwrap()
    }

    #[test]
    fn registrarse_y_entrar() {
        let u = users("entrar");
        let code = u.signup("ana@x.co", "clave-larga-1").unwrap().unwrap();
        assert!(
            u.login("ana@x.co", "clave-larga-1", "", From::default())
                .is_err()
        );
        let wrong = if code == "000000" { "000001" } else { "000000" };
        assert!(
            u.verify("ana@x.co", "clave-larga-1", wrong, From::default())
                .is_err()
        );
        let token = u
            .verify("ana@x.co", "clave-larga-1", &code, From::default())
            .unwrap();
        assert_eq!(u.who(&token).unwrap().email, "ana@x.co");
        assert!(
            u.verify("ana@x.co", "clave-larga-1", &code, From::default())
                .is_err()
        );
        assert!(
            u.login("ana@x.co", "otra", "", From::default()).is_err()
                && u.login("no@x.co", "otra", "", From::default()).is_err()
        );
        assert!(
            u.login("ana@x.co", "clave-larga-1", "", From::default())
                .is_ok()
        );
        assert!(u.signup("ana@x.co", "clave-larga-2").unwrap().is_none());
        // se guarda, y ni la contraseña ni el token quedan escritos
        let text = fs::read_to_string(&u.path).unwrap();
        assert!(!text.contains("clave-larga") && !text.contains(&token));
        let again = Users::open(u.path.parent().unwrap()).unwrap();
        assert!(again.who(&token).is_some());
    }

    #[test]
    fn nadie_confirma_con_la_clave_de_otro() {
        let u = users("robo");
        u.signup("ana@x.co", "la-de-ana-123").unwrap();
        // alguien se registra encima con otra clave; a Ana le llega ese código
        let code = u.signup("ana@x.co", "la-del-otro-1").unwrap().unwrap();
        assert!(
            u.verify("ana@x.co", "la-de-ana-123", &code, From::default())
                .is_err()
        );
        assert!(!u.find("ana@x.co").unwrap().verified);
    }

    #[test]
    fn codigos_y_contrasena_nueva() {
        let u = users("codigo");
        let code = u.signup("ana@x.co", "clave-larga-1").unwrap().unwrap();
        let old = u
            .verify("ana@x.co", "clave-larga-1", &code, From::default())
            .unwrap();
        assert!(u.forgot("no@x.co").unwrap().is_none());
        let code = u.forgot("ana@x.co").unwrap().unwrap();
        for _ in 0..5 {
            assert!(
                u.reset("ana@x.co", "clave-larga-2", "x", "", From::default())
                    .is_err()
            );
        }
        assert!(
            u.reset("ana@x.co", "clave-larga-2", &code, "", From::default())
                .is_err()
        );
        let code = u.forgot("ana@x.co").unwrap().unwrap();
        assert!(
            u.reset("ana@x.co", "clave-larga-2", &code, "", From::default())
                .is_ok()
        );
        assert!(
            u.who(&old).is_none()
                && u.login("ana@x.co", "clave-larga-1", "", From::default())
                    .is_err()
        );
    }

    #[test]
    fn con_mfa_se_pide() {
        let u = users("mfa");
        let enter = |code: &str| u.login("ana@x.co", "clave-larga-1", code, From::default());
        let code = u.signup("ana@x.co", "clave-larga-1").unwrap().unwrap();
        let token = u
            .verify("ana@x.co", "clave-larga-1", &code, From::default())
            .unwrap();
        let other = enter("").unwrap().unwrap();
        let id = u.who(&token).unwrap().id;
        let mfa = u.mfa_start(&id).unwrap();
        // sin confirmar no se exige
        assert!(enter("").unwrap().is_some() && u.mfa_on(&id, "x", &token).is_err());
        let backup = u.mfa_on(&id, &mfa.current(), &token).unwrap();
        assert!(u.who(&other).is_none() && u.who(&token).is_some());
        assert!(enter("").unwrap().is_none() && enter("000").is_err());
        // el que activó ya se gastó
        assert!(enter(&mfa.current()).is_err());
        assert!(enter(&backup[0]).unwrap().is_some() && enter(&backup[0]).is_err());
        // cambiar la contraseña por correo no lo salta
        let code = u.forgot("ana@x.co").unwrap().unwrap();
        let reset =
            |second: &str| u.reset("ana@x.co", "clave-larga-2", &code, second, From::default());
        assert!(reset("").unwrap().is_none() && reset("mal").is_err());
        assert!(u.confirm(&id, "clave-larga-1").is_ok());
        assert!(reset(&backup[1]).unwrap().is_some());
        assert!(u.confirm(&id, "clave-larga-2").is_ok() && u.confirm(&id, "x").is_err());
        assert!(u.mfa_off(&id, "").is_err() && u.remove(&id, "").is_err());
        u.mfa_off(&id, &backup[2]).unwrap();
        u.add_agent(&id, "Uno", 5).unwrap();
        assert_eq!(u.remove(&id, "").unwrap().len(), 1);
        assert!(u.by_id(&id).is_none() && u.all_agents().is_empty());
    }

    #[test]
    fn cada_quien_con_sus_agentes() {
        let u = users("agentes");
        let (id, key) = u.add_agent("ana", " Servidor ", 2).unwrap();
        assert_eq!(u.agent_of(&key).unwrap().name, "Servidor");
        assert!(u.agent_of("gk_x").is_none());
        assert!(u.new_key("beto", &id).is_err() && u.remove_agent("beto", &id).is_err());
        assert!(u.rename_agent("beto", &id, "Mío").is_err() && u.agents("beto").is_empty());
        let other = u.new_key("ana", &id).unwrap();
        assert!(u.agent_of(&key).is_none() && u.agent_of(&other).is_some());
        u.add_agent("ana", "Otro", 2).unwrap();
        assert!(u.add_agent("ana", "Uno más", 2).is_err());
        u.remove_agent("ana", &id).unwrap();
        assert!(u.agent_of(&other).is_none());
    }

    #[test]
    fn llaves_de_mcp() {
        let u = users("llaves");
        let code = u.signup("ana@x.co", "clave-larga-1").unwrap().unwrap();
        let from = From::default;
        let token = u.verify("ana@x.co", "clave-larga-1", &code, from());
        let ana = u.who(&token.unwrap()).unwrap().id;
        assert!(u.add_key(&ana, " ", false).is_err() && u.add_key("nadie", "x", true).is_err());
        let (id, key) = u.add_key(&ana, "Claude", false).unwrap();
        assert!(key.starts_with("gm_") && !fs::read_to_string(&u.path).unwrap().contains(&key));
        let (user, found) = u.key_of(&key).unwrap();
        assert!(user.id == ana && !found.write && u.keys(&ana)[0].used > 0);
        // ni es una sesión, ni la de un agente
        assert!(u.who(&key).is_none() && u.agent_of(&key).is_none());
        assert!(u.remove_key("beto", &id).is_err() && u.key_of(&key).is_some());
        u.remove_key(&ana, &id).unwrap();
        assert!(u.key_of(&key).is_none() && u.key_of("").is_none());
        // recuperar la cuenta las quita
        let (_, key) = u.add_key(&ana, "Otra", true).unwrap();
        let code = u.forgot("ana@x.co").unwrap().unwrap();
        u.reset("ana@x.co", "clave-larga-2", &code, "", from())
            .unwrap();
        assert!(u.key_of(&key).is_none());
    }

    #[test]
    fn tope_de_intentos() {
        let u = users("tope");
        for _ in 0..3 {
            assert!(u.gate("entrar", "1.1.1.1", 3, HOUR).is_ok());
        }
        assert!(u.gate("entrar", "1.1.1.1", 3, HOUR).is_err());
        assert!(u.gate("entrar", "1.1.1.2", 3, HOUR).is_ok());
    }
}
