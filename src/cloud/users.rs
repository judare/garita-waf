//! Las cuentas del cloud, sus servidores y sus sesiones: en la base de datos, o en `users.json` si no hay (`db.rs`). De las contraseñas queda el hash; de las llaves,
//! los códigos y las sesiones, su sha256.

use super::{
    chat::Chat,
    db::{Home, Kind::*, Pictures, Table},
    mfa::Mfa,
    server::BAD,
    team::{Invite, Member, Mine, OWNER, Role},
};
use crate::{
    store::{DAY, HOUR, MINUTE, now},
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
    path::Path,
    sync::{Mutex, MutexGuard, PoisonError},
};

type Said<T> = Result<T, (StatusCode, &'static str)>;

const SESSION: u64 = 7 * DAY;
const CODE: u64 = 15 * MINUTE;
/// Veces que se puede escribir mal un código.
const TRIES: u8 = 5;
/// Llaves de MCP por cuenta.
const KEYS: usize = 10;
/// Chats por cuenta.
const CHATS: usize = 5;
/// Otros correos que reciben los avisos de un proyecto.
const WATCHERS: usize = 10;
/// Lo que sirve una invitación.
const INVITED: u64 = 7 * DAY;
/// Personas por proyecto, con las que aún no aceptan.
const PEOPLE: usize = 50;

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
    /// Dónde más le llegan los avisos
    #[serde(default)]
    chats: Vec<Chat>,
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

/// Un servidor de una cuenta. En la base, `workspaces`.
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

/// Otro correo que recibe los avisos de un proyecto. Nada le llega hasta que lo acepta desde ahí mismo.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Watcher {
    pub id: String,
    pub agent: String,
    pub app: String,
    pub email: String,
    /// El correo de quien lo agregó
    pub by: String,
    pub at: u64,
    /// Ya aceptó
    pub on: bool,
    /// Lo de su enlace. Va tal cual porque cada aviso lo lleva: solo sirve para aceptar o dejar de recibirlos
    pub(super) key: String,
}

fn yes() -> bool {
    true
}

/// La foto que alguien le puso a un proyecto, en vez del favicon que dice su servidor.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Icon {
    agent: String,
    app: String,
    /// La imagen se busca con esto (`db::Pictures`). Nadie lo adivina: se pide sin sesión, porque un `<img>` no la manda
    id: String,
}

/// Un campo nuevo de arriba lleva aquí su columna.
const TABLES: &[Table] = &[
    Table {
        name: "users",
        from: "users",
        keys: 1,
        order: "`at`, `id`",
        columns: &[
            ("id", "id", Short(64)),
            ("email", "email", Short(320)),
            ("password", "hash", Short(255)),
            ("verified", "verified", Bool),
            ("at", "at", Number),
            ("code", "code", Json),
            ("mfa", "mfa", Json),
            ("mfa_new", "mfa_new", Json),
            ("chats", "chats", Json),
        ],
    },
    Table {
        name: "workspaces",
        from: "agents",
        keys: 1,
        order: "`at`, `id`",
        columns: &[
            ("id", "id", Short(64)),
            ("user_id", "user", Short(64)),
            ("name", "name", Short(255)),
            ("key_hash", "key", Short(64)),
            ("at", "at", Number),
            ("seen", "seen", Number),
            ("watch", "watch", Bool),
            ("told", "told", Bool),
        ],
    },
    Table {
        name: "mcp_keys",
        from: "keys",
        keys: 1,
        order: "`at`, `id`",
        columns: &[
            ("id", "id", Short(64)),
            ("user_id", "user", Short(64)),
            ("name", "name", Short(255)),
            ("key_hash", "key", Short(64)),
            ("can_write", "write", Bool),
            ("at", "at", Number),
            ("used", "used", Number),
        ],
    },
    Table {
        name: "members",
        from: "members",
        keys: 3,
        order: "`at`, `user_id`",
        columns: &[
            ("workspace_id", "agent", Short(64)),
            ("project", "app", Short(190)),
            ("user_id", "user", Short(64)),
            ("role", "role", Short(16)),
            ("invited_by", "by", Short(320)),
            ("at", "at", Number),
        ],
    },
    Table {
        name: "invites",
        from: "invites",
        keys: 1,
        order: "`at`, `id`",
        columns: &[
            ("id", "id", Short(64)),
            ("workspace_id", "agent", Short(64)),
            ("project", "app", Short(190)),
            ("email", "email", Short(320)),
            ("role", "role", Short(16)),
            ("invited_by", "by", Short(320)),
            ("at", "at", Number),
            ("until", "until", Number),
            ("key_hash", "key", Short(64)),
        ],
    },
    Table {
        name: "alert_mails",
        from: "watchers",
        keys: 1,
        order: "`at`, `id`",
        columns: &[
            ("id", "id", Short(64)),
            ("workspace_id", "agent", Short(64)),
            ("project", "app", Short(190)),
            ("email", "email", Short(320)),
            ("added_by", "by", Short(320)),
            ("at", "at", Number),
            ("accepted", "on", Bool),
            ("link_key", "key", Short(64)),
        ],
    },
    Table {
        name: "icons",
        from: "icons",
        keys: 2,
        order: "`workspace_id`, `project`",
        columns: &[
            ("workspace_id", "agent", Short(64)),
            ("project", "app", Short(190)),
            ("picture_id", "id", Short(64)),
        ],
    },
    Table {
        name: "sessions",
        from: "sessions",
        keys: 1,
        order: "`at`",
        columns: &[
            ("token_hash", "", Short(64)),
            ("user_id", "user", Short(64)),
            ("until", "until", Number),
            ("at", "at", Number),
            ("ip", "ip", Short(64)),
            ("browser", "agent", Text),
        ],
    },
];

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Data {
    users: Vec<User>,
    agents: Vec<Agent>,
    keys: Vec<Key>,
    members: Vec<Member>,
    invites: Vec<Invite>,
    watchers: Vec<Watcher>,
    icons: Vec<Icon>,
    /// sha256 del token → de quién es
    sessions: HashMap<String, Session>,
}

pub struct Users {
    home: Home,
    pictures: Pictures,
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
const GONE: (StatusCode, &str) = (
    StatusCode::BAD_REQUEST,
    "Esa invitación ya venció o la cancelaron. Pide otra",
);
const LINK_GONE: (StatusCode, &str) = (StatusCode::BAD_REQUEST, "Ese enlace ya no sirve");
const VIEWER_TEAM: (StatusCode, &str) = (StatusCode::FORBIDDEN, "No administras ese equipo");
const NOT_INVITED: (StatusCode, &str) =
    (StatusCode::CONFLICT, "Esa invitación es para otro correo");
const WRONG_CODE: (StatusCode, &str) = (StatusCode::BAD_REQUEST, "Ese código no sirve o ya venció");

impl Users {
    pub fn open(dir: &Path, db: Option<&mysql::Opts>) -> Result<Self, String> {
        fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        // primero las fotos: `tidy` bota las que no nombra nadie
        let pictures = Pictures::open(dir, db)?;
        let (home, data) = Home::open(dir, "users.json", db, TABLES)?;
        let users = Self {
            home,
            pictures,
            data: Mutex::new(data),
            tries: Mutex::default(),
        };
        users.tidy();
        Ok(users)
    }

    /// Las fotos que ya no usa nadie.
    fn tidy(&self) {
        // con el candado puesto: una recién subida no se confunde con una vieja
        let data = self.data();
        for id in self.pictures.ids().unwrap_or_default() {
            if data.icons.iter().all(|i| i.id != id) {
                let _ = self.pictures.remove(&id);
            }
        }
    }

    /// Le pone una foto a un proyecto, o se la quita.
    pub fn set_icon(&self, agent: &str, app: &str, image: Option<&[u8]>) -> Said<()> {
        self.change(|d| {
            let id = crate::random::<16>();
            if let Some(image) = image {
                self.pictures.put(&id, image).map_err(|_| BAD)?;
            }
            d.icons.retain(|i| i.agent != agent || i.app != app);
            if image.is_some() {
                let (agent, app) = (agent.into(), app.into());
                d.icons.push(Icon { agent, app, id });
            }
            Ok(())
        })?;
        self.tidy();
        Ok(())
    }

    pub fn icon(&self, agent: &str, app: &str) -> Option<String> {
        let data = self.data();
        let mut icons = data.icons.iter();
        let icon = icons.find(|i| i.agent == agent && i.app == app);
        icon.map(|i| i.id.clone())
    }

    /// Solo una que esté en la lista: con eso, lo que llega nunca es otra ruta del disco.
    pub fn read_icon(&self, id: &str) -> Option<Vec<u8>> {
        self.data().icons.iter().find(|i| i.id == id)?;
        self.pictures.get(id)
    }

    fn data(&self) -> MutexGuard<'_, Data> {
        self.data.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Cambia algo y lo escribe antes de responder. Si no se pudo escribir, no cambió.
    fn change<T>(&self, change: impl FnOnce(&mut Data) -> Said<T>) -> Said<T> {
        let mut data = self.data();
        let mut next = data.clone();
        let done = change(&mut next);
        if let Err(e) = self.home.save(&next) {
            let line = serde_json::json!({ "level": "error", "msg": format!("no se guardaron las cuentas: {e}") });
            eprintln!("{line}");
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "No se pudo guardar. Intenta otra vez",
            ));
        }
        *data = next;
        done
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
                    chats: vec![],
                }),
            }
            Ok(Some(code))
        })
    }

    /// La cuenta de quien fue invitado. El enlace le llegó a su correo: eso ya lo confirma.
    pub fn signup_invited(
        &self,
        email: &str,
        password: &str,
        key: &str,
        from: From,
    ) -> Said<String> {
        let hash = hash(password).map_err(|_| BAD)?;
        self.change(|d| {
            if d.invited(key)?.email != email {
                return Err(NOT_INVITED);
            }
            let id = match d.users.iter_mut().find(|u| u.email == email) {
                Some(u) if u.verified => {
                    return Err((StatusCode::CONFLICT, "Ya tienes una cuenta: entra con ella"));
                }
                Some(u) => {
                    (u.hash, u.code, u.verified) = (hash, None, true);
                    u.id.clone()
                }
                None => {
                    let id = crate::random::<8>();
                    d.users.push(User {
                        id: id.clone(),
                        email: email.into(),
                        hash,
                        verified: true,
                        at: now(),
                        code: None,
                        mfa: None,
                        mfa_new: None,
                        chats: vec![],
                    });
                    id
                }
            };
            Ok(d.session(&id, from))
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

    /// Cierra una de las sesiones de esa cuenta, por el id que da `sessions`. Si ya estaba cerrada, no pasa nada.
    pub fn close(&self, id: &str, session: &str) -> Said<()> {
        self.change(|d| {
            d.sessions
                .retain(|k, s| s.user != id || session_id(k) != session);
            Ok(())
        })
    }

    /// Las sesiones abiertas de una cuenta, con su id y la última primero; `true` = esta.
    pub fn sessions(&self, id: &str, token: &str) -> Vec<(String, Session, bool)> {
        let (data, this) = (self.data(), sha256(token));
        let mine = data
            .sessions
            .iter()
            .filter(|(_, s)| s.user == id && s.until > now());
        let mut list: Vec<_> = mine
            .map(|(k, s)| (session_id(k).into(), s.clone(), *k == this))
            .collect();
        list.sort_by_key(|(_, s, this)| (!this, std::cmp::Reverse(s.at)));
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
            let email = d.user(id)?.email.clone();
            d.members.retain(|m| m.user != id);
            d.invites.retain(|i| i.email != email && i.by != email);
            d.orphans();
            d.users.retain(|u| u.id != id);
            d.sessions.retain(|_, s| s.user != id);
            d.keys.retain(|k| k.user != id);
            Ok(gone)
        })
        .inspect(|_| self.tidy())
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

    /// Los que ve: los suyos (`None`), y los de otros con los proyectos a los que lo invitaron.
    pub fn reach(&self, user: &str) -> Vec<(Agent, Option<Mine>)> {
        let data = self.data();
        let own = data.agents.iter().filter(|a| a.user == user);
        let mut list: Vec<_> = own.map(|a| (a.clone(), None)).collect();
        for a in data.agents.iter().filter(|a| a.user != user) {
            let mine = data.members.iter();
            let mine = mine.filter(|m| m.user == user && m.agent == a.id);
            let mine: Mine = mine.map(|m| (m.app.clone(), m.role)).collect();
            if !mine.is_empty() {
                list.push((a.clone(), Some(mine)));
            }
        }
        list
    }

    /// Lo que puede alguien en un proyecto; `None` = es el dueño.
    pub fn role(&self, user: &str, agent: &str, app: &str) -> Said<Option<Role>> {
        self.data().role(user, agent, app)
    }

    /// Los invitados de un proyecto, con su correo, y las invitaciones sin aceptar.
    pub fn team(&self, agent: &str, app: &str) -> (Vec<(Member, String)>, Vec<Invite>) {
        let data = self.data();
        let email = |id: &str| data.users.iter().find(|u| u.id == id).map(|u| &u.email);
        let mine = data.members.iter();
        let people = mine
            .filter(|m| m.agent == agent && m.app == app)
            .filter_map(|m| Some((m.clone(), email(&m.user)?.clone())))
            .collect();
        let invites = data.invites.iter();
        let invites = invites
            .filter(|i| i.agent == agent && i.app == app && i.until > now())
            .cloned()
            .collect();
        (people, invites)
    }

    /// Invita a un correo, o cambia la que ya tenía. Entrega lo que va en su enlace, que no se vuelve a mostrar.
    pub fn invite(
        &self,
        by: &User,
        agent: &str,
        app: &str,
        email: &str,
        role: Role,
    ) -> Said<(String, String)> {
        self.change(|d| {
            d.manages(&by.id, agent, app)?;
            let known = d.users.iter().find(|u| u.email == email);
            let owner = d.agents.iter().find(|a| a.id == agent).ok_or(BAD)?;
            let here = |m: &Member| m.agent == agent && m.app == app;
            if known.is_some_and(|u| {
                u.id == owner.user || d.members.iter().any(|m| here(m) && m.user == u.id)
            }) {
                return Err((StatusCode::CONFLICT, "Ya está en el equipo"));
            }
            d.invites
                .retain(|i| i.agent != agent || i.app != app || i.email != email);
            let waiting = d
                .invites
                .iter()
                .filter(|i| i.agent == agent && i.app == app);
            if d.members.iter().filter(|m| here(m)).count() + waiting.count() >= PEOPLE {
                return Err((StatusCode::CONFLICT, "Ese equipo ya está lleno"));
            }
            let (id, key) = (crate::random::<6>(), crate::random::<24>());
            d.invites.push(Invite {
                id: id.clone(),
                agent: agent.into(),
                app: app.into(),
                email: email.into(),
                role,
                by: by.email.clone(),
                at: now(),
                until: now() + INVITED,
                key: sha256(&key),
            });
            Ok((id, key))
        })
    }

    /// La invitación de un enlace, y si su correo ya tiene cuenta.
    pub fn invited(&self, key: &str) -> Said<(Invite, bool)> {
        let data = self.data();
        let invite = data.invited(key)?.clone();
        let mut users = data.users.iter();
        let known = users.any(|u| u.email == invite.email && u.verified);
        Ok((invite, known))
    }

    /// Entra al equipo. La invitación debe ser para su correo: si la reenvían, no le sirve a otro.
    pub fn join(&self, user: &User, key: &str) -> Said<Invite> {
        self.change(|d| {
            let invite = d.invited(key)?.clone();
            if invite.email != user.email {
                return Err(NOT_INVITED);
            }
            let owner = d.agents.iter().find(|a| a.id == invite.agent).ok_or(GONE)?;
            if owner.user != user.id {
                d.members.retain(|m| {
                    m.user != user.id || m.agent != invite.agent || m.app != invite.app
                });
                d.members.push(Member {
                    agent: invite.agent.clone(),
                    app: invite.app.clone(),
                    user: user.id.clone(),
                    role: invite.role,
                    by: invite.by.clone(),
                    at: now(),
                });
            }
            d.invites.retain(|i| i.id != invite.id);
            Ok(invite)
        })
    }

    pub fn cancel_invite(&self, by: &str, agent: &str, app: &str, id: &str) -> Said<()> {
        self.change(|d| {
            d.manages(by, agent, app)?;
            d.invites
                .retain(|i| i.agent != agent || i.app != app || i.id != id);
            Ok(())
        })
    }

    pub fn set_role(&self, by: &str, agent: &str, app: &str, user: &str, role: Role) -> Said<()> {
        self.change(|d| {
            d.manages(by, agent, app)?;
            let mut all = d.members.iter_mut();
            let found = all.find(|m| m.agent == agent && m.app == app && m.user == user);
            found.ok_or(BAD)?.role = role;
            d.unsent(agent, app);
            Ok(())
        })
    }

    /// Saca a alguien; cada quien puede salirse.
    pub fn remove_member(&self, by: &str, agent: &str, app: &str, user: &str) -> Said<()> {
        self.change(|d| {
            if by != user {
                d.manages(by, agent, app)?;
            }
            let before = d.members.len();
            d.members
                .retain(|m| m.agent != agent || m.app != app || m.user != user);
            if d.members.len() == before {
                return Err(BAD);
            }
            d.unsent(agent, app);
            Ok(())
        })
    }

    /// Los otros correos de un proyecto. Como los avisos, son del dueño del servidor.
    pub fn watchers(&self, user: &str, agent: &str, app: &str) -> Said<Vec<Watcher>> {
        let data = self.data();
        data.owns(user, agent)?;
        let all = data.watchers.iter();
        let here = all.filter(|w| w.agent == agent && w.app == app);
        Ok(here.cloned().collect())
    }

    /// Agrega uno, o le cambia el enlace si no lo ha aceptado. Entrega su id y lo que va en el enlace.
    pub fn add_watcher(
        &self,
        by: &User,
        agent: &str,
        app: &str,
        email: &str,
    ) -> Said<(String, String)> {
        self.change(|d| {
            d.owns(&by.id, agent)?;
            let here = |w: &Watcher| w.agent == agent && w.app == app;
            let mut all = d.watchers.iter();
            if email == by.email || all.any(|w| here(w) && w.on && w.email == email) {
                return Err((StatusCode::CONFLICT, "Ese correo ya recibe los avisos"));
            }
            d.watchers.retain(|w| !here(w) || w.email != email);
            if d.watchers.iter().filter(|w| here(w)).count() >= WATCHERS {
                return Err((StatusCode::CONFLICT, "Son máximo 10 correos por proyecto"));
            }
            let (id, key) = (crate::random::<6>(), crate::random::<24>());
            d.watchers.push(Watcher {
                id: id.clone(),
                agent: agent.into(),
                app: app.into(),
                email: email.into(),
                by: by.email.clone(),
                at: now(),
                on: false,
                key: key.clone(),
            });
            Ok((id, key))
        })
    }

    pub fn remove_watcher(&self, user: &str, agent: &str, app: &str, id: &str) -> Said<()> {
        self.change(|d| {
            d.owns(user, agent)?;
            d.watchers
                .retain(|w| w.agent != agent || w.app != app || w.id != id);
            Ok(())
        })
    }

    /// El de un enlace.
    pub fn watcher(&self, key: &str) -> Said<Watcher> {
        let data = self.data();
        let mut all = data.watchers.iter();
        all.find(|w| w.key == key).cloned().ok_or(LINK_GONE)
    }

    /// Acepta, o deja de recibirlos: entonces se borra.
    pub fn answer_watcher(&self, key: &str, on: bool) -> Said<()> {
        self.change(|d| {
            let mut all = d.watchers.iter();
            let at = all.position(|w| w.key == key).ok_or(LINK_GONE)?;
            if on {
                d.watchers[at].on = true;
            } else {
                d.watchers.remove(at);
            }
            Ok(())
        })
    }

    /// Los que ya aceptaron, de todos los proyectos de un servidor.
    pub fn watching(&self, agent: &str) -> Vec<Watcher> {
        let data = self.data();
        let all = data.watchers.iter();
        all.filter(|w| w.agent == agent && w.on).cloned().collect()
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

    pub fn chats(&self, user: &str) -> Vec<Chat> {
        self.by_id(user).map(|u| u.chats).unwrap_or_default()
    }

    /// ¿Cabe otro? Se mira antes de mandarle el mensaje de prueba.
    pub fn room(&self, user: &str) -> Said<()> {
        if self.chats(user).len() >= CHATS {
            return Err((StatusCode::CONFLICT, "Son máximo 5 chats"));
        }
        Ok(())
    }

    pub fn add_chat(&self, user: &str, chat: Chat) -> Said<()> {
        self.room(user)?;
        self.change(|d| {
            d.user(user)?.chats.push(chat);
            Ok(())
        })
    }

    pub fn remove_chat(&self, user: &str, id: &str) -> Said<()> {
        self.change(|d| {
            d.user(user)?.chats.retain(|c| c.id != id);
            Ok(())
        })
    }

    pub fn chat_failed(&self, user: &str, id: &str, failed: bool) {
        let _ = self.change(|d| {
            let mut all = d.user(user)?.chats.iter_mut();
            if let Some(chat) = all.find(|c| c.id == id) {
                chat.failed = failed;
            }
            Ok(())
        });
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
            d.orphans();
            Ok(())
        })
        .inspect(|()| self.tidy())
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
                || d.invites.iter().any(|i| i.until <= now)
                || d.watchers.iter().any(|w| !w.on && now - w.at > INVITED)
        };
        if old(&self.data()) {
            let _ = self.change(|d| {
                d.sessions.retain(|_, s| s.until > now());
                d.invites.retain(|i| i.until > now());
                d.watchers.retain(|w| w.on || now() - w.at <= INVITED);
                d.users.retain(|u| u.verified || now() - u.at <= DAY);
                Ok(())
            });
        }
        let mut tries = self.tries.lock().unwrap_or_else(PoisonError::into_inner);
        tries.retain(|_, t| t.last().is_some_and(|t| now() - t < HOUR));
    }
}

/// Con qué se nombra una sesión en el panel: un pedazo del hash de su token, que no sirve para entrar.
fn session_id(key: &str) -> &str {
    &key[..16]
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

    fn invited(&self, key: &str) -> Said<&Invite> {
        self.invites.iter().find(|i| i.opens(key)).ok_or(GONE)
    }

    fn role(&self, user: &str, agent: &str, app: &str) -> Said<Option<Role>> {
        if self.agents.iter().any(|a| a.id == agent && a.user == user) {
            return Ok(None);
        }
        let mut mine = self.members.iter();
        let mine = mine.find(|m| m.user == user && m.agent == agent && m.app == app);
        mine.map(|m| Some(m.role)).ok_or(BAD)
    }

    /// Solo el dueño.
    fn owns(&self, user: &str, agent: &str) -> Said<()> {
        let mut all = self.agents.iter();
        let own = all.any(|a| a.id == agent && a.user == user);
        own.then_some(()).ok_or(OWNER)
    }

    /// El dueño, o quien administra el equipo.
    fn manages(&self, user: &str, agent: &str, app: &str) -> Said<()> {
        match self.role(user, agent, app)? {
            None | Some(Role::Admin) => Ok(()),
            Some(_) => Err(VIEWER_TEAM),
        }
    }

    /// Las que mandó quien ya no administra: no puede volver a entrar por una.
    fn unsent(&mut self, agent: &str, app: &str) {
        let ids: HashMap<_, _> = self.users.iter().map(|u| (&u.email, &u.id)).collect();
        let stays: Vec<bool> = self
            .invites
            .iter()
            .map(|i| {
                i.agent != agent
                    || i.app != app
                    || ids
                        .get(&i.by)
                        .is_some_and(|id| self.manages(id, agent, app).is_ok())
            })
            .collect();
        let mut stays = stays.into_iter();
        self.invites.retain(|_| stays.next().unwrap_or(false));
    }

    /// Lo de servidores que ya no están.
    fn orphans(&mut self) {
        let agents = &self.agents;
        let here = |id: &str| agents.iter().any(|a| a.id == id);
        self.members.retain(|m| here(&m.agent));
        self.invites.retain(|i| here(&i.agent));
        self.watchers.retain(|w| here(&w.agent));
        self.icons.retain(|i| here(&i.agent));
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

/// Uno de cada cosa, para probar las tablas (`db.rs`).
#[cfg(test)]
pub(super) fn sample() -> (&'static [Table], serde_json::Value) {
    let data = serde_json::json!({
        "users": [{ "id": "u1", "email": "a@x.co", "hash": "h", "verified": true, "at": 1, "code": { "hash": "c", "until": 2, "tries": 1 }, "mfa": null, "mfa_new": null, "chats": [] }],
        "agents": [{ "id": "a1", "user": "u1", "name": "N", "key": "k", "at": 1 }],
        "keys": [{ "id": "k1", "user": "u1", "name": "N", "key": "k", "write": true, "at": 1 }],
        "members": [{ "agent": "a1", "app": "tienda", "user": "u2", "role": "edit", "by": "a@x.co", "at": 1 }],
        "invites": [{ "id": "i1", "agent": "a1", "app": "tienda", "email": "b@x.co", "role": "view", "by": "a@x.co", "at": 1, "until": 2, "key": "k" }],
        "watchers": [{ "id": "w1", "agent": "a1", "app": "tienda", "email": "c@x.co", "by": "a@x.co", "at": 1, "on": true, "key": "k" }],
        "icons": [{ "agent": "a1", "app": "tienda", "id": "f1" }],
        "sessions": { "t": { "user": "u1", "until": 2, "at": 1, "ip": "192.0.2.1", "agent": "x" } },
    });
    // pasa por los tipos: así trae también los campos que tienen valor de fábrica
    let data: Data = serde_json::from_value(data).unwrap();
    (TABLES, serde_json::to_value(data).unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(u: &Users) -> &Path {
        match &u.home {
            Home::File(path) => path,
            Home::Db(_) => unreachable!(),
        }
    }

    fn users(name: &str) -> Users {
        let dir = std::env::temp_dir().join(format!("garita-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Users::open(&dir, None).unwrap()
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
        let text = fs::read_to_string(file(&u)).unwrap();
        assert!(!text.contains("clave-larga") && !text.contains(&token));
        let again = Users::open(file(&u).parent().unwrap(), None).unwrap();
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
    fn equipo_de_un_proyecto() {
        let u = users("equipo");
        let from = From::default;
        let new = |email: &str| {
            let code = u.signup(email, "clave-larga-1").unwrap().unwrap();
            let token = u.verify(email, "clave-larga-1", &code, from()).unwrap();
            u.who(&token).unwrap()
        };
        let (ana, beto, caro) = (new("ana@x.co"), new("beto@x.co"), new("caro@x.co"));
        let (agent, _) = u.add_agent(&ana.id, "Uno", 5).unwrap();
        let invite = |by: &User, to: &str, role| u.invite(by, &agent, "tienda", to, role);
        assert!(invite(&beto, "beto@x.co", Role::Admin).is_err());
        assert!(invite(&ana, "ana@x.co", Role::View).is_err());

        let (_, old) = invite(&ana, "beto@x.co", Role::View).unwrap();
        let (_, key) = invite(&ana, "beto@x.co", Role::Edit).unwrap();
        assert!(!fs::read_to_string(file(&u)).unwrap().contains(&key));
        assert!(u.join(&beto, &old).is_err() && u.join(&caro, &key).is_err());
        assert!(u.reach(&beto.id).is_empty());
        u.join(&beto, &key).unwrap();
        assert!(u.join(&beto, &key).is_err());
        let seen = u.reach(&beto.id);
        assert_eq!(seen[0].1, Some(vec![("tienda".into(), Role::Edit)]));
        assert!(u.role(&beto.id, &agent, "otro").is_err());
        // puede cambiar el proyecto, no su equipo ni el servidor
        assert!(invite(&beto, "caro@x.co", Role::View).is_err() && u.agents(&beto.id).is_empty());
        assert!(
            u.set_role(&beto.id, &agent, "tienda", &beto.id, Role::Admin)
                .is_err()
        );
        assert!(u.new_key(&beto.id, &agent).is_err());

        // lo que mandó quien deja de administrar no sirve
        u.set_role(&ana.id, &agent, "tienda", &beto.id, Role::Admin)
            .unwrap();
        let (_, key) = invite(&beto, "caro@x.co", Role::Admin).unwrap();
        u.set_role(&ana.id, &agent, "tienda", &beto.id, Role::View)
            .unwrap();
        assert!(u.join(&caro, &key).is_err());
        assert!(
            u.remove_member(&beto.id, &agent, "tienda", &ana.id)
                .is_err()
        );
        u.remove_member(&beto.id, &agent, "tienda", &beto.id)
            .unwrap();
        assert!(u.reach(&beto.id).is_empty());

        // sin cuenta: el enlace confirma su correo, y solo el suyo
        let (_, key) = invite(&ana, "dani@x.co", Role::View).unwrap();
        assert!(
            u.signup_invited("otro@x.co", "clave-larga-1", &key, from())
                .is_err()
        );
        let token = u
            .signup_invited("dani@x.co", "clave-larga-1", &key, from())
            .unwrap();
        let dani = u.who(&token).unwrap();
        u.join(&dani, &key).unwrap();
        assert!(
            u.signup_invited("dani@x.co", "clave-larga-2", &key, from())
                .is_err()
        );
        let (id, key) = invite(&ana, "eva@x.co", Role::View).unwrap();
        u.cancel_invite(&ana.id, &agent, "tienda", &id).unwrap();
        assert!(u.invited(&key).is_err());
        u.remove_agent(&ana.id, &agent).unwrap();
        assert!(u.reach(&dani.id).is_empty() && u.data().members.is_empty());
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
        assert!(key.starts_with("gm_") && !fs::read_to_string(file(&u)).unwrap().contains(&key));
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
