//! El equipo de un proyecto: quién más lo ve además del dueño del servidor, y qué puede hacer. El agente no sabe de
//! personas: lo que un invitado pide se revisa aquí antes de preguntarle, y de lo que contesta sale lo de otros proyectos.

use super::server::{BAD, Reply};
use crate::{ip, rules, wire::sha256};
use hyper::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

type Said<T> = Result<T, (StatusCode, &'static str)>;

/// Cada uno puede lo del anterior.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Ve todo lo del proyecto
    #[default]
    View,
    /// Y lo cambia: bloqueos, reglas y ajustes
    Edit,
    /// Y maneja su equipo
    Admin,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Member {
    pub agent: String,
    pub app: String,
    pub user: String,
    pub role: Role,
    /// El correo de quien lo invitó
    pub by: String,
    pub at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Invite {
    pub id: String,
    pub agent: String,
    pub app: String,
    pub email: String,
    pub role: Role,
    pub by: String,
    pub at: u64,
    pub until: u64,
    /// sha256 de lo que va en el enlace
    pub(super) key: String,
}

impl Invite {
    pub(super) fn opens(&self, token: &str) -> bool {
        self.key == sha256(token) && self.until > crate::store::now()
    }
}

/// Los proyectos de un servidor que alguien puede ver, con lo que puede en cada uno.
pub type Mine = Vec<(String, Role)>;

const NOT_YOURS: (StatusCode, &str) = (StatusCode::FORBIDDEN, "No tienes acceso a ese proyecto");
const OWNER: (StatusCode, &str) = (
    StatusCode::FORBIDDEN,
    "Eso solo lo puede el dueño del servidor",
);
const EVERYWHERE: (StatusCode, &str) = (
    StatusCode::FORBIDDEN,
    "Vale en todos los proyectos: solo lo cambia el dueño del servidor",
);
pub const VIEWER: (StatusCode, &str) = (StatusCode::FORBIDDEN, "Solo puedes ver este proyecto");

const READS: [&str; 22] = [
    "account",
    "accounts",
    "activity",
    "audit",
    "behavior",
    "blocks",
    "country",
    "country-ips",
    "crowds",
    "events",
    "honeypot",
    "honeypot-decoy",
    "honeypot-visit",
    "map",
    "networks",
    "overview",
    "reputation",
    "routes",
    "rules",
    "stream",
    "traffic",
    "trusted",
];
const EDITS: [&str; 32] = [
    "block",
    "block-account",
    "clear-honeypot",
    "distrust",
    "distrust-account",
    "forget",
    // muestra de quién es cada cosa
    "memory",
    "move-crowd",
    "remove-custom",
    "remove-group",
    "set-amount",
    "set-app",
    "set-bans",
    "set-case",
    "set-country",
    "set-crowd",
    "set-custom",
    "set-decoy",
    "set-group",
    "set-honeypot",
    "set-lured",
    "set-network",
    "set-normal",
    "set-route",
    "set-rule",
    "set-traps",
    "set-turns",
    "trust",
    "trust-account",
    // corre código en el servidor
    "try-custom",
    "unblock",
    "unblock-account",
];

/// Lo que se le puede preguntar al agente: el mismo cuerpo, escrito de nuevo (con un campo repetido, aquí se leería uno
/// y allá otro), y el proyecto. Solo pasa lo que está en las listas: una acción nueva empieza cerrada.
pub fn allowed(action: &str, body: &str, mine: &Mine) -> Said<(Value, String)> {
    if action == "apps" {
        return Ok((json!({}), String::new()));
    }
    let least = if READS.contains(&action) {
        Role::View
    } else if EDITS.contains(&action) {
        Role::Edit
    } else {
        return Err(OWNER);
    };
    let body: Value = serde_json::from_str(body).map_err(|_| BAD)?;
    if !body.is_object() {
        return Err(BAD);
    }
    let app = body[if action == "set-app" { "id" } else { "app" }].as_str();
    let app = app.ok_or(BAD)?.to_string();
    let role = mine.iter().find(|(id, _)| *id == app).ok_or(NOT_YOURS)?.1;
    if role < least {
        return Err(VIEWER);
    }
    // en las que leen, `all` es «completo, para descargar»
    if least == Role::Edit && body["all"] == true {
        return Err(EVERYWHERE);
    }
    Ok((body, app))
}

/// Con qué se sabe si lo que va a cambiar vale también en otros proyectos.
pub fn first(action: &str) -> Option<&'static str> {
    match action {
        "unblock" => Some("blocks"),
        "distrust" | "set-group" | "remove-group" => Some("trusted"),
        _ => None,
    }
}

/// Lo compartido no lo cambia un invitado, salvo un bloqueo automático que empezó en su proyecto.
pub fn only_here(action: &str, body: &Value, app: &str, said: &Value) -> Said<()> {
    let shared = |list: &str| said[list].as_array().into_iter().flatten();
    let net = |v: &Value| v["ip"].as_str().and_then(ip::parse_net);
    let other = match action {
        "unblock" => shared("blocks").any(|b| {
            b["all"] == true
                && net(b) == net(body)
                && (b["app"] != app || b["kind"] == rules::MANUAL)
        }),
        "distrust" => shared("trusted").any(|t| t["all"] == true && net(t) == net(body)),
        _ => shared("groups").any(|g| g["all"] == true && g["id"] == body["id"]),
    };
    if other { Err(EVERYWHERE) } else { Ok(()) }
}

/// Lo que contestó el agente, sin lo de los demás proyectos.
pub fn shown(action: &str, app: &str, mine: &Mine, said: &mut Value) {
    let role = |id: &Value| mine.iter().find(|(m, _)| *id == m.as_str()).map(|m| m.1);
    match action {
        "apps" => {
            if let Some(list) = said["apps"].as_array_mut() {
                list.retain_mut(|a| {
                    let role = role(&a["id"]);
                    a["role"] = json!(role);
                    role.is_some()
                });
            }
        }
        // la IP pudo pasar por varios
        "activity" => {
            let found = &mut said["activity"];
            if let Some(list) = found["requests"].as_array_mut() {
                let before = list.len();
                list.retain(|r| r["app"] == app);
                let left = list.len();
                if left < before {
                    found["total"] = json!(left);
                }
                if left == 0 {
                    *found = Value::Null;
                }
            }
        }
        "blocks" => {
            for b in said["blocks"].as_array_mut().into_iter().flatten() {
                if b["app"] != app {
                    b["app"] = json!("");
                    b["detail"] = json!("");
                }
            }
        }
        // nombra los proyectos que no avisan
        "audit" => {
            if let Some(list) = said["entries"].as_array_mut() {
                list.retain(|e| e["action"] != "set-alerts");
                for e in list.iter_mut().filter(|e| e["app"] != app) {
                    e["app"] = json!("");
                }
            }
        }
        _ => {}
    }
}

/// ¿Hay algo que quitar? Lo demás pasa sin leerse.
pub const TRIMMED: [&str; 4] = ["apps", "activity", "blocks", "audit"];

/// Quién es quién en un proyecto, para el panel.
pub fn list(owner: &str, role: Option<Role>, people: Vec<Value>, invites: Vec<Invite>) -> Reply {
    let manages = role.is_none_or(|r| r == Role::Admin);
    let invites: Vec<_> = invites
        .into_iter()
        .filter(|_| manages)
        .map(|i| json!({ "id": i.id, "email": i.email, "role": i.role, "by": i.by, "at": i.at, "until": i.until }))
        .collect();
    Ok(json!({ "owner": owner, "manages": manages, "people": people, "invites": invites }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mine() -> Mine {
        vec![("a".into(), Role::View), ("b".into(), Role::Edit)]
    }
    fn can(action: &str, body: Value) -> bool {
        allowed(action, &body.to_string(), &mine()).is_ok()
    }

    #[test]
    fn cada_quien_lo_suyo() {
        assert!(can("events", json!({ "app": "a", "all": true })));
        assert!(can("block", json!({ "app": "b", "ip": "1.1.1.1" })));
        assert!(can("set-app", json!({ "id": "b", "mode": "off" })));
        for (action, body) in [
            ("events", json!({ "app": "c" })),
            ("events", json!({})),
            ("events", json!([])),
            ("block", json!({ "app": "a", "ip": "1.1.1.1" })),
            ("block", json!({ "app": "b", "ip": "1.1.1.1", "all": true })),
            ("set-app", json!({ "id": "a", "app": "b", "mode": "off" })),
            ("try-custom", json!({ "app": "a", "code": "" })),
            ("alerts", json!({ "app": "b" })),
            ("set-alerts", json!({ "app": "b" })),
            ("algo-nuevo", json!({ "app": "b" })),
        ] {
            assert!(!can(action, body.clone()), "{action} {body}");
        }
        // con el campo repetido, el agente recibe el que se revisó
        let (body, app) = allowed("events", r#"{"app":"c","app":"a"}"#, &mine()).unwrap();
        assert!(app == "a" && body.to_string() == r#"{"app":"a"}"#);
        assert!(allowed("events", r#"{"app":"a","app":"c"}"#, &mine()).is_err());
    }

    #[test]
    fn lo_compartido_no_se_toca() {
        let said = json!({
            "blocks": [
                { "ip": "1.1.1.1", "all": true, "app": "c", "kind": "sqli" },
                { "ip": "1.1.1.2", "all": true, "app": "b", "kind": "sqli" },
                { "ip": "1.1.1.3", "all": true, "app": "b", "kind": rules::MANUAL },
                { "ip": "1.1.1.4", "all": false, "app": "b", "kind": rules::MANUAL },
            ],
            "trusted": [{ "ip": "2.2.2.0/24", "all": true }],
            "groups": [{ "id": "g", "all": true }, { "id": "h", "all": false }],
        });
        let ok = |action: &str, body: Value| only_here(action, &body, "b", &said).is_ok();
        assert!(
            !ok("unblock", json!({ "ip": " 1.1.1.1 " }))
                && ok("unblock", json!({ "ip": "1.1.1.2" }))
        );
        assert!(
            !ok("unblock", json!({ "ip": "1.1.1.3" })) && ok("unblock", json!({ "ip": "1.1.1.4" }))
        );
        assert!(!ok("distrust", json!({ "ip": "2.2.2.9/24" })));
        assert!(!ok("set-group", json!({ "id": "g" })) && ok("remove-group", json!({ "id": "h" })));
        assert!(ok("set-group", json!({ "id": null })));
    }

    #[test]
    fn no_se_ve_lo_de_otros() {
        let mut said = json!({ "apps": [{ "id": "a" }, { "id": "c" }] });
        shown("apps", "", &mine(), &mut said);
        assert_eq!(said, json!({ "apps": [{ "id": "a", "role": "view" }] }));
        let mut said =
            json!({ "activity": { "total": 9, "requests": [{ "app": "a" }, { "app": "c" }] } });
        shown("activity", "a", &mine(), &mut said);
        assert_eq!(
            said,
            json!({ "activity": { "total": 1, "requests": [{ "app": "a" }] } })
        );
        shown("activity", "b", &mine(), &mut said);
        assert!(said["activity"].is_null());
        shown("activity", "b", &mine(), &mut said);
        let mut said = json!({ "blocks": [{ "app": "c", "detail": "/secreto" }] });
        shown("blocks", "a", &mine(), &mut said);
        assert!(!said.to_string().contains("secreto"));
    }
}
