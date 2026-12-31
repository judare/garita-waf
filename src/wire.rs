//! Lo que se dicen el agente y el cloud, por la conexión que abre el agente. El cloud pregunta lo que el panel quiere
//! ver o cambiar, y lo que el agente contesta pasa derecho a quien preguntó: no se guarda.

use crate::{
    alerts::Alert,
    geo::{Area, Fixed},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Lo que cabe en un mensaje: una descarga de ataques es lo más grande.
pub const LARGEST: usize = 32 * 1024 * 1024;

/// Del cloud al agente.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Order {
    /// Una acción de `admin.rs`. `client` = la IP de quien usa el panel
    Ask {
        id: u64,
        action: String,
        body: String,
        client: String,
        /// Quién es y por dónde lo pide, para la auditoría (`audit::Author`). Un cloud viejo no lo manda
        #[serde(default)]
        by: String,
        #[serde(default)]
        via: String,
    },
    /// El aviso `id` ya se mandó, o no se pudo
    Alerted { id: String, error: Option<String> },
    /// La respuesta a `Said::Reputation`
    Reputation(Score),
    /// Todas las redes con el país corregido: al conectar y cuando cambian. Un agente viejo no hace nada con esto
    Places(Vec<Fixed>),
    /// Las listas de quien reparte sus IP entre países, enteras: al conectar y cuando cambian
    Areas(Arc<Vec<Area>>),
}

/// Del agente al cloud.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Said {
    Reply {
        id: u64,
        status: u16,
        body: String,
    },
    Alert {
        id: String,
        alert: Alert,
    },
    /// ¿Qué se sabe de esta IP? Solo a un cloud que dijo `OFFERS` al conectar: uno viejo cortaría
    Reputation {
        ip: String,
    },
    /// Esta IP quedó bloqueada por un ataque de este tipo
    Report {
        ip: String,
        kind: String,
    },
    /// Algo que el honeypot vio y ninguna regla conocía, o la regla que alguien sacó de ahí
    Lesson(Lesson),
}

/// Lo que se aprende de un ataque: qué mandaron. Nunca de quién es el proyecto, ni la IP, ni claves.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Lesson {
    pub method: String,
    pub path: String,
    pub query: String,
    pub body: String,
    pub agent: String,
    /// La regla que se le hizo, si ya hay una (`scripts.rs`)
    pub code: String,
}

/// El encabezado con lo que sabe hacer el cloud, y lo que trae.
pub const OFFERS: &str = "x-garita-offers";
pub const REPUTATION: &str = "reputation";
pub const LESSONS: &str = "lessons";

/// Qué tan mala es una IP (`cloud/reputation.rs`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Score {
    /// Como se preguntó
    pub ip: String,
    /// De 0 (nadie dice nada) a 100
    pub score: u8,
    /// Ataques que bloquearon otros servidores con Garita en 30 días, y de cuántas cuentas
    pub reports: u32,
    pub reporters: u32,
    /// El primero y el último
    pub first: Option<u64>,
    pub last: Option<u64>,
    /// Qué hizo: `sqli`, `probe`…
    pub kinds: Vec<String>,
    /// Las listas públicas donde está
    pub lists: Vec<String>,
    /// Cuántas de su /24 también están
    pub neighbors: u32,
    /// Cuántos segundos vale
    pub ttl: u64,
}

pub fn sha256(text: impl AsRef<[u8]>) -> String {
    let hash = Sha256::digest(text);
    hash.iter().map(|b| format!("{b:02x}")).collect()
}
