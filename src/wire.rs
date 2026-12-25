//! Lo que se dicen el agente y el cloud, por la conexión que abre el agente. El cloud pregunta lo que el panel quiere
//! ver o cambiar, y lo que el agente contesta pasa derecho a quien preguntó: no se guarda.

use crate::alerts::Alert;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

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
}

/// Del agente al cloud.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Said {
    Reply { id: u64, status: u16, body: String },
    Alert { id: String, alert: Alert },
}

pub fn sha256(text: impl AsRef<[u8]>) -> String {
    let hash = Sha256::digest(text);
    hash.iter().map(|b| format!("{b:02x}")).collect()
}
