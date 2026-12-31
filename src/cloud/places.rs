//! Redes que la base de ubicación pone en otro país: cambiaron de dueño hace poco, o son de un proveedor de varios.
//! Quien revisa (`reviewers` en `garita.toml`) dice de dónde son, y le llega a cada servidor conectado (`geo.rs`).

use super::server::BAD;
use crate::{
    geo::{Fixed, PLACES, is_small},
    ip,
    store::replace,
};
use hyper::StatusCode;
use serde::Deserialize;
use std::{
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
};

const MOST: usize = 2000;

pub struct Places {
    path: PathBuf,
    all: Mutex<Vec<Fixed>>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Input {
    /// Una IP o una red
    pub ip: String,
    /// `None` = lo que diga la base
    pub cc: Option<String>,
    /// El centro del país: ahí sale en el mapa
    pub lat: f64,
    pub lon: f64,
}

impl Places {
    /// Un archivo dañado es un error: escribir encima borraría lo corregido.
    pub fn open(data: &Path) -> Result<Self, String> {
        let path = data.join(PLACES);
        let all = Fixed::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Self {
            path,
            all: Mutex::new(all),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Vec<Fixed>> {
        self.all.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn all(&self) -> Vec<Fixed> {
        self.lock().clone()
    }

    pub fn set(&self, input: Input) -> Result<(), (StatusCode, &'static str)> {
        const WRONG: (StatusCode, &str) = (
            StatusCode::BAD_REQUEST,
            "Escribe una IP o una red: 203.0.113.0/24. Lo más grande es /12, o /24 en IPv6",
        );
        let net = ip::parse_net(&input.ip).ok_or(WRONG)?;
        let mut all = self.lock();
        let mut next: Vec<_> = all.iter().filter(|f| f.net != net).cloned().collect();
        if let Some(cc) = input.cc {
            let (lat, lon) = (input.lat, input.lon);
            let made = Fixed { net, cc, lat, lon };
            if !is_small(&made.net) {
                return Err(WRONG);
            }
            if !made.fits() {
                return Err(BAD);
            }
            if next.len() >= MOST {
                return Err((StatusCode::BAD_REQUEST, "Ya hay 2000 redes corregidas"));
            }
            next.push(made);
        }
        let text = serde_json::to_vec(&next).unwrap_or_default();
        replace(&self.path, &text).map_err(|e| {
            eprintln!(
                "{}",
                serde_json::json!({ "level": "error", "msg": format!("{}: {e}", self.path.display()) })
            );
            (StatusCode::INTERNAL_SERVER_ERROR, "No se pudo guardar. Intenta otra vez")
        })?;
        *all = next;
        Ok(())
    }
}
