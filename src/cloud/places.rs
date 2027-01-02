//! Redes que la base de ubicación pone en otro país: cambiaron de dueño hace poco, o son de un proveedor de varios.
//! Quien revisa (`reviewers` en `garita.toml`) dice de dónde son, y le llega a cada servidor conectado (`geo.rs`).

use super::{
    db::{Home, Kind::*, Table},
    server::BAD,
};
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

const TABLES: &[Table] = &[Table {
    name: "places",
    from: "",
    keys: 1,
    order: "`net`",
    columns: &[
        ("net", "net", Short(64)),
        ("country", "cc", Short(2)),
        ("lat", "lat", Real),
        ("lon", "lon", Real),
    ],
}];

pub struct Places {
    home: Home,
    /// Con base, este archivo es una copia: la lee `geo.rs`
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
    pub fn open(data: &Path, db: Option<&mysql::Opts>) -> Result<Self, String> {
        let path = data.join(PLACES);
        let (home, all) = Home::open::<Vec<Fixed>>(data, PLACES, db, TABLES)?;
        let all = Self {
            home,
            path,
            all: Mutex::new(all),
        };
        all.copy(&all.lock())?;
        Ok(all)
    }

    fn copy(&self, all: &[Fixed]) -> Result<(), String> {
        if matches!(self.home, Home::File(_)) {
            return Ok(());
        }
        let text = serde_json::to_vec(all).unwrap_or_default();
        replace(&self.path, &text).map_err(|e| format!("{}: {e}", self.path.display()))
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
        let saved = self.home.save(&next).and_then(|()| self.copy(&next));
        saved.map_err(|e| {
            eprintln!(
                "{}",
                serde_json::json!({ "level": "error", "msg": format!("redes: {e}") })
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "No se pudo guardar. Intenta otra vez",
            )
        })?;
        *all = next;
        Ok(())
    }
}

#[cfg(test)]
pub(super) fn sample() -> (&'static [Table], serde_json::Value) {
    let net = ip::parse_net("203.0.113.0/24").unwrap();
    let (cc, lat, lon) = ("CO".into(), 4.5, -74.25);
    let all = vec![Fixed { net, cc, lat, lon }];
    (TABLES, serde_json::to_value(all).unwrap())
}
