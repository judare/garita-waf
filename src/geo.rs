//! De dónde es una IP y quién le da internet. Las bases (DB-IP City Lite y ASN Lite) están en el servidor: ninguna IP
//! sale a un servicio externo.

use maxminddb::{Mmap, Reader, geoip2};
use serde::{Deserialize, Serialize};
use std::{
    net::IpAddr,
    path::PathBuf,
    sync::{PoisonError, RwLock},
    time::SystemTime,
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Place {
    pub lat: f64,
    pub lon: f64,
    /// `CO`
    pub cc: String,
    pub city: String,
}

/// Una base que se vuelve a abrir sola cuando cambia: la actualización mensual no necesita reiniciar.
#[derive(Default)]
struct Base {
    path: Option<PathBuf>,
    open: RwLock<Option<(SystemTime, Reader<Mmap>)>>,
}

impl Base {
    fn refresh(&self) {
        let Some(path) = &self.path else { return };
        let Ok(changed) = path.metadata().and_then(|m| m.modified()) else {
            return;
        };
        let current = self.open.read().unwrap_or_else(PoisonError::into_inner);
        if current.as_ref().is_some_and(|(at, _)| *at == changed) {
            return;
        }
        drop(current);
        match Reader::open_mmap(path) {
            Ok(reader) => {
                *self.open.write().unwrap_or_else(PoisonError::into_inner) =
                    Some((changed, reader));
            }
            Err(e) => eprintln!("{{\"level\":\"error\",\"msg\":\"base de ubicación: {e}\"}}"),
        }
    }
}

#[derive(Default)]
pub struct Geo {
    cities: Base,
    networks: Base,
}

impl Geo {
    /// La de proveedores es `asn.mmdb`, al lado de la de ciudades. Sin ellas solo faltan esos datos.
    pub fn new(path: Option<PathBuf>) -> Self {
        let base = |path| Base {
            path,
            open: RwLock::default(),
        };
        let geo = Self {
            networks: base(path.as_ref().map(|p| p.with_file_name("asn.mmdb"))),
            cities: base(path),
        };
        geo.refresh();
        geo
    }

    pub fn refresh(&self) {
        self.cities.refresh();
        self.networks.refresh();
    }

    /// Quién le da internet: `(7922, "Comcast Cable")`.
    pub fn network(&self, ip: IpAddr) -> Option<(u32, String)> {
        let open = self.networks.open.read();
        let open = open.unwrap_or_else(PoisonError::into_inner);
        let (_, reader) = open.as_ref()?;
        let found: geoip2::Asn = reader.lookup(ip).ok()?;
        Some((
            found.autonomous_system_number?,
            found.autonomous_system_organization?.into(),
        ))
    }

    pub fn find(&self, ip: IpAddr) -> Option<Place> {
        let open = self.cities.open.read();
        let open = open.unwrap_or_else(PoisonError::into_inner);
        let (_, reader) = open.as_ref()?;
        let found: geoip2::City = reader.lookup(ip).ok()?;
        let at = found.location?;
        Some(Place {
            lat: at.latitude?,
            lon: at.longitude?,
            cc: found.country?.iso_code?.into(),
            city: found
                .city
                .and_then(|c| c.names)
                .and_then(|n| n.get("en").map(|s| s.to_string()))
                .unwrap_or_default(),
        })
    }
}
