//! De dónde es una IP y quién le da internet. Las bases (DB-IP City Lite y ASN Lite) están en el servidor: ninguna IP
//! sale a un servicio externo.

use ipnet::IpNet;
use maxminddb::{Mmap, Reader, geoip2};
use serde::{Deserialize, Serialize};
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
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

/// Lo corregido, en la carpeta de datos: el cloud lo escribe en la suya (`cloud/places.rs`) y `waf connect`, en la del WAF.
pub const PLACES: &str = "places.json";

/// Una red que la base pone en otro país.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Fixed {
    pub net: IpNet,
    pub cc: String,
    /// Dónde sale en el mapa
    pub lat: f64,
    pub lon: f64,
}

impl Fixed {
    /// Una red más grande se llevaría por delante a medio mundo.
    pub fn is_small(&self) -> bool {
        self.net.prefix_len() >= if self.net.addr().is_ipv4() { 12 } else { 24 }
    }

    pub fn fits(&self) -> bool {
        self.is_small()
            && self.cc.len() == 2
            && self.cc.bytes().all(|b| b.is_ascii_uppercase())
            && (-90.0..=90.0).contains(&self.lat)
            && (-180.0..=180.0).contains(&self.lon)
    }

    /// Sin archivo no hay nada corregido.
    pub fn read(path: &Path) -> std::io::Result<Vec<Self>> {
        match std::fs::read(path) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
            Err(e) => Err(e),
        }
    }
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

/// Cuándo cambió el archivo, y las redes: la más pequeña primero, que es la que manda.
type Corrected = (Option<SystemTime>, Vec<Fixed>);

#[derive(Default)]
pub struct Geo {
    cities: Base,
    networks: Base,
    places: PathBuf,
    fixed: RwLock<Corrected>,
}

impl Geo {
    /// La de proveedores es `asn.mmdb`, al lado de la de ciudades. Sin ellas solo faltan esos datos.
    pub fn new(path: Option<PathBuf>, data: &Path) -> Self {
        let base = |path| Base {
            path,
            open: RwLock::default(),
        };
        let geo = Self {
            networks: base(path.as_ref().map(|p| p.with_file_name("asn.mmdb"))),
            cities: base(path),
            places: data.join(PLACES),
            fixed: RwLock::default(),
        };
        geo.refresh();
        geo
    }

    pub fn refresh(&self) {
        self.cities.refresh();
        self.networks.refresh();
        self.correct();
    }

    /// Lee lo corregido si cambió. Uno ilegible deja lo anterior.
    pub fn correct(&self) {
        let changed = self.places.metadata().and_then(|m| m.modified()).ok();
        let same = |c: &Corrected| c.0 == changed;
        if same(&self.fixed.read().unwrap_or_else(PoisonError::into_inner)) {
            return;
        }
        let mut found = match Fixed::read(&self.places) {
            Ok(found) => found,
            Err(e) => {
                eprintln!("{{\"level\":\"error\",\"msg\":\"países corregidos: {e}\"}}");
                let mut fixed = self.fixed.write().unwrap_or_else(PoisonError::into_inner);
                fixed.0 = changed;
                return;
            }
        };
        found.retain(Fixed::fits);
        found.sort_by_key(|f| std::cmp::Reverse(f.net.prefix_len()));
        *self.fixed.write().unwrap_or_else(PoisonError::into_inner) = (changed, found);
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
        let ip = ip.to_canonical();
        let place = self.base(ip);
        let open = self.fixed.read().unwrap_or_else(PoisonError::into_inner);
        match open.1.iter().find(|f| f.net.contains(&ip)) {
            // si la base ya lo dice igual, sabe más: la ciudad
            Some(f) if place.as_ref().is_none_or(|p| p.cc != f.cc) => Some(Place {
                lat: f.lat,
                lon: f.lon,
                cc: f.cc.clone(),
                city: String::new(),
            }),
            _ => place,
        }
    }

    fn base(&self, ip: IpAddr) -> Option<Place> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lo_corregido_manda_y_la_red_mas_pequena_primero() {
        let dir = std::env::temp_dir().join(format!("geo-{}", crate::random::<4>()));
        std::fs::create_dir_all(&dir).unwrap();
        let geo = Geo::new(None, &dir);
        let cc = |ip: &str| geo.find(ip.parse().unwrap()).map(|p| p.cc);
        assert_eq!(cc("198.51.100.7"), None);
        let write = |text: &str| {
            crate::store::replace(&dir.join(PLACES), text.as_bytes()).unwrap();
            geo.correct();
        };
        let row =
            |net: &str, cc: &str| format!(r#"{{"net":"{net}","cc":"{cc}","lat":4.6,"lon":-74.1}}"#);
        let all = [
            row("198.51.0.0/16", "CO"),
            row("198.51.100.0/24", "EC"),
            row("2001:db8::/32", "PE"),
            // demasiado grande, y un país que no es
            row("200.0.0.0/8", "US"),
            row("203.0.113.0/24", "cuba"),
        ];
        write(&format!("[{}]", all.join(",")));
        assert_eq!(cc("198.51.100.7").as_deref(), Some("EC"));
        assert_eq!(cc("198.51.101.7").as_deref(), Some("CO"));
        assert_eq!(cc("::ffff:198.51.101.7").as_deref(), Some("CO"));
        assert_eq!(cc("2001:db8::1").as_deref(), Some("PE"));
        assert_eq!(cc("200.1.1.1").or(cc("203.0.113.1")), None);
        write("dañado");
        assert_eq!(cc("198.51.100.7").as_deref(), Some("EC"));
        std::fs::remove_file(dir.join(PLACES)).unwrap();
        geo.correct();
        assert_eq!(cc("198.51.100.7"), None);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
