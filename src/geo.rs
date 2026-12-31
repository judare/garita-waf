//! De dónde es una IP y quién le da internet. Las bases (DB-IP City Lite y ASN Lite) están en el servidor: ninguna IP
//! sale a un servicio externo.

use ipnet::IpNet;
use maxminddb::{Mmap, Reader, geoip2};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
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

/// Las listas de quien reparte sus IP entre países, igual (`cloud/areas.rs`).
pub const AREAS: &str = "areas.json";

/// Una red más grande se llevaría por delante a medio mundo.
pub fn is_small(net: &IpNet) -> bool {
    net.prefix_len() >= if net.addr().is_ipv4() { 12 } else { 24 }
}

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
    pub fn fits(&self) -> bool {
        is_small(&self.net) && fits(&self.cc, Some((self.lat, self.lon)))
    }

    pub fn read(path: &Path) -> std::io::Result<Vec<Self>> {
        read(path)
    }
}

/// Las redes de un país, según quien las reparte.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Area {
    pub cc: String,
    /// Dónde sale en el mapa. `None` = donde diga la base
    pub at: Option<(f64, f64)>,
    pub nets: Vec<IpNet>,
}

impl Area {
    pub fn read(path: &Path) -> std::io::Result<Vec<Self>> {
        read(path)
    }
}

fn fits(cc: &str, at: Option<(f64, f64)>) -> bool {
    cc.len() == 2
        && cc.bytes().all(|b| b.is_ascii_uppercase())
        && at.is_none_or(|(lat, lon)| {
            (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon)
        })
}

/// Sin archivo no hay nada corregido.
fn read<T: serde::de::DeserializeOwned>(path: &Path) -> std::io::Result<Vec<T>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
        Err(e) => Err(e),
    }
}

/// Miles de redes, y se busca en cada petición: por eso no se recorren.
#[derive(Default)]
struct Index {
    /// Los tamaños que hay, IPv4 y IPv6: el más pequeño primero, que es el que manda
    sizes: [Vec<u8>; 2],
    nets: HashMap<IpNet, usize>,
    /// País, y dónde sale en el mapa
    spots: Vec<(String, Option<(f64, f64)>)>,
}

impl Index {
    fn new(areas: Vec<Area>) -> Self {
        let mut index = Self::default();
        for area in areas.into_iter().filter(|a| fits(&a.cc, a.at)) {
            for net in area.nets.iter().filter(|n| is_small(n)) {
                index.nets.insert(net.trunc(), index.spots.len());
                index.sizes[usize::from(net.addr().is_ipv6())].push(net.prefix_len());
            }
            index.spots.push((area.cc, area.at));
        }
        for sizes in &mut index.sizes {
            sizes.sort_unstable_by(|a, b| b.cmp(a));
            sizes.dedup();
        }
        index
    }

    fn find(&self, ip: IpAddr) -> Option<&(String, Option<(f64, f64)>)> {
        let mut sizes = self.sizes[usize::from(ip.is_ipv6())].iter();
        let at = sizes.find_map(|size| {
            let net = IpNet::new(ip, *size).ok()?;
            self.nets.get(&net.trunc())
        })?;
        self.spots.get(*at)
    }
}

/// Un archivo de redes, y cuándo cambió.
struct Listed {
    path: PathBuf,
    read: fn(&Path) -> std::io::Result<Vec<Area>>,
    open: RwLock<(Option<SystemTime>, Index)>,
}

impl Listed {
    /// Lo lee si cambió. Uno ilegible deja lo anterior.
    fn refresh(&self) {
        let changed = self.path.metadata().and_then(|m| m.modified()).ok();
        if (self.open.read().unwrap_or_else(PoisonError::into_inner)).0 == changed {
            return;
        }
        let found = (self.read)(&self.path).map(Index::new);
        let mut open = self.open.write().unwrap_or_else(PoisonError::into_inner);
        open.0 = changed;
        match found {
            Ok(index) => open.1 = index,
            Err(e) => eprintln!("{{\"level\":\"error\",\"msg\":\"países corregidos: {e}\"}}"),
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

pub struct Geo {
    cities: Base,
    networks: Base,
    /// Lo corregido a mano, y las listas: manda lo primero que la tenga
    listed: [Listed; 2],
}

impl Geo {
    /// La de proveedores es `asn.mmdb`, al lado de la de ciudades. Sin ellas solo faltan esos datos.
    pub fn new(path: Option<PathBuf>, data: &Path) -> Self {
        let base = |path| Base {
            path,
            open: RwLock::default(),
        };
        let listed = |name, read| Listed {
            path: data.join(name),
            read,
            open: RwLock::default(),
        };
        let geo = Self {
            networks: base(path.as_ref().map(|p| p.with_file_name("asn.mmdb"))),
            cities: base(path),
            listed: [
                listed(PLACES, |path| {
                    let fixed = Fixed::read(path)?.into_iter().filter(Fixed::fits);
                    let area = |f: Fixed| Area {
                        cc: f.cc,
                        at: Some((f.lat, f.lon)),
                        nets: vec![f.net],
                    };
                    Ok(fixed.map(area).collect())
                }),
                listed(AREAS, Area::read),
            ],
        };
        geo.refresh();
        geo
    }

    pub fn refresh(&self) {
        self.cities.refresh();
        self.networks.refresh();
        self.correct();
    }

    /// Lee lo corregido si cambió.
    pub fn correct(&self) {
        self.listed.iter().for_each(Listed::refresh);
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
        for listed in &self.listed {
            let open = listed.open.read().unwrap_or_else(PoisonError::into_inner);
            let Some((cc, at)) = open.1.find(ip) else {
                continue;
            };
            // si la base ya lo dice igual, sabe más: la ciudad
            if place.as_ref().is_some_and(|p| p.cc == *cc) {
                return place;
            }
            let (lat, lon) = at.or(place.map(|p| (p.lat, p.lon))).unwrap_or_default();
            return Some(Place {
                lat,
                lon,
                cc: cc.clone(),
                city: String::new(),
            });
        }
        place
    }

    /// Lo que dice la base, sin corregir.
    pub fn base(&self, ip: IpAddr) -> Option<Place> {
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
        // las listas llenan lo que falta, y lo corregido a mano manda aunque su red sea más grande
        let lists = r#"[{"cc":"VE","at":null,"nets":["198.51.100.7/32","192.0.2.0/25"]},
            {"cc":"BO","at":[-17.0,-65.0],"nets":["192.0.2.9/32","2001:db9::/48"]}]"#;
        crate::store::replace(&dir.join(AREAS), lists.as_bytes()).unwrap();
        geo.correct();
        assert_eq!(cc("198.51.100.7").as_deref(), Some("EC"));
        assert_eq!(cc("192.0.2.8").as_deref(), Some("VE"));
        assert_eq!(cc("192.0.2.9").as_deref(), Some("BO"));
        assert_eq!(cc("2001:db9::5").as_deref(), Some("BO"));
        assert_eq!(cc("192.0.2.200"), None);
        write("dañado");
        assert_eq!(cc("198.51.100.7").as_deref(), Some("EC"));
        std::fs::remove_file(dir.join(PLACES)).unwrap();
        geo.correct();
        assert_eq!(cc("198.51.100.7").as_deref(), Some("VE"));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
