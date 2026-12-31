//! De dónde es quien sale por la red de otro. Cloudflare (WARP), Apple (iCloud Private Relay) y Starlink reparten sus IP
//! una por una entre países, y publican la lista (RFC 8805); la base de ubicación casi no se entera. Se baja cada
//! 6 horas, se une y le llega a cada servidor conectado (`geo.rs`). Lo que alguien corrige a mano (`places.rs`) manda sobre esto.

use super::LocationConfig;
use crate::{
    geo::{AREAS, Area, Place, is_small},
    reputation::is_public,
    store::{HOUR, MINUTE, now, replace},
};
use ipnet::IpNet;
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

const EVERY: u64 = 6 * HOUR;
const LARGEST: u64 = 60 * 1024 * 1024;

/// Cada lista, con el nombre de su archivo. Si dos dicen la misma red, vale la primera.
const FEEDS: [(&str, &str); 3] = [
    ("Cloudflare", "cloudflare"),
    ("Apple", "apple"),
    ("Starlink", "starlink"),
];

type Row = (IpNet, [u8; 2]);

/// Lo que se le cuenta a quien revisa.
#[derive(Clone, Serialize)]
pub struct Told {
    name: &'static str,
    nets: usize,
    at: u64,
}

pub struct Areas {
    dir: PathBuf,
    path: PathBuf,
    urls: [String; 3],
    all: RwLock<Arc<Vec<Area>>>,
    told: Mutex<Vec<Told>>,
    next: AtomicU64,
}

impl Areas {
    pub fn open(data: &Path, config: &LocationConfig) -> Self {
        let path = data.join(AREAS);
        // dañado o sin él, se vuelve a hacer con lo descargado
        let all = Area::read(&path).unwrap_or_default();
        Self {
            dir: data.join("location"),
            path,
            urls: [&config.cloudflare, &config.apple, &config.starlink].map(Clone::clone),
            all: RwLock::new(Arc::new(all)),
            told: Mutex::default(),
            next: AtomicU64::new(0),
        }
    }

    pub fn all(&self) -> Arc<Vec<Area>> {
        let all = self.all.read().unwrap_or_else(PoisonError::into_inner);
        all.clone()
    }

    pub fn told(&self) -> Vec<Told> {
        let told = self.told.lock().unwrap_or_else(PoisonError::into_inner);
        told.clone()
    }

    /// ¿Ya toca? Solo le dice que sí a uno.
    pub fn due(&self) -> bool {
        let at = now();
        if at < self.next.load(Ordering::Relaxed) {
            return false;
        }
        self.next.store(at + EVERY, Ordering::Relaxed);
        true
    }

    /// Descarga las listas y las une. La que falla sigue como estaba. Dice si algo cambió. Bloquea.
    pub fn refresh(&self, base: impl Fn(IpAddr) -> Option<Place>) -> bool {
        let (mut rows, mut told) = (vec![], vec![]);
        for ((name, file), url) in FEEDS.iter().zip(&self.urls) {
            if url.is_empty() {
                continue;
            }
            let path = self.dir.join(format!("{file}.csv"));
            let old = parse(&fs::read_to_string(&path).unwrap_or_default());
            let found = match self.download(url, &path, old.len()) {
                Ok(found) => found,
                Err(e) => {
                    log(&format!("{name}: {e}"));
                    self.next.store(now() + 30 * MINUTE, Ordering::Relaxed);
                    old
                }
            };
            let made = path.metadata().and_then(|m| m.modified()).ok();
            let at = made.and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok());
            told.push(Told {
                name,
                nets: found.len(),
                at: at.map_or(0, |d| d.as_millis() as u64),
            });
            rows.extend(found);
        }
        *self.told.lock().unwrap_or_else(PoisonError::into_inner) = told;
        let next = join(rows, base);
        if next == *self.all() {
            return false;
        }
        let saved = serde_json::to_vec(&next).map_err(std::io::Error::from);
        if let Err(e) = saved.and_then(|bytes| replace(&self.path, &bytes)) {
            log(&format!("{}: {e}", self.path.display()));
            return false;
        }
        *self.all.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(next);
        true
    }

    fn download(&self, url: &str, path: &Path, before: usize) -> Result<Vec<Row>, String> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(120)))
            .build()
            .into();
        let mut res = agent.get(url).call().map_err(|e| e.to_string())?;
        let body = res.body_mut().with_config().limit(LARGEST);
        let text = body.read_to_string().map_err(|e| e.to_string())?;
        let found = parse(&text);
        // cortada, o ya no es una lista: vale la anterior
        if found.is_empty() || found.len() < before / 2 {
            return Err(format!("trajo {} redes, y antes {before}", found.len()));
        }
        fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        replace(path, text.as_bytes()).map_err(|e| e.to_string())?;
        Ok(found)
    }
}

/// `203.0.113.0/24,CO,CO-DC,Bogota,`, con comentarios `#`.
fn parse(text: &str) -> Vec<Row> {
    let row = |line: &str| {
        let mut parts = line.split(',').map(str::trim);
        let net = parts.next()?;
        let net: IpNet = match net.parse() {
            Ok(net) => net,
            Err(_) => IpNet::from(net.parse::<IpAddr>().ok()?),
        };
        let cc: [u8; 2] = parts.next()?.as_bytes().try_into().ok()?;
        let cc = cc.map(|b| b.to_ascii_uppercase());
        let net = net.trunc();
        (cc.iter().all(u8::is_ascii_uppercase) && is_small(&net) && is_public(&net))
            .then_some((net, cc))
    };
    text.lines().filter_map(row).collect()
}

/// Las redes de cada país, en las menos posibles, y dónde sale en el mapa: el medio de las que la base también pone ahí.
fn join(rows: Vec<Row>, base: impl Fn(IpAddr) -> Option<Place>) -> Vec<Area> {
    let mut all: HashMap<IpNet, [u8; 2]> = HashMap::with_capacity(rows.len());
    for (net, cc) in rows {
        all.entry(net).or_insert(cc);
    }
    let mut spots: HashMap<[u8; 2], (Vec<f64>, Vec<f64>)> = HashMap::new();
    for (net, cc) in &all {
        if let Some(place) = base(net.addr()).filter(|p| p.cc.as_bytes() == cc) {
            let (lats, lons) = spots.entry(*cc).or_default();
            lats.push(place.lat);
            lons.push(place.lon);
        }
    }
    let mut areas: BTreeMap<[u8; 2], Vec<IpNet>> = BTreeMap::new();
    for (net, cc) in shrink(all) {
        areas.entry(cc).or_default().push(net);
    }
    let middle = |mut all: Vec<f64>| {
        all.sort_by(f64::total_cmp);
        all[all.len() / 2]
    };
    let area = |(cc, mut nets): ([u8; 2], Vec<IpNet>)| {
        nets.sort();
        Area {
            at: (spots.remove(&cc)).map(|(lats, lons)| (middle(lats), middle(lons))),
            cc: String::from_utf8_lossy(&cc).into(),
            nets,
        }
    };
    areas.into_iter().map(area).collect()
}

/// Menos redes que dicen lo mismo: sin la que repite a la que la contiene, y dos mitades iguales son una.
fn shrink(mut all: HashMap<IpNet, [u8; 2]>) -> HashMap<IpNet, [u8; 2]> {
    let above = |net: &IpNet| std::iter::successors(net.supernet(), IpNet::supernet);
    let repeats = |(net, cc): (&IpNet, &[u8; 2])| {
        let around = above(net).take_while(is_small).find_map(|n| all.get(&n));
        (around == Some(cc)).then_some(*net)
    };
    let repeated: Vec<_> = all.iter().filter_map(repeats).collect();
    for net in repeated {
        all.remove(&net);
    }
    // de la más pequeña a la más grande: lo que se une se puede volver a unir
    let mut by_size: BTreeMap<u8, Vec<IpNet>> = BTreeMap::new();
    for net in all.keys() {
        by_size.entry(net.prefix_len()).or_default().push(*net);
    }
    while let Some((size, nets)) = by_size.pop_last() {
        for net in nets {
            let Some(whole) = net.supernet().filter(is_small) else {
                continue;
            };
            let Some(cc) = all.get(&net).copied() else {
                continue;
            };
            let both = |all: &HashMap<_, _>| {
                let mut halves = whole.subnets(size).into_iter().flatten();
                halves.all(|half| all.get(&half) == Some(&cc))
            };
            if all.contains_key(&whole) || !both(&all) {
                continue;
            }
            for half in whole.subnets(size).into_iter().flatten() {
                all.remove(&half);
            }
            all.insert(whole, cc);
            by_size.entry(size - 1).or_default().push(whole);
        }
    }
    all
}

fn log(msg: &str) {
    let said = serde_json::json!({ "level": "error", "msg": format!("ubicación: {msg}") });
    eprintln!("{said}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lee_solo_lo_que_sirve() {
        let rows = parse(
            "# prefijo,país\n57.8.1.7/24,co,CO-DC,Bogota,\n57.8.2.1,EC\n2606:4700::/48, PE ,,,\n\n\
             10.0.0.0/24,CO\n57.0.0.0/8,CO\n57.8.3.0/24,,,\n57.8.3.0/24,COL\nhola,CO\n<html>,CO",
        );
        let text: Vec<_> = rows
            .iter()
            .map(|(n, cc)| format!("{n} {}", String::from_utf8_lossy(cc)))
            .collect();
        assert_eq!(
            text,
            ["57.8.1.0/24 CO", "57.8.2.1/32 EC", "2606:4700::/48 PE"]
        );
    }

    #[test]
    fn une_sin_cambiar_lo_que_dice() {
        let rows = parse(
            // cuatro iguales, una distinta adentro de otra, y su pedazo que vuelve a la primera
            "57.8.0.0/26,CO\n57.8.0.64/26,CO\n57.8.0.128/26,CO\n57.8.0.192/26,CO\n57.8.0.5/32,CO\n\
             57.9.0.0/24,CO\n57.9.0.0/25,EC\n57.9.0.1/32,CO\n57.9.0.9/32,EC\n\
             57.10.0.0/32,PE\n57.10.0.1/32,CO\n57.10.0.1/32,EC",
        );
        let place = |ip: IpAddr| {
            let ten = ip.to_string().starts_with("57.8.");
            ten.then(|| Place {
                lat: 4.0,
                lon: -73.0,
                cc: "CO".into(),
                city: String::new(),
            })
        };
        let areas = join(rows, place);
        let said: Vec<_> = areas
            .iter()
            .map(|a| {
                let nets: Vec<_> = a.nets.iter().map(ToString::to_string).collect();
                format!("{} {:?} {}", a.cc, a.at, nets.join(" "))
            })
            .collect();
        assert_eq!(
            said,
            [
                "CO Some((4.0, -73.0)) 57.8.0.0/24 57.9.0.0/24 57.9.0.1/32 57.10.0.1/32",
                "EC None 57.9.0.0/25",
                "PE None 57.10.0.0/32",
            ]
        );
    }
}
