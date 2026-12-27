//! El servicio de reputación: qué tan mala es una IP, para los agentes que lo preguntan por su conexión. Junta dos bases:
//! listas públicas (AbuseIPDB e ipsum), que se descargan enteras, y lo que reportan los agentes. Ninguna IP que se
//! consulta se guarda ni sale de aquí; de un reporte queda la IP, qué hizo y una marca de quién lo contó.

use super::ReputationConfig;
use crate::{
    ip,
    reputation::is_public,
    rules,
    store::{DAY, HOUR, MINUTE, now, replace},
    wire::{Score, sha256},
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, UNIX_EPOCH},
};

const EVERY: u64 = 6 * HOUR;
/// Una lista que nadie actualiza acusa a quien ya cambió de IP.
const OLD: u64 = 7 * DAY;
const LARGEST: u64 = 50 * 1024 * 1024;
/// Cuánto cuenta un reporte.
const KEEP: u64 = 30 * DAY;
/// Reportes de una cuenta sobre una IP que valen en un día.
const A_DAY: u32 = 24;
const MAX_REPORTED: usize = 500_000;

/// Lo que cree cada fuente, de 0 a 1.
const ABUSEIPDB: f64 = 0.8;
fn ipsum(lists: u8) -> f64 {
    match lists {
        0 => 0.0,
        1 => 0.25,
        2 => 0.45,
        3 => 0.65,
        4 => 0.75,
        5 => 0.85,
        _ => 0.9,
    }
}
/// Por cuentas distintas, no por reportes. Solas no pasan de 0.7: cualquiera puede abrir una cuenta y acusar a otro.
fn agents(reporters: usize) -> f64 {
    match reporters {
        0 => 0.0,
        1 => 0.25,
        2 => 0.45,
        3 | 4 => 0.6,
        _ => 0.7,
    }
}

/// Una lista: cada IP y en cuántas fuentes está, en orden.
#[derive(Default)]
struct Feed {
    at: u64,
    ips: Vec<(u32, u8)>,
}

impl Feed {
    /// `1.2.3.4`, con comentarios `#`, o `1.2.3.4<tab>7`.
    fn parse(text: &str, at: u64) -> Self {
        let mut ips: Vec<(u32, u8)> = text
            .lines()
            .filter_map(|line| {
                let mut words = line.split_whitespace();
                let ip: Ipv4Addr = words.next()?.parse().ok()?;
                let times = words.next().and_then(|n| n.parse().ok()).unwrap_or(1);
                Some((ip.into(), times))
            })
            .collect();
        ips.sort_unstable();
        ips.dedup_by_key(|e| e.0);
        Self { at, ips }
    }

    fn fresh(&self) -> bool {
        now().saturating_sub(self.at) < OLD
    }

    fn find(&self, ip: u32) -> u8 {
        if !self.fresh() {
            return 0;
        }
        let found = self.ips.binary_search_by_key(&ip, |e| e.0);
        found.map_or(0, |i| self.ips[i].1)
    }

    /// Cuántas más hay en su /24.
    fn around(&self, ip: u32) -> usize {
        if !self.fresh() {
            return 0;
        }
        let from = self.ips.partition_point(|e| e.0 < ip & !0xff);
        let to = self.ips.partition_point(|e| e.0 <= ip | 0xff);
        to - from - usize::from(self.ips[from..to].iter().any(|e| e.0 == ip))
    }
}

#[derive(Serialize, Deserialize)]
struct Reported {
    first: u64,
    last: u64,
    /// Quién → día → cuántos
    by: HashMap<String, BTreeMap<u64, u32>>,
    /// Qué hizo → la última vez
    kinds: BTreeMap<String, u64>,
}

/// Cada fuente, con el nombre de su archivo.
const FEEDS: [&str; 2] = ["abuseipdb", "ipsum"];

pub struct Reputation {
    dir: PathBuf,
    urls: [String; 2],
    feeds: [RwLock<Feed>; 2],
    reports: Mutex<HashMap<IpNet, Reported>>,
    changed: AtomicBool,
    next: AtomicU64,
}

impl Reputation {
    pub fn open(data: &Path, config: &ReputationConfig) -> Self {
        let dir = data.join("reputation");
        let load = |name: &str| {
            let path = dir.join(format!("{name}.txt"));
            let made = path.metadata().and_then(|m| m.modified()).ok();
            let at = made.and_then(|m| m.duration_since(UNIX_EPOCH).ok());
            let text = fs::read_to_string(&path).unwrap_or_default();
            RwLock::new(Feed::parse(&text, at.map_or(0, |d| d.as_millis() as u64)))
        };
        let reports = fs::read(dir.join("reports.json")).ok();
        let reports = reports.and_then(|b| serde_json::from_slice(&b).ok());
        Self {
            feeds: FEEDS.map(load),
            urls: [config.abuseipdb.clone(), config.ipsum.clone()],
            reports: Mutex::new(reports.unwrap_or_default()),
            changed: AtomicBool::new(false),
            next: AtomicU64::new(0),
            dir,
        }
    }

    /// Cada minuto: guarda lo reportado y, cuando toca, descarga las listas en su hilo.
    pub fn tick(self: &Arc<Self>) {
        if self.changed.swap(false, Ordering::Relaxed)
            && let Err(e) = self.save()
        {
            self.changed.store(true, Ordering::Relaxed);
            log(&format!("no se guardaron los reportes: {e}"));
        }
        let at = now();
        if at < self.next.load(Ordering::Relaxed) {
            return;
        }
        self.next.store(at + EVERY, Ordering::Relaxed);
        let me = self.clone();
        std::thread::spawn(move || {
            for (i, url) in me.urls.iter().enumerate().filter(|(_, u)| !u.is_empty()) {
                if let Err(e) = me.download(i, url) {
                    log(&format!("lista {}: {e}", FEEDS[i]));
                    me.next.store(now() + 30 * MINUTE, Ordering::Relaxed);
                }
            }
        });
    }

    fn download(&self, i: usize, url: &str) -> Result<(), String> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(120)))
            .build()
            .into();
        let mut res = agent.get(url).call().map_err(|e| e.to_string())?;
        let body = res.body_mut().with_config().limit(LARGEST);
        let text = body.read_to_string().map_err(|e| e.to_string())?;
        let feed = Feed::parse(&text, now());
        let before = {
            let old = self.feeds[i].read().unwrap_or_else(PoisonError::into_inner);
            if old.fresh() { old.ips.len() } else { 0 }
        };
        // cortada, o ya no es una lista: vale la anterior
        if feed.ips.is_empty() || feed.ips.len() < before / 2 {
            return Err(format!("trajo {} IP, y antes {before}", feed.ips.len()));
        }
        fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        replace(&self.dir.join(format!("{}.txt", FEEDS[i])), text.as_bytes())
            .map_err(|e| e.to_string())?;
        *self.feeds[i]
            .write()
            .unwrap_or_else(PoisonError::into_inner) = feed;
        Ok(())
    }

    fn save(&self) -> std::io::Result<()> {
        let bytes = {
            let mut reports = self.reports.lock().unwrap_or_else(PoisonError::into_inner);
            reports.retain(|_, r| now().saturating_sub(r.last) < KEEP);
            serde_json::to_vec(&*reports)?
        };
        fs::create_dir_all(&self.dir)?;
        replace(&self.dir.join("reports.json"), &bytes)
    }

    /// Un agente de la cuenta `user` bloqueó esta IP.
    pub fn report(&self, user: &str, ip: &str, kind: &str) {
        let Some(net) = ip::parse_net(ip).filter(|n| ip::is_single(n) && is_public(n)) else {
            return;
        };
        if !rules::is_attack(kind) {
            return;
        }
        let at = now();
        let mut reports = self.reports.lock().unwrap_or_else(PoisonError::into_inner);
        if reports.len() >= MAX_REPORTED && !reports.contains_key(&net) {
            return;
        }
        let r = reports.entry(net).or_insert_with(|| Reported {
            first: at,
            last: at,
            by: HashMap::new(),
            kinds: BTreeMap::new(),
        });
        let days = r.by.entry(sha256(user)[..16].into()).or_default();
        let today = days.entry(at / DAY).or_default();
        if *today >= A_DAY {
            return;
        }
        *today += 1;
        r.last = at;
        r.kinds.insert(kind.into(), at);
        self.changed.store(true, Ordering::Relaxed);
    }

    /// Lo que se sabe de una IP. `None` = eso no es una IP de internet.
    pub fn of(&self, ip: &str) -> Option<Score> {
        let net = ip::parse_net(ip).filter(|n| ip::is_single(n) && is_public(n))?;
        let mut score = Score {
            ip: ip.into(),
            ..Default::default()
        };
        let mut doubt = 1.0;
        let mut ready = false;
        // las listas son de IPv4
        if let IpAddr::V4(v4) = net.addr() {
            let v4 = u32::from(v4);
            let [abuse, sum] = &self.feeds;
            let abuse = abuse.read().unwrap_or_else(PoisonError::into_inner);
            let sum = sum.read().unwrap_or_else(PoisonError::into_inner);
            ready = abuse.fresh() || sum.fresh();
            if abuse.find(v4) > 0 {
                score.lists.push("AbuseIPDB".into());
                doubt *= 1.0 - ABUSEIPDB;
            }
            let times = sum.find(v4);
            if times > 0 {
                score.lists.push(format!("ipsum ({times})"));
                doubt *= 1.0 - ipsum(times);
            }
            score.neighbors = abuse.around(v4) as u32;
        }
        let reports = self.reports.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(r) = reports.get(&net) {
            let since = now().saturating_sub(KEEP);
            let recent = |days: &BTreeMap<u64, u32>| days.range(since / DAY..).map(|d| d.1).sum();
            let counts: Vec<u32> = r.by.values().map(recent).filter(|n| *n > 0).collect();
            if !counts.is_empty() {
                score.reports = counts.iter().sum();
                score.reporters = counts.len() as u32;
                (score.first, score.last) = (Some(r.first), Some(r.last));
                let kinds = r.kinds.iter().filter(|(_, at)| **at > since);
                score.kinds = kinds.map(|(k, _)| k.clone()).collect();
                doubt *= 1.0 - agents(counts.len());
            }
        }
        score.score = ((1.0 - doubt) * 100.0).round() as u8;
        // a quien se acusa se le revisa más seguido: puede haber salido de la lista
        score.ttl = match score.score {
            _ if !ready && net.addr().is_ipv4() => 300,
            0 => 6 * 3600,
            _ => 3600,
        };
        Some(score)
    }
}

fn log(msg: &str) {
    let said = serde_json::json!({ "level": "error", "msg": format!("reputación: {msg}") });
    eprintln!("{said}");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service(name: &str, abuse: &str, sum: &str) -> (PathBuf, Reputation) {
        let data = std::env::temp_dir().join(format!("garita-rep-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&data);
        let dir = data.join("reputation");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("abuseipdb.txt"), abuse).unwrap();
        fs::write(dir.join("ipsum.txt"), sum).unwrap();
        let config = ReputationConfig::default();
        let open = Reputation::open(&data, &config);
        (data, open)
    }

    #[test]
    fn junta_las_dos_bases() {
        let (data, r) = service(
            "junta",
            "# nota\n1.2.3.4   # PL AS1 algo\n1.2.3.9\n1.2.4.1\n",
            "# nota\n1.2.3.4\t1\n5.5.5.5\t7\n",
        );
        let clean = r.of("8.8.8.8").unwrap();
        assert_eq!((clean.score, clean.ttl), (0, 6 * 3600));
        let bad = r.of("1.2.3.4").unwrap();
        assert_eq!((bad.score, bad.neighbors, bad.reports), (85, 1, 0));
        assert_eq!(bad.lists, ["AbuseIPDB", "ipsum (1)"]);
        assert_eq!(r.of("5.5.5.5").unwrap().score, 90);
        for not in ["10.0.0.1", "hola", "1.2.3.0/24", "127.0.0.1"] {
            assert!(r.of(not).is_none(), "{not}");
        }

        r.report("ana", "1.2.3.4", "sqli");
        r.report("ana", "1.2.3.4", "xss");
        r.report("ana", "1.2.3.4", "country");
        r.report("ana", "1.2.3.4", "<script>");
        let bad = r.of("1.2.3.4").unwrap();
        assert_eq!((bad.score, bad.reports, bad.reporters), (89, 2, 1));
        assert_eq!(bad.kinds, ["sqli", "xss"]);

        // queda en disco, sin decir quién
        r.save().unwrap();
        let text = fs::read_to_string(data.join("reputation/reports.json")).unwrap();
        assert!(!text.contains("ana"));
        let again = Reputation::open(&data, &ReputationConfig::default());
        assert_eq!(again.of("1.2.3.4").unwrap().reports, 2);
        fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn acusar_en_falso_no_alcanza() {
        let (data, r) = service("falso", "1.1.1.1\n", "1.1.1.1\t1\n");
        for _ in 0..500 {
            r.report("mala", "8.8.4.4", "rce");
        }
        let one = r.of("8.8.4.4").unwrap();
        assert_eq!((one.reports, one.score), (A_DAY, 25));
        for n in 0..50 {
            r.report(&format!("mala{n}"), "8.8.4.4", "rce");
        }
        let normal = rules::amount_of(rules::DENY_SCORE).unwrap().normal;
        assert!(u32::from(r.of("8.8.4.4").unwrap().score) < normal);
        // de una IPv6 cuenta la casa entera
        r.report("ana", "2800:484:1:2::/64", "sqli");
        assert_eq!(r.of("2800:484:1:2::/64").unwrap().reports, 1);
        fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn una_lista_vieja_no_acusa() {
        let old = Feed::parse("1.2.3.4", now() - OLD - 1);
        assert_eq!((old.find(0x0102_0304), old.around(0x0102_0304)), (0, 0));
    }
}
