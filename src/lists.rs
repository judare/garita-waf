//! Redes que esconden de dónde viene alguien: Tor y VPN conocidas. Un archivo por lista (`tor.txt`, `vpn.txt`), una IP
//! o red por línea; `waf-lists.timer` los actualiza y aquí se vuelven a leer solos.

use crate::{ip, rules::ORIGINS};
use std::{
    collections::HashMap,
    fs,
    net::IpAddr,
    path::PathBuf,
    sync::{PoisonError, RwLock},
    time::SystemTime,
};

/// Las redes de donde salen los buscadores: quien dice ser uno se comprueba con ellas (`bots.rs`).
const SEARCH: [&str; 2] = ["google", "bing"];

/// Las VPN que publican sus redes (`vpn-nord.txt`). El orden importa: Apple usa parte de la red de Cloudflare.
pub const VPNS: [(&str, &str); 6] = [
    ("vpn-icloud", "iCloud Private Relay"),
    ("vpn-warp", "Cloudflare WARP"),
    ("vpn-nord", "NordVPN"),
    ("vpn-mullvad", "Mullvad"),
    ("vpn-pia", "Private Internet Access"),
    ("vpn-ivpn", "IVPN"),
];

/// Rangos ordenados y sin cruces. Las IPv4 van como `::ffff:a.b.c.d`.
type Ranges = Vec<(u128, u128)>;

pub struct Lists {
    dir: PathBuf,
    open: RwLock<HashMap<&'static str, (SystemTime, Ranges)>>,
}

fn key(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().into(),
        IpAddr::V6(v6) => v6.into(),
    }
}

fn touches(ranges: &Ranges, from: u128, to: u128) -> bool {
    let next = ranges.partition_point(|r| r.0 <= to);
    next > 0 && ranges[next - 1].1 >= from
}

fn inside(ranges: &Ranges, ip: IpAddr) -> bool {
    touches(ranges, key(ip), key(ip))
}

fn parse(text: &str) -> Ranges {
    let mut all: Ranges = text
        .lines()
        .filter_map(|l| ip::parse_net(l.trim()))
        .map(|n| (key(n.network()), key(n.broadcast())))
        .collect();
    all.sort_unstable();
    let mut out: Ranges = Vec::with_capacity(all.len());
    for (from, to) in all {
        match out.last_mut() {
            Some(last) if from <= last.1.saturating_add(1) => last.1 = last.1.max(to),
            _ => out.push((from, to)),
        }
    }
    out
}

impl Lists {
    pub fn new(dir: PathBuf) -> Self {
        let lists = Self {
            dir,
            open: RwLock::default(),
        };
        lists.refresh();
        lists
    }

    /// Lee las que cambiaron. Una que falta o llega vacía deja la anterior.
    pub fn refresh(&self) {
        for id in ORIGINS
            .iter()
            .map(|o| o.id)
            .chain(SEARCH)
            .chain(VPNS.map(|v| v.0))
        {
            let path = self.dir.join(format!("{id}.txt"));
            let Ok(changed) = path.metadata().and_then(|m| m.modified()) else {
                continue;
            };
            let open = self.open.read().unwrap_or_else(PoisonError::into_inner);
            if open.get(id).is_some_and(|(at, _)| *at == changed) {
                continue;
            }
            drop(open);
            let ranges = parse(&fs::read_to_string(&path).unwrap_or_default());
            if !ranges.is_empty() {
                let mut open = self.open.write().unwrap_or_else(PoisonError::into_inner);
                open.insert(id, (changed, ranges));
            }
        }
    }

    /// Las listas donde está, en el orden de `ORIGINS`.
    pub fn find(&self, ip: IpAddr) -> Vec<&'static str> {
        let open = self.open.read().unwrap_or_else(PoisonError::into_inner);
        ORIGINS
            .iter()
            .map(|o| o.id)
            .filter(|id| open.get(id).is_some_and(|(_, r)| inside(r, ip)))
            .collect()
    }

    /// De qué VPN es, si se sabe: `vpn-nord`. Muchas publican por dónde se entra y salen por una IP vecina: también
    /// cuenta estar en el mismo /24, si la lista general ya dice que es una VPN.
    pub fn vpn(&self, ip: IpAddr) -> Option<(&'static str, &'static str)> {
        let ip = ip.to_canonical();
        let open = self.open.read().unwrap_or_else(PoisonError::into_inner);
        let ranges = |id: &str| open.get(id).map(|(_, r)| r);
        let exact = VPNS
            .into_iter()
            .find(|v| ranges(v.0).is_some_and(|r| inside(r, ip)));
        if exact.is_some() || !ip.is_ipv4() || !ranges("vpn").is_some_and(|r| inside(r, ip)) {
            return exact;
        }
        let from = key(ip) & !0xff;
        VPNS.into_iter()
            .find(|v| ranges(v.0).is_some_and(|r| touches(r, from, from | 0xff)))
    }

    /// ¿Está en esa lista? `None` = no se ha descargado.
    pub fn has(&self, id: &str, ip: IpAddr) -> Option<bool> {
        let open = self.open.read().unwrap_or_else(PoisonError::into_inner);
        open.get(id).map(|(_, r)| inside(r, ip))
    }

    /// Cuántas redes tiene una lista.
    pub fn size(&self, id: &str) -> usize {
        let open = self.open.read().unwrap_or_else(PoisonError::into_inner);
        open.get(id).map_or(0, |(_, r)| r.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rangos_que_se_cruzan() {
        let r = parse("# nota\n10.0.0.0/8\n10.1.0.0/16\n1.1.1.1\n2001:db8::/32\nbasura\n");
        assert_eq!(r.len(), 3);
    }

    #[test]
    fn de_que_vpn_es() {
        let dir = std::env::temp_dir().join(format!("waf-vpn-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        for (id, text) in [
            ("vpn", "198.51.100.0/24"),
            ("vpn-icloud", "203.0.113.0/31\n2001:db8::/64"),
            ("vpn-warp", "203.0.113.0/24"),
            ("vpn-nord", "198.51.100.7\n192.0.2.7"),
        ] {
            fs::write(dir.join(format!("{id}.txt")), text).unwrap();
        }
        let lists = Lists::new(dir.clone());
        let of = |ip: &str| lists.vpn(ip.parse().unwrap()).map(|v| v.0);
        assert_eq!(of("203.0.113.1"), Some("vpn-icloud"));
        assert_eq!(of("203.0.113.9"), Some("vpn-warp"));
        assert_eq!(of("2001:db8::5"), Some("vpn-icloud"));
        assert_eq!(
            of("198.51.100.200"),
            Some("vpn-nord"),
            "vecina, y en la lista general"
        );
        assert_eq!(
            of("192.0.2.200"),
            None,
            "vecina, pero nadie dice que sea una VPN"
        );
        assert_eq!(of("192.0.2.7"), Some("vpn-nord"));
        fs::remove_dir_all(dir).unwrap();
    }
}
