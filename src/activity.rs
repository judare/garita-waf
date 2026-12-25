//! Lo que venía haciendo una IP cuando atacó o quedó bloqueada, para auditarlo después: un archivo comprimido por vez en
//! `activity/`, 30 días. Sale de las últimas peticiones que tiene `stats.rs`, que solo duran un rato en memoria.

use crate::{
    ip,
    stats::Step,
    store::{DAY, MINUTE, now},
};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use ipnet::IpNet;
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{HashSet, VecDeque},
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
};

const KEEP: u64 = 30 * DAY;
/// Peticiones que se guardan, las últimas: de un bloqueo y de un ataque que no llegó a bloquear.
const STEPS: usize = 5000;
const FEW_STEPS: usize = 500;
/// Quien ataca sin parar en un proyecto que solo registra no se guarda cada vez.
const PAUSE: u64 = 10 * MINUTE;
/// Topes de la carpeta: quien ataca desde miles de IP no puede llenar el disco. Al pasarlos se va lo más viejo,
/// y los bloqueos de últimos.
const MAX_FILES: usize = 20_000;
const MAX_BYTES: u64 = 200 * 1024 * 1024;

/// Lo que hay que guardar de una red.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Audit {
    pub net: IpNet,
    pub at: u64,
    /// Quedó bloqueada
    pub block: bool,
}

impl Audit {
    pub fn steps(&self) -> usize {
        if self.block { STEPS } else { FEW_STEPS }
    }
}

#[derive(Serialize)]
pub struct Capture {
    #[serde(skip)]
    pub of: Audit,
    /// Cuántas eran; en `requests` quedan las últimas
    pub total: usize,
    pub requests: Vec<Step>,
}

struct File {
    of: Audit,
    bytes: u64,
}

impl File {
    /// `1766600000000_block_2800-484-1-2--_64.json.gz`
    fn name(&self) -> String {
        let net = self.of.net.to_string().replace(':', "-").replace('/', "_");
        let kind = if self.of.block { "block" } else { "attack" };
        format!("{}_{kind}_{net}.json.gz", self.of.at)
    }

    fn parse(name: &str, bytes: u64) -> Option<Self> {
        let mut parts = name.strip_suffix(".json.gz")?.splitn(3, '_');
        let (at, kind, net) = (parts.next()?, parts.next()?, parts.next()?);
        let of = Audit {
            at: at.parse().ok()?,
            block: kind == "block",
            net: net.replace('-', ":").replace('_', "/").parse().ok()?,
        };
        Some(Self { of, bytes })
    }
}

pub struct Activity {
    dir: PathBuf,
    /// De lo más viejo a lo más nuevo
    files: Mutex<VecDeque<File>>,
}

impl Activity {
    pub fn open(data: &Path) -> Self {
        let dir = data.join("activity");
        let mut files: Vec<File> = fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .filter_map(|e| {
                let e = e.ok()?;
                File::parse(e.file_name().to_str()?, e.metadata().ok()?.len())
            })
            .collect();
        files.sort_by_key(|f| f.of.at);
        Self {
            dir,
            files: Mutex::new(files.into()),
        }
    }

    fn files(&self) -> MutexGuard<'_, VecDeque<File>> {
        self.files.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Una vez por red, y sin las que se guardaron hace poco. Un bloqueo se guarda siempre.
    pub fn needed(&self, mut audits: Vec<Audit>) -> Vec<Audit> {
        // el bloqueo primero: es el que queda
        audits.sort_by_key(|a| (!a.block, std::cmp::Reverse(a.at)));
        let mut seen = HashSet::new();
        audits.retain(|a| seen.insert(a.net));
        let files = self.files();
        let recent: HashSet<IpNet> = files
            .iter()
            .rev()
            .take_while(|f| now().saturating_sub(f.of.at) < PAUSE)
            .map(|f| f.of.net)
            .collect();
        audits.retain(|a| a.block || !recent.contains(&a.net));
        audits
    }

    /// Guarda las nuevas y quita lo viejo.
    pub fn save(&self, captures: Vec<Capture>) -> std::io::Result<()> {
        if !captures.is_empty() {
            fs::create_dir_all(&self.dir)?;
        }
        for c in captures {
            let mut zip = GzEncoder::new(vec![], Compression::fast());
            zip.write_all(&serde_json::to_vec(&c)?)?;
            let bytes = zip.finish()?;
            let file = File {
                of: c.of,
                bytes: bytes.len() as u64,
            };
            fs::write(self.dir.join(file.name()), bytes)?;
            self.files().push_back(file);
        }
        let old: Vec<File> = {
            let mut files = self.files();
            let mut size: u64 = files.iter().map(|f| f.bytes).sum();
            let mut old = vec![];
            while files
                .front()
                .is_some_and(|f| now().saturating_sub(f.of.at) > KEEP)
                || files.len() > MAX_FILES
                || size > MAX_BYTES
            {
                let expired = files
                    .front()
                    .is_some_and(|f| now().saturating_sub(f.of.at) > KEEP);
                let first = if expired {
                    0
                } else {
                    files.iter().position(|f| !f.of.block).unwrap_or(0)
                };
                let Some(file) = files.remove(first) else {
                    break;
                };
                size -= file.bytes;
                old.push(file);
            }
            old
        };
        for file in old {
            let _ = fs::remove_file(self.dir.join(file.name()));
        }
        Ok(())
    }

    fn read(&self, name: &str) -> Option<Value> {
        let mut text = vec![];
        let file = fs::File::open(self.dir.join(name)).ok()?;
        GzDecoder::new(file).read_to_end(&mut text).ok()?;
        serde_json::from_slice(&text).ok()
    }

    /// La primera que se guardó de esa red desde `at`, si alcanza a cubrir ese momento.
    pub fn find(&self, net: &IpNet, at: u64) -> Option<Value> {
        let name = {
            let files = self.files();
            let mut mine = files.iter().filter(|f| f.of.net == *net);
            mine.find(|f| f.of.at >= at)?.name()
        };
        let found = self.read(&name)?;
        let first = found["requests"][0]["at"].as_u64()?;
        // lo de mucho después no explica este ataque
        (first <= at + 1000).then_some(found)
    }

    /// La que se guardó poco antes: por `PAUSE`, un ataque puede no tener la suya.
    pub fn before(&self, net: &IpNet, at: u64) -> Option<Value> {
        let name = {
            let files = self.files();
            let mut mine = files.iter().rev().filter(|f| f.of.net == *net);
            mine.find(|f| f.of.at < at && at - f.of.at <= PAUSE)?.name()
        };
        self.read(&name)
    }
}

/// ¿Es de esta red? `text` = como la muestra `ip::show`.
pub fn is_of(net: &IpNet, text: &str) -> bool {
    if ip::is_single(net) {
        return ip::show(net) == text;
    }
    ip::parse_net(text).is_some_and(|n| net.contains(&n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nombres_que_van_y_vuelven() {
        for net in ["1.2.3.4/32", "10.0.0.0/8", "2800:484:1:2::/64"] {
            let of = Audit {
                net: net.parse().unwrap(),
                at: 7,
                block: true,
            };
            let name = File { of, bytes: 1 }.name();
            assert_eq!(File::parse(&name, 1).unwrap().of, of);
        }
        assert!(File::parse("otra-cosa.txt", 1).is_none());
    }

    #[test]
    fn un_bloqueo_se_guarda_siempre_y_un_ataque_con_pausa() {
        let dir = std::env::temp_dir().join(format!("waf-activity-{}", std::process::id()));
        let activity = Activity::open(&dir);
        let audit = |block| Audit {
            net: "1.2.3.4/32".parse().unwrap(),
            at: now(),
            block,
        };
        let both = activity.needed(vec![audit(false), audit(true), audit(false)]);
        assert!(both.len() == 1 && both[0].block);
        let capture = Capture {
            of: audit(false),
            total: 0,
            requests: vec![],
        };
        activity.save(vec![capture]).unwrap();
        let again = Activity::open(&dir);
        assert!(again.needed(vec![audit(false)]).is_empty());
        assert_eq!(again.needed(vec![audit(true)]).len(), 1);
        fs::remove_dir_all(dir).unwrap();
    }
}
