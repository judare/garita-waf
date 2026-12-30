//! Quién cambió qué en Garita, desde el panel, un asistente (MCP) o la terminal. Se anota solo lo que de verdad cambió,
//! con cómo estaba y cómo quedó, en `<data_dir>/audit.jsonl`. Lo que el WAF bloquea por su cuenta está en Ataques.

use crate::{
    stats::clip,
    store::{now, replace},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{
    collections::VecDeque,
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
};

/// Los más viejos salen.
const KEEP: usize = 5000;
/// De un texto largo.
const TEXT: usize = 2000;
/// De un código, lo que cambió.
const LINES: usize = 12_000;
const PAGE: usize = 100;
/// El campo con el código de una regla o del proyecto
const CODE: &str = "code";

/// Quién pide algo y por dónde: `panel`, `cli` o `mcp:<nombre de la llave>`.
#[derive(Debug, Clone, Default)]
pub struct Author {
    pub by: String,
    pub via: String,
    pub ip: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Change {
    pub field: String,
    pub from: Value,
    pub to: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub id: u64,
    pub at: u64,
    pub app: String,
    /// Vale en todos los proyectos
    #[serde(default)]
    pub all: bool,
    pub by: String,
    pub via: String,
    pub ip: String,
    /// La de `admin.rs`
    pub action: String,
    /// La IP, la regla, la ruta… que se cambió
    pub target: String,
    pub changes: Vec<Change>,
}

#[derive(Deserialize)]
pub struct Search {
    app: String,
    #[serde(default)]
    q: String,
    #[serde(default)]
    by: String,
    /// Vacío = cualquiera
    #[serde(default)]
    actions: Vec<String>,
    before: Option<u64>,
    /// Para descargar
    #[serde(default)]
    all: bool,
}

/// Lo que se puede cambiar, en un momento.
#[derive(Debug, Default)]
pub struct Picture {
    pub target: String,
    pub all: bool,
    pub fields: Map<String, Value>,
}

/// De un código, solo el tramo que cambió, con el número de cada renglón: completo no cabría, y no se vería qué fue.
fn lines(before: &str, after: &str) -> (Value, Value) {
    let (a, b): (Vec<_>, Vec<_>) = (before.lines().collect(), after.lines().collect());
    let most = a.len().min(b.len());
    let start = (0..most).take_while(|&i| a[i] == b[i]).count();
    let end = (0..most - start)
        .take_while(|&i| a[a.len() - 1 - i] == b[b.len() - 1 - i])
        .count();
    let shown = |all: &[&str]| {
        let own = all[start..all.len() - end].iter().enumerate();
        let own: Vec<_> = own
            .map(|(i, line)| format!("{:>4}  {}", start + i + 1, line.trim_end()))
            .collect();
        let text = own.join("\n");
        let keep = |c: &char| !c.is_control() || matches!(c, '\n' | '\t');
        Value::String(text.chars().filter(keep).take(LINES).collect())
    };
    (shown(&a), shown(&b))
}

/// Lo distinto entre dos momentos.
pub fn changes(before: &Map<String, Value>, after: &Map<String, Value>) -> Vec<Change> {
    let short = |v: Option<&Value>| match v {
        Some(Value::String(s)) => Value::String(clip(s, TEXT)),
        other => other.cloned().unwrap_or_default(),
    };
    let new = after.keys().filter(|k| !before.contains_key(*k));
    before
        .keys()
        .chain(new)
        .filter(|k| before.get(*k).unwrap_or(&Value::Null) != after.get(*k).unwrap_or(&Value::Null))
        .map(|k| {
            let (from, to) = match (before.get(k), after.get(k)) {
                (Some(Value::String(a)), Some(Value::String(b))) if k == CODE => lines(a, b),
                (Some(Value::String(a)), b) if k == CODE => (lines(a, "").0, short(b)),
                (a, Some(Value::String(b))) if k == CODE => (short(a), lines("", b).1),
                (a, b) => (short(a), short(b)),
            };
            let field = k.clone();
            Change { field, from, to }
        })
        .collect()
}

pub struct Log {
    path: PathBuf,
    list: Mutex<VecDeque<Entry>>,
}

impl Log {
    pub fn open(dir: &Path) -> Self {
        let path = dir.join("audit.jsonl");
        let text = fs::read_to_string(&path).unwrap_or_default();
        // un renglón a medias (se fue la luz) no daña los demás
        let mut list: VecDeque<Entry> = text
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        if list.len() > KEEP {
            list.drain(..list.len() - KEEP);
            let lines = list.iter().filter_map(|e| serde_json::to_string(e).ok());
            let kept: String = lines.map(|l| l + "\n").collect();
            let _ = replace(&path, kept.as_bytes());
        } else if !text.is_empty() && !text.ends_with('\n') {
            let _ = fs::write(&path, text + "\n");
        }
        Self {
            path,
            list: Mutex::new(list),
        }
    }

    pub fn add(&self, author: Author, action: &str, app: &str, before: Picture, after: Picture) {
        let changes = changes(&before.fields, &after.fields);
        if changes.is_empty() {
            return;
        }
        let mut list = self.list.lock().unwrap();
        let at = now();
        let entry = Entry {
            id: list.back().map_or(at, |e| at.max(e.id + 1)),
            at,
            app: app.into(),
            all: before.all || after.all,
            by: clip(&author.by, 200),
            via: clip(&author.via, 200),
            ip: author.ip,
            action: action.into(),
            // una regla se conoce por su nombre: al borrarla queda el que tenía
            target: clip(
                if after.target.is_empty() {
                    &before.target
                } else {
                    &after.target
                },
                300,
            ),
            changes,
        };
        let saved = serde_json::to_string(&entry)
            .map_err(std::io::Error::from)
            .and_then(|line| {
                let mut file = fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&self.path)?;
                file.write_all((line + "\n").as_bytes())
            });
        if let Err(e) = saved {
            eprintln!(
                "{}",
                serde_json::json!({ "level": "error", "msg": format!("auditoría: {e}") })
            );
        }
        list.push_back(entry);
        if list.len() > KEEP {
            list.pop_front();
        }
    }

    /// Del más nuevo al más viejo.
    pub fn find(&self, s: &Search) -> Value {
        let q = s.q.trim().to_lowercase();
        let list = self.list.lock().unwrap();
        let mine = || list.iter().rev().filter(|e| e.all || e.app == s.app);
        let mut people: Vec<&str> = vec![];
        for e in mine() {
            if !people.contains(&e.by.as_str()) {
                people.push(&e.by);
            }
        }
        let has = |text: &str| text.to_lowercase().contains(&q);
        let mut found = mine().filter(|e| {
            crate::stats::among(&s.by, &e.by)
                && (s.actions.is_empty() || s.actions.contains(&e.action))
                && s.before.is_none_or(|id| e.id < id)
                && (q.is_empty()
                    || has(&e.target)
                    || has(&e.by)
                    || has(&e.ip)
                    || e.changes
                        .iter()
                        .any(|c| has(&c.from.to_string()) || has(&c.to.to_string())))
        });
        let most = if s.all { KEEP } else { PAGE };
        let entries: Vec<_> = found.by_ref().take(most).collect();
        let more = found.next().is_some();
        serde_json::json!({ "entries": entries, "more": more, "people": people })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn picture(target: &str, fields: Value) -> Picture {
        Picture {
            target: target.into(),
            all: false,
            fields: fields.as_object().unwrap().clone(),
        }
    }
    fn search(v: Value) -> Search {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn de_un_codigo_se_anota_el_tramo_que_cambio() {
        let long: String = (0..900).map(|i| format!("const a{i} = {i};\n")).collect();
        let of = |code: Option<&str>| picture("", code.map_or(json!({}), |c| json!({ "code": c })));
        let said = |a: Option<&str>, b: Option<&str>| {
            let mut all = changes(&of(a).fields, &of(b).fields);
            assert_eq!(all.len(), 1);
            let c = all.remove(0);
            (c.from, c.to)
        };
        // pasada la letra 2000 también se ve, y sin perder los renglones
        let next = long.replace("const a800 = 800;", "const a800 = 1;\n\tif (a800) go()");
        let (from, to) = said(Some(&long), Some(&next));
        assert_eq!(from, json!(" 801  const a800 = 800;"));
        assert_eq!(to, json!(" 801  const a800 = 1;\n 802  \tif (a800) go()"));
        // renglones repetidos: el comienzo y el final no se cruzan
        assert_eq!(
            said(Some("a\na"), Some("a\na\na")),
            (json!(""), json!("   3  a"))
        );
        assert_eq!(
            said(None, Some("a\nb")),
            (json!(null), json!("   1  a\n   2  b"))
        );
        assert_eq!(said(Some("a"), None), (json!("   1  a"), json!(null)));
    }

    #[test]
    fn anota_solo_lo_que_cambio_y_lo_recuerda() {
        let dir = std::env::temp_dir().join(format!("audit-{}", crate::random::<6>()));
        fs::create_dir_all(&dir).unwrap();
        let ana = || Author {
            by: "ana@x.co".into(),
            via: "panel".into(),
            ip: "8.8.8.8".into(),
        };
        let log = Log::open(&dir);
        let (off, on) = (
            json!({ "mode": "off", "n": 1 }),
            json!({ "mode": "block", "n": 1 }),
        );
        log.add(
            ana(),
            "set-rule",
            "a",
            picture("vpn", off.clone()),
            picture("vpn", on.clone()),
        );
        log.add(
            ana(),
            "set-rule",
            "a",
            picture("vpn", on.clone()),
            picture("vpn", on.clone()),
        );
        log.add(
            ana(),
            "remove-custom",
            "b",
            picture("Mi regla", on),
            picture("", json!({})),
        );
        fs::OpenOptions::new()
            .append(true)
            .open(dir.join("audit.jsonl"))
            .unwrap()
            .write_all(b"{\"id\":1,\"a")
            .unwrap();
        let log = Log::open(&dir);
        log.add(
            ana(),
            "set-rule",
            "a",
            picture("tor", json!({})),
            picture("tor", off),
        );
        let log = Log::open(&dir);
        let a = log.find(&search(json!({ "app": "a" })));
        assert_eq!(a["entries"].as_array().unwrap().len(), 2, "{a}");
        assert_eq!(
            a["entries"][1]["changes"],
            json!([{ "field": "mode", "from": "off", "to": "block" }])
        );
        assert_eq!(a["people"], json!(["ana@x.co"]));
        let b = log.find(&search(json!({ "app": "b" })));
        assert_eq!(b["entries"][0]["target"], "Mi regla");
        let none = log.find(&search(json!({ "app": "a", "q": "nada" })));
        assert_eq!(none["entries"], json!([]));
        fs::remove_dir_all(dir).unwrap();
    }
}
