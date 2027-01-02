//! Las fichas de cada falla (CVE), debilidad (CWE) y técnica (MITRE ATT&CK), y las huellas con que el panel las reconoce.
//! Viven en MySQL (`db.url`, junto a la llave de Resend) y se ponen al día solas desde las fuentes oficiales. En memoria
//! hay siempre una copia: si la base se cae, el panel sigue igual. Sin base vale `catalog.json`, que también es con lo
//! que se llena la primera vez. Una huella solo dice qué falla probaba un ataque ya visto: no detecta ni bloquea.

use super::{
    db::{self, CHARSET, connect, told},
    story::{Fix, Story},
};
use crate::{
    store::{DAY, HOUR, MINUTE, now},
    wire::sha256,
};
use mysql::{Conn, Opts, Params, params, prelude::Queryable};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs,
    io::Read,
    sync::{
        Arc, Mutex, PoisonError, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

const SEED: &str = include_str!("catalog.json");
/// Cada cuánto se vuelve a leer la base: otro pudo agregar una huella.
const READ: u64 = 5 * MINUTE;
/// Cada cuánto se le pregunta a la fuente por una ficha. La de ATT&CK es un solo archivo de 55 MB.
const FRESH: u64 = 7 * DAY;
const FRESH_ATTACK: u64 = 30 * DAY;
/// NVD deja 5 solicitudes cada 30 segundos.
const POLITE: Duration = Duration::from_millis(6500);
const SLOW: Duration = Duration::from_secs(30);
const NVD: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=";
const CWE: &str = "https://cwe-api.mitre.org/api/v1/cwe/weakness/";
const ATTACK: &str = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json";

const TABLES: [&str; 2] = [
    "CREATE TABLE IF NOT EXISTS flaws (
        id VARCHAR(32) NOT NULL PRIMARY KEY,
        name VARCHAR(190) NOT NULL DEFAULT '',
        about_es TEXT NOT NULL,
        about_en TEXT NOT NULL,
        title VARCHAR(500) NOT NULL DEFAULT '',
        description MEDIUMTEXT NOT NULL,
        score DOUBLE NULL,
        vector VARCHAR(255) NOT NULL DEFAULT '',
        used BOOLEAN NOT NULL DEFAULT FALSE,
        published VARCHAR(32) NOT NULL DEFAULT '',
        modified VARCHAR(32) NOT NULL DEFAULT '',
        details JSON NOT NULL,
        checked BIGINT UNSIGNED NOT NULL DEFAULT 0,
        story JSON NULL
    )",
    "CREATE TABLE IF NOT EXISTS signs (
        id VARCHAR(64) NOT NULL PRIMARY KEY,
        place INT NOT NULL,
        look ENUM('request','path','rule') NOT NULL,
        flaw VARCHAR(32) NOT NULL,
        pattern TEXT NOT NULL,
        flags VARCHAR(8) NOT NULL DEFAULT '',
        name_es VARCHAR(190) NOT NULL DEFAULT '',
        name_en VARCHAR(190) NOT NULL DEFAULT '',
        about_es TEXT NOT NULL,
        about_en TEXT NOT NULL,
        FOREIGN KEY (flaw) REFERENCES flaws (id)
    )",
];

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Text {
    pub es: String,
    pub en: String,
}

impl Text {
    pub fn get(&self, en: bool) -> &str {
        if en { &self.en } else { &self.es }
    }
}

/// Lo nuestro (`name`, `about`) y lo que dice la fuente.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Flaw {
    /// `CVE-2021-44228`, `CWE-79` o `T1505.003`
    pub id: String,
    /// Como se le conoce: `Log4Shell`
    pub name: String,
    /// Qué es, en palabras simples
    pub about: Text,
    pub title: String,
    pub description: String,
    /// CVSS, de 0 a 10
    pub score: Option<f64>,
    pub vector: String,
    /// La CISA confirmó que la usan en ataques reales
    pub used: bool,
    pub published: String,
    pub modified: String,
    /// Lo demás de la ficha, con las partes que tenga: `products`, `references`, `mitigations`…
    pub details: Map<String, Value>,
    /// Cuándo se le preguntó a la fuente; 0 = nunca
    pub checked: u64,
    /// El ataque contado como una escena. Nuestro también
    #[serde(skip_serializing_if = "Option::is_none")]
    pub story: Option<Story>,
}

impl Flaw {
    fn listed(&self, part: &str) -> impl Iterator<Item = &Value> {
        each(self.details.get(part).unwrap_or(&Value::Null))
    }

    /// El titular, o lo más parecido que haya.
    pub fn title(&self, en: bool) -> &str {
        match &self.story {
            Some(s) => s.title.get(en),
            None if self.name.is_empty() => &self.title,
            None => &self.name,
        }
    }

    /// A qué versión actualizar. De la fuente solo vale su primer producto: los demás son de quienes lo llevan adentro.
    pub fn fixes(&self) -> Vec<Fix> {
        if let Some(s) = self.story.as_ref().filter(|s| !s.fix.is_empty()) {
            return s.fix.clone();
        }
        let Some(first) = self.listed("products").next() else {
            return vec![];
        };
        let ranges = each(&first["versions"]).filter_map(Value::as_str);
        let fixes = ranges.filter_map(|range| {
            let (_, good) = range.split_once("< ")?;
            Some(Fix {
                what: text(&first["name"]),
                bad: range.into(),
                good: good.into(),
            })
        });
        let fixes: Vec<_> = fixes.collect();
        fixes[fixes.len().saturating_sub(6)..].to_vec()
    }
}

/// Con qué se reconoce una falla. Gana la primera por `place`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Sign {
    pub key: String,
    pub place: i32,
    /// `request`: una expresión en todo lo que mandó; `path`: solo en la ruta; `rule`: las reglas que la delatan
    pub look: String,
    pub flaw: String,
    pub pattern: String,
    pub flags: String,
    pub name: Text,
    pub about: Text,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Book {
    flaws: Vec<Flaw>,
    signs: Vec<Sign>,
}

/// Lo que ve el panel: la lista ya armada, y cada ficha.
#[derive(Default)]
struct Shown {
    list: Value,
    flaws: BTreeMap<String, Flaw>,
    /// Las que Garita sabe reconocer
    seen: BTreeSet<String>,
}

impl Shown {
    fn of(mut book: Book) -> Self {
        book.signs
            .sort_by(|a, b| (a.place, &a.key).cmp(&(b.place, &b.key)));
        book.flaws.sort_by(|a, b| a.id.cmp(&b.id));
        let used: BTreeSet<&str> = book.signs.iter().map(|s| s.flaw.as_str()).collect();
        // el panel solo necesita las que puede reconocer; las demás se piden una por una
        let flaws = book.flaws.iter().filter(|f| used.contains(f.id.as_str()));
        let flaws: Vec<_> = flaws
            .map(|f| json!({ "id": f.id, "name": f.name, "about": f.about, "score": f.score, "used": f.used }))
            .collect();
        let mut list = json!({ "flaws": flaws, "signs": book.signs });
        list["version"] = json!(&sha256(&list.to_string())[..12]);
        let seen = book.signs.iter().map(|s| s.flaw.clone()).collect();
        Self {
            list,
            seen,
            flaws: book.flaws.into_iter().map(|f| (f.id.clone(), f)).collect(),
        }
    }
}

pub struct Catalog {
    /// Dónde está la base; `None` = no hay
    db: Option<Opts>,
    shown: RwLock<Shown>,
    next: AtomicU64,
    busy: AtomicBool,
    /// Las que fallaron: cuándo volver a preguntar
    later: Mutex<HashMap<String, u64>>,
}

fn seed() -> Book {
    serde_json::from_str(SEED).expect("catalog.json")
}

impl Catalog {
    pub fn open(db: Option<&Opts>) -> Self {
        Self {
            db: db.cloned(),
            shown: RwLock::new(Shown::of(seed())),
            next: AtomicU64::new(0),
            busy: AtomicBool::new(false),
            later: Mutex::default(),
        }
    }

    /// Todo lo que el panel necesita para reconocer un ataque.
    pub fn list(&self) -> Value {
        self.shown
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .list
            .clone()
    }

    /// Todas, para las páginas públicas.
    pub fn with<T>(&self, work: impl FnOnce(&BTreeMap<String, Flaw>, &BTreeSet<String>) -> T) -> T {
        let shown = self.shown.read().unwrap_or_else(PoisonError::into_inner);
        work(&shown.flaws, &shown.seen)
    }

    /// Una ficha completa, con las fallas de aquí que tienen esa debilidad.
    pub fn one(&self, id: &str) -> Option<Value> {
        let shown = self.shown.read().unwrap_or_else(PoisonError::into_inner);
        let flaw = shown.flaws.get(id)?;
        let mut said = json!(flaw);
        if let Some(story) = &flaw.story {
            said["scene"] = json!({ "es": story.draw(false), "en": story.draw(true) });
            said["story"].as_object_mut().map(|s| s.remove("scene"));
        }
        said["fix"] = json!(flaw.fixes());
        let small = |f: &Flaw| json!({ "id": f.id, "name": if f.name.is_empty() { &f.title } else { &f.name }, "title": f.story.as_ref().map(|s| &s.title), "score": f.score });
        let weak = |f: &&Flaw| {
            let of = f.details.get("weaknesses").and_then(Value::as_array);
            of.is_some_and(|w| w.iter().any(|w| w == id))
        };
        let mut known: Vec<&Flaw> = shown.flaws.values().filter(weak).collect();
        known.sort_by(|a, b| b.score.unwrap_or(0.0).total_cmp(&a.score.unwrap_or(0.0)));
        said["known"] = known.into_iter().map(small).collect();
        let of = flaw.details.get("weaknesses").and_then(Value::as_array);
        let of = of.into_iter().flatten().filter_map(Value::as_str);
        said["weak"] = of
            .map(|id| match shown.flaws.get(id) {
                Some(f) => small(f),
                None => json!({ "id": id, "name": "", "title": null, "score": null }),
            })
            .collect();
        Some(said)
    }

    /// Cada minuto: lee la base y, en su hilo, pregunta por lo que ya está viejo.
    pub fn tick(self: &Arc<Self>) {
        let Some(db) = self.db.clone() else { return };
        if now() < self.next.load(Ordering::Relaxed) || self.busy.swap(true, Ordering::Relaxed) {
            return;
        }
        let me = self.clone();
        std::thread::spawn(move || {
            let said = me.refresh(&db);
            me.next.store(now() + READ, Ordering::Relaxed);
            me.busy.store(false, Ordering::Relaxed);
            if let Err(e) = said {
                log(&e);
            }
        });
    }

    fn show(&self, book: Book) {
        *self.shown.write().unwrap_or_else(PoisonError::into_inner) = Shown::of(book);
    }

    fn refresh(&self, db: &Opts) -> Result<(), String> {
        let mut conn = connect(db, SLOW)?;
        fill(&mut conn).map_err(told)?;
        self.show(read(&mut conn).map_err(told)?);
        let waiting = |id: &str| {
            let later = self.later.lock().unwrap_or_else(PoisonError::into_inner);
            later.get(id).is_some_and(|at| *at > now())
        };
        let mut due = read(&mut conn).map_err(told)?.flaws;
        due.retain(|f| is_due(f) && !waiting(&f.id));
        if due.is_empty() {
            return Ok(());
        }
        let mut bad = vec![];
        for (id, got) in ask(due) {
            // preguntar toma minutos: la conexión pudo cerrarse
            let saved = got.and_then(|f| {
                let mut conn = connect(db, SLOW)?;
                save(&mut conn, &f).map_err(told)
            });
            if let Err(e) = saved {
                let mut later = self.later.lock().unwrap_or_else(PoisonError::into_inner);
                later.insert(id.clone(), now() + 6 * HOUR);
                bad.push(format!("{id}: {e}"));
            }
        }
        self.show(read(&mut connect(db, SLOW)?).map_err(told)?);
        if bad.is_empty() {
            Ok(())
        } else {
            let more = bad.len();
            bad.truncate(3);
            Err(format!("{more} sin actualizar: {}", bad.join("; ")))
        }
    }
}

fn is_due(f: &Flaw) -> bool {
    let every = if f.id.starts_with('T') {
        FRESH_ATTACK
    } else {
        FRESH
    };
    now().saturating_sub(f.checked) > every
}

/// Crea las tablas y mete lo de `catalog.json` que no esté. Lo que ya está se respeta: pudo corregirse en la base.
fn fill(conn: &mut Conn) -> mysql::Result<()> {
    for table in TABLES {
        conn.query_drop(format!("{table} {CHARSET}"))?;
    }
    let old: Option<mysql::Row> = conn.query_first("SHOW COLUMNS FROM flaws LIKE 'story'")?;
    if old.is_none() {
        conn.query_drop("ALTER TABLE flaws ADD story JSON NULL")?;
    }
    let book = seed();
    // las de una base anterior no tenían escena
    let bare: BTreeSet<String> = conn
        .query("SELECT id FROM flaws WHERE story IS NULL")?
        .into_iter()
        .collect();
    for f in book.flaws.iter().filter(|f| bare.contains(&f.id)) {
        let story = f.story.as_ref().map(|s| json!(s).to_string());
        conn.exec_drop("UPDATE flaws SET story = ? WHERE id = ?", (story, &f.id))?;
    }
    let have: BTreeSet<String> = conn.query("SELECT id FROM flaws")?.into_iter().collect();
    for f in book.flaws.iter().filter(|f| !have.contains(&f.id)) {
        insert(conn, f)?;
    }
    let have: BTreeSet<String> = conn.query("SELECT id FROM signs")?.into_iter().collect();
    for s in book.signs.iter().filter(|s| !have.contains(&s.key)) {
        put_sign(conn, s)?;
    }
    Ok(())
}

fn values(f: &Flaw) -> Params {
    params! {
        "id" => &f.id,
        "name" => &f.name,
        "about_es" => &f.about.es,
        "about_en" => &f.about.en,
        "title" => clip(&f.title, 500),
        "description" => &f.description,
        "score" => f.score,
        "vector" => clip(&f.vector, 255),
        "used" => f.used,
        "published" => clip(&f.published, 32),
        "modified" => clip(&f.modified, 32),
        "details" => Value::Object(f.details.clone()).to_string(),
        "checked" => f.checked,
        "story" => f.story.as_ref().map(|s| json!(s).to_string()),
    }
}

fn insert(conn: &mut Conn, f: &Flaw) -> mysql::Result<()> {
    conn.exec_drop(
        "INSERT IGNORE INTO flaws (id, name, about_es, about_en, title, description, score, vector, used, published, modified, details, checked, story)
         VALUES (:id, :name, :about_es, :about_en, :title, :description, :score, :vector, :used, :published, :modified, :details, :checked, :story)",
        values(f),
    )
}

/// Solo lo oficial, y las debilidades que nombra y aún no están. Lo nuestro no se toca.
fn save(conn: &mut Conn, f: &Flaw) -> mysql::Result<()> {
    conn.exec_drop(
        "UPDATE flaws SET title = :title, description = :description, score = :score, vector = :vector, used = :used,
         published = :published, modified = :modified, details = :details, checked = :checked WHERE id = :id",
        params! {
            "id" => &f.id,
            "title" => clip(&f.title, 500),
            "description" => &f.description,
            "score" => f.score,
            "vector" => clip(&f.vector, 255),
            "used" => f.used,
            "published" => clip(&f.published, 32),
            "modified" => clip(&f.modified, 32),
            "details" => Value::Object(f.details.clone()).to_string(),
            "checked" => f.checked,
        },
    )?;
    for id in named(f) {
        insert(
            conn,
            &Flaw {
                id,
                ..Default::default()
            },
        )?;
    }
    Ok(())
}

fn put_sign(conn: &mut Conn, s: &Sign) -> mysql::Result<()> {
    conn.exec_drop(
        "INSERT INTO signs (id, place, look, flaw, pattern, flags, name_es, name_en, about_es, about_en)
         VALUES (:id, :place, :look, :flaw, :pattern, :flags, :name_es, :name_en, :about_es, :about_en)
         ON DUPLICATE KEY UPDATE place = VALUES(place), look = VALUES(look), flaw = VALUES(flaw), pattern = VALUES(pattern),
         flags = VALUES(flags), name_es = VALUES(name_es), name_en = VALUES(name_en), about_es = VALUES(about_es), about_en = VALUES(about_en)",
        params! {
            "id" => &s.key,
            "place" => s.place,
            "look" => &s.look,
            "flaw" => &s.flaw,
            "pattern" => &s.pattern,
            "flags" => &s.flags,
            "name_es" => &s.name.es,
            "name_en" => &s.name.en,
            "about_es" => &s.about.es,
            "about_en" => &s.about.en,
        },
    )
}

fn read(conn: &mut Conn) -> mysql::Result<Book> {
    let take = |row: &mut mysql::Row, name: &str| {
        let text = row.take::<Option<String>, _>(name);
        text.flatten().unwrap_or_default()
    };
    let rows: Vec<mysql::Row> = conn.query("SELECT * FROM flaws")?;
    let flaws = rows.into_iter().map(|mut r| Flaw {
        id: take(&mut r, "id"),
        name: take(&mut r, "name"),
        about: Text {
            es: take(&mut r, "about_es"),
            en: take(&mut r, "about_en"),
        },
        title: take(&mut r, "title"),
        description: take(&mut r, "description"),
        score: r.take::<Option<f64>, _>("score").flatten(),
        vector: take(&mut r, "vector"),
        used: r.take("used").unwrap_or_default(),
        published: take(&mut r, "published"),
        modified: take(&mut r, "modified"),
        details: serde_json::from_str(&take(&mut r, "details")).unwrap_or_default(),
        checked: r.take("checked").unwrap_or_default(),
        story: serde_json::from_str(&take(&mut r, "story")).ok(),
    });
    let flaws = flaws.collect();
    let rows: Vec<mysql::Row> = conn.query("SELECT * FROM signs")?;
    let signs = rows.into_iter().map(|mut r| Sign {
        key: take(&mut r, "id"),
        place: r.take("place").unwrap_or_default(),
        look: take(&mut r, "look"),
        flaw: take(&mut r, "flaw"),
        pattern: take(&mut r, "pattern"),
        flags: take(&mut r, "flags"),
        name: Text {
            es: take(&mut r, "name_es"),
            en: take(&mut r, "name_en"),
        },
        about: Text {
            es: take(&mut r, "about_es"),
            en: take(&mut r, "about_en"),
        },
    });
    let signs = signs.collect();
    Ok(Book { flaws, signs })
}

// ---- las fuentes

/// Le pregunta a cada fuente por sus fichas. Toma minutos: NVD deja ir despacio.
fn ask(due: Vec<Flaw>) -> impl Iterator<Item = (String, Result<Flaw, String>)> {
    let (attack, rest): (Vec<_>, Vec<_>) = due.into_iter().partition(|f| f.id.starts_with('T'));
    let attack = if attack.is_empty() {
        vec![]
    } else {
        techniques(attack)
    };
    let rest = rest.into_iter().enumerate().map(|(i, f)| {
        let id = f.id.clone();
        let got = if id.starts_with("CVE-") {
            if i > 0 {
                std::thread::sleep(POLITE);
            }
            fetch(&format!("{NVD}{id}")).and_then(|v| from_nvd(f, &v))
        } else if let Some(n) = id.strip_prefix("CWE-") {
            fetch(&format!("{CWE}{n}")).and_then(|v| from_cwe(f, &v))
        } else {
            Err("no es un CVE, un CWE ni una técnica".into())
        };
        (id, got)
    });
    attack.into_iter().chain(rest)
}

fn get(url: &str, most: u64) -> Result<impl Read + use<>, String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(180)))
        .build()
        .into();
    let res = agent.get(url).call().map_err(|e| e.to_string())?;
    Ok(res.into_body().into_with_config().limit(most).reader())
}

fn fetch(url: &str) -> Result<Value, String> {
    let mut text = String::new();
    get(url, 8 << 20)?
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|e| e.to_string())
}

/// Lo que se dejó de nombrar se quita: la ficha queda como la tiene la fuente.
fn official(f: Flaw) -> Flaw {
    Flaw {
        id: f.id,
        name: f.name,
        about: f.about,
        story: f.story,
        checked: now(),
        ..Default::default()
    }
}

fn text(v: &Value) -> String {
    v.as_str().unwrap_or_default().trim().to_string()
}
fn each(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}
fn clip(s: &str, most: usize) -> String {
    s.chars().take(most).collect()
}
/// Solo enlaces de verdad: el panel los deja tocar.
fn link(v: &Value) -> Option<&str> {
    v.as_str()
        .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
}
/// Las partes vacías no se guardan.
fn part(f: &mut Flaw, name: &str, value: Value) {
    let empty = match &value {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        _ => false,
    };
    if !empty {
        f.details.insert(name.into(), value);
    }
}

fn from_nvd(f: Flaw, v: &Value) -> Result<Flaw, String> {
    let cve = &v["vulnerabilities"][0]["cve"];
    if cve["id"] != f.id.as_str() {
        return Err("NVD no la tiene".into());
    }
    let mut f = official(f);
    let english = each(&cve["descriptions"]).find(|d| d["lang"] == "en");
    f.description = text(&english.ok_or("NVD no la describe")?["value"]);
    f.title = text(&cve["cisaVulnerabilityName"]);
    f.published = text(&cve["published"]);
    f.modified = text(&cve["lastModified"]);
    f.used = cve["cisaExploitAdd"].is_string();
    let metrics = [
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV40",
        "cvssMetricV2",
    ]
    .iter()
    .find_map(|k| cve["metrics"][k].as_array().filter(|m| !m.is_empty()));
    if let Some(metrics) = metrics {
        let best = metrics.iter().find(|m| m["type"] == "Primary");
        let data = &best.unwrap_or(&metrics[0])["cvssData"];
        f.score = data["baseScore"].as_f64();
        f.vector = text(&data["vectorString"]);
    }
    if f.used {
        let cisa = json!({ "added": cve["cisaExploitAdd"], "due": cve["cisaActionDue"], "action": cve["cisaRequiredAction"] });
        part(&mut f, "cisa", cisa);
    }
    let weak = each(&cve["weaknesses"]).flat_map(|w| each(&w["description"]));
    let weak = weak
        .filter_map(|d| d["value"].as_str())
        .filter(|id| is_id(id) && id.starts_with("CWE-"));
    let weak: BTreeSet<&str> = weak.collect();
    part(&mut f, "weaknesses", json!(weak));
    let mut products: Vec<(String, Vec<String>)> = vec![];
    let nodes = each(&cve["configurations"]).flat_map(|c| each(&c["nodes"]));
    for m in nodes
        .flat_map(|n| each(&n["cpeMatch"]))
        .filter(|m| m["vulnerable"] == true)
    {
        let cpe = m["criteria"].as_str().unwrap_or_default();
        let Some((name, version)) = product(cpe) else {
            continue;
        };
        let at = |k: &str| m[k].as_str();
        let from = at("versionStartIncluding")
            .map(|v| format!("≥ {v}"))
            .or(at("versionStartExcluding").map(|v| format!("> {v}")));
        let to = at("versionEndExcluding")
            .map(|v| format!("< {v}"))
            .or(at("versionEndIncluding").map(|v| format!("≤ {v}")));
        let range = [from, to].into_iter().flatten().collect::<Vec<_>>();
        let said = if range.is_empty() {
            version
        } else {
            range.join(" ")
        };
        let i = products.iter().position(|p| p.0 == name);
        let i = i.unwrap_or_else(|| {
            products.push((name, vec![]));
            products.len() - 1
        });
        if !said.is_empty() && !products[i].1.contains(&said) {
            products[i].1.push(said);
        }
    }
    part(&mut f, "products_total", json!(products.len()));
    let products = products.into_iter().take(40);
    let products = products.map(|(name, versions)| json!({ "name": name, "versions": versions.iter().take(20).collect::<Vec<_>>() }));
    part(&mut f, "products", products.collect());
    let mut seen = BTreeSet::new();
    let links = each(&cve["references"]).filter_map(|r| {
        let url = link(&r["url"])?;
        seen.insert(url)
            .then(|| json!({ "url": url, "tags": r["tags"] }))
    });
    let links: Vec<_> = links.take(40).collect();
    part(&mut f, "references", json!(links));
    Ok(f)
}

/// `cpe:2.3:a:apache:http_server:2.4.49:…` → `apache http server` y `2.4.49`. Un `\:` es parte del nombre.
fn product(cpe: &str) -> Option<(String, String)> {
    let mut parts = vec![String::new()];
    let mut chars = cpe.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => parts.last_mut()?.extend(chars.next()),
            ':' => parts.push(String::new()),
            _ => parts.last_mut()?.push(c),
        }
    }
    let [_, _, _, vendor, name, version, update, ..] = &parts[..] else {
        return None;
    };
    let known = |s: &str| !matches!(s, "*" | "-" | "");
    let (vendor, name) = (vendor.replace('_', " "), name.replace('_', " "));
    let full = if name.starts_with(&vendor) {
        name
    } else {
        format!("{vendor} {name}")
    };
    let mut said = String::new();
    if known(version) {
        said.push_str(version);
        if known(update) {
            said.push_str(&format!(" {update}"));
        }
    }
    Some((full, said))
}

/// Los textos del CWE traen saltos y espacios de más.
fn prose(v: &Value) -> String {
    let text = text(v);
    let lines = text
        .split("\n\n")
        .map(|p| p.split_whitespace().collect::<Vec<_>>().join(" "));
    lines
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n")
}

fn from_cwe(f: Flaw, v: &Value) -> Result<Flaw, String> {
    let w = &v["Weaknesses"][0];
    if w["ID"].as_str() != f.id.strip_prefix("CWE-") {
        return Err("MITRE no la tiene como debilidad".into());
    }
    let mut f = official(f);
    f.title = text(&w["Name"]);
    f.description = prose(&w["Description"]);
    part(&mut f, "extended", json!(prose(&w["ExtendedDescription"])));
    part(&mut f, "likelihood", json!(text(&w["LikelihoodOfExploit"])));
    let harms = each(&w["CommonConsequences"]);
    let harms = harms
        .map(|c| json!({ "scope": c["Scope"], "impact": c["Impact"], "note": prose(&c["Note"]) }));
    part(&mut f, "consequences", harms.collect());
    let fixes = each(&w["PotentialMitigations"]).filter(|m| m["Description"].is_string());
    let fixes = fixes.map(|m| {
        let phase = each(&m["Phase"]).filter_map(Value::as_str).collect::<Vec<_>>().join(", ");
        json!({ "name": if phase.is_empty() { text(&m["Strategy"]) } else { phase }, "text": prose(&m["Description"]) })
    });
    part(&mut f, "mitigations", fixes.take(20).collect());
    Ok(f)
}

/// De ATT&CK se baja todo junto: se lee de a poco, y solo lo que sirve.
#[derive(Deserialize)]
struct Stix {
    objects: Vec<Thing>,
}
#[derive(Default, Deserialize)]
#[serde(default)]
struct Thing {
    r#type: String,
    id: String,
    name: String,
    description: String,
    created: String,
    modified: String,
    revoked: bool,
    x_mitre_deprecated: bool,
    x_mitre_platforms: Vec<String>,
    external_references: Vec<Outside>,
    kill_chain_phases: Vec<Phase>,
    relationship_type: String,
    source_ref: String,
    target_ref: String,
}
#[derive(Default, Deserialize)]
#[serde(default)]
struct Outside {
    source_name: String,
    external_id: String,
    url: String,
}
#[derive(Default, Deserialize)]
#[serde(default)]
struct Phase {
    phase_name: String,
}

fn techniques(due: Vec<Flaw>) -> Vec<(String, Result<Flaw, String>)> {
    let all = get(ATTACK, 150 << 20).and_then(|r| {
        let reader = std::io::BufReader::with_capacity(1 << 16, r);
        serde_json::from_reader::<_, Stix>(reader).map_err(|e| e.to_string())
    });
    let all = match all {
        Ok(all) => all.objects,
        Err(e) => return due.into_iter().map(|f| (f.id, Err(e.clone()))).collect(),
    };
    due.into_iter()
        .map(|f| (f.id.clone(), from_attack(f, &all)))
        .collect()
}

fn from_attack(f: Flaw, all: &[Thing]) -> Result<Flaw, String> {
    let known = |t: &&Thing| {
        t.r#type == "attack-pattern"
            && !t.revoked
            && !t.x_mitre_deprecated
            && t.external_references
                .iter()
                .any(|r| r.source_name == "mitre-attack" && r.external_id == f.id)
    };
    let t = all.iter().find(known).ok_or("ATT&CK no la tiene")?;
    let mut f = official(f);
    f.title = t.name.clone();
    f.description = plain(&t.description);
    (f.published, f.modified) = (t.created.clone(), t.modified.clone());
    let phases: Vec<_> = t.kill_chain_phases.iter().map(|p| &p.phase_name).collect();
    part(&mut f, "phases", json!(phases));
    part(&mut f, "platforms", json!(t.x_mitre_platforms));
    let fixes = all.iter().filter(|r| {
        r.r#type == "relationship"
            && r.relationship_type == "mitigates"
            && r.target_ref == t.id
            && !r.revoked
            && !r.x_mitre_deprecated
    });
    let fixes = fixes.filter_map(|r| {
        let by = all.iter().find(|x| x.id == r.source_ref && !x.revoked)?;
        Some(json!({ "name": by.name, "text": plain(&r.description) }))
    });
    part(&mut f, "mitigations", fixes.take(20).collect());
    let links = t.external_references.iter();
    let links = links.filter(|r| r.source_name != "mitre-attack" && r.url.starts_with("http"));
    part(
        &mut f,
        "references",
        links
            .take(40)
            .map(|r| json!({ "url": r.url, "tags": [] }))
            .collect(),
    );
    Ok(f)
}

/// Sin las marcas de ATT&CK: `(Citation: X)`, `<code>` y `[texto](enlace)`.
fn plain(text: &str) -> String {
    let swap = |text: &str, from: &str, to: &str| {
        regex::Regex::new(from)
            .unwrap()
            .replace_all(text, to)
            .into_owned()
    };
    let text = swap(text, r"\s*\(Citation: [^)]*\)", "");
    let text = swap(&text, r"</?code>", "`");
    swap(&text, r"\[([^\]]+)\]\(https?://[^)\s]+\)", "$1")
        .trim()
        .to_string()
}

pub fn is_id(id: &str) -> bool {
    let digits = |s: &str, least: usize, most: usize| {
        (least..=most).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
    };
    if let Some(rest) = id.strip_prefix("CVE-") {
        return rest
            .split_once('-')
            .is_some_and(|(y, n)| digits(y, 4, 4) && digits(n, 4, 8));
    }
    if let Some(n) = id.strip_prefix("CWE-") {
        return digits(n, 1, 5);
    }
    let Some(t) = id.strip_prefix('T') else {
        return false;
    };
    match t.split_once('.') {
        Some((t, sub)) => digits(t, 4, 4) && digits(sub, 3, 3),
        None => digits(t, 4, 4),
    }
}

/// Las debilidades que nombra una ficha: también se guardan, para poder abrirlas.
fn named(f: &Flaw) -> Vec<String> {
    let of = f.details.get("weaknesses").and_then(Value::as_array);
    let of = of.into_iter().flatten().filter_map(Value::as_str);
    of.filter(|id| is_id(id)).map(String::from).collect()
}

// ---- desde la terminal

/// Solicitudes de gente normal: una huella que case con una de estas confunde.
const NORMAL: [&str; 16] = [
    "GET /\nuser-agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0 Safari/537.36\naccept: text/html",
    "GET /index.html",
    "GET /favicon.ico",
    "GET /robots.txt",
    "GET /assets/index-BqC2f1aX.js",
    "GET /images/products/camiseta-azul.webp?w=640&q=75",
    "GET /search?q=zapatos+rojos+talla+40&page=2&sort=price_asc",
    "GET /api/v1/users/8231/orders?from=2026-01-01&to=2026-01-31",
    "POST /api/login\ncontent-type: application/json\n{\"email\":\"ana@example.com\",\"password\":\"Una-Clave.Larga#2026\"}",
    "POST /api/orders\ncontent-type: application/json\n{\"items\":[{\"id\":12,\"qty\":2}],\"note\":\"Dejar en portería, gracias\"}",
    "POST /contacto\ncontent-type: application/x-www-form-urlencoded\nnombre=Jos%C3%A9&mensaje=Hola%2C+quiero+saber+el+precio",
    "GET /auth/callback?code=4%2F0AfJohXn&state=eyJyIjoiLyJ9&scope=email+profile",
    "GET /_next/static/chunks/main-app-3f2b1c.js",
    "GET /blog/2026/12/como-usar-node-y-react-en-un-servidor",
    "POST /graphql\ncontent-type: application/json\n{\"query\":\"query Me { me { id name } }\",\"variables\":{}}",
    "PUT /api/files/informe-final.pdf\ncontent-type: application/pdf",
];

/// Una huella nueva, con ejemplos de lo que debe reconocer.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct New {
    id: String,
    name: String,
    about: Text,
    pattern: String,
    #[serde(default)]
    flags: String,
    examples: Vec<String>,
    /// Cómo se cuenta; sin ella sale la ficha con la explicación y lo oficial
    story: Option<Story>,
}

fn check(new: &New) -> Result<(), String> {
    if !is_id(&new.id) || !new.id.starts_with("CVE-") {
        return Err("`id` va como CVE-2021-44228".into());
    }
    if new.name.is_empty() || new.about.es.is_empty() || new.about.en.is_empty() {
        return Err("faltan `name`, `about.es` o `about.en`".into());
    }
    if new.pattern.len() < 6 || new.pattern.len() > 2000 {
        return Err("`pattern` va de 6 a 2.000 letras".into());
    }
    if !new.flags.chars().all(|c| "im".contains(c)) {
        return Err("`flags` solo puede llevar i y m".into());
    }
    if new.examples.is_empty() {
        return Err("falta al menos un ejemplo en `examples`".into());
    }
    new.story.as_ref().map_or(Ok(()), Story::check)?;
    // largas y repetidas: una expresión mal escrita se demora para siempre con esto, y trabaría el panel
    let long =
        ["a", "/", " ", "../", "%2e", "A1=", "{\"a\":", "x;"].map(|s| s.repeat(40_000 / s.len()));
    let try_ = |text: &str| matches(&new.pattern, &new.flags, text);
    for text in &new.examples {
        if !try_(text)? {
            return Err(format!("no reconoce su ejemplo: {}", clip(text, 80)));
        }
    }
    for text in NORMAL {
        if try_(text)? {
            return Err(format!("casa con una solicitud normal: {}", clip(text, 80)));
        }
    }
    for text in &long {
        try_(text)?;
    }
    Ok(())
}

/// Con el mismo motor de JavaScript que las reglas propias: así la leerá el navegador. Medio segundo y se corta.
fn matches(pattern: &str, flags: &str, text: &str) -> Result<bool, String> {
    let runtime = rquickjs::Runtime::new().map_err(|e| e.to_string())?;
    let start = std::time::Instant::now();
    runtime.set_interrupt_handler(Some(Box::new(move || {
        start.elapsed() > Duration::from_millis(500)
    })));
    let context = rquickjs::Context::full(&runtime).map_err(|e| e.to_string())?;
    context.with(|ctx| {
        let test: rquickjs::Function = ctx
            .eval("(p, f, t) => new RegExp(p, f).test(t)")
            .map_err(|e| e.to_string())?;
        test.call((pattern, flags, text))
            .map_err(|_| "no es una expresión válida, o se demora demasiado".to_string())
    })
}

/// `garita-cloud flaw huella.json`: agrega o cambia una huella en la base. El panel la usa a los 5 minutos.
pub fn add(path: &str) -> Result<String, String> {
    let new = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let new: New = serde_json::from_slice(&new).map_err(|e| format!("{path}: {e}"))?;
    check(&new)?;
    let db = db::find()?.ok_or("no hay base de datos: falta db.url")?;
    let mine = Flaw {
        id: new.id.clone(),
        name: new.name,
        about: new.about,
        story: new.story,
        ..Default::default()
    };
    // si la fuente no la conoce, no es un CVE
    let full = fetch(&format!("{NVD}{}", new.id)).and_then(|v| from_nvd(mine, &v))?;
    let mut conn = connect(&db, SLOW)?;
    let mut work = || -> mysql::Result<()> {
        fill(&mut conn)?;
        insert(&mut conn, &full)?;
        conn.exec_drop(
            "UPDATE flaws SET name = ?, about_es = ?, about_en = ?, story = COALESCE(?, story) WHERE id = ?",
            (
                &full.name,
                &full.about.es,
                &full.about.en,
                full.story.as_ref().map(|s| json!(s).to_string()),
                &full.id,
            ),
        )?;
        save(&mut conn, &full)?;
        let sign = Sign {
            key: full.id.clone(),
            look: "request".into(),
            flaw: full.id.clone(),
            pattern: new.pattern.clone(),
            flags: new.flags.clone(),
            ..Default::default()
        };
        put_sign(&mut conn, &sign)
    };
    work().map_err(told)?;
    Ok(format!("{} quedó en la base", full.id))
}

/// `garita-cloud flaws catalog.json`: pone al día la semilla con las fuentes, para quien trabaja en Garita.
pub fn reseed(path: &str) -> Result<String, String> {
    let text = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let mut book: Book = serde_json::from_slice(&text).map_err(|e| format!("{path}: {e}"))?;
    let mut bad = 0;
    loop {
        let (due, mut kept): (Vec<_>, Vec<_>) = book.flaws.into_iter().partition(is_due);
        let before: HashMap<String, Flaw> = due.iter().map(|f| (f.id.clone(), f.clone())).collect();
        let mut more = vec![];
        for (id, got) in ask(due) {
            match got {
                Ok(f) => {
                    println!("{id}");
                    more.extend(named(&f));
                    kept.push(f);
                }
                Err(e) => {
                    eprintln!("{id}: {e}");
                    bad += 1;
                    // solo se queda la que ya se conocía
                    kept.extend(
                        before
                            .get(&id)
                            .filter(|f| !f.about.es.is_empty())
                            .map(|f| Flaw {
                                checked: now(),
                                ..f.clone()
                            }),
                    );
                }
            }
        }
        let have: BTreeSet<String> = kept.iter().map(|f| f.id.clone()).collect();
        let more: BTreeSet<String> = more.into_iter().filter(|id| !have.contains(id)).collect();
        let done = more.is_empty() || bad > 20;
        kept.extend(more.into_iter().map(|id| Flaw {
            id,
            ..Default::default()
        }));
        book.flaws = kept;
        if done {
            break;
        }
    }
    book.flaws.sort_by(|a, b| a.id.cmp(&b.id));
    let text = serde_json::to_string_pretty(&book).map_err(|e| e.to_string())?;
    fs::write(path, text + "\n").map_err(|e| e.to_string())?;
    Ok(format!("{} fichas, {bad} sin respuesta", book.flaws.len()))
}

fn log(msg: &str) {
    eprintln!(
        "{}",
        json!({ "level": "error", "msg": format!("fichas: {msg}") })
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn la_semilla_esta_completa() {
        let book = seed();
        let ids: BTreeSet<&str> = book.flaws.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids.len(), book.flaws.len(), "una ficha repetida");
        let keys: BTreeSet<&str> = book.signs.iter().map(|s| s.key.as_str()).collect();
        assert_eq!(keys.len(), book.signs.len(), "una huella repetida");
        for s in &book.signs {
            assert!(ids.contains(s.flaw.as_str()), "{} sin ficha", s.key);
            assert!(s.key.len() <= 64 && ["request", "path", "rule"].contains(&s.look.as_str()));
        }
        for f in &book.flaws {
            assert!(is_id(&f.id), "{}", f.id);
            assert!(!f.description.is_empty(), "{} sin texto oficial", f.id);
            assert!(
                !f.about.es.is_empty() && !f.about.en.is_empty(),
                "{} sin explicación",
                f.id
            );
            if let Err(e) = f
                .story
                .as_ref()
                .map_or(Err("sin escena".into()), Story::check)
            {
                panic!("{}: {e}", f.id);
            }
            for id in named(f) {
                assert!(ids.contains(id.as_str()) || f.id.starts_with("CVE"), "{id}");
            }
        }
    }

    /// Cada expresión compila, no casa con gente normal y no se queda pensando.
    #[test]
    fn las_huellas_no_confunden() {
        for s in seed().signs.iter().filter(|s| s.look == "request") {
            for text in NORMAL {
                assert_eq!(matches(&s.pattern, &s.flags, text), Ok(false), "{}", s.key);
            }
        }
    }

    #[test]
    fn una_huella_mala_no_entra() {
        let new = |pattern: &str, example: &str| New {
            id: "CVE-2026-0001".into(),
            name: "X".into(),
            about: Text {
                es: "a".into(),
                en: "a".into(),
            },
            pattern: pattern.into(),
            flags: String::new(),
            examples: vec![example.into()],
            story: None,
        };
        assert_eq!(
            check(&new(r"\/mala-ruta\/x\.cgi", "GET /mala-ruta/x.cgi")),
            Ok(())
        );
        assert!(
            check(&new(r"\/mala-ruta\/x\.cgi", "GET /otra"))
                .unwrap_err()
                .contains("ejemplo")
        );
        assert!(
            check(&new(r"^GET \/", "GET /mala"))
                .unwrap_err()
                .contains("normal")
        );
        assert!(
            check(&new(r"(a+)+\$fin", "aa$fin"))
                .unwrap_err()
                .contains("demora")
        );
        assert!(
            check(&new(r"(sin cerrar", "x"))
                .unwrap_err()
                .contains("válida")
        );
    }

    #[test]
    fn lee_nvd() {
        let v = json!({ "vulnerabilities": [{ "cve": {
            "id": "CVE-2026-0001", "published": "2026-01-02T00:00:00", "lastModified": "x",
            "descriptions": [{ "lang": "es", "value": "no" }, { "lang": "en", "value": "Bad thing" }],
            "metrics": { "cvssMetricV31": [{ "type": "Secondary", "cvssData": { "baseScore": 5.0, "vectorString": "B" } }, { "type": "Primary", "cvssData": { "baseScore": 9.8, "vectorString": "A" } }] },
            "cisaExploitAdd": "2026-01-03", "cisaRequiredAction": "Patch",
            "weaknesses": [{ "description": [{ "value": "CWE-22" }, { "value": "NVD-CWE-noinfo" }] }],
            "configurations": [{ "nodes": [{ "cpeMatch": [
                { "vulnerable": true, "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", "versionStartIncluding": "2.4.0", "versionEndExcluding": "2.4.50" },
                { "vulnerable": true, "criteria": "cpe:2.3:a:apache:http_server:2.0\\:x:rc1:*:*:*:*:*:*" },
                { "vulnerable": false, "criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*" }] }] }],
            "references": [{ "url": "javascript:alert(1)", "tags": [] }, { "url": "https://x.co/a", "tags": ["Patch"] }, { "url": "https://x.co/a", "tags": [] }]
        } }] });
        let mine = Flaw {
            id: "CVE-2026-0001".into(),
            name: "Mala".into(),
            ..Default::default()
        };
        let f = from_nvd(mine.clone(), &v).unwrap();
        assert_eq!(
            (
                f.name.as_str(),
                f.description.as_str(),
                f.score,
                f.vector.as_str(),
                f.used
            ),
            ("Mala", "Bad thing", Some(9.8), "A", true)
        );
        assert_eq!(f.details["weaknesses"], json!(["CWE-22"]));
        assert_eq!(
            f.details["products"],
            json!([{ "name": "apache http server", "versions": ["≥ 2.4.0 < 2.4.50", "2.0:x rc1"] }])
        );
        assert_eq!(
            f.details["references"],
            json!([{ "url": "https://x.co/a", "tags": ["Patch"] }])
        );
        let other = Flaw {
            id: "CVE-2026-0002".into(),
            ..mine
        };
        assert!(from_nvd(other, &v).is_err());
    }

    #[test]
    fn lee_attack() {
        let said = plain(
            "Uses [Web Shell](https://attack.mitre.org/x) and <code>id</code>.(Citation: A B)",
        );
        assert_eq!(said, "Uses Web Shell and `id`.");
        for (id, good) in [
            ("T1505.003", true),
            ("CWE-79", true),
            ("CVE-2021-44228", true),
            ("T15", false),
            ("CVE-2021-44228'", false),
            ("../x", false),
        ] {
            assert_eq!(is_id(id), good, "{id}");
        }
    }

    #[test]
    fn una_debilidad_nombra_sus_fallas() {
        let c = Catalog::open(None);
        let weak = c.one("CWE-22").unwrap();
        assert!(
            weak["known"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["id"] == "CVE-2021-41773")
        );
        assert!(c.one("CVE-1").is_none());
        assert_eq!(c.list()["version"].as_str().unwrap().len(), 12);
    }
}
