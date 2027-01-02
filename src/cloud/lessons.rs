//! De los honeypots a las reglas. Un agente con el honeypot prendido cuenta lo que ninguna regla conocía, y la regla que
//! alguien sacó de ahí (`wire::Lesson`). Aquí se junta lo que es lo mismo; quien revisa (`reviewers` en `garita.toml`)
//! escribe con eso una regla y la publica, y a los administradores de cada proyecto les sale como sugerencia. Nada llega a
//! un agente sin que uno de ellos la acepte.

use super::{
    db::{Home, Kind::*, Table},
    server::BAD,
};
use crate::{
    config::Mode,
    honeypot::signature,
    store::{DAY, now},
    wire::{Lesson, sha256},
};
use hyper::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeSet, HashMap},
    path::Path,
    sync::{
        Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};

const KEEP: u64 = 30 * DAY;
const MAX: usize = 5000;
/// Las que se le muestran a quien revisa.
const SHOWN: usize = 200;
const SUGGESTED: usize = 200;
const CODES: usize = 5;

type Said<T> = Result<T, (StatusCode, &'static str)>;

/// Lo mismo, visto por uno o por varios.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Heard {
    lesson: Lesson,
    count: u64,
    first: u64,
    last: u64,
    /// Una marca de cada cuenta que lo contó: cuántas dicen lo mismo, no cuáles
    by: BTreeSet<String>,
    /// Las reglas que ya le hicieron
    codes: Vec<String>,
    /// Quien revisa dijo que no
    dropped: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Suggestion {
    pub id: String,
    pub name: String,
    /// Qué detiene, en español y en inglés
    pub about: String,
    pub about_en: String,
    pub code: String,
    pub at: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct Choice {
    /// Quién fue queda en la auditoría de su servidor, no aquí
    accepted: bool,
    at: u64,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Data {
    heard: HashMap<String, Heard>,
    suggestions: Vec<Suggestion>,
    /// `servidor/proyecto/sugerencia` → qué se decidió
    choices: HashMap<String, Choice>,
}

const TABLES: &[Table] = &[
    Table {
        name: "lessons",
        from: "heard",
        keys: 1,
        order: "`first`",
        columns: &[
            ("id", "", Short(190)),
            ("lesson", "lesson", Json),
            ("count", "count", Number),
            ("first", "first", Number),
            ("last", "last", Number),
            ("accounts", "by", Json),
            ("codes", "codes", Json),
            ("dropped", "dropped", Bool),
        ],
    },
    Table {
        name: "suggestions",
        from: "suggestions",
        keys: 1,
        order: "`at`, `id`",
        columns: &[
            ("id", "id", Short(64)),
            ("name", "name", Short(255)),
            ("about_es", "about", Text),
            ("about_en", "about_en", Text),
            ("code", "code", Text),
            ("at", "at", Number),
        ],
    },
    Table {
        name: "choices",
        from: "choices",
        keys: 1,
        order: "`at`",
        columns: &[
            ("place", "", Short(400)),
            ("accepted", "accepted", Bool),
            ("at", "at", Number),
        ],
    },
];

pub struct Lessons {
    home: Home,
    data: Mutex<Data>,
    changed: AtomicBool,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Input {
    pub agent: String,
    pub app: String,
    pub id: String,
    pub name: String,
    pub about: String,
    pub about_en: String,
    pub code: String,
    pub mode: Option<Mode>,
}

impl Lessons {
    pub fn open(data: &Path, db: Option<&mysql::Opts>) -> Result<Self, String> {
        let (home, data) = Home::open(data, "lessons.json", db, TABLES)?;
        Ok(Self {
            home,
            data: Mutex::new(data),
            changed: AtomicBool::new(false),
        })
    }

    fn data(&self) -> MutexGuard<'_, Data> {
        self.data.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Un agente de la cuenta `user` vio esto. Los topes son de aquí: lo que manda un agente puede ser cualquier cosa.
    pub fn hear(&self, user: &str, mut l: Lesson) {
        let cut = |text: &mut String, most: usize| {
            *text = text
                .chars()
                .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
                .take(most)
                .collect();
        };
        cut(&mut l.method, 10);
        cut(&mut l.path, 300);
        cut(&mut l.query, 1000);
        cut(&mut l.body, 2000);
        cut(&mut l.agent, 200);
        cut(&mut l.code, 20_000);
        if l.method.is_empty() || !l.path.starts_with('/') {
            return;
        }
        let code = std::mem::take(&mut l.code);
        let uri = format!("{}?{}", l.path, l.query);
        let id = signature(&l.method, &uri, &l.body);
        let mut data = self.data();
        if data.heard.len() >= MAX && !data.heard.contains_key(&id) {
            return;
        }
        let at = now();
        let h = data.heard.entry(id).or_insert_with(|| Heard {
            lesson: l,
            first: at,
            ..Heard::default()
        });
        h.count += 1;
        h.last = at;
        if h.by.len() < 1000 {
            h.by.insert(sha256(user)[..16].into());
        }
        if !code.trim().is_empty() && h.codes.len() < CODES && !h.codes.contains(&code) {
            h.codes.push(code);
        }
        self.changed.store(true, Ordering::Relaxed);
    }

    /// Cada minuto.
    pub fn tick(&self) {
        if !self.changed.swap(false, Ordering::Relaxed) {
            return;
        }
        if let Err(e) = self.save() {
            self.changed.store(true, Ordering::Relaxed);
            let line = json!({ "level": "error", "msg": format!("lecciones: {e}") });
            eprintln!("{line}");
        }
    }

    fn save(&self) -> Result<(), String> {
        let mut data = self.data();
        data.heard
            .retain(|_, h| now().saturating_sub(h.last) < KEEP);
        self.home.save(&*data)
    }

    /// Lo que decide una persona se guarda ya.
    fn keep(&self) -> Said<()> {
        self.save().map_err(|e| {
            let line = json!({ "level": "error", "msg": format!("lecciones: {e}") });
            eprintln!("{line}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Algo falló. Intenta otra vez",
            )
        })
    }

    /// Lo que ve quien revisa: lo que han contado más cuentas, primero.
    pub fn review(&self) -> Value {
        let data = self.data();
        let mut heard: Vec<_> = data.heard.iter().filter(|(_, h)| !h.dropped).collect();
        heard.sort_by_key(|(_, h)| std::cmp::Reverse((h.by.len(), h.last)));
        let heard: Vec<_> = heard
            .into_iter()
            .take(SHOWN)
            .map(|(id, h)| json!({ "id": id, "lesson": h.lesson, "count": h.count, "accounts": h.by.len(), "first": h.first, "last": h.last, "codes": h.codes }))
            .collect();
        let suggestions: Vec<_> = data
            .suggestions
            .iter()
            .rev()
            .map(|s| {
                let mine = data.choices.iter();
                let mine = mine.filter(|(key, _)| key.ends_with(&format!("/{}", s.id)));
                let (yes, no) = mine.fold((0, 0), |(yes, no), (_, c)| match c.accepted {
                    true => (yes + 1, no),
                    false => (yes, no + 1),
                });
                let mut shown = json!(s);
                shown["accepted"] = json!(yes);
                shown["dismissed"] = json!(no);
                shown
            })
            .collect();
        json!({ "lessons": heard, "suggestions": suggestions })
    }

    /// Queda como sugerencia para todos. El código ya se revisó. `input.id` = de qué salió, si salió de algo.
    pub fn publish(&self, input: Input) -> Said<String> {
        let clean = |text: &str, most| crate::stats::clip(text.trim(), most);
        let made = Suggestion {
            id: crate::random::<6>(),
            name: clean(&input.name, 80),
            about: clean(&input.about, 300),
            about_en: clean(&input.about_en, 300),
            code: input.code,
            at: now(),
        };
        if made.name.is_empty() || made.about.is_empty() || made.about_en.is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                "Faltan el nombre y qué detiene, en los dos idiomas",
            ));
        }
        let id = made.id.clone();
        {
            let mut data = self.data();
            if data.suggestions.len() >= SUGGESTED {
                return Err((StatusCode::BAD_REQUEST, "Ya hay demasiadas sugerencias"));
            }
            if data.suggestions.iter().any(|s| s.name == made.name) {
                return Err((StatusCode::BAD_REQUEST, "Ya hay una con ese nombre"));
            }
            data.suggestions.push(made);
            if let Some(h) = data.heard.get_mut(&input.id) {
                h.dropped = true;
            }
        }
        self.keep()?;
        Ok(id)
    }

    pub fn drop_lesson(&self, id: &str) -> Said<()> {
        self.data().heard.get_mut(id).ok_or(BAD)?.dropped = true;
        self.keep()
    }

    /// Deja de sugerirse. A quien ya la aceptó le queda: es suya.
    pub fn withdraw(&self, id: &str) -> Said<()> {
        {
            let mut data = self.data();
            data.suggestions.retain(|s| s.id != id);
            let end = format!("/{id}");
            data.choices.retain(|key, _| !key.ends_with(&end));
        }
        self.keep()
    }

    /// Las que faltan por decidir en un proyecto.
    pub fn waiting(&self, agent: &str, app: &str) -> Vec<Suggestion> {
        let data = self.data();
        let open = |s: &&Suggestion| !data.choices.contains_key(&key(agent, app, &s.id));
        data.suggestions
            .iter()
            .rev()
            .filter(open)
            .cloned()
            .collect()
    }

    pub fn get(&self, id: &str) -> Option<Suggestion> {
        self.data().suggestions.iter().find(|s| s.id == id).cloned()
    }

    pub fn choose(&self, input: &Input, accepted: bool) -> Said<()> {
        let choice = Choice {
            accepted,
            at: now(),
        };
        let key = key(&input.agent, &input.app, &input.id);
        self.data().choices.insert(key, choice);
        self.keep()
    }
}

fn key(agent: &str, app: &str, id: &str) -> String {
    format!("{agent}/{app}/{id}")
}

#[cfg(test)]
pub(super) fn sample() -> (&'static [Table], Value) {
    let data = json!({
        "heard": { "x": { "count": 1 } },
        "suggestions": [{ "id": "s", "name": "N", "about": "a", "about_en": "a", "code": "c", "at": 1 }],
        "choices": { "a/b/s": { "accepted": true, "at": 1 } },
    });
    let data: Data = serde_json::from_value(data).unwrap();
    (TABLES, json!(data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn lesson(path: &str, code: &str) -> Lesson {
        Lesson {
            method: "POST".into(),
            path: path.into(),
            code: code.into(),
            ..Lesson::default()
        }
    }

    #[test]
    fn de_lo_que_cuentan_a_la_sugerencia() {
        let dir = std::env::temp_dir().join(format!("lessons-{}", crate::random::<4>()));
        fs::create_dir_all(&dir).unwrap();
        let l = Lessons::open(&dir, None).unwrap();
        l.hear("ana", lesson("/nuevo.php", ""));
        l.hear("ana", lesson("/nuevo.php", "return block('x')"));
        l.hear("beto", lesson("/nuevo.php", ""));
        l.hear("beto", lesson("/otro.php", ""));
        l.hear("beto", lesson("sin barra", ""));
        let seen = l.review();
        let first = &seen["lessons"][0];
        assert_eq!(seen["lessons"].as_array().unwrap().len(), 2);
        assert_eq!(
            (&first["accounts"], &first["count"]),
            (&json!(2), &json!(3))
        );
        assert_eq!(first["codes"], json!(["return block('x')"]));
        // quién lo contó no se guarda
        assert!(!seen.to_string().contains("ana"));

        let input = |name: &str| Input {
            id: first["id"].as_str().unwrap().into(),
            name: name.into(),
            about: "Detiene X".into(),
            about_en: "Stops X".into(),
            code: "return block('x')".into(),
            ..Input::default()
        };
        assert!(l.publish(input("")).is_err());
        let id = l.publish(input("X")).unwrap();
        assert!(l.publish(input("X")).is_err());
        // la que ya se publicó sale de la lista
        assert_eq!(l.review()["lessons"].as_array().unwrap().len(), 1);

        let of = |app: &str| Input {
            agent: "s1".into(),
            app: app.into(),
            id: id.clone(),
            ..Input::default()
        };
        l.choose(&of("a"), true).unwrap();
        // cada proyecto decide lo suyo, y se acuerda al reiniciar
        let l = Lessons::open(&dir, None).unwrap();
        assert!(l.waiting("s1", "a").is_empty() && l.waiting("s1", "b").len() == 1);
        assert_eq!(l.review()["suggestions"][0]["accepted"], 1);
        l.withdraw(&id).unwrap();
        assert!(l.waiting("s1", "b").is_empty());
        fs::remove_dir_all(dir).unwrap();
    }
}
