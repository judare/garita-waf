//! Lo que una regla propia o el código del proyecto recuerda de una petición para las siguientes: por IP, por usuario, por
//! cliente o por una llave propia. Todo vence. En memoria, con copia en `memory.json` cada minuto y al apagar.

use crate::store::{DAY, now, replace};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
};

/// Lo que más puede durar algo guardado.
pub const LONGEST: u64 = 30 * DAY;
/// Variables por proyecto: quien rota IP crea una por cada una. Al llenarse sale lo que vence antes.
const MAX: usize = 200_000;
/// Las de un solo dueño.
const MAX_EACH: usize = 50;
const MAX_NAME: usize = 100;
const MAX_OWNER: usize = 200;
/// Lo que ocupa un valor, en JSON.
const MAX_VALUE: usize = 2048;

/// De quién es: `ip 1.2.3.4`, `user 12`, `client c1` o `key celular 300`.
type Owner = String;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Item {
    value: Value,
    until: u64,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Shelf {
    owners: HashMap<Owner, HashMap<String, Item>>,
    #[serde(skip)]
    count: usize,
    /// La última vez que se llenó
    full: Option<u64>,
}

impl Shelf {
    fn sweep(&mut self, at: u64) {
        self.owners.retain(|_, items| {
            items.retain(|_, i| i.until > at);
            !items.is_empty()
        });
        self.count = self.owners.values().map(HashMap::len).sum();
    }

    /// Hace sitio: lo vencido y, si no alcanza, la décima parte que vence antes.
    fn make_room(&mut self, at: u64) {
        self.sweep(at);
        if self.count < MAX {
            return;
        }
        self.full = Some(at);
        let mut ends: Vec<u64> = (self.owners.values())
            .flat_map(|items| items.values().map(|i| i.until))
            .collect();
        let (_, last, _) = ends.select_nth_unstable(MAX / 10);
        let last = *last;
        self.sweep(last);
    }
}

#[derive(Default)]
struct Inner {
    apps: HashMap<String, Shelf>,
    dirty: bool,
}

#[derive(Default)]
pub struct Memory {
    path: PathBuf,
    inner: Mutex<Inner>,
}

impl Memory {
    pub fn open(dir: &Path) -> Self {
        let path = dir.join("memory.json");
        let read = fs::read(&path).ok();
        let mut apps: HashMap<String, Shelf> = read
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        apps.values_mut().for_each(|s| s.sweep(now()));
        Self {
            path,
            inner: Mutex::new(Inner { apps, dirty: false }),
        }
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn get(&self, app: &str, owner: &str, name: &str) -> Option<Value> {
        let inner = self.inner();
        let item = inner.apps.get(app)?.owners.get(owner)?.get(name)?;
        (item.until > now()).then(|| item.value.clone())
    }

    /// Cambia una variable de una sola vez, sin que otra petición se meta en la mitad. `change` recibe la de antes, si sigue
    /// viva.
    fn change<T>(
        &self,
        app: &str,
        owner: &str,
        name: &str,
        seconds: f64,
        change: impl FnOnce(Option<Item>, u64) -> Result<(Item, T), String>,
    ) -> Result<T, String> {
        if name.is_empty() || name.len() > MAX_NAME || owner.len() > MAX_OWNER {
            return Err("memory: el nombre o la llave es demasiado larga, o está vacía".into());
        }
        let long = (seconds * 1000.0) as u64;
        if !(seconds > 0.0 && (1..=LONGEST).contains(&long)) {
            return Err("memory: di cuántos segundos dura, hasta 30 días".into());
        }
        let at = now();
        let mut inner = self.inner();
        inner.dirty = true;
        let shelf = inner.apps.entry(app.into()).or_default();
        let old = shelf.owners.get(owner).and_then(|items| items.get(name));
        let fresh = old.is_none();
        let old = old.filter(|i| i.until > at).cloned();
        let (item, out) = change(old, at + long)?;
        if item.value.to_string().len() > MAX_VALUE {
            return Err("memory: el valor es demasiado grande".into());
        }
        if fresh && shelf.count >= MAX {
            shelf.make_room(at);
        }
        let items = shelf.owners.entry(owner.into()).or_default();
        if fresh && items.len() >= MAX_EACH {
            items.retain(|_, i| i.until > at);
            if items.len() >= MAX_EACH {
                return Err("memory: demasiadas variables para el mismo dueño".into());
            }
        }
        items.insert(name.into(), item);
        shelf.count += usize::from(fresh);
        Ok(out)
    }

    pub fn set(
        &self,
        app: &str,
        owner: &str,
        name: &str,
        value: Value,
        seconds: f64,
    ) -> Result<(), String> {
        self.change(app, owner, name, seconds, |_, until| {
            Ok((Item { value, until }, ()))
        })
    }

    /// Suma y dice cuánto va y en cuántos segundos vence. El tiempo corre desde la primera vez: sumar no lo alarga.
    pub fn add(
        &self,
        app: &str,
        owner: &str,
        name: &str,
        n: f64,
        seconds: f64,
    ) -> Result<(f64, f64), String> {
        self.change(app, owner, name, seconds, |old, until| {
            let (before, until) = match old {
                None => (0.0, until),
                Some(old) => {
                    let before = old.value.as_f64();
                    (before.ok_or("memory: eso no es un número")?, old.until)
                }
            };
            let total = before + n;
            let left = (until.saturating_sub(now()) as f64 / 1000.0).ceil();
            let value = if total.fract() == 0.0 && total.abs() < 9e15 {
                json!(total as i64)
            } else {
                json!(total)
            };
            Ok((Item { value, until }, (total, left)))
        })
    }

    /// Borra una variable, o todas las de un dueño. Dice cuántas había.
    pub fn remove(&self, app: &str, owner: &str, name: Option<&str>) -> usize {
        let mut inner = self.inner();
        let Some(shelf) = inner.apps.get_mut(app) else {
            return 0;
        };
        let gone = match name {
            None => shelf.owners.remove(owner).map_or(0, |items| items.len()),
            Some(name) => match shelf.owners.get_mut(owner) {
                Some(items) => {
                    let gone = usize::from(items.remove(name).is_some());
                    if items.is_empty() {
                        shelf.owners.remove(owner);
                    }
                    gone
                }
                None => 0,
            },
        };
        shelf.count = shelf.count.saturating_sub(gone);
        inner.dirty |= gone > 0;
        gone
    }

    /// Los dueños que contengan `q`, los más nuevos primero, y cuántos son en total.
    /// `private` = sin decir qué IP lo visitan.
    pub fn find(&self, app: &str, q: &str, max: usize, private: bool) -> Value {
        let (inner, at, q) = (self.inner(), now(), q.trim().to_lowercase());
        let Some(shelf) = inner.apps.get(app) else {
            return json!({ "owners": [], "total": 0, "full": null });
        };
        let mut found: Vec<_> = (shelf.owners.iter())
            .filter(|(owner, _)| owner.to_lowercase().contains(&q))
            .filter(|(owner, _)| !private || !owner.starts_with("ip "))
            .filter_map(|(owner, items)| {
                let last = items.values().map(|i| i.until).max()?;
                (last > at).then_some((last, owner, items))
            })
            .collect();
        let total = found.len();
        found.sort_by_key(|(last, owner, _)| (std::cmp::Reverse(*last), *owner));
        let owners: Vec<_> = found
            .into_iter()
            .take(max)
            .map(|(_, owner, items)| {
                let mut list: Vec<_> = items.iter().filter(|(_, i)| i.until > at).collect();
                list.sort_by_key(|(name, _)| *name);
                let list: Vec<_> = list
                    .into_iter()
                    .map(|(name, i)| json!({ "name": name, "value": i.value, "until": i.until }))
                    .collect();
                json!({ "owner": owner, "items": list })
            })
            .collect();
        json!({ "owners": owners, "total": total, "full": shelf.full })
    }

    /// Lo de un dueño, para la auditoría.
    pub fn of(&self, app: &str, owner: &str) -> Value {
        let (inner, at) = (self.inner(), now());
        let items = inner.apps.get(app).and_then(|s| s.owners.get(owner));
        let mut items: Vec<_> = (items.into_iter().flatten())
            .filter(|(_, i)| i.until > at)
            .map(|(name, i)| format!("{name}: {}", i.value))
            .collect();
        items.sort();
        json!(items)
    }

    pub fn sweep(&self) {
        let at = now();
        self.inner().apps.values_mut().for_each(|s| s.sweep(at));
    }

    /// Lo que falta guardar. De un proyecto privado no se guarda nada: dice qué IP lo visitó.
    pub fn unsaved(&self, private: impl Fn(&str) -> bool) -> Option<(PathBuf, Vec<u8>)> {
        let mut inner = self.inner();
        if !std::mem::take(&mut inner.dirty) {
            return None;
        }
        let kept: HashMap<_, _> = inner.apps.iter().filter(|(app, _)| !private(app)).collect();
        let bytes = serde_json::to_vec(&kept).ok()?;
        Some((self.path.clone(), bytes))
    }

    pub fn save(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        replace(path, bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn cada_dueno_lo_suyo_y_todo_vence() {
        let m = Memory::default();
        m.set("a", "ip 1.1.1.1", "x", json!({ "n": 1 }), 60.0)
            .unwrap();
        for (app, owner) in [
            ("b", "ip 1.1.1.1"),
            ("a", "ip 1.1.1.2"),
            ("a", "user 1.1.1.1"),
        ] {
            assert_eq!(m.get(app, owner, "x"), None);
        }
        assert_eq!(m.get("a", "ip 1.1.1.1", "x"), Some(json!({ "n": 1 })));
        assert!(m.add("a", "ip 1.1.1.1", "x", 1.0, 60.0).is_err());
        m.set("a", "user 1", "corto", json!(true), 0.02).unwrap();
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(m.get("a", "user 1", "corto"), None);
        for bad in [0.0, -1.0, f64::NAN, f64::INFINITY, 31.0 * 86_400.0] {
            assert!(m.set("a", "user 1", "x", json!(1), bad).is_err(), "{bad}");
        }
        assert!(
            m.set("a", "user 1", "x", json!("x".repeat(3000)), 9.0)
                .is_err()
        );
        assert_eq!(m.remove("a", "ip 1.1.1.1", Some("x")), 1);
        assert_eq!(m.get("a", "ip 1.1.1.1", "x"), None);
    }

    #[test]
    fn suma_de_una_sola_vez() {
        let m = Memory::default();
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..500 {
                        m.add("a", "key k", "n", 1.0, 60.0).unwrap();
                    }
                });
            }
        });
        assert_eq!(m.get("a", "key k", "n"), Some(json!(4000)));
        // sumar no alarga lo que falta
        m.add("a", "key k", "corta", 1.0, 0.05).unwrap();
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(m.add("a", "key k", "corta", 1.0, 60.0).unwrap(), (2.0, 1.0));
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(m.add("a", "key k", "corta", 1.0, 60.0).unwrap().0, 1.0);
    }

    #[test]
    fn sobrevive_un_reinicio_y_no_crece_sin_fin() {
        let dir = std::env::temp_dir().join(format!("waf-memory-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let m = Memory::open(&dir);
        m.set("a", "user 1", "x", json!(5), 60.0).unwrap();
        m.set("p", "ip 1.1.1.1", "x", json!(5), 60.0).unwrap();
        let (path, bytes) = m.unsaved(|app| app == "p").unwrap();
        assert!(m.unsaved(|_| false).is_none());
        Memory::save(&path, &bytes).unwrap();
        let m = Memory::open(&dir);
        assert_eq!(m.get("a", "user 1", "x"), Some(json!(5)));
        assert_eq!(m.get("p", "ip 1.1.1.1", "x"), None);
        for i in 0..MAX {
            let long = 1000.0 + i as f64;
            m.add("a", &format!("ip {i}"), "n", 1.0, long).unwrap();
        }
        // salió lo que vencía antes, y se sabe que pasó
        assert_eq!(m.get("a", "ip 0", "n"), None);
        assert!(m.get("a", &format!("ip {}", MAX - 1), "n").is_some());
        assert!(m.find("a", "", 1, false)["full"].is_u64());
        let _ = fs::remove_dir_all(dir);
    }
}
