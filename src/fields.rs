//! Los campos que recibe cada ruta: se aprenden del tráfico, y se avisa cuando llega uno que nunca había venido, o uno
//! de otro tipo. Nunca detiene nada. Se guardan los nombres y los tipos, no lo que traen.

use crate::{
    body::{Format, Reader},
    stats::{clip, is_id},
    store::DAY,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

/// Una ruta se conoce cuando lleva estos días y estas peticiones seguidas sin nada nuevo.
const LEARN: u64 = 3 * DAY;
const QUIET: u32 = 100;
/// Un cuerpo más grande casi siempre es un archivo o una importación.
const MOST: usize = 256 * 1024;
/// Con más campos que estos, los nombres los pone quien la usa: no hay de qué avisar.
const FIELDS: usize = 150;
const ROUTES: usize = 500;
const DEEP: usize = 5;
/// Lo que la app rechazó no se aprende: se recuerda para no repetirlo.
const TOLD: usize = 2000;

const TEXT: u8 = 1;
const NAMES: [&str; 5] = ["string", "number", "boolean", "object", "array"];

/// Nombre → sus tipos. Sin tipo es `null`.
type Shape = BTreeMap<String, u8>;

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Route {
    since: u64,
    last: u64,
    /// Seguidas sin nada nuevo
    quiet: u32,
    known: bool,
    /// Tiene demasiados: no se mira más
    loose: bool,
    fields: Shape,
}

#[derive(Default)]
struct State {
    /// proyecto → ruta → sus campos
    apps: HashMap<String, HashMap<String, Route>>,
    told: HashSet<(String, String, String)>,
    dirty: bool,
}

pub struct Fields {
    path: PathBuf,
    state: Mutex<State>,
}

impl Fields {
    pub fn open(dir: &Path) -> Self {
        let path = dir.join("fields.json");
        let apps = fs::read(&path).ok();
        let apps = apps.and_then(|b| serde_json::from_slice(&b).ok());
        Self {
            path,
            state: Mutex::new(State {
                apps: apps.unwrap_or_default(),
                ..State::default()
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Lo que falta guardar.
    pub fn unsaved(&self) -> Option<(PathBuf, Vec<u8>)> {
        let mut state = self.state();
        if !std::mem::take(&mut state.dirty) {
            return None;
        }
        Some((self.path.clone(), serde_json::to_vec(&state.apps).ok()?))
    }

    /// Cuántas rutas conoce ya.
    pub fn known(&self, app: &str) -> usize {
        let state = self.state();
        let routes = state.apps.get(app).into_iter().flat_map(|r| r.values());
        routes.filter(|r| r.known && !r.loose).count()
    }

    /// Aprende de una petición, y devuelve lo que nunca había llegado: `isAdmin`, o `monto: number → string`.
    /// `took` = la app la aceptó; si no, no se aprende de ella.
    pub fn see(&self, app: &str, route: &str, shape: Shape, took: bool, now: u64) -> Vec<String> {
        let mut state = self.state();
        let State { apps, told, dirty } = &mut *state;
        let routes = match apps.get_mut(app) {
            Some(routes) => routes,
            None if !took => return vec![],
            None => apps.entry(app.into()).or_default(),
        };
        if !routes.contains_key(route) {
            if !took {
                return vec![];
            }
            if routes.len() >= ROUTES {
                routes.retain(|_, r| now.saturating_sub(r.last) < 30 * DAY);
                let new = routes.iter().filter(|(_, r)| !r.known);
                let old = new.min_by_key(|(_, r)| r.last).map(|(k, _)| k.clone());
                match old {
                    Some(old) if routes.len() >= ROUTES => drop(routes.remove(&old)),
                    None if routes.len() >= ROUTES => return vec![],
                    _ => {}
                }
            }
            let new = Route {
                since: now,
                ..Route::default()
            };
            routes.insert(route.into(), new);
        }
        let Some(r) = routes.get_mut(route) else {
            return vec![];
        };
        if r.loose {
            return vec![];
        }
        let fresh: Vec<(String, u8, Option<u8>)> = shape
            .into_iter()
            .filter_map(|(name, kind)| match r.fields.get(&name) {
                None => Some((name, kind, None)),
                Some(old) if kind & !old != 0 => Some((name, kind, Some(*old))),
                Some(_) => None,
            })
            .collect();
        let mut new = vec![];
        for (name, kind, old) in fresh {
            // de uno que siempre vino vacío no se sabía el tipo
            if r.known && old != Some(0) {
                let shown = match old {
                    None => name.clone(),
                    Some(old) => format!("{name}: {} → {}", kinds(old), kinds(kind & !old)),
                };
                let key = (app.to_string(), route.to_string(), shown.clone());
                if took {
                    told.remove(&key);
                    new.push(shown);
                } else if told.len() < TOLD && told.insert(key) {
                    new.push(shown);
                }
            }
            if took {
                *r.fields.entry(name).or_default() |= kind;
                r.quiet = 0;
                *dirty = true;
            }
        }
        if took {
            r.last = now;
            r.loose = r.fields.len() > FIELDS;
            if r.loose {
                r.fields.clear();
            } else if !r.known {
                r.quiet = r.quiet.saturating_add(1);
                r.known = r.quiet >= QUIET && now.saturating_sub(r.since) >= LEARN;
                *dirty = true;
            }
        }
        new
    }

    /// Lo que se avisó y la app no aceptó se puede volver a avisar.
    pub fn sweep(&self) {
        let mut state = self.state();
        if state.told.len() >= TOLD {
            state.told.clear();
        }
    }
}

fn kinds(bits: u8) -> String {
    let named = NAMES.iter().enumerate();
    let named = named.filter(|(i, _)| bits & (1 << i) != 0);
    named.map(|(_, n)| *n).collect::<Vec<_>>().join(" | ")
}

/// Los campos de un cuerpo completo, en JSON o de un formulario. `None` si no los tiene.
pub fn shape(reader: &Reader, body: &[u8]) -> Option<Shape> {
    if body.is_empty() || body.len() > MOST {
        return None;
    }
    let mut out = Shape::new();
    match reader.format {
        Format::Parts(_) => return None,
        Format::Form => {
            for pair in reader.raw(body).split('&').take(FIELDS * 2) {
                let name = pair.split('=').next().unwrap_or("").replace('+', " ");
                let name = percent_encoding::percent_decode_str(&name).decode_utf8_lossy();
                if name.is_empty() {
                    continue;
                }
                // `items[0][name]` → `items.*.name`
                let name = name.replace(']', "").replace('[', ".");
                let parts: Vec<_> = name.split('.').take(DEEP + 1).map(plain).collect();
                out.insert(parts.join("."), TEXT);
            }
        }
        Format::Text => {
            let text = reader.raw(body);
            if !text
                .trim_start_matches('\u{feff}')
                .trim_start()
                .starts_with(['{', '['])
            {
                return None;
            }
            let value = serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?;
            // en GraphQL cambian con cada consulta
            let graph =
                matches!(&value, Value::Object(m) if m.get("query").is_some_and(Value::is_string));
            walk(&value, "", 0, graph, &mut out);
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Una clave que es un dato (un id, un correo) no es el nombre de un campo.
fn plain(key: &str) -> String {
    let mut letters = key.chars();
    let first = letters.next();
    let named = first.is_some_and(|c| c.is_alphabetic() || c == '_' || c == '$')
        && letters.all(|c| c.is_alphanumeric() || "_-$:@".contains(c));
    if named && key.len() <= 60 && !is_id(key) {
        key.into()
    } else {
        "*".into()
    }
}

fn walk(value: &Value, at: &str, deep: usize, graph: bool, out: &mut Shape) {
    if deep > DEEP || out.len() > FIELDS * 2 {
        return;
    }
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                let name = plain(key);
                let name = if at.is_empty() {
                    name
                } else {
                    format!("{at}.{name}")
                };
                *out.entry(clip(&name, 200)).or_default() |= match value {
                    Value::Null => 0,
                    Value::String(_) => TEXT,
                    Value::Number(_) => 2,
                    Value::Bool(_) => 4,
                    Value::Object(_) => 8,
                    Value::Array(_) => 16,
                };
                if !(graph && ["variables", "extensions"].contains(&key.as_str())) {
                    walk(value, &name, deep + 1, false, out);
                }
            }
        }
        Value::Array(list) => {
            let at = format!("{at}[]");
            for value in list.iter().take(50) {
                walk(value, &at, deep + 1, false, out);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::HeaderMap;

    fn of(kind: &str, body: &str) -> Shape {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", kind.parse().unwrap());
        let reader = crate::body::reader(&headers).unwrap();
        shape(&reader, body.as_bytes()).unwrap_or_default()
    }

    fn json(body: &str) -> Shape {
        of("application/json", body)
    }

    #[test]
    fn lee_los_campos_sin_lo_que_traen() {
        let found = json(
            r#"{"a":1,"b":{"c":"it\u0027s \"x\""},"d":[{"e":true},{"f":null}],"m":{"ana@x.co":1,"123":2}}"#,
        );
        let names: Vec<_> = found.keys().map(String::as_str).collect();
        assert_eq!(names, ["a", "b", "b.c", "d", "d[].e", "d[].f", "m", "m.*"]);
        assert_eq!((found["a"], found["b.c"], found["d[].f"]), (2, 1, 0));
        let form = of(
            "application/x-www-form-urlencoded",
            "a=1&items%5B0%5D%5Bname%5D=x",
        );
        assert_eq!(form.keys().collect::<Vec<_>>(), ["a", "items.*.name"]);
        assert!(json("hola").is_empty() && json(r#"{"a":"#).is_empty());
        let graph = json(r#"{"query":"{a}","variables":{"x":1}}"#);
        assert_eq!(graph.len(), 2);
    }

    #[test]
    fn avisa_de_lo_nuevo_una_vez_y_cuando_ya_conoce_la_ruta() {
        let f = Fields::open(Path::new("/no/existe"));
        let see = |body: &str, took, now| f.see("a", "POST /pagos", json(body), took, now);
        let usual = r#"{"monto":5,"nota":null}"#;
        for i in 0..150 {
            assert!(see(usual, true, DAY + i).is_empty());
        }
        // muchas, pero en un rato: todavía no
        assert!(see(r#"{"monto":5,"moneda":"COP"}"#, true, DAY).is_empty() && f.known("a") == 0);
        for i in 0..101 {
            assert!(see(usual, true, 5 * DAY + i).is_empty());
        }
        assert_eq!(f.known("a"), 1);
        // lo que la app rechazó se avisa una vez y no se aprende
        let extra = r#"{"monto":5,"isAdmin":true}"#;
        assert_eq!(see(extra, false, 6 * DAY), ["isAdmin"]);
        assert!(see(extra, false, 6 * DAY).is_empty());
        assert_eq!(see(extra, true, 6 * DAY), ["isAdmin"]);
        assert!(see(extra, true, 6 * DAY).is_empty());
        assert_eq!(
            see(r#"{"monto":{"$gt":0}}"#, true, 6 * DAY),
            ["monto: number → object", "monto.$gt"]
        );
        // el que siempre vino vacío no es otro tipo
        assert!(see(r#"{"nota":"hola"}"#, true, 6 * DAY).is_empty());
        assert!(
            f.see("a", "POST /otra", json(extra), true, 6 * DAY)
                .is_empty()
        );
    }

    #[test]
    fn deja_quieta_la_que_tiene_nombres_de_cada_quien() {
        let f = Fields::open(Path::new("/no/existe"));
        for i in 0..200u64 {
            let name: String = format!("{i:03}")
                .bytes()
                .map(|b| (b + 49) as char)
                .collect();
            assert!(
                f.see(
                    "a",
                    "POST /x",
                    json(&format!(r#"{{"{name}":1}}"#)),
                    true,
                    i * DAY
                )
                .is_empty()
            );
        }
        assert!(f.state().apps["a"]["POST /x"].loose);
        // y no crece sin fin
        for i in 0..ROUTES + 50 {
            f.see(
                "a",
                &format!("POST /r{i}"),
                json(r#"{"a":1}"#),
                true,
                200 * DAY + i as u64,
            );
        }
        assert!(f.state().apps["a"].len() <= ROUTES);
    }
}
