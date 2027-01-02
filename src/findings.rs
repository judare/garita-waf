//! Lo que le falta a la app, no al WAF: sesiones que no vencen, datos que no debería devolver, errores con detalles por
//! dentro… Sale de mirar lo que pasa; nunca detiene nada. De una respuesta se guarda qué campo sobra, nunca lo que decía.
//! Cada cosa se cierra sola cuando deja de verse, o la cierra alguien; si vuelve a pasar, se abre otra vez.

use crate::{
    body,
    rules::unbase64url,
    store::{DAY, MINUTE},
};
use hyper::{HeaderMap, header};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, hash_map::DefaultHasher},
    fs,
    hash::{Hash, Hasher},
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex, MutexGuard},
};

/// Qué se mira, y cuánto le quita a la nota.
pub const CHECKS: [(&str, u32); 9] = [
    ("secrets", 30),
    ("cards", 30),
    ("people", 30),
    ("token-forever", 30),
    ("token-long", 12),
    ("url-secret", 12),
    ("errors", 12),
    ("cookie", 12),
    ("version", 4),
];
/// Los que salen del cuerpo de una respuesta.
const INSIDE: [&str; 4] = ["secrets", "cards", "people", "errors"];
/// Lo que se lee de una respuesta.
pub const READ: usize = 64 * 1024;
/// Cada cuánto se lee una de la misma ruta, y cuántas por segundo entre todas.
const PAUSE: u64 = 5_000;
const PER_SECOND: u32 = 20;
/// Una sesión que dura más que esto es larga.
const LONG: u64 = 30 * DAY;
/// Deja de verse: tantos días y tantas miradas sin encontrarla.
const GONE: u64 = 3 * DAY;
const CLEAN: u32 = 30;
/// Alguien la cerró: lo que pase enseguida todavía puede ser lo de antes.
const GRACE: u64 = 10 * MINUTE;
/// Con menos solicitudes no se pone nota.
const FEW: u64 = 50;
const MOST: usize = 300;
const TOKENS: usize = 5_000;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mark {
    Solved,
    /// No es un problema: no se vuelve a abrir
    Fine,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Finding {
    since: u64,
    last: u64,
    n: u64,
    /// Nombres de campos, de parámetros o de cookies
    what: BTreeSet<String>,
    /// Miradas sin encontrarla desde la última vez
    clean: u32,
    mark: Option<(Mark, u64)>,
    /// La habían cerrado y volvió a pasar
    again: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Seen {
    looked: u64,
    /// qué se encontró → dónde
    found: BTreeMap<String, BTreeMap<String, Finding>>,
    /// Sesiones que no dicen cuándo vencen: cuándo se vio cada una por primera y última vez. Solo su huella
    tokens: HashMap<u64, (u64, u64)>,
}

#[derive(Default)]
struct State {
    apps: HashMap<String, Seen>,
    /// Cuándo se leyó una respuesta de cada ruta
    read: HashMap<u64, u64>,
    second: (u64, u32),
    /// Lo que ya se sabe de un JWT: no se abre en cada solicitud
    opened: HashMap<u64, Option<&'static str>>,
    dirty: bool,
}

pub struct Findings {
    path: PathBuf,
    state: Mutex<State>,
}

/// Una solicitud que llegó a la app, y lo que contestó.
pub struct Look<'a> {
    pub app: &'a str,
    pub route: &'a str,
    pub uri: &'a str,
    pub asked: &'a HeaderMap,
    pub answered: &'a HeaderMap,
    pub status: u16,
    /// Parecía un ataque, o su sesión no vale
    pub odd: bool,
}

fn hash(of: impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    of.hash(&mut hasher);
    hasher.finish()
}

fn text<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    let value = headers.get(name).and_then(|v| v.to_str().ok());
    value.unwrap_or("").trim()
}

/// Una cookie de sesión, por su nombre.
fn is_session(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| name.contains(w));
    has(&["sess", "sid", "token", "auth", "jwt"]) && !has(&["csrf", "xsrf"])
}

fn is_jwt(text: &str) -> bool {
    text.starts_with("eyJ") && text.split('.').count() == 3 && text.len() > 40
}

/// Con qué se identifica: sin las llaves de integración, que se hacen para durar.
fn session(headers: &HeaderMap) -> Option<&str> {
    let auth = text(headers, "authorization");
    let token = match auth.split_once(' ') {
        Some((kind, token)) if kind.eq_ignore_ascii_case("bearer") => token.trim(),
        Some(_) => "",
        None => auth,
    };
    if token.len() >= 16 {
        return Some(token);
    }
    let cookies = text(headers, "cookie").split(';');
    let mut cookies = cookies.filter_map(|c| c.trim().split_once('='));
    cookies
        .find(|(name, value)| is_session(name) && value.len() >= 16)
        .map(|(_, value)| value)
}

/// Lo malo de un JWT: no vence, o le falta mucho.
fn jwt(token: &str, now: u64) -> Option<&'static str> {
    let claims = token.split('.').nth(1)?.trim_end_matches('=');
    let claims: Value = serde_json::from_str(&unbase64url(claims)).ok()?;
    let claims = claims.as_object()?;
    let time = |name: &str| claims.get(name).and_then(Value::as_f64);
    let Some(ends) = time("exp") else {
        return Some("token-forever");
    };
    let starts = time("iat").unwrap_or(now as f64 / 1000.0);
    (ends - starts > LONG as f64 / 1000.0).then_some("token-long")
}

/// Los parámetros de la dirección que no deberían ir ahí: queda en historiales y registros.
fn told(uri: &str) -> Vec<String> {
    const NAMES: [&str; 11] = [
        "password",
        "passwd",
        "pwd",
        "clave",
        "contrasena",
        "access_token",
        "accesstoken",
        "api_key",
        "apikey",
        "client_secret",
        "jwt",
    ];
    let query = uri.split_once('?').map_or("", |(_, q)| q);
    let pairs = query.split('&').filter_map(|p| p.split_once('='));
    let bad = pairs.filter(|(name, value)| {
        value.len() >= 4 && (NAMES.contains(&&*name.to_ascii_lowercase()) || is_jwt(value))
    });
    bad.map(|(name, _)| clip(name)).collect()
}

fn clip(name: &str) -> String {
    name.chars().take(40).collect()
}

/// Un número de tarjeta: con su dígito de control, y no el mismo número repetido.
fn is_card(text: &str) -> bool {
    let digits: Vec<u32> = text.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(14..=19).contains(&digits.len()) || digits.iter().all(|d| *d == digits[0]) {
        return false;
    }
    let sum = digits.iter().rev().enumerate().map(|(i, d)| match i % 2 {
        0 => *d,
        _ => d * 2 / 10 + d * 2 % 10,
    });
    sum.sum::<u32>() % 10 == 0
}

static FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)"([\w-]{0,30}(?:passw(?:or)?d|pwd|contrase(?:n|ñ)a|clave|private_?key|cvv2?|cvc|pin)(?:_?(?:hash|salt|digest))?)"\s*:\s*"?([^",}\s]{3,200})"#).unwrap()
});
static KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bsk_live_\w{16,}|\bghp_\w{30,}|\bxox[bp]-[\w-]{20,}|\$2[aby]\$\d\d\$[./\w]{50,}|\$argon2(?:id|i|d)\$").unwrap()
});
static CARD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)"([\w-]{0,30}(?:card|tarjeta|\bpan\b)[\w-]{0,20})"\s*:\s*"?(\d[\d -]{12,22}\d)"#,
    )
    .unwrap()
});
static EMAIL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{2,24}){1,3}").unwrap());
static TRACE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"Traceback \(most recent call last\)|\bat .{1,200}\(?[\w./\\-]+\.(?:js|ts|mjs|cjs):\d+:\d+\)?|\bat [\w.$<>]+\([\w$]+\.(?:java|kt|scala):\d+\)|SQLSTATE\[|You have an error in your SQL syntax|\bORA-\d{5}\b|SequelizeDatabaseError|PrismaClient\w*Error|\bPDOException\b|Fatal error: .{1,300} on line \d+|\bgoroutine \d+ \[|System\.\w+(?:\.\w+)*Exception: ").unwrap()
});

/// Lo que se ve en el cuerpo de una respuesta: qué es, y en qué campos.
fn inside(text: &str, status: u16, json: bool, open: bool) -> Vec<(&'static str, Vec<String>)> {
    let mut found = vec![];
    if status >= 400 && TRACE.is_match(text) {
        found.push(("errors", vec![]));
    }
    if !(200..300).contains(&status) {
        return found;
    }
    let mut names = vec![];
    if json {
        for c in FIELD.captures_iter(text) {
            let (name, value) = (&c[1], &c[2]);
            let lower = name.to_ascii_lowercase();
            let short = ["pin", "cvv", "cvv2", "cvc"]
                .iter()
                .any(|w| lower.ends_with(w));
            let digits = value.bytes().filter(u8::is_ascii_digit).count();
            // tapada, o el texto de un formulario: `"password": "Contraseña"`
            let real = if short {
                (3..=8).contains(&value.len()) && digits == value.len()
            } else {
                value.len() >= 6 && digits > 0 && digits < value.len() && !value.contains("**")
            };
            // `mapping`, `shipping`… no son un pin
            let whole = !short || lower.len() <= 4 || lower.contains('_') || lower.contains('-');
            if real && whole {
                names.push(clip(name));
            }
        }
    }
    if KEY.is_match(text) || !names.is_empty() {
        found.push(("secrets", names));
    }
    if !json {
        return found;
    }
    let cards = CARD.captures_iter(text).filter(|c| is_card(&c[2]));
    let cards: Vec<_> = cards.map(|c| clip(&c[1])).collect();
    if !cards.is_empty() {
        found.push(("cards", cards));
    }
    if open {
        let emails: BTreeSet<_> = EMAIL
            .find_iter(text)
            .map(|m| m.as_str())
            .take(200)
            .collect();
        if emails.len() >= 5 {
            found.push(("people", vec![]));
        }
    }
    found
}

/// Pide sin identificarse de ninguna forma.
pub fn is_open(uri: &str, headers: &HeaderMap) -> bool {
    let hints = [
        "auth", "cookie", "token", "key", "sign", "session", "secret",
    ];
    let has = |name: &str| hints.iter().any(|h| name.contains(h));
    let query = uri.split_once('?').map_or("", |(_, q)| q);
    !headers.keys().any(|k| has(k.as_str())) && !has(&query.to_ascii_lowercase())
}

impl Seen {
    fn found(&mut self, id: &str, place: &str, what: Vec<String>, now: u64) {
        let many = self.found.values().map(BTreeMap::len).sum::<usize>() >= MOST;
        let places = self.found.entry(id.into()).or_default();
        if many && !places.contains_key(place) {
            return;
        }
        let f = places.entry(place.into()).or_insert_with(|| Finding {
            since: now,
            ..Finding::default()
        });
        match f.mark {
            Some((Mark::Solved, at)) if now < at + GRACE => return,
            Some((Mark::Solved, _)) => (f.mark, f.again) = (None, true),
            // se había cerrado sola
            None if f.n > 0 && f.gone(now) => f.again = true,
            _ => {}
        }
        (f.last, f.clean) = (now, 0);
        f.n += 1;
        for name in what {
            if f.what.len() < 5 {
                f.what.insert(name);
            }
        }
    }

    fn clean(&mut self, id: &str, place: &str) {
        if let Some(f) = self.found.get_mut(id).and_then(|p| p.get_mut(place)) {
            f.clean = f.clean.saturating_add(1);
        }
    }
}

impl Finding {
    fn gone(&self, now: u64) -> bool {
        now > self.last + LONG || (now > self.last + GONE && self.clean >= CLEAN)
    }

    /// Una sola vez, la dirección la pudo escribir cualquiera.
    fn sure(&self, id: &str) -> bool {
        id != "url-secret" || self.n >= 5
    }

    fn state(&self, now: u64) -> &'static str {
        match self.mark {
            Some((Mark::Fine, _)) => "fine",
            Some((Mark::Solved, _)) => "solved",
            None if self.gone(now) => "gone",
            None => "open",
        }
    }
}

impl Findings {
    pub fn open(dir: &Path) -> Self {
        let path = dir.join("findings.json");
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

    pub fn unsaved(&self, now: u64) -> Option<(PathBuf, Vec<u8>)> {
        let mut state = self.state();
        if !std::mem::take(&mut state.dirty) {
            return None;
        }
        for seen in state.apps.values_mut() {
            seen.tokens.retain(|_, (_, last)| now < *last + LONG / 2);
            for places in seen.found.values_mut() {
                // lo que alguien dijo que está bien no se olvida
                places.retain(|_, f| {
                    matches!(f.mark, Some((Mark::Fine, _))) || now < f.last + 2 * LONG
                });
            }
            seen.found.retain(|_, places| !places.is_empty());
        }
        Some((self.path.clone(), serde_json::to_vec(&state.apps).ok()?))
    }

    /// Lo que se ve sin abrir la respuesta. Devuelve si vale la pena leerla.
    pub fn look(&self, l: &Look, now: u64) -> bool {
        let took = (200..300).contains(&l.status);
        let mut state = self.state();
        let State {
            apps,
            read,
            second,
            opened,
            dirty,
        } = &mut *state;
        if !apps.contains_key(l.app) {
            apps.insert(l.app.into(), Seen::default());
        }
        let seen = apps.get_mut(l.app).expect("recién puesto");
        seen.looked += 1;
        *dirty = true;
        if took && !l.odd {
            match told(l.uri) {
                names if names.is_empty() => seen.clean("url-secret", l.route),
                names => seen.found("url-secret", l.route, names, now),
            }
            if let Some(token) = session(l.asked) {
                let key = hash((l.app, token));
                let bad = if is_jwt(token) {
                    if opened.len() > 4 * TOKENS {
                        opened.clear();
                    }
                    *opened.entry(key).or_insert_with(|| jwt(token, now))
                } else {
                    let room = seen.tokens.len() < TOKENS;
                    let known = seen.tokens.get_mut(&key);
                    match known {
                        Some((first, last)) => {
                            *last = now;
                            (now > *first + LONG).then_some("token-long")
                        }
                        None if room => {
                            seen.tokens.insert(key, (now, now));
                            None
                        }
                        None => None,
                    }
                };
                for id in ["token-forever", "token-long"] {
                    if bad == Some(id) {
                        seen.found(id, "", vec![], now);
                    } else {
                        seen.clean(id, "");
                    }
                }
            }
        }
        for cookie in l.answered.get_all(header::SET_COOKIE) {
            let Ok(cookie) = cookie.to_str() else {
                continue;
            };
            let mut parts = cookie.split(';').map(str::trim);
            let (name, value) = parts
                .next()
                .and_then(|c| c.split_once('='))
                .unwrap_or(("", ""));
            // vacía = la está borrando
            if !is_session(name) || value.len() < 8 {
                continue;
            }
            let has: Vec<_> = parts.map(str::to_ascii_lowercase).collect();
            let lacks: Vec<_> = ["HttpOnly", "Secure"]
                .into_iter()
                .filter(|a| !has.contains(&a.to_ascii_lowercase()))
                .map(String::from)
                .collect();
            if lacks.is_empty() {
                seen.clean("cookie", &clip(name));
            } else {
                seen.found("cookie", &clip(name), lacks, now);
            }
        }
        let by = ["x-powered-by", "x-aspnet-version"].map(|h| text(l.answered, h));
        match by.iter().find(|v| !v.is_empty()) {
            Some(by) => seen.found("version", "", vec![clip(by)], now),
            None => seen.clean("version", ""),
        }

        let kind = body::kind_of(l.answered);
        let packed = text(l.answered, "content-encoding").to_ascii_lowercase();
        let packed = !["", "identity", "gzip", "x-gzip", "br", "deflate"].contains(&&*packed);
        if packed || !["json", "text", "xml"].contains(&kind) {
            return false;
        }
        if second.0 != now / 1000 {
            *second = (now / 1000, 0);
        }
        let key = hash((l.app, l.route, took));
        if second.1 >= PER_SECOND || read.get(&key).is_some_and(|at| now < at + PAUSE) {
            return false;
        }
        if read.len() > 20_000 {
            read.clear();
        }
        read.insert(key, now);
        second.1 += 1;
        true
    }

    /// El comienzo de una respuesta. `open` = la pidió alguien sin identificarse.
    pub fn read(
        &self,
        app: &str,
        route: &str,
        status: u16,
        headers: &HeaderMap,
        body: &[u8],
        open: bool,
        now: u64,
    ) {
        let Some(reader) = body::reader(headers) else {
            return;
        };
        let text = reader.raw(body);
        let found = inside(&text, status, body::kind_of(headers) == "json", open);
        let mut state = self.state();
        let Some(seen) = state.apps.get_mut(app) else {
            return;
        };
        for id in INSIDE {
            if !found.iter().any(|(f, _)| *f == id) {
                seen.clean(id, route);
            }
        }
        for (id, what) in found {
            seen.found(id, route, what, now);
        }
        state.dirty = true;
    }

    /// La nota de la app, lo que falta y lo que está bien.
    pub fn report(&self, app: &str, now: u64) -> Value {
        let state = self.state();
        let none = Seen::default();
        let seen = state.apps.get(app).unwrap_or(&none);
        let (mut list, mut good, mut lost) = (vec![], vec![], 0);
        for (id, weight) in CHECKS {
            let places = seen.found.get(id).into_iter().flatten();
            let mut open = 0;
            for (place, f) in places.filter(|(_, f)| f.sure(id)) {
                let state = f.state(now);
                open += u32::from(state == "open");
                list.push(json!({ "id": id, "place": place, "state": state, "since": f.since, "last": f.last, "count": f.n, "what": f.what, "again": f.again && state == "open", "weight": weight }));
            }
            match open {
                0 => good.push(id),
                // en varias rutas pesa más, hasta el doble
                n => lost += weight + weight * (n - 1).min(4) / 4,
            }
        }
        let ready = seen.looked >= FEW;
        json!({
            "looked": seen.looked,
            "score": ready.then(|| 100_u32.saturating_sub(lost)),
            "findings": list,
            "good": if ready { good } else { vec![] },
        })
    }

    /// `None` = vuelve a contar. `false` si no existe.
    pub fn mark(&self, app: &str, id: &str, place: &str, mark: Option<Mark>, now: u64) -> bool {
        let mut state = self.state();
        let places = state.apps.get_mut(app).and_then(|s| s.found.get_mut(id));
        let Some(f) = places.and_then(|p| p.get_mut(place)) else {
            return false;
        };
        f.mark = mark.map(|m| (m, now));
        f.again = false;
        state.dirty = true;
        true
    }

    pub fn marked(&self, app: &str, id: &str, place: &str) -> Option<Mark> {
        let state = self.state();
        let f = state.apps.get(app)?.found.get(id)?.get(place)?;
        f.mark.map(|m| m.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 1_900_000_000_000;
    const JSON: (&str, &str) = ("content-type", "application/json");

    fn heads(list: &[(&'static str, &str)]) -> HeaderMap {
        let pairs = list
            .iter()
            .map(|(k, v)| (k.parse().unwrap(), v.parse().unwrap()));
        pairs.collect()
    }

    fn findings(name: &str) -> Findings {
        let dir = std::env::temp_dir().join(format!("findings-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Findings::open(&dir)
    }

    fn look(
        f: &Findings,
        uri: &str,
        asked: &[(&'static str, &str)],
        answered: &[(&'static str, &str)],
        now: u64,
    ) -> bool {
        let (asked, answered) = (heads(asked), heads(answered));
        let l = Look {
            app: "a",
            route: "GET /x",
            uri,
            asked: &asked,
            answered: &answered,
            status: 200,
            odd: false,
        };
        f.look(&l, now)
    }

    fn state(f: &Findings, id: &str, now: u64) -> Option<String> {
        let all = f.report("a", now);
        let list = all["findings"].as_array()?;
        let one = list.iter().find(|x| x["id"] == id)?;
        Some(one["state"].as_str()?.into())
    }

    fn token(claims: &str) -> String {
        const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let bits: String = claims.bytes().map(|b| format!("{b:08b}")).collect();
        let claims: String = (bits.as_bytes().chunks(6))
            .map(|c| format!("{:0<6}", std::str::from_utf8(c).unwrap()))
            .map(|six| ABC[usize::from_str_radix(&six, 2).unwrap()] as char)
            .collect();
        format!("Bearer eyJhbGciOiJIUzI1NiJ9.{claims}.firmafirmafirma")
    }

    #[test]
    fn datos_que_sobran_en_una_respuesta() {
        let ids = |text: &str| -> Vec<_> {
            let found = inside(text, 200, true, true);
            found.into_iter().map(|f| f.0).collect()
        };
        assert_eq!(ids(r#"{"user":"ana","password":"gato1234"}"#), ["secrets"]);
        assert_eq!(ids(r#"{"password_hash":"5f4dcc3b5aa7"}"#), ["secrets"]);
        assert_eq!(
            ids(r#"{"x":"$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"}"#),
            ["secrets"]
        );
        assert_eq!(ids(r#"{"card_number":"4111 1111 1111 1111"}"#), ["cards"]);
        assert_eq!(ids(r#"{"cvv":"123","user_pin":4821}"#), ["secrets"]);
        let five = r#"["a@x.co","b@x.co","c@x.co","d@x.co","e@x.co"]"#;
        assert_eq!(ids(five), ["people"]);
        assert!(inside(five, 200, true, false).is_empty());
        for fine in [
            r#"{"password":"Contraseña","clave":"Ingresa_tu_clave"}"#,
            r#"{"password":"********1","hasPassword":true,"passwordUpdatedAt":1700000000}"#,
            r#"{"cardId":"4111111111111112","order":"4111111111111111"}"#,
            r#"{"card":"**** **** **** 1111","shipping":"1234","token":"eyJhbGciOi"}"#,
            r#"{"emails":["a@x.co","a@x.co","a@x.co","a@x.co","a@x.co","a@x.co"]}"#,
        ] {
            assert!(ids(fine).is_empty(), "{fine}");
        }
    }

    #[test]
    fn errores_con_detalles() {
        for bad in [
            "TypeError: x\n    at run (/srv/app/index.js:10:5)",
            "SQLSTATE[42S02]: Base table",
            "at com.acme.Api.run(Api.java:42)",
        ] {
            assert_eq!(inside(bad, 500, false, false)[0].0, "errors", "{bad}");
            assert!(inside(bad, 200, false, false).is_empty());
        }
        assert!(inside(r#"{"error":"No encontrado"}"#, 404, true, true).is_empty());
    }

    #[test]
    fn sesiones_que_no_vencen() {
        let f = findings("tokens");
        let (soon, far) = (T / 1000 + 3600, T / 1000 + 90 * 86_400);
        let ask =
            |claims: String, now| look(&f, "/x", &[("authorization", &token(&claims))], &[], now);
        ask(format!(r#"{{"sub":1,"exp":{soon}}}"#), T);
        assert!(state(&f, "token-forever", T).is_none() && state(&f, "token-long", T).is_none());
        ask(r#"{"sub":1}"#.into(), T);
        ask(format!(r#"{{"sub":1,"exp":{far}}}"#), T);
        assert_eq!(state(&f, "token-forever", T).as_deref(), Some("open"));
        assert_eq!(state(&f, "token-long", T).as_deref(), Some("open"));
        // una que no dice cuándo vence, usada más de un mes
        let f = findings("opaca");
        for day in [0, 10, 20, 29] {
            look(
                &f,
                "/x",
                &[("cookie", "sid=abcdefghijklmnopqrst")],
                &[],
                T + day * DAY,
            );
        }
        assert!(state(&f, "token-long", T).is_none());
        look(
            &f,
            "/x",
            &[("cookie", "sid=abcdefghijklmnopqrst")],
            &[],
            T + 31 * DAY,
        );
        assert!(state(&f, "token-long", T).is_some());
        // su huella no dice cuál era
        let (_, saved) = f.unsaved(T + 31 * DAY).unwrap();
        assert!(!String::from_utf8(saved).unwrap().contains("abcdefgh"));
    }

    #[test]
    fn cookies_direcciones_y_version() {
        let f = findings("cabezas");
        let answered = [
            ("set-cookie", "sid=0123456789; Path=/; HttpOnly"),
            ("x-powered-by", "Express"),
        ];
        for _ in 0..5 {
            look(&f, "/x?access_token=abcdef", &[], &answered, T);
        }
        look(
            &f,
            "/x",
            &[],
            &[
                ("set-cookie", "csrf_token=0123456789"),
                ("set-cookie", "theme=dark-dark"),
            ],
            T,
        );
        let all = f.report("a", T);
        let ids: Vec<_> = all["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| (&x["id"], &x["what"][0]))
            .collect();
        assert_eq!(
            json!(ids),
            json!([
                ["url-secret", "access_token"],
                ["cookie", "Secure"],
                ["version", "Express"]
            ])
        );
        // todavía son pocas para una nota
        assert!(all["score"].is_null());
    }

    #[test]
    fn se_cierra_sola_y_se_vuelve_a_abrir() {
        let f = findings("cierra");
        let (bad, fine) = ([("x-powered-by", "PHP/8.1")], [("server", "x")]);
        for _ in 0..60 {
            look(&f, "/x", &[], &bad, T);
        }
        assert_eq!(f.report("a", T)["score"], 96);
        // alguien la cerró: lo de enseguida no cuenta
        assert!(f.mark("a", "version", "", Some(Mark::Solved), T));
        look(&f, "/x", &[], &bad, T + MINUTE);
        assert_eq!(state(&f, "version", T).as_deref(), Some("solved"));
        assert_eq!(f.report("a", T)["score"], 100);
        look(&f, "/x", &[], &bad, T + 20 * MINUTE);
        let all = f.report("a", T + 20 * MINUTE);
        assert!(all["findings"][0]["state"] == "open" && all["findings"][0]["again"] == true);
        // deja de verse
        for _ in 0..40 {
            look(&f, "/x", &[], &fine, T + DAY);
        }
        assert_eq!(state(&f, "version", T + DAY).as_deref(), Some("open"));
        assert_eq!(state(&f, "version", T + 4 * DAY).as_deref(), Some("gone"));
        // no es un problema: aunque siga
        f.mark("a", "version", "", Some(Mark::Fine), T);
        look(&f, "/x", &[], &bad, T + 5 * DAY);
        assert_eq!(state(&f, "version", T + 5 * DAY).as_deref(), Some("fine"));
        assert!(!f.mark("a", "version", "/otra", None, T));
    }

    #[test]
    fn lee_de_vez_en_cuando_y_no_guarda_el_dato() {
        let f = findings("lee");
        assert!(look(&f, "/x", &[], &[JSON], T));
        assert!(!look(&f, "/x", &[], &[JSON], T + 1000));
        assert!(look(&f, "/x", &[], &[JSON], T + 6000));
        assert!(!look(
            &f,
            "/x",
            &[],
            &[("content-type", "image/png")],
            T + 60_000
        ));
        f.read(
            "a",
            "GET /x",
            200,
            &heads(&[JSON]),
            br#"{"password":"gato1234"}"#,
            false,
            T,
        );
        assert_eq!(state(&f, "secrets", T).as_deref(), Some("open"));
        assert_eq!(f.report("a", T)["findings"][0]["again"], false);
        let (_, saved) = f.unsaved(T).unwrap();
        assert!(!String::from_utf8(saved).unwrap().contains("gato1234"));
        // comprimida
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(vec![], flate2::Compression::default());
        gz.write_all(
            format!(r#"{{"password":"gato1234","x":"{}"}}"#, "x".repeat(200_000)).as_bytes(),
        )
        .unwrap();
        let heads = heads(&[JSON, ("content-encoding", "gzip")]);
        f.read("a", "GET /y", 200, &heads, &gz.finish().unwrap(), false, T);
        assert_eq!(f.report("a", T)["findings"].as_array().unwrap().len(), 2);
    }
}
