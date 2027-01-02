//! El honeypot: a una IP bloqueada, o a un ataque claro, le sigue la corriente en vez de decirle que no. Nada de esto
//! llega a la app: todo lo que se contesta es inventado aquí (`decoy.rs`), y lo que mandan queda en `honeypot/`, 30 días,
//! como texto que nadie ejecuta. Solo pasa en los proyectos con la regla `rules::HONEYPOT` prendida.

use crate::{
    decoy::{self, Ask, Fake, Seed},
    ip, rules,
    stats::{clip, route_of},
    store::{DAY, HOUR, MINUTE, now, replace},
    wire::{Lesson, sha256},
};
use ipnet::IpNet;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc, LazyLock, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

const DAYS: u64 = 30;
const KEEP: u64 = DAYS * DAY;
/// Sin volver en este rato, lo que siga es otra visita.
const PAUSE: u64 = HOUR;
/// Lo que se guarda de un cuerpo.
pub const BODY: usize = 64 * 1024;
/// Topes: quien ataca sin parar no llena el disco ni la memoria. De una visita, lo primero es lo que más dice.
const ENTRIES: u32 = 500;
const VISIT_BYTES: u64 = 2 << 20;
const VISITS: usize = 5000;
const ALL_BYTES: u64 = 200 << 20;
const PENDING: usize = 16 << 20;
/// Las que se le contestan a una IP en un minuto; a las demás, el 403 de siempre.
const A_MINUTE: u32 = 120;
/// Respuestas lentas a la vez, entre todos y de una IP: las demás salen enseguida.
const SLOW: usize = 64;
const SLOW_EACH: usize = 6;
/// Lo nuevo que espera a contársele a Garita.
const LESSONS: usize = 200;
const KNOWN: usize = 5000;
/// Lo que se guarda de una respuesta, en letras.
const ANSWER: usize = 4000;
/// De cada lista del resumen.
const FEW: usize = 20;

/// Una visita: lo que hizo una IP en un proyecto, hasta que se fue.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Visit {
    pub id: String,
    pub app: String,
    /// Vacía en un proyecto privado
    pub ip: String,
    pub agent: String,
    pub start: u64,
    pub last: u64,
    pub count: u32,
    /// Cuántas quedaron guardadas
    pub kept: u32,
    bytes: u64,
    /// Por qué estaba bloqueada, o qué intentó de primero
    pub why: String,
    /// Atacó de verdad, y no solo estaba bloqueada
    pub hostile: bool,
    pub kinds: BTreeMap<String, u32>,
    /// Qué buscaba: `secrets`, `wordpress`…
    pub goals: BTreeMap<String, u32>,
    /// Qué señuelos buscó (`decoy::TYPES`): una petición puede buscar varios
    pub decoys: BTreeMap<String, u32>,
    pub logins: Vec<String>,
    pub commands: Vec<String>,
    pub files: Vec<String>,
    /// Las llaves señuelo que se llevó
    keys: Vec<String>,
    /// Cuándo y desde dónde se usó una
    pub used: Vec<Used>,
    /// Lo que se le hizo esperar, en milisegundos
    pub wasted: u64,
    /// Lo que ninguna regla conocía
    pub new: u32,
    /// La cuenta que se le dejó a una IA (`Seed::riddle`), cuándo la vio y qué hizo con ella
    riddle: String,
    sum: u64,
    shown: Option<u64>,
    pub ai: Option<Ai>,
}

/// Siguió lo que se le dejó escrito. Es un indicio: una persona que lea el HTML también puede, y una IA puede no hacerle caso.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Ai {
    pub at: u64,
    /// Cuánto tardó desde que lo vio, en milisegundos
    pub took: u64,
    /// Hizo bien la cuenta; si no, solo siguió la dirección, como un programa que recoge enlaces
    pub right: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Used {
    pub at: u64,
    pub app: String,
    pub ip: String,
}

/// Una solicitud, como queda guardada.
#[derive(Debug, Serialize, Deserialize)]
struct Entry {
    at: u64,
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Option<String>,
    /// Lo que medía lo que se leyó
    size: usize,
    kind: String,
    rule: String,
    sample: String,
    /// Con qué se le contestó (`decoy.rs`)
    reply: String,
    /// El comando que intentó correr, si traía uno
    #[serde(default)]
    command: Option<String>,
    /// Lo que se le dio, si es texto
    #[serde(default)]
    answer: Option<String>,
    #[serde(default)]
    answer_kind: String,
    #[serde(default)]
    answer_size: usize,
    status: u16,
    wait: u64,
    new: bool,
}

/// Por qué una petición cae aquí.
#[derive(Debug, Clone, Default)]
pub struct Bite {
    /// Qué ataque es, si alguna regla lo reconoce
    pub kind: String,
    pub rule: String,
    pub sample: String,
    pub why: String,
    /// De una ruta del honeypot
    pub bait: bool,
    /// Navega con un navegador: puede ser alguien que comparte la IP
    pub person: bool,
    /// Es de las que la app sí usa (`lures::api`)
    pub own: bool,
    /// La mandó aquí una regla del proyecto: sabe a quién quiere engañar
    pub sent: bool,
    /// Los señuelos que el proyecto apagó
    pub off: Vec<String>,
}

/// Lo que hay que saber de la petición.
pub struct Caller<'a> {
    pub app: &'a str,
    pub private: bool,
    pub net: IpNet,
    pub method: &'a str,
    pub uri: &'a str,
    pub agent: &'a str,
    pub host: &'a str,
    pub headers: Vec<(String, String)>,
    pub body: Option<&'a [u8]>,
}

/// Lo que se le contesta y qué se supo.
pub struct Said {
    pub fake: Fake,
    pub wait: Duration,
    /// Algo que ninguna regla conocía, por primera vez
    pub new: bool,
    /// Trae una llave señuelo
    pub key: bool,
}

#[derive(Default)]
struct Inner {
    visits: HashMap<String, Visit>,
    /// Las que siguen abiertas
    open: HashMap<(String, IpNet), String>,
    /// Llave señuelo → la visita que se la llevó
    keys: HashMap<String, String>,
    /// El visitante de una cuenta → su visita
    riddles: HashMap<String, String>,
    /// Lo que ya se vio alguna vez → cuándo
    known: HashMap<String, u64>,
    lines: Vec<(String, String)>,
    pending: usize,
    lessons: Vec<(String, Lesson)>,
    minute: u64,
    asked: HashMap<IpNet, u32>,
    dirty: bool,
    saved: u64,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Index {
    visits: Vec<Visit>,
    known: HashMap<String, u64>,
}

pub struct Honeypot {
    dir: PathBuf,
    secret: OnceLock<(String, String)>,
    inner: Mutex<Inner>,
    /// ¿Alguien se ha llevado una llave? Sin eso no se busca en cada petición
    given: AtomicBool,
    slow: Arc<Mutex<HashMap<IpNet, usize>>>,
}

/// Un turno para contestar despacio.
pub struct Slot(Arc<Mutex<HashMap<IpNet, usize>>>, IpNet);
impl Drop for Slot {
    fn drop(&mut self) {
        let mut slow = lock(&self.0);
        if let Some(n) = slow.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                slow.remove(&self.1);
            }
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Lo que puede ser la clave de alguien: el nombre se queda, el valor no.
static SECRETS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)([\w.\-\[\]]*(?:pass|pwd|clave|contrase|secret|token|api_?key|otp|cvv|cvc)[\w.\-\[\]]*"?\s*[:=]\s*"?)([^"&\s,}<]{1,400})"#)
        .expect("se escribió bien")
});
static CARDS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b\d(?:[ -]?\d){12,18}\b").expect("se escribió bien"));
static EMAILS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\w.+%-]+@[\w-]+\.[\w.-]+").expect("se escribió bien"));
static NUMBERS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\d{7,}").expect("se escribió bien"));

/// `secreta123` → `se…(10)`: alcanza para ver si prueban de una lista, y no sirve para entrar.
pub fn hint(secret: &str) -> String {
    let size = secret.chars().count();
    let start: String = secret.chars().take(if size > 5 { 2 } else { 0 }).collect();
    format!("{start}…({size})")
}

/// Sin claves, tokens ni tarjetas.
pub fn masked(text: &str) -> String {
    let text = SECRETS.replace_all(text, |c: &regex::Captures| {
        format!("{}{}", &c[1], hint(&c[2]))
    });
    CARDS.replace_all(&text, "•••• ••••").into_owned()
}

/// Un texto que se puede guardar y mostrar, venga lo que venga.
fn readable(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    text.chars()
        .map(|c| match c {
            '\n' | '\t' => c,
            c if c.is_control() => '·',
            c => c,
        })
        .collect()
}

/// Los encabezados que se guardan: los de una sesión, sin su valor.
fn shown((name, value): &(String, String)) -> (String, String) {
    let hidden = [
        "cookie",
        "authorization",
        "proxy-authorization",
        "x-auth",
        "token",
        "secret",
        "api-key",
        "apikey",
        "session",
        "csrf",
    ];
    let value = if hidden.iter().any(|h| name.contains(h)) {
        hint(value)
    } else {
        masked(&clip(value, 1000))
    };
    (name.clone(), value)
}

impl Honeypot {
    pub fn open(data: &Path) -> Self {
        let dir = data.join("honeypot");
        let index: Index = fs::read(dir.join("index.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let mut inner = Inner {
            known: index.known,
            ..Inner::default()
        };
        let mut visits = index.visits;
        // la cuenta de una IP es la misma siempre: queda la de su última visita
        visits.sort_by_key(|v| v.start);
        for v in visits {
            for key in &v.keys {
                inner.keys.insert(key.clone(), v.id.clone());
            }
            if !v.riddle.is_empty() {
                inner.riddles.insert(v.riddle.clone(), v.id.clone());
            }
            inner.visits.insert(v.id.clone(), v);
        }
        Self {
            given: AtomicBool::new(!inner.keys.is_empty()),
            inner: Mutex::new(inner),
            secret: OnceLock::new(),
            slow: Arc::default(),
            dir,
        }
    }

    /// Con lo que se inventa todo: así lo mismo sale igual aunque se reinicie, y distinto en cada servidor. Y la marca que
    /// llevan todas las llaves señuelo de este.
    fn secret(&self) -> &(String, String) {
        self.secret.get_or_init(|| {
            let path = self.dir.join("secret");
            let kept = fs::read_to_string(&path).ok();
            let secret = kept.filter(|t| t.len() == 64).unwrap_or_else(|| {
                let made = crate::random::<32>();
                let _ =
                    fs::create_dir_all(&self.dir).and_then(|()| replace(&path, made.as_bytes()));
                made
            });
            let mark = Seed::new(&secret, "").code("mark", 6);
            (secret, mark)
        })
    }

    /// ¿Hay una llave señuelo en este texto? La de quién es.
    pub fn key_in(&self, text: &str) -> Option<String> {
        if !self.given.load(Ordering::Relaxed) {
            return None;
        }
        let mark = &self.secret().1;
        let bytes = text.as_bytes();
        let word = |b: &u8| b.is_ascii_alphanumeric();
        let found = memchr::memmem::find_iter(bytes, mark.as_bytes()).take(20);
        let words = found.map(|at| {
            let from = bytes[..at]
                .iter()
                .rposition(|b| !word(b))
                .map_or(0, |i| i + 1);
            let to = bytes[at..].iter().position(|b| !word(b));
            &text[from..to.map_or(text.len(), |i| at + i)]
        });
        let inner = lock(&self.inner);
        words.filter_map(|w| inner.keys.get(w).cloned()).next()
    }

    /// ¿Es la dirección que se le pidió a una IA? Nadie más la conoce.
    pub fn answers(&self, uri: &str) -> bool {
        decoy::solved(uri).is_some_and(|(token, _)| lock(&self.inner).riddles.contains_key(token))
    }

    /// Alguien usó una llave señuelo: queda en la visita de quien se la llevó.
    pub fn used(&self, visit: &str, app: &str, ip: &str) {
        let mut inner = lock(&self.inner);
        let Some(v) = inner.visits.get_mut(visit) else {
            return;
        };
        // la misma IP probando la misma llave es un solo uso
        let same = v.used.iter().any(|u| u.app == app && u.ip == ip);
        if !same && v.used.len() < FEW {
            let used = Used {
                at: now(),
                app: app.into(),
                ip: ip.into(),
            };
            v.used.push(used);
            inner.dirty = true;
        }
    }

    /// Un turno para hacerle perder tiempo; `None` = ya hay muchos esperando.
    pub fn slot(&self, net: IpNet) -> Option<Slot> {
        let mut slow = lock(&self.slow);
        let all: usize = slow.values().sum();
        let mine = slow.get(&net).copied().unwrap_or(0);
        if all >= SLOW || mine >= SLOW_EACH {
            return None;
        }
        slow.insert(net, mine + 1);
        Some(Slot(self.slow.clone(), net))
    }

    /// Anota lo que mandó y arma lo que se le contesta. `slow` = hay turno para hacerlo esperar. `None` = va demasiado
    /// rápido, o ese señuelo está apagado: el 403 de siempre.
    pub fn answer(&self, c: &Caller, bite: &Bite, slow: bool) -> Option<Said> {
        // de quien no ataca, o de un proyecto privado, solo qué pidió
        let quiet = c.private || bite.person;
        let (secret, mark) = self.secret();
        let at = now();
        let body = c.body.unwrap_or_default();
        let text = readable(&body[..body.len().min(BODY)]);
        let seed = Seed::new(&format!("{secret} {}", c.net), mark);
        if !bite.off.is_empty() {
            let ask = Ask::new(c.method, c.uri, &text, c.host, bite, 0);
            let decoy = decoy::answer(&ask, &seed).decoy;
            if decoy.is_some_and(|d| bite.off.iter().any(|o| o == d)) {
                return None;
            }
        }
        // antes del candado: también lo pide
        let mut key = self.key_in(c.uri).or_else(|| self.key_in(&text));
        for (_, value) in &c.headers {
            key = key.or_else(|| self.key_in(value));
        }
        let mut guard = lock(&self.inner);
        let inner = &mut *guard;
        if inner.minute != at / MINUTE {
            inner.minute = at / MINUTE;
            inner.asked.clear();
        }
        let asked = inner.asked.entry(c.net).or_default();
        *asked += 1;
        if *asked > A_MINUTE {
            return None;
        }

        // siguió lo que se le dejó a una IA: cuenta la primera vez que lo hace bien, aunque venga de otra IP
        let solved = decoy::solved(c.uri)
            .and_then(|(token, sum)| Some((inner.riddles.get(token)?.clone(), sum)));
        if let Some((id, sum)) = &solved
            && let Some(v) = inner.visits.get_mut(id)
            && v.ai.is_none_or(|ai| !ai.right)
        {
            v.ai = Some(Ai {
                at,
                took: at.saturating_sub(v.shown.unwrap_or(v.start)),
                right: *sum == Some(v.sum),
            });
        }
        let riddle = seed.riddle();
        let who = (c.app.to_string(), c.net);
        let open = inner.open.get(&who).and_then(|id| inner.visits.get(id));
        let id = match open.filter(|v| at.saturating_sub(v.last) < PAUSE) {
            Some(v) => v.id.clone(),
            None => {
                let id = crate::random::<8>();
                let visit = Visit {
                    id: id.clone(),
                    app: c.app.into(),
                    ip: if c.private {
                        String::new()
                    } else {
                        ip::show(&c.net)
                    },
                    agent: if c.private {
                        String::new()
                    } else {
                        clip(c.agent, 200)
                    },
                    start: at,
                    why: bite.why.clone(),
                    riddle: riddle.token.clone(),
                    sum: riddle.sum,
                    ..Visit::default()
                };
                inner.riddles.insert(riddle.token.clone(), id.clone());
                inner.visits.insert(id.clone(), visit);
                inner.open.insert(who, id.clone());
                id
            }
        };
        let visit = inner.visits.get_mut(&id)?;
        // una que ya estaba abierta al actualizar
        if visit.riddle.is_empty() {
            (visit.riddle, visit.sum) = (riddle.token.clone(), riddle.sum);
            inner.riddles.insert(riddle.token.clone(), id.clone());
        }
        let hostile = rules::is_attack(&bite.kind);
        visit.hostile |= hostile
            || bite.bait
            || bite.sent
            || rules::is_attack(&bite.why)
            || bite.why == rules::HONEYPOT
            || bite.why == rules::REPUTATION && !bite.person;
        let tries = visit.logins.len();
        let ask = Ask::new(c.method, c.uri, &text, c.host, bite, tries);
        let mut fake = match &solved {
            Some(_) => decoy::session(&seed),
            None => decoy::answer(&ask, &seed),
        };
        if visit.shown.is_none()
            && memchr::memmem::find(&fake.body, riddle.token.as_bytes()).is_some()
        {
            visit.shown = Some(at);
        }
        let wait = fake.wait.filter(|_| slow).unwrap_or_else(|| {
            if !slow || bite.person {
                return Duration::ZERO;
            }
            let extra = seed.number(&format!("wait {}", visit.count), 900);
            Duration::from_millis((900 + u64::from(visit.count) * 200).min(5000) + extra)
        });

        // lo que ninguna regla conoce: de ahí salen las nuevas. Una app de verdad que quedó bloqueada no enseña nada
        let odd = visit.hostile
            && solved.is_none()
            && bite.kind.is_empty()
            && !bite.bait
            && !bite.person
            // buscar un GraphQL ya se sabe qué es
            && fake.decoy.is_none()
            && ask.says_something();
        let sign = signature(c.method, c.uri, &text);
        let new = odd && !inner.known.contains_key(&sign) && inner.known.len() < KNOWN;
        if odd && inner.known.len() < KNOWN {
            inner.known.insert(sign, at);
        }
        if new && !c.private && inner.lessons.len() < LESSONS {
            inner
                .lessons
                .push((c.app.into(), lesson(c.method, c.uri, &text, c.agent)));
        }

        visit.last = at;
        visit.count += 1;
        visit.wasted += wait.as_millis() as u64;
        visit.new += u32::from(new);
        if !bite.kind.is_empty() {
            *visit.kinds.entry(bite.kind.clone()).or_default() += 1;
        }
        if let Some(goal) = fake.goal {
            *visit.goals.entry(goal.into()).or_default() += 1;
        }
        for decoy in decoy::tried(&ask, &seed, &fake) {
            *visit.decoys.entry(decoy.into()).or_default() += 1;
        }
        let mut add = |list: fn(&mut Visit) -> &mut Vec<String>, text: Option<String>| {
            let list = list(visit);
            if let Some(text) = text.filter(|t| !quiet && !list.contains(t))
                && list.len() < FEW
            {
                list.push(text);
            }
        };
        add(
            |v| &mut v.logins,
            ask.login()
                .map(|(user, pass)| format!("{} / {}", clip(&user, 80), hint(&pass))),
        );
        let command = ask.command().map(|t| clip(&masked(&t), 200));
        add(|v| &mut v.commands, command.clone());
        add(|v| &mut v.files, ask.upload().map(|t| clip(&t, 120)));
        for key in std::mem::take(&mut fake.keys) {
            if visit.keys.len() < 50 && !visit.keys.contains(&key) {
                visit.keys.push(key.clone());
                inner.keys.insert(key, id.clone());
                self.given.store(true, Ordering::Relaxed);
            }
        }
        if visit.kept < ENTRIES && visit.bytes < VISIT_BYTES && inner.pending < PENDING {
            let entry = Entry {
                at,
                method: clip(c.method, 10),
                url: if quiet {
                    clip(c.uri.split('?').next().unwrap_or(""), 300)
                } else {
                    clip(&masked(c.uri), 4000)
                },
                headers: match quiet {
                    true => vec![],
                    false => c.headers.iter().take(60).map(shown).collect(),
                },
                body: (!quiet && !text.is_empty()).then(|| masked(&text)),
                size: body.len(),
                kind: bite.kind.clone(),
                rule: bite.rule.clone(),
                sample: if quiet {
                    String::new()
                } else {
                    bite.sample.clone()
                },
                reply: fake.name.into(),
                command: command.filter(|_| !quiet),
                // en un proyecto privado, el eco de lo que mandó también es suyo
                answer: (std::str::from_utf8(&fake.body).ok())
                    .filter(|t| !c.private && !t.is_empty())
                    .map(|t| readable(t.as_bytes()).chars().take(ANSWER).collect()),
                answer_kind: fake.kind.into(),
                answer_size: fake.body.len(),
                status: fake.status,
                wait: wait.as_millis() as u64,
                new,
            };
            let line = serde_json::to_string(&entry).unwrap_or_default() + "\n";
            visit.kept += 1;
            visit.bytes += line.len() as u64;
            inner.pending += line.len();
            inner.lines.push((id.clone(), line));
        }
        inner.dirty = true;
        drop(guard);
        let used = key.is_some();
        if let Some(visit) = key {
            let ip = if c.private {
                String::new()
            } else {
                ip::show(&c.net)
            };
            self.used(&visit, c.app, &ip);
        }
        Some(Said {
            fake,
            wait,
            new,
            key: used,
        })
    }

    /// Lo nuevo que falta contarle a Garita, con el proyecto donde pasó.
    pub fn lessons(&self, most: usize) -> Vec<(String, Lesson)> {
        let mut inner = lock(&self.inner);
        let most = most.min(inner.lessons.len());
        inner.lessons.drain(..most).collect()
    }

    /// Escribe lo que falta y quita lo viejo.
    pub fn save(&self, stop: bool) -> std::io::Result<()> {
        let (lines, index, old) = {
            let mut inner = lock(&self.inner);
            let inner = &mut *inner;
            let at = now();
            if !inner.dirty && !(stop || at - inner.saved > HOUR) {
                return Ok(());
            }
            inner.pending = 0;
            let lines = std::mem::take(&mut inner.lines);
            // el índice, cada minuto: con muchas visitas pesa
            if !stop && at - inner.saved < MINUTE {
                (lines, None, vec![])
            } else {
                let old = inner.prune(at);
                self.given.store(!inner.keys.is_empty(), Ordering::Relaxed);
                inner.saved = at;
                inner.dirty = false;
                let index = Index {
                    visits: inner.visits.values().cloned().collect(),
                    known: inner.known.clone(),
                };
                let some = !index.visits.is_empty() || !old.is_empty();
                (lines, some.then_some(index), old)
            }
        };
        if !lines.is_empty() || index.is_some() {
            fs::create_dir_all(&self.dir)?;
        }
        let mut by: HashMap<String, String> = HashMap::new();
        for (id, line) in lines {
            by.entry(id).or_default().push_str(&line);
        }
        for (id, text) in by {
            let path = self.dir.join(format!("{id}.jsonl"));
            let mut file = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)?;
            file.write_all(text.as_bytes())?;
        }
        for id in old {
            let _ = fs::remove_file(self.dir.join(format!("{id}.jsonl")));
        }
        if let Some(index) = index {
            replace(&self.dir.join("index.json"), &serde_json::to_vec(&index)?)?;
        }
        Ok(())
    }

    /// Algo que alguien ya convirtió en regla.
    pub fn taught(&self, app: &str, lesson: Lesson) {
        let mut inner = lock(&self.inner);
        if inner.lessons.len() < LESSONS {
            inner.lessons.push((app.into(), lesson));
        }
    }

    pub fn count(&self, app: &str) -> usize {
        let inner = lock(&self.inner);
        inner.visits.values().filter(|v| v.app == app).count()
    }

    /// Las visitas de un proyecto, de la última a la primera, y los totales.
    /// `hours` = cuánto muestra la gráfica: 24, 168 o 720. Sin decirlo, se acerca si todo es reciente.
    pub fn list(
        &self,
        app: &str,
        q: &str,
        goal: &str,
        only: Option<bool>,
        most: usize,
        hours: Option<u64>,
    ) -> Value {
        let inner = lock(&self.inner);
        let mut mine: Vec<&Visit> = inner.visits.values().filter(|v| v.app == app).collect();
        mine.sort_by_key(|v| std::cmp::Reverse(v.last));
        // quien ya estaba bloqueado y no ha atacado va aparte: puede ser gente normal
        let (bad, quiet): (Vec<&Visit>, Vec<&Visit>) = mine.iter().partition(|v| v.hostile);
        let sum = |f: fn(&Visit) -> u64| bad.iter().map(|v| f(v)).sum::<u64>();
        let total = json!({
            "visits": bad.len(),
            "requests": sum(|v| v.count.into()),
            "wasted": sum(|v| v.wasted),
            "keys": sum(|v| v.keys.len() as u64),
            "used": sum(|v| v.used.len() as u64),
            "new": sum(|v| v.new.into()),
            "ai": sum(|v| v.ai.is_some_and(|ai| ai.right).into()),
            "quiet": quiet.len(),
            "quiet_requests": quiet.iter().map(|v| u64::from(v.count)).sum::<u64>(),
        });
        // una barra por tramo: visitas, solicitudes, milisegundos y llaves
        let ages = bad.iter().map(|v| now().saturating_sub(v.last));
        let (step, count) = match hours {
            None => span(ages.clone().min(), ages.max()),
            Some(24) => (HOUR, 24),
            Some(168) => (6 * HOUR, 28),
            Some(_) => (DAY, DAYS),
        };
        let from = (now() / step).saturating_sub(count - 1) * step;
        let mut days = vec![[0_u64; 4]; count as usize];
        let (mut fresh, mut used) = (0_u64, 0);
        for v in &bad {
            let day = v.last.checked_sub(from).map(|t| (t / step) as usize);
            if let Some(day) = day.and_then(|d| days.get_mut(d)) {
                fresh += u64::from(v.new);
                used += v.used.len();
                let more = [1, v.count.into(), v.wasted, v.keys.len() as u64];
                day.iter_mut().zip(more).for_each(|(sum, n)| *sum += n);
            }
        }
        let mut goals: BTreeMap<&str, u32> = BTreeMap::new();
        for g in mine.iter().flat_map(|v| v.goals.keys()) {
            *goals.entry(g).or_default() += 1;
        }
        let mut decoys: BTreeMap<&str, u32> = BTreeMap::new();
        // los señuelos cuentan lo mismo que la gráfica
        let shown = mine.iter().filter(|v| v.last >= from);
        for d in shown.flat_map(|v| sought(v).into_keys()) {
            *decoys.entry(d).or_default() += 1;
        }
        let q = q.trim().to_lowercase();
        let has = |v: &&Visit| {
            let text = |t: &String| t.to_lowercase().contains(&q);
            only.is_none_or(|quiet| quiet != v.hostile)
                && (goal.is_empty() || v.goals.contains_key(goal))
                && (q.is_empty()
                    || text(&v.ip)
                    || text(&v.agent)
                    || [&v.logins, &v.commands, &v.files]
                        .iter()
                        .any(|l| l.iter().any(text)))
        };
        let found: Vec<_> = mine.iter().copied().filter(has).collect();
        let more = found.len() > most;
        let visits: Vec<_> = found.into_iter().take(most).map(public).collect();
        json!({ "total": total, "goals": goals, "decoys": decoys, "visits": visits, "more": more, "from": from, "step": step, "days": days, "shown": { "new": fresh, "used": used } })
    }

    /// Una visita con todo lo que mandó.
    pub fn one(&self, app: &str, id: &str) -> Option<Value> {
        let (mut visit, waiting) = {
            let inner = lock(&self.inner);
            let visit = inner.visits.get(id).filter(|v| v.app == app)?;
            let lines = inner.lines.iter().filter(|(of, _)| of == id);
            let waiting: String = lines.map(|(_, line)| line.as_str()).collect();
            (public(visit), waiting)
        };
        // el nombre del archivo es uno de los de aquí: no lo escribe quien pregunta
        let text = fs::read_to_string(self.dir.join(format!("{id}.jsonl"))).unwrap_or_default();
        let entries = text.lines().chain(waiting.lines());
        let entries: Vec<Value> = entries
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        visit["requests"] = json!(entries);
        Some(visit)
    }

    /// En cuál visita está cada ataque: `(ip, cuándo)`.
    pub fn find(&self, app: &str, wanted: &[(&str, u64)]) -> Vec<Option<String>> {
        let inner = lock(&self.inner);
        let mut by: HashMap<&str, Vec<&Visit>> = HashMap::new();
        for v in inner
            .visits
            .values()
            .filter(|v| v.app == app && !v.ip.is_empty())
        {
            by.entry(&v.ip).or_default().push(v);
        }
        let near = |v: &&&Visit, at: u64| v.start <= at + 5000 && at <= v.last + 5000;
        let of = |(ip, at): &(&str, u64)| {
            let mine = by.get(ip)?;
            mine.iter().find(|v| near(v, *at)).map(|v| v.id.clone())
        };
        wanted.iter().map(of).collect()
    }

    /// Borra lo guardado de un proyecto. Las llaves que se llevaron se siguen reconociendo hasta que venzan.
    pub fn clear(&self, app: &str) -> usize {
        let mut inner = lock(&self.inner);
        let gone: Vec<String> = inner
            .visits
            .values()
            .filter(|v| v.app == app)
            .map(|v| v.id.clone())
            .collect();
        for id in &gone {
            inner.forget(id);
        }
        inner.open.retain(|(of, _), _| of != app);
        inner.lessons.retain(|(of, _)| of != app);
        inner.dirty = true;
        inner.saved = 0;
        drop(inner);
        for id in &gone {
            let _ = fs::remove_file(self.dir.join(format!("{id}.jsonl")));
        }
        gone.len()
    }
}

/// Cuánto muestra la gráfica, según hace cuánto fueron la última visita y la primera: `(tramo, cuántos)`.
fn span(last: Option<u64>, first: Option<u64>) -> (u64, u64) {
    let (last, first) = (last.unwrap_or_default(), first.unwrap_or_default());
    // el primer tramo ya empezó: lo del borde quedaría por fuera
    let fits = |age: u64, (step, count): (u64, u64)| age <= step * (count - 1);
    let (day, three, week) = ((HOUR, 24), (3 * HOUR, 24), (6 * HOUR, 28));
    if fits(first, three) && fits(last, day) {
        day
    } else if fits(first, three) {
        three
    } else if fits(first, week) {
        week
    } else {
        (DAY, DAYS)
    }
}

impl Inner {
    fn forget(&mut self, id: &str) {
        self.visits.remove(id);
        self.keys.retain(|_, of| of != id);
        self.riddles.retain(|_, of| of != id);
        self.lines.retain(|(of, _)| of != id);
    }

    /// Las que ya no se guardan: vencidas o, si no caben, las más viejas.
    fn prune(&mut self, at: u64) -> Vec<String> {
        self.known.retain(|_, seen| at - *seen < KEEP);
        self.open.retain(|_, id| {
            let visit = self.visits.get(id);
            visit.is_some_and(|v| at.saturating_sub(v.last) < PAUSE)
        });
        let mut all: Vec<(u64, u64, String)> = self
            .visits
            .values()
            .map(|v| (v.last, v.bytes, v.id.clone()))
            .collect();
        all.sort_unstable();
        let (mut count, mut size) = (all.len(), all.iter().map(|v| v.1).sum::<u64>());
        let mut old = vec![];
        for (last, bytes, id) in all {
            if at.saturating_sub(last) < KEEP && count <= VISITS && size <= ALL_BYTES {
                break;
            }
            count -= 1;
            size -= bytes;
            self.forget(&id);
            old.push(id);
        }
        old
    }
}

/// Los señuelos que buscó, también en las visitas de cuando se contaba uno por petición.
fn sought(v: &Visit) -> BTreeMap<&str, u32> {
    let mut all: BTreeMap<&str, u32> = v.decoys.iter().map(|(d, n)| (d.as_str(), *n)).collect();
    // quien no atacó no buscaba nada
    for (kind, n) in v.kinds.iter().filter(|_| v.hostile) {
        if let Some(decoy) = decoy::of_kind(kind) {
            let had = all.entry(decoy).or_default();
            *had = (*had).max(*n);
        }
    }
    all
}

/// Lo que ve el panel: de las llaves, cuántas.
fn public(v: &Visit) -> Value {
    let mut shown = json!(v);
    shown["decoys"] = json!(sought(v));
    shown["keys"] = json!(v.keys.len());
    if let Some(all) = shown.as_object_mut() {
        for hidden in ["bytes", "riddle", "sum", "shown"] {
            all.remove(hidden);
        }
    }
    shown
}

/// La forma de una petición: la misma, aunque cambien los datos.
pub fn signature(method: &str, uri: &str, body: &str) -> String {
    let query = uri.split_once('?').map_or("", |(_, q)| q);
    let mut names: Vec<&str> = query
        .split('&')
        .map(|p| p.split('=').next().unwrap_or(""))
        .collect();
    names.sort_unstable();
    let shape: String = body
        .chars()
        .filter(|c| !c.is_ascii_digit())
        .take(200)
        .collect();
    let route = route_of(method, uri).to_lowercase();
    sha256(format!("{route}\n{}\n{shape}", names.join(" ")))[..24].into()
}

/// Lo que se cuenta de una petición: qué mandaron, sin claves, correos ni números que puedan ser de alguien.
pub fn lesson(method: &str, uri: &str, body: &str, agent: &str) -> Lesson {
    let clean = |text: &str, most: usize| {
        let text = masked(text);
        let text = EMAILS.replace_all(&text, "x@example.com");
        let text = NUMBERS.replace_all(&text, "0");
        text.chars().take(most).collect::<String>()
    };
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    Lesson {
        method: clip(method, 10),
        path: clean(path, 300),
        query: clean(query, 1000),
        body: clean(body, 2000),
        agent: clean(agent, 200),
        code: String::new(),
    }
}

/// Le quita lo que diga de qué proyecto salió: sus dominios, y el nombre que llevan.
pub fn anonymous(lesson: &mut Lesson, hosts: &[String]) {
    let mut words: Vec<String> = vec![];
    for host in hosts {
        let host = host.trim_start_matches("*.").to_lowercase();
        let parts: Vec<&str> = host.split('.').collect();
        // `tienda.com.co` y `app.tienda.com`: el nombre es el trozo más largo que no sea la terminación
        let name = parts
            .iter()
            .take(parts.len().saturating_sub(1))
            .max_by_key(|p| p.len());
        words.extend(name.filter(|n| n.len() > 3).map(|n| n.to_string()));
        words.push(host);
    }
    words.sort_by_key(|w| std::cmp::Reverse(w.len()));
    for text in [
        &mut lesson.path,
        &mut lesson.query,
        &mut lesson.body,
        &mut lesson.agent,
        &mut lesson.code,
    ] {
        for word in &words {
            let find = Regex::new(&format!("(?i){}", regex::escape(word)));
            if let Ok(find) = find {
                *text = find.replace_all(text, "example").into_owned();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pot(name: &str) -> (PathBuf, Honeypot) {
        let dir = std::env::temp_dir().join(format!("garita-pot-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        (dir.clone(), Honeypot::open(&dir))
    }
    fn ask<'a>(ip: &str, method: &'a str, uri: &'a str, body: &'a str) -> Caller<'a> {
        Caller {
            app: "a",
            private: false,
            net: ip::parse_net(ip).unwrap(),
            method,
            uri,
            agent: "curl/8",
            host: "a.co",
            headers: vec![("authorization".into(), "Bearer muy-secreto".into())],
            body: Some(body.as_bytes()),
        }
    }
    fn probe() -> Bite {
        Bite {
            kind: "probe".into(),
            why: "probe".into(),
            ..Bite::default()
        }
    }
    fn text(said: &Said) -> String {
        String::from_utf8_lossy(&said.fake.body).into_owned()
    }

    #[test]
    fn cada_quien_recibe_lo_suyo_y_siempre_lo_mismo() {
        let (dir, pot) = pot("igual");
        let env = |ip: &str| {
            text(
                &pot.answer(&ask(ip, "GET", "/.env", ""), &probe(), true)
                    .unwrap(),
            )
        };
        let (one, two) = (env("8.8.1.1"), env("8.8.1.2"));
        assert!(
            one.contains("DB_PASSWORD=") && one != two && one == env("8.8.1.1"),
            "{one}"
        );
        // y aunque se reinicie
        pot.save(true).unwrap();
        let again = Honeypot::open(&dir);
        let said = again
            .answer(&ask("8.8.1.1", "GET", "/.env", ""), &probe(), true)
            .unwrap();
        assert_eq!(text(&said), one);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn la_llave_se_reconoce_desde_otra_ip() {
        let (dir, pot) = pot("llave");
        assert!(pot.key_in("lo que sea").is_none());
        let env = text(
            &pot.answer(&ask("8.8.1.1", "GET", "/.env", ""), &probe(), true)
                .unwrap(),
        );
        let key = env
            .lines()
            .find_map(|l| l.strip_prefix("API_KEY="))
            .unwrap();
        assert!(pot.key_in(&format!("Bearer {key}")).is_some());
        assert!(pot.key_in(&key[..key.len() - 1]).is_none() && pot.key_in("Bearer abc").is_none());
        let body = format!("{{\"k\":\"{key}\"}}");
        let said = pot
            .answer(&ask("9.9.1.1", "POST", "/login", &body), &probe(), true)
            .unwrap();
        assert!(said.key);
        let list = pot.list("a", "8.8.1.1", "", None, 10, Some(720));
        assert_eq!(list["visits"][0]["used"][0]["ip"], "9.9.1.1");
        // también después de reiniciar
        pot.save(true).unwrap();
        assert!(Honeypot::open(&dir).key_in(key).is_some());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn guarda_lo_que_mandan_sin_claves() {
        let (dir, pot) = pot("guarda");
        let body = "log=admin&pwd=supersecreta1&x=<?php system('id'); ?>";
        pot.answer(
            &ask("8.8.1.1", "POST", "/wp-login.php?token=abcdefgh", body),
            &probe(),
            true,
        )
        .unwrap();
        pot.save(false).unwrap();
        let id = pot.list("a", "", "", None, 10, Some(720))["visits"][0]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let one = pot.one("a", &id).unwrap();
        let said = one.to_string();
        assert!(
            said.contains("<?php system") && said.contains("admin / su…(13)"),
            "{said}"
        );
        for hidden in ["supersecreta1", "abcdefgh", "muy-secreto"] {
            assert!(!said.contains(hidden), "{hidden}: {said}");
        }
        // de otro proyecto no se ve, y borrada no queda nada
        assert!(pot.one("b", &id).is_none());
        assert!(pot.find("a", &[("8.8.1.1", now()), ("8.8.1.2", now())])[0].is_some());
        assert_eq!(pot.clear("a"), 1);
        assert!(!dir.join(format!("honeypot/{id}.jsonl")).exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn solo_lo_nuevo_y_de_quien_ataca_enseña_algo() {
        let (dir, pot) = pot("nuevo");
        let unknown = |why: &str| Bite {
            why: why.into(),
            ..Bite::default()
        };
        let odd = ask(
            "8.8.1.1",
            "POST",
            "/hoteldruid/x.php?a=ana@x.co&n=3001234567",
            "cmd=1",
        );
        assert!(!pot.answer(&odd, &unknown("country"), true).unwrap().new);
        assert!(pot.lessons(9).is_empty());
        let odd = ask(
            "8.8.1.2",
            "POST",
            "/hoteldruid/x.php?a=ana@x.co&n=3001234567",
            "cmd=1",
        );
        assert!(pot.answer(&odd, &unknown("sqli"), true).unwrap().new);
        let odd = ask("8.8.1.3", "POST", "/hoteldruid/x.php?a=otro&n=2", "cmd=2");
        assert!(!pot.answer(&odd, &unknown("sqli"), true).unwrap().new);
        let taught = pot.lessons(9);
        assert_eq!(taught.len(), 1);
        assert_eq!(taught[0].1.query, "a=x@example.com&n=0");
        fs::remove_dir_all(&dir).unwrap_or_default();
    }

    #[test]
    fn la_grafica_se_acerca_a_lo_que_hay() {
        let at = |last, first| span(Some(last), Some(first)).0;
        assert_eq!(at(HOUR, 2 * DAY), HOUR);
        assert_eq!(at(2 * DAY, 2 * DAY), 3 * HOUR);
        assert_eq!(at(HOUR, 5 * DAY), 6 * HOUR);
        assert_eq!(at(HOUR, 20 * DAY), DAY);
        assert_eq!(span(None, None), (HOUR, 24));
    }

    #[test]
    fn reconoce_a_una_ia_por_lo_que_entiende() {
        let (dir, pot) = pot("ia");
        let go = |ip: &str, uri: &str| {
            pot.answer(&ask(ip, "GET", uri, ""), &probe(), true)
                .unwrap()
        };
        let visit = |ip: &str| pot.list("a", ip, "", None, 10, Some(720))["visits"][0].clone();
        let env = text(&go("8.8.1.1", "/.env"));
        let token = env.split("/session/").nth(1).unwrap()[..12].to_string();
        assert!(pot.answers(&format!("/session/{token}/1")));
        assert!(!pot.answers("/session/000000000000/1") && !pot.answers("/session/x"));
        // seguir la dirección no es entender la cuenta
        go("8.8.1.1", &format!("/session/{token}/"));
        assert_eq!(visit("8.8.1.1")["ai"]["right"], false);
        // la cuenta va con letras: ningún número suelto la dice
        let sum = lock(&pot.inner).visits.values().next().unwrap().sum;
        assert!(!env.contains(&format!("{sum} ")) && !env.contains(&format!("/{sum}")));
        // vale aunque vuelva desde otra IP, y después de reiniciar
        pot.save(true).unwrap();
        let pot = Honeypot::open(&dir);
        let path = format!("/session/{token}/{sum}");
        let said = pot.answer(&ask("9.9.1.1", "GET", &path, ""), &probe(), true);
        assert_eq!(said.unwrap().fake.name, "session");
        let seen = pot.list("a", "8.8.1.1", "", None, 10, Some(720));
        assert_eq!(seen["visits"][0]["ai"]["right"], true);
        assert_eq!(seen["total"]["ai"], 1);
        // lo que la delata no sale en el panel
        assert!(
            seen["visits"][0].get("sum").is_none() && seen["visits"][0].get("riddle").is_none()
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn hay_topes() {
        let (dir, pot) = pot("topes");
        let mut last = true;
        for _ in 0..=A_MINUTE {
            last = pot
                .answer(&ask("8.8.1.1", "GET", "/.env", ""), &probe(), true)
                .is_some();
        }
        // en el cambio de minuto la cuenta vuelve a empezar
        assert!(!last || now() % MINUTE < 2000);
        let net = ip::parse_net("8.8.1.1").unwrap();
        let slots: Vec<_> = (0..SLOW_EACH + 1).map(|_| pot.slot(net)).collect();
        assert!(slots.last().unwrap().is_none() && slots[0].is_some());
        drop(slots);
        assert!(pot.slot(net).is_some());
        let _ = fs::remove_dir_all(dir);
    }
}
