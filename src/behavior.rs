//! Cómo se comporta cada cuenta (o cada IP, si no se sabe de quién es) en una hora: cuánto pide, qué tan variado, qué le
//! contestan. Al cerrar la hora queda un renglón en `behavior/`, 30 días; con ellos la red de `neural.rs` aprende qué es
//! normal en el proyecto, y puntúa a cada quien mientras usa la app. De un proyecto privado no se guarda nada.

use crate::{
    accounts::By,
    crowds::{self, Before, Change, Crowd, Hand, Member, Profile},
    identity::Who,
    neural::{self, Lesson, Net, Pace, Reason},
    stats::{is_id, route_of},
    store::{DAY, HOUR, MINUTE, replace},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    fs,
    hash::{DefaultHasher, Hash, Hasher},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::Instant,
};

const KEEP: u64 = 30 * DAY;
/// Lo que se escribe en un día: al pasarse quedan por fuera los que menos piden.
const MAX_DAY: u64 = 5 * 1024 * 1024;
/// Topes de cada proyecto, además de su RAM. Lo que no cabe no se cuenta: pasa.
const MAX_TRACKS: usize = 5_000;
const MAX_IDS: usize = 5_000;
const MAX_SET: usize = 200;
/// Con menos no dice nada de nadie.
const FEW: u32 = 5;
/// Lo que ocupa cada cosa, con lo que gasta la tabla donde va. Medido en `respeta_la_ram`.
const PER_ID: usize = 24;
const PER_TRACK: usize = size_of::<Track>() * 2 + 500;
const PER_ROW: usize = size_of::<Row>() + 120;
const PER_PERSON: usize = 16 * REMEMBERED * 2 + 150;
const PER_LESSON: usize = size_of::<Lesson>() * 3;
const PER_PROFILE: usize = size_of::<Profile>() * 2 + 150;
const PER_MEMBER: usize = 200;
const MB: usize = 1024 * 1024;
/// Horas activas con que ya se sabe lo normal de alguien, en al menos tantos días; y cuántas se recuerdan.
const ENOUGH: usize = 24;
const ENOUGH_DAYS: usize = 3;
const REMEMBERED: usize = 100;
/// Horas de un día que se muestran, y de cuántas aprende la red: las últimas.
const RECENT: usize = 5_000;
const LESSONS: usize = 20_000;

/// Lo que hizo alguien en una hora. Lo que está en cero no se escribe.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Row {
    /// Cuándo empezó la hora
    pub at: u64,
    pub app: String,
    /// `user 12`, `customer 5` o `ip 1.2.3.4`
    pub of: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub customer: Option<String>,
    /// Las que pasaron
    pub n: u32,
    #[serde(skip_serializing_if = "zero")]
    pub stopped: u32,
    /// Con un ataque: una hora así no enseña qué es normal
    #[serde(skip_serializing_if = "zero")]
    pub attacks: u32,
    #[serde(skip_serializing_if = "zero")]
    pub writes: u32,
    #[serde(skip_serializing_if = "zero")]
    pub routes: u32,
    /// Datos distintos: `/orders/12` y `/orders/13` son dos
    #[serde(skip_serializing_if = "zero")]
    pub ids: u32,
    /// Cuántas veces siguió el número de al lado
    #[serde(skip_serializing_if = "zero")]
    pub steps: u32,
    #[serde(skip_serializing_if = "zero")]
    pub ips: u32,
    #[serde(skip_serializing_if = "zero")]
    pub countries: u32,
    #[serde(skip_serializing_if = "zero")]
    pub devices: u32,
    /// Solo de una IP: las cuentas que entraron por ella
    #[serde(skip_serializing_if = "zero")]
    pub users: u32,
    #[serde(skip_serializing_if = "zero")]
    pub e401: u32,
    #[serde(skip_serializing_if = "zero")]
    pub e403: u32,
    #[serde(skip_serializing_if = "zero")]
    pub e404: u32,
    #[serde(skip_serializing_if = "zero")]
    pub e500: u32,
    /// El minuto en que más pidió
    #[serde(skip_serializing_if = "zero")]
    pub peak: u32,
    /// Milisegundos entre una y otra, y cuánto varía: un programa casi no varía
    #[serde(skip_serializing_if = "zero")]
    pub gap: u32,
    #[serde(skip_serializing_if = "zero")]
    pub spread: u32,
    /// Lo que solía pedir en una hora; 0 = todavía no se sabía
    #[serde(skip_serializing_if = "zero")]
    pub usual: u32,
}

fn zero(n: &u32) -> bool {
    *n == 0
}

/// Alguien en esta hora.
#[derive(Default)]
struct Track {
    row: Row,
    last: u64,
    /// Las que llegaron, pasen o no
    asked: u32,
    ids: HashSet<u64>,
    /// Ruta y número del último dato
    before: Option<(u64, u64)>,
    users: HashSet<u64>,
    routes: HashSet<u64>,
    ips: HashSet<u64>,
    countries: HashSet<u64>,
    devices: HashSet<u64>,
    minute: (u64, u32),
    /// Media y varianza de Welford
    gaps: (f64, f64, f64),
    /// Lo más raro que ha sido, y por qué: rechazado sigue así hasta que acabe la hora
    top: u32,
    why: Vec<Reason>,
    grouped: bool,
    /// Ya se anotó, y ya se anotó que se rechaza
    told: [bool; 2],
}

impl Track {
    fn weight(&self) -> usize {
        let sets = [
            &self.ids,
            &self.users,
            &self.routes,
            &self.ips,
            &self.countries,
            &self.devices,
        ];
        PER_TRACK + PER_ID * sets.iter().map(|s| s.len()).sum::<usize>()
    }

    /// Lo que lleva, en números.
    fn numbers(&self, hour: u64, n: u32) -> Row {
        let (count, mean, sum) = self.gaps;
        let r = &self.row;
        Row {
            at: hour * HOUR,
            n,
            stopped: r.stopped,
            attacks: r.attacks,
            writes: r.writes,
            routes: self.routes.len() as u32,
            ids: self.ids.len() as u32,
            steps: r.steps,
            ips: self.ips.len() as u32,
            countries: self.countries.len() as u32,
            devices: self.devices.len() as u32,
            users: self.users.len() as u32,
            e401: r.e401,
            e403: r.e403,
            e404: r.e404,
            e500: r.e500,
            peak: r.peak,
            gap: mean as u32,
            spread: if count > 1.0 {
                (sum / count).sqrt() as u32
            } else {
                0
            },
            usual: r.usual,
            ..Row::default()
        }
    }
}

#[derive(Default)]
struct Project {
    private: bool,
    now: HashMap<String, Track>,
    /// Quién → sus últimas horas activas y cuánto pidió en cada una
    past: HashMap<String, VecDeque<(u64, u32)>>,
    /// Día → horas de uso que sirven para aprender
    days: BTreeMap<u64, usize>,
    /// Las del último día. Con `Arc` se copian rápido para el panel: no se demora a nadie mientras tanto
    recent: VecDeque<Arc<Row>>,
    net: Option<Arc<Net>>,
    /// Los grupos, y en cuál va cada quien: su puesto en la lista, desde 1
    crowds: Arc<Vec<Crowd>>,
    place: Arc<HashMap<String, u8>>,
    changes: Vec<Change>,
    /// Alguien movió gente: hay que aprender otra vez
    stale: bool,
    /// Lo que demoró en aprender, en ms
    took: u64,
    /// Lo que ocupan los de esta hora, y el tope del proyecto, en bytes
    used: usize,
    ram: usize,
    /// Ya se leyó lo guardado
    recalled: bool,
}

pub struct Visit<'a> {
    pub app: &'a str,
    pub private: bool,
    pub ip: &'a str,
    pub who: Option<&'a Who>,
    pub uri: &'a str,
    /// Desde qué puntaje se registra, y desde cuál se rechaza
    pub log: u32,
    pub deny: Option<u32>,
    /// MB que puede ocupar el proyecto
    pub ram: u32,
}

/// Un proyecto del que hay que aprender, con lo que puede gastar.
pub struct Lessons {
    pub app: String,
    /// Porcentaje de un núcleo
    pub cpu: u32,
    pub ram: u32,
    pub hand: Hand,
}

/// Lo que salió de aprender.
pub struct Learned {
    net: Net,
    crowds: Vec<Crowd>,
    place: HashMap<String, u8>,
    changes: Vec<Change>,
    took: u64,
}

/// Alguien que se salió de lo normal.
#[derive(Debug)]
pub struct Odd {
    pub of: String,
    pub score: u32,
    pub why: Vec<Reason>,
    /// Se comparó con su grupo, no con todo el proyecto
    pub grouped: bool,
    pub deny: bool,
    /// Es la primera vez en esta hora
    pub first: bool,
}

/// Cómo terminó una petición que ya pasó por `Behavior::visit`.
pub struct End<'a> {
    pub app: &'a str,
    pub ip: &'a str,
    pub who: Option<&'a Who>,
    pub method: &'a str,
    pub uri: &'a str,
    pub device: &'a str,
    pub cc: &'a str,
    pub status: Option<u16>,
    pub stopped: bool,
    pub attack: bool,
}

/// Lo que se ve en el panel.
#[derive(Default)]
pub struct Report {
    /// Horas de uso que hay para aprender, y de cuántos días
    pub hours: usize,
    pub days: usize,
    /// De cuántas aprendió, y cuándo
    pub learned: Option<(usize, u64)>,
    pub took: u64,
    /// Bytes que ocupa ahora, más o menos
    pub used: usize,
    /// Los puntajes del último día, de a 5
    pub spread: [usize; 20],
    pub odd: Vec<Strange>,
    pub crowds: Arc<Vec<Crowd>>,
}

/// Alguien, su hora más rara y por qué.
pub struct Strange {
    pub of: String,
    pub row: Arc<Row>,
    pub score: u32,
    pub why: Vec<Reason>,
    /// Su grupo, y si se comparó con él
    pub crowd: Option<String>,
    pub grouped: bool,
}

/// Una hora de un proyecto que ya pasó.
struct Ended {
    app: String,
    hour: u64,
    tracks: HashMap<String, Track>,
}

impl Ended {
    fn rows(self) -> impl Iterator<Item = Row> {
        let Self { app, hour, tracks } = self;
        let kept = tracks
            .into_iter()
            .filter(|(_, t)| t.row.n >= FEW || t.users.len() > 1);
        kept.map(move |(of, t)| {
            let mut row = t.numbers(hour, t.row.n);
            (row.app, row.of, row.customer) = (app.clone(), of, t.row.customer);
            row
        })
    }
}

#[derive(Default)]
pub struct Behavior {
    dir: PathBuf,
    hour: u64,
    apps: HashMap<String, Project>,
    /// Los de horas que ya pasaron: se resumen por fuera de las solicitudes
    ended: Vec<Ended>,
    /// Cuándo se intentó aprender por última vez, y si va en eso
    tried: u64,
    training: bool,
}

fn hash(value: impl Hash) -> u64 {
    let mut h = DefaultHasher::new();
    value.hash(&mut h);
    h.finish()
}

/// Dice cuánto creció.
fn put(set: &mut HashSet<u64>, value: &str) -> usize {
    let new = !value.is_empty() && set.len() < MAX_SET && set.insert(hash(value));
    PER_ID * usize::from(new)
}

/// Por quién se cuenta: el usuario, si no el cliente, si no la IP.
fn subject(who: Option<&Who>, ip: &str) -> String {
    let id = |by: By| who.and_then(|w| by.id(w));
    match (id(By::User), id(By::Customer)) {
        (Some(id), _) => format!("user {id}"),
        (_, Some(id)) => format!("customer {id}"),
        _ => format!("ip {ip}"),
    }
}

/// El dato que pide una dirección (`/orders/12`, `?order_id=12`): cuál es, su ruta y su número si es uno.
fn wanted(uri: &str) -> Option<(u64, u64, Option<u64>)> {
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    let mut ids: Vec<&str> = path.split('/').filter(|s| is_id(s)).collect();
    for (key, value) in query.split('&').filter_map(|p| p.split_once('=')) {
        let low = key.to_ascii_lowercase();
        let named = low == "id" || low == "uuid" || low.ends_with("_id") || key.ends_with("Id");
        // cambian en cada petición sin que nadie pida otra cosa
        let noise = ["request", "trace", "session", "correlation"];
        if named && !value.is_empty() && !noise.iter().any(|w| low.contains(w)) {
            ids.push(value);
        }
    }
    let number = ids.last()?.parse().ok();
    let route = hash(route_of("GET", path));
    Some((hash((route, &ids)), route, number))
}

/// Sirve para aprender: sin ataques, sin rechazos y con algo de uso.
fn teaches(row: &Row) -> bool {
    row.n >= FEW && row.attacks == 0 && row.stopped == 0
}

impl Project {
    /// Lo que suele pedir en una hora activa. `None` si todavía no se sabe.
    fn usual(&self, of: &str) -> Option<u32> {
        let past = self.past.get(of).filter(|p| p.len() >= ENOUGH)?;
        let days: HashSet<u64> = past.iter().map(|(hour, _)| hour / 24).collect();
        if days.len() < ENOUGH_DAYS {
            return None;
        }
        let mut all: Vec<u32> = past.iter().map(|(_, n)| *n).collect();
        all.sort_unstable();
        Some(all[all.len() / 2].max(1))
    }

    /// La mitad de su RAM es para esta hora y lo que recuerda; la otra, para aprender.
    fn full(&self) -> bool {
        self.used >= self.ram / 4
    }

    /// Saca de una vez a la décima parte, los que llevan más tiempo quietos: buscar a uno solo cada vez demoraría a
    /// cada solicitud cuando llegan miles de IP.
    fn make_room(&mut self) {
        let mut last: Vec<u64> = self.now.values().map(|t| t.last).collect();
        let tenth = last.len() / 10;
        if last.is_empty() {
            return;
        }
        let edge = *last.select_nth_unstable(tenth).1;
        // varios pueden ser del mismo momento: ni uno más de la cuenta
        let mut left = tenth + 1;
        let used = &mut self.used;
        self.now.retain(|_, t| {
            let out = left > 0 && t.last <= edge;
            if out {
                left -= 1;
                *used = used.saturating_sub(t.weight());
            }
            !out
        });
    }

    fn track(&mut self, of: &str, at: u64) -> &mut Track {
        if !self.now.contains_key(of) {
            if self.now.len() >= MAX_TRACKS || self.full() {
                self.make_room();
            }
            let mut track = Track::default();
            track.row.usual = self.usual(of).unwrap_or(0);
            self.used += track.weight();
            self.now.insert(of.into(), track);
        }
        let track = self.now.get_mut(of).expect("recién puesto");
        track.last = at;
        track
    }

    /// Pone a cada uno en su grupo; vacío = en ninguno.
    fn put<'a>(&mut self, all: impl Iterator<Item = (&'a String, &'a str)>) {
        let spot = |to: &str| self.crowds.iter().position(|c| c.id == to);
        let going: HashMap<&String, Option<usize>> = all
            .map(|(of, to)| (of, spot(to)))
            .filter(|(of, to)| self.place.get(*of).map(|c| usize::from(*c) - 1) != *to)
            .collect();
        if going.is_empty() {
            return;
        }
        // de una sola pasada: pueden ser miles, y hay solicitudes esperando el candado
        let mut crowds = Vec::clone(&self.crowds);
        let mut taken = HashMap::new();
        for c in &mut crowds {
            for m in c.members.extract_if(.., |m| going.contains_key(&m.of)) {
                taken.insert(m.of.clone(), m);
            }
        }
        let place = Arc::make_mut(&mut self.place);
        for (of, to) in &going {
            let Some(i) = to else {
                place.remove(*of);
                continue;
            };
            place.insert((*of).clone(), *i as u8 + 1);
            let past = self.past.get(*of);
            crowds[*i].members.push(taken.remove(*of).unwrap_or(Member {
                of: (*of).clone(),
                hours: past.map_or(0, |p| p.len() as u32),
                n: past.and_then(|p| p.back()).map_or(0, |(_, n)| *n),
            }));
        }
        self.changes.retain(|c| !going.contains_key(&c.of));
        self.crowds = Arc::new(crowds);
    }

    /// Suma una hora terminada a lo que se sabe.
    fn learn(&mut self, row: Row) {
        let hour = row.at / HOUR;
        if teaches(&row) {
            *self.days.entry(row.at / DAY).or_default() += 1;
            let past = self.past.entry(row.of.clone()).or_default();
            match past.back_mut() {
                // la misma hora, partida por un reinicio
                Some((last, n)) if *last == hour => *n += row.n,
                _ => past.push_back((hour, row.n)),
            }
            if past.len() > REMEMBERED {
                past.pop_front();
            }
        }
        while self.recent.len() >= RECENT.min(self.ram / 8 / PER_ROW) {
            self.recent.pop_front();
        }
        self.recent.push_back(Arc::new(row));
    }

    fn sweep(&mut self, at: u64) {
        let since = at.saturating_sub(KEEP) / HOUR;
        let last = |p: &VecDeque<(u64, u32)>| p.back().map_or(0, |(hour, _)| *hour);
        self.past.retain(|_, p| last(p) >= since);
        let most = (2 * MAX_TRACKS).min(self.ram / 8 / PER_PERSON);
        if self.past.len() > most {
            let mut all: Vec<_> = self.past.values().map(last).collect();
            all.sort_unstable_by(|a, b| b.cmp(a));
            let oldest = all[most];
            self.past.retain(|_, p| last(p) > oldest);
        }
        self.days = self.days.split_off(&(at.saturating_sub(KEEP) / DAY));
        self.recent.retain(|r| r.at + DAY > at);
    }
}

impl Behavior {
    /// Empieza vacío: lo guardado llega después (`recall`), para no demorar el arranque.
    pub fn new(dir: &Path, at: u64) -> Self {
        Self {
            dir: dir.join("behavior"),
            hour: at / HOUR,
            ..Self::default()
        }
    }

    /// Junta lo que `recall` leyó con lo que haya pasado mientras tanto.
    pub fn restore(&mut self, app: &str, mut old: Recalled) {
        let p = self.apps.entry(app.into()).or_default();
        p.recalled = true;
        std::mem::swap(&mut p.past, &mut old.0.past);
        std::mem::swap(&mut p.days, &mut old.0.days);
        std::mem::swap(&mut p.recent, &mut old.0.recent);
        for row in std::mem::take(&mut old.0.recent) {
            p.learn(Row::clone(&row));
        }
    }

    /// Cuenta la petición, y dice si quien la hace se está saliendo de lo normal.
    pub fn visit(&mut self, v: &Visit, at: u64) -> Option<Odd> {
        self.roll(at);
        if !self.apps.contains_key(v.app) {
            self.apps.insert(v.app.into(), Project::default());
        }
        let app = self.apps.get_mut(v.app).expect("recién puesto");
        (app.private, app.ram) = (v.private, v.ram as usize * MB);
        if let Some(user) = v.who.and_then(|w| w.user_id.as_ref()) {
            let full = app.full();
            let users = &mut app.track(&format!("ip {}", v.ip), at).users;
            if !full {
                app.used += put(users, user);
            }
        }
        let of = subject(v.who, v.ip);
        app.track(&of, at);
        let full = app.full();
        let Project {
            now,
            net,
            used,
            place,
            ..
        } = app;
        let track = now.get_mut(&of).expect("recién puesto");
        track.asked += 1;
        if track.row.customer.is_none() {
            track.row.customer = v.who.and_then(|w| w.customer_id.clone());
        }
        if let Some((id, route, number)) = wanted(v.uri) {
            if let Some(n) = number {
                let next = track
                    .before
                    .is_some_and(|(r, m)| r == route && m.abs_diff(n) == 1);
                track.row.steps += u32::from(next);
                track.before = Some((route, n));
            }
            if track.ids.len() < MAX_IDS && !full && track.ids.insert(id) {
                *used += PER_ID;
            }
        }
        let mut row = track.numbers(self.hour, track.asked);
        row.of.clone_from(&of);
        let crowd = place.get(&of).map_or(0, |c| usize::from(*c));
        let (score, why, grouped) = net.as_ref()?.score(&row, crowd);
        if score > track.top {
            (track.top, track.why, track.grouped) = (score, why, grouped);
        }
        let deny = v.deny.is_some_and(|least| track.top >= least);
        if !deny && score < v.log {
            return None;
        }
        let first = !std::mem::replace(&mut track.told[usize::from(deny)], true);
        Some(Odd {
            of,
            score: track.top,
            why: track.why.clone(),
            grouped: track.grouped,
            deny,
            first,
        })
    }

    pub fn end(&mut self, e: &End, at: u64) {
        self.roll(at);
        let Some(app) = self.apps.get_mut(e.app).filter(|a| !a.private) else {
            return;
        };
        let full = app.full();
        let Project { now, used, .. } = app;
        // solo de quien pasó por `visit`: con la red apagada no se guarda nada
        let Some(t) = now.get_mut(&subject(e.who, e.ip)) else {
            return;
        };
        t.row.attacks += u32::from(e.attack);
        if e.stopped {
            t.row.stopped += 1;
            return;
        }
        t.row.n += 1;
        t.row.writes += u32::from(!["GET", "HEAD", "OPTIONS"].contains(&e.method));
        match e.status {
            Some(401) => t.row.e401 += 1,
            Some(403) => t.row.e403 += 1,
            Some(404) => t.row.e404 += 1,
            Some(500..) => t.row.e500 += 1,
            _ => {}
        }
        if !full {
            *used += put(&mut t.routes, &route_of(e.method, e.uri))
                + put(&mut t.ips, e.ip)
                + put(&mut t.countries, e.cc)
                + put(&mut t.devices, e.device);
        }
        if t.minute.0 != at / MINUTE {
            t.minute = (at / MINUTE, 0);
        }
        t.minute.1 += 1;
        t.row.peak = t.row.peak.max(t.minute.1);
        // mientras va la hora, `at` es la de la anterior
        if t.row.at > 0 {
            let gap = at.saturating_sub(t.row.at) as f64;
            let (n, mean, sum) = &mut t.gaps;
            *n += 1.0;
            let off = gap - *mean;
            *mean += off / *n;
            *sum += off * (gap - *mean);
        }
        t.row.at = at;
    }

    /// Al cambiar la hora se empieza de cero. Le toca a una solicitud: solo se apartan, sin mirarlos.
    fn roll(&mut self, at: u64) {
        if at / HOUR != self.hour {
            self.close();
            self.hour = at / HOUR;
        }
    }

    fn close(&mut self) {
        for (id, app) in &mut self.apps {
            app.used = 0;
            let tracks = std::mem::take(&mut app.now);
            if !app.private && !tracks.is_empty() {
                self.ended.push(Ended {
                    app: id.clone(),
                    hour: self.hour,
                    tracks,
                });
            }
        }
    }

    /// Las horas que falta resumir. Al apagar, también la que va por la mitad.
    fn take(&mut self, at: u64, stop: bool) -> Vec<Ended> {
        self.roll(at);
        if stop {
            self.close();
        }
        std::mem::take(&mut self.ended)
    }

    pub fn dir(&self) -> PathBuf {
        self.dir.clone()
    }

    /// ¿Toca aprender? Al arrancar, cada hora mientras a alguno le falte, y después una vez al día. Quien lo pregunta
    /// lo hace, y al terminar llama a `rest`.
    pub fn due(&mut self, at: u64) -> bool {
        let wait = if self.apps.values().any(|a| a.stale) {
            // no a cada clic: seguro va a mover a varios
            MINUTE / 2
        } else if self.apps.values().any(|a| a.net.is_none()) {
            HOUR
        } else {
            DAY
        };
        let due = !self.training && at.saturating_sub(self.tried) >= wait;
        if due {
            (self.tried, self.training) = (at, true);
        }
        due
    }

    /// ¿Falta leer lo guardado de este proyecto? ¿Y aprender, o ya lo hizo hoy?
    pub fn lacks(&mut self, app: &str, at: u64) -> (bool, bool) {
        let Some(p) = self.apps.get_mut(app) else {
            return (true, true);
        };
        let stale = std::mem::take(&mut p.stale);
        let net = p.net.as_ref();
        (
            !p.recalled,
            stale || net.is_none_or(|n| at.saturating_sub(n.at) >= DAY),
        )
    }

    pub fn rest(&mut self) {
        self.training = false;
    }

    /// `moved` es lo puesto a mano hasta ahora: pudo cambiar mientras aprendía.
    pub fn learned(&mut self, app: &str, new: Learned, moved: &BTreeMap<String, String>) {
        let p = self.apps.entry(app.into()).or_default();
        p.place = Arc::new(new.place);
        (p.net, p.took) = (Some(Arc::new(new.net)), new.took);
        (p.crowds, p.changes) = (Arc::new(new.crowds), new.changes);
        p.put(moved.iter().map(|(of, to)| (of, to.as_str())));
    }

    /// Mueve gente ya mismo; lo común de cada grupo se vuelve a aprender en un rato. `None` = que decida el sistema.
    pub fn put(&mut self, app: &str, who: &[String], to: Option<&str>) {
        let Some(p) = self.apps.get_mut(app) else {
            return;
        };
        p.stale = true;
        if let Some(to) = to {
            p.put(who.iter().map(|of| (of, to)));
        }
    }

    pub fn has_crowd(&self, app: &str, id: &str) -> bool {
        let app = self.apps.get(app);
        app.is_some_and(|a| a.crowds.iter().any(|c| c.id == id))
    }

    /// Los grupos, quién cambió solo de uno a otro, y quienes no están en ninguno.
    pub fn crowds(&self, app: &str) -> (Arc<Vec<Crowd>>, Vec<Change>, Vec<Member>) {
        let Some(p) = self.apps.get(app) else {
            return Default::default();
        };
        let loose = p.past.iter().filter(|(of, _)| !p.place.contains_key(*of));
        let loose = loose.map(|(of, past)| Member {
            of: of.clone(),
            hours: past.len() as u32,
            n: past.back().map_or(0, |(_, n)| *n),
        });
        (p.crowds.clone(), p.changes.clone(), loose.collect())
    }

    pub fn knows(&self, app: &str) -> bool {
        self.apps.get(app).is_some_and(|a| a.net.is_some())
    }

    /// Una copia de lo que hace falta para `Snapshot::report`: puntuar miles de horas no puede tener a nadie esperando.
    pub fn snapshot(&self, app: &str) -> Snapshot {
        let Some(app) = self.apps.get(app) else {
            return Snapshot::default();
        };
        let live = app.now.iter().filter(|(_, t)| t.asked >= neural::FEW);
        let live = live.map(|(of, t)| {
            Arc::new(Row {
                of: of.clone(),
                ..t.numbers(self.hour, t.asked)
            })
        });
        Snapshot {
            hours: app.days.values().sum(),
            days: app.days.len(),
            net: app.net.clone(),
            took: app.took,
            used: app.used
                + app.recent.len() * PER_ROW
                + app.past.len() * PER_PERSON
                + app.place.len() * PER_MEMBER,
            crowds: app.crowds.clone(),
            place: app.place.clone(),
            rows: app.recent.iter().cloned().chain(live).collect(),
        }
    }
}

#[derive(Default)]
pub struct Snapshot {
    hours: usize,
    days: usize,
    net: Option<Arc<Net>>,
    took: u64,
    used: usize,
    rows: Vec<Arc<Row>>,
    crowds: Arc<Vec<Crowd>>,
    place: Arc<HashMap<String, u8>>,
}

impl Snapshot {
    /// Cómo va un proyecto y quién ha sido lo más raro en un día.
    pub fn report(self) -> Report {
        let mut all = Report {
            hours: self.hours,
            days: self.days,
            took: self.took,
            used: self.used,
            crowds: self.crowds.clone(),
            ..Report::default()
        };
        let Some(net) = self.net else {
            return all;
        };
        all.learned = Some((net.rows, net.at));
        let mut top = HashMap::<String, Strange>::new();
        for row in self.rows {
            if row.n < neural::FEW {
                continue;
            }
            let crowd = self.place.get(&row.of).map_or(0, |c| usize::from(*c));
            let (score, why, grouped) = net.score(&row, crowd);
            all.spread[(score as usize / 5).min(19)] += 1;
            if top.get(&row.of).is_none_or(|o| score > o.score) {
                let crowd = crowd.checked_sub(1).and_then(|c| self.crowds.get(c));
                let odd = Strange {
                    of: row.of.clone(),
                    row,
                    score,
                    why,
                    crowd: crowd.map(|c| c.id.clone()),
                    grouped,
                };
                top.insert(odd.of.clone(), odd);
            }
        }
        all.odd = top.into_values().collect();
        all.odd.sort_by_key(|o| std::cmp::Reverse(o.score));
        all
    }
}

/// Lo que se sabía de un proyecto antes de reiniciar.
pub struct Recalled(Project);

/// Cada hora guardada de un proyecto, de la más vieja a la más nueva, sin pasarse de la CPU.
fn each(dir: &Path, app: &str, pace: &mut Pace, mut row: impl FnMut(Row)) {
    let mut files = days(dir);
    files.sort();
    // sin leerlo del todo se sabe si es de este proyecto
    let mine = format!("\"app\":{}", serde_json::json!(app));
    for (_, path) in files {
        let Ok(file) = fs::File::open(path) else {
            continue;
        };
        for line in BufReader::new(file).lines().map_while(Result::ok) {
            if line.contains(&mine)
                && let Ok(found) = serde_json::from_str::<Row>(&line)
                && found.app == app
            {
                row(found);
            }
            pace.breathe();
        }
    }
}

/// Lee lo guardado de un proyecto.
pub fn recall(dir: &Path, of: &Lessons, at: u64) -> Recalled {
    let mut p = Project {
        ram: of.ram as usize * MB,
        ..Project::default()
    };
    each(dir, &of.app, &mut Pace::new(of.cpu), |row| p.learn(row));
    p.sweep(at);
    Recalled(p)
}

/// Aprende de un proyecto con la CPU y la RAM que le tocan: arma los grupos, y después qué es normal en cada uno. Va en
/// su propio hilo (`polite`).
pub fn study(dir: &Path, of: &Lessons, at: u64) -> Option<Learned> {
    let begin = Instant::now();
    let mut pace = Pace::new(of.cpu);
    let ram = of.ram as usize * MB;
    let most = LESSONS.min(ram * 3 / 8 / PER_LESSON);
    let crowd = (2 * MAX_TRACKS).min(ram / 8 / PER_PROFILE);
    // al llenarse, la más nueva va encima de la más vieja
    let (mut data, mut next) = (Vec::<Lesson>::new(), 0);
    let mut days = HashSet::new();
    // cada uno con su número, que va marcado en sus horas hasta saber su grupo
    let mut people = HashMap::<String, Profile>::new();
    let mut numbers = HashMap::<String, usize>::new();
    each(dir, &of.app, &mut pace, |row| {
        if !teaches(&row) {
            return;
        }
        days.insert(row.at / DAY);
        let mut lesson = neural::lesson(&row);
        if people.contains_key(&row.of) || people.len() < crowd {
            let number = numbers.len() + 1;
            let number = *numbers.entry(row.of.clone()).or_insert(number);
            neural::set_mark(&mut lesson, number);
            let habits = neural::habits(&lesson);
            people.entry(row.of.clone()).or_default().add(&row, &habits);
        }
        if data.len() < most {
            data.push(lesson);
        } else {
            data[next] = lesson;
            next = (next + 1) % most;
        }
    });
    if days.len() < neural::ENOUGH_DAYS || data.len() < neural::ENOUGH {
        return None;
    }
    let path = dir.join("crowds.json");
    let saved = fs::read(&path).ok();
    let mut saved: HashMap<String, Before> = saved
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let before = saved.remove(&of.app).unwrap_or_default();
    let (crowds, after) = crowds::arrange(&people, before, &of.hand, at, &mut pace);
    drop(people);
    let changes = after.changes.clone();
    saved.insert(of.app.clone(), after);
    // sin guardarlos se aprende igual: mañana salen con otro id
    if let Err(e) = serde_json::to_vec(&saved).map(|b| replace(&path, &b)) {
        eprintln!("{{\"level\":\"error\",\"msg\":\"grupos: {e}\"}}");
    }
    let mut place = vec![0; numbers.len() + 1];
    for (i, c) in crowds.iter().enumerate() {
        for m in &c.members {
            if let Some(n) = numbers.get(&m.of) {
                place[*n] = i + 1;
            }
        }
    }
    for lesson in &mut data {
        let crowd = place[neural::mark(lesson)];
        neural::set_mark(lesson, crowd);
    }
    drop(numbers);
    let of_each = crowds.iter().enumerate().flat_map(|(i, c)| {
        let all = c.members.iter();
        all.map(move |m| (m.of.clone(), i as u8 + 1))
    });
    let place = of_each.collect();
    let net = Net::train(&mut data, crowds.len(), at, &mut pace)?;
    Some(Learned {
        net,
        crowds,
        place,
        changes,
        took: begin.elapsed().as_millis() as u64,
    })
}

/// Quita los archivos de más de 30 días.
pub fn clean(dir: &Path, at: u64) {
    for (day, path) in days(dir) {
        if day < at.saturating_sub(KEEP) / DAY {
            let _ = fs::remove_file(path);
        }
    }
}

/// Este hilo solo usa la CPU que nadie más quiere.
pub fn polite() {
    #[cfg(target_os = "linux")]
    // SAFETY: solo cambia la prioridad del hilo que llama, y no toca memoria
    unsafe {
        libc::setpriority(libc::PRIO_PROCESS, 0, 19);
    }
}

/// Resume las horas que ya pasaron, las suma a lo que se sabe y las guarda. El candado se suelta entre cada poco: las
/// solicitudes también lo necesitan.
pub fn settle(shared: &Mutex<Behavior>, at: u64, stop: bool) -> std::io::Result<()> {
    let lock = || shared.lock().unwrap_or_else(PoisonError::into_inner);
    let (dir, ended) = {
        let mut b = lock();
        (b.dir(), b.take(at, stop))
    };
    let mut rows = vec![];
    for e in ended {
        let app = e.app.clone();
        let mine: Vec<Row> = e.rows().collect();
        for some in mine.chunks(100) {
            let copies = some.to_vec();
            let mut b = lock();
            let p = b.apps.entry(app.clone()).or_default();
            copies.into_iter().for_each(|row| p.learn(row));
        }
        lock().apps.entry(app).or_default().sweep(at);
        rows.extend(mine);
    }
    save(&dir, rows)
}

/// Los archivos que hay, por día.
fn days(dir: &Path) -> Vec<(u64, PathBuf)> {
    let files = fs::read_dir(dir).into_iter().flatten().flatten();
    files
        .filter_map(|f| {
            let path = f.path();
            let day = path.file_name()?.to_str()?.strip_suffix(".jsonl")?;
            Some((day.parse().ok()?, path))
        })
        .collect()
}

/// Agrega los renglones al archivo de su día.
pub fn save(dir: &Path, mut rows: Vec<Row>) -> std::io::Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    fs::create_dir_all(dir)?;
    rows.sort_by_key(|r| std::cmp::Reverse(r.n + r.ids + r.users));
    let mut texts = BTreeMap::<u64, Vec<u8>>::new();
    for row in &rows {
        let day = row.at / DAY;
        let path = dir.join(format!("{day}.jsonl"));
        let text = texts.entry(day).or_default();
        let line = serde_json::to_vec(row)?;
        let used = fs::metadata(path).map_or(0, |m| m.len());
        if used + (text.len() + line.len()) as u64 >= MAX_DAY {
            continue;
        }
        text.extend(line);
        text.push(b'\n');
    }
    for (day, text) in texts {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(format!("{day}.jsonl")))?;
        file.write_all(&text)?;
    }
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    const START: u64 = 20_000 * DAY;

    fn who(user: &str) -> Who {
        Who {
            user_id: Some(user.into()),
            customer_id: Some("c".into()),
            ..Who::default()
        }
    }

    fn go(b: &mut Behavior, user: &str, uri: &str, deny: Option<u32>, at: u64) -> Option<Odd> {
        let who = who(user);
        let who = (!user.is_empty()).then_some(&who);
        let ip = "1.1.1.1";
        let v = Visit {
            app: "a",
            private: false,
            ip,
            who,
            uri,
            log: 90,
            deny,
            ram: 32,
        };
        let found = b.visit(&v, at);
        let e = End {
            app: "a",
            ip,
            who,
            method: "GET",
            uri,
            device: "Computador",
            cc: "CO",
            status: Some(200),
            stopped: found.as_ref().is_some_and(|o| o.deny),
            attack: false,
        };
        b.end(&e, at);
        found
    }

    #[test]
    fn el_dato_que_pide() {
        let id = |uri| wanted(uri).map(|w| w.0);
        assert_eq!(id("/orders"), None);
        assert_eq!(id("/?page=2&valid=1&request_id=9"), None);
        assert_ne!(id("/orders/1"), id("/orders/2"));
        assert_ne!(id("/orders/1"), id("/users/1"));
        assert_ne!(id("/orders?order_id=1"), id("/orders?order_id=2"));
        assert_eq!(id("/orders/1?page=1"), id("/orders/1?page=2"));
    }

    /// Una red sin grupos.
    pub fn plain(net: Net) -> Learned {
        Learned {
            net,
            crowds: vec![],
            place: HashMap::new(),
            changes: vec![],
            took: 0,
        }
    }

    fn lessons() -> Lessons {
        Lessons {
            app: "a".into(),
            cpu: 100,
            ram: 32,
            hand: Hand::default(),
        }
    }

    /// Lo que se resume al cerrar la hora.
    fn ended(b: &mut Behavior, at: u64) -> Vec<Row> {
        b.take(at, false)
            .into_iter()
            .flat_map(Ended::rows)
            .collect()
    }

    #[test]
    fn aprende_guarda_y_senala() {
        let dir = std::env::temp_dir().join(format!("waf-behavior-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut b = Behavior::new(&dir, START);
        let rows = |app: &str| -> Vec<Row> {
            let all = neural::tests::normal(600, 5).into_iter();
            all.map(|r| Row {
                app: app.into(),
                ..r
            })
            .collect()
        };
        let now = START + 14 * DAY;
        save(&b.dir(), rows("a")).unwrap();
        save(&b.dir(), rows("otro")).unwrap();
        // todavía no ha aprendido: solo cuenta
        for i in 0..200 {
            assert!(go(&mut b, "u", &format!("/o/{i}"), Some(97), now).is_none());
        }
        let mut b = Behavior::new(&dir, now);
        assert!(b.due(now) && !b.due(now));
        assert_eq!(b.lacks("a", now), (true, true));
        b.restore("a", recall(&b.dir(), &lessons(), now));
        let report = b.snapshot("a").report();
        assert_eq!((report.hours, report.days), (600, 14));
        assert!(report.learned.is_none());
        let new = study(&b.dir(), &lessons(), now).unwrap();
        b.learned("a", new, &BTreeMap::new());
        b.rest();
        assert_eq!(b.snapshot("a").report().learned, Some((600, now)));
        assert_eq!(b.lacks("a", now + HOUR), (false, false));
        assert_eq!(b.lacks("a", now + DAY), (false, true));
        assert!(!b.due(now + HOUR) && b.due(now + DAY));

        // uso común: nada
        for i in 0..60 {
            let at = now + i * 40_000 + (i % 7) * 9_000;
            assert!(
                go(
                    &mut b,
                    "ana",
                    &format!("/r{}/{}", i % 12, i % 4),
                    Some(97),
                    at
                )
                .is_none()
            );
        }
        // recorre facturas en orden: primero se registra y después se rechaza
        let mut seen = vec![];
        for i in 0..900 {
            if let Some(o) = go(
                &mut b,
                "leo",
                &format!("/facturas/{i}"),
                Some(97),
                now + i * 1_000,
            ) && o.first
            {
                seen.push((o.deny, neural::told(o.score, &o.why, o.grouped)));
            }
        }
        println!("{seen:?}");
        assert!(
            seen.len() <= 2 && seen.last().is_some_and(|s| s.0),
            "{seen:?}"
        );
        assert!(seen.iter().all(|s| s.1.contains("datos")), "{seen:?}");
        // sigue rechazado lo que queda de la hora, y los demás no
        assert!(
            go(&mut b, "leo", "/", Some(97), now + 3_000_000)
                .unwrap()
                .deny
        );
        assert!(go(&mut b, "ana", "/", Some(97), now + 3_000_000).is_none());
        // si se deja de rechazar, no se rechaza
        assert!(!go(&mut b, "leo", "/", None, now + 3_000_000).is_some_and(|o| o.deny));
        let report = b.snapshot("a").report();
        assert_eq!(report.odd[0].of, "user leo");
        // a la hora siguiente empieza de nuevo, y esa hora no enseña
        assert!(go(&mut b, "leo", "/", Some(97), now + HOUR).is_none());
        let closed = ended(&mut b, now + HOUR);
        let leo = closed.iter().find(|r| r.of == "user leo").unwrap();
        assert!(leo.stopped > 0 && !teaches(leo) && leo.steps > 100);
        assert_eq!(leo.customer.as_deref(), Some("c"));
        assert!(closed.iter().any(|r| r.of == "ip 1.1.1.1" && r.users == 2));
        // lo viejo se borra
        let later = now + 40 * DAY;
        clean(&b.dir(), later);
        assert_eq!(days(&b.dir()).len(), 0);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn grupos_y_moverse_entre_ellos() {
        let dir = std::env::temp_dir().join(format!("waf-crowds-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let rows = neural::tests::people(100, 14, 5).into_iter();
        let rows = rows.map(|r| Row {
            app: "a".into(),
            ..r
        });
        save(&dir, rows.collect()).unwrap();
        let now = START + 14 * DAY;
        let mut b = Behavior::new(&dir, now);
        let mut of = lessons();
        b.learned("a", study(&dir, &of, now).unwrap(), &BTreeMap::new());
        let (crowds, _, _) = b.crowds("a");
        assert_eq!(crowds.len(), 3);
        let place = |b: &Behavior, of: &str| {
            let p = &b.apps["a"];
            p.place
                .get(of)
                .map(|c| p.crowds[usize::from(*c) - 1].id.clone())
        };
        let (looks, works) = (place(&b, "user 0").unwrap(), place(&b, "user 7").unwrap());
        assert_ne!(looks, works);
        // moverlo vale ya, y se vuelve a aprender
        b.put("a", &["user 0".into(), "user 2".into()], Some(&works));
        b.put("a", &["user 1".into()], Some(""));
        assert_eq!(place(&b, "user 0"), Some(works.clone()));
        assert_eq!(place(&b, "user 1"), None);
        assert_eq!(b.lacks("a", now), (true, true));
        assert_eq!(b.lacks("a", now), (true, false));
        // y después de aprender sigue ahí; lo que se movió mientras tanto también
        of.hand.moved.insert("user 0".into(), works.clone());
        let new = study(&dir, &of, now).unwrap();
        of.hand.moved.insert("user 1".into(), String::new());
        b.learned("a", new, &of.hand.moved);
        assert_eq!(place(&b, "user 0"), Some(works.clone()));
        assert_eq!(place(&b, "user 1"), None);
        assert_eq!(place(&b, "user 2"), Some(looks));
        let sum: usize = b.crowds("a").0.iter().map(|c| c.members.len()).sum();
        assert_eq!((sum, b.apps["a"].place.len()), (99, 99));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cuanto_suele_pedir_alguien() {
        let mut p = Project {
            ram: 32 * MB,
            ..Project::default()
        };
        let row = |hour: u64, n| Row {
            at: START + hour * HOUR,
            of: "user u".into(),
            n,
            ..Row::default()
        };
        for h in 0..23 {
            p.learn(row(h * 3, 100));
        }
        assert_eq!(p.usual("user u"), None);
        p.learn(row(70, 5000));
        assert_eq!(p.usual("user u"), Some(100));
    }

    #[test]
    fn de_uno_privado_no_se_guarda_nada() {
        let mut b = Behavior::default();
        for i in 0..50 {
            let v = Visit {
                app: "a",
                private: true,
                ip: "1.1.1.1",
                who: None,
                uri: &format!("/o/{i}"),
                log: 90,
                deny: None,
                ram: 32,
            };
            b.visit(&v, START);
        }
        b.close();
        assert!(b.ended.is_empty());
    }

    #[test]
    fn no_crece_sin_fin() {
        let mut b = Behavior::default();
        for i in 0..MAX_TRACKS as u64 + 50 {
            go(&mut b, &i.to_string(), "/", None, START + i);
        }
        let len = b.apps["a"].now.len();
        assert!(len <= MAX_TRACKS && len > MAX_TRACKS / 2, "{len}");
        for i in 0..MAX_IDS + 50 {
            go(&mut b, "u", &format!("/o/{i}"), None, START + HOUR / 2);
        }
        assert_eq!(b.apps["a"].now["user u"].ids.len(), MAX_IDS);
    }

    /// Cuánto tiene pedido este hilo, para medir de verdad.
    struct Counting;
    thread_local!(static HELD: std::cell::Cell<isize> = const { std::cell::Cell::new(0) });
    thread_local!(static MOST: std::cell::Cell<isize> = const { std::cell::Cell::new(0) });
    // SAFETY: todo se lo pasa al del sistema; aquí solo se suma
    unsafe impl std::alloc::GlobalAlloc for Counting {
        unsafe fn alloc(&self, l: std::alloc::Layout) -> *mut u8 {
            let _ = HELD.try_with(|h| {
                h.set(h.get() + l.size() as isize);
                let _ = MOST.try_with(|m| m.set(m.get().max(h.get())));
            });
            unsafe { std::alloc::System.alloc(l) }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: std::alloc::Layout) {
            let _ = HELD.try_with(|h| h.set(h.get() - l.size() as isize));
            unsafe { std::alloc::System.dealloc(p, l) }
        }
    }
    #[global_allocator]
    static COUNTING: Counting = Counting;

    #[test]
    fn respeta_la_ram() {
        for ram in [8u32, 32] {
            let before = HELD.get();
            let mut b = Behavior::default();
            // horas llenas de gente distinta que abre muchos datos, lo peor que puede llegar
            for hour in 0..3u64 {
                for i in 0..30_000u64 {
                    let who = who(&format!("{}", i / 10 + hour * 3_000));
                    let uri = format!("/o{}/{i}", i % 50);
                    let v = Visit {
                        app: "a",
                        private: false,
                        ip: &format!("10.0.{}.{}", i % 200, i % 251),
                        who: Some(&who),
                        uri: &uri,
                        log: 90,
                        deny: None,
                        ram,
                    };
                    b.visit(&v, START + hour * HOUR + i);
                    let e = End {
                        app: "a",
                        ip: v.ip,
                        who: v.who,
                        method: "GET",
                        uri: &uri,
                        device: "Computador",
                        cc: "CO",
                        status: Some(200),
                        stopped: false,
                        attack: false,
                    };
                    b.end(&e, START + hour * HOUR + i);
                    let held = (HELD.get() - before) as usize;
                    assert!(held < ram as usize * MB / 2, "{ram} MB: {held}");
                }
                let shared = b.take(START + (hour + 1) * HOUR, false);
                for row in shared.into_iter().flat_map(Ended::rows) {
                    let row = Row { n: 50, ..row };
                    b.apps.get_mut("a").unwrap().learn(row);
                }
                b.apps
                    .get_mut("a")
                    .unwrap()
                    .sweep(START + (hour + 1) * HOUR);
            }
            let held = (HELD.get() - before) as usize;
            let said = b.snapshot("a").report().used;
            println!("{ram} MB: ocupa {held}, dice {said}");
            assert!(said * 2 > held, "{ram} MB: ocupa {held} y dice {said}");
        }
    }

    #[test]
    fn respeta_la_ram_al_aprender() {
        let dir = std::env::temp_dir().join(format!("waf-lessons-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let rows = neural::tests::normal(15_000, 5).into_iter();
        let rows = rows.map(|r| Row {
            app: "a".into(),
            ..r
        });
        save(&dir, rows.collect()).unwrap();
        for ram in [8u32, 32] {
            let before = HELD.get();
            MOST.set(before);
            let of = Lessons { ram, ..lessons() };
            let net = study(&dir, &of, START + 14 * DAY).unwrap().net;
            let most = (MOST.get() - before) as usize;
            println!("{ram} MB: aprendió de {} con {most}", net.rows);
            assert!(net.rows > 5_000 && most < ram as usize * MB / 2);
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}
