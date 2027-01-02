//! Qué pasa por el WAF: tráfico, errores, rutas y lo que va entrando ahora. Aparte de `store` y con su propio candado:
//! si se pierde no afecta la protección. Se copia a `stats.json` cada minuto.

use crate::accounts::{Accounts, By, Visit};
use crate::activity::{Audit, Capture, is_of};
use crate::geo::Place;
use crate::identity::Who;
use crate::ip;
use crate::store::{DAY, HOUR, MINUTE, now};
use crate::usage::{self, Person};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap, VecDeque},
    fs,
    io::{BufRead, BufReader, BufWriter, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

/// Lo de las últimas 24 h, en tramos de 10 minutos; lo demás, por día.
const SLICE: u64 = 10 * MINUTE;
/// Peticiones de cada proyecto, en memoria: donde buscan Stream y los filtros de Tráfico. Las de la última media hora
/// y, si son pocas, las que hubo antes. Con muchísimo tráfico manda `MAX_LIVE`, la suma de todos (unos 150 MB).
const RECENT: u64 = 30 * MINUTE;
const LIVE: usize = 10_000;
const MAX_LIVE: usize = 200_000;
const FAILURES: usize = 200;
/// Hasta cuántas se miran para decir quién usó una ruta.
const LOOKED: usize = 20_000;
/// Rutas e IP distintas que guarda cada tramo: un escáner inventa miles.
const MAX_ROUTES: usize = 400;
const MAX_IPS: usize = 1000;
const MAX_SPOTS: usize = 500;
/// Hasta cuántos milisegundos cuenta cada casilla; la última es todo lo demás.
const BOUNDS: [u64; 11] = [10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10_000, 30_000];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Perf {
    pub requests: u64,
    pub stopped: u64,
    pub attacks: u64,
    /// Lo que respondió la app: 2xx, 3xx, 4xx, 5xx
    pub status: [u64; 4],
    pub ms: u64,
    pub times: [u64; 12],
}

impl Perf {
    pub fn add(&mut self, o: &Perf) {
        self.requests += o.requests;
        self.stopped += o.stopped;
        self.attacks += o.attacks;
        self.ms += o.ms;
        for (a, b) in self.status.iter_mut().zip(o.status) {
            *a += b;
        }
        for (a, b) in self.times.iter_mut().zip(o.times) {
            *a += b;
        }
    }

    /// El tiempo que no pasa el `share` más rápido (0.95 = p95), interpolado dentro de su casilla.
    pub fn quantile(&self, share: f64) -> Option<u64> {
        let total: u64 = self.times.iter().sum();
        let mut left = (total as f64 * share).ceil();
        for (i, n) in self.times.iter().enumerate() {
            if *n > 0 && left <= *n as f64 {
                let low = if i == 0 { 0 } else { BOUNDS[i - 1] };
                let high = BOUNDS.get(i).copied().unwrap_or(low);
                return Some(low + ((high - low) as f64 * left / *n as f64) as u64);
            }
            left -= *n as f64;
        }
        None
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RouteCount {
    pub n: u64,
    pub bad: u64,
    pub errors: u64,
    pub ms: u64,
    pub timed: u64,
    pub max: u64,
    pub last: u64,
    /// Qué contesta (`format_of`) y cuántas veces
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub sends: BTreeMap<String, u64>,
}

impl RouteCount {
    /// Lo que más contesta.
    pub fn format(&self) -> Option<&str> {
        let most = self.sends.iter().max_by_key(|(_, n)| **n);
        most.map(|(k, _)| k.as_str())
    }
}

/// Un lugar desde donde llega tráfico.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Spot {
    pub lat: f64,
    pub lon: f64,
    pub cc: String,
    pub city: String,
    pub n: u64,
    /// Ataques y lo rechazado
    pub bad: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Slice {
    pub spots: HashMap<String, Spot>,
    pub routes: HashMap<String, RouteCount>,
    pub ips: HashMap<String, u64>,
    pub clients: HashMap<String, u64>,
}

impl Slice {
    fn add(&mut self, o: &Slice) {
        for (k, r) in &o.routes {
            let mine = self.routes.entry(k.clone()).or_default();
            mine.n += r.n;
            mine.bad += r.bad;
            mine.errors += r.errors;
            mine.ms += r.ms;
            mine.timed += r.timed;
            mine.max = mine.max.max(r.max);
            mine.last = mine.last.max(r.last);
            for (k, n) in &r.sends {
                *mine.sends.entry(k.clone()).or_default() += n;
            }
        }
        for (k, spot) in &o.spots {
            let mine = self.spots.entry(k.clone()).or_insert_with(|| Spot {
                n: 0,
                bad: 0,
                ..spot.clone()
            });
            mine.n += spot.n;
            mine.bad += spot.bad;
        }
        for (mine, other) in [(&mut self.ips, &o.ips), (&mut self.clients, &o.clients)] {
            for (k, n) in other {
                *mine.entry(k.clone()).or_default() += n;
            }
        }
    }
}

/// Cómo quedó una petición en el WAF.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Seen {
    /// clean · trusted · attack · blocked · flood · closed
    pub tag: Cow<'static, str>,
    pub kind: String,
    pub rule: String,
    pub sample: String,
    /// El WAF la rechazó
    pub stopped: bool,
}

impl Seen {
    pub fn plain(tag: &'static str, stopped: bool) -> Self {
        Self {
            tag: tag.into(),
            stopped,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Live {
    pub id: u64,
    pub at: u64,
    pub ip: String,
    pub method: String,
    pub url: String,
    pub agent: String,
    /// `None` en los sitios estáticos: responde nginx y el WAF no lo ve
    pub status: Option<u16>,
    pub ms: Option<u64>,
    pub place: Option<Place>,
    /// De quién era la sesión, si se sabe
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub who: Option<Arc<Who>>,
    #[serde(flatten)]
    pub seen: Seen,
}

/// Una petición y el proyecto que la recibió.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Step {
    pub app: String,
    #[serde(flatten)]
    pub live: Live,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Failure {
    pub at: u64,
    pub ip: String,
    pub method: String,
    pub url: String,
    pub status: u16,
    pub ms: u64,
}

type Series<T> = BTreeMap<u64, HashMap<String, T>>;

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Stats {
    #[serde(skip)]
    path: PathBuf,
    minutes: Series<Perf>,
    hours: Series<Perf>,
    slices: Series<Slice>,
    days: Series<Slice>,
    failures: HashMap<String, VecDeque<Failure>>,
    pub accounts: Accounts,
    #[serde(skip)]
    live: HashMap<String, VecDeque<Live>>,
    #[serde(skip)]
    next: u64,
}

/// Un filtro del panel: vacío deja pasar todo; con varios, uno por renglón, basta con uno.
pub fn among(wanted: &str, value: &str) -> bool {
    wanted.is_empty() || wanted.split('\n').any(|w| w == value)
}

/// Lo que se busca entre las últimas peticiones; vacío = todo. País, equipo, cliente y usuario pueden ser varios (`among`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Find {
    /// Parte de la IP, de la URL, del navegador o de la cuenta
    pub q: String,
    pub ip: String,
    pub cc: String,
    pub device: String,
    /// El `customerId` que dio la app
    pub customer: String,
    pub user: String,
    /// Como la nombra `route_of`
    pub route: String,
    /// `bad` = lo sospechoso o rechazado · `errors` = respondió 4xx o 5xx
    pub show: String,
}

impl Find {
    fn fits(&self, l: &Live) -> bool {
        let is = |wanted: &str, value: &str| wanted.is_empty() || wanted == value;
        let whose = |by: By, id: &String| {
            let own = l.who.as_ref().and_then(|w| by.id(w));
            id.is_empty() || own.is_some_and(|own| among(id, own))
        };
        let q = self.q.trim().to_lowercase();
        // una VPN que solo se registra es una visita normal
        let bad = l.seen.stopped || !["clean", "trusted", "origin"].contains(&&*l.seen.tag);
        is(&self.ip, &l.ip)
            && whose(By::Customer, &self.customer)
            && whose(By::User, &self.user)
            && among(&self.cc, l.place.as_ref().map_or("", |p| &p.cc))
            && among(&self.device, device_of(&l.agent))
            && (self.route.is_empty() || self.route == route_of(&l.method, &l.url))
            && (q.is_empty()
                || l.ip.contains(&q)
                || l.url.to_lowercase().contains(&q)
                || l.agent.to_lowercase().contains(&q)
                || l.who.as_ref().is_some_and(|w| w.has(&q)))
            && match self.show.as_str() {
                "bad" => bad,
                "good" => !bad,
                "errors" => l.status.is_some_and(|s| s >= 400) && !l.seen.stopped,
                _ => true,
            }
    }
}

pub struct Done<'a> {
    pub app: &'a str,
    pub ip: String,
    pub method: &'a str,
    pub uri: &'a str,
    pub agent: &'a str,
    pub status: Option<u16>,
    pub ms: Option<u64>,
    pub place: Option<Place>,
    pub who: Option<Arc<Who>>,
    /// Lo que contestó la app (`format_of`)
    pub sends: Option<&'static str>,
    pub seen: Seen,
}

impl Stats {
    /// Un archivo ilegible se empieza de cero: son cifras, no protección.
    pub fn open(dir: &Path) -> Self {
        let path = dir.join("stats.json");
        let mut stats: Self = fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        stats.path = path;
        // los ids siguen subiendo tras reiniciar: un panel abierto no se queda esperando
        stats.next = now() * 1000;
        stats.recall();
        stats
    }

    fn recent_path(&self) -> PathBuf {
        self.path.with_file_name("recent.jsonl")
    }

    /// Lo reciente vive en memoria; al apagar se escribe, para que un deploy no lo borre.
    pub fn save_recent(&self) -> std::io::Result<()> {
        let temp = self.recent_path().with_extension("tmp");
        let mut out = BufWriter::new(fs::File::create(&temp)?);
        for (app, list) in &self.live {
            for live in list {
                let step = Step {
                    app: app.clone(),
                    live: live.clone(),
                };
                serde_json::to_writer(&mut out, &step)?;
                out.write_all(b"\n")?;
            }
        }
        out.flush()?;
        fs::rename(temp, self.recent_path())
    }

    fn recall(&mut self) {
        let Ok(file) = fs::File::open(self.recent_path()) else {
            return;
        };
        for line in BufReader::new(file).lines().map_while(Result::ok) {
            if let Ok(step) = serde_json::from_str::<Step>(&line) {
                self.live.entry(step.app).or_default().push_back(step.live);
            }
        }
    }

    /// Lo que hicieron estas redes, en cualquier proyecto, sin lo que ya se rechazó por estar bloqueadas.
    pub fn activity(&self, audits: &[Audit]) -> Vec<Capture> {
        let mut found: Vec<Vec<(&String, &Live)>> = vec![vec![]; audits.len()];
        let mut single = HashMap::<String, Vec<usize>>::new();
        let mut ranges = vec![];
        for (i, Audit { net, .. }) in audits.iter().enumerate() {
            if ip::is_single(net) {
                single.entry(ip::show(net)).or_default().push(i);
            } else {
                ranges.push(i);
            }
        }
        for (app, list) in &self.live {
            for l in list {
                if l.ip.is_empty() || l.seen.tag == "blocked" {
                    continue;
                }
                let mine = single.get(&l.ip).into_iter().flatten().copied();
                let wide = ranges
                    .iter()
                    .copied()
                    .filter(|i| is_of(&audits[*i].net, &l.ip));
                for i in mine.chain(wide) {
                    found[i].push((app, l));
                }
            }
        }
        let captures = audits.iter().zip(found).map(|(of, mut list)| {
            list.sort_by_key(|(_, l)| l.id);
            Capture {
                of: *of,
                total: list.len(),
                requests: list[list.len().saturating_sub(of.steps())..]
                    .iter()
                    .map(|(app, l)| Step {
                        app: (*app).clone(),
                        live: (*l).clone(),
                    })
                    .collect(),
            }
        });
        captures.filter(|c| c.total > 0).collect()
    }

    pub fn done(&mut self, d: Done) {
        let at = now();
        let id = d.app;
        let answered = d.status.filter(|_| !d.seen.stopped);
        for (series, key) in [
            (&mut self.minutes, at / MINUTE),
            (&mut self.hours, at / HOUR),
        ] {
            let p = of(series, key, id);
            p.requests += 1;
            p.stopped += u64::from(d.seen.stopped);
            p.attacks += u64::from(d.seen.tag == "attack");
            if let Some(status @ 200..=599) = answered {
                p.status[usize::from(status / 100) - 2] += 1;
                if let Some(ms) = d.ms {
                    p.ms += ms;
                    p.times[BOUNDS.iter().position(|b| ms <= *b).unwrap_or(BOUNDS.len())] += 1;
                }
            }
        }
        // las rutas del proyecto son las que contesta: ni ataques, ni permisos de CORS, ni rutas que no existen
        let normal = !d.seen.stopped && d.seen.tag != "attack";
        let route = (normal && d.method != "OPTIONS").then(|| route_of(d.method, d.uri));
        if let Some(who) = &d.who {
            let route = route
                .as_deref()
                .filter(|_| !matches!(d.status, Some(404 | 405)));
            let visit = Visit {
                who,
                ip: &d.ip,
                route,
                device: device_of(d.agent),
                stopped: d.seen.stopped,
                failed: answered.is_some_and(|s| s >= 400),
            };
            self.accounts.visit(id, &visit);
        }
        for (series, key) in [(&mut self.slices, at / SLICE), (&mut self.days, at / DAY)] {
            let s = of(series, key, id);
            if !d.ip.is_empty() && (s.ips.len() < MAX_IPS || s.ips.contains_key(&d.ip)) {
                *s.ips.entry(d.ip.clone()).or_default() += 1;
            }
            if !d.agent.is_empty() || !d.ip.is_empty() {
                *s.clients.entry(device_of(d.agent).into()).or_default() += 1;
            }
            if let Some(p) = &d.place {
                let key = format!("{} {}", p.cc, p.city);
                if s.spots.len() < MAX_SPOTS || s.spots.contains_key(&key) {
                    let spot = s.spots.entry(key).or_insert_with(|| Spot {
                        lat: p.lat,
                        lon: p.lon,
                        cc: p.cc.clone(),
                        city: p.city.clone(),
                        ..Spot::default()
                    });
                    spot.n += 1;
                    spot.bad += u64::from(d.seen.stopped || d.seen.tag == "attack");
                }
            }
            let Some(route) = &route else { continue };
            let missing = matches!(d.status, Some(404 | 405));
            if !s.routes.contains_key(route) && (missing || s.routes.len() >= MAX_ROUTES) {
                continue;
            }
            let r = s.routes.entry(route.clone()).or_default();
            r.n += 1;
            r.last = at;
            r.bad += u64::from(matches!(d.status, Some(400..=499)));
            r.errors += u64::from(matches!(d.status, Some(500..)));
            // una página de error no es lo que la ruta contesta
            if let (Some(200..=299), Some(kind)) = (d.status, d.sends) {
                *r.sends.entry(kind.into()).or_default() += 1;
            }
            if let (Some(200..), Some(ms)) = (d.status, d.ms) {
                r.ms += ms;
                r.timed += 1;
                r.max = r.max.max(ms);
            }
        }
        let url = masked(d.uri);
        if let Some(status @ 500..) = answered {
            let list = self.failures.entry(id.into()).or_default();
            if list.len() >= FAILURES {
                list.pop_front();
            }
            list.push_back(Failure {
                at,
                ip: d.ip.clone(),
                method: clip(d.method, 10),
                url: url.clone(),
                status,
                ms: d.ms.unwrap_or(0),
            });
        }
        self.next += 1;
        let live = self.live.entry(id.into()).or_default();
        while live.len() >= LIVE
            && live
                .front()
                .is_some_and(|l| at.saturating_sub(l.at) > RECENT)
        {
            live.pop_front();
        }
        live.push_back(Live {
            id: self.next,
            at,
            ip: d.ip,
            method: clip(d.method, 10),
            url,
            agent: clip(d.agent, 200),
            status: d.status,
            ms: d.ms,
            place: d.place,
            who: d.who,
            seen: d.seen,
        });
        if self.live.values().map(VecDeque::len).sum::<usize>() > MAX_LIVE
            && let Some(most) = self.live.values_mut().max_by_key(|l| l.len())
        {
            most.pop_front();
        }
    }

    /// Lo que entró después de `after`, de lo más viejo a lo más nuevo.
    pub fn live(&self, app: &str, after: u64, max: usize, find: &Find) -> Vec<&Live> {
        let Some(list) = self.live.get(app) else {
            return vec![];
        };
        let mut found: Vec<_> = list
            .iter()
            .rev()
            .take_while(|l| l.id > after)
            .filter(|l| find.fits(l))
            .take(max)
            .collect();
        found.reverse();
        found
    }

    /// Quién ha usado una ruta entre las últimas peticiones: las IP y las cuentas, con cuántas, y desde cuándo se miró.
    pub fn used_by(&self, app: &str, route: &str) -> (u64, [Vec<(Person, u64)>; 2]) {
        let (method, _) = route.split_once(' ').unwrap_or((route, ""));
        let (mut since, mut found) = (now(), [Vec::new(), Vec::new()]);
        let list = self.live.get(app).into_iter().flatten().rev();
        for l in list.take(LOOKED) {
            since = l.at;
            let same = l.method == method || (method == "GET" && l.method == "HEAD");
            if !same || l.seen.stopped || route_of(&l.method, &l.url) != route {
                continue;
            }
            let ip = (!l.ip.is_empty()).then(|| Person {
                id: l.ip.clone(),
                ..Person::default()
            });
            let account = l.who.as_ref().and_then(|w| usage::account(w));
            for (list, person) in found.iter_mut().zip([ip, account]) {
                let Some(mut person) = person else { continue };
                let old = list
                    .iter_mut()
                    .find(|(p, _): &&mut (Person, u64)| p.by == person.by && p.id == person.id);
                if let Some((_, n)) = old {
                    *n += 1;
                } else if list.len() < usage::PEOPLE {
                    person.last = l.at;
                    person.cc = l.place.as_ref().map_or(String::new(), |p| p.cc.clone());
                    list.push((person, 1));
                }
            }
        }
        (since, found)
    }

    /// Las barras de un período: `count` pasos de `step` unidades (minutos u horas) hasta ahora.
    pub fn series(&self, app: &str, minutes: bool, step: u64, count: u64) -> (u64, Vec<Perf>) {
        let (source, unit) = if minutes {
            (&self.minutes, MINUTE)
        } else {
            (&self.hours, HOUR)
        };
        let end = now() / unit + 1;
        let from = end - step * count;
        let mut out = vec![Perf::default(); count as usize];
        for (key, apps) in source.range(from..end) {
            if let Some(p) = apps.get(app) {
                out[((key - from) / step) as usize].add(p);
            }
        }
        (from * unit, out)
    }

    pub fn detail(&self, app: &str, since: u64) -> Slice {
        let (source, unit) = if now() - since <= DAY + SLICE {
            (&self.slices, SLICE)
        } else {
            (&self.days, DAY)
        };
        let mut out = Slice::default();
        for s in source
            .range(since / unit..)
            .filter_map(|(_, apps)| apps.get(app))
        {
            out.add(s);
        }
        out
    }

    pub fn failures(&self, app: &str, since: u64) -> Vec<&Failure> {
        let list = self.failures.get(app).into_iter().flatten();
        list.rev().take_while(|f| f.at >= since).collect()
    }

    /// Las últimas 24 horas: la suma, y cuántas peticiones hubo en cada una.
    pub fn day(&self, app: &str) -> (Perf, Vec<u64>) {
        let hours = self.series(app, false, 1, 24).1;
        let mut sum = Perf::default();
        for p in &hours {
            sum.add(p);
        }
        (sum, hours.iter().map(|p| p.requests).collect())
    }

    /// Quita lo viejo y entrega la copia para el disco.
    pub fn snapshot(&mut self) -> (PathBuf, Vec<u8>) {
        let at = now();
        self.accounts.sweep();
        self.minutes = self.minutes.split_off(&(at / MINUTE - 90));
        self.hours = self.hours.split_off(&(at / HOUR - 24 * 31));
        self.slices = self.slices.split_off(&((at - DAY) / SLICE - 1));
        self.days = self.days.split_off(&(at / DAY - 31));
        (
            self.path.clone(),
            serde_json::to_vec(self).unwrap_or_default(),
        )
    }
}

fn of<'a, T: Default>(series: &'a mut Series<T>, key: u64, app: &str) -> &'a mut T {
    let apps = series.entry(key).or_default();
    if !apps.contains_key(app) {
        apps.insert(app.into(), T::default());
    }
    apps.get_mut(app).expect("recién puesta")
}

/// El tipo de una respuesta, por su `Content-Type`.
pub fn format_of(content_type: &str) -> Option<&'static str> {
    let kind = content_type.split(';').next()?.trim().to_ascii_lowercase();
    let (group, name) = kind.split_once('/')?;
    Some(match (group, name) {
        ("image", _) => "image",
        ("font", _) => "font",
        ("audio" | "video", _) => "media",
        (_, "html" | "xhtml+xml") => "html",
        (_, "css") => "css",
        (_, "event-stream") => "stream",
        (_, "csv") => "file",
        _ if name.contains("javascript") || name == "ecmascript" => "js",
        _ if name.contains("json") => "json",
        _ if name == "xml" || name.ends_with("+xml") => "xml",
        _ if name.contains("font") => "font",
        ("text", _) => "text",
        _ => "file",
    })
}

/// `GET /v1/users/:id`: sin consulta, y con lo que cambia en cada petición reemplazado.
pub fn route_of(method: &str, uri: &str) -> String {
    let method = if method == "HEAD" { "GET" } else { method };
    let path = uri.split('?').next().unwrap_or("");
    let path = percent_decode_str(path).decode_utf8_lossy();
    let path = path.trim_end_matches('/');
    let mut parts: Vec<String> = path
        .split('/')
        .map(|s| if is_id(s) { ":id".into() } else { clip(s, 80) })
        .collect();
    // los archivos se cuentan por carpeta y tipo: con hash hay miles
    if let Some(last) = parts.last_mut()
        && let Some((_, ext)) = last.rsplit_once('.')
        && [
            "js", "mjs", "css", "map", "png", "jpg", "jpeg", "webp", "svg", "gif", "ico", "woff",
            "woff2", "mp3", "mp4", "wasm",
        ]
        .contains(&ext)
    {
        *last = format!("*.{ext}");
    }
    let path = parts.join("/");
    let method = clip(method, 10).to_uppercase();
    format!("{method} {}", if path.is_empty() { "/" } else { &path })
}

/// ¿Este trozo de la ruta es un identificador y no un nombre?
pub fn is_id(s: &str) -> bool {
    // `{token:24+}`, de una ruta con ajustes
    if s.starts_with('{') {
        return false;
    }
    let digits = s.bytes().filter(u8::is_ascii_digit).count();
    let hyphens = s.bytes().filter(|b| *b == b'-').count();
    let hex = s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    s.contains('@')
        || (digits > 0 && digits == s.len())
        || (digits > 0 && hex && s.len() >= 12)
        || (digits >= 2 && s.len() >= 16 && hyphens <= 1 && !s.contains('.'))
        || (s.len() >= 40 && hyphens <= 2)
}

/// La URL como se muestra: sin los valores de la consulta que pueden ser llaves o datos de alguien.
fn masked(uri: &str) -> String {
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    let path: Vec<String> = path
        .split('/')
        .map(|s| {
            // un uuid se deja; algo más largo suele ser un token
            if s.len() > 36 && is_id(s) {
                clip(s, 6) + "…"
            } else {
                s.into()
            }
        })
        .collect();
    let mut out = path.join("/");
    for (i, pair) in query.split('&').filter(|p| !p.is_empty()).enumerate() {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let short = value.len() <= 12
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        let secret = [
            "token", "key", "secret", "code", "pass", "auth", "sig", "state", "session", "otp",
            "pin", "phone", "tel", "doc", "cedula",
        ]
        .iter()
        .any(|w| key.to_ascii_lowercase().contains(w));
        out.push(if i == 0 { '?' } else { '&' });
        out.push_str(key);
        if !value.is_empty() {
            out.push('=');
            out.push_str(if short && !secret { value } else { "…" });
        }
    }
    clip(&out, 300)
}

pub fn device_of(agent: &str) -> &'static str {
    let a = agent.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| a.contains(w));
    if a.is_empty() || a == "-" {
        "Sin User-Agent"
    } else if has(&["bot", "crawl", "spider", "slurp", "facebookexternalhit"]) {
        "Bots"
    } else if has(&["android", "iphone", "ipad", "mobile"]) {
        "Celular"
    } else if a.starts_with("mozilla") {
        "Computador"
    } else {
        "Programas"
    }
}

pub fn clip(text: &str, max: usize) -> String {
    text.chars().filter(|c| !c.is_control()).take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn un_filtro_puede_tener_varias_opciones() {
        assert!(among("", "CO"));
        assert!(among("CO", "CO") && !among("CO", "MX"));
        // un proveedor puede llevar comas en el nombre
        assert!(among("CO\nRed, S.A.", "Red, S.A.") && !among("CO\nMX", "C"));
    }

    #[test]
    fn agrupa_rutas() {
        for (uri, route) in [
            ("/", "GET /"),
            ("/v1/users/123?x=1", "GET /v1/users/:id"),
            ("/v1/users/123/", "GET /v1/users/:id"),
            ("/a/3f2b8c1e-9d4a-4f6b-8e2d-1a2b3c4d5e6f", "GET /a/:id"),
            (
                "/api/execute/2/select.count.sum",
                "GET /api/execute/:id/select.count.sum",
            ),
            ("/v1/%61uth/send-code", "GET /v1/auth/send-code"),
            ("/assets/App-x8Fz.js", "GET /assets/*.js"),
            (
                "/como-elegir-tu-equipo-en-2026",
                "GET /como-elegir-tu-equipo-en-2026",
            ),
        ] {
            assert_eq!(route_of("GET", uri), route);
        }
        assert_eq!(route_of("HEAD", "/x"), "GET /x");
    }

    #[test]
    fn esconde_llaves() {
        assert_eq!(
            masked("/x?page=2&token=abc&q=ana%20perez"),
            "/x?page=2&token=…&q=…"
        );
        assert_eq!(
            masked("/s/k3JH2k3jh4kj23h4kj2h34kjh234kjh234kjh2"),
            "/s/k3JH2k…"
        );
    }

    #[test]
    fn tipo_de_respuesta() {
        for (sent, kind) in [
            ("text/html; charset=utf-8", "html"),
            ("application/problem+json", "json"),
            ("application/soap+xml", "xml"),
            ("image/svg+xml", "image"),
            ("text/javascript", "js"),
            ("application/vnd.ms-fontobject", "font"),
            ("text/event-stream", "stream"),
            ("application/pdf", "file"),
            ("text/plain", "text"),
        ] {
            assert_eq!(format_of(sent), Some(kind), "{sent}");
        }
        assert_eq!(format_of(""), None);
    }

    #[test]
    fn cuenta_y_mide() {
        let mut s = Stats::default();
        let mut go = |uri: &str, status, ms, tag, stopped| {
            s.done(Done {
                app: "a",
                ip: "1.1.1.1".into(),
                method: "GET",
                uri,
                agent: "curl/8",
                status: Some(status),
                ms: Some(ms),
                place: None,
                who: None,
                sends: format_of(if status == 200 {
                    "application/json; charset=utf-8"
                } else {
                    "text/html"
                }),
                seen: Seen::plain(tag, stopped),
            })
        };
        for _ in 0..95 {
            go("/ok", 200, 20, "clean", false);
        }
        for _ in 0..5 {
            go("/ok", 500, 900, "clean", false);
        }
        go("/no-existe", 404, 1, "clean", false);
        go("/.env", 403, 0, "attack", true);
        let (day, hours) = s.day("a");
        assert_eq!((hours.len(), hours.iter().sum()), (24, day.requests));
        assert_eq!((day.requests, day.stopped, day.attacks), (102, 1, 1));
        assert_eq!(day.status, [95, 0, 1, 5]);
        assert!(day.quantile(0.5).unwrap() <= 25 && day.quantile(0.99).unwrap() > 500);
        let detail = s.detail("a", now() - HOUR);
        assert_eq!(detail.routes.keys().collect::<Vec<_>>(), ["GET /ok"]);
        assert_eq!(detail.routes["GET /ok"].errors, 5);
        // la página del error 500 no cuenta
        assert_eq!(detail.routes["GET /ok"].sends, [("json".into(), 95)].into());
        assert_eq!(detail.routes["GET /ok"].format(), Some("json"));
        assert_eq!(s.failures("a", 0).len(), 5);
        let live = s.live("a", 0, 10, &Find::default());
        assert_eq!(live.len(), 10);
        assert_eq!(s.live("a", live[7].id, 10, &Find::default()).len(), 2);
    }
}
