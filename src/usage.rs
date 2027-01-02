//! Cómo se usa cada ruta: cuánto mide lo que recibe, de qué tipo es, cuántas le hace por minuto quien más la usa y quiénes
//! son. De ahí salen sus mejoras (`grade.rs`). Nunca detiene nada, y no guarda lo que traen las solicitudes.

use crate::{
    accounts::By,
    identity::Who,
    store::{DAY, HOUR, MINUTE},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, hash_map::DefaultHasher},
    fs,
    hash::{Hash, Hasher},
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

const WEEK: u64 = 7 * DAY;
/// Las semanas que se recuerdan: con la que va corriendo, al menos un mes.
const WEEKS: u64 = 5;
const ROUTES: usize = 500;
/// Quiénes la usaron de últimos, de cada clase.
pub const PEOPLE: usize = 10;
/// Para saber qué es normal hay que haberla visto unos días; y pasar de 1 a 3 solicitudes no es nada.
const KNOW: u64 = 3 * DAY;
const FEWEST: u32 = 10;
/// Entre un aviso y otro de la misma ruta.
const QUIET: u64 = 6 * HOUR;
/// Con más IP o más clientes que estos no se propone cerrarla.
pub const CLOSED: usize = 10;
/// Cuentas de un minuto: con más, las nuevas no se miden hasta el siguiente.
const OWNERS: usize = 100_000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Week {
    n: u64,
    /// Las que traían cuerpo
    bodies: u64,
    biggest: u64,
    /// Alguna no dijo cuánto medía
    untold: bool,
    kinds: BTreeMap<String, u64>,
    /// Lo más que hizo alguien en un minuto, según por quién se cuente (`Counted`)
    peaks: BTreeMap<String, u32>,
    /// Hasta `CLOSED + 1`: con más ya no es de unos pocos
    ips: BTreeSet<String>,
    customers: BTreeSet<String>,
    /// Entraron sin que se sepa de qué cliente son
    nameless: u64,
    /// Ataques que solo se registraron
    passed: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Person {
    /// Sin él, es una IP
    #[serde(skip_serializing_if = "Option::is_none")]
    pub by: Option<By>,
    pub id: String,
    pub name: Option<String>,
    pub cc: String,
    pub last: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Route {
    since: u64,
    last: u64,
    weeks: BTreeMap<u64, Week>,
    ips: Vec<Person>,
    accounts: Vec<Person>,
    /// Lo normal a cada hora del día (UTC); `None` = todavía no se ha visto
    usual: Vec<Option<f32>>,
    hour: u64,
    /// Cuántas van en `hour`
    count: u32,
    /// Cuándo se avisó por última vez
    warned: u64,
}

impl Route {
    fn usual(&self) -> Option<f32> {
        // a veces la gente llega una hora antes o después
        let near = [23, 0, 1].map(|n| (self.hour as usize + n) % 24);
        let near = near.iter().filter_map(|h| self.usual.get(*h).copied()?);
        near.reduce(f32::max)
    }

    /// Cuenta una en la hora que va.
    fn tick(&mut self, now: u64) {
        let hour = now / HOUR;
        if self.usual.len() != 24 {
            self.usual = vec![None; 24];
        }
        if self.hour == 0 {
            (self.hour, self.count) = (hour, 0);
        }
        // una semana sin nadie ya dice que eso es lo normal
        for h in self.hour..hour.min(self.hour + 7 * 24) {
            let count = self.count as f32;
            self.count = 0;
            let usual = &mut self.usual[(h % 24) as usize];
            *usual = Some(match *usual {
                // un ataque no puede volverse lo normal en un día
                Some(old) => old + 0.2 * (count.min(3.0 * old.max(FEWEST as f32)) - old),
                None => count,
            });
        }
        self.hour = self.hour.max(hour);
        self.count = self.count.saturating_add(1);
    }
}

/// Una solicitud que el WAF dejó pasar.
pub struct Use<'a> {
    pub route: &'a str,
    /// La app la aceptó: de lo demás no se aprende
    pub took: bool,
    pub attack: bool,
    /// Lo que traía: de qué tipo (`body::sent`) y cuánto medía, si lo dijo
    pub body: Option<(&'static str, Option<u64>)>,
    /// Vacía en un proyecto privado
    pub ip: &'a str,
    pub who: Option<&'a Who>,
    pub cc: &'a str,
    /// Por quién cuenta el límite del proyecto, y quién es
    pub counted: &'a str,
    pub owner: &'a str,
}

/// Lo que se sabe de una ruta en el último mes.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Known {
    pub days: u64,
    pub n: u64,
    pub bodies: u64,
    /// `None` = alguna no lo dijo
    pub biggest: Option<u64>,
    pub kinds: Vec<String>,
    pub peak: u32,
    /// Los únicos que entran, si son pocos: las IP y, si se sabe siempre, los clientes
    pub ips: Vec<String>,
    pub customers: Vec<String>,
    pub passed: u64,
}

#[derive(Default)]
struct State {
    /// proyecto → ruta
    apps: HashMap<String, HashMap<String, Route>>,
    minute: u64,
    counts: HashMap<u64, u32>,
    dirty: bool,
}

pub struct Usage {
    path: PathBuf,
    state: Mutex<State>,
}

/// El más reciente de primero.
fn saw(list: &mut Vec<Person>, person: Person) {
    list.retain(|p| p.by != person.by || p.id != person.id);
    list.insert(0, person);
    list.truncate(PEOPLE);
}

fn add(set: &mut BTreeSet<String>, id: &str) {
    if set.len() <= CLOSED && !set.contains(id) {
        set.insert(id.into());
    }
}

impl Usage {
    pub fn open(dir: &Path) -> Self {
        let path = dir.join("usage.json");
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

    /// Lo que falta guardar, sin lo de hace más de un mes.
    pub fn unsaved(&self, now: u64) -> Option<(PathBuf, Vec<u8>)> {
        let mut state = self.state();
        if !std::mem::take(&mut state.dirty) {
            return None;
        }
        let first = (now / WEEK).saturating_sub(WEEKS - 1);
        for routes in state.apps.values_mut() {
            routes.retain(|_, r| {
                r.weeks = r.weeks.split_off(&first);
                !r.weeks.is_empty()
            });
        }
        Some((self.path.clone(), serde_json::to_vec(&state.apps).ok()?))
    }

    pub fn see(&self, app: &str, u: &Use, now: u64) {
        let mut state = self.state();
        let State {
            apps,
            minute,
            counts,
            dirty,
        } = &mut *state;
        let known = apps.get(app).is_some_and(|r| r.contains_key(u.route));
        // una ruta existe cuando la app la contesta bien
        if !known && (!u.took || apps.get(app).is_some_and(|r| r.len() >= ROUTES)) {
            return;
        }
        if !apps.contains_key(app) {
            apps.insert(app.into(), HashMap::new());
        }
        let routes = apps.get_mut(app).expect("recién puesto");
        if !known {
            let new = Route {
                since: now,
                ..Route::default()
            };
            routes.insert(u.route.into(), new);
        }
        let route = routes.get_mut(u.route).expect("recién puesta");
        let week = route.weeks.entry(now / WEEK).or_default();
        *dirty = true;
        if u.attack {
            week.passed += 1;
            return;
        }
        // el límite cuenta también las que la app rechaza
        if *minute != now / MINUTE {
            *minute = now / MINUTE;
            counts.clear();
        }
        let mut key = DefaultHasher::new();
        (app, u.route, u.counted, u.owner).hash(&mut key);
        let key = key.finish();
        if counts.len() < OWNERS || counts.contains_key(&key) {
            let count = counts.entry(key).or_default();
            *count += 1;
            match week.peaks.get_mut(u.counted) {
                Some(peak) => *peak = (*peak).max(*count),
                None => {
                    week.peaks.insert(u.counted.into(), *count);
                }
            }
        }
        if !u.took {
            return;
        }
        week.n += 1;
        route.last = now;
        if let Some((kind, size)) = u.body {
            week.bodies += 1;
            week.untold |= size.is_none();
            week.biggest = week.biggest.max(size.unwrap_or(0));
            match week.kinds.get_mut(kind) {
                Some(n) => *n += 1,
                None => {
                    week.kinds.insert(kind.into(), 1);
                }
            }
        }
        if !u.ip.is_empty() {
            add(&mut week.ips, u.ip);
            let person = Person {
                id: u.ip.into(),
                cc: u.cc.into(),
                last: now,
                ..Person::default()
            };
            saw(&mut route.ips, person);
        }
        match u.who.and_then(|w| By::Customer.id(w)) {
            Some(id) => add(&mut week.customers, id),
            None => week.nameless += 1,
        }
        if let Some(mut person) = u.who.and_then(account) {
            person.cc = u.cc.into();
            person.last = now;
            saw(&mut route.accounts, person);
        }
    }

    /// Cuenta una solicitud de una ruta conocida, también las rechazadas. `Some` = en esta hora ya van `times` veces lo
    /// normal: cuántas van, y cuántas son lo normal.
    pub fn tick(&self, app: &str, route: &str, times: Option<u32>, now: u64) -> Option<(u32, u32)> {
        let mut state = self.state();
        let r = state.apps.get_mut(app)?.get_mut(route)?;
        r.tick(now);
        let usual = r.usual()?;
        if now < r.since + KNOW || now < r.warned + QUIET {
            return None;
        }
        if r.count < FEWEST.max((usual * times? as f32).ceil() as u32) {
            return None;
        }
        r.warned = now;
        Some((r.count, usual.round() as u32))
    }

    /// Cuántas recibe en una hora como esta, si ya se sabe.
    pub fn usual(&self, app: &str, route: &str, now: u64) -> Option<u32> {
        let state = self.state();
        let r = state.apps.get(app)?.get(route)?;
        (now >= r.since + KNOW)
            .then(|| r.usual())
            .flatten()
            .map(|n| n.round() as u32)
    }

    pub fn knows(&self, app: &str, route: &str) -> bool {
        let state = self.state();
        state.apps.get(app).is_some_and(|r| r.contains_key(route))
    }

    pub fn known(&self, app: &str, route: &str, counted: &str, now: u64) -> Option<Known> {
        let state = self.state();
        let route = state.apps.get(app)?.get(route)?;
        let first = (now / WEEK).saturating_sub(WEEKS - 1);
        let mut all = Week::default();
        for (_, w) in route.weeks.range(first..) {
            all.n += w.n;
            all.bodies += w.bodies;
            all.biggest = all.biggest.max(w.biggest);
            all.untold |= w.untold;
            all.nameless += w.nameless;
            all.passed += w.passed;
            for (kind, n) in &w.kinds {
                *all.kinds.entry(kind.clone()).or_default() += n;
            }
            let peak = all.peaks.entry(counted.into()).or_default();
            *peak = (*peak).max(w.peaks.get(counted).copied().unwrap_or(0));
            all.ips.extend(w.ips.iter().cloned());
            all.customers.extend(w.customers.iter().cloned());
        }
        if all.ips.len().max(all.customers.len()) > CLOSED {
            all.ips.clear();
            all.customers.clear();
        }
        if all.nameless > 0 {
            all.customers.clear();
        }
        Some(Known {
            days: now.saturating_sub(route.since) / DAY,
            n: all.n,
            bodies: all.bodies,
            biggest: (!all.untold).then_some(all.biggest),
            kinds: all.kinds.into_keys().collect(),
            peak: all.peaks.get(counted).copied().unwrap_or(0),
            ips: all.ips.into_iter().collect(),
            customers: all.customers.into_iter().collect(),
            passed: all.passed,
        })
    }

    /// Las últimas IP y las últimas cuentas.
    pub fn people(&self, app: &str, route: &str) -> (Vec<Person>, Vec<Person>) {
        let state = self.state();
        let route = state.apps.get(app).and_then(|r| r.get(route));
        route.map_or_else(Default::default, |r| (r.ips.clone(), r.accounts.clone()))
    }
}

/// El cliente o, si no lo hay, el usuario.
pub fn account(who: &Who) -> Option<Person> {
    let mut all = [By::Customer, By::User].into_iter();
    all.find_map(|by| {
        Some(Person {
            by: Some(by),
            id: by.id(who)?.clone(),
            name: by.name(who).cloned(),
            ..Person::default()
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTE: &str = "POST /pago";

    fn usage(name: &str) -> Usage {
        let dir = std::env::temp_dir().join(format!("usage-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Usage::open(&dir)
    }

    fn sent<'a>(ip: &'a str, who: Option<&'a Who>) -> Use<'a> {
        Use {
            route: ROUTE,
            took: true,
            attack: false,
            body: Some(("json", Some(300))),
            ip,
            who,
            cc: "CO",
            counted: "ip",
            owner: ip,
        }
    }

    fn who(id: &str) -> Who {
        Who {
            customer_id: Some(id.into()),
            customer_name: Some("Tienda".into()),
            ..Who::default()
        }
    }

    #[test]
    fn aprende_lo_que_recibe_y_de_quien() {
        let u = usage("aprende");
        let (one, t) = (who("1"), 100 * WEEK);
        for i in 0..7 {
            u.see("a", &sent("192.0.2.1", Some(&one)), t + i);
        }
        let big = Use {
            body: Some(("json", Some(5000))),
            ..sent("192.0.2.1", Some(&one))
        };
        u.see("a", &big, t + 8 * DAY);
        let k = u.known("a", ROUTE, "ip", t + 8 * DAY).unwrap();
        assert_eq!((k.days, k.n, k.bodies, k.peak), (8, 8, 8, 7));
        assert_eq!((k.biggest, k.kinds), (Some(5000), vec!["json".into()]));
        assert_eq!(k.ips, ["192.0.2.1"]);
        assert_eq!(k.customers, ["1"]);
        // por otra clase de cuenta no se sabe
        assert_eq!(u.known("a", ROUTE, "user", t).unwrap().peak, 0);
        u.see("a", &sent("192.0.2.2", None), t + 9 * DAY);
        let k = u.known("a", ROUTE, "ip", t + 9 * DAY).unwrap();
        // uno entró sin que se sepa de quién es
        assert!(k.ips.len() == 2 && k.customers.is_empty());
    }

    #[test]
    fn lo_que_la_app_rechaza_no_ensena_nada() {
        let u = usage("rechaza");
        let t = 100 * WEEK;
        let bad = || Use {
            took: false,
            body: Some(("text", Some(9_000_000))),
            ..sent("192.0.2.9", None)
        };
        u.see("a", &bad(), t);
        assert!(u.known("a", ROUTE, "ip", t).is_none());
        u.see("a", &sent("192.0.2.1", None), t);
        u.see("a", &bad(), t);
        u.see("a", &bad(), t);
        u.see(
            "a",
            &Use {
                attack: true,
                ..bad()
            },
            t,
        );
        let k = u.known("a", ROUTE, "ip", t).unwrap();
        assert_eq!((k.biggest, k.n, k.passed), (Some(300), 1, 1));
        assert_eq!(k.ips, ["192.0.2.1"]);
        // pero el límite sí las contaría
        assert_eq!(k.peak, 2);
    }

    #[test]
    fn con_mas_de_diez_no_es_de_unos_pocos() {
        // muchos clientes, todos desde una sola IP
        let u = usage("muchos");
        for i in 0..10 {
            u.see("a", &sent("192.0.2.1", Some(&who(&i.to_string()))), 0);
        }
        let k = u.known("a", ROUTE, "ip", 0).unwrap();
        assert_eq!((k.ips.len(), k.customers.len()), (1, 10));
        u.see("a", &sent("192.0.2.1", Some(&who("10"))), 0);
        let k = u.known("a", ROUTE, "ip", 0).unwrap();
        assert!(k.ips.is_empty() && k.customers.is_empty());
    }

    #[test]
    fn se_guarda_y_lo_viejo_se_olvida() {
        let u = usage("guarda");
        let t = 100 * WEEK;
        u.see("a", &sent("192.0.2.1", None), t);
        let (path, bytes) = u.unsaved(t).unwrap();
        assert!(u.unsaved(t).is_none());
        fs::write(&path, bytes).unwrap();
        let again = Usage::open(path.parent().unwrap());
        assert_eq!(
            again.known("a", ROUTE, "ip", t),
            u.known("a", ROUTE, "ip", t)
        );
        assert_eq!(again.known("a", ROUTE, "ip", t + 6 * WEEK).unwrap().n, 0);
        again.see(
            "a",
            &Use {
                route: "GET /b",
                ..sent("192.0.2.1", None)
            },
            t + 6 * WEEK,
        );
        again.unsaved(t + 6 * WEEK);
        assert!(again.known("a", ROUTE, "ip", t + 6 * WEEK).is_none());
    }

    #[test]
    fn avisa_cuando_recibe_mucho_mas() {
        let u = usage("sube");
        let t = 100 * WEEK;
        let hour = |h: u64, n: u32, times: Option<u32>| -> Vec<_> {
            let at = |i: u32| t + h * HOUR + u64::from(i);
            (0..n)
                .filter_map(|i| u.tick("a", ROUTE, times, at(i)))
                .collect()
        };
        u.see("a", &sent("192.0.2.1", None), t);
        // los primeros días no sabe qué es normal
        for h in 0..24 * 6 {
            let n = if h == 30 { 200 } else { 20 };
            assert!(hour(h, n, Some(3)).is_empty(), "{h}");
        }
        assert_eq!(u.usual("a", ROUTE, t + 144 * HOUR), Some(20));
        // apagada, o sin llegar al triple, no dice nada
        assert!(hour(24 * 6 + 5, 200, None).is_empty());
        assert!(hour(24 * 6 + 8, 59, Some(3)).is_empty());
        // una sola vez
        assert_eq!(hour(24 * 6 + 12, 300, Some(3)), [(60, 20)]);
        assert!(hour(24 * 6 + 13, 300, Some(3)).is_empty());
        assert_eq!(hour(24 * 6 + 20, 300, Some(3)).len(), 1);
        // ni siquiera un día así se vuelve lo normal
        assert!(u.usual("a", ROUTE, t + 7 * DAY).unwrap() < 30);
    }

    #[test]
    fn los_diez_ultimos_sin_repetir() {
        let u = usage("gente");
        for i in 0..15 {
            u.see("a", &sent(&format!("192.0.2.{i}"), Some(&who("1"))), i);
        }
        u.see("a", &sent("192.0.2.8", None), 20);
        let (ips, accounts) = u.people("a", ROUTE);
        assert_eq!((ips.len(), &*ips[0].id, ips[0].last), (10, "192.0.2.8", 20));
        assert_eq!(
            (accounts.len(), accounts[0].name.as_deref()),
            (1, Some("Tienda"))
        );
    }
}
