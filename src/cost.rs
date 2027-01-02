//! Cuánto le suma cada regla a una solicitud, en nanosegundos, con el tráfico de verdad. Se cronometra una parte al azar
//! y cada paso por su cuenta: así el promedio de todos se puede sumar y medir casi no cuesta.

use crate::store::{HOUR, now};
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    cell::{Cell, RefCell},
    collections::HashMap,
    hash::{BuildHasher, RandomState},
    sync::{LazyLock, Mutex, PoisonError},
    time::Instant,
};

/// Se mide uno de cada tantos pasos.
const EVERY: u64 = 8;
/// Lo que no es de ninguna regla: contadores, permisos, abrir lo que viene cifrado en la URL.
const COMMON: &str = "common";
/// La búsqueda en las redes conocidas sirve para Tor y VPN a la vez. También es el `kind` de las dos en el panel.
pub const ORIGIN: &str = "origin";
/// El código del proyecto (`around.rs`).
pub const ON_REQUEST: &str = "on-request";
pub const ON_RESPONSE: &str = "on-response";
/// Las IP y los países de una cuenta se miran juntos.
pub const PLACES: &str = "account-places";

type Key = Cow<'static, str>;

struct Running {
    /// Lo que ya se le anotó a lo de adentro de lo que está corriendo
    inner: f64,
    laps: Vec<(Key, f64)>,
}

thread_local! {
    static RUNNING: RefCell<Option<Running>> = const { RefCell::new(None) };
    static DICE: Cell<u64> = Cell::new(RandomState::new().hash_one(0) | 1);
}

/// Lo que cuesta mirar el reloj: lo que queda dentro de una medida, y lo que queda por fuera.
#[derive(Clone, Copy, Default)]
struct Clock {
    inside: f64,
    outside: f64,
}

static CLOCK: LazyLock<Clock> = LazyLock::new(|| {
    const TIMES: usize = 2_000;
    let before = RUNNING.replace(Some(Running {
        inner: 0.0,
        laps: Vec::with_capacity(TIMES),
    }));
    let start = Instant::now();
    for _ in 0..TIMES {
        lap(COMMON.into(), Clock::default(), || ());
    }
    let all = start.elapsed().as_nanos() as f64 / TIMES as f64;
    let laps = RUNNING.replace(before).map_or(vec![], |r| r.laps);
    let inside = laps.iter().map(|l| l.1).sum::<f64>() / TIMES as f64;
    Clock {
        inside,
        outside: (all - inside).max(0.0),
    }
});

fn lap<T>(key: Key, clock: Clock, work: impl FnOnce() -> T) -> T {
    let outer = RUNNING.with_borrow_mut(|r| r.as_mut().map(|r| std::mem::take(&mut r.inner)));
    let start = Instant::now();
    let out = work();
    let took = start.elapsed().as_nanos() as f64;
    RUNNING.with_borrow_mut(|r| {
        if let (Some(r), Some(outer)) = (r, outer) {
            r.laps.push((key, took - r.inner - clock.inside));
            r.inner = outer + took + clock.outside;
        }
    });
    out
}

/// Corre algo de una regla y, si esta solicitud se está midiendo, anota cuánto se demoró. Lo que se mida adentro se le
/// resta: cada nanosegundo es de una sola regla.
pub fn timed<T>(key: impl Into<Key>, work: impl FnOnce() -> T) -> T {
    if RUNNING.with_borrow(Option::is_none) {
        return work();
    }
    lap(key.into(), *CLOCK, work)
}

#[derive(Default)]
struct Hours {
    since: u64,
    requests: u64,
    spent: HashMap<Key, f64>,
}

/// La hora en curso y la anterior de cada proyecto. No importa perderlas al reiniciar.
pub struct Costs(Mutex<HashMap<String, [Hours; 2]>>);

impl Default for Costs {
    fn default() -> Self {
        LazyLock::force(&CLOCK);
        Self(Mutex::default())
    }
}

/// Mientras exista, `timed` anota. Solo en código sin `await`: es de este hilo.
pub struct Meter<'a> {
    on: Option<(&'a Costs, &'a str, bool, Instant)>,
}

impl Costs {
    /// Un paso de una solicitud. `first` = el que tienen todas: con él se cuentan.
    pub fn start<'a>(&'a self, app: &'a str, first: bool) -> Meter<'a> {
        let dice = DICE.with(|d| {
            let mut x = d.get();
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            d.set(x);
            x >> 32
        });
        if !dice.is_multiple_of(EVERY) || RUNNING.with_borrow(Option::is_some) {
            return Meter { on: None };
        }
        RUNNING.set(Some(Running {
            inner: 0.0,
            laps: Vec::with_capacity(256),
        }));
        Meter {
            on: Some((self, app, first, Instant::now())),
        }
    }

    fn add(&self, app: &str, first: bool, laps: Vec<(Key, f64)>) {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if !all.contains_key(app) {
            all.insert(app.into(), Default::default());
        }
        let Some([current, before]) = all.get_mut(app) else {
            return;
        };
        if now().saturating_sub(current.since) > HOUR {
            *before = std::mem::take(current);
            current.since = now();
        }
        current.requests += u64::from(first);
        for (key, ns) in laps {
            *current.spent.entry(key).or_default() += ns;
        }
    }

    /// El promedio por solicitud de cada regla, contando las que no pasaron por ella.
    pub fn of(&self, app: &str) -> Value {
        let all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let hours = all.get(app).map_or(&[][..], |h| &h[..]);
        let requests: u64 = hours.iter().map(|h| h.requests).sum();
        let since = hours.iter().map(|h| h.since).filter(|s| *s > 0).min();
        let mut ns = HashMap::<&str, f64>::new();
        if requests > 0 {
            for (key, spent) in hours.iter().flat_map(|h| &h.spent) {
                *ns.entry(key).or_default() += spent / requests as f64;
            }
        }
        // restar lo que cuesta el reloj puede dejar algo apenas bajo cero
        ns.values_mut()
            .for_each(|n| *n = (n.max(0.0) * 10.0).round() / 10.0);
        json!({ "requests": requests, "every": EVERY, "since": since, "ns": ns })
    }
}

impl Drop for Meter<'_> {
    fn drop(&mut self) {
        let Some((costs, app, first, start)) = self.on else {
            return;
        };
        let took = start.elapsed().as_nanos() as f64;
        let Some(mut run) = RUNNING.take() else {
            return;
        };
        run.laps.push((COMMON.into(), took - run.inner));
        costs.add(app, first, run.laps);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn cada_tiempo_es_de_una_sola_regla() {
        let costs = Costs::default();
        let mut passed = 0.0;
        for _ in 0..200 {
            let start = Instant::now();
            let meter = costs.start("a", true);
            let measured = meter.on.is_some();
            timed("afuera", || {
                std::thread::sleep(Duration::from_micros(100));
                timed("adentro", || std::thread::sleep(Duration::from_micros(400)));
            });
            timed("nada", || ());
            drop(meter);
            if measured {
                passed += start.elapsed().as_nanos() as f64;
            }
        }
        let said = costs.of("a");
        let ns = |key: &str| said["ns"][key].as_f64().unwrap();
        let requests = said["requests"].as_u64().unwrap();
        assert!(requests > 0);
        assert!(ns("adentro") >= 390_000.0);
        assert!(ns("afuera") >= 90_000.0);
        // contra el reloj y no entre sí, que con el computador ocupado un sueño corto dura más que uno largo:
        // si algo se contara dos veces, la suma pasaría de lo que de verdad transcurrió
        let all = ns("adentro") + ns("afuera") + ns("nada") + ns(COMMON);
        assert!(all <= passed / requests as f64 + 1.0);
        // sin medidor no se anota nada, y lo de otro proyecto no se mezcla
        timed("suelta", || ());
        assert!(costs.of("a")["ns"]["suelta"].is_null());
        assert_eq!(costs.of("b")["requests"], 0);
    }
}
