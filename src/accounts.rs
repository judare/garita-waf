//! Lo que ha hecho cada cuenta en 30 días: desde qué IP, qué rutas y con qué. Sale de las peticiones donde la app dijo de
//! quién era la sesión (`identity.rs`). Se guarda dentro de `stats.json`.

use crate::{
    identity::Who,
    store::{DAY, now},
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const KEEP: u64 = 30 * DAY;
/// Usuarios por proyecto, y lo que se guarda de cada uno: al pasarse sale lo que lleva más tiempo quieto.
const MAX_PEOPLE: usize = 2000;
const MAX_IPS: usize = 40;
const MAX_ROUTES: usize = 40;
const MAX_DEVICES: usize = 6;

/// Con qué se elige una cuenta: un usuario, o un cliente con toda su gente.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum By {
    User,
    Customer,
}

impl By {
    pub fn id(self, who: &Who) -> Option<&String> {
        match self {
            Self::User => who.user_id.as_ref(),
            Self::Customer => who.customer_id.as_ref(),
        }
    }

    pub fn name(self, who: &Who) -> Option<&String> {
        match self {
            Self::User => who.user_name.as_ref(),
            Self::Customer => who.customer_name.as_ref(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct Use {
    pub n: u64,
    pub last: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Person {
    pub who: Who,
    pub first: u64,
    pub last: u64,
    pub requests: u64,
    pub stopped: u64,
    /// Respuestas 4xx y 5xx de la app
    pub errors: u64,
    pub ips: HashMap<String, Use>,
    pub routes: HashMap<String, Use>,
    pub devices: HashMap<String, Use>,
}

fn oldest<T>(map: &HashMap<String, T>, last: impl Fn(&T) -> u64) -> Option<String> {
    map.iter()
        .min_by_key(|(_, v)| last(v))
        .map(|(k, _)| k.clone())
}

fn add(map: &mut HashMap<String, Use>, key: &str, n: u64, at: u64, max: usize) {
    if key.is_empty() {
        return;
    }
    if !map.contains_key(key) {
        if map.len() >= max
            && let Some(old) = oldest(map, |u| u.last)
        {
            map.remove(&old);
        }
        map.insert(key.into(), Use::default());
    }
    if let Some(u) = map.get_mut(key) {
        u.n += n;
        u.last = u.last.max(at);
    }
}

impl Person {
    /// Suma la de otro usuario del mismo cliente, o la del mismo usuario en otro cliente.
    pub fn merge(&mut self, o: &Person) {
        if o.last >= self.last {
            self.who = o.who.clone();
        }
        self.first = if self.first == 0 {
            o.first
        } else {
            self.first.min(o.first)
        };
        self.last = self.last.max(o.last);
        self.requests += o.requests;
        self.stopped += o.stopped;
        self.errors += o.errors;
        for (mine, other) in [
            (&mut self.ips, &o.ips),
            (&mut self.routes, &o.routes),
            (&mut self.devices, &o.devices),
        ] {
            for (key, u) in other {
                add(mine, key, u.n, u.last, usize::MAX);
            }
        }
    }
}

pub struct Visit<'a> {
    pub who: &'a Who,
    pub ip: &'a str,
    /// `None` si no se cuenta: un ataque o una ruta que no existe
    pub route: Option<&'a str>,
    pub device: &'a str,
    pub stopped: bool,
    pub failed: bool,
}

/// proyecto → cliente y usuario → lo suyo
#[derive(Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Accounts(HashMap<String, HashMap<String, Person>>);

impl Accounts {
    pub fn visit(&mut self, app: &str, v: &Visit) {
        let at = now();
        let id = |id: &Option<String>| id.clone().unwrap_or_default();
        let key = format!("{}\n{}", id(&v.who.customer_id), id(&v.who.user_id));
        let people = self.0.entry(app.into()).or_default();
        if people.len() >= MAX_PEOPLE
            && !people.contains_key(&key)
            && let Some(old) = oldest(people, |p| p.last)
        {
            people.remove(&old);
        }
        let p = people.entry(key).or_insert_with(|| Person {
            first: at,
            ..Person::default()
        });
        if p.who != *v.who {
            p.who = v.who.clone();
        }
        p.last = at;
        p.requests += 1;
        p.stopped += u64::from(v.stopped);
        p.errors += u64::from(v.failed);
        add(&mut p.ips, v.ip, 1, at, MAX_IPS);
        add(&mut p.routes, v.route.unwrap_or(""), 1, at, MAX_ROUTES);
        add(&mut p.devices, v.device, 1, at, MAX_DEVICES);
    }

    pub fn sweep(&mut self) {
        let since = now().saturating_sub(KEEP);
        for people in self.0.values_mut() {
            people.retain(|_, p| p.last >= since);
            for p in people.values_mut() {
                for map in [&mut p.ips, &mut p.routes, &mut p.devices] {
                    map.retain(|_, u| u.last >= since);
                }
            }
        }
    }

    pub fn of(&self, app: &str) -> impl Iterator<Item = &Person> {
        self.0.get(app).into_iter().flat_map(HashMap::values)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn junta_y_no_crece_sin_fin() {
        let mut a = Accounts::default();
        let who = |user: &str, customer: &str| Who {
            user_id: Some(user.into()),
            customer_id: Some(customer.into()),
            ..Who::default()
        };
        let mut go = |who: &Who, ip: &str, route| {
            a.visit(
                "a",
                &Visit {
                    who,
                    ip,
                    route,
                    device: "Celular",
                    stopped: false,
                    failed: false,
                },
            )
        };
        go(&who("1", "x"), "1.1.1.1", Some("GET /a"));
        go(&who("2", "x"), "1.1.1.1", None);
        for i in 0..100 {
            go(&who("3", "y"), &format!("2.2.2.{i}"), Some("GET /b"));
        }
        let mut all = Person::default();
        a.of("a")
            .filter(|p| By::Customer.id(&p.who).is_some_and(|c| c == "x"))
            .for_each(|p| all.merge(p));
        assert_eq!((all.requests, all.ips["1.1.1.1"].n), (2, 2));
        assert_eq!(all.routes.len(), 1);
        let busy = a.of("a").find(|p| p.requests == 100).unwrap();
        assert_eq!(busy.ips.len(), MAX_IPS);
        for i in 0..MAX_PEOPLE + 5 {
            let who = who(&i.to_string(), "z");
            a.visit(
                "a",
                &Visit {
                    who: &who,
                    ip: "",
                    route: None,
                    device: "",
                    stopped: false,
                    failed: false,
                },
            );
        }
        assert_eq!(a.of("a").count(), MAX_PEOPLE);
    }
}
