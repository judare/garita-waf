//! Junta en grupos a quienes usan un proyecto parecido, para comparar a cada uno con los suyos. Decide solo cuántos hay y
//! dónde va cada quien, por su historial y no por lo que hace en este momento: quien se roba una cuenta no cambia de
//! grupo al usarla distinto. Lo que alguien puso a mano (un nombre, mover, sacar) se respeta al rehacerlos.

use crate::{
    behavior::Row,
    neural::{Dice, Pace},
    store::DAY,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const MOST: usize = 8;
/// Con menos gente no se sabe qué es lo común de un grupo.
const FEW: usize = 5;
/// Horas activas, en al menos dos días, con que ya se sabe cómo es alguien.
const ENOUGH: u32 = 8;
/// Qué tan separados tienen que quedar para que valga la pena partirlos (silueta, de -1 a 1), y cuánto mejor tiene que
/// ser otro reparto para cambiar el que ya había.
const APART: f64 = 0.25;
const BETTER: f64 = 0.1;
/// Lo que tiene que haber entre un grupo y otro, en desviaciones: sin esto, a gente toda igual la parten minutos.
const GAP: f64 = 1.0;
/// Días que se recuerda que alguien cambió de grupo.
const CHANGED: u64 = 7 * DAY;

const P: usize = 9;
type Point = [f64; P];
/// Cuánto tiene que variar cada cosa, por lo menos, para contar como diferencia: solicitudes, datos, rutas, IP, lo que
/// cambia, ritmo, la hora (seno y coseno) y si es una cuenta.
const LEAST: Point = [0.35, 0.35, 0.35, 0.35, 0.12, 0.12, 0.35, 0.35, 0.25];
/// Cómo se le dice a un grupo que tiene mucho o poco de cada cosa.
const TRAITS: [(&str, &str); 6] = [
    ("much", "little"),
    ("items", ""),
    ("routes", "few-routes"),
    ("ips", ""),
    ("writes", "reads"),
    ("steady", ""),
];

/// Cómo ha sido alguien, sumado hora por hora.
#[derive(Default, Clone)]
pub struct Profile {
    sum: [f32; P],
    hours: u32,
    /// Uno por día, de los últimos 32
    days: u32,
}

impl Profile {
    pub fn add(&mut self, row: &Row, seen: &[f32]) {
        let ln = |x: u32| (1.0 + x as f32).ln();
        let part = [
            ln(row.n),
            ln(row.ids),
            ln(row.routes),
            ln(row.ips),
            seen[0] / 100.0,
            seen[1] / 100.0,
            seen[2],
            seen[3],
            f32::from(u8::from(!row.of.starts_with("ip "))),
        ];
        for (sum, x) in self.sum.iter_mut().zip(part) {
            *sum += x;
        }
        self.hours += 1;
        self.days |= 1 << (row.at / DAY % 32);
    }

    fn known(&self) -> bool {
        self.hours >= ENOUGH && self.days.count_ones() >= 2
    }

    fn point(&self) -> Point {
        self.sum
            .map(|x| f64::from(x) / f64::from(self.hours.max(1)))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Member {
    /// `user 12`, `customer 5` o `ip 1.2.3.4`
    pub of: String,
    pub hours: u32,
    /// Lo que pide en una hora común
    pub n: u32,
}

#[derive(Debug, Clone, Default)]
pub struct Crowd {
    pub id: String,
    pub members: Vec<Member>,
    /// En qué se distingue (`TRAITS`), lo que más primero
    pub traits: Vec<&'static str>,
    /// Lo común en una hora: solicitudes, datos, rutas y porcentaje que cambia algo
    pub usual: [u32; 4],
}

/// Alguien que el sistema pasó de un grupo a otro.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Change {
    pub of: String,
    pub from: String,
    pub to: String,
    pub at: u64,
}

/// Lo que se guarda de un día para otro.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Before {
    next: u32,
    crowds: Vec<(String, Vec<String>)>,
    pub changes: Vec<Change>,
}

/// Lo que se puso a mano en el panel.
#[derive(Default, Clone)]
pub struct Hand {
    /// Grupo → cómo le pusieron
    pub names: BTreeMap<String, String>,
    /// Quién → su grupo; vacío = en ninguno
    pub moved: BTreeMap<String, String>,
}

fn far(a: &Point, b: &Point) -> f64 {
    a.iter().zip(b).map(|(x, y)| (x - y).powi(2)).sum()
}

fn nearest(p: &Point, centers: &[Point]) -> usize {
    let all = centers.iter().enumerate();
    all.min_by(|a, b| far(p, a.1).total_cmp(&far(p, b.1)))
        .map_or(0, |(i, _)| i)
}

/// Reparte y corre los centros hasta que nadie se mueva.
fn settle(points: &[Point], mut centers: Vec<Point>, pace: &mut Pace) -> (Vec<Point>, Vec<usize>) {
    let mut place = vec![usize::MAX; points.len()];
    for _ in 0..40 {
        let next: Vec<usize> = points.iter().map(|p| nearest(p, &centers)).collect();
        pace.breathe();
        if next == place {
            break;
        }
        place = next;
        for (c, center) in centers.iter_mut().enumerate() {
            let mine = || points.iter().zip(&place).filter(|(_, at)| **at == c);
            let n = mine().count();
            if n > 0 {
                for (i, x) in center.iter_mut().enumerate() {
                    *x = mine().map(|(p, _)| p[i]).sum::<f64>() / n as f64;
                }
            }
        }
    }
    (centers, place)
}

/// Unos centros de partida lejos entre sí (k-means++).
fn start(points: &[Point], k: usize, dice: &mut Dice) -> Vec<Point> {
    let mut centers = vec![points[(dice.next() % points.len() as u64) as usize]];
    while centers.len() < k {
        let away: Vec<f64> = points
            .iter()
            .map(|p| far(p, &centers[nearest(p, &centers)]))
            .collect();
        let mut left = dice.unit() * away.iter().sum::<f64>();
        let at = away.iter().position(|d| {
            left -= d;
            left <= 0.0
        });
        centers.push(points[at.unwrap_or(points.len() - 1)]);
    }
    centers
}

/// Qué tan bien separados están: cerca de 1, mucho; cerca de 0, nada. Con unos cuantos basta para saberlo.
fn silhouette(points: &[Point], place: &[usize], k: usize, pace: &mut Pace) -> f64 {
    if k < 2 {
        return APART;
    }
    let step = points.len().div_ceil(300);
    let some: Vec<usize> = (0..points.len()).step_by(step).collect();
    let mut total = 0.0;
    for i in &some {
        let mut sums = vec![(0.0, 0u32); k];
        for j in some.iter().filter(|j| *j != i) {
            let (sum, n) = &mut sums[place[*j]];
            *sum += far(&points[*i], &points[*j]).sqrt();
            *n += 1;
        }
        let mean = |(sum, n): &(f64, u32)| sum / f64::from(*n);
        let own = &sums[place[*i]];
        let others = sums.iter().enumerate();
        let other = others
            .filter(|(c, s)| *c != place[*i] && s.1 > 0)
            .map(|(_, s)| mean(s))
            .fold(f64::INFINITY, f64::min);
        if own.1 > 0 && other.is_finite() {
            let own = mean(own);
            total += (other - own) / other.max(own).max(1e-9);
        }
        pace.breathe();
    }
    total / some.len() as f64
}

fn close(centers: &[Point]) -> bool {
    let mut pairs = centers.iter().enumerate();
    pairs.any(|(i, a)| centers[..i].iter().any(|b| far(a, b) < GAP * GAP))
}

fn sizes(place: &[usize], k: usize) -> Vec<usize> {
    let mut n = vec![0; k];
    place.iter().for_each(|c| n[*c] += 1);
    n
}

/// El mejor reparto desde cero: de uno a `MOST` grupos.
fn fresh(points: &[Point], pace: &mut Pace) -> (Vec<Point>, Vec<usize>, f64) {
    let mut dice = Dice::new();
    let (centers, place) = settle(points, start(points, 1, &mut dice), pace);
    let mut best = (centers, place, APART);
    for k in 2..=MOST.min(points.len() / FEW) {
        for _ in 0..4 {
            let (centers, place) = settle(points, start(points, k, &mut dice), pace);
            if sizes(&place, k).iter().any(|n| *n < FEW) || close(&centers) {
                continue;
            }
            let good = silhouette(points, &place, k, pace);
            // con casi lo mismo, menos grupos
            if good > best.2 + 0.02 {
                best = (centers, place, good);
            }
        }
    }
    best
}

/// Arma los grupos de hoy a partir de cómo ha sido cada quien y de los de ayer.
pub fn arrange(
    people: &HashMap<String, Profile>,
    before: Before,
    hand: &Hand,
    at: u64,
    pace: &mut Pace,
) -> (Vec<Crowd>, Before) {
    let mut names: Vec<&String> = people
        .iter()
        .filter(|(of, p)| p.known() && !hand.moved.contains_key(*of))
        .map(|(of, _)| of)
        .collect();
    // siempre en el mismo orden: con lo mismo salen los mismos grupos
    names.sort_unstable();
    // muy pocos para partirlos: se quedan los que ya había
    if names.len() < 2 * FEW && before.crowds.is_empty() {
        return (vec![], before);
    }
    let raw: Vec<Point> = names.iter().map(|of| people[*of].point()).collect();
    let n = raw.len().max(1) as f64;
    let mut mean = [0.0; P];
    let mut spread = LEAST;
    for i in 0..P {
        mean[i] = raw.iter().map(|p| p[i]).sum::<f64>() / n;
        let var = raw.iter().map(|p| (p[i] - mean[i]).powi(2)).sum::<f64>() / n;
        spread[i] = var.sqrt().max(LEAST[i]);
    }
    let scale = |p: &Point| std::array::from_fn::<f64, P, _>(|i| (p[i] - mean[i]) / spread[i]);
    let points: Vec<Point> = raw.iter().map(scale).collect();
    // los que alguien tocó no desaparecen
    let kept = |id: &String| hand.names.contains_key(id) || hand.moved.values().any(|to| to == id);

    // los de ayer, con la gente de hoy
    let old: HashMap<&String, usize> = before
        .crowds
        .iter()
        .enumerate()
        .flat_map(|(c, (_, all))| all.iter().map(move |of| (of, c)))
        .collect();
    let mut ids: Vec<String> = vec![];
    let mut centers: Vec<Point> = vec![];
    for (c, (id, _)) in before.crowds.iter().enumerate() {
        let mine: Vec<&Point> = names
            .iter()
            .zip(&points)
            .filter(|(of, _)| old.get(*of) == Some(&c))
            .map(|(_, p)| p)
            .collect();
        if mine.is_empty() || mine.len() < FEW && !kept(id) {
            continue;
        }
        let center = |i| mine.iter().map(|p| p[i]).sum::<f64>() / mine.len() as f64;
        centers.push(std::array::from_fn(center));
        ids.push(id.clone());
    }
    // si se perdió lo guardado, un grupo nuevo no hereda el nombre de otro
    let named = hand.names.keys().chain(hand.moved.values());
    let used = named.filter_map(|id| id.strip_prefix('g')?.parse().ok());
    let mut next = used.fold(before.next, u32::max);
    let mut place = vec![];
    let mut warm = f64::NEG_INFINITY;
    if !centers.is_empty() {
        (centers, place) = settle(&points, centers, pace);
        // si con los días se volvieron iguales, cualquier otro reparto es mejor
        if !close(&centers) {
            warm = silhouette(&points, &place, centers.len(), pace);
        }
    }
    if points.len() >= 2 * FEW {
        let (new_centers, new_place, good) = fresh(&points, pace);
        // cada nuevo hereda el de ayer con quien comparte más gente
        let mut shared: Vec<(usize, usize, usize)> = vec![];
        for new in 0..new_centers.len() {
            for (o, (_, all)) in before.crowds.iter().enumerate() {
                let mine = names.iter().zip(&new_place);
                let both = mine
                    .filter(|(of, at)| **at == new && old.get(*of) == Some(&o))
                    .count();
                if both * 3 > all.len().min(sizes(&new_place, new_centers.len())[new]) {
                    shared.push((both, new, o));
                }
            }
        }
        shared.sort_unstable_by(|a, b| b.cmp(a));
        let mut heir: HashMap<usize, usize> = HashMap::new();
        for (_, new, o) in shared {
            if !heir.contains_key(&new) && !heir.values().any(|x| *x == o) {
                heir.insert(new, o);
            }
        }
        let crowds = before.crowds.iter().enumerate();
        let lost = crowds
            .filter(|(o, (id, _))| kept(id) && !heir.values().any(|x| x == o))
            .count();
        if centers.is_empty() || good > warm + BETTER && lost == 0 {
            ids = (0..new_centers.len())
                .map(|new| match heir.get(&new) {
                    Some(o) => before.crowds[*o].0.clone(),
                    None => {
                        next += 1;
                        format!("g{next}")
                    }
                })
                .collect();
            (centers, place) = (new_centers, new_place);
        }
    }

    let member = |of: &String| {
        let p = people.get(of);
        Member {
            of: of.clone(),
            hours: p.map_or(0, |p| p.hours),
            n: p.map_or(0, |p| (p.point()[0].exp() - 1.0).round() as u32),
        }
    };
    let mut crowds: Vec<Crowd> = ids
        .iter()
        .zip(&centers)
        .map(|(id, center)| Crowd {
            id: id.clone(),
            traits: traits(center, mean[8] + center[8] * spread[8]),
            usual: usual(std::array::from_fn(|i| mean[i] + center[i] * spread[i])),
            ..Crowd::default()
        })
        .collect();
    // los que se tocaron a mano y hoy no tienen a nadie
    for (id, _) in &before.crowds {
        if kept(id) && !ids.contains(id) {
            crowds.push(Crowd {
                id: id.clone(),
                ..Crowd::default()
            });
        }
    }
    for (of, c) in names.iter().zip(&place) {
        crowds[*c].members.push(member(of));
    }
    for (of, to) in &hand.moved {
        if let Some(c) = crowds.iter_mut().find(|c| c.id == *to) {
            c.members.push(member(of));
        }
    }
    crowds.retain(|c| !c.members.is_empty() || kept(&c.id));

    // quién cambió solo; si su grupo de ayer ya no existe, no es que haya cambiado
    let alive: HashSet<&String> = crowds.iter().map(|c| &c.id).collect();
    let mut changes = before.changes;
    changes.retain(|c| at.saturating_sub(c.at) < CHANGED && alive.contains(&c.to));
    for c in &crowds {
        for m in &c.members {
            let Some(from) = old.get(&m.of).map(|o| &before.crowds[*o].0) else {
                continue;
            };
            if *from != c.id && alive.contains(from) && !hand.moved.contains_key(&m.of) {
                changes.retain(|x| x.of != m.of);
                changes.push(Change {
                    of: m.of.clone(),
                    from: from.clone(),
                    to: c.id.clone(),
                    at,
                });
            }
        }
    }
    let extra = changes.len().saturating_sub(500);
    changes.drain(..extra);
    let after = Before {
        next,
        crowds: crowds
            .iter()
            .map(|c| {
                // los movidos a mano no: al soltarlos, no es que hayan cambiado solos
                let own = c.members.iter().map(|m| &m.of);
                let own = own.filter(|of| !hand.moved.contains_key(*of));
                (c.id.clone(), own.cloned().collect())
            })
            .collect(),
        changes,
    };
    (crowds, after)
}

fn usual(p: Point) -> [u32; 4] {
    let count = |x: f64| (x.exp() - 1.0).round().max(0.0) as u32;
    [
        count(p[0]),
        count(p[1]),
        count(p[2]),
        (p[4] * 100.0).round() as u32,
    ]
}

fn traits(center: &Point, account: f64) -> Vec<&'static str> {
    let mut found: Vec<(f64, &str)> = TRAITS
        .iter()
        .zip(center)
        .map(|((more, less), z)| (z.abs(), if *z > 0.0 { *more } else { *less }))
        .filter(|(z, name)| *z > 0.5 && !name.is_empty())
        .collect();
    found.sort_by(|a, b| b.0.total_cmp(&a.0));
    let ip = (account < 0.5).then_some("ip");
    ip.into_iter()
        .chain(found.into_iter().map(|f| f.1))
        .take(2)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::neural::{lesson, tests::people as rows};

    fn profiles(rows: &[Row]) -> HashMap<String, Profile> {
        let mut all = HashMap::<String, Profile>::new();
        for r in rows {
            let p = all.entry(r.of.clone()).or_default();
            p.add(r, &crate::neural::habits(&lesson(r)));
        }
        all
    }

    fn day(people: &HashMap<String, Profile>, before: Before, hand: &Hand) -> (Vec<Crowd>, Before) {
        arrange(people, before, hand, 100 * DAY, &mut Pace::new(100))
    }

    fn of<'a>(crowds: &'a [Crowd], who: &str) -> Option<&'a Crowd> {
        crowds
            .iter()
            .find(|c| c.members.iter().any(|m| m.of == who))
    }

    #[test]
    fn hace_los_grupos_solo_y_no_los_revuelve() {
        let (crowds, before) = day(
            &profiles(&rows(100, 20, 5)),
            Before::default(),
            &Hand::default(),
        );
        for c in &crowds {
            println!("{} {} {:?} {:?}", c.id, c.members.len(), c.traits, c.usual);
        }
        // los tres tipos que hay: 60 miran, 30 operan y 10 son integraciones
        let mut n: Vec<usize> = crowds.iter().map(|c| c.members.len()).collect();
        n.sort_unstable();
        assert_eq!(n, [10, 30, 60]);
        assert!(of(&crowds, "user 0").unwrap().traits.contains(&"reads"));
        // al otro día, con otras horas, los mismos con el mismo id
        let (again, _) = day(&profiles(&rows(100, 20, 8)), before, &Hand::default());
        for who in ["user 0", "user 7", "user 9"] {
            assert_eq!(of(&again, who).unwrap().id, of(&crowds, who).unwrap().id);
        }
    }

    #[test]
    fn todos_iguales_son_un_solo_grupo() {
        let same: Vec<Row> = rows(200, 20, 5)
            .into_iter()
            .filter(|r| r.of[5..].parse::<usize>().unwrap() % 10 < 6)
            .collect();
        let (crowds, _) = day(&profiles(&same), Before::default(), &Hand::default());
        assert_eq!(crowds.len(), 1);
        // con cuatro gatos no hay grupos
        let few = profiles(&rows(6, 20, 5));
        assert!(day(&few, Before::default(), &Hand::default()).0.is_empty());
    }

    #[test]
    fn lo_que_se_hace_a_mano_se_respeta() {
        let people = profiles(&rows(100, 20, 5));
        let (crowds, before) = day(&people, Before::default(), &Hand::default());
        let (looks, works) = (
            of(&crowds, "user 0").unwrap().id.clone(),
            of(&crowds, "user 7").unwrap().id.clone(),
        );
        let robots = of(&crowds, "user 9").unwrap().id.clone();
        let mut hand = Hand::default();
        hand.moved.insert("user 0".into(), works.clone());
        hand.moved.insert("user 1".into(), String::new());
        hand.names.insert(robots.clone(), "Integraciones".into());
        let (next, before) = day(&people, before, &hand);
        assert_eq!(of(&next, "user 0").unwrap().id, works);
        assert!(of(&next, "user 1").is_none());
        // nadie cambió por su cuenta
        assert!(before.changes.is_empty());
        // aunque se vayan todos, el que tiene nombre queda
        let left: HashMap<_, _> = people
            .iter()
            .filter(|(of, _)| !of.ends_with('9'))
            .map(|(of, p)| (of.clone(), p.clone()))
            .collect();
        let (next, before) = day(&left, before, &hand);
        let empty = next.iter().find(|c| c.id == robots).unwrap();
        assert!(empty.members.is_empty());
        assert!(of(&next, "user 2").is_some_and(|c| c.id == looks));

        // quien empieza a usarlo como otros pasa a ese grupo, y queda anotado
        let mut moved = people.clone();
        moved.insert("user 2".into(), people["user 7"].clone());
        let (next, before) = day(&moved, before, &hand);
        assert_eq!(of(&next, "user 2").unwrap().id, works);
        let change = before.changes.iter().find(|c| c.of == "user 2").unwrap();
        assert_eq!((&change.from, &change.to), (&looks, &works));
    }
}
