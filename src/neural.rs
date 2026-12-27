//! Una red neuronal pequeña (autoencoder, unos 600 números) que aprende cómo se ve una hora normal en un proyecto. Aprieta
//! los datos de alguien a 4 números y trata de armarlos de nuevo: lo que no le sale es lo raro, y dice qué fue. Aprende
//! en este servidor, sin ejemplos de ataques.

use crate::behavior::Row;
use std::{
    f64::consts::TAU,
    time::{Duration, Instant},
};

/// Horas de uso y días con que ya vale la pena aprender.
pub const ENOUGH: usize = 300;
pub const ENOUGH_DAYS: usize = 3;
/// Con menos solicitudes en la hora no se puntúa a nadie.
pub const FEW: u32 = 20;

/// Lo que se mira. Todo va en el sentido de "más es sospechoso": pedir menos que siempre no lo es.
struct Input {
    name: &'static str,
    percent: bool,
}
const fn count(name: &'static str) -> Input {
    Input {
        name,
        percent: false,
    }
}
const fn share(name: &'static str) -> Input {
    Input {
        name,
        percent: true,
    }
}
const SEEN: usize = 16;
static INPUTS: [Input; SEEN] = [
    count("solicitudes"),
    count("solicitudes en un minuto"),
    count("datos distintos"),
    count("datos en orden"),
    count("rutas distintas"),
    count("IP distintas"),
    count("países"),
    count("equipos distintos"),
    count("cuentas en la misma IP"),
    count("veces lo que suele pedir"),
    share("solicitudes que cambian algo"),
    share("respuestas 401"),
    share("respuestas 403"),
    share("respuestas 404"),
    share("respuestas 500"),
    share("ritmo de programa"),
];
/// Además, la hora del día y si es una cuenta: ayudan a saber qué es normal, pero no son raros.
const N: usize = SEEN + 3;
const SHAPE: [usize; 5] = [N, 12, 4, 12, N];

type Values = [f64; N];

/// Los números de una hora, como se leen.
fn values(r: &Row) -> Values {
    let n = f64::from(r.n);
    // con pocas solicitudes un porcentaje no dice nada
    let of = |part: u32| 100.0 * f64::from(part) / (n + 5.0);
    let steady = if r.gap > 0 {
        100.0 / (1.0 + f64::from(r.spread) / f64::from(r.gap)) * n / (n + 20.0)
    } else {
        0.0
    };
    let times = if r.usual > 0 {
        n / f64::from(r.usual)
    } else {
        1.0
    };
    let hour = (r.at / crate::store::HOUR % 24) as f64 / 24.0 * TAU;
    [
        n,
        f64::from(r.peak),
        f64::from(r.ids),
        f64::from(r.steps),
        f64::from(r.routes),
        f64::from(r.ips),
        f64::from(r.countries),
        f64::from(r.devices),
        f64::from(r.users),
        times,
        of(r.writes),
        of(r.e401),
        of(r.e403),
        of(r.e404),
        of(r.e500),
        steady,
        hour.sin(),
        hour.cos(),
        f64::from(u8::from(!r.of.starts_with("ip "))),
    ]
}

/// Los conteos en logaritmo: de 10 a 100 pesa como de 100 a 1000.
fn scaled(mut v: Values) -> Values {
    for (x, input) in v.iter_mut().zip(&INPUTS) {
        *x = if input.percent {
            *x / 100.0
        } else {
            (1.0 + *x).ln()
        };
    }
    v
}

/// Lo que más se salió de lo normal.
#[derive(Debug, Clone, PartialEq)]
pub struct Reason {
    pub name: &'static str,
    pub value: f64,
    /// Lo de la mitad de las horas de su grupo, o de todo el proyecto si no tiene
    pub usual: f64,
    pub percent: bool,
}

/// Qué es lo común para unos: todo el proyecto, o un grupo.
#[derive(Clone)]
struct Norm {
    mean: Values,
    spread: Values,
    usual: Values,
    /// El error que casi ninguna de sus horas pasa (99 %)
    top: f64,
}

struct Mind {
    /// Pesos y sesgos de cada capa
    layers: Vec<(Vec<f64>, Vec<f64>)>,
    /// `None` = tiene muy pocas horas para saberlo
    norms: Vec<Option<Norm>>,
}

/// Lo que sabe de un proyecto: una red mira a cada quien frente a su grupo, y la otra, frente a todos, a quien no tiene
/// grupo todavía.
pub struct Net {
    all: Mind,
    crowds: Option<Mind>,
    pub rows: usize,
    pub at: u64,
}

/// Horas con que se sabe qué es lo común de un grupo.
const CROWD: usize = 60;

/// Una hora como la usa el entrenamiento: compacta, para que quepan muchas.
/// Al final va de quién es, y después su grupo: 0 es ninguno.
pub type Lesson = [f32; N + 1];

pub fn lesson(row: &Row) -> Lesson {
    let v = values(row);
    std::array::from_fn(|i| v.get(i).map_or(0.0, |x| *x as f32))
}

/// Lo que le sirve a `crowds.rs`: cuánto cambia, su ritmo y la hora.
pub fn habits(v: &Lesson) -> [f32; 4] {
    [v[10], v[15], v[SEEN], v[SEEN + 1]]
}

pub fn set_mark(v: &mut Lesson, mark: usize) {
    v[N] = mark as f32;
}

pub fn mark(v: &Lesson) -> usize {
    v[N] as usize
}

fn wide(v: &Lesson) -> Values {
    std::array::from_fn(|i| f64::from(v[i]))
}

/// Trabaja un momento y descansa lo que haga falta para no pasar de este porcentaje de un núcleo.
pub struct Pace {
    cpu: u32,
    since: Instant,
}

/// Lo que se trabaja de corrido.
const TURN: Duration = Duration::from_millis(5);

impl Pace {
    pub fn new(cpu: u32) -> Self {
        Self {
            cpu: cpu.clamp(1, 100),
            since: Instant::now(),
        }
    }

    pub fn breathe(&mut self) {
        let worked = self.since.elapsed();
        if self.cpu < 100 && worked >= TURN {
            std::thread::sleep(worked * (100 - self.cpu) / self.cpu);
            self.since = Instant::now();
        }
    }
}

/// Siempre los mismos: con los mismos datos aprende lo mismo.
pub struct Dice(u64);
impl Dice {
    pub fn new() -> Self {
        Self(0x9E37_79B9_7F4A_7C15)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// Lo que recuerda Adam de cada número.
struct Adam {
    m: Vec<f64>,
    v: Vec<f64>,
}
impl Adam {
    fn new(n: usize) -> Self {
        Self {
            m: vec![0.0; n],
            v: vec![0.0; n],
        }
    }

    fn step(&mut self, values: &mut [f64], slope: &mut [f64], rate: f64, t: i32) {
        let (fix_m, fix_v) = (1.0 - 0.9f64.powi(t), 1.0 - 0.999f64.powi(t));
        for (i, value) in values.iter_mut().enumerate() {
            let g = std::mem::take(&mut slope[i]);
            self.m[i] = 0.9 * self.m[i] + 0.1 * g;
            self.v[i] = 0.999 * self.v[i] + 0.001 * g * g;
            *value -= rate * (self.m[i] / fix_m) / ((self.v[i] / fix_v).sqrt() + 1e-8);
        }
    }
}

/// La mitad de estas horas tiene menos, y la otra más; en cada cosa.
fn middle(data: &[Lesson], pace: &mut Pace) -> Values {
    let mut column = vec![0f32; data.len()];
    std::array::from_fn(|i| {
        for (x, v) in column.iter_mut().zip(data) {
            *x = v[i];
        }
        let half = column.len() / 2;
        let found = f64::from(*column.select_nth_unstable_by(half, f32::total_cmp).1);
        pace.breathe();
        found
    })
}

impl Norm {
    /// De horas que ya están en su escala.
    fn new(data: &[Lesson], usual: Values, pace: &mut Pace) -> Self {
        let mut norm = Self {
            mean: [0.0; N],
            spread: [0.0; N],
            usual,
            top: 0.0,
        };
        let n = data.len() as f64;
        for i in 0..N {
            let all = || data.iter().map(|v| f64::from(v[i]));
            let mean = all().sum::<f64>() / n;
            let var = all().map(|x| (x - mean).powi(2)).sum::<f64>() / n;
            // lo que nunca cambia también tiene su margen: un segundo país no es el fin del mundo
            let least = if INPUTS.get(i).is_some_and(|x| x.percent) {
                0.1
            } else {
                0.5
            };
            (norm.mean[i], norm.spread[i]) = (mean, var.sqrt().max(least));
            pace.breathe();
        }
        norm
    }

    fn of(&self, mut v: Values) -> Values {
        for (i, x) in v.iter_mut().enumerate() {
            *x = ((*x - self.mean[i]) / self.spread[i]).clamp(-12.0, 12.0);
        }
        v
    }
}

impl Net {
    /// Aprende de estas horas, y en su lugar: no hace otra copia. `None` si son pocas. Cada una trae marcado su grupo,
    /// del 1 a `crowds`.
    pub fn train(data: &mut [Lesson], crowds: usize, at: u64, pace: &mut Pace) -> Option<Self> {
        if data.len() < ENOUGH {
            return None;
        }
        // por grupo: así cada uno es un pedazo seguido
        data.sort_unstable_by_key(mark);
        let slice = |data: &[Lesson], c: usize| {
            let from = data.partition_point(|v| mark(v) < c);
            from..data.partition_point(|v| mark(v) <= c)
        };
        let usual = middle(data, pace);
        let each: Vec<_> = (1..=crowds)
            .map(|c| {
                let mine = slice(data, c);
                (mine.len() >= CROWD).then(|| middle(&data[mine], pace))
            })
            .collect();
        for v in data.iter_mut() {
            let scaled = scaled(wide(v));
            for (x, y) in v.iter_mut().zip(scaled) {
                *x = y as f32;
            }
        }
        pace.breathe();
        let mut norms = vec![];
        for (i, usual) in each.into_iter().enumerate() {
            let mine = slice(data, i + 1);
            norms.push(usual.map(|usual| Norm::new(&data[mine], usual, pace)));
        }
        let whole = Norm::new(data, usual, pace);
        let all = Mind::train(data, vec![Some(whole)], |_| 0, pace)?;
        // los que se pueden comparar con su grupo, juntos al comienzo
        let known = |v: &Lesson| mark(v).checked_sub(1).is_some_and(|c| norms[c].is_some());
        data.sort_unstable_by_key(|v| !known(v));
        let grouped = data.partition_point(known);
        let crowds = (grouped >= ENOUGH / 2)
            .then(|| Mind::train(&mut data[..grouped], norms, |v| mark(v) - 1, pace))
            .flatten();
        Some(Self {
            all,
            crowds,
            rows: data.len(),
            at,
        })
    }

    /// De 0 a 100 qué tan raro es, por qué, y si se comparó con su grupo (del 1 en adelante; 0 = no tiene). 70 es más
    /// raro que el 99 % de las horas de los suyos.
    pub fn score(&self, row: &Row, crowd: usize) -> (u32, Vec<Reason>, bool) {
        if row.n < FEW {
            return (0, vec![], false);
        }
        let own = crowd.checked_sub(1).and_then(|c| {
            let mind = self.crowds.as_ref()?;
            Some((mind, mind.norms.get(c)?.as_ref()?))
        });
        let grouped = own.is_some();
        let Some((mind, norm)) = own.or(self.all.norms[0].as_ref().map(|n| (&self.all, n))) else {
            return (0, vec![], false);
        };
        let raw = values(row);
        let (all, each) = mind.error(&norm.of(scaled(raw)));
        let score = 100.0 * (1.0 - (-1.2 * all / norm.top).exp());
        let mut order: Vec<usize> = (0..SEEN).filter(|i| each[*i] > all * 0.12).collect();
        order.sort_unstable_by(|a, b| each[*b].total_cmp(&each[*a]));
        let why = order.into_iter().take(3).map(|i| Reason {
            name: INPUTS[i].name,
            value: raw[i],
            usual: norm.usual[i],
            percent: INPUTS[i].percent,
        });
        (score as u32, why.collect(), grouped)
    }
}

impl Mind {
    /// `which` dice con qué norma se mira cada hora.
    fn train(
        data: &mut [Lesson],
        norms: Vec<Option<Norm>>,
        which: impl Fn(&Lesson) -> usize,
        pace: &mut Pace,
    ) -> Option<Self> {
        let mut net = Self {
            layers: vec![],
            norms,
        };
        let mut dice = Dice::new();
        for w in SHAPE.windows(2) {
            let size = (6.0 / (w[0] + w[1]) as f64).sqrt();
            let weights = (0..w[0] * w[1])
                .map(|_| (dice.unit() * 2.0 - 1.0) * size)
                .collect();
            net.layers.push((weights, vec![0.0; w[1]]));
        }
        // la primera mitad con todo; la segunda, sin lo que peor le sale: un abuso viejo no se vuelve normal
        let steps = (data.len() * 40).clamp(20_000, 200_000) / 2;
        let edge = data.len() * 99 / 100;
        net.learn(data, &which, steps, 4e-3, &mut dice, pace);
        net.sort(data, &which, pace);
        net.learn(&data[..edge], &which, steps, 1e-3, &mut dice, pace);
        let mut errors: Vec<Vec<f32>> = vec![vec![]; net.norms.len()];
        for v in data.iter() {
            errors[which(v)].push(net.error(&net.look(v, &which)).0 as f32);
            pace.breathe();
        }
        for (norm, mut errors) in net.norms.iter_mut().zip(errors) {
            if let Some(norm) = norm
                && !errors.is_empty()
            {
                let edge = errors.len() * 99 / 100;
                let top = *errors.select_nth_unstable_by(edge, f32::total_cmp).1;
                norm.top = f64::from(top).max(6.0);
            }
        }
        let good = net.norms.iter().flatten().all(|n| n.top.is_finite())
            && net.layers.iter().all(|l| l.0.iter().all(|w| w.is_finite()));
        good.then_some(net)
    }

    /// Una hora, frente a lo común de los suyos.
    fn look(&self, v: &Lesson, which: &impl Fn(&Lesson) -> usize) -> Values {
        match &self.norms[which(v)] {
            Some(norm) => norm.of(wide(v)),
            None => [0.0; N],
        }
    }

    /// De lo que mejor le sale a lo que peor.
    fn sort(&self, data: &mut [Lesson], which: &impl Fn(&Lesson) -> usize, pace: &mut Pace) {
        let mut errors = Vec::with_capacity(data.len());
        for v in data.iter() {
            errors.push(self.error(&self.look(v, which)).0 as f32);
            pace.breathe();
        }
        let mut order: Vec<u32> = (0..data.len() as u32).collect();
        order.sort_unstable_by(|a, b| errors[*a as usize].total_cmp(&errors[*b as usize]));
        drop(errors);
        // cada uno a su puesto, siguiendo los ciclos: sin copiarlos todos
        for i in 0..order.len() {
            let mut from = order[i] as usize;
            while from < i {
                from = order[from] as usize;
            }
            data.swap(i, from);
        }
        pace.breathe();
    }

    /// Lo que sale de cada capa, con la entrada de primera. La última no se aprieta: es lo que cree que vio.
    fn pass(&self, v: &Values) -> Vec<Vec<f64>> {
        let mut out = vec![v.to_vec()];
        for (l, (weights, bias)) in self.layers.iter().enumerate() {
            let from = &out[l];
            let next = bias.iter().enumerate().map(|(j, b)| {
                let row = &weights[j * from.len()..(j + 1) * from.len()];
                let sum = b + row.iter().zip(from).map(|(w, x)| w * x).sum::<f64>();
                if l + 1 < self.layers.len() {
                    sum.tanh()
                } else {
                    sum
                }
            });
            let next = next.collect();
            out.push(next);
        }
        out
    }

    fn learn(
        &mut self,
        data: &[Lesson],
        which: &impl Fn(&Lesson) -> usize,
        steps: usize,
        rate: f64,
        dice: &mut Dice,
        pace: &mut Pace,
    ) {
        const BATCH: usize = 16;
        let sizes: Vec<_> = self.layers.iter().map(|l| (l.0.len(), l.1.len())).collect();
        let mut adam: Vec<_> = sizes
            .iter()
            .map(|(w, b)| (Adam::new(*w), Adam::new(*b)))
            .collect();
        let mut slopes: Vec<_> = sizes
            .iter()
            .map(|(w, b)| (vec![0.0; *w], vec![0.0; *b]))
            .collect();
        for t in 1..=steps / BATCH {
            pace.breathe();
            for _ in 0..BATCH {
                let v = &data[(dice.next() % data.len() as u64) as usize];
                let v = &self.look(v, which);
                let out = self.pass(v);
                let mut wrong: Vec<f64> = out[self.layers.len()]
                    .iter()
                    .zip(v)
                    .map(|(y, x)| 2.0 * (y - x) / (N * BATCH) as f64)
                    .collect();
                for l in (0..self.layers.len()).rev() {
                    let from = &out[l];
                    let weights = &self.layers[l].0;
                    let mut back = vec![0.0; from.len()];
                    for (j, e) in wrong.iter().enumerate() {
                        slopes[l].1[j] += e;
                        for (i, x) in from.iter().enumerate() {
                            slopes[l].0[j * from.len() + i] += e * x;
                            back[i] += e * weights[j * from.len() + i];
                        }
                    }
                    for (b, x) in back.iter_mut().zip(from) {
                        *b *= 1.0 - x * x;
                    }
                    wrong = back;
                }
            }
            let rate = rate * (1.0 - 0.9 * (t * BATCH) as f64 / steps as f64);
            for (l, (weights, bias)) in self.layers.iter_mut().enumerate() {
                adam[l].0.step(weights, &mut slopes[l].0, rate, t as i32);
                adam[l].1.step(bias, &mut slopes[l].1, rate, t as i32);
            }
        }
    }

    /// Cuánto se pasa de lo que la red esperaba, en total y en cada cosa.
    fn error(&self, v: &Values) -> (f64, [f64; SEEN]) {
        let out = self.pass(v);
        let made = &out[self.layers.len()];
        let mut each = [0.0; SEEN];
        for (i, e) in each.iter_mut().enumerate() {
            // tampoco es raro lo que está por debajo de lo común
            *e = (v[i] - made[i]).min(v[i]).max(0.0).powi(2);
        }
        (each.iter().sum(), each)
    }
}

/// `Rareza 97 de 100 · datos distintos: 340 (en su grupo: 6)`
pub fn told(score: u32, why: &[Reason], grouped: bool) -> String {
    let whose = if grouped { "en su grupo" } else { "normal" };
    let mut text = format!("Rareza {score} de 100");
    for r in why {
        let end = if r.percent { " %" } else { "" };
        text += &format!(
            " · {}: {:.0}{end} ({whose}: {:.0}{end})",
            r.name, r.value, r.usual
        );
    }
    text
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::store::{DAY, HOUR};

    pub fn train(rows: &[Row]) -> Option<Net> {
        let mut data: Vec<Lesson> = rows.iter().map(lesson).collect();
        Net::train(&mut data, 0, 0, &mut Pace::new(100))
    }

    #[test]
    fn respeta_la_cpu() {
        let begin = Instant::now();
        let full = train(&normal(300, 5)).unwrap();
        let alone = begin.elapsed();
        let mut data: Vec<Lesson> = normal(300, 5).iter().map(lesson).collect();
        let begin = Instant::now();
        let slow = Net::train(&mut data, 0, 0, &mut Pace::new(20)).unwrap();
        // al 20 % toma unas 5 veces más, y aprende lo mismo
        assert!(
            begin.elapsed() > alone * 3,
            "{alone:?} {:?}",
            begin.elapsed()
        );
        assert_eq!(full.score(&odd()[0].1, 0), slow.score(&odd()[0].1, 0));
    }

    /// Un proyecto inventado: quien mira (muchas rutas, casi no escribe), quien opera (escribe y abre muchos datos), y
    /// una integración (mucho, parejo y siempre lo mismo).
    pub fn normal(n: usize, seed: u64) -> Vec<Row> {
        let mut d = Dice(seed);
        let mut near =
            |mid: f64, wide: f64| (mid * (wide * (d.unit() + d.unit() - 1.0)).exp()) as u32;
        (0..n)
            .map(|i| {
                let at = 20_000 * DAY + (i as u64 % 14) * DAY + (8 + i as u64 % 12) * HOUR;
                let base = Row {
                    at,
                    of: format!("user {i}"),
                    ips: 1,
                    countries: 1,
                    devices: 1,
                    ..Row::default()
                };
                match i % 10 {
                    0..6 => Row {
                        n: near(60.0, 0.7),
                        peak: near(12.0, 0.5),
                        ids: near(5.0, 0.8),
                        routes: near(14.0, 0.4),
                        writes: near(3.0, 0.6),
                        e404: near(1.0, 0.7),
                        gap: 50_000,
                        spread: near(120_000.0, 0.4),
                        usual: 60,
                        ..base
                    },
                    6..9 => Row {
                        n: near(250.0, 0.5),
                        peak: near(25.0, 0.4),
                        ids: near(90.0, 0.4),
                        steps: near(4.0, 0.8),
                        routes: near(20.0, 0.3),
                        writes: near(110.0, 0.4),
                        gap: 14_000,
                        spread: near(25_000.0, 0.4),
                        usual: 250,
                        ..base
                    },
                    _ => Row {
                        n: near(1200.0, 0.2),
                        peak: near(22.0, 0.2),
                        ids: near(2.0, 0.5),
                        routes: 2,
                        writes: near(1200.0, 0.1).min(1000),
                        gap: 3_000,
                        spread: near(300.0, 0.4),
                        usual: 1200,
                        ..base
                    },
                }
            })
            .collect()
    }

    /// Tantas personas de esos tres tipos, cada una con tantas horas.
    pub fn people(who: usize, hours: usize, seed: u64) -> Vec<Row> {
        let mut all = vec![];
        for h in 0..hours {
            for (u, row) in normal(who, seed + h as u64).into_iter().enumerate() {
                let at = 20_000 * DAY + (h as u64 % 14) * DAY + (8 + (h + u) as u64 % 12) * HOUR;
                all.push(Row { at, ..row });
            }
        }
        all
    }

    #[test]
    fn cada_quien_frente_a_su_grupo() {
        let rows = people(100, 14, 5);
        let kind = |of: &str| match of[5..].parse::<usize>().unwrap() % 10 {
            0..6 => 1,
            6..9 => 2,
            _ => 3,
        };
        let mut data: Vec<Lesson> = rows
            .iter()
            .map(|r| {
                let mut l = lesson(r);
                set_mark(&mut l, kind(&r.of));
                l
            })
            .collect();
        let net = Net::train(&mut data, 3, 0, &mut Pace::new(100)).unwrap();
        let other = people(100, 20, 900);
        let score = |r: &Row| net.score(r, kind(&r.of)).0;
        let over = |least: u32| other.iter().filter(|r| score(r) >= least).count();
        println!(
            "con grupos, normales en 90: {}, 97: {} de 2000",
            over(90),
            over(97)
        );
        assert!(over(90) <= 20 && over(97) <= 6);
        // quien solo mira empieza a usarlo como quien opera: para el proyecto es común, para su grupo no
        let works = other.iter().filter(|r| kind(&r.of) == 2);
        let (mut own, mut whole, mut n) = (0, 0, 0);
        for r in works {
            // su ritmo de siempre no lo delata
            let r = Row {
                usual: 0,
                ..r.clone()
            };
            own += usize::from(net.score(&r, 1).0 >= 90);
            whole += usize::from(net.score(&r, 0).0 >= 90);
            n += 1;
        }
        println!("cuenta que cambia de tipo: con grupos {own} de {n}, sin grupos {whole}");
        assert!(own * 100 >= n * 95 && whole * 100 <= n * 5);
        let r = other.iter().find(|r| kind(&r.of) == 2).unwrap();
        let (score, why, grouped) = net.score(r, 1);
        println!("{}", told(score, &why, grouped));
        assert!(grouped);
        // lo raro para todos sigue siéndolo en su grupo
        for (name, row) in odd().into_iter().take(4) {
            assert!(net.score(&row, 1).0 >= 90, "{name}");
        }
    }

    pub fn odd() -> Vec<(&'static str, Row)> {
        let looks = |i: usize| normal(10, 77).swap_remove(i);
        vec![
            (
                "recorre datos en orden",
                Row {
                    n: 500,
                    peak: 60,
                    ids: 480,
                    steps: 470,
                    routes: 2,
                    spread: 2_000,
                    gap: 6_000,
                    ..looks(0)
                },
            ),
            (
                "cuenta usada desde muchas IP",
                Row {
                    ips: 14,
                    countries: 5,
                    devices: 4,
                    ..looks(1)
                },
            ),
            (
                "prueba claves",
                Row {
                    n: 80,
                    e401: 75,
                    writes: 78,
                    ..looks(2)
                },
            ),
            (
                "muchas cuentas en una IP",
                Row {
                    users: 40,
                    of: "ip 1.1.1.1".into(),
                    ..looks(3)
                },
            ),
            // cada número es común en el proyecto; juntos, no: abre tanto como quien opera, pero sin escribir nada
            (
                "abre como quien opera y no escribe",
                Row {
                    n: 260,
                    peak: 25,
                    ids: 110,
                    routes: 2,
                    writes: 0,
                    spread: 1_400,
                    gap: 14_000,
                    ..looks(4)
                },
            ),
        ]
    }

    #[test]
    fn aprende_lo_normal_y_senala_lo_raro() {
        let begin = std::time::Instant::now();
        let net = train(&normal(600, 5)).unwrap();
        println!("aprendió en {:?}", begin.elapsed());
        // horas que no vio
        let other = normal(2000, 99);
        let over = |least: u32| other.iter().filter(|r| net.score(r, 0).0 >= least).count();
        // la misma cuenta sin red: qué tan lejos queda cada número del promedio
        let plain = |r: &Row| {
            let v = net.all.norms[0].as_ref().unwrap().of(scaled(values(r)));
            v[..SEEN].iter().map(|x| x.max(0.0).powi(2)).sum::<f64>()
        };
        let mut all: Vec<f64> = other.iter().map(plain).collect();
        all.sort_unstable_by(f64::total_cmp);
        println!(
            "normales en 70: {}, 90: {}, 97: {} de 2000",
            over(70),
            over(90),
            over(97)
        );
        for (name, row) in odd() {
            let (score, why, _) = net.score(&row, 0);
            let below = all.partition_point(|x| *x < plain(&row)) * 100 / all.len();
            println!(
                "{name}: {} · sin red, más raro que el {below} %",
                told(score, &why, false)
            );
            // la última no se sale en nada por separado: basta con que se note
            let least = if name.starts_with("abre") { 70 } else { 90 };
            assert!(score >= least, "{name}");
        }
        assert!(over(90) <= 20 && over(97) <= 6);
    }

    #[test]
    fn un_poco_distinto_no_alcanza_a_rechazarse() {
        let net = train(&normal(600, 5)).unwrap();
        let looks = |i: usize| normal(10, 77).swap_remove(i);
        let mild = [
            (
                "de la casa al celular",
                Row {
                    ips: 3,
                    devices: 2,
                    ..looks(0)
                },
            ),
            (
                "de viaje",
                Row {
                    ips: 3,
                    countries: 2,
                    ..looks(1)
                },
            ),
            (
                "abre unos seguidos",
                Row {
                    ids: 25,
                    steps: 15,
                    ..looks(2)
                },
            ),
            (
                "se equivoca de clave",
                Row {
                    e401: 4,
                    ..looks(3)
                },
            ),
            (
                "un día de mucho trabajo",
                Row {
                    n: 180,
                    peak: 30,
                    ids: 20,
                    routes: 25,
                    ..looks(4)
                },
            ),
            (
                "una oficina pequeña",
                Row {
                    users: 4,
                    of: "ip 1.1.1.1".into(),
                    ..looks(5)
                },
            ),
        ];
        for (name, row) in mild {
            let (score, why, _) = net.score(&row, 0);
            println!("{name}: {}", told(score, &why, false));
            assert!(score < 90, "{name}");
        }
    }

    #[test]
    fn un_abuso_que_ya_estaba_no_se_vuelve_normal() {
        let mut rows = normal(600, 5);
        rows.extend((0..4).map(|_| odd().swap_remove(0).1));
        let net = train(&rows).unwrap();
        assert!(net.score(&odd()[0].1, 0).0 >= 70);
    }

    #[test]
    fn con_poco_no_opina() {
        assert!(train(&normal(ENOUGH - 1, 5)).is_none());
        let net = train(&normal(ENOUGH, 5)).unwrap();
        let row = Row {
            n: FEW - 1,
            ids: 19,
            ..odd().swap_remove(0).1
        };
        assert_eq!(net.score(&row, 0).0, 0);
        // quien pide menos que siempre no es raro
        let calm = Row {
            n: 20,
            ids: 0,
            ..normal(10, 5).swap_remove(0)
        };
        assert!(net.score(&calm, 0).0 < 70);
    }
}
