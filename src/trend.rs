//! Cómo ha ido la cantidad de ataques: por tramos, frente a un período igual de largo justo antes.

use serde_json::{Value, json};
use std::collections::HashMap;

const HOUR: u64 = 3_600_000;

pub struct Trend {
    from: u64,
    to: u64,
    step: u64,
    now: Vec<u64>,
    /// `None` si de antes no se sabe todo: compararlo engañaría
    before: Option<Vec<u64>>,
    kinds: HashMap<String, (u64, u64)>,
}

impl Trend {
    /// `known` = desde cuándo se sabe lo que pasó en el proyecto.
    pub fn new(from: u64, to: u64, known: u64) -> Self {
        let long = to.saturating_sub(from).max(1);
        let bars = match long.div_ceil(HOUR) {
            0..=12 => 12,
            13..=24 => 24,
            25..=168 => 14,
            _ => 30,
        };
        Self {
            from,
            to,
            step: long.div_ceil(bars),
            now: vec![0; bars as usize],
            before: (from.checked_sub(long))
                .and_then(|start| (known <= start).then(|| vec![0; bars as usize])),
            kinds: HashMap::new(),
        }
    }

    /// Desde cuándo hay que contar.
    pub fn start(&self) -> u64 {
        match self.before {
            Some(_) => self.from - (self.to - self.from),
            None => self.from,
        }
    }

    /// `counts` = pasa todos los filtros; si no, le falta solo el de tipo, y suma en los tipos.
    pub fn add(&mut self, at: u64, kind: &str, counts: bool) {
        if at < self.start() || at >= self.to {
            return;
        }
        let past = at < self.from;
        let since = if past { self.start() } else { self.from };
        let bars = if past {
            self.before.as_mut()
        } else {
            Some(&mut self.now)
        };
        if let Some(bar) = bars.and_then(|b| b.get_mut(((at - since) / self.step) as usize)) {
            *bar += u64::from(counts);
        }
        if !self.kinds.contains_key(kind) {
            self.kinds.insert(kind.into(), (0, 0));
        }
        if let Some((now, before)) = self.kinds.get_mut(kind) {
            *(if past { before } else { now }) += 1;
        }
    }

    pub fn told(self) -> Value {
        let known = self.before.is_some();
        // lo que dejó de pasar también se cuenta: bajó a cero
        let mut kinds: Vec<_> = self.kinds.into_iter().collect();
        kinds.sort_by(|(a, x), (b, y)| y.cmp(x).then(a.cmp(b)));
        let kinds: Vec<_> = (kinds.into_iter())
            .map(|(name, (now, before))| json!({ "name": name, "count": now, "before": known.then_some(before) }))
            .collect();
        json!({ "from": self.from, "step": self.step, "now": self.now, "before": self.before, "kinds": kinds })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000 * HOUR;

    #[test]
    fn compara_con_lo_de_antes() {
        let from = NOW - 24 * HOUR;
        let mut t = Trend::new(from, NOW, 0);
        assert_eq!(t.start(), NOW - 48 * HOUR);
        t.add(from, "sqli", true);
        t.add(NOW - 1, "sqli", true);
        t.add(from - 1, "xss", true);
        t.add(NOW - 48 * HOUR, "sqli", true);
        // de otro tipo que el filtrado: solo en los tipos
        t.add(NOW - 1, "rce", false);
        // por fuera de los dos períodos
        t.add(NOW, "sqli", true);
        t.add(NOW - 48 * HOUR - 1, "sqli", true);
        let v = t.told();
        let now = v["now"].as_array().unwrap();
        assert_eq!((now.len(), &now[0], &now[23]), (24, &json!(1), &json!(1)));
        assert_eq!((&v["before"][0], &v["before"][23]), (&json!(1), &json!(1)));
        assert_eq!(
            v["kinds"],
            json!([
                { "name": "sqli", "count": 2, "before": 1 },
                { "name": "rce", "count": 1, "before": 0 },
                { "name": "xss", "count": 0, "before": 1 },
            ])
        );
    }

    #[test]
    fn sin_historia_no_compara() {
        let from = NOW - 24 * HOUR;
        let mut t = Trend::new(from, NOW, NOW - 30 * HOUR);
        assert_eq!(t.start(), from);
        t.add(from - 1, "sqli", true);
        t.add(from, "sqli", true);
        let v = t.told();
        assert_eq!(v["before"], Value::Null);
        assert_eq!(
            v["kinds"],
            json!([{ "name": "sqli", "count": 1, "before": null }])
        );
    }

    #[test]
    fn cada_periodo_con_sus_barras() {
        for (hours, bars) in [(1, 12), (12, 12), (24, 24), (168, 14), (720, 30)] {
            let t = Trend::new(NOW - hours * HOUR, NOW, 0);
            assert_eq!(t.now.len(), bars);
            assert_eq!(t.step * bars as u64, hours * HOUR);
        }
        // un tramo de cero no se daña
        Trend::new(NOW, NOW, 0).add(NOW, "sqli", true);
    }
}
