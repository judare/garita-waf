//! El flujo de un ataque, dibujado: quién pide qué, a quién, y qué se lleva. Cada ficha guarda el suyo en la base
//! (`flaws.story`) y aquí se vuelve SVG: lo usan igual el panel y las páginas públicas (`pages.rs`). Los colores los pone
//! `ui/src/scene.css`. Nada de lo que llega de la base entra sin marcar: `esc`.

use super::catalog::Text;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Story {
    /// El titular, en palabras de todos los días
    pub title: Text,
    /// Cómo se llama esa clase de falla
    pub kind: Text,
    pub scene: Scene,
    pub steps: Vec<Step>,
    pub todo: Vec<Text>,
    /// Es ruido normal: en vez de "qué hacer", "qué significa"
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub calm: bool,
    /// A qué versión actualizar, si lo que dice la fuente no lo deja claro
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fix: Vec<Fix>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Step {
    pub name: Text,
    pub text: Text,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Fix {
    pub what: String,
    pub bad: String,
    pub good: String,
}

/// Igual en los dos idiomas, o uno para cada uno. `‹esto›` va en rojo y `«esto»`, apagado.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Say {
    Same(String),
    Each(Text),
}

impl Say {
    fn get(&self, en: bool) -> &str {
        match self {
            Self::Same(s) => s,
            Self::Each(t) => t.get(en),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Scene {
    /// Los personajes, de uno a tres; con `scan`, uno solo
    pub nodes: Vec<Node>,
    /// Lo que va de cada uno al siguiente
    pub asks: Vec<Say>,
    /// Cuáles de esos van en rojo
    pub bad: Vec<usize>,
    /// Lo que se lleva el último de vuelta
    #[serde(skip_serializing_if = "Option::is_none")]
    pub back: Option<Back>,
    /// Muchos intentos, uno tras otro
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub stack: Vec<Say>,
    /// Un camino, paso a paso
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub chips: Vec<Say>,
    /// Antes y después
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cards: Vec<Vec<Say>>,
    /// Un escáner frente a muchos servidores
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub scan: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Node {
    pub icon: String,
    pub name: Text,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub red: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Back {
    /// A cuál personaje le llega
    pub to: usize,
    pub lines: Vec<Say>,
}

pub fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

const ICONS: [(&str, &str); 13] = [
    (
        "user",
        r#"<circle cx="12" cy="8.5" r="3.5"/><path d="M5 19.5c.8-3.600 3.500-5.500 7-5.500s6.200 1.900 7 5.500"/>"#,
    ),
    (
        "server",
        r#"<rect x="4" y="4.5" width="16" height="6" rx="2"/><rect x="4" y="13.5" width="16" height="6" rx="2"/><path d="M7.500 7.500h.01M7.500 16.500h.01M11 7.500h5M11 16.500h5"/>"#,
    ),
    (
        "app",
        r#"<rect x="3.5" y="4.5" width="17" height="15" rx="2.5"/><path d="M3.500 9h17M6.500 6.800h.01M9 6.800h.01"/>"#,
    ),
    (
        "db",
        r#"<ellipse cx="12" cy="6" rx="7" ry="2.8"/><path d="M5 6v12c0 1.500 3.100 2.800 7 2.800s7-1.300 7-2.800V6M5 12c0 1.500 3.100 2.800 7 2.800s7-1.300 7-2.800"/>"#,
    ),
    (
        "cloud",
        r#"<path d="M7 18.500h10a4 4 0 0 0 .6-7.950A6 6 0 0 0 6.100 11 3.800 3.800 0 0 0 7 18.500z"/>"#,
    ),
    (
        "bot",
        r#"<rect x="5" y="8.5" width="14" height="10.5" rx="3"/><path d="M12 8.500V5M9.500 13h.01M14.500 13h.01M10 16h4"/>"#,
    ),
    (
        "login",
        r#"<rect x="5.5" y="11" width="13" height="9" rx="2"/><path d="M8.500 11V8a3.500 3.500 0 0 1 7 0v3M12 14.500v2"/>"#,
    ),
    (
        "skull",
        r#"<path d="M12 3.500a7.500 7.500 0 0 0-4 13.800V20h8v-2.700a7.500 7.500 0 0 0-4-13.800zM9.300 11.500h.01M14.700 11.500h.01M11 20v-2M13 20v-2"/>"#,
    ),
    (
        "camera",
        r#"<rect x="3.5" y="7.5" width="17" height="9" rx="4.5"/><circle cx="9" cy="12" r="2"/><path d="M16 12h.01M12 16.500V20M8.500 20h7"/>"#,
    ),
    (
        "router",
        r#"<rect x="3.5" y="13" width="17" height="6" rx="2"/><path d="M7 16h.01M10 16h.01M17 13V9M14.600 7.200a3.400 3.400 0 0 1 4.800 0M12.700 5.200a6 6 0 0 1 8.600 0"/>"#,
    ),
    (
        "shield",
        r#"<path d="M12 3.500 5 6v5.500c0 4.300 2.900 7.700 7 9 4.100-1.300 7-4.700 7-9V6z"/>"#,
    ),
    (
        "mail",
        r#"<rect x="3.5" y="5.5" width="17" height="13" rx="2.5"/><path d="m4.500 7.500 7.500 6 7.500-6"/>"#,
    ),
    (
        "file",
        r#"<path d="M7 3.500h6.500L18 8v12.500H7zM13.500 3.500V8H18M10 12.500h5M10 16h5"/>"#,
    ),
];

fn icon(name: &str, x: f64, y: f64, size: f64) -> String {
    let found = ICONS.iter().find(|i| i.0 == name).unwrap_or(&ICONS[1]);
    format!(
        r#"<g class="ic" transform="translate({x} {y}) scale({})">{}</g>"#,
        size / 24.0,
        found.1
    )
}

/// Sin las marcas de color: cuánto ocupa.
fn bare(text: &str) -> usize {
    text.chars().filter(|c| !"‹›«»".contains(*c)).count()
}

fn spans(text: &str) -> String {
    esc(text)
        .replace('‹', r#"<tspan class="r">"#)
        .replace('«', r#"<tspan class="m">"#)
        .replace(['›', '»'], "</tspan>")
}

/// Lo que ocupa una letra de ancho fijo.
const LETTER: f64 = 7.5;

/// Una etiqueta de una línea, centrada en `x`, `y`.
fn pill(text: &str, x: f64, y: f64, class: &str) -> String {
    let wide = bare(text) as f64 * LETTER + 24.0;
    format!(
        r#"<rect class="pl {class}" x="{}" y="{}" width="{wide}" height="30" rx="10"/><text class="mo {class}" x="{x}" y="{}" text-anchor="middle">{}</text>"#,
        x - wide / 2.0,
        y - 15.0,
        y + 4.5,
        spans(text)
    )
}

/// Una hoja con varias líneas. Devuelve lo que mide, para poder ponerla.
fn sheet(lines: &[Say], en: bool) -> (f64, f64) {
    let most = lines.iter().map(|l| bare(l.get(en))).max().unwrap_or(0);
    (
        most as f64 * LETTER + 28.0,
        lines.len() as f64 * 20.0 + 20.0,
    )
}

fn paper(lines: &[Say], en: bool, x: f64, y: f64, class: &str) -> String {
    let (wide, high) = sheet(lines, en);
    let left = x - wide / 2.0;
    let mut out = format!(
        r#"<rect class="pa {class}" x="{left}" y="{y}" width="{wide}" height="{high}" rx="12"/>"#
    );
    for (i, line) in lines.iter().enumerate() {
        out += &format!(
            r#"<text class="mo" x="{}" y="{}" xml:space="preserve">{}</text>"#,
            left + 14.0,
            y + 24.5 + i as f64 * 20.0,
            spans(line.get(en))
        );
    }
    out
}

fn line(path: &str, red: bool) -> String {
    let class = if red { "ln red" } else { "ln" };
    format!(r#"<path class="{class}" d="{path}"/>"#)
}
/// La punta de una flecha: `turn` en grados, 0 = a la derecha.
fn tip(x: f64, y: f64, turn: i32, red: bool) -> String {
    let class = if red { "tp red" } else { "tp" };
    format!(
        r#"<path class="{class}" transform="translate({x} {y}) rotate({turn})" d="m-8-6 8 6-8 6"/>"#
    )
}

fn node(n: &Node, en: bool, x: f64, y: f64, size: f64) -> String {
    let class = if n.red { "nd red" } else { "nd" };
    format!(
        r#"<g class="{class}"><rect x="{}" y="{y}" width="{size}" height="{size}" rx="{}"/>{}</g><text class="cp" x="{x}" y="{}" text-anchor="middle">{}</text>"#,
        x - size / 2.0,
        size * 0.29,
        icon(&n.icon, x - size * 0.225, y + size * 0.275, size * 0.45),
        y + size + 20.0,
        esc(n.name.get(en))
    )
}

fn tiles(left: f64, top: f64, size: f64, gap: f64) -> String {
    (0..24)
        .map(|i| {
            let (x, y) = (left + f64::from(i % 6) * (size + gap), top + f64::from(i / 6) * (size + gap));
            let class = if i == 15 { "nd red" } else { "nd off" };
            format!(
                r#"<g class="{class}"><rect x="{x}" y="{y}" width="{size}" height="{size}" rx="{}"/>{}</g>"#,
                size * 0.28,
                icon("server", x + size * 0.27, y + size * 0.27, size * 0.46)
            )
        })
        .collect()
}

impl Scene {
    /// A lo ancho, y de pie para el celular: `scene.css` muestra una de las dos.
    pub fn draw(&self, en: bool, says: &str) -> String {
        let (wide, high) = self.across(en);
        let (tall, deep) = self.down(en);
        let says = esc(says);
        format!(
            r#"<div class="scene" role="img" aria-label="{says}"><svg class="across" viewBox="0 0 726 {high}" aria-hidden="true">{wide}</svg><svg class="down" viewBox="0 0 330 {deep}" aria-hidden="true">{tall}</svg></div>"#
        )
    }

    fn across(&self, en: bool) -> (String, f64) {
        if self.scan {
            let waves = [70.0, 118.0, 166.0, 214.0].map(|r: f64| {
                let (x, y) = (98.0 + r, r * 0.62);
                line(
                    &format!("M{x} {}A{r} {r} 0 0 1 {x} {}", 96.0 - y, 96.0 + y),
                    false,
                )
            });
            let says = if en {
                "1 of 24 has the flaw it looks for"
            } else {
                "1 de 24 tiene la falla que busca"
            };
            let first = self.nodes.first().map(|n| node(n, en, 98.0, 58.0, 76.0));
            let out = format!(
                r#"{}{}{}<text class="cp" x="533" y="252" text-anchor="middle">{says}</text>"#,
                waves.concat(),
                first.unwrap_or_default(),
                tiles(383.0, 32.0, 42.0, 9.0)
            );
            return (out, 270.0);
        }
        let spots: &[f64] = if self.nodes.len() > 2 {
            &[98.0, 363.0, 628.0]
        } else {
            &[98.0, 628.0]
        };
        let mut out = String::new();
        for (i, pair) in spots.windows(2).enumerate() {
            let red = self.bad.contains(&i);
            out += &line(&format!("M{} 82H{}", pair[0] + 46.0, pair[1] - 47.0), red);
            out += &tip(pair[1] - 45.0, 82.0, 0, red);
            if let Some(ask) = self.asks.get(i) {
                let class = if red { "red" } else { "" };
                out += &pill(ask.get(en), (pair[0] + pair[1]) / 2.0 - 3.0, 82.0, class);
            }
        }
        for (n, x) in self.nodes.iter().zip(spots) {
            out += &node(n, en, *x, 44.0, 76.0);
        }
        let mut high: f64 = 270.0;
        if let (Some(back), Some(last)) = (&self.back, spots.last()) {
            let to = spots[back.to.min(spots.len() - 2)];
            let tall = sheet(&back.lines, en).1;
            let top = 216.0 - tall / 2.0;
            out += &line(
                &format!("M{last} 152v46q0 18-18 18H{}q-18 0-18-18v-32", to + 18.0),
                true,
            );
            out += &tip(to, 164.0, -90, true);
            out += &paper(&back.lines, en, (to + last) / 2.0, top, "red");
            high = high.max(top + tall + 18.0);
        }
        let count = self.stack.len();
        for (i, s) in self.stack.iter().enumerate() {
            let class = if i + 1 == count { "red" } else { "off" };
            out += &pill(s.get(en), 360.0, 45.0 + i as f64 * 37.0, class);
        }
        if !self.chips.is_empty() {
            let wide = |s: &Say| bare(s.get(en)) as f64 * LETTER + 24.0;
            let all: f64 =
                self.chips.iter().map(wide).sum::<f64>() + 30.0 * (self.chips.len() - 1) as f64;
            let mut x = 363.0 - all / 2.0;
            for (i, s) in self.chips.iter().enumerate() {
                if i > 0 {
                    out += &tip(x - 11.0, 218.0, 0, false);
                }
                let class = if i + 1 == self.chips.len() { "red" } else { "" };
                out += &pill(s.get(en), x + wide(s) / 2.0, 218.0, class);
                x += wide(s) + 30.0;
            }
        }
        if let [before, after] = &self.cards[..] {
            let (a, b) = (sheet(before, en), sheet(after, en));
            let left = 363.0 - (a.0 + b.0 + 90.0) / 2.0;
            out += &paper(before, en, left + a.0 / 2.0, 168.0, "");
            out += &paper(after, en, left + a.0 + 90.0 + b.0 / 2.0, 168.0, "red");
            let y = 168.0 + a.1.max(b.1) / 2.0;
            out += &line(&format!("M{} {y}h42", left + a.0 + 22.0), false);
            out += &tip(left + a.0 + 68.0, y, 0, false);
            high = high.max(168.0 + a.1.max(b.1) + 18.0);
        }
        (out, high)
    }

    fn down(&self, en: bool) -> (String, f64) {
        const MID: f64 = 165.0;
        let mut out = String::new();
        let mut y = 24.0;
        let mut spots = vec![];
        for (i, n) in self.nodes.iter().enumerate() {
            spots.push(y);
            out += &node(n, en, MID, y, 62.0);
            y += 90.0;
            if i + 1 == self.nodes.len() {
                break;
            }
            let red = self.bad.contains(&i);
            let stack = if i == 0 { self.stack.len() } else { 0 };
            let long = if stack > 0 {
                stack as f64 * 37.0 + 34.0
            } else {
                78.0
            };
            out += &line(&format!("M{MID} {y}v{}", long - 9.0), red);
            out += &tip(MID, y + long - 6.0, 90, red);
            if let Some(ask) = self.asks.get(i) {
                out += &pill(ask.get(en), MID, y + 33.0, if red { "red" } else { "" });
            }
            for (k, s) in self.stack.iter().enumerate().take(stack) {
                let class = if k + 1 == stack { "red" } else { "off" };
                out += &pill(s.get(en), MID, y + 24.0 + k as f64 * 37.0, class);
            }
            y += long;
        }
        if self.scan {
            for r in [40.0, 64.0, 88.0] {
                let (x, at) = (r * 0.62, y - 14.0 + r * 0.55);
                out += &line(
                    &format!("M{} {at}A{r} {r} 0 0 0 {} {at}", MID - x, MID + x),
                    false,
                );
            }
            out += &tiles(33.0, y + 62.0, 36.0, 9.6);
            let says = if en {
                "1 of 24 has the flaw it looks for"
            } else {
                "1 de 24 tiene la falla que busca"
            };
            out += &format!(
                r#"<text class="cp" x="165" y="{}" text-anchor="middle">{says}</text>"#,
                y + 268.0
            );
            return (out, y + 288.0);
        }
        if let Some(back) = &self.back {
            let (wide, high) = sheet(&back.lines, en);
            out += &line(&format!("M{MID} {y}v22"), true);
            out += &paper(&back.lines, en, MID, y + 26.0, "red");
            // la vuelta sube por el lado
            let to = spots.get(back.to).copied().unwrap_or(24.0) + 31.0;
            let side = 14.0;
            let at = y + 26.0 + high / 2.0;
            out += &line(
                &format!(
                    "M{} {at}H{}q-12 0-12-12V{}q0-12 12-12H{}",
                    MID - wide / 2.0,
                    side + 12.0,
                    to + 12.0,
                    MID - 42.0
                ),
                true,
            );
            out += &tip(MID - 37.0, to, 0, true);
            y += 26.0 + high;
        }
        if !self.chips.is_empty() {
            let wide = |s: &Say| bare(s.get(en)) as f64 * LETTER + 24.0;
            // las que quepan en cada fila
            let mut rows: Vec<Vec<&Say>> = vec![vec![]];
            let mut used = 0.0;
            for s in &self.chips {
                if used + wide(s) > 300.0 {
                    rows.push(vec![]);
                    used = 0.0;
                }
                used += wide(s) + 26.0;
                rows.last_mut().expect("hay una").push(s);
            }
            let mut left = self.chips.len();
            for row in rows {
                let all: f64 =
                    row.iter().map(|s| wide(s)).sum::<f64>() + 26.0 * (row.len() - 1) as f64;
                let mut x = MID - all / 2.0;
                for (i, s) in row.iter().enumerate() {
                    if i > 0 {
                        out += &tip(x - 9.0, y + 29.0, 0, false);
                    }
                    left -= 1;
                    out += &pill(
                        s.get(en),
                        x + wide(s) / 2.0,
                        y + 29.0,
                        if left == 0 { "red" } else { "" },
                    );
                    x += wide(s) + 26.0;
                }
                y += 42.0;
            }
            y += 6.0;
        }
        if let [before, after] = &self.cards[..] {
            let (a, b) = (sheet(before, en).1, sheet(after, en).1);
            out += &paper(before, en, MID, y + 12.0, "");
            out += &line(&format!("M{MID} {}v17", y + 18.0 + a), false);
            out += &tip(MID, y + a + 40.0, 90, false);
            out += &paper(after, en, MID, y + a + 46.0, "red");
            y += a + b + 46.0;
        }
        (out, y + 22.0)
    }

    /// Cabe en los dos tamaños, y cada cosa apunta a algo que existe.
    pub fn check(&self) -> Result<(), String> {
        let count = self.nodes.len();
        if count != if self.scan { 1 } else { count.clamp(2, 3) } {
            return Err("lleva dos o tres personajes".into());
        }
        if let Some(n) = self
            .nodes
            .iter()
            .find(|n| ICONS.iter().all(|i| i.0 != n.icon))
        {
            return Err(format!("no hay un dibujo `{}`", n.icon));
        }
        let fits = |list: &[Say], most: usize| {
            let long = list.iter().flat_map(|s| [s.get(false), s.get(true)]);
            let long = long.into_iter().find(|s| bare(s) > most || s.is_empty());
            long.map_or(Ok(()), |s| Err(format!("no cabe en {most} letras: {s}")))
        };
        fits(&self.asks, if count > 2 { 18 } else { 38 })?;
        fits(&self.stack, 30)?;
        fits(&self.chips, 20)?;
        for card in &self.cards {
            fits(card, 30)?;
        }
        if let Some(back) = &self.back {
            fits(&back.lines, 32)?;
            if back.to + 1 >= count || back.lines.is_empty() || back.lines.len() > 4 {
                return Err("`back` no cuadra".into());
            }
        }
        if !matches!(self.cards.len(), 0 | 2)
            || self.stack.len() > 5
            || self.asks.len() >= count.max(1) + usize::from(self.scan)
        {
            return Err("sobran cosas en la escena".into());
        }
        Ok(())
    }
}

impl Story {
    /// Lo que se ve, dicho en una frase: para quien no ve el dibujo.
    pub fn draw(&self, en: bool) -> String {
        let steps: Vec<_> = self.steps.iter().map(|s| s.name.get(en)).collect();
        self.scene.draw(en, &steps.join(". "))
    }

    pub fn check(&self) -> Result<(), String> {
        let texts = [&self.title, &self.kind].into_iter();
        let steps = self.steps.iter().flat_map(|s| [&s.name, &s.text]);
        let mut texts = texts.chain(steps).chain(&self.todo);
        if self.steps.len() != 3 || self.todo.is_empty() || self.todo.len() > 5 {
            return Err("lleva tres pasos y de uno a cinco consejos".into());
        }
        if texts.any(|t| t.es.is_empty() || t.en.is_empty()) {
            return Err("falta un texto en uno de los idiomas".into());
        }
        self.scene.check()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nada_entra_sin_marcar() {
        let bad = r#"<script>"'&"#;
        let say = Say::Same(bad.into());
        let name = Text {
            es: bad.into(),
            en: bad.into(),
        };
        let scene = Scene {
            nodes: vec![
                Node {
                    icon: bad.into(),
                    name: name.clone(),
                    red: true,
                },
                Node {
                    icon: "user".into(),
                    name,
                    red: false,
                },
            ],
            asks: vec![say.clone()],
            back: Some(Back {
                to: 0,
                lines: vec![say.clone()],
            }),
            stack: vec![say.clone()],
            chips: vec![say.clone()],
            cards: vec![vec![say.clone()], vec![say]],
            ..Scene::default()
        };
        let drawn = scene.draw(false, bad);
        assert!(!drawn.contains("<script") && drawn.contains("&lt;script&gt;"));
        assert!(scene.check().is_err());
    }
}
