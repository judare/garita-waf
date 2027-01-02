//! Qué tan protegida está una ruta: una nota de la A a la E, y lo que se le puede mejorar. Solo cuenta lo que le aplica: a
//! una que no recibe datos no se le pide un tamaño. Lo que se propone sale de cómo la usan (`usage.rs`) y deja pasar todo
//! lo que entró en el último mes.

use crate::usage::Known;
use serde_json::{Value, json};

/// Antes de proponer un valor hay que haberla visto una semana completa: lo del lunes no es lo del domingo.
pub const LEARN: u64 = 7;
/// Con menos, no se sabe cómo la usan.
pub const FEW: u64 = 50;
const MB: u64 = 1024 * 1024;

/// Lo que vale para una ruta: lo suyo, lo de sus carpetas y lo del proyecto.
#[derive(Debug, Clone, Default)]
pub struct Rules {
    pub off: bool,
    /// Un ataque en la dirección se rechaza; y uno en los datos
    pub url: bool,
    pub body: bool,
    pub skips: bool,
    pub limit: bool,
    pub size: bool,
    pub kind: bool,
    /// Solo entran unos
    pub closed: bool,
    /// El WAF ve lo que recibe y lo que contesta
    pub proxied: bool,
}

pub struct Grade {
    pub score: u32,
    /// Con todas las mejoras puestas
    pub best: u32,
    pub sensitive: bool,
    pub fixes: Vec<Value>,
    /// Lo que le resta y no se arregla en la ruta
    pub lacks: Vec<Value>,
    pub good: Vec<&'static str>,
}

pub fn letter(score: u32) -> &'static str {
    match score {
        90.. => "A",
        75.. => "B",
        60.. => "C",
        40.. => "D",
        _ => "E",
    }
}

/// Donde más duele: claves, plata, archivos y administración.
pub fn sensitive(route: &str) -> bool {
    const WORDS: [&str; 24] = [
        "login", "signin", "sign-in", "signup", "auth", "token", "otp", "password", "passwd",
        "clave", "contrase", "reset", "recover", "pay", "pago", "checkout", "transfer", "withdraw",
        "retiro", "recarga", "upload", "admin", "export", "webhook",
    ];
    let route = route.to_ascii_lowercase();
    WORDS.iter().any(|w| route.contains(w))
}

/// El siguiente número redondo: 123 → 150.
fn round(n: u32) -> u32 {
    let mut ten = 1;
    while n > ten * 10 {
        ten *= 10;
    }
    let steps = [10, 12, 15, 20, 25, 30, 40, 50, 60, 80, 100];
    let step = steps.iter().map(|s| (s * ten).div_ceil(10));
    step.into_iter().find(|s| *s >= n).unwrap_or(n)
}

pub fn grade(route: &str, rules: &Rules, known: Option<&Known>, count: u64, errors: u64) -> Grade {
    let sensitive = sensitive(route);
    let mut g = Grade {
        score: 100,
        best: 100,
        sensitive,
        fixes: vec![],
        lacks: vec![],
        good: vec![],
    };
    if rules.off {
        return g;
    }
    let method = route.split(' ').next().unwrap_or("");
    let writes = !["GET", "HEAD", "OPTIONS"].contains(&method);
    let days = known.map_or(0, |k| k.days);
    // ya se sabe cómo la usan
    let known = known.filter(|k| k.days >= LEARN && k.n >= FEW);
    let left = LEARN.saturating_sub(days);
    let (mut all, mut got, mut fixable) = (0, 0, 0);
    let mut fix =
        |g: &mut Grade, points: u32, done: bool, id: &'static str, value: Option<Value>| {
            all += points;
            if done {
                got += points;
                g.good.push(id);
                return;
            }
            fixable += points;
            let mut said = value.unwrap_or_else(|| json!({ "left": left }));
            said["id"] = id.into();
            g.fixes.push(said);
        };
    let takes = rules.proxied && writes && known.is_none_or(|k| k.bodies > 0);

    // quién entra: solo si siempre son los mismos pocos. Uno solo pesa en la nota; con varios es apenas una idea
    let few = known.and_then(|k| match (k.customers.len(), k.ips.len()) {
        (n @ 1.., _) => Some((
            n,
            json!({ "customers": k.customers, "settings": { "customers": k.customers } }),
        )),
        (_, n @ 1..) => Some((n, json!({ "ips": k.ips }))),
        _ => None,
    });
    let alone = rules.closed || few.as_ref().is_some_and(|(n, _)| *n == 1);
    if alone {
        fix(&mut g, 25, rules.closed, "sole", few.clone().map(|f| f.1));
    }
    if takes {
        let size = known.map(|k| {
            k.biggest.map(|big| {
                let mb = (big * 3).div_ceil(MB).max(1);
                json!({ "biggest": big, "value": mb, "settings": { "max_mb": mb } })
            })
        });
        // si alguna vez no se supo cuánto medía, no se propone
        if rules.size || size.as_ref().is_none_or(Option::is_some) {
            fix(&mut g, 8, rules.size, "size", size.flatten());
        }
        let kind = known.map(|k| match &k.kinds[..] {
            [one] if crate::body::KINDS.contains(&one.as_str()) => {
                Some(json!({ "value": one, "settings": { "accepts": [one] } }))
            }
            _ => None,
        });
        if rules.kind || kind.as_ref().is_none_or(Option::is_some) {
            fix(&mut g, 7, rules.kind, "type", kind.flatten());
        }
    }
    if writes {
        let limit = known.map(|k| {
            // donde se prueban claves, menos holgura
            let (times, least) = if sensitive { (2, 10) } else { (3, 30) };
            let limit = round((k.peak.saturating_mul(times)).clamp(least, 1_000_000));
            json!({ "peak": k.peak, "value": limit, "settings": { "limit": limit } })
        });
        let points = if sensitive { 30 } else { 15 };
        fix(&mut g, points, rules.limit, "limit", limit);
    }
    if let Some((_, few)) = few.filter(|_| !alone) {
        fix(&mut g, 0, false, "sole", Some(few));
    }

    let mut check = |g: &mut Grade, points: u32, good: bool, id: &'static str, n: u64| {
        all += points;
        if good {
            got += points;
            g.good.push(id);
        } else {
            g.lacks.push(json!({ "id": id, "n": n }));
        }
    };
    check(&mut g, 15, rules.url, "url", 0);
    if takes {
        check(&mut g, 15, rules.body, "body", 0);
    }
    check(&mut g, 5, !rules.skips, "skips", 0);
    let passed = known.map_or(0, |k| k.passed);
    check(&mut g, 7, passed == 0, "passed", passed);
    if rules.proxied {
        check(&mut g, 8, errors * 100 <= count, "errors", errors);
    }
    g.score = (got * 100 + all / 2) / all;
    g.best = ((got + fixable) * 100 + all / 2) / all;
    g
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> Rules {
        Rules {
            url: true,
            body: true,
            proxied: true,
            ..Rules::default()
        }
    }

    fn known() -> Known {
        Known {
            days: 20,
            n: 9000,
            bodies: 9000,
            biggest: Some(38 * 1024),
            kinds: vec!["json".into()],
            peak: 41,
            ..Known::default()
        }
    }

    fn ids(g: &Grade) -> Vec<&str> {
        g.fixes.iter().filter_map(|f| f["id"].as_str()).collect()
    }

    #[test]
    fn propone_segun_como_la_usan() {
        let g = grade("POST /v1/orders", &rules(), Some(&known()), 9000, 0);
        assert_eq!(ids(&g), ["size", "type", "limit"]);
        assert_eq!(g.fixes[0]["settings"], json!({ "max_mb": 1 }));
        assert_eq!(g.fixes[1]["settings"], json!({ "accepts": ["json"] }));
        assert_eq!(g.fixes[2]["settings"], json!({ "limit": 150 }));
        assert_eq!((letter(g.score), letter(g.best)), ("C", "A"));
        let done = Rules {
            size: true,
            kind: true,
            limit: true,
            ..rules()
        };
        let g = grade("POST /v1/orders", &done, Some(&known()), 9000, 0);
        assert!(g.fixes.is_empty() && g.score == 100);
    }

    #[test]
    fn multipart_y_xml_tambien_se_exigen() {
        for kind in ["files", "xml", "form"] {
            let k = Known {
                kinds: vec![kind.into()],
                ..known()
            };
            let g = grade("POST /v1/upload", &rules(), Some(&k), 9000, 0);
            assert_eq!(g.fixes[1]["settings"], json!({ "accepts": [kind] }));
        }
    }

    #[test]
    fn no_pide_lo_que_no_aplica() {
        let g = grade("GET /v1/catalog", &rules(), Some(&known()), 9000, 0);
        assert!(g.fixes.is_empty() && g.score == 100);
        // mezcla tipos, y alguna no dijo cuánto medía
        let mixed = Known {
            biggest: None,
            kinds: vec!["files".into(), "json".into()],
            ..known()
        };
        let g = grade("POST /v1/orders", &rules(), Some(&mixed), 9000, 0);
        assert_eq!(ids(&g), ["limit"]);
        // un tipo que no se puede pedir
        let odd = Known {
            kinds: vec!["none".into()],
            ..known()
        };
        assert!(!ids(&grade("POST /x", &rules(), Some(&odd), 900, 0)).contains(&"type"));
    }

    #[test]
    fn mientras_aprende_no_inventa_valores() {
        let new = Known { days: 2, ..known() };
        let g = grade("POST /v1/orders", &rules(), Some(&new), 9000, 0);
        assert_eq!(ids(&g), ["size", "type", "limit"]);
        assert!(
            g.fixes
                .iter()
                .all(|f| f.get("settings").is_none() && f["left"] == 5)
        );
        assert_eq!(letter(g.score), "C");
        let g = grade("POST /v1/orders", &rules(), None, 9000, 0);
        assert_eq!(g.fixes[0]["left"], 7);
    }

    #[test]
    fn si_siempre_es_el_mismo_lo_dice() {
        let one = Known {
            ips: vec!["192.0.2.1".into()],
            ..known()
        };
        let g = grade("POST /v1/export", &rules(), Some(&one), 9000, 0);
        assert_eq!(g.fixes[0]["ips"], json!(["192.0.2.1"]));
        assert!(g.score < 60);
        let both = Known {
            customers: vec!["7".into()],
            ..one.clone()
        };
        let g = grade("POST /v1/export", &rules(), Some(&both), 9000, 0);
        assert_eq!(g.fixes[0]["settings"], json!({ "customers": ["7"] }));
        // varios: se propone de última y no baja la nota
        let some = Known {
            ips: vec!["192.0.2.1".into(), "192.0.2.2".into()],
            ..one
        };
        let g = grade("POST /v1/export", &rules(), Some(&some), 9000, 0);
        let plain = grade("POST /v1/export", &rules(), Some(&known()), 9000, 0);
        assert_eq!(ids(&g), ["size", "type", "limit", "sole"]);
        assert_eq!(g.score, plain.score);
    }

    #[test]
    fn si_nada_se_detiene_baja_la_nota() {
        let loose = Rules {
            proxied: true,
            ..Rules::default()
        };
        let g = grade("POST /v1/login", &loose, Some(&known()), 1000, 500);
        assert_eq!(letter(g.score), "E");
        assert!(g.lacks.iter().any(|l| l["id"] == "errors" && l["n"] == 500));
    }

    #[test]
    fn redondea_hacia_arriba() {
        assert_eq!(
            [1, 10, 11, 30, 82, 123, 501, 1201].map(round),
            [1, 10, 12, 30, 100, 150, 600, 1500]
        );
    }
}
