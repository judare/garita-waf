//! Las fichas de fallas, para todo el mundo: `/cve` es la lista y cada una tiene su página (`/cve/CVE-2021-44228`,
//! `/cwe/CWE-89`, `/attack/T1595.002`), en español y, con `/en` adelante, en inglés. Salen del catálogo (`catalog.rs`): una
//! falla nueva en la base tiene su página sin publicar versión. El molde es `ui/cve.html`.

use super::{
    catalog::{Flaw, Text, is_id},
    files::{CVE, VERSUS},
    story::esc,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

type Flaws = BTreeMap<String, Flaw>;

const LOGO: &str = r#"<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2.5 21.500v-10a9.500 9.500 0 0 1 8.200-9.420V21.500z"/><path d="M13.300 2.080a9.500 9.500 0 0 1 8.200 9.420h-8.200zM13.300 14.100h8.200v7.400h-8.200z"/></svg>"#;
const CHECK: &str =
    r#"<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m6 12.500 4 4 8-9"/></svg>"#;

/// `/cve/CVE-2021-44228`, sin el idioma.
fn path(id: &str) -> String {
    let folder = match id.as_bytes() {
        [b'C', b'V', ..] => "cve",
        [b'C', ..] => "cwe",
        _ => "attack",
    };
    format!("/{folder}/{id}")
}

fn at(en: bool, path: &str) -> String {
    format!("{}{path}", if en { "/en" } else { "" })
}

pub enum Found {
    Page(String),
    /// Está, pero su dirección es otra
    Move(String),
}

/// La página de esa dirección, si es una de estas. `site`: de dónde cuelga todo, `https://garita.run`.
pub fn find(path_: &str, site: &str, flaws: &Flaws, seen: &BTreeSet<String>) -> Option<Found> {
    let (en, rest) = match path_.strip_prefix("/en/") {
        Some(rest) => (true, rest),
        None => (false, path_.strip_prefix('/')?),
    };
    let (folder, id) = rest.split_once('/').unwrap_or((rest, ""));
    if !matches!(folder, "cve" | "cwe" | "attack") {
        return None;
    }
    if id.is_empty() {
        let right = at(en, "/cve");
        return Some(if path_ == right {
            Found::Page(list(en, site, flaws))
        } else {
            Found::Move(right)
        });
    }
    let id = id.to_ascii_uppercase();
    let flaw = flaws.get(&id).filter(|_| is_id(&id))?;
    let right = at(en, &path(&id));
    Some(if path_ == right {
        Found::Page(one(flaw, en, site, flaws, seen))
    } else {
        Found::Move(right)
    })
}

/// Lo que se dice en cada idioma.
fn tr(en: bool, es: &'static str, english: &'static str) -> &'static str {
    if en { english } else { es }
}

fn short(text: &str, most: usize) -> String {
    if text.chars().count() <= most {
        return text.into();
    }
    let cut: String = text.chars().take(most).collect();
    format!("{}…", cut.rsplit_once(' ').map_or(cut.as_str(), |c| c.0))
}

/// Con lo que va entre comillas invertidas como código.
fn code(text: &str) -> String {
    let parts = esc(text);
    let parts = parts.split('`').enumerate();
    parts
        .map(|(i, p)| {
            if i % 2 == 1 {
                format!("<code>{p}</code>")
            } else {
                p.into()
            }
        })
        .collect()
}

/// Datos para el buscador. Un `</script>` adentro cerraría la etiqueta.
fn data(value: &Value) -> String {
    let text = value.to_string().replace('<', "\\u003c");
    format!(r#"<script type="application/ld+json">{text}</script>"#)
}

fn shell(
    en: bool,
    site: &str,
    place: &str,
    title: &str,
    about: &str,
    facts: &Value,
    body: &str,
) -> String {
    let (title, about) = (esc(title), esc(about));
    let lang = if en { "en" } else { "es" };
    let (es_, en_) = (format!("{site}{place}"), format!("{site}/en{place}"));
    let here = if en { &en_ } else { &es_ };
    let head = format!(
        r#"<title>{title}</title>
    <meta name="description" content="{about}" />
    <link rel="canonical" href="{here}" />
    <link rel="alternate" hreflang="es" href="{es_}" />
    <link rel="alternate" hreflang="en" href="{en_}" />
    <link rel="alternate" hreflang="x-default" href="{en_}" />
    <meta property="og:type" content="article" />
    <meta property="og:url" content="{here}" />
    <meta property="og:title" content="{title}" />
    <meta property="og:description" content="{about}" />
    <meta property="og:image" content="{site}/og-{lang}.jpg" />
    <meta name="twitter:card" content="summary_large_image" />
    {}"#,
        data(facts)
    );
    let home = if en { "./en" } else { "./" };
    let other = if en { &es_ } else { &en_ };
    let (next, code) = if en {
        ("Español", "es")
    } else {
        ("English", "en")
    };
    let all = if en { "./en/cve" } else { "./cve" };
    let (flaws, breaches, enter, join) = (
        tr(en, "Fallas", "Flaws"),
        tr(en, "Brechas en Colombia", "Breaches in Colombia"),
        tr(en, "Entrar", "Sign in"),
        tr(en, "Crear cuenta", "Create account"),
    );
    let body = format!(
        r#"<header><a class="logo" href="{home}">{LOGO}Garita</a><nav><a href="{all}">{flaws}</a></nav><a class="in" href="./app">{enter}</a><a class="pill" href="./app?crear">{join}</a></header>
{body}
<footer class="w"><div><a href="{home}">Garita</a><a href="{all}">{flaws}</a><a href="./brechas">{breaches}</a><a href="{other}" hreflang="{code}" lang="{code}">{next}</a></div></footer>"#
    );
    CVE.replace("lang=\"es\"", &format!("lang=\"{lang}\""))
        .replace("<title>Garita</title>", &head)
        .replace("<!--body-->", &body)
}

/// Los cortes de CVSS 3.
fn gravity(score: f64, en: bool) -> (&'static str, &'static str) {
    match score {
        s if s >= 9.0 => (tr(en, "Crítica", "Critical"), "bad"),
        s if s >= 7.0 => (tr(en, "Alta", "High"), "bad"),
        s if s >= 4.0 => (tr(en, "Media", "Medium"), "mid"),
        _ => (tr(en, "Baja", "Low"), "low"),
    }
}

fn decimal(score: f64, en: bool) -> String {
    let text = format!("{score:.1}");
    if en { text } else { text.replace('.', ",") }
}

fn source(id: &str) -> (&'static str, String, [&'static str; 2]) {
    if id.starts_with("CVE-") {
        let rights = [
            "Datos de la NVD del NIST, que no respalda ni certifica a Garita.",
            "This product uses the NVD API but is not endorsed or certified by the NVD.",
        ];
        return (
            "NVD",
            format!("https://nvd.nist.gov/vuln/detail/{id}"),
            rights,
        );
    }
    if let Some(n) = id.strip_prefix("CWE-") {
        let rights = ["© The MITRE Corporation. CWE™"; 2];
        return (
            "CWE",
            format!("https://cwe.mitre.org/data/definitions/{n}.html"),
            rights,
        );
    }
    let rights = [
        "© The MITRE Corporation. Se reproduce y distribuye con su permiso.",
        "© The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.",
    ];
    (
        "MITRE ATT&CK",
        format!(
            "https://attack.mitre.org/techniques/{}/",
            id.replace('.', "/")
        ),
        rights,
    )
}

fn row(f: &Flaw, en: bool) -> String {
    let score = f.score.map_or(String::new(), |s| {
        format!(r#"<b class="{}">{}</b>"#, gravity(s, en).1, decimal(s, en))
    });
    format!(
        r#"<li data-name="{}"><a href=".{}"><span class="id">{}</span><span class="what">{}</span>{score}</a></li>"#,
        esc(&format!("{} {}", f.name, f.title)),
        at(en, &path(&f.id)),
        f.id,
        esc(f.title(en)),
    )
}

/// En la base puede haber una recién nombrada, aún sin su texto: esa no tiene qué mostrar.
fn full(f: &Flaw) -> bool {
    f.story.is_some() || !f.description.is_empty()
}

fn list(en: bool, site: &str, flaws: &Flaws) -> String {
    let of = |start: &str| -> Vec<&Flaw> {
        let mut list: Vec<_> = flaws
            .values()
            .filter(|f| full(f) && f.id.starts_with(start))
            .collect();
        list.sort_by_key(|f| {
            let mut parts =
                f.id.split(['-', '.'])
                    .skip(1)
                    .map(|n| n.parse::<u64>().unwrap_or(0));
            (parts.next(), parts.next())
        });
        list
    };
    let mut known = of("CVE-");
    known.reverse();
    let part = |id: &str, name: &str, says: &str, list: &[&Flaw]| {
        let rows: String = list.iter().map(|f| row(f, en)).collect();
        format!(
            r#"<section class="w" id="{id}"><h2>{name}</h2><p class="lead">{says}</p><ul class="rows">{rows}</ul></section>"#
        )
    };
    let title = tr(
        en,
        "Fallas que usan los atacantes, explicadas | Garita",
        "Flaws attackers use, explained | Garita",
    );
    let about = tr(
        en,
        "Qué hace cada CVE, cada CWE y cada técnica de ataque, contado con un dibujo y sin tecnicismos: cómo funciona, a quién afecta y qué hacer.",
        "What every CVE, CWE and attack technique does, told with a drawing and in plain words: how it works, who it affects and what to do.",
    );
    let facts = json!({ "@context": "https://schema.org", "@type": "CollectionPage", "name": title, "description": about, "inLanguage": if en { "en" } else { "es" }, "url": format!("{site}{}", at(en, "/cve")) });
    let body = format!(
        r#"<main class="flaws"><section class="w first"><h1>{}</h1><p class="sub">{}</p><input id="find" type="search" autocomplete="off" aria-label="{find}" placeholder="{find}"><p id="none" hidden>{}</p></section>
{}{}{}</main>"#,
        tr(en, "Así atacan.", "How they attack."),
        tr(
            en,
            "Las fallas que más prueban contra un sitio web, contadas para que las entienda cualquiera.",
            "The flaws most often tried against a website, told so anyone can understand them.",
        ),
        tr(en, "Ninguna coincide.", "None match."),
        part(
            "cve",
            tr(en, "Fallas conocidas.", "Known flaws."),
            tr(
                en,
                "Un programa, una versión y un arreglo.",
                "One program, one version and one fix."
            ),
            &known,
        ),
        part(
            "cwe",
            tr(en, "Debilidades.", "Weaknesses."),
            tr(
                en,
                "Los errores de los que salen casi todas.",
                "The mistakes almost all of them come from."
            ),
            &of("CWE-"),
        ),
        part(
            "attack",
            tr(en, "Técnicas.", "Techniques."),
            tr(
                en,
                "Lo que hacen antes y después de entrar.",
                "What they do before and after getting in."
            ),
            &of("T"),
        ),
        find = tr(
            en,
            "Busca: Log4j, WordPress, CVE-2024…",
            "Search: Log4j, WordPress, CVE-2024…"
        ),
    );
    shell(en, site, "/cve", title, about, &facts, &body)
}

fn one(f: &Flaw, en: bool, site: &str, flaws: &Flaws, seen: &BTreeSet<String>) -> String {
    let id = &f.id;
    let place = path(id);
    let (from, link, rights) = source(id);
    let mine = f.story.as_ref();
    let empty = Text::default();
    let kind = mine.map_or(&empty, |s| &s.kind).get(en);
    let about = if f.about.get(en).is_empty() {
        &f.description
    } else {
        f.about.get(en)
    };
    let known = if !f.name.is_empty() {
        &f.name
    } else if id.starts_with("CVE-") {
        ""
    } else {
        kind
    };
    let title = match known {
        "" => id.clone(),
        name => format!("{id} ({name})"),
    };
    let title = format!(
        "{title}: {}",
        tr(en, "qué es y qué hacer", "what it is and what to do")
    );
    let heading = f.title(en);

    let mut tags = format!("<span>{id}</span>");
    if !kind.is_empty() {
        tags += &format!("<span>{}</span>", esc(kind));
    }
    if let Some(score) = f.score {
        let (said, class) = gravity(score, en);
        tags += &format!(r#"<b class="{class}">{said} {}</b>"#, decimal(score, en));
    }
    if f.used {
        tags += &format!(
            r#"<b class="used">{}</b>"#,
            tr(en, "Se usa en ataques reales", "Used in real attacks")
        );
    }
    let mut body = format!(
        r#"<main class="flaw"><article class="w"><p class="crumb"><a href=".{}">{}</a></p><h1>{}</h1><p class="tags">{tags}</p><p class="sub">{}</p>"#,
        at(en, "/cve"),
        tr(en, "Fallas", "Flaws"),
        esc(heading),
        code(about)
    );
    if let Some(s) = mine {
        body += &s.draw(en);
        body += r#"<ol class="steps">"#;
        for step in &s.steps {
            body += &format!(
                "<li><h3>{}</h3><p>{}</p></li>",
                esc(step.name.get(en)),
                esc(step.text.get(en))
            );
        }
        body += "</ol>";
    }
    let fixes = f.fixes();
    if !fixes.is_empty() {
        let rows = fixes.iter().map(|x| {
            format!(
                r#"<tr><th scope="row">{}</th><td>{}</td><td>{}</td></tr>"#,
                esc(&x.what),
                esc(&x.bad),
                esc(&x.good)
            )
        });
        body += &format!(
            r#"<h2>{}</h2><table><thead><tr><th scope="col">{}</th><th scope="col">{}</th><th scope="col">{}</th></tr></thead><tbody>{}</tbody></table>"#,
            tr(en, "A qué versión actualizar", "Which version to update to"),
            tr(en, "Programa", "Program"),
            tr(en, "Con la falla", "Affected"),
            tr(en, "Corregida", "Fixed"),
            rows.collect::<String>()
        );
    }
    if let Some(s) = mine {
        let name = if s.calm {
            tr(en, "Qué significa", "What it means")
        } else {
            tr(en, "Qué hacer", "What to do")
        };
        let list = s
            .todo
            .iter()
            .map(|t| format!("<li>{CHECK}<span>{}</span></li>", esc(t.get(en))));
        body += &format!(
            r#"<h2>{name}</h2><ul class="todo">{}</ul>"#,
            list.collect::<String>()
        );
    }
    if !f.description.is_empty() {
        let paragraphs = |text: &str| -> String {
            text.split("\n\n")
                .map(|p| format!("<p>{}</p>", esc(p)))
                .collect()
        };
        let more = f
            .details
            .get("extended")
            .and_then(Value::as_str)
            .unwrap_or_default();
        body += &format!(
            r#"<h2>{}</h2><div class="official" lang="en">{}{}</div><p class="fine"><a href="{link}" rel="noopener">{} {from}</a> {}</p>"#,
            tr(
                en,
                "Lo que dice la fuente oficial",
                "What the official source says"
            ),
            paragraphs(&f.description),
            if more.is_empty() {
                String::new()
            } else {
                paragraphs(more)
            },
            tr(en, "Ver en", "See on"),
            rights[usize::from(en)],
        );
    }
    let weak = f.details.get("weaknesses").and_then(Value::as_array);
    let weak: Vec<&str> = weak
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let mut near: Vec<&Flaw> = weak.iter().filter_map(|w| flaws.get(*w)).collect();
    let shares = |o: &&Flaw| {
        let of = o.details.get("weaknesses").and_then(Value::as_array);
        o.id != *id
            && of.is_some_and(|l| {
                l.iter()
                    .any(|w| w == id.as_str() || weak.iter().any(|x| w == x))
            })
    };
    let mut alike: Vec<&Flaw> = flaws.values().filter(shares).collect();
    alike.sort_by(|a, b| b.id.cmp(&a.id));
    near.extend(
        alike
            .into_iter()
            .take(if id.starts_with("CWE-") { 30 } else { 6 }),
    );
    near.retain(|f| full(f));
    if !near.is_empty() {
        let rows: String = near.iter().map(|f| row(f, en)).collect();
        body += &format!(
            r#"<h2>{}</h2><ul class="rows">{rows}</ul>"#,
            tr(en, "Relacionadas", "Related")
        );
    }
    let knows = seen.contains(id);
    body += &format!(
        r#"</article><section class="w call"><h2>{}</h2><p class="lead">{}</p><div class="go"><a class="pill" href="./app?crear">{}</a><a href="{}">{}</a></div></section></main>"#,
        if knows {
            tr(en, "Garita la reconoce.", "Garita recognizes it.")
        } else {
            tr(en, "Garita cuida la puerta.", "Garita watches the door.")
        },
        if knows {
            tr(
                en,
                "Vive en tu servidor, revisa cada solicitud y te muestra quién lo está intentando.",
                "It lives on your server, checks every request and shows you who is trying it.",
            )
        } else {
            tr(
                en,
                "Vive en tu servidor y revisa cada solicitud antes de que llegue a tu app.",
                "It lives on your server and checks every request before it reaches your app.",
            )
        },
        tr(en, "Crear cuenta", "Create account"),
        if en { "./en" } else { "./" },
        tr(en, "Ver cómo funciona →", "See how it works →"),
    );
    let day = f.modified.get(..10).filter(|d| d.is_ascii());
    let url = format!("{site}{}", at(en, &place));
    let facts = json!([
        { "@context": "https://schema.org", "@type": "TechArticle", "headline": short(heading, 110), "description": about, "inLanguage": if en { "en" } else { "es" }, "mainEntityOfPage": url, "dateModified": day, "about": { "@type": "Thing", "name": id, "sameAs": link }, "publisher": { "@type": "Organization", "name": "Garita", "url": site } },
        { "@context": "https://schema.org", "@type": "BreadcrumbList", "itemListElement": [
            { "@type": "ListItem", "position": 1, "name": tr(en, "Fallas", "Flaws"), "item": format!("{site}{}", at(en, "/cve")) },
            { "@type": "ListItem", "position": 2, "name": id, "item": url },
        ] },
    ]);
    shell(
        en,
        site,
        &place,
        &title,
        &short(&about.replace('`', ""), 155),
        &facts,
        &body,
    )
}

/// Todo lo que un buscador debe conocer.
pub fn sitemap(site: &str, flaws: &Flaws) -> String {
    let url = |path: &str, day: Option<&str>| {
        let day = day.map_or(String::new(), |d| format!("<lastmod>{d}</lastmod>"));
        format!("<url><loc>{site}{path}</loc>{day}</url>\n")
    };
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n",
    );
    for path in [
        "/",
        "/en",
        "/brechas",
        "/brechas/bancos",
        "/brechas/phishing",
        "/cve",
        "/en/cve",
    ] {
        out += &url(path, None);
    }
    for page in VERSUS.files().filter_map(|f| f.path().to_str()) {
        let id = page.trim_end_matches(".html");
        out += &match id.strip_suffix("-en") {
            Some(id) => url(&format!("/en/vs/{id}"), None),
            None => url(&format!("/vs/{id}"), None),
        };
    }
    for f in flaws.values().filter(|f| full(f)) {
        let is_day = |d: &&str| {
            d.bytes().enumerate().all(|(i, b)| {
                if i == 4 || i == 7 {
                    b == b'-'
                } else {
                    b.is_ascii_digit()
                }
            })
        };
        let day = f.modified.get(..10).filter(is_day);
        for en in [false, true] {
            out += &url(&at(en, &path(&f.id)), day);
        }
    }
    out + "</urlset>\n"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud::catalog::Catalog;

    const SITE: &str = "https://garita.run";

    fn page(path: &str) -> Option<Found> {
        Catalog::open(None).with(|flaws, seen| find(path, SITE, flaws, seen))
    }

    #[test]
    fn cada_ficha_tiene_su_pagina() {
        Catalog::open(None).with(|flaws, seen| {
            let map = sitemap(SITE, flaws);
            let mut titles = BTreeSet::new();
            for id in flaws.keys() {
                for en in [false, true] {
                    let path = at(en, &path(id));
                    assert!(map.contains(&format!("<loc>{SITE}{path}</loc>")), "{path}");
                    let Some(Found::Page(html)) = find(&path, SITE, flaws, seen) else {
                        panic!("{path}")
                    };
                    assert!(
                        html.contains("class=\"scene\"") && !html.contains("<!--body-->"),
                        "{path}"
                    );
                    assert!(
                        html.contains(&format!("rel=\"canonical\" href=\"{SITE}{path}\"")),
                        "{path}"
                    );
                    // la CSP no deja estilos en línea
                    assert!(!html.contains(" style="), "{path}");
                    let title = html
                        .split("<title>")
                        .nth(1)
                        .unwrap()
                        .split("</title>")
                        .next()
                        .unwrap();
                    assert!(
                        titles.insert(format!("{en}{title}")),
                        "dos iguales: {title}"
                    );
                }
            }
        });
    }

    #[test]
    fn la_lista_y_las_direcciones() {
        let Some(Found::Page(html)) = page("/en/cve") else {
            panic!()
        };
        assert!(html.contains("lang=\"en\"") && html.contains("href=\"./en/cve/CVE-2021-44228\""));
        for (from, to) in [
            ("/cwe", "/cve"),
            ("/cve/cve-2021-44228", "/cve/CVE-2021-44228"),
            ("/en/cve/CWE-89", "/en/cwe/CWE-89"),
        ] {
            assert!(
                matches!(page(from), Some(Found::Move(at)) if at == to),
                "{from}"
            );
        }
        for no in [
            "/cve/CVE-1999-0001",
            "/cve/<script>",
            "/cve.css",
            "/otra",
            "/cve/CVE-2021-44228/x",
        ] {
            assert!(page(no).is_none(), "{no}");
        }
    }
}
