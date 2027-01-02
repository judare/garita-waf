//! El panel, metido en el binario (`ui/dist`).

use include_dir::{Dir, include_dir};

pub const HTML: &str = include_str!("../../ui/dist/index.html");
/// La página de presentación, en español y en inglés (`landing` en garita.toml)
pub const LANDING: &str = include_str!("../../ui/dist/landing.html");
pub const LANDING_EN: &str = include_str!("../../ui/dist/landing-en.html");
const CSS_TYPE: &str = "text/css; charset=utf-8";
const JS_TYPE: &str = "text/javascript; charset=utf-8";
/// El mapa y el editor de código van aparte: pesan y solo se bajan al abrirlos. `main` es la presentación
pub const FILES: [(&str, &str, &[u8]); 29] = [
    (
        "/app.css",
        CSS_TYPE,
        include_bytes!("../../ui/dist/app.css"),
    ),
    ("/app.js", JS_TYPE, include_bytes!("../../ui/dist/app.js")),
    ("/Code.js", JS_TYPE, include_bytes!("../../ui/dist/Code.js")),
    (
        "/Globe.js",
        JS_TYPE,
        include_bytes!("../../ui/dist/Globe.js"),
    ),
    (
        "/mapStyle.css",
        CSS_TYPE,
        include_bytes!("../../ui/dist/mapStyle.css"),
    ),
    (
        "/mapStyle.js",
        JS_TYPE,
        include_bytes!("../../ui/dist/mapStyle.js"),
    ),
    (
        "/countries.js",
        JS_TYPE,
        include_bytes!("../../ui/dist/countries.js"),
    ),
    (
        "/glass.js",
        JS_TYPE,
        include_bytes!("../../ui/dist/glass.js"),
    ),
    (
        "/decoySamples.js",
        JS_TYPE,
        include_bytes!("../../ui/dist/decoySamples.js"),
    ),
    (
        "/rolldown-runtime.js",
        JS_TYPE,
        include_bytes!("../../ui/dist/rolldown-runtime.js"),
    ),
    (
        "/theme.js",
        JS_TYPE,
        include_bytes!("../../ui/dist/theme.js"),
    ),
    (
        "/enter.js",
        JS_TYPE,
        include_bytes!("../../ui/dist/enter.js"),
    ),
    (
        "/landing.css",
        CSS_TYPE,
        include_bytes!("../../ui/dist/landing.css"),
    ),
    ("/vs.css", CSS_TYPE, include_bytes!("../../ui/dist/vs.css")),
    ("/vs.js", JS_TYPE, include_bytes!("../../ui/dist/vs.js")),
    (
        "/cve.css",
        CSS_TYPE,
        include_bytes!("../../ui/dist/cve.css"),
    ),
    ("/cve.js", JS_TYPE, include_bytes!("../../ui/dist/cve.js")),
    (
        "/colombia.webp",
        "image/webp",
        include_bytes!("../../ui/dist/colombia.webp"),
    ),
    (
        "/brechas.css",
        CSS_TYPE,
        include_bytes!("../../ui/dist/brechas.css"),
    ),
    (
        "/brechas.js",
        JS_TYPE,
        include_bytes!("../../ui/dist/brechas.js"),
    ),
    ("/main.js", JS_TYPE, include_bytes!("../../ui/dist/main.js")),
    (
        "/sea-dark.webp",
        "image/webp",
        include_bytes!("../../ui/dist/sea-dark.webp"),
    ),
    (
        "/sea-light.webp",
        "image/webp",
        include_bytes!("../../ui/dist/sea-light.webp"),
    ),
    (
        "/og-es.jpg",
        "image/jpeg",
        include_bytes!("../../ui/dist/og-es.jpg"),
    ),
    (
        "/og-en.jpg",
        "image/jpeg",
        include_bytes!("../../ui/dist/og-en.jpg"),
    ),
    (
        "/sky-dusk.webp",
        "image/webp",
        include_bytes!("../../ui/dist/sky-dusk.webp"),
    ),
    (
        "/sky-dusk-tall.webp",
        "image/webp",
        include_bytes!("../../ui/dist/sky-dusk-tall.webp"),
    ),
    (
        "/sky-night.webp",
        "image/webp",
        include_bytes!("../../ui/dist/sky-night.webp"),
    ),
    (
        "/sky-night-tall.webp",
        "image/webp",
        include_bytes!("../../ui/dist/sky-night-tall.webp"),
    ),
];
/// El molde de las fichas de fallas (`pages.rs`)
pub const CVE: &str = include_str!("../../ui/dist/cve.html");
/// Los incidentes que se han hecho públicos en Colombia (`brechas/`, un archivo por año)
pub const BREACHES: &str = include_str!("../../ui/dist/brechas.html");
/// Lo que la gente les reclama a los bancos (`brechas/quejas.json`)
pub const BANKS: &str = include_str!("../../ui/dist/bancos.html");
/// Páginas falsas que copian a marcas en Colombia (`brechas/phishing.json`)
pub const PHISHING: &str = include_str!("../../ui/dist/phishing.html");
/// Garita y otro WAF, uno por página: `aws-waf.html` y `aws-waf-en.html` (`ui/src/vs/pages.ts`)
pub static VERSUS: Dir = include_dir!("$CARGO_MANIFEST_DIR/ui/dist/vs");
/// Banderas del paquete `flag-icons` (MIT): `/flags/co.svg`
pub static FLAGS: Dir = include_dir!("$CARGO_MANIFEST_DIR/ui/dist/flags");

#[cfg(test)]
mod tests {
    use super::*;

    /// Vite puede partir el panel de otra forma: un archivo que falte aquí da 404 en producción.
    #[test]
    fn estan_todos_los_del_build() {
        let dist = concat!(env!("CARGO_MANIFEST_DIR"), "/ui/dist");
        for file in std::fs::read_dir(dist).unwrap() {
            let name = file.unwrap().file_name().into_string().unwrap();
            if [".js", ".css", ".webp", ".jpg"]
                .iter()
                .any(|end| name.ends_with(end))
            {
                let path = format!("/{name}");
                assert!(FILES.iter().any(|(p, ..)| *p == path), "falta {name}");
            }
        }
    }
}
