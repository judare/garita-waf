//! El panel, metido en el binario (`ui/dist`).

use include_dir::{Dir, include_dir};

pub const HTML: &str = include_str!("../../ui/dist/index.html");
const CSS_TYPE: &str = "text/css; charset=utf-8";
const JS_TYPE: &str = "text/javascript; charset=utf-8";
/// El mapa y el editor de código van aparte: pesan y solo se bajan al abrirlos
pub const FILES: [(&str, &str, &[u8]); 9] = [
    (
        "/app.css",
        CSS_TYPE,
        include_bytes!("../../ui/dist/app.css"),
    ),
    ("/app.js", JS_TYPE, include_bytes!("../../ui/dist/app.js")),
    ("/Code.js", JS_TYPE, include_bytes!("../../ui/dist/Code.js")),
    (
        "/Globe.css",
        CSS_TYPE,
        include_bytes!("../../ui/dist/Globe.css"),
    ),
    (
        "/Globe.js",
        JS_TYPE,
        include_bytes!("../../ui/dist/Globe.js"),
    ),
    (
        "/countries.js",
        JS_TYPE,
        include_bytes!("../../ui/dist/countries.js"),
    ),
    (
        "/theme.js",
        JS_TYPE,
        include_bytes!("../../ui/dist/theme.js"),
    ),
    // dónde es hondo el mar, para el mapa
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
];
/// Banderas del paquete `flag-icons` (MIT): `/flags/co.svg`
pub static FLAGS: Dir = include_dir!("$CARGO_MANIFEST_DIR/ui/dist/flags");
