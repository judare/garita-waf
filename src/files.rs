//! Lo que se sube, por su nombre y su comienzo: con eso basta para saber qué es de verdad, diga lo que diga. No es un
//! antivirus: no busca virus conocidos (salvo el de prueba, EICAR) sino lo que no debería llegar en un archivo.

use crate::rules::{self, Hit, Part, Rule};
use percent_encoding::percent_decode_str;

/// De cada archivo se mira esto.
pub const HEAD: usize = 4096;
/// De un campo de texto.
const FIELD: usize = 64 * 1024;
/// Los encabezados de una parte que miden más no son de un formulario.
const HEADERS: usize = 64 * 1024;

const EICAR: &[u8] = b"$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!";
const PROGRAMS: [&str; 13] = [
    "exe", "scr", "pif", "msi", "cpl", "lnk", "hta", "vbs", "vbe", "wsf", "jar", "dll", "sys",
];
const SERVER: [&str; 17] = [
    "php", "php3", "php4", "php5", "php7", "php8", "phtml", "phar", "pht", "jsp", "jspx", "jspf",
    "asp", "aspx", "ashx", "asmx", "cgi",
];
const SCRIPTS: [&str; 7] = ["sh", "bash", "bat", "cmd", "ps1", "psm1", "reg"];
const MACROS: [&str; 8] = [
    "docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "ppsm", "potm",
];
/// Los que un navegador abre como imagen o documento: por dentro no pueden ser una página ni código.
const PICTURES: [&str; 9] = [
    "png", "jpg", "jpeg", "gif", "webp", "bmp", "ico", "avif", "pdf",
];

/// Un pedazo de lo que llega: un archivo o un campo de un formulario.
pub struct Piece {
    /// Puede traer varios: `filename` y `filename*`
    pub names: Vec<String>,
    /// El `Content-Type` que dice tener
    pub kind: String,
    pub head: Vec<u8>,
    pub file: bool,
    /// Dónde empieza en el cuerpo
    pub at: usize,
}

fn has(text: &[u8], word: &[u8]) -> bool {
    memchr::memmem::find(text, word).is_some()
}

/// Las terminaciones con las que alguien lo podría abrir: `a.php;.jpg` y `a.php%00.jpg` también son `php`.
fn endings(name: &str) -> impl Iterator<Item = String> + '_ {
    name.split(['\0', ';', ':']).filter_map(|n| {
        let n = n.trim_end_matches([' ', '.']);
        let (_, end) = n.rsplit_once('.')?;
        Some(end.to_ascii_lowercase())
    })
}

fn program(head: &[u8]) -> Option<&'static str> {
    let long = |at: usize| {
        let b = head.get(at..at + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    match head {
        [b'M', b'Z', ..] => {
            // un texto también puede empezar por MZ
            let at = long(0x3c)?;
            let real = match head.get(at..at.checked_add(2)?) {
                Some(mark) => [&b"PE"[..], b"NE", b"LE", b"LX"].contains(&mark),
                None => head[2..64].iter().filter(|b| **b == 0).count() >= 8,
            };
            real.then_some("Windows")
        }
        [0x7f, b'E', b'L', b'F', ..] => Some("Linux"),
        [0xfe, 0xed, 0xfa, 0xce | 0xcf, ..] | [0xce | 0xcf, 0xfa, 0xed, 0xfe, ..] => Some("macOS"),
        [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 1..=99, ..] => Some("Java / macOS"),
        [b'd', b'e', b'x', b'\n', b'0', ..] => Some("Android"),
        [0x4c, 0, 0, 0, 1, 0x14, 2, 0, ..] => Some("LNK"),
        _ => None,
    }
}

/// Los primeros archivos de un ZIP, los que quepan en el comienzo.
fn packed(head: &[u8]) -> Vec<String> {
    let mut names = vec![];
    let mut rest = head;
    while let Some(b) = rest.get(..30).filter(|b| b.starts_with(b"PK\x03\x04")) {
        let short = |at: usize| usize::from(u16::from_le_bytes([b[at], b[at + 1]]));
        let size = u32::from_le_bytes([b[18], b[19], b[20], b[21]]) as usize;
        let (name, extra) = (short(26), short(28));
        let Some(text) = rest.get(30..30 + name) else {
            break;
        };
        names.push(String::from_utf8_lossy(text).into_owned());
        rest = rest.get(30 + name + extra + size..).unwrap_or_default();
    }
    names
}

/// Lo que no debería venir en este archivo.
pub fn inspect(
    names: &[String],
    kind: &str,
    head: &[u8],
    allowed: &dyn Fn(&'static Rule) -> bool,
) -> Option<Hit> {
    let names: Vec<_> = names
        .iter()
        .map(|n| percent_decode_str(n).decode_utf8_lossy().into_owned())
        .collect();
    let ends: Vec<_> = names.iter().flat_map(|n| endings(n)).collect();
    let ends_in = |list: &[&str]| ends.iter().find(|e| list.contains(&e.as_str())).cloned();
    let lower = head.to_ascii_lowercase();
    let start = lower.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&lower);
    let start = start.trim_ascii_start();
    let picture = ends_in(&PICTURES).is_some()
        || (kind.starts_with("image/") && !kind.contains("svg"))
        || kind == "application/pdf"
        || [&b"\x89png"[..], b"\xff\xd8\xff", b"gif8", b"%pdf"]
            .iter()
            .any(|m| lower.starts_with(m));
    let code = [&b"<?php"[..], b"<?=", b"<%@", b"<jsp:"];
    let some = |yes: bool, what: &str| yes.then(|| what.to_string());
    let checks: [(&str, Option<String>); 8] = [
        ("file-virus", some(has(head, EICAR), "EICAR")),
        (
            "file-program",
            program(head).map(Into::into).or_else(|| ends_in(&PROGRAMS)),
        ),
        (
            "file-webshell",
            // en un texto cualquiera puede ser un ejemplo: en una imagen, no
            ends_in(&SERVER)
                .or_else(|| some(picture && code.iter().any(|c| has(&lower, c)), "PHP / JSP")),
        ),
        (
            "file-disguise",
            // U+202E escribe al revés: `fotogpj.exe` se lee `fotoexe.jpg`
            some(names.iter().any(|n| n.contains('\u{202e}')), "U+202E").or_else(|| {
                let page = [
                    &b"<!doctype html"[..],
                    b"<html",
                    b"<script",
                    b"<svg",
                    b"#!/",
                ];
                some(
                    picture && page.iter().any(|p| start.starts_with(p)),
                    "HTML / script",
                )
            }),
        ),
        (
            "file-svg",
            some(
                has(&lower, b"<svg")
                    && [
                        &b"<script"[..],
                        b"javascript:",
                        b"onload=",
                        b"onerror=",
                        b"onbegin=",
                    ]
                    .iter()
                    .any(|c| has(&lower, c)),
                "SVG + JavaScript",
            ),
        ),
        ("file-macro", ends_in(&MACROS)),
        (
            "file-script",
            ends_in(&SCRIPTS).or_else(|| some(start.starts_with(b"#!/"), "#!")),
        ),
        (
            "file-zip",
            packed(head).into_iter().find(|n| {
                endings(n).any(|e| {
                    let e = e.as_str();
                    PROGRAMS.contains(&e) || SERVER.contains(&e) || SCRIPTS.contains(&e)
                })
            }),
        ),
    ];
    checks.into_iter().find_map(|(id, what)| {
        let what = what?;
        let rule = rules::find(id).filter(|r| allowed(r))?;
        let name = names.first().map_or("", |n| {
            n.rsplit(['/', '\\']).next().unwrap_or_default().trim()
        });
        let text = [name, &what].map(|t| {
            let shown = t.chars().filter(|c| !c.is_control() && *c != '\u{202e}');
            shown.take(70).collect::<String>()
        });
        Some(Hit {
            rule,
            part: Part::Body,
            sample: text.join(" · ").trim_start_matches(" · ").into(),
        })
    })
}

/// Archivos en base64 dentro de un JSON o un campo: `data:image/png;base64,…`, o solos si empiezan como un programa.
pub fn embedded(text: &str, allowed: &dyn Fn(&'static Rule) -> bool) -> Option<Hit> {
    // MZ, ELF, class y LNK en base64
    const STARTS: [&str; 7] = [
        "\"TVqQ",
        "\"TVoA",
        "\"TVpQ",
        "\"TVpB",
        "\"f0VMR",
        "\"yv66vg",
        "\"TAAAAAEUAg",
    ];
    let mark = "base64,";
    let after = memchr::memmem::find_iter(text.as_bytes(), mark).map(|at| at + mark.len());
    let bare = STARTS.iter().flat_map(|s| {
        let found = memchr::memmem::find_iter(text.as_bytes(), s);
        found.map(|at| at + 1).take(20)
    });
    after.take(200).chain(bare).find_map(|at| {
        // `data:image/png;name=a.png;base64,`
        let before = &text.as_bytes()[at.saturating_sub(200)..at];
        let before = String::from_utf8_lossy(before);
        let kind = before.rsplit_once("data:").map_or("", |(_, k)| k);
        let kind = kind.split([';', ',']).next().unwrap_or("");
        inspect(
            &[],
            &kind.to_ascii_lowercase(),
            &unbase64(&text.as_bytes()[at..]),
            allowed,
        )
    })
}

/// El comienzo de un base64, hasta `HEAD`.
fn unbase64(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEAD);
    let (mut bits, mut held) = (0u32, 0);
    for b in text {
        let n = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b' ' | b'\r' | b'\n' | b'\t' => continue,
            _ => break,
        };
        bits = bits << 6 | u32::from(n);
        held += 6;
        if held >= 8 {
            held -= 8;
            out.push((bits >> held) as u8);
            if out.len() == HEAD {
                break;
            }
        }
    }
    out
}

enum At {
    /// Hasta el próximo separador
    Seek,
    Headers,
    Data {
        names: Vec<String>,
        kind: String,
        file: bool,
    },
    Done,
}

/// Saca los pedazos de un cuerpo a medida que pasa, sin guardarlo.
pub struct Scanner {
    /// `None` = todo el cuerpo es un archivo
    mark: Option<Vec<u8>>,
    held: Vec<u8>,
    /// Lo que ya pasó antes de `held`
    gone: usize,
    at: At,
}

impl Scanner {
    pub fn parts(boundary: &str) -> Self {
        Self {
            mark: Some(format!("--{boundary}").into_bytes()),
            held: vec![],
            gone: 0,
            at: At::Seek,
        }
    }

    /// `about` = su `Content-Disposition`
    pub fn whole(about: &str, kind: &str) -> Self {
        Self {
            mark: None,
            held: vec![],
            gone: 0,
            at: At::Data {
                names: names(about),
                kind: kind.into(),
                file: true,
            },
        }
    }

    /// ¿Ya no falta nada por ver?
    pub fn done(&self) -> bool {
        matches!(self.at, At::Done)
    }

    pub fn feed(&mut self, data: &[u8], end: bool) -> Vec<Piece> {
        let mut out = vec![];
        if self.done() {
            return out;
        }
        self.held.extend_from_slice(data);
        let mark = self.mark.as_deref().unwrap_or_default();
        // lo ya visto se quita al final, de una vez: con miles de partes, mover todo en cada una no acabaría
        let mut from = 0;
        loop {
            let rest = &self.held[from..];
            match &mut self.at {
                At::Seek => match memchr::memmem::find(rest, mark) {
                    Some(at) => {
                        from += at + mark.len();
                        self.at = At::Headers;
                    }
                    None => {
                        from += rest.len().saturating_sub(mark.len());
                        break;
                    }
                },
                At::Headers => {
                    let window = &rest[..rest.len().min(HEADERS)];
                    let Some((at, size)) = blank(window) else {
                        if rest.len() < HEADERS {
                            break;
                        }
                        // sin volver a mirar lo mismo: si no, un cuerpo de puros separadores no acabaría
                        from += HEADERS;
                        self.at = At::Seek;
                        continue;
                    };
                    let text = String::from_utf8_lossy(&rest[..at]);
                    let names = names(&text);
                    let kind = text.lines().find_map(|l| {
                        let (name, value) = l.split_once(':')?;
                        let same = name.trim().eq_ignore_ascii_case("content-type");
                        same.then(|| value.split(';').next().unwrap_or("").trim().to_lowercase())
                    });
                    let file = !names.is_empty();
                    from += at + size;
                    self.at = At::Data {
                        names,
                        kind: kind.unwrap_or_default(),
                        file,
                    };
                }
                At::Data { names, kind, file } => {
                    let most = if *file { HEAD } else { FIELD };
                    let seen = &rest[..rest.len().min(most + mark.len())];
                    let next = (!mark.is_empty())
                        .then(|| memchr::memmem::find(seen, mark))
                        .flatten();
                    if next.is_none() && !end && seen.len() < most + mark.len() {
                        break;
                    }
                    let size = next.unwrap_or(rest.len().min(most));
                    out.push(Piece {
                        names: std::mem::take(names),
                        kind: std::mem::take(kind),
                        head: rest[..size].to_vec(),
                        file: *file,
                        at: self.gone + from,
                    });
                    from += size;
                    if mark.is_empty() {
                        self.at = At::Done;
                        self.held = vec![];
                        return out;
                    }
                    self.at = At::Seek;
                }
                At::Done => break,
            }
        }
        self.held.drain(..from);
        self.gone += from;
        out
    }
}

/// La primera línea vacía: dónde y cuánto mide. Se detiene ahí, sin mirar lo demás.
fn blank(text: &[u8]) -> Option<(usize, usize)> {
    memchr::memchr_iter(b'\n', text).find_map(|at| match &text[at + 1..] {
        [b'\n', ..] => Some((at, 2)),
        [b'\r', b'\n', ..] => Some((at, 3)),
        _ => None,
    })
}

/// Todos los `filename` de una parte.
fn names(text: &str) -> Vec<String> {
    // `to_ascii_lowercase` no cambia el largo: los índices sirven en los dos
    let lower = text.to_ascii_lowercase();
    let found = lower.match_indices("filename");
    found
        .filter_map(|(at, word)| {
            let rest = text[at + word.len()..].trim_start_matches('*').trim_start();
            let value = rest.strip_prefix('=')?.trim_start();
            let value = match value.strip_prefix('"') {
                Some(quoted) => quoted.split('"').next(),
                None => value.split([';', '\r', '\n']).next(),
            }?;
            // `UTF-8''foto.png`
            let value = value.rsplit_once("''").map_or(value, |(_, v)| v);
            Some(value.trim().to_string())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn look(name: &str, kind: &str, head: &[u8]) -> Option<&'static str> {
        inspect(&[name.into()], kind, head, &|_| true).map(|h| h.rule.id)
    }
    fn exe() -> Vec<u8> {
        let mut b = vec![0; 200];
        b[..2].copy_from_slice(b"MZ");
        b[0x3c] = 0x80;
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b
    }
    fn zip(names: &[&str]) -> Vec<u8> {
        let mut out = vec![];
        for n in names {
            let mut b = [0u8; 30];
            b[..4].copy_from_slice(b"PK\x03\x04");
            b[26] = n.len() as u8;
            out.extend_from_slice(&b);
            out.extend_from_slice(n.as_bytes());
        }
        out
    }

    #[test]
    fn reconoce_lo_que_no_es_un_archivo_normal() {
        let eicar = [&b"X5O!P%@AP[4\\PZX54(P^)7CC)7}"[..], EICAR, b"H+H*"].concat();
        for (name, kind, head, rule) in [
            ("foto.jpg", "image/jpeg", exe(), "file-program"),
            ("a", "", b"\x7fELF\x02\x01".to_vec(), "file-program"),
            ("factura.pdf.exe", "", b"x".to_vec(), "file-program"),
            ("a.EXE. ", "", b"x".to_vec(), "file-program"),
            ("nota.txt", "text/plain", eicar, "file-virus"),
            ("a.php", "", b"x".to_vec(), "file-webshell"),
            ("a.php%00.jpg", "", b"x".to_vec(), "file-webshell"),
            (
                "a.gif",
                "image/gif",
                b"GIF89a;<?PHP system(1)".to_vec(),
                "file-webshell",
            ),
            (
                "a.png",
                "image/png",
                b"\n <HTML><script>".to_vec(),
                "file-disguise",
            ),
            ("foto\u{202e}gpj.txt", "", b"x".to_vec(), "file-disguise"),
            (
                "a.svg",
                "",
                b"<svg xmlns='x' onload=alert(1)>".to_vec(),
                "file-svg",
            ),
            ("cuentas.xlsm", "", zip(&["xl/a.xml"]), "file-macro"),
            ("a", "", b"#!/bin/sh\nid".to_vec(), "file-script"),
            ("a.zip", "", zip(&["leeme.txt", "x/pago.exe"]), "file-zip"),
        ] {
            assert_eq!(look(name, kind, &head), Some(rule), "{name}");
        }
    }

    #[test]
    fn deja_pasar_los_normales() {
        for (name, kind, head) in [
            (
                "foto.png",
                "image/png",
                b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec(),
            ),
            (
                "foto.jpg",
                "image/png",
                b"\xff\xd8\xff\xe0\0\x10JFIF".to_vec(),
            ),
            ("factura.pdf", "application/pdf", b"%PDF-1.7\n%".to_vec()),
            (
                "logo.svg",
                "image/svg+xml",
                b"<?xml version='1.0'?><svg><path/></svg>".to_vec(),
            ),
            (
                "cuentas.xlsx",
                "",
                zip(&["[Content_Types].xml", "xl/a.xml"]),
            ),
            ("reporte.xls", "", b"<html><table>".to_vec()),
            ("guia.md", "", b"Usa <?php echo 1 ?> y #!/bin/sh".to_vec()),
            (
                "nota.txt",
                "",
                b"MZ es la sigla de un formato, y esto es un texto corriente de mas de 64 letras"
                    .to_vec(),
            ),
            ("app.apk", "", zip(&["AndroidManifest.xml", "classes.dex"])),
            ("sitio.com", "", b"x".to_vec()),
            ("audio.ogg", "audio/ogg", b"OggS\0".to_vec()),
            ("", "", vec![]),
        ] {
            assert_eq!(look(name, kind, &head), None, "{name}");
        }
    }

    #[test]
    fn saca_los_pedazos_como_sea_que_lleguen() {
        let mut body = b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"; filename*=UTF-8''b%20c.exe\r\nContent-Type: Image/PNG; x=1\r\n\r\n".to_vec();
        body.extend_from_slice(&[7; 10_000]);
        body.extend_from_slice(
            b"\r\n--B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nhola\r\n--B--\r\n",
        );
        for size in [1, 7, 4096, body.len()] {
            let mut s = Scanner::parts("B");
            let mut all: Vec<Piece> = body.chunks(size).flat_map(|c| s.feed(c, false)).collect();
            all.extend(s.feed(b"", true));
            assert_eq!(all.len(), 2, "de a {size}");
            assert_eq!(all[0].names, ["a.png", "b%20c.exe"]);
            assert_eq!(
                (all[0].kind.as_str(), all[0].head.len()),
                ("image/png", HEAD)
            );
            assert_eq!((&all[1].head[..], all[1].file), (&b"hola\r\n"[..], false));
            assert!(all[1].at > 10_000);
        }
        let mut s = Scanner::whole("attachment; filename=a.bin", "");
        assert!(s.feed(b"abc", false).is_empty());
        assert_eq!(s.feed(b"", true)[0].head, b"abc");
        assert!(s.done());
    }

    #[test]
    fn miles_de_partes_no_lo_demoran() {
        let started = std::time::Instant::now();
        for part in [&b"--B\n\n"[..], b"--B", b"--B\r\n", b"--B\nfilename=a\n\n"] {
            Scanner::parts("B").feed(&part.repeat(200_000), true);
        }
        assert!(started.elapsed().as_secs() < 5);
    }

    #[test]
    fn archivos_en_base64() {
        let found = |t: &str| embedded(t, &|_| true).map(|h| h.rule.id);
        let b64 = "TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgAAAAA==";
        assert_eq!(
            found(&format!(r#"{{"f":"data:image/png;base64,{b64}"}}"#)),
            Some("file-program")
        );
        assert_eq!(found(&format!(r#"{{"f":"{b64}"}}"#)), Some("file-program"));
        assert_eq!(
            found(r#"{"f":"data:image/png;base64,iVBORw0KGgoAAAANSUhEUg=="}"#),
            None
        );
        assert_eq!(found("ñ base64,"), None);
    }
}
