//! El cuerpo como lo va a leer la app. Un ataque escrito de otra forma (comprimido, en UTF-16, con `\u0027`, dentro de
//! un formulario con archivos) dice lo mismo: aquí queda en texto corriente antes de revisarlo.

use crate::rules::MAX_BODY;
use hyper::HeaderMap;
use std::io::Read;

pub enum Format {
    Form,
    Text,
    /// `multipart/form-data` con su separador
    Parts(String),
}

pub struct Reader {
    pub format: Format,
    encoding: String,
    /// Tal cual lo dice quien lo manda
    charset: String,
    xml: bool,
    /// No dijo qué manda
    untold: bool,
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

/// `None` si no es texto que valga la pena revisar.
/// Los tipos que se le pueden exigir a una ruta (`RouteSettings::accepts`).
pub const KINDS: [&str; 5] = ["json", "form", "files", "xml", "text"];

/// Qué dice que manda: uno de `KINDS`, `none` si no lo dice u `other`.
pub fn kind_of(headers: &HeaderMap) -> &'static str {
    let full = header(headers, "content-type").to_ascii_lowercase();
    match full.split(';').next().unwrap_or("").trim() {
        "" => "none",
        "application/x-www-form-urlencoded" => "form",
        k if k.starts_with("multipart/") => "files",
        k if k.ends_with("json") => "json",
        k if k.ends_with("xml") => "xml",
        k if k.starts_with("text/") => "text",
        _ => "other",
    }
}

/// Si trae cuerpo: de qué tipo es, y cuánto mide si lo dice.
pub fn sent(headers: &HeaderMap) -> Option<(&'static str, Option<u64>)> {
    let size = header(headers, "content-length").trim().parse().ok();
    let chunked = !header(headers, "transfer-encoding").is_empty();
    (chunked || size > Some(0)).then(|| (kind_of(headers), size.filter(|_| !chunked)))
}

pub fn reader(headers: &HeaderMap) -> Option<Reader> {
    let full = header(headers, "content-type");
    let lower = full.to_ascii_lowercase();
    let param = |name: &str| {
        full.split(';').skip(1).find_map(|p| {
            let (k, v) = p.split_once('=')?;
            let same = k.trim().eq_ignore_ascii_case(name);
            same.then(|| v.trim().trim_matches('"').to_string())
        })
    };
    let format = match lower.split(';').next().unwrap_or("").trim() {
        "application/x-www-form-urlencoded" => Format::Form,
        k if k.starts_with("multipart/") => {
            Format::Parts(param("boundary").filter(|b| !b.is_empty())?)
        }
        // sin decir qué es, muchas apps lo leen como JSON
        "" | "application/graphql" => Format::Text,
        k if k.ends_with("json") || k.ends_with("xml") || k.starts_with("text/") => Format::Text,
        _ => return None,
    };
    let untold = lower.trim().is_empty();
    let xml = lower.split(';').next().unwrap_or("").ends_with("xml");
    let charset = param("charset").unwrap_or_default().to_ascii_lowercase();
    Some(Reader {
        format,
        encoding: header(headers, "content-encoding")
            .trim()
            .to_ascii_lowercase(),
        charset,
        xml,
        untold,
    })
}

impl Reader {
    /// Lo que se revisa.
    pub fn text(&self, body: &[u8]) -> String {
        // quien sube un archivo suelto muchas veces no dice qué es: una foto no se lee como texto
        if self.untold && is_file(body) {
            return String::new();
        }
        let text = self.raw(body);
        match &self.format {
            Format::Parts(boundary) => fields(&text, boundary),
            Format::Text if self.xml => entities(&text),
            Format::Text => unescape(&text),
            Format::Form => text,
        }
    }

    /// Descomprimido y en UTF-8, sin nada más. Lo comprimido se abre hasta `MAX_BODY`: una bomba no llena la memoria.
    pub fn raw(&self, body: &[u8]) -> String {
        let limit = MAX_BODY as u64;
        let mut open = Vec::new();
        // un trozo del comienzo da error al final: lo que alcanzó a salir sirve
        let _ = match self.encoding.as_str() {
            "gzip" | "x-gzip" => flate2::read::MultiGzDecoder::new(body)
                .take(limit)
                .read_to_end(&mut open),
            "deflate" => match flate2::read::ZlibDecoder::new(body)
                .take(limit)
                .read_to_end(&mut open)
            {
                Ok(n) if n > 0 => Ok(n),
                _ => flate2::read::DeflateDecoder::new(body)
                    .take(limit)
                    .read_to_end(&mut open),
            },
            "br" => brotli_decompressor::Decompressor::new(body, 4096)
                .take(limit)
                .read_to_end(&mut open),
            _ => {
                open.extend_from_slice(&body[..body.len().min(MAX_BODY)]);
                Ok(0)
            }
        };
        self.decode(&open)
    }

    fn decode(&self, bytes: &[u8]) -> String {
        // sin decir el orden se adivina igual que `iconv-lite`, que es quien lee en Node
        let wide = match self.charset.as_str() {
            "utf-16le" => Some(false),
            "utf-16be" => Some(true),
            "utf-16" => Some(bytes.first() == Some(&0)),
            _ => None,
        };
        let (big, bytes) = match (bytes, wide) {
            ([0xfe, 0xff, rest @ ..], _) => (true, rest),
            ([0xff, 0xfe, rest @ ..], _) => (false, rest),
            (_, Some(big)) => (big, bytes),
            _ => return String::from_utf8_lossy(bytes).into_owned(),
        };
        let units = bytes.chunks_exact(2).map(|c| {
            let pair = [c[0], c[1]];
            if big {
                u16::from_be_bytes(pair)
            } else {
                u16::from_le_bytes(pair)
            }
        });
        char::decode_utf16(units)
            .map(|c| c.unwrap_or('\u{fffd}'))
            .collect()
    }
}

/// Una imagen, un video o un comprimido, por cómo empieza. Ninguna app lee eso como JSON ni como formulario.
fn is_file(body: &[u8]) -> bool {
    let start = &body[..body.len().min(16)];
    start.starts_with(b"\xff\xd8\xff")
        || start.starts_with(b"PK\x03\x04")
        || start.starts_with(b"RIFF") && start.get(8..12) == Some(b"WEBP")
        || start.get(4..8) == Some(b"ftyp")
        || start.windows(7).any(|w| w == b"PNG\r\n\x1a\n")
}

/// ¿Trae el parámetro `filename`? Un campo que se llame `uploadFileName`, o que lo diga entre comillas, no es un archivo: su
/// contenido se revisa. Hay programas que leen `\"` como una comilla y otros que no: tiene que serlo para los dos.
fn has_filename(head: &str) -> bool {
    [true, false].into_iter().all(|escapes| {
        let (mut quoted, mut skip) = (false, false);
        let params = head.split(|c: char| {
            if std::mem::take(&mut skip) {
                return false;
            }
            skip = escapes && quoted && c == '\\';
            quoted ^= c == '"';
            !quoted && matches!(c, ';' | '\n')
        });
        params
            .filter_map(|p| p.split_once('='))
            .any(|(name, _)| matches!(name.trim(), "filename" | "filename*"))
    })
}

/// De un formulario con archivos: los campos y los nombres de archivo. El contenido de un archivo no se revisa.
fn fields(text: &str, boundary: &str) -> String {
    let mut out = String::new();
    for part in text.split(&format!("--{boundary}")).skip(1) {
        let Some((head, value)) = part.split_once("\r\n\r\n") else {
            continue;
        };
        let lower = head.to_ascii_lowercase();
        // el nombre del campo también lo escribe quien ataca: `user[$ne]`
        if let Some(at) = lower.find(" name").filter(|_| lower.contains("form-data")) {
            let name = head[at..].split_once('=').map_or("", |(_, v)| v);
            let name = name.trim_start().trim_start_matches('"');
            out.push_str(name.split(['"', '\r', ';']).next().unwrap_or(""));
            out.push('\n');
        }
        if let Some(at) = lower.find("filename").filter(|_| has_filename(&lower)) {
            let name = head[at..].split_once('=').map_or("", |(_, v)| v);
            out.push_str(
                name.trim()
                    .trim_start_matches('"')
                    .split(['"', '\r'])
                    .next()
                    .unwrap_or(""),
            );
        } else {
            out.push_str(value.trim_end());
        }
        out.push('\n');
    }
    out
}

/// `&#39;` es una comilla para quien lea el XML. `&lt;` se deja: así se escribe bien un texto que habla de HTML.
fn entities(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        // el más largo es `&#x10ffff;`
        let end = rest.bytes().take(12).position(|b| b == b';');
        let found = end.and_then(|end| {
            let name = &rest[1..end];
            let c = match (name.strip_prefix("#x"), name.strip_prefix('#')) {
                (Some(hex), _) => char::from_u32(u32::from_str_radix(hex, 16).ok()?)?,
                (_, Some(n)) => char::from_u32(n.parse().ok()?)?,
                _ => match name {
                    "apos" => '\'',
                    "quot" => '"',
                    "amp" => '&',
                    _ => return None,
                },
            };
            Some((c, end))
        });
        if let Some((c, end)) = found {
            out.push(c);
            rest = &rest[end + 1..];
        } else {
            out.push('&');
            rest = &rest[1..];
        }
    }
    out + rest
}

/// `\u0027` es una comilla para quien lea el JSON.
pub fn unescape(text: &str) -> String {
    if !text.contains('\\') {
        return text.into();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('\\') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let code = after
            .strip_prefix('u')
            .and_then(|h| h.get(..4))
            .and_then(|h| u32::from_str_radix(h, 16).ok());
        match (code, after.chars().next()) {
            (Some(code), _) => {
                // media pareja de un emoji: no importa cuál
                out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                rest = &after[5..];
            }
            (None, Some(c @ ('"' | '/'))) => {
                out.push(c);
                rest = &after[1..];
            }
            (None, Some('\\')) => {
                out.push('\\');
                rest = &after[1..];
            }
            (None, Some(c @ ('n' | 'r' | 't'))) => {
                out.push(match c {
                    'n' => '\n',
                    'r' => '\r',
                    _ => '\t',
                });
                rest = &after[1..];
            }
            _ => {
                out.push('\\');
                rest = after;
            }
        }
    }
    out + rest
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn read(kind: &str, encoding: &str, body: &[u8]) -> String {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", kind.parse().unwrap());
        headers.insert("content-encoding", encoding.parse().unwrap());
        reader(&headers).unwrap().text(body)
    }

    #[test]
    fn una_foto_sin_tipo_no_es_texto() {
        let png = b"\x89PNG\r\n\x1a\n\0\0' or 1=1--";
        assert_eq!(read("", "", png), "");
        assert_ne!(read("application/json", "", png), "");
        assert_ne!(read("", "", b"PNG ' or 1=1--"), "");
    }

    #[test]
    fn lee_lo_mismo_que_la_app() {
        let json = "application/json";
        assert_eq!(
            read(json, "", br#"{"a":"\u0027 \"x\" \/"}"#),
            r#"{"a":"' "x" /"}"#
        );
        assert_eq!(
            read(json, "", r#""ñ \u00f1 \ud83d\ude00 \"#.as_bytes()),
            "\"ñ ñ \u{fffd}\u{fffd} \\"
        );
        let wide: Vec<u8> = "a'b".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(
            read("application/json; charset=\"utf-16le\"", "", &wide),
            "a'b"
        );
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(b"hola").unwrap();
        assert_eq!(read(json, "gzip", &gz.finish().unwrap()), "hola");
        let form = "--X\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nuno\r\n--X\r\nContent-Disposition: form-data; name=\"f\"; FileName=\"../a.txt\"\r\n\r\ncontenido\r\n--X--";
        assert_eq!(
            read("multipart/form-data; boundary=\"X\"", "", form.as_bytes()),
            "q\nuno\nf\n../a.txt\n"
        );
        // nombres que no vuelven archivo a un campo
        for name in [
            "uploadFileName",
            "filename",
            "a; filename=x",
            r#"a\"; filename=\"x"#,
        ] {
            let form = format!(
                "--X\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\nel valor\r\n--X--"
            );
            let text = read("multipart/form-data; boundary=X", "", form.as_bytes());
            assert!(text.contains("el valor"), "{name}: {text}");
        }
        assert_eq!(
            read("text/xml", "", b"1&#39;&#x20;&lt;b&gt; &apos;R&D"),
            "1' &lt;b&gt; 'R&D"
        );
        assert_eq!(read("", "", b"{}"), "{}");
    }
}
