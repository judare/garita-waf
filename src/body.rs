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
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

/// `None` si no es texto que valga la pena revisar.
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
        "multipart/form-data" => Format::Parts(param("boundary").filter(|b| !b.is_empty())?),
        k if k.ends_with("json") || k.ends_with("xml") || k.starts_with("text/") => Format::Text,
        _ => return None,
    };
    let charset = param("charset").unwrap_or_default().to_ascii_lowercase();
    Some(Reader {
        format,
        encoding: header(headers, "content-encoding")
            .trim()
            .to_ascii_lowercase(),
        charset,
    })
}

impl Reader {
    /// Lo que se revisa. Lo comprimido se abre hasta `MAX_BODY`: una bomba no llena la memoria.
    pub fn text(&self, body: &[u8]) -> String {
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
        let text = self.decode(&open);
        match &self.format {
            Format::Parts(boundary) => fields(&text, boundary),
            Format::Text => unescape(&text),
            Format::Form => text,
        }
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

/// De un formulario con archivos: los campos y los nombres de archivo. El contenido de un archivo no se revisa.
fn fields(text: &str, boundary: &str) -> String {
    let mut out = String::new();
    for part in text.split(&format!("--{boundary}")).skip(1) {
        let Some((head, value)) = part.split_once("\r\n\r\n") else {
            continue;
        };
        let lower = head.to_ascii_lowercase();
        if let Some(at) = lower.find("filename") {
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

/// `\u0027` es una comilla para quien lea el JSON.
fn unescape(text: &str) -> String {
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
            (None, Some('n' | 'r' | 't')) => {
                out.push(' ');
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
            "uno\n../a.txt\n"
        );
    }
}
