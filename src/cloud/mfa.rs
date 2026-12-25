//! El segundo paso para entrar: el código de 6 dígitos de una app (TOTP, RFC 6238), o uno de respaldo.

use crate::{store::now, wire::sha256};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;

const STEP: u64 = 30_000;
const BACKUP: usize = 10;
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mfa {
    secret: Vec<u8>,
    /// sha256 de los de respaldo que quedan
    pub backup: Vec<String>,
    /// El último momento usado: un código no sirve dos veces
    last: u64,
}

fn code_at(secret: &[u8], step: u64) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("cualquier largo sirve");
    mac.update(&step.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let from = usize::from(hash[19] & 15);
    let part = [
        hash[from] & 0x7f,
        hash[from + 1],
        hash[from + 2],
        hash[from + 3],
    ];
    format!("{:06}", u32::from_be_bytes(part) % 1_000_000)
}

impl Mfa {
    pub fn new() -> Self {
        let mut secret = vec![0u8; 20];
        getrandom::fill(&mut secret).expect("el sistema da números al azar");
        Self {
            secret,
            backup: vec![],
            last: 0,
        }
    }

    /// El secreto como se escribe a mano en la app.
    pub fn shown(&self) -> String {
        let (mut out, mut bits, mut n) = (String::new(), 0u32, 0);
        for byte in &self.secret {
            bits = (bits << 8) | u32::from(*byte);
            n += 8;
            while n >= 5 {
                n -= 5;
                out.push(ALPHABET[(bits >> n) as usize & 31].into());
            }
        }
        out
    }

    pub fn uri(&self, email: &str) -> String {
        let secret = self.shown();
        let who = percent_encoding::utf8_percent_encode(email, percent_encoding::NON_ALPHANUMERIC);
        format!("otpauth://totp/Garita:{who}?secret={secret}&issuer=Garita")
    }

    /// Códigos de respaldo nuevos: aquí queda solo su sha256.
    pub fn renew(&mut self) -> Vec<String> {
        let codes: Vec<_> = (0..BACKUP)
            .map(|_| {
                let c = crate::random::<5>();
                format!("{}-{}", &c[..5], &c[5..])
            })
            .collect();
        self.backup = codes.iter().map(sha256).collect();
        codes
    }

    /// ¿Sirve? Se gasta al usarlo. Vale el de antes y el de después: los relojes no van iguales.
    pub fn spend(&mut self, code: &str) -> bool {
        let code: String = code.trim().to_lowercase().replace(' ', "");
        let step = now() / STEP;
        let mut near = [step - 1, step, step + 1].into_iter();
        if let Some(step) = near.find(|s| *s > self.last && code_at(&self.secret, *s) == code) {
            self.last = step;
            return true;
        }
        let hash = sha256(&code);
        let before = self.backup.len();
        self.backup.retain(|b| *b != hash);
        self.backup.len() < before
    }

    #[cfg(test)]
    pub fn current(&self) -> String {
        code_at(&self.secret, now() / STEP)
    }
}

/// El QR como el trazo de un SVG, y cuántos cuadros mide de lado.
pub fn qr(text: &str) -> Option<(String, i32)> {
    let qr = qrcodegen::QrCode::encode_text(text, qrcodegen::QrCodeEcc::Medium).ok()?;
    let mut path = String::new();
    for y in 0..qr.size() {
        for x in (0..qr.size()).filter(|x| qr.get_module(*x, y)) {
            path += &format!("M{x} {y}h1v1h-1z");
        }
    }
    Some((path, qr.size()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn los_de_la_norma() {
        // RFC 6238, apéndice B
        let secret = b"12345678901234567890";
        for (seconds, code) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (20_000_000_000, "353130"),
        ] {
            assert_eq!(code_at(secret, seconds / 30), code);
        }
        let mut mfa = Mfa::new();
        mfa.secret = secret.to_vec();
        assert_eq!(mfa.shown(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    }

    #[test]
    fn cada_uno_sirve_una_vez() {
        let mut mfa = Mfa::new();
        let codes = mfa.renew();
        assert_eq!(codes.len(), BACKUP);
        let now = mfa.current();
        assert!(mfa.spend(&now) && !mfa.spend(&now));
        assert!(mfa.spend(&codes[3].to_uppercase()) && !mfa.spend(&codes[3]));
        assert!(!mfa.spend("") && !mfa.spend("abc"));
        assert!(qr(&mfa.uri("ana@x.co")).is_some_and(|q| q.1 > 20));
    }
}
