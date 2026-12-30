//! Las herramientas del código de un proyecto, en Rust: los cuerpos, lo de cifrar, los secretos y la memoria.
//! `tools.js` les pone nombre. Los cuerpos se quedan aquí y JavaScript solo tiene su número.

use crate::{identity::Session, ip, memory::Memory, secrets::Secrets};
use bytes::Bytes;
use ipnet::IpNet;
use rquickjs::{Ctx, Exception, Function, Object, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    cell::{Cell, RefCell},
    sync::Arc,
    time::Duration,
};

/// De quién es la petición que está corriendo: con eso se sabe qué memoria le toca.
#[derive(Clone, Default)]
pub struct Scene {
    pub app: String,
    pub ip: String,
    pub user: Option<String>,
    pub client: Option<String>,
    pub memory: Arc<Memory>,
    pub secrets: Arc<Secrets>,
}

impl Scene {
    pub fn new(
        app: &str,
        client: &IpNet,
        session: &Session,
        memory: &Arc<Memory>,
        secrets: &Arc<Secrets>,
    ) -> Self {
        let who = session.account().map(|a| &a.who);
        Self {
            app: app.into(),
            ip: ip::show(client),
            user: who.and_then(|w| w.user_id.clone()),
            client: who.and_then(|w| w.customer_id.clone()),
            memory: memory.clone(),
            secrets: secrets.clone(),
        }
    }

    fn owner(&self, kind: &str) -> Option<String> {
        match kind {
            "ip" => Some(format!("ip {}", self.ip)),
            "user" => Some(format!("user {}", self.user.as_ref()?)),
            _ => Some(format!("client {}", self.client.as_ref()?)),
        }
    }
}

thread_local! {
    static SCENE: RefCell<Scene> = RefCell::default();
    static BLOBS: RefCell<Vec<Bytes>> = const { RefCell::new(vec![]) };
    /// Hasta qué tiempo de CPU de este hilo puede correr JavaScript
    static LIMIT: Cell<Option<Duration>> = const { Cell::new(None) };
    /// Lo mismo, contando lo que hace Rust
    static END: Cell<Duration> = const { Cell::new(Duration::ZERO) };
}

/// Entre JavaScript y Rust, lo que más puede gastar una petición.
const ALL: Duration = Duration::from_secs(2);

/// Lo que ha gastado este hilo. No el reloj: con el servidor ocupado, uno que espera turno no se está demorando.
fn cpu() -> Duration {
    let mut spent = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `spent` es válido y es de este hilo
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut spent) };
    Duration::new(spent.tv_sec as u64, spent.tv_nsec as u32)
}

pub fn allow(time: Option<Duration>) {
    let at = cpu();
    END.set(at + ALL);
    LIMIT.set(time.map(|t| at + t));
}

pub fn late() -> bool {
    LIMIT
        .get()
        .is_some_and(|limit| cpu() > limit.min(END.get()))
}

/// Lo que hace Rust no gasta el tiempo de JavaScript: abrir 10 MB no es una demora del código.
fn free<T>(work: impl FnOnce() -> T) -> T {
    let start = cpu();
    let out = work();
    if let Some(limit) = LIMIT.get() {
        LIMIT.set(Some(limit + (cpu() - start)));
    }
    out
}

/// Pone de quién es lo que va a correr y suelta los cuerpos de lo anterior.
pub fn enter(scene: Scene) {
    SCENE.set(scene);
    BLOBS.with_borrow_mut(Vec::clear);
}

pub fn leave() {
    enter(Scene::default());
}

pub fn keep(blob: Bytes) -> i32 {
    BLOBS.with_borrow_mut(|b| {
        b.push(blob);
        b.len() as i32 - 1
    })
}

pub fn take(i: i32) -> Option<Bytes> {
    let i = usize::try_from(i).ok()?;
    BLOBS.with_borrow(|b| b.get(i).cloned())
}

fn blob(ctx: &Ctx, i: i32) -> Result<Bytes> {
    take(i).ok_or_else(|| {
        // de una petición anterior: se quedó en una variable de afuera
        Exception::throw_message(ctx, "Ese contenido es de otra solicitud")
    })
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let at = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let n = at(0) << 16 | at(1) << 8 | at(2);
        for i in 0..=chunk.len() {
            out.push(ALPHABET[(n >> (18 - 6 * i)) as usize & 63]);
        }
    }
    out
}

/// También entiende el de siempre (`+` y `/`). Lo que no sea de ninguno se salta, como en Node.
fn decode(data: &[u8]) -> Vec<u8> {
    const fn table() -> [u8; 256] {
        let mut table = [255; 256];
        let mut i = 0;
        while i < 64 {
            table[ALPHABET[i] as usize] = i as u8;
            i += 1;
        }
        table[b'+' as usize] = 62;
        table[b'/' as usize] = 63;
        table
    }
    static TABLE: [u8; 256] = table();
    let mut out = Vec::with_capacity(data.len() / 4 * 3 + 3);
    let (mut n, mut bits) = (0u32, 0);
    for b in data {
        let v = TABLE[*b as usize];
        if v == 255 {
            continue;
        }
        n = n << 6 | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((n >> bits) as u8);
        }
    }
    out
}

/// `xoshiro128**` (Blackman y Vigna), con la semilla en little-endian.
fn xoshiro(data: &mut [u8], seed: &[u8; 16]) {
    let word = |i: usize| u32::from_le_bytes([seed[i], seed[i + 1], seed[i + 2], seed[i + 3]]);
    let mut s = [word(0), word(4), word(8), word(12)];
    if s == [0; 4] {
        s[0] = 1;
    }
    for chunk in data.chunks_mut(4) {
        let next = s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = s[1] << 9;
        s[2] ^= s[0];
        s[3] ^= s[1];
        s[1] ^= s[2];
        s[0] ^= s[3];
        s[2] ^= t;
        s[3] = s[3].rotate_left(11);
        for (byte, key) in chunk.iter_mut().zip(next.to_le_bytes()) {
            *byte ^= key;
        }
    }
}

/// Lo que recibe `tools.js`.
pub fn natives<'js>(ctx: &Ctx<'js>) -> Result<Object<'js>> {
    let n = Object::new(ctx.clone())?;
    macro_rules! give {
        ($name:literal, $f:expr) => {
            n.set($name, Function::new(ctx.clone(), $f)?)?
        };
    }
    give!("length", |ctx: Ctx<'js>, i: i32| Ok::<_, rquickjs::Error>(
        blob(&ctx, i)?.len() as f64
    ));
    give!("text", |ctx: Ctx<'js>, i: i32| {
        let b = blob(&ctx, i)?;
        Ok::<_, rquickjs::Error>(free(|| String::from_utf8_lossy(&b).into_owned()))
    });
    give!("fromText", |text: String| keep(text.into()));
    give!("isJson", |ctx: Ctx<'js>, i: i32| {
        let b = blob(&ctx, i)?;
        Ok::<_, rquickjs::Error>(free(|| {
            serde_json::from_slice::<serde::de::IgnoredAny>(&b).is_ok()
        }))
    });
    give!("startsWith", |ctx: Ctx<'js>, i: i32, text: String| {
        Ok::<_, rquickjs::Error>(blob(&ctx, i)?.starts_with(text.as_bytes()))
    });
    give!("split", |ctx: Ctx<'js>, i: i32, mark: String| {
        let b = blob(&ctx, i)?;
        if mark.is_empty() {
            return Err(Exception::throw_message(
                &ctx,
                "split: falta con qué partir",
            ));
        }
        free(|| {
            let mut out = vec![];
            let mut from = 0;
            for at in memchr::memmem::find_iter(&b, mark.as_bytes()) {
                // un cuerpo con millones de separadores no puede llenar la memoria
                if out.len() >= 10_000 {
                    return Err(Exception::throw_message(
                        &ctx,
                        "split: son demasiadas partes",
                    ));
                }
                out.push(keep(b.slice(from..at)));
                from = at + mark.len();
            }
            out.push(keep(b.slice(from..)));
            Ok(out)
        })
    });
    give!("slice", |ctx: Ctx<'js>, i: i32, from: f64, to: f64| {
        let b = blob(&ctx, i)?;
        let place = |n: f64| {
            let n = if n < 0.0 { b.len() as f64 + n } else { n };
            (n.max(0.0) as usize).min(b.len())
        };
        let (from, to) = (place(from), place(to));
        Ok::<_, rquickjs::Error>(keep(b.slice(from..to.max(from))))
    });
    give!("join", |ctx: Ctx<'js>, parts: Vec<i32>| {
        let parts: Vec<_> = parts
            .into_iter()
            .map(|i| blob(&ctx, i))
            .collect::<Result<_>>()?;
        Ok::<_, rquickjs::Error>(free(|| match &parts[..] {
            [one] => keep(one.clone()),
            _ => keep(parts.concat().into()),
        }))
    });
    give!("encode", |ctx: Ctx<'js>, i: i32| {
        let b = blob(&ctx, i)?;
        Ok::<_, rquickjs::Error>(free(|| keep(encode(&b).into())))
    });
    give!("decode", |ctx: Ctx<'js>, i: i32| {
        let b = blob(&ctx, i)?;
        Ok::<_, rquickjs::Error>(free(|| keep(decode(&b).into())))
    });
    give!("hex", |ctx: Ctx<'js>, i: i32| {
        let b = blob(&ctx, i)?;
        Ok::<_, rquickjs::Error>(free(|| {
            b.iter().map(|b| format!("{b:02x}")).collect::<String>()
        }))
    });
    give!("sha256", |ctx: Ctx<'js>, i: i32| {
        let b = blob(&ctx, i)?;
        Ok::<_, rquickjs::Error>(free(|| keep(Bytes::copy_from_slice(&Sha256::digest(&b)))))
    });
    give!("random", |ctx: Ctx<'js>, length: f64| {
        if !(0.0..=65536.0).contains(&length) {
            return Err(Exception::throw_message(&ctx, "random: de 0 a 65536"));
        }
        let mut out = vec![0; length as usize];
        getrandom::fill(&mut out)
            .map_err(|_| Exception::throw_message(&ctx, "random: el sistema no respondió"))?;
        Ok(keep(out.into()))
    });
    give!("xor", |ctx: Ctx<'js>, i: i32, kind: String, seed: i32| {
        let (b, seed) = (blob(&ctx, i)?, blob(&ctx, seed)?);
        if kind != "xoshiro128**" {
            return Err(Exception::throw_message(
                &ctx,
                "xor: solo está xoshiro128**",
            ));
        }
        let Ok(seed) = <[u8; 16]>::try_from(&seed[..]) else {
            return Err(Exception::throw_message(
                &ctx,
                "xor: la semilla es de 16 bytes",
            ));
        };
        Ok(free(|| {
            let mut out = b.to_vec();
            xoshiro(&mut out, &seed);
            keep(out.into())
        }))
    });
    give!("secret", |name: String| SCENE
        .with_borrow(|s| s.secrets.get(&s.app, &name)));
    give!("owner", |kind: String| SCENE
        .with_borrow(|s| s.owner(&kind)));
    give!("memoryGet", |owner: String, name: String| {
        SCENE.with_borrow(|s| s.memory.get(&s.app, &owner, &name).map(|v| v.to_string()))
    });
    give!("memorySet", |ctx: Ctx<'js>,
                        owner: String,
                        name: String,
                        json: String,
                        seconds: f64| {
        let value: Value = serde_json::from_str(&json).unwrap_or_default();
        SCENE
            .with_borrow(|s| s.memory.set(&s.app, &owner, &name, value, seconds))
            .map_err(|e| Exception::throw_message(&ctx, &e))
    });
    give!("memoryAdd", |ctx: Ctx<'js>,
                        owner: String,
                        name: String,
                        by: f64,
                        seconds: f64| {
        if !by.is_finite() {
            return Err(Exception::throw_message(
                &ctx,
                "memory: eso no es un número",
            ));
        }
        SCENE
            .with_borrow(|s| s.memory.add(&s.app, &owner, &name, by, seconds))
            .map(|(total, left)| vec![total, left])
            .map_err(|e| Exception::throw_message(&ctx, &e))
    });
    give!("memoryDelete", |owner: String, name: String| {
        SCENE.with_borrow(|s| s.memory.remove(&s.app, &owner, Some(&name)));
    });
    Ok(n)
}

/// `tools.js`, listo para usar en este contexto.
pub fn install<'js>(ctx: &Ctx<'js>) -> Result<Object<'js>> {
    let make: Function = ctx.eval(include_str!("tools.js"))?;
    make.call((natives(ctx)?,))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn va_y_vuelve() {
        for text in ["", "a", "ab", "abc", "año ñandú 12345"] {
            assert_eq!(decode(&encode(text.as_bytes())), text.as_bytes());
        }
        assert_eq!(encode(&[251, 255]), b"-_8");
        assert_eq!(decode(b"+/8="), [251, 255]);
        // los primeros números del generador con la semilla 1, 2, 3, 4: 11520, 0, 5927040
        let mut out = [0; 12];
        let seed = [1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0];
        xoshiro(&mut out, &seed);
        let words: Vec<_> = out
            .chunks(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
            .collect();
        assert_eq!(words, [11520, 0, 5927040]);
    }
}
