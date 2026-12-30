//! Cambiar de versión sin cortarle a nadie: el WAF deja de recibir, nginx manda lo nuevo directo a cada app, y cuando no
//! queda nada abierto se reinicia. Quien lo pide (`garita update`) tiene que seguir pidiéndolo: si se va, el WAF vuelve
//! a recibir solo.

use std::{
    sync::{
        LazyLock, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::watch;

/// Conexiones abiertas con quien visita (o con nginx)
static OPEN: AtomicUsize = AtomicUsize::new(0);
/// WebSocket: ya no son una solicitud, y duran lo que quieran
static SOCKETS: AtomicUsize = AtomicUsize::new(0);
/// `true` = no se recibe nada nuevo
static CLOSED: LazyLock<watch::Sender<bool>> = LazyLock::new(|| watch::channel(false).0);
static UNTIL: Mutex<Option<Instant>> = Mutex::new(None);
/// Lo que dura cada pedido de no recibir
const LEASE: Duration = Duration::from_secs(10);

/// Cuenta mientras exista, aunque su tarea falle.
pub struct Count(&'static AtomicUsize);
impl Count {
    pub fn connection() -> Self {
        OPEN.fetch_add(1, Ordering::Relaxed);
        Self(&OPEN)
    }
    pub fn socket() -> Self {
        SOCKETS.fetch_add(1, Ordering::Relaxed);
        Self(&SOCKETS)
    }
}
impl Drop for Count {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Conexiones y WebSocket abiertos.
pub fn left() -> (usize, usize) {
    (
        OPEN.load(Ordering::Relaxed),
        SOCKETS.load(Ordering::Relaxed),
    )
}

pub fn watch() -> watch::Receiver<bool> {
    CLOSED.subscribe()
}

/// Deja de recibir sin soltar los puertos: los toma el que sigue (`handoff.rs`).
static KEPT: AtomicBool = AtomicBool::new(false);

pub fn pause() {
    KEPT.store(true, Ordering::Relaxed);
    close();
}

/// El que seguía no arrancó.
pub fn resume() {
    CLOSED.send_replace(false);
    KEPT.store(false, Ordering::Relaxed);
}

pub fn keeps() -> bool {
    KEPT.load(Ordering::Relaxed)
}

/// Para siempre: se está apagando.
pub fn close() {
    *lock() = None;
    CLOSED.send_replace(true);
}

fn lock() -> std::sync::MutexGuard<'static, Option<Instant>> {
    UNTIL.lock().unwrap_or_else(PoisonError::into_inner)
}

/// No recibe durante un rato, o vuelve a recibir ya.
pub fn hold(on: bool) {
    let mut until = lock();
    if on {
        let first = until.is_none();
        *until = Some(Instant::now() + LEASE);
        CLOSED.send_replace(true);
        if first {
            tokio::spawn(async {
                loop {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    let mut until = lock();
                    match *until {
                        Some(at) if at > Instant::now() => {}
                        // se fue quien lo pidió
                        Some(_) => {
                            *until = None;
                            CLOSED.send_replace(false);
                            return;
                        }
                        None => return,
                    }
                }
            });
        }
    } else if until.take().is_some() {
        CLOSED.send_replace(false);
    }
}

/// ¿nginx sabe seguir sin el WAF? Lee `nginx -T`: donde se nombre alguno de sus puertos tiene que haber un respaldo. Sin
/// él, dejar de recibir sería tumbar el sitio.
pub fn backed(nginx: &str, ports: &[u16]) -> Result<(), String> {
    let text: String = nginx
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").to_string() + "\n")
        .collect();
    let ours = |word: &str| {
        let port = word.rsplit(':').next().and_then(|p| p.split('/').next());
        let port = port.and_then(|p| p.parse::<u16>().ok());
        port.is_some_and(|p| ports.contains(&p))
    };
    let mut found = false;
    let (mut upstream, mut uses, mut backup) = (None::<String>, false, false);
    for statement in text.split_inclusive([';', '{', '}']) {
        let end = statement.chars().last().unwrap_or(' ');
        let words: Vec<&str> = statement
            .trim_end_matches([';', '{', '}'])
            .split_whitespace()
            .collect();
        match (words.as_slice(), end) {
            (["upstream", name], '{') => {
                (upstream, uses, backup) = (Some(name.to_string()), false, false);
            }
            (["server", address, rest @ ..], ';') if upstream.is_some() => {
                if ours(address) {
                    uses = true;
                } else if rest.contains(&"backup") {
                    backup = true;
                }
            }
            (["proxy_pass", to], ';') if ours(to) => {
                return Err(format!("nginx va directo a {to}, sin respaldo"));
            }
            (["proxy_next_upstream", when @ ..], ';') if !when.contains(&"error") => {
                return Err("a un proxy_next_upstream de nginx le falta error".into());
            }
            (_, '}') => {
                if let Some(name) = upstream.take().filter(|_| uses) {
                    if !backup {
                        return Err(format!("a `upstream {name}` de nginx le falta el respaldo"));
                    }
                    found = true;
                }
            }
            _ => {}
        }
    }
    if found {
        Ok(())
    } else {
        Err("no se encontró a Garita en nginx".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respaldo_en_nginx() {
        let ports = [4500, 4501];
        let ok = |text: &str| backed(text, &ports).is_ok();
        let good = "upstream a { # nota; {\n server 127.0.0.1:4500 max_fails=1 fail_timeout=2s;\n server 127.0.0.1:5000 backup;\n}\nserver { listen 80; location / { proxy_pass http://a; } }";
        assert!(ok(good));
        assert!(!ok(""));
        assert!(!ok(&good.replace(" backup", "")));
        assert!(!ok(
            &good.replace("server 127.0.0.1:5000", "# server 127.0.0.1:5000")
        ));
        assert!(!ok(&format!(
            "{good}\nupstream b {{ server 127.0.0.1:4501; }}"
        )));
        assert!(!ok(&format!(
            "{good}\nserver {{ location / {{ proxy_pass http://127.0.0.1:4500/api; }} }}"
        )));
        assert!(!ok(&format!("{good}\nproxy_next_upstream off;")));
        assert!(ok(&format!(
            "{good}\nupstream otro {{ server 10.0.0.1:80; }}"
        )));
    }
}
