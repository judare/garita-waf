//! Qué se sabe de una IP en el servicio de reputación de Garita. El WAF no sale a internet: le pregunta a `waf connect`
//! por `<data_dir>/cloud.sock`, y ese, con la llave, al cloud. Solo pasa en los proyectos con la regla
//! `rules::REPUTATION` prendida. Sin conexión no se espera a nadie: la petición pasa.

use crate::{
    store::{HOUR, now},
    wire::{Lesson, Said, Score},
};
use ipnet::IpNet;
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::{mpsc, oneshot},
    time::{sleep, timeout},
};

/// Lo más que una petición espera, contado desde que se preguntó por su IP.
pub const WAIT: Duration = Duration::from_millis(300);
/// Sin respuesta, cuándo se vuelve a preguntar.
const AGAIN: u64 = 30_000;
/// Una respuesta vencida sirve mientras llega la nueva, hasta este rato.
const STALE: u64 = 6 * HOUR;
/// Tantas seguidas sin contestar a tiempo: por `AGAIN` no se espera.
const LATE: u64 = 5;
const MAX: usize = 100_000;

#[derive(Default)]
struct Entry {
    said: Option<Arc<Score>>,
    /// Hasta cuándo vale
    until: u64,
    asked: u64,
    waiting: Vec<oneshot::Sender<()>>,
}

pub struct Reputation {
    door: PathBuf,
    known: Mutex<HashMap<IpNet, Entry>>,
    /// La hora, y las IP que ya se reportaron en ella
    told: Mutex<(u64, HashSet<IpNet>)>,
    say: mpsc::Sender<Said>,
    queue: Mutex<Option<mpsc::Receiver<Said>>>,
    online: AtomicBool,
    late: AtomicU64,
    /// Hasta cuándo no se espera
    slow: AtomicU64,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn door(data: &Path) -> PathBuf {
    data.join("cloud.sock")
}

/// ¿Es de internet? De una red privada nadie sabe nada, y no tiene por qué salir de aquí.
pub fn is_public(net: &IpNet) -> bool {
    match net.addr() {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || a == 0
                || a >= 224
                || a == 100 && (64..128).contains(&b))
        }
        // 2000::/3
        IpAddr::V6(ip) => ip.segments()[0] >> 13 == 1,
    }
}

impl Reputation {
    pub fn new(data: &Path) -> Self {
        let (say, queue) = mpsc::channel(1000);
        Self {
            door: door(data),
            known: Mutex::default(),
            told: Mutex::default(),
            say,
            queue: Mutex::new(Some(queue)),
            online: AtomicBool::new(false),
            late: AtomicU64::new(0),
            slow: AtomicU64::new(0),
        }
    }

    /// ¿Hay por dónde preguntar?
    pub fn online(&self) -> bool {
        self.online.load(Ordering::Relaxed)
    }

    /// Lo que ya se sabe, sin preguntar.
    pub fn of(&self, net: &IpNet) -> Option<Arc<Score>> {
        let known = lock(&self.known);
        let entry = known.get(net)?;
        let said = entry.said.as_ref()?;
        (now() < entry.until + STALE).then(|| said.clone())
    }

    /// Pregunta por una IP si hace falta, y espera la respuesta hasta `wait`. Con una vencida no espera.
    pub async fn learn(&self, net: IpNet, wait: Duration) {
        if !self.online() || !is_public(&net) {
            return;
        }
        let at = now();
        let (left, reply) = {
            let mut known = lock(&self.known);
            if known.len() >= MAX && !known.contains_key(&net) {
                return;
            }
            let entry = known.entry(net).or_default();
            if entry.said.is_some() && at < entry.until {
                return;
            }
            if at >= entry.asked + AGAIN {
                let ip = crate::ip::show(&net);
                if self.say.try_send(Said::Reputation { ip }).is_err() {
                    return;
                }
                entry.asked = at;
            }
            let usable = entry.said.is_some() && at < entry.until + STALE;
            let left = wait.saturating_sub(Duration::from_millis(at.saturating_sub(entry.asked)));
            if usable || left.is_zero() || at < self.slow.load(Ordering::Relaxed) {
                return;
            }
            let (to, reply) = oneshot::channel();
            entry.waiting.push(to);
            (left, reply)
        };
        if timeout(left, reply).await.is_err()
            && self.late.fetch_add(1, Ordering::Relaxed) + 1 >= LATE
        {
            self.late.store(0, Ordering::Relaxed);
            self.slow.store(now() + AGAIN, Ordering::Relaxed);
        }
    }

    fn heard(&self, score: Score) {
        let Some(net) = crate::ip::parse_net(&score.ip) else {
            return;
        };
        self.late.store(0, Ordering::Relaxed);
        let mut known = lock(&self.known);
        // solo lo que se preguntó
        let Some(entry) = known.get_mut(&net) else {
            return;
        };
        // ni un segundo ni para siempre, diga lo que diga
        entry.until = now() + score.ttl.clamp(60, 24 * 3600) * 1000;
        entry.asked = 0;
        entry.said = Some(Arc::new(score));
        for to in entry.waiting.drain(..) {
            let _ = to.send(());
        }
    }

    /// Cuenta que una IP quedó bloqueada por un ataque: una vez por hora. Sin conexión, no se cuenta.
    pub fn report(&self, net: IpNet, kind: &str) {
        if !self.online() || !is_public(&net) {
            return;
        }
        {
            let hour = now() / HOUR;
            let mut told = lock(&self.told);
            if told.0 != hour {
                *told = (hour, HashSet::new());
            }
            if told.1.len() >= MAX || !told.1.insert(net) {
                return;
            }
        }
        // con esto cambia lo que se sabe de ella: se vuelve a preguntar
        if let Some(entry) = lock(&self.known).get_mut(&net) {
            entry.until = entry.until.min(now());
        }
        let (ip, kind) = (crate::ip::show(&net), kind.into());
        let _ = self.say.try_send(Said::Report { ip, kind });
    }

    /// Le cuenta a Garita algo nuevo del honeypot.
    pub fn teach(&self, lesson: Lesson) {
        if self.online() {
            let _ = self.say.try_send(Said::Lesson(lesson));
        }
    }

    pub fn sweep(&self) {
        let at = now();
        lock(&self.known).retain(|_, e| at < e.until + STALE || at < e.asked + AGAIN);
    }

    /// Mantiene abierta la puerta a `waf connect`. Existe solo mientras él está conectado a un cloud que sabe de esto.
    pub async fn run(self: Arc<Self>) {
        let Some(mut queue) = lock(&self.queue).take() else {
            return;
        };
        loop {
            if let Ok(stream) = UnixStream::connect(&self.door).await {
                // lo que quedó de antes ya nadie lo espera
                while queue.try_recv().is_ok() {}
                self.online.store(true, Ordering::Relaxed);
                self.talk(stream, &mut queue).await;
                self.online.store(false, Ordering::Relaxed);
            }
            sleep(Duration::from_secs(2)).await;
        }
    }

    async fn talk(&self, stream: UnixStream, queue: &mut mpsc::Receiver<Said>) {
        let (read, mut write) = stream.into_split();
        let mut lines = BufReader::new(read).lines();
        loop {
            tokio::select! {
                line = lines.next_line() => {
                    let Ok(Some(line)) = line else { return };
                    if let Ok(score) = serde_json::from_str(&line) {
                        self.heard(score);
                    }
                }
                Some(said) = queue.recv() => {
                    let text = serde_json::to_string(&said).unwrap_or_default() + "\n";
                    if write.write_all(text.as_bytes()).await.is_err() {
                        return;
                    }
                }
            }
        }
    }

    /// Como si el servicio lo hubiera dicho.
    #[cfg(test)]
    pub fn pretend(&self, score: Score) {
        let net = crate::ip::parse_net(&score.ip).unwrap();
        lock(&self.known).entry(net).or_default();
        self.heard(score);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    #[test]
    fn lo_de_adentro_no_sale() {
        let public = |ip: &str| is_public(&crate::ip::parse_net(ip).unwrap());
        for ip in ["8.8.8.8", "172.32.0.1", "100.128.0.1", "2800:484::1"] {
            assert!(public(ip), "{ip}");
        }
        for ip in [
            "10.0.0.1",
            "127.0.0.1",
            "192.168.1.1",
            "172.16.0.1",
            "100.64.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
        ] {
            assert!(!public(ip), "{ip}");
        }
    }

    #[tokio::test]
    async fn pregunta_una_vez_y_nunca_espera_de_mas() {
        let dir = std::env::temp_dir().join(format!("rep-{}", crate::random::<4>()));
        std::fs::create_dir_all(&dir).unwrap();
        let net = |ip: &str| crate::ip::parse_net(ip).unwrap();
        let r = Arc::new(Reputation::new(&dir));
        // sin conexión no se demora
        let start = std::time::Instant::now();
        r.learn(net("8.8.8.8"), WAIT).await;
        assert!(start.elapsed() < Duration::from_millis(100));

        let listener = UnixListener::bind(door(&dir)).unwrap();
        tokio::spawn(r.clone().run());
        let (stream, _) = listener.accept().await.unwrap();
        while !r.online() {
            sleep(Duration::from_millis(5)).await;
        }
        let (read, mut write) = stream.into_split();
        let mut lines = BufReader::new(read).lines();
        let (a, b) = (r.clone(), r.clone());
        let two = tokio::spawn(async move {
            tokio::join!(
                a.learn(net("1.2.3.4"), Duration::from_secs(5)),
                b.learn(net("1.2.3.4"), Duration::from_secs(5))
            )
        });
        let line = lines.next_line().await.unwrap().unwrap();
        assert!(line.contains("1.2.3.4"), "{line}");
        let score = Score {
            ip: "1.2.3.4".into(),
            score: 90,
            ttl: 600,
            ..Default::default()
        };
        let text = serde_json::to_string(&score).unwrap() + "\n";
        write.write_all(text.as_bytes()).await.unwrap();
        two.await.unwrap();
        assert_eq!(r.of(&net("1.2.3.4")).unwrap().score, 90);

        // nadie contesta: espera lo justo, y la segunda vez nada
        r.learn(net("5.6.7.8"), Duration::from_millis(50)).await;
        let line = lines.next_line().await.unwrap().unwrap();
        assert!(
            line.contains("5.6.7.8"),
            "la primera se preguntó una vez: {line}"
        );
        sleep(Duration::from_millis(10)).await;
        let start = std::time::Instant::now();
        r.learn(net("5.6.7.8"), Duration::from_millis(50)).await;
        assert!(start.elapsed() < Duration::from_millis(40));
        assert!(r.of(&net("5.6.7.8")).is_none());

        // se cuenta una vez por hora
        r.report(net("5.6.7.8"), "sqli");
        r.report(net("5.6.7.8"), "xss");
        r.report(net("10.0.0.1"), "sqli");
        r.report(net("5.6.7.9"), "sqli");
        assert!(
            lines
                .next_line()
                .await
                .unwrap()
                .unwrap()
                .contains("5.6.7.8")
        );
        assert!(
            lines
                .next_line()
                .await
                .unwrap()
                .unwrap()
                .contains("5.6.7.9")
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
