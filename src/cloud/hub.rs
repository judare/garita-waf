//! Los agentes conectados. Cada uno abre su conexión; por ella se le pregunta lo que el panel quiere ver, y su
//! respuesta pasa a quien preguntó. Aquí no queda nada de lo que protegen.

use crate::{
    alerts::Alert,
    audit::Author,
    wire::{LARGEST, Order, Said},
};
use futures_util::{SinkExt, StreamExt};
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{Notify, mpsc, oneshot},
    time::{Instant, interval, timeout},
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Message,
        protocol::{Role, WebSocketConfig},
    },
};

const BEAT: Duration = Duration::from_secs(10);
const SILENCE: Duration = Duration::from_secs(30);
/// Lo que se espera una respuesta: probar una regla es lo que más tarda.
const ANSWER: Duration = Duration::from_secs(30);
const WAITING: usize = 64;
/// Preguntas y reportes de IP que se atienden de una conexión en un minuto: las demás quedan sin respuesta.
const IPS: u32 = 3000;

type Reply = (u16, String);

pub struct Line {
    pub version: String,
    /// Desde dónde se conecta: ahí está el servidor
    pub ip: IpAddr,
    instance: String,
    orders: mpsc::Sender<Order>,
    waiting: Mutex<HashMap<u64, oneshot::Sender<Reply>>>,
    close: Notify,
}

#[derive(Default)]
pub struct Hub {
    lines: Mutex<HashMap<String, Arc<Line>>>,
    next: AtomicU64,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub enum Failed {
    Offline,
    Busy,
    Late,
}

impl Line {
    pub async fn tell(&self, order: Order) {
        let _ = self.orders.send(order).await;
    }

    pub fn close(&self) {
        self.close.notify_one();
    }
}

impl Hub {
    pub fn line(&self, agent: &str) -> Option<Arc<Line>> {
        lock(&self.lines).get(agent).cloned()
    }

    /// ¿Hay otro servidor con esta llave? El mismo que vuelve ocupa su lugar.
    pub fn taken(&self, agent: &str, instance: &str) -> bool {
        self.line(agent).is_some_and(|l| l.instance != instance)
    }

    pub fn close(&self, agent: &str) {
        if let Some(line) = lock(&self.lines).remove(agent) {
            line.close();
        }
    }

    /// Le dice algo a todos los conectados.
    pub async fn tell_all(&self, order: &Order) {
        let lines: Vec<_> = lock(&self.lines).values().cloned().collect();
        // uno trancado no demora a los demás
        futures_util::future::join_all(lines.iter().map(|l| l.tell(order.clone()))).await;
    }

    pub async fn ask(
        &self,
        agent: &str,
        action: &str,
        body: String,
        author: Author,
        limit: Duration,
    ) -> Result<Reply, Failed> {
        let line = self.line(agent).ok_or(Failed::Offline)?;
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (to, reply) = oneshot::channel();
        {
            let mut waiting = lock(&line.waiting);
            if waiting.len() >= WAITING {
                return Err(Failed::Busy);
            }
            waiting.insert(id, to);
        }
        let _clean = Clean(&line, id);
        let action = action.into();
        let order = Order::Ask {
            id,
            action,
            body,
            client: author.ip,
            by: author.by,
            via: author.via,
        };
        let said = timeout(limit.min(ANSWER), async {
            line.orders.send(order).await.ok()?;
            reply.await.ok()
        });
        match said.await {
            Ok(Some(reply)) => Ok(reply),
            Ok(None) => Err(Failed::Offline),
            Err(_) => Err(Failed::Late),
        }
    }

    /// Atiende la conexión de un agente hasta que se corte. `alert` manda un aviso y dice si pudo; `about_ip` contesta lo
    /// de la reputación, y recibe lo del honeypot. `first` es lo que se le dice al conectar.
    pub async fn serve(
        &self,
        agent: &str,
        (instance, version, ip): (String, String, IpAddr),
        io: Upgraded,
        alert: impl Fn(Arc<Line>, String, Alert),
        about_ip: impl Fn(Said) -> Option<Order>,
        first: impl Fn() -> [Order; 2],
    ) {
        let limits = WebSocketConfig::default()
            .max_message_size(Some(LARGEST))
            .max_frame_size(Some(LARGEST));
        let io = TokioIo::new(io);
        let socket = WebSocketStream::from_raw_socket(io, Role::Server, Some(limits)).await;
        let (mut out, mut inbox) = socket.split();
        let (orders, mut order) = mpsc::channel(WAITING);
        let line = Arc::new(Line {
            version,
            ip,
            instance,
            orders,
            waiting: Mutex::default(),
            close: Notify::new(),
        });
        let before = lock(&self.lines).insert(agent.into(), line.clone());
        if let Some(before) = before {
            before.close();
        }
        // ya está en la lista: lo que cambie desde aquí le llega por su fila
        for order in first() {
            line.tell(order).await;
        }
        let (mut heard, mut beat) = (Instant::now(), interval(BEAT));
        let (mut minute, mut asked) = (Instant::now(), 0);
        loop {
            tokio::select! {
                message = inbox.next() => {
                    let Some(Ok(message)) = message else { break };
                    heard = Instant::now();
                    let Message::Text(text) = message else { continue };
                    match serde_json::from_str(&text) {
                        Ok(Said::Reply { id, status, body }) => {
                            if let Some(to) = lock(&line.waiting).remove(&id) {
                                let _ = to.send((status, body));
                            }
                        }
                        Ok(Said::Alert { id, alert: found }) => alert(line.clone(), id, found),
                        Ok(said @ (Said::Reputation { .. } | Said::Report { .. } | Said::Lesson(_))) => {
                            if minute.elapsed() > Duration::from_secs(60) {
                                (minute, asked) = (Instant::now(), 0);
                            }
                            asked += 1;
                            if asked <= IPS && let Some(order) = about_ip(said) {
                                let text = serde_json::to_string(&order).unwrap_or_default();
                                if !matches!(timeout(SILENCE, out.send(Message::text(text))).await, Ok(Ok(()))) {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                Some(order) = order.recv() => {
                    let text = serde_json::to_string(&order).unwrap_or_default();
                    if !matches!(timeout(SILENCE, out.send(Message::text(text))).await, Ok(Ok(()))) {
                        break;
                    }
                }
                _ = beat.tick() => {
                    let sent = timeout(SILENCE, out.send(Message::Ping(Default::default()))).await;
                    if heard.elapsed() > SILENCE || !matches!(sent, Ok(Ok(()))) {
                        break;
                    }
                }
                () = line.close.notified() => break,
            }
        }
        let _ = timeout(Duration::from_secs(1), out.close()).await;
        // quien esperaba respuesta se entera ya
        lock(&line.waiting).clear();
        let mut lines = lock(&self.lines);
        if lines.get(agent).is_some_and(|l| Arc::ptr_eq(l, &line)) {
            lines.remove(agent);
        }
    }
}

/// Quien pregunta pudo cerrar la página antes de la respuesta.
struct Clean<'a>(&'a Line, u64);
impl Drop for Clean<'_> {
    fn drop(&mut self) {
        lock(&self.0.waiting).remove(&self.1);
    }
}
