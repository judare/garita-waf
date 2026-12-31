//! El agente y el panel. Son dos procesos del mismo binario: el WAF atiende a cualquiera y no sale a internet; `waf
//! connect` (`deploy/waf-cloud.service`), que tiene la llave, se conecta al cloud y le pasa al WAF lo que pregunten, por
//! `<data_dir>/panel.sock`. Nadie se conecta al servidor y no hay puertos nuevos. Sin cloud, el WAF protege igual.

use crate::{
    admin::Admin,
    alerts::{self, Alert},
    audit::Author,
    config::{Cloud, Config},
    engine::Engine,
    geo::{AREAS, PLACES},
    reputation,
    store::{now, replace},
    wire::{LARGEST, LESSONS, OFFERS, Order, REPUTATION, Said, Score},
};
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::{Request, body::Bytes, body::Incoming, header::HeaderValue, service::service_fn};
use hyper_util::rt::TokioIo;
use std::{
    convert::Infallible,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::{Semaphore, broadcast, mpsc},
    task::JoinSet,
    time::{Instant, interval, sleep, timeout},
};
use tokio_tungstenite::tungstenite::{
    Error, Message, client::IntoClientRequest, protocol::WebSocketConfig,
};

/// El cloud da señales cada 10 segundos: sin ellas la conexión está muerta.
const SILENCE: Duration = Duration::from_secs(35);
/// Lo que tarda el cloud en mandar un correo, insistiendo.
const AGAIN: Duration = Duration::from_secs(120);
/// Preguntas a la vez.
const TOGETHER: usize = 16;

fn door(data: &Path) -> PathBuf {
    data.join("panel.sock")
}

/// Del lado del WAF: atiende el panel. Solo entra su mismo usuario.
pub fn panel(engine: Arc<Engine>) -> Result<impl Future<Output = ()> + Send, String> {
    let path = door(&engine.config.data_dir);
    let open = || {
        let _ = fs::remove_file(&path);
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        Ok::<_, std::io::Error>(listener)
    };
    let listener = open().map_err(|e| format!("{}: {e}", path.display()))?;
    let admin = Arc::new(Admin::new(engine));
    Ok(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                sleep(Duration::from_millis(100)).await;
                continue;
            };
            let admin = admin.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| {
                    let admin = admin.clone();
                    async move { Ok::<_, Infallible>(admin.handle(req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    })
}

/// Le pasa una pregunta al WAF.
pub async fn ask(
    data: &Path,
    action: &str,
    body: String,
    author: &Author,
) -> Result<(u16, String), Box<dyn std::error::Error + Send + Sync>> {
    let stream = UnixStream::connect(door(data)).await?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(connection);
    // el nombre de una llave lo escribe cualquiera: un salto de línea no cabe en un encabezado
    let header = |text: &str| {
        let text = text.replace(char::is_control, " ");
        // un correo puede traer tildes
        HeaderValue::from_bytes(text.as_bytes())
    };
    let req = Request::post(format!("/{action}"))
        .header("host", "waf")
        .header("x-client", &author.ip)
        .header("x-by", header(&author.by)?)
        .header("x-via", header(&author.via)?)
        .body(Full::new(Bytes::from(body)))?;
    let res = sender.send_request(req).await?;
    let status = res.status().as_u16();
    let body = res.into_body().collect().await?.to_bytes();
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

/// Por qué no sirvió la conexión, para el registro.
fn why(e: &Error) -> String {
    match e {
        Error::Http(res) => match res.status().as_u16() {
            401 => "la llave no sirve: saca otra en el panel".into(),
            409 => "otro servidor está conectado con esta llave".into(),
            other => format!("el cloud respondió {other}"),
        },
        other => other.to_string(),
    }
}

/// En qué va la conexión, para `garita status`: es otro proceso.
fn note(data: &Path, state: &str) {
    let _ = replace(&data.join("link"), state.as_bytes());
}

pub fn state(data: &Path) -> Option<String> {
    fs::read_to_string(data.join("link")).ok()
}

/// `waf connect`: abre la conexión y la mantiene.
pub async fn connect(config: &Config) -> Result<(), String> {
    let cloud = config.cloud.as_ref().ok_or("falta [cloud] en waf.toml")?;
    let dir = std::env::var_os("CREDENTIALS_DIRECTORY").map_or("/etc/waf".into(), PathBuf::from);
    let path = cloud.key.clone().unwrap_or(dir.join("cloud.key"));
    let key = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    // el otro (aws-lc) es C y no compila para el servidor desde aquí. Si alguien ya escogió, sirve igual
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let me = instance(&config.data_dir).map_err(|e| format!("instance: {e}"))?;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| e.to_string())?;
    let work = async {
        let (mut wait, mut told) = (1, String::new());
        loop {
            let start = Instant::now();
            let said = match line(cloud, key.trim(), &me, &config.data_dir).await {
                Ok(()) => "se cerró la conexión con el cloud".to_string(),
                Err(e) => why(&e),
            };
            note(&config.data_dir, &format!("sin conexión: {said}"));
            // si alcanzó a durar, se vuelve a intentar enseguida
            if start.elapsed() > SILENCE {
                (wait, told) = (1, String::new());
            }
            // la misma falla se dice una vez
            if told != said {
                eprintln!("{}", serde_json::json!({ "level": "error", "msg": said }));
                told = said;
            }
            sleep(Duration::from_secs(wait)).await;
            wait = (wait * 2).min(30);
        }
    };
    tokio::select! {
        () = work => Ok(()),
        _ = term.recv() => Ok(()),
        _ = tokio::signal::ctrl_c() => Ok(()),
    }
}

/// Por donde el WAF pregunta por una IP (`reputation.rs`): lo que diga va al cloud, y lo que el cloud conteste, a él. Dura
/// lo que dure la conexión: sin puerta, el WAF sabe que no hay a quién esperar.
struct Desk {
    path: PathBuf,
    tell: broadcast::Sender<Score>,
    _work: JoinSet<()>,
}

impl Desk {
    /// `learns` = el cloud también recibe lo del honeypot
    fn open(data: &Path, say: mpsc::Sender<Said>, learns: bool) -> std::io::Result<Self> {
        let path = reputation::door(data);
        let _ = fs::remove_file(&path);
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let (tell, _) = broadcast::channel(1024);
        let (mut work, news) = (JoinSet::new(), tell.clone());
        work.spawn(async move {
            // al soltar la mesa se cortan también las conexiones
            let mut open = JoinSet::new();
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    sleep(Duration::from_millis(100)).await;
                    continue;
                };
                while open.try_join_next().is_some() {}
                open.spawn(attend(stream, say.clone(), news.subscribe(), learns));
            }
        });
        Ok(Self {
            path,
            tell,
            _work: work,
        })
    }
}

impl Drop for Desk {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

async fn attend(
    stream: UnixStream,
    say: mpsc::Sender<Said>,
    mut news: broadcast::Receiver<Score>,
    learns: bool,
) {
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    loop {
        tokio::select! {
            line = lines.next_line() => {
                let Ok(Some(line)) = line else { return };
                let fits = match serde_json::from_str(&line) {
                    Ok(said @ (Said::Reputation { .. } | Said::Report { .. })) => Some(said),
                    // uno viejo cortaría
                    Ok(said @ Said::Lesson(_)) if learns => Some(said),
                    _ => None,
                };
                if let Some(said) = fits
                    && say.send(said).await.is_err()
                {
                    return;
                }
            }
            score = news.recv() => {
                let score = match score {
                    Ok(score) => score,
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return,
                };
                let text = serde_json::to_string(&score).unwrap_or_default() + "\n";
                if write.write_all(text.as_bytes()).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// Distingue a este servidor de otro con la misma llave.
fn instance(data: &Path) -> std::io::Result<String> {
    let path = data.join("instance");
    if let Ok(text) = fs::read_to_string(&path)
        && !text.trim().is_empty()
    {
        return Ok(text.trim().into());
    }
    let made = crate::random::<16>();
    fs::create_dir_all(data)?;
    replace(&path, made.as_bytes())?;
    Ok(made)
}

/// Una conexión, hasta que se corte.
async fn line(cloud: &Cloud, key: &str, me: &str, data: &Path) -> Result<(), Error> {
    let address = cloud.url.replacen("http", "ws", 1) + "/agent/connect";
    let mut req = address.into_client_request()?;
    let text = |t: &str| t.parse().map_err(|_| Error::AttackAttempt);
    let headers = req.headers_mut();
    headers.insert("authorization", text(&format!("Bearer {key}"))?);
    headers.insert("x-instance", text(me)?);
    headers.insert("x-version", text(env!("CARGO_PKG_VERSION"))?);
    let limits = WebSocketConfig::default()
        .max_message_size(Some(LARGEST))
        .max_frame_size(Some(LARGEST));
    let opened = tokio_tungstenite::connect_async_with_config(req, Some(limits), true);
    let late = || Error::Io(std::io::ErrorKind::TimedOut.into());
    let (socket, hello) = timeout(Duration::from_secs(20), opened)
        .await
        .map_err(|_| late())??;
    println!("{{\"level\":\"info\",\"msg\":\"conectado al cloud\"}}");
    note(data, &format!("conectado a {}", cloud.url));
    let (mut out, mut inbox) = socket.split();
    let (say, mut said) = mpsc::channel::<Said>(TOGETHER);
    let few = Arc::new(Semaphore::new(TOGETHER));
    let offers = hello.headers().get(OFFERS).and_then(|v| v.to_str().ok());
    let offers = |what| offers.is_some_and(|o| o.split(',').any(|o| o.trim() == what));
    let desk = match offers(REPUTATION) {
        true => match Desk::open(data, say.clone(), offers(LESSONS)) {
            Ok(desk) => Some(desk),
            // lo demás del panel sirve igual
            Err(e) => {
                eprintln!(
                    "{}",
                    serde_json::json!({ "level": "error", "msg": format!("reputación: {e}") })
                );
                None
            }
        },
        false => None,
    };
    // los avisos que ya salieron: se repiten solo si no contestan
    let mut told = None;
    let (mut heard, mut tick) = (Instant::now(), interval(Duration::from_secs(5)));
    loop {
        tokio::select! {
            message = inbox.next() => {
                let Some(message) = message else { return Ok(()) };
                heard = Instant::now();
                let Message::Text(text) = message? else { continue };
                match serde_json::from_str(&text) {
                    Ok(Order::Ask { id, action, body, client, by, via }) => {
                        // lo que solo se hace en el servidor no se puede pedir desde el cloud
                        let via = if via == "cli" { "panel".into() } else { via };
                        let author = Author { by, via, ip: client };
                        let (say, few, data) = (say.clone(), few.clone(), data.to_path_buf());
                        tokio::spawn(async move {
                            let _one = few.acquire().await;
                            let (status, body) = match ask(&data, &action, body, &author).await {
                                Ok(reply) => reply,
                                Err(e) => {
                                    eprintln!("{}", serde_json::json!({ "level": "error", "msg": format!("panel: {e}") }));
                                    (503, r#"{"error":"El WAF de este servidor está apagado"}"#.into())
                                }
                            };
                            let _ = say.send(Said::Reply { id, status, body }).await;
                        });
                    }
                    Ok(Order::Alerted { id, error }) => {
                        // `id` es el nombre de un archivo que salió de aquí
                        if id.bytes().all(|b| b.is_ascii_digit()) {
                            let _ = alerts::note(data, now(), error.as_deref());
                            let _ = fs::remove_file(data.join("outbox").join(format!("{id}.json")));
                        }
                    }
                    Ok(Order::Reputation(score)) => {
                        if let Some(desk) = &desk {
                            let _ = desk.tell.send(score);
                        }
                    }
                    Ok(Order::Places(all)) => {
                        keep(&data.join(PLACES), &all);
                    }
                    Ok(Order::Areas(all)) => keep(&data.join(AREAS), &*all),
                    // de un cloud más nuevo
                    Err(_) => {}
                }
            }
            Some(said) = said.recv() => {
                let text = serde_json::to_string(&said).unwrap_or_default();
                out.send(Message::text(text)).await?;
            }
            _ = tick.tick() => {
                if heard.elapsed() > SILENCE {
                    return Err(late());
                }
                if let Some((id, alert)) = waiting(data)
                    && told.as_ref().is_none_or(|(last, at): &(String, Instant)| *last != id || at.elapsed() > AGAIN)
                {
                    told = Some((id.clone(), Instant::now()));
                    let text = serde_json::to_string(&Said::Alert { id, alert }).unwrap_or_default();
                    out.send(Message::text(text)).await?;
                }
            }
        }
    }
}

/// El aviso más viejo que falta mandar. Uno ilegible se quita: taparía a los demás.
fn waiting(data: &Path) -> Option<(String, Alert)> {
    let files = fs::read_dir(data.join("outbox")).ok()?.flatten();
    let mut paths: Vec<_> = files
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    paths.sort();
    for path in paths {
        let id = path.file_stem()?.to_str()?.to_string();
        match serde_json::from_slice(&fs::read(&path).ok()?) {
            Ok(alert) => return Some((id, alert)),
            Err(_) => fs::remove_file(&path).ok()?,
        }
    }
    None
}

/// Lo que corrige el cloud: el WAF lo lee de ahí, y le queda si se cae. Lo que no cambió no se toca: lo volvería a leer.
fn keep(path: &Path, all: &impl serde::Serialize) {
    let text = serde_json::to_vec(all).unwrap_or_default();
    if fs::read(path).is_ok_and(|old| old == text) {
        return;
    }
    if let Err(e) = replace(path, &text) {
        eprintln!(
            "{}",
            serde_json::json!({ "level": "error", "msg": format!("países corregidos: {e}") })
        );
    }
}
