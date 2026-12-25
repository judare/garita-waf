//! El proxy: revisa, y lo que pasa sigue intacto hacia el `upstream` (streaming y WebSocket incluidos).

use crate::{
    body::{self, Format},
    config::App,
    engine::{Engine, Request as Check, Verdict},
    identity::{self, Session},
    rules::MAX_BODY,
    stats::Seen,
};
use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
use hyper::{
    HeaderMap, Request, Response, StatusCode, Uri,
    body::{Body, Frame, Incoming},
    header::{self, HeaderName, HeaderValue},
    upgrade,
};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
};
use std::{
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

pub type Out = Response<BoxBody<Bytes, hyper::Error>>;
type ReqBody = BoxBody<Bytes, hyper::Error>;

pub struct Proxy {
    pub engine: Arc<Engine>,
    client: Client<HttpConnector, ReqBody>,
}

/// Cabeceras de un solo salto (RFC 9110 §7.6.1).
const HOP: [&str; 7] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

pub fn full(status: StatusCode, content_type: &'static str, body: impl Into<Bytes>) -> Out {
    let mut res = Response::new(Full::new(body.into()).map_err(|e| match e {}).boxed());
    *res.status_mut() = status;
    res.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    res
}

fn text<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

impl Proxy {
    pub fn new(engine: Arc<Engine>) -> Self {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.set_connect_timeout(Some(Duration::from_secs(5)));
        // Node cierra una conexión quieta a los 5 s: se suelta antes para no escribir en una que se está cerrando
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(3))
            .build(connector);
        Self { engine, client }
    }

    /// El proyecto y la IP; `None` = el `Host` no es de nadie.
    fn who(&self, headers: &HeaderMap, uri: &str, peer: IpAddr) -> Option<(&App, IpAddr)> {
        let app = self.engine.config.app_of(text(headers, "host"), uri)?;
        let ip = text(headers, &self.engine.config.client_ip_header)
            .trim()
            .parse()
            .unwrap_or(peer);
        Some((app, ip))
    }

    /// `auth_request` de nginx: 204 pasa, 403 no, 401 está apagada (no acepta un 503: lo pone `error_page`).
    pub fn consult(&self, req: &Request<Incoming>, peer: IpAddr) -> Out {
        let headers = req.headers();
        if req.uri().path() == "/_waf_health" {
            return full(StatusCode::OK, "text/plain", "ok");
        }
        // `error_page` de nginx: quien visita nunca ve sus páginas
        if let Some(code) = req.uri().path().strip_prefix("/_waf_error/") {
            let status = code
                .parse()
                .ok()
                .and_then(|c| StatusCode::from_u16(c).ok())
                .unwrap_or(StatusCode::NOT_FOUND);
            let mut res = answer(status, wants_html(headers));
            // el código lo pone nginx: aquí `200` para que no lo trate como otro error
            *res.status_mut() = StatusCode::OK;
            return res;
        }
        let verdict = match self.who(headers, text(headers, "x-original-uri"), peer) {
            Some((app, ip)) => self.engine.consult(
                &Check {
                    app,
                    ip,
                    method: text(headers, "x-original-method"),
                    uri: text(headers, "x-original-uri"),
                    agent: text(headers, "user-agent"),
                    headers: Some(headers),
                    session: Session::None,
                },
                text(headers, "x-request-id"),
            ),
            None => Verdict::Pass,
        };
        let status = match verdict {
            Verdict::Pass => StatusCode::NO_CONTENT,
            Verdict::Off => StatusCode::UNAUTHORIZED,
            _ => StatusCode::FORBIDDEN,
        };
        full(status, "text/plain", "")
    }

    pub async fn handle(&self, mut req: Request<Incoming>, peer: IpAddr) -> Out {
        let Some((app, ip)) = self.who(req.headers(), req.uri().path(), peer) else {
            return full(
                StatusCode::NOT_FOUND,
                "text/plain; charset=utf-8",
                "Dominio sin configurar en el WAF\n",
            );
        };
        let Some(upstream) = &app.upstream else {
            return full(
                StatusCode::NOT_FOUND,
                "text/plain; charset=utf-8",
                "Proyecto sin upstream\n",
            );
        };
        let uri = req
            .uri()
            .path_and_query()
            .map_or("/", |p| p.as_str())
            .to_string();
        let agent = text(req.headers(), "user-agent").to_string();
        let method = req.method().to_string();
        // la petición se va hacia la app; estos se quedan para las reglas propias
        let headers = req.headers().clone();
        let html = wants_html(&headers);
        let mut check = Check {
            app,
            ip,
            method: &method,
            uri: &uri,
            agent: &agent,
            headers: Some(&headers),
            session: Session::None,
        };
        let started = Instant::now();
        // la de identidad solo la usa el WAF: desde afuera no existe
        let private = app
            .identity
            .as_ref()
            .is_some_and(|ask| identity::is_private(ask, &uri));
        if !private {
            check.session = self.engine.session(&check).await;
        }
        let (verdict, mut seen) = self.engine.check(&check);
        // anota y responde: toda petición de un proyecto termina aquí
        let end = |seen: Seen, res: Out| {
            let ms = started.elapsed().as_millis() as u64;
            self.engine
                .done(&check, seen, Some(res.status().as_u16()), Some(ms));
            res
        };
        if verdict != Verdict::Pass {
            return end(seen, refuse(verdict, html));
        }
        if private {
            return end(seen, answer(StatusCode::NOT_FOUND, html));
        }

        let upgrading = req.headers().contains_key(header::UPGRADE)
            && text(req.headers(), "connection")
                .to_ascii_lowercase()
                .contains("upgrade");
        let downstream = upgrading.then(|| upgrade::on(&mut req));
        let upgrade_to = upgrading
            .then(|| req.headers().get(header::UPGRADE).cloned())
            .flatten();

        let (mut parts, body) = req.into_parts();
        let mut read = None;
        let body = match body::reader(&parts.headers) {
            Some(reader) if !body.is_end_stream() => match peek(body).await {
                Ok((start, body)) => {
                    if let Some((verdict, found)) = self.engine.check_body(
                        &check,
                        &reader.text(&start),
                        matches!(reader.format, Format::Form),
                    ) {
                        if verdict != Verdict::Pass {
                            return end(found, refuse(verdict, html));
                        }
                        seen = found;
                    }
                    read = Some(start);
                    body
                }
                Err(_) => {
                    return end(
                        seen,
                        full(StatusCode::BAD_REQUEST, "text/plain", "Bad request\n"),
                    );
                }
            },
            _ => body.boxed(),
        };
        if let Some((verdict, found)) = self.engine.check_custom(
            &check,
            read.as_deref().map(|b| &b[..b.len().min(CUSTOM_BODY)]),
        ) {
            if verdict != Verdict::Pass {
                return end(found, refuse(verdict, html));
            }
            seen = found;
        }

        // el último paso antes de la app: lo rechazado no ocupa el turno
        let turn = match self.engine.turn(&check) {
            Ok(turn) => turn,
            Err((Verdict::Pass, found)) => {
                seen = found;
                None
            }
            Err((verdict, found)) => return end(found, refuse(verdict, html)),
        };
        let answered = || {
            if let Some(turn) = turn {
                turn.release();
            }
        };

        let Ok(target) = format!("http://{upstream}{uri}").parse::<Uri>() else {
            answered();
            return end(
                seen,
                full(StatusCode::BAD_REQUEST, "text/plain", "Bad request\n"),
            );
        };
        parts.uri = target;
        parts.version = hyper::Version::HTTP_11;
        strip_hop(&mut parts.headers);
        if let Some(protocol) = &upgrade_to {
            parts
                .headers
                .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            parts.headers.insert(header::UPGRADE, protocol.clone());
        }

        let mut res = match self.client.request(Request::from_parts(parts, body)).await {
            Ok(res) => {
                answered();
                res
            }
            Err(err) => {
                eprintln!(
                    "{{\"level\":\"error\",\"app\":\"{}\",\"msg\":\"upstream: {err}\"}}",
                    app.id
                );
                return end(seen, answer(StatusCode::BAD_GATEWAY, html));
            }
        };
        if res.status() == StatusCode::SWITCHING_PROTOCOLS {
            if let Some(downstream) = downstream {
                let up = upgrade::on(&mut res);
                tokio::spawn(async move {
                    if let (Ok(down), Ok(up)) = (downstream.await, up.await) {
                        let _ = tokio::io::copy_bidirectional(
                            &mut TokioIo::new(down),
                            &mut TokioIo::new(up),
                        )
                        .await;
                    }
                });
            }
        } else {
            strip_hop(res.headers_mut());
        }
        self.engine.wandered(&check, res.status().as_u16());
        end(seen, res.map(|b| b.boxed()))
    }
}

/// Lo que ve una regla propia: con 1 MB no le alcanzaría el tiempo.
const CUSTOM_BODY: usize = 64 * 1024;

/// Lee el comienzo del cuerpo (hasta `MAX_BODY`) y devuelve uno que vuelve a empezar desde ahí, sin perder nada.
async fn peek(mut body: Incoming) -> Result<(Bytes, ReqBody), hyper::Error> {
    // con el tamaño conocido se respeta: sin él el upstream recibiría `chunked`
    let exact = body.size_hint().exact();
    let mut start = BytesMut::new();
    let mut trailers = None;
    while start.len() < MAX_BODY {
        match body.frame().await.transpose()? {
            Some(frame) => match frame.into_data() {
                Ok(data) => start.extend_from_slice(&data),
                Err(frame) => {
                    trailers = Some(frame);
                    break;
                }
            },
            None => break,
        }
    }
    let start = start.freeze();
    if body.is_end_stream() && trailers.is_none() {
        return Ok((
            start.clone(),
            Full::new(start).map_err(|e| match e {}).boxed(),
        ));
    }
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, hyper::Error>>(4);
    let first = start.clone();
    tokio::spawn(async move {
        if tx.send(Ok(Frame::data(first))).await.is_err() {
            return;
        }
        if let Some(frame) = trailers {
            let _ = tx.send(Ok(frame)).await;
            return;
        }
        while let Some(frame) = body.frame().await {
            if tx.send(frame).await.is_err() {
                return;
            }
        }
    });
    let rest = StreamBody::new(Receiver(rx));
    Ok((
        start,
        Sized {
            inner: rest,
            left: exact,
        }
        .boxed(),
    ))
}

struct Receiver(tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, hyper::Error>>);

impl futures_core::Stream for Receiver {
    type Item = Result<Frame<Bytes>, hyper::Error>;
    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

/// Un cuerpo en trozos que sigue anunciando su tamaño.
struct Sized<B> {
    inner: B,
    left: Option<u64>,
}

impl<B: Body<Data = Bytes> + Unpin> Body for Sized<B> {
    type Data = Bytes;
    type Error = B::Error;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        let polled = std::pin::Pin::new(&mut self.inner).poll_frame(cx);
        if let std::task::Poll::Ready(Some(Ok(frame))) = &polled
            && let (Some(left), Some(data)) = (self.left, frame.data_ref())
        {
            self.left = Some(left.saturating_sub(data.len() as u64));
        }
        polled
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.left.map_or_else(
            hyper::body::SizeHint::default,
            hyper::body::SizeHint::with_exact,
        )
    }
}

fn strip_hop(headers: &mut HeaderMap) {
    // lo que `Connection` nombra también es de un salto
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|n| n.trim().parse().ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in HOP {
        headers.remove(name);
    }
}

/// ¿Es alguien navegando? Lo demás (la app, un programa) espera JSON.
fn wants_html(headers: &HeaderMap) -> bool {
    text(headers, "accept").contains("text/html")
}

/// Lo que ve quien visita cuando no hay página que mostrar, sin decir qué hay detrás.
fn answer(status: StatusCode, html: bool) -> Out {
    let (code, title, message) = match status.as_u16() {
        503 => (
            "unavailable",
            "No disponible por ahora",
            "Inténtalo de nuevo más tarde.",
        ),
        400 => (
            "badRequest",
            "No entendimos la solicitud",
            "Revisa la dirección e inténtalo de nuevo.",
        ),
        401 | 403 => (
            "forbidden",
            "No puedes entrar aquí",
            "Solicitud bloqueada por seguridad.",
        ),
        404 | 410 => (
            "notFound",
            "Esta página no existe",
            "Puede que la dirección esté mal escrita o que ya no esté.",
        ),
        405 => (
            "methodNotAllowed",
            "Eso no se puede hacer aquí",
            "Esta dirección no acepta ese tipo de solicitud.",
        ),
        413 => (
            "tooLarge",
            "Es demasiado grande",
            "Lo que enviaste pasa el tamaño permitido.",
        ),
        429 => (
            "rateLimited",
            "Espera un momento",
            "Demasiadas solicitudes. Espera unos minutos.",
        ),
        500..=599 => (
            "unavailable",
            "Volvemos en un momento",
            "El sitio no responde. Inténtalo de nuevo en unos minutos.",
        ),
        _ => (
            "error",
            "Algo salió mal",
            "Inténtalo de nuevo en unos minutos.",
        ),
    };
    say(status, html, code, title, message)
}

fn say(status: StatusCode, html: bool, code: &str, title: &str, message: &str) -> Out {
    if html {
        let page = include_str!("page.html")
            .replace("{code}", status.as_str())
            .replace("{title}", title)
            .replace("{message}", message);
        return full(status, "text/html; charset=utf-8", page);
    }
    let body = serde_json::json!({ "ok": false, "data": null, "error": { "code": code, "message": message } });
    full(status, "application/json; charset=utf-8", body.to_string())
}

fn refuse(verdict: Verdict, html: bool) -> Out {
    let status = match verdict {
        Verdict::Off => StatusCode::SERVICE_UNAVAILABLE,
        Verdict::Slow | Verdict::Wait | Verdict::Busy => StatusCode::TOO_MANY_REQUESTS,
        _ => StatusCode::FORBIDDEN,
    };
    let mut res = match verdict {
        Verdict::Busy => say(
            status,
            html,
            "inProgress",
            "Espera un momento",
            "Ya hay una solicitud tuya en curso. Inténtalo cuando termine.",
        ),
        _ => answer(status, html),
    };
    res.headers_mut()
        .insert("x-waf", HeaderValue::from_static("blocked"));
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let wait = match verdict {
        Verdict::Slow => Some("600"),
        Verdict::Wait => Some("60"),
        Verdict::Busy => Some("1"),
        _ => None,
    };
    if let Some(seconds) = wait {
        res.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static(seconds));
    }
    res
}
