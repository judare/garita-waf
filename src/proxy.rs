//! El proxy: revisa, y lo que pasa sigue intacto hacia el `upstream` (streaming y WebSocket incluidos).

use crate::{
    around::{Around, End},
    body::{self, Format},
    config::App,
    engine::{Engine, Entered, Request as Check, Screen, Verdict},
    files::Scanner,
    findings,
    honeypot::{self, Caller},
    identity::{self, Session},
    ip,
    rules::{Hit, MAX_BODY},
    stats::Seen,
};
use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
use hyper::{
    HeaderMap, Request, Response, StatusCode, Uri,
    body::{Body, Frame, Incoming, SizeHint},
    header::{self, HeaderName, HeaderValue},
    http::request::Parts,
    upgrade,
};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
};
use std::{
    net::IpAddr,
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Poll},
    time::{Duration, Instant},
};

pub type Out = Response<BoxBody<Bytes, hyper::Error>>;
/// El del cliente, o el nuestro cuando se corta a la mitad.
pub(crate) type Fault = Box<dyn std::error::Error + Send + Sync>;
pub(crate) type ReqBody = BoxBody<Bytes, Fault>;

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

pub(crate) fn text<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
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
    pub async fn consult(&self, req: Request<Incoming>, peer: IpAddr) -> Out {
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
        if req.uri().path() == "/_waf_refused" {
            return self.refused(req, peer).await;
        }
        let verdict = match self.who(headers, text(headers, "x-original-uri"), peer) {
            Some((app, ip)) => {
                let check = Check {
                    app,
                    ip,
                    method: text(headers, "x-original-method"),
                    uri: text(headers, "x-original-uri"),
                    agent: text(headers, "user-agent"),
                    headers: Some(headers),
                    session: Session::None,
                };
                self.engine.weigh(&check).await;
                self.engine.consult(&check, text(headers, "x-request-id"))
            }
            None => Verdict::Pass,
        };
        let status = match verdict {
            Verdict::Pass => StatusCode::NO_CONTENT,
            Verdict::Off => StatusCode::UNAUTHORIZED,
            _ => StatusCode::FORBIDDEN,
        };
        full(status, "text/plain", "")
    }

    /// Un 403 de un sitio estático, con la petición entera (`@waf_refused`, en `deploy/nginx`). El honeypot solo contesta el
    /// que puso el WAF: uno de nginx es de alguien normal.
    async fn refused(&self, req: Request<Incoming>, peer: IpAddr) -> Out {
        let mut headers = req.headers().clone();
        let html = wants_html(&headers);
        let uri = text(&headers, "x-original-uri").to_string();
        let method = text(&headers, "x-original-method").to_string();
        let agent = text(&headers, "user-agent").to_string();
        let found = self.who(&headers, &uri, peer);
        let seen = self.engine.refused(text(&headers, "x-request-id"));
        let (Some((app, ip)), Some(seen)) = (found, seen) else {
            drain(req.into_body());
            return answer(StatusCode::FORBIDDEN, html);
        };
        // los puso nginx, no quien visita
        for name in ["x-original-uri", "x-original-method", "x-request-id"] {
            headers.remove(name);
        }
        let check = Check {
            app,
            ip,
            method: &method,
            uri: &uri,
            agent: &agent,
            headers: Some(&headers),
            session: Session::None,
        };
        let sent = taste(req.into_body()).await;
        self.turn_away(&check, seen, Verdict::Deny, Some(&sent))
            .await
            .res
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
        // los que dejó el código del proyecto
        let opened;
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
        self.engine.weigh(&check).await;
        let mut around = Around::new(&self.engine, &check);
        let Entered {
            verdict,
            mut seen,
            count,
        } = self.engine.enter(&check);
        let end = 'end: {
            if verdict != Verdict::Pass {
                if !self.engine.lures(app) {
                    break 'end End::waf(seen, refuse(verdict, html));
                }
                let sent = taste(req.into_body()).await;
                if let Some(reader) = body::reader(&headers) {
                    let form = matches!(reader.format, Format::Form);
                    let text = reader.text(&sent);
                    self.engine.insisted_body(&check, &seen, &text, form);
                }
                break 'end self.turn_away(&check, seen, verdict, Some(&sent)).await;
            }
            let upgrading = req.headers().contains_key(header::UPGRADE)
                && text(req.headers(), "connection")
                    .to_ascii_lowercase()
                    .contains("upgrade");
            let downstream = upgrading.then(|| upgrade::on(&mut req));
            let (mut parts, body) = req.into_parts();
            let mut body: ReqBody = body.map_err(Into::into).boxed();
            if let Some(around) = around.as_mut().filter(|_| !private) {
                let open = around.before(&check, &mut parts, body, upgrading, html);
                body = match open.await {
                    Ok(body) => body,
                    Err(end) => {
                        around.cut(count.is_none(), &end.seen);
                        break 'end end;
                    }
                };
                opened = parts.headers.clone();
                check.headers = Some(&opened);
            }
            if let Some(count) = count {
                let (verdict, found) = self.engine.inspect(&check, seen, count);
                if verdict != Verdict::Pass {
                    if !self.engine.lures(app) {
                        break 'end End::waf(found, refuse(verdict, html));
                    }
                    let sent = taste(body).await;
                    break 'end self.turn_away(&check, found, verdict, Some(&sent)).await;
                }
                seen = found;
            }
            if private {
                break 'end End::plain(seen, answer(StatusCode::NOT_FOUND, html));
            }
            self.forward(&check, upstream, parts, body, downstream, seen)
                .await
        };
        // toda petición de un proyecto termina aquí
        let sends = crate::stats::format_of(text(end.res.headers(), "content-type"));
        let (seen, res) = match around {
            Some(around) => around.after(&check, end, html).await,
            None => (end.seen, end.res),
        };
        let ms = started.elapsed().as_millis() as u64;
        self.engine
            .done(&check, seen, Some(res.status().as_u16()), Some(ms), sends);
        res
    }

    /// Mira el cuerpo y manda la petición a la app.
    async fn forward(
        &self,
        check: &Check<'_>,
        upstream: &str,
        mut parts: Parts,
        body: ReqBody,
        downstream: Option<upgrade::OnUpgrade>,
        mut seen: Seen,
    ) -> End {
        let (app, uri) = (check.app, check.uri);
        let html = wants_html(&parts.headers);
        let upgrade_to = (downstream.is_some())
            .then(|| parts.headers.get(header::UPGRADE).cloned())
            .flatten();
        let mut read = None;
        // ¿`read` es todo el cuerpo?
        let mut complete = false;
        let screen = self.engine.screen(check).map(Arc::new);
        if !body.is_end_stream()
            && let Some((kind, act)) = screen.as_ref().and_then(|s| s.refuses(&parts.headers))
        {
            let (verdict, found) = self.engine.wrong_kind(check, kind, act);
            if verdict != Verdict::Pass {
                drain(body);
                return End::waf(found, refuse(verdict, html));
            }
            seen = found;
        }
        // el que dice cuánto mide se decide sin leerlo; el que viene en trozos se cuenta mientras pasa
        let most = screen.as_ref().and_then(|s| s.most());
        let told = body.size_hint().exact();
        if let (Some((mb, act)), Some(size)) = (most, told)
            && size > u64::from(mb) * MB
        {
            let (verdict, found) = self.engine.too_big(check, mb, act);
            if verdict != Verdict::Pass {
                drain(body);
                return End::waf(found, refuse(verdict, html));
            }
            seen = found;
        }
        let limit = most
            .filter(|_| told.is_none())
            .map(|(mb, act)| (u64::from(mb) * MB, act.stops()));
        // lo que aparezca cuando el cuerpo ya va hacia la app
        let late = Late::default();
        let body = match body::reader(&parts.headers) {
            Some(reader) if !body.is_end_stream() => match peek(body).await {
                Ok((start, body)) => {
                    let text = reader.text(&start);
                    let form = matches!(reader.format, Format::Form);
                    if let Some((verdict, found)) = self.engine.check_body(check, &text, form) {
                        if verdict != Verdict::Pass {
                            drain(body);
                            return self.turn_away(check, found, verdict, Some(&start)).await;
                        }
                        seen = found;
                    }
                    let mut scanner = match &reader.format {
                        Format::Parts(boundary) => Some(Scanner::parts(boundary)),
                        _ => None,
                    };
                    let whole = body.is_end_stream()
                        || body.size_hint().exact() == Some(start.len() as u64);
                    let hit = screen.as_ref().and_then(|s| match &mut scanner {
                        Some(scanner) => s.look(&scanner.feed(&start, whole)),
                        None => s.embedded(&text),
                    });
                    if let (Some(hit), Some(screen)) = (hit, &screen) {
                        let (verdict, found) = self.engine.found(check, screen, hit);
                        if verdict != Verdict::Pass {
                            drain(body);
                            return self.turn_away(check, found, verdict, Some(&start)).await;
                        }
                        seen = found;
                    }
                    complete = whole;
                    let skip = start.len();
                    read = Some(start);
                    match (scanner, &screen) {
                        (Some(scanner), Some(screen)) if !whole => {
                            Guard::new(body, Some(scanner), skip, limit, screen, &late).boxed()
                        }
                        (_, Some(screen)) if !whole && limit.is_some() => {
                            Guard::new(body, None, 0, limit, screen, &late).boxed()
                        }
                        _ => body,
                    }
                }
                Err(_) => {
                    return End::plain(
                        seen,
                        full(StatusCode::BAD_REQUEST, "text/plain", "Bad request\n"),
                    );
                }
            },
            None if !body.is_end_stream() && screen.is_some() => {
                let kind = text(&parts.headers, "content-type").to_ascii_lowercase();
                let kind = kind.split(';').next().unwrap_or("").trim();
                let about = text(&parts.headers, "content-disposition");
                let scanner = Scanner::whole(about, kind);
                match &screen {
                    Some(screen) => {
                        Guard::new(body, Some(scanner), 0, limit, screen, &late).boxed()
                    }
                    None => body,
                }
            }
            _ => body,
        };
        if let Some((verdict, found)) = self.engine.check_custom(
            check,
            read.as_deref().map(|b| &b[..b.len().min(CUSTOM_BODY)]),
        ) {
            if verdict != Verdict::Pass {
                return self.turn_away(check, found, verdict, read.as_deref()).await;
            }
            seen = found;
        }

        // el último paso antes de la app: lo rechazado no ocupa el turno
        let turn = match self.engine.turn(check) {
            Ok(turn) => turn,
            Err((Verdict::Pass, found)) => {
                seen = found;
                None
            }
            Err((verdict, found)) => return End::waf(found, refuse(verdict, html)),
        };
        let answered = |done| {
            if let Some(turn) = turn {
                turn.release(done);
            }
        };

        let Ok(target) = format!("http://{upstream}{uri}").parse::<Uri>() else {
            answered(false);
            return End::plain(
                seen,
                full(StatusCode::BAD_REQUEST, "text/plain", "Bad request\n"),
            );
        };
        parts.uri = target;
        parts.version = hyper::Version::HTTP_11;
        strip_hop(&mut parts.headers);
        if app.sign
            && let Some(secret) = self.engine.identities.secret(&app.id)
        {
            sign(&mut parts.headers, secret);
        }
        if let Some(protocol) = &upgrade_to {
            parts
                .headers
                .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            parts.headers.insert(header::UPGRADE, protocol.clone());
        }

        let sent = self.client.request(Request::from_parts(parts, body)).await;
        let late = lock(&late).take();
        if let (Some(late), Some(screen)) = (late, &screen) {
            let (verdict, found) = match late {
                Found::Hit(hit) => self.engine.found(check, screen, hit),
                Found::Big => {
                    let (mb, act) = most.unwrap_or((0, crate::config::Mode::Monitor));
                    self.engine.too_big(check, mb, act)
                }
            };
            if verdict != Verdict::Pass {
                answered(false);
                return self.turn_away(check, found, verdict, read.as_deref()).await;
            }
            seen = found;
        }
        let mut res = match sent {
            Ok(res) => {
                // con 503 la app dice que no la atendió
                answered(res.status() != StatusCode::SERVICE_UNAVAILABLE);
                res
            }
            Err(err) => {
                answered(false);
                eprintln!(
                    "{{\"level\":\"error\",\"app\":\"{}\",\"msg\":\"upstream: {err}\"}}",
                    app.id
                );
                return End::named(seen, answer(StatusCode::BAD_GATEWAY, html), "upstream");
            }
        };
        if res.status() == StatusCode::SWITCHING_PROTOCOLS {
            if let Some(downstream) = downstream {
                let up = upgrade::on(&mut res);
                tokio::spawn(async move {
                    let _open = crate::drain::Count::socket();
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
        if let Some((verdict, found)) = self.engine.absent(check, res.status().as_u16()) {
            if verdict != Verdict::Pass {
                return End::waf(found, refuse(verdict, html));
            }
            seen = found;
        }
        self.engine.wandered(check, res.status().as_u16());
        self.engine
            .answered(check, res.status().as_u16(), read.as_deref());
        if let Some(body) = read.as_deref().filter(|_| complete)
            && let Some(found) = self
                .engine
                .fields(check, &seen, res.status().as_u16(), body)
        {
            seen = found;
        }
        if res.status() == StatusCode::SWITCHING_PROTOCOLS {
            return End::raw(seen, res.map(|b| b.boxed()));
        }
        let status = res.status().as_u16();
        let look = (self.engine).look(check, &seen, status, res.headers());
        let (head, body) = res.into_parts();
        let body = match look {
            Some((route, open)) if !body.is_end_stream() => Tap {
                body,
                start: BytesMut::new(),
                about: Some((self.engine.clone(), app.id.clone(), route, open)),
                status,
                headers: head.headers.clone(),
            }
            .boxed(),
            _ => body.boxed(),
        };
        End::app(seen, Response::from_parts(head, body))
    }

    /// Rechaza: con la página de siempre o, si al proyecto le sirve y a la petición le toca, con el honeypot. A la app no
    /// le llega ninguna de las dos.
    async fn turn_away(
        &self,
        check: &Check<'_>,
        seen: Seen,
        verdict: Verdict,
        sent: Option<&[u8]>,
    ) -> End {
        let no_headers = HeaderMap::new();
        let headers = check.headers.unwrap_or(&no_headers);
        let honest = |seen| End::waf(seen, refuse(verdict, wants_html(headers)));
        let body = sent.map(|b| &b[..b.len().min(honeypot::BODY)]);
        let read = body.and_then(|b| Some(body::reader(headers)?.text(b)));
        let Some(bite) = self.engine.lure(check, &seen, read.as_deref()) else {
            return honest(seen);
        };
        let net = ip::client_net(check.ip);
        let slot = self.engine.honeypot.slot(net);
        let shown = headers.iter().map(|(name, value)| {
            let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
            (name.as_str().to_string(), value)
        });
        let caller = Caller {
            app: &check.app.id,
            private: check.app.private,
            net,
            method: check.method,
            uri: check.uri,
            agent: check.agent,
            host: text(headers, "host"),
            headers: shown.collect(),
            body,
        };
        let said = self.engine.honeypot.answer(&caller, &bite, slot.is_some());
        let Some(said) = said else {
            return honest(seen);
        };
        self.engine.sprung(check, &seen, said.key, said.new);
        if slot.is_some() && !said.wait.is_zero() {
            // al apagar no se espera a nadie
            let mut closed = crate::drain::watch();
            tokio::select! {
                () = tokio::time::sleep(said.wait) => {}
                _ = closed.wait_for(|closed| *closed) => {}
            }
        }
        let status = StatusCode::from_u16(said.fake.status).unwrap_or(StatusCode::NOT_FOUND);
        let mut res = full(status, said.fake.kind, said.fake.body);
        let headers = res.headers_mut();
        for (name, value) in &said.fake.headers {
            if let Ok(value) = HeaderValue::from_str(value) {
                headers.append(*name, value);
            }
        }
        // que ninguna caché le muestre esto a otra persona, ni un buscador lo guarde
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert("x-robots-tag", HeaderValue::from_static("noindex"));
        End::raw(seen, res)
    }
}

/// Una respuesta que pasa intacta; al terminar, se mira su comienzo sin hacer esperar a nadie.
struct Tap {
    body: Incoming,
    start: BytesMut,
    about: Option<(Arc<Engine>, String, String, bool)>,
    status: u16,
    headers: HeaderMap,
}

impl Body for Tap {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let frame = Pin::new(&mut self.body).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &frame
            && let Some(data) = frame.data_ref()
        {
            let room = findings::READ.saturating_sub(self.start.len());
            self.start.extend_from_slice(&data[..data.len().min(room)]);
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

impl Drop for Tap {
    fn drop(&mut self) {
        let Some((engine, app, route, open)) = self.about.take() else {
            return;
        };
        let (start, status) = (std::mem::take(&mut self.start), self.status);
        let headers = std::mem::take(&mut self.headers);
        if start.is_empty() {
            return;
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn_blocking(move || {
                let at = crate::store::now();
                (engine.findings).read(&app, &route, status, &headers, &start, open, at);
            });
        }
    }
}

/// El comienzo de lo que manda alguien a quien ya se rechazó, sin esperarlo mucho; lo demás se bota.
async fn taste<B: Body<Data = Bytes> + Unpin + Send + 'static>(mut body: B) -> Bytes {
    let mut start = BytesMut::new();
    let read = async {
        while start.len() < honeypot::BODY {
            match body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        start.extend_from_slice(&data);
                    }
                }
                _ => break,
            }
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(5), read).await;
    if !body.is_end_stream() {
        drain(body);
    }
    start.freeze()
}

/// Lo que ve una regla propia: con 1 MB no le alcanzaría el tiempo.
const CUSTOM_BODY: usize = 64 * 1024;

/// Lee el comienzo del cuerpo (hasta `MAX_BODY`) y devuelve uno que vuelve a empezar desde ahí, sin perder nada.
async fn peek(mut body: ReqBody) -> Result<(Bytes, ReqBody), Fault> {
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
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Fault>>(4);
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

struct Receiver(tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, Fault>>);

impl futures_core::Stream for Receiver {
    type Item = Result<Frame<Bytes>, Fault>;
    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

/// Lo que se encontró mientras el cuerpo pasaba.
type Late = Arc<Mutex<Option<Found>>>;

enum Found {
    Hit(Hit),
    /// Pasó de lo que acepta la ruta
    Big,
}

const MB: u64 = 1024 * 1024;

fn lock(late: &Late) -> std::sync::MutexGuard<'_, Option<Found>> {
    late.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Termina de recibir lo que ya se rechazó: si se corta a la mitad, quien sube ve un error de red y no la respuesta.
pub(crate) fn drain<B: Body + Unpin + Send + 'static>(mut body: B)
where
    B::Data: Send,
{
    tokio::spawn(tokio::time::timeout(Duration::from_secs(30), async move {
        let mut left = 128 * MB;
        while let Some(Ok(frame)) = body.frame().await {
            let size = frame
                .data_ref()
                .map_or(0, |d| bytes::Buf::remaining(d) as u64);
            match left.checked_sub(size) {
                Some(rest) => left = rest,
                None => return,
            }
        }
    }));
}

/// Mira lo que se sube mientras pasa hacia la app. Si hay algo que rechazar corta ahí: a la app no le llega completo.
struct Guard<B> {
    /// `None` = ya se rechazó
    inner: Option<B>,
    scanner: Option<Scanner>,
    /// Los bytes que todavía pueden llegar, y si al pasarse se rechaza o solo se anota
    limit: Option<(u64, bool)>,
    /// Lo del comienzo que ya se miró
    skip: usize,
    screen: Arc<Screen>,
    late: Late,
}

impl<B> Guard<B> {
    fn new(
        inner: B,
        scanner: Option<Scanner>,
        skip: usize,
        limit: Option<(u64, bool)>,
        screen: &Arc<Screen>,
        late: &Late,
    ) -> Self {
        Self {
            inner: Some(inner),
            scanner,
            limit,
            skip,
            screen: screen.clone(),
            late: late.clone(),
        }
    }
}

impl<B: Body<Data = Bytes, Error = Fault> + Unpin + Send + 'static> Body for Guard<B> {
    type Data = Bytes;
    type Error = Fault;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Bytes>, Fault>>> {
        let Some(inner) = &mut self.inner else {
            return std::task::Poll::Ready(None);
        };
        let polled = std::pin::Pin::new(&mut *inner).poll_frame(cx);
        let ended = inner.is_end_stream() || inner.size_hint().exact() == Some(0);
        let std::task::Poll::Ready(frame) = &polled else {
            return polled;
        };
        let data = match frame {
            Some(Ok(frame)) => frame.data_ref().map_or(&[][..], |d| d),
            Some(Err(_)) => return polled,
            None => &[],
        };
        if let Some((left, deny)) = self.limit {
            let now = left.checked_sub(data.len() as u64);
            self.limit = now.map(|left| (left, deny));
            if now.is_none() {
                lock(&self.late).get_or_insert(Found::Big);
                if deny {
                    *lock(&self.late) = Some(Found::Big);
                    if let Some(rest) = self.inner.take() {
                        drain(rest);
                    }
                    return std::task::Poll::Ready(Some(Err("cuerpo demasiado grande".into())));
                }
            }
        }
        if self.scanner.as_ref().is_none_or(Scanner::done) {
            return polled;
        }
        let end = frame.is_none() || ended;
        let old = self.skip.min(data.len());
        self.skip -= old;
        let scanner = self.scanner.as_mut();
        let pieces = scanner.map_or(vec![], |s| s.feed(&data[old..], end));
        if let Some(hit) = self.screen.look(&pieces) {
            let stops = self.screen.stops(&hit);
            // si ya se había anotado algo leve, gana lo que se rechaza
            let mut late = lock(&self.late);
            if stops || late.is_none() {
                *late = Some(Found::Hit(hit));
            }
            drop(late);
            if stops {
                if let Some(rest) = self.inner.take() {
                    drain(rest);
                }
                return std::task::Poll::Ready(Some(Err("rechazado por el WAF".into())));
            }
        }
        polled
    }
    fn is_end_stream(&self) -> bool {
        self.inner.as_ref().is_none_or(Body::is_end_stream)
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner
            .as_ref()
            .map_or_else(hyper::body::SizeHint::default, Body::size_hint)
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

/// Así la app sabe que pasó por aquí: de afuera nadie puede traer un `x-waf-…`.
fn sign(headers: &mut HeaderMap, secret: &str) {
    let forged: Vec<HeaderName> = (headers.keys())
        .filter(|name| name.as_str().starts_with("x-waf-"))
        .cloned()
        .collect();
    for name in forged {
        headers.remove(name);
    }
    if let Ok(mut secret) = HeaderValue::from_str(secret) {
        secret.set_sensitive(true);
        headers.insert(identity::SECRET_HEADER, secret);
    }
}

/// ¿Es alguien navegando? Lo demás (la app, un programa) espera JSON.
fn wants_html(headers: &HeaderMap) -> bool {
    text(headers, "accept").contains("text/html")
}

/// Lo que ve quien visita cuando no hay página que mostrar, sin decir qué hay detrás.
pub(crate) fn answer(status: StatusCode, html: bool) -> Out {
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
        415 => (
            "unsupportedType",
            "Eso no se recibe aquí",
            "Esta dirección no acepta ese tipo de contenido.",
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
        Verdict::Off | Verdict::Unsure => StatusCode::SERVICE_UNAVAILABLE,
        Verdict::Big => StatusCode::PAYLOAD_TOO_LARGE,
        Verdict::Kind => StatusCode::UNSUPPORTED_MEDIA_TYPE,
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
