//! El código del proyecto alrededor de una petición: le pasa la solicitud antes de revisar qué pide, y la respuesta antes
//! de mandarla. Cómo corre el código está en `hooks.rs`; aquí está qué se le da y qué se hace con lo que dice.

use crate::{
    config::Mode,
    cost::{ON_REQUEST, ON_RESPONSE, timed},
    engine::{Engine, Request as Check},
    hooks::{self, Answer, Said},
    proxy::{Fault, Out, ReqBody, answer, drain, text},
    rules,
    stats::Seen,
    tools::Scene,
};
use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt, Full};
use hyper::{
    HeaderMap, StatusCode,
    body::Body,
    header::{self, HeaderValue},
    http::request::Parts,
};
use serde_json::{Value, json};
use std::sync::Arc;

const MB: u64 = 1024 * 1024;
/// Lo que más puede medir un cuerpo que hay que tener completo, si el proyecto no puso su propio tope.
const MOST: u64 = 32 * MB;
/// Lo mismo, para una respuesta.
const MOST_BACK: u64 = 64 * MB;

/// Quién contestó.
pub enum From {
    App,
    /// El WAF, con el nombre que ve el código. `None` = no fue un rechazo de seguridad
    Waf(Option<String>),
    /// El código del proyecto
    Code,
    /// El honeypot, o un WebSocket: se va como está
    Raw,
}

/// Cómo terminó una petición.
pub struct End {
    pub seen: Seen,
    pub res: Out,
    pub from: From,
}

impl End {
    pub fn app(seen: Seen, res: Out) -> Self {
        let from = From::App;
        Self { seen, res, from }
    }

    pub fn raw(seen: Seen, res: Out) -> Self {
        let from = From::Raw;
        Self { seen, res, from }
    }

    /// Un rechazo del WAF.
    pub fn waf(seen: Seen, res: Out) -> Self {
        let from = From::Waf(Some(rule_of(&seen)));
        Self { seen, res, from }
    }

    /// Lo contestó el WAF, pero no por seguridad.
    pub fn plain(seen: Seen, res: Out) -> Self {
        let from = From::Waf(None);
        Self { seen, res, from }
    }

    pub fn named(seen: Seen, res: Out, rule: &str) -> Self {
        let from = From::Waf(Some(rule.into()));
        Self { seen, res, from }
    }
}

/// Con qué nombre ve el código un rechazo: la regla, o por qué ni siquiera se revisó.
fn rule_of(seen: &Seen) -> String {
    match (&*seen.tag, &*seen.rule) {
        ("blocked", _) => "blocked-ip".into(),
        (_, rules::ACCOUNT) => "blocked-account".into(),
        (tag, "") => tag.into(),
        (_, rule) => rule.into(),
    }
}

/// Una petición de un proyecto con código.
pub struct Around {
    engine: Arc<Engine>,
    app: String,
    scene: Scene,
    /// Lo que ve el código
    request: Value,
    strict: bool,
    /// `onRequest` corrió bien y todavía no se sabe cómo terminó
    open: bool,
    /// Quiere ver el cuerpo de la respuesta
    read: bool,
}

/// Quien pidió se fue sin esperar: el código lo sabe, por si había apartado algo.
impl Drop for Around {
    fn drop(&mut self) {
        if std::mem::take(&mut self.open) {
            let told = json!({ "status": 0, "headers": {}, "source": "app", "rule": null, "kind": null, "aborted": true });
            let scene = self.scene.clone();
            let _ = (self.engine.hooks).response(scene, &self.request, &told, None);
        }
    }
}

impl Around {
    /// `None` = el proyecto no tiene código.
    pub fn new(engine: &Arc<Engine>, r: &Check) -> Option<Self> {
        if !engine.hooks.has(&r.app.id) {
            return None;
        }
        let mut request = engine.told(r);
        request["trusted"] = json!(engine.trusts(r));
        request["body"] = Value::Null;
        request["state"] = json!({});
        Some(Self {
            app: r.app.id.clone(),
            scene: engine.scene(r),
            request,
            strict: engine.strict(r.app),
            open: false,
            read: false,
            engine: engine.clone(),
        })
    }

    /// Corre `onRequest`. `Ok` = sigue, con el cuerpo y los encabezados que dejó.
    pub async fn before(
        &mut self,
        r: &Check<'_>,
        parts: &mut Parts,
        body: ReqBody,
        upgrading: bool,
        html: bool,
    ) -> Result<ReqBody, End> {
        let size = match body.size_hint().exact() {
            _ if body.is_end_stream() => Some(0),
            size => size,
        };
        let mut rest = Some(body);
        let mut whole = None;
        if size != Some(0) && !upgrading && !streams(&parts.headers) {
            let own = self.engine.screen(r).and_then(|s| s.most());
            let own = own.filter(|(_, act)| act.stops());
            let most = own.map_or(MOST, |(mb, _)| u64::from(mb) * MB);
            let all = rest.take().map(|body| collect(body, most));
            match all {
                Some(all) => match all.await {
                    Ok(Some(all)) => whole = Some(all),
                    Ok(None) => return Err(self.too_big(r, own, html)),
                    Err(_) => {
                        let res = answer(StatusCode::BAD_REQUEST, html);
                        return Err(End::plain(Seen::plain("clean", false), res));
                    }
                },
                None => unreachable!("el cuerpo sigue ahí"),
            }
        }
        let size = whole.as_ref().map(|b| b.len() as u64).or(size);
        self.request["size"] = json!(size);
        let whole = whole.filter(|b| !b.is_empty());
        let said = {
            let _meter = self.engine.costs.start(&self.app, false);
            timed(ON_REQUEST, || {
                (self.engine.hooks).request(self.scene.clone(), &self.request, whole.clone())
            })
        };
        let done = said.and_then(|said| match said {
            Said::Reply(answer, state) => {
                self.request["state"] = state;
                Ok(Err(answer))
            }
            Said::On {
                headers,
                body,
                state,
                read,
            } => {
                let before = self.request["headers"].as_object();
                let mut changed = parts.headers.clone();
                hooks::apply(
                    &mut changed,
                    before.unwrap_or(&serde_json::Map::new()),
                    &headers,
                )?;
                parts.headers = changed;
                self.request["headers"] = Value::Object(headers);
                self.request["state"] = state;
                self.read = read;
                self.open = true;
                Ok(Ok(body))
            }
        });
        let body = match done {
            Ok(Ok(body)) => body,
            Ok(Err(answer)) => {
                if let Some(rest) = rest {
                    drain(rest);
                }
                let stopped = answer.status >= 400;
                let seen = Seen {
                    rule: rules::CODE.into(),
                    ..Seen::plain(if stopped { "closed" } else { "clean" }, stopped)
                };
                let (from, res) = (From::Code, build(answer));
                return Err(End { seen, res, from });
            }
            // sin abrirla no se puede revisar
            Err(_) if self.strict => {
                if let Some(rest) = rest {
                    drain(rest);
                }
                let seen = Seen {
                    rule: rules::CODE_FAILED.into(),
                    ..Seen::plain("closed", true)
                };
                let res = answer(StatusCode::SERVICE_UNAVAILABLE, html);
                return Err(End::waf(seen, res));
            }
            Err(_) => whole.clone(),
        };
        if self.read {
            // comprimida no la entendería
            parts.headers.remove(header::ACCEPT_ENCODING);
        }
        // lo que no se leyó sigue pasando, si el código no puso otra cosa
        if let (Some(rest), None) = (rest.take(), &body) {
            return Ok(rest);
        }
        let body = body.unwrap_or_default();
        parts.headers.remove(header::TRANSFER_ENCODING);
        if parts.headers.remove(header::CONTENT_LENGTH).is_some() || !body.is_empty() {
            (parts.headers).insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
        }
        Ok(Full::new(body).map_err(|e| match e {}).boxed())
    }

    fn too_big(&self, r: &Check, own: Option<(u32, Mode)>, html: bool) -> End {
        let status = StatusCode::PAYLOAD_TOO_LARGE;
        let mb = own.map_or((MOST / MB) as u32, |(mb, _)| mb);
        let (_, seen) = self.engine.too_big(r, mb, Mode::Deny);
        End::waf(seen, answer(status, html))
    }

    /// Corre `onResponse` con lo que se iba a mandar.
    pub async fn after(mut self, r: &Check<'_>, end: End, html: bool) -> (Seen, Out) {
        self.open = false;
        let End { seen, res, from } = end;
        let (source, rule) = match from {
            From::Raw => return (seen, res),
            From::App => ("app", None),
            From::Code => ("waf", None),
            From::Waf(rule) => ("waf", rule),
        };
        let mut told = json!({
            "status": res.status().as_u16(),
            "headers": hooks::shown(res.headers(), &[]),
            "source": source,
            "rule": rule,
            "kind": (rule.is_some() && !seen.kind.is_empty()).then_some(&seen.kind),
            "aborted": false,
        });
        if rule.is_some()
            && let Some(until) = self.engine.shut_until(r)
        {
            told["until"] = json!(until);
        }
        let bodiless = r.method == "HEAD"
            || [StatusCode::NO_CONTENT, StatusCode::NOT_MODIFIED].contains(&res.status());
        let (mut parts, body) = res.into_parts();
        let mut rest = Some(body);
        let mut whole = None;
        if (source != "app" || self.read)
            && !bodiless
            && let Some(body) = rest.take()
        {
            // la app cortó a la mitad, o mandó más de lo que cabe
            let body = body.map_err(Into::into).boxed();
            match collect(body, MOST_BACK).await {
                Ok(Some(all)) => whole = Some(all),
                _ => return (seen, answer(StatusCode::BAD_GATEWAY, html)),
            }
        }
        let shown = told["headers"].as_object().cloned().unwrap_or_default();
        let ran = {
            let _meter = self.engine.costs.start(&self.app, false);
            timed(ON_RESPONSE, || {
                (self.engine.hooks).response(
                    self.scene.clone(),
                    &self.request,
                    &told,
                    whole.clone().filter(|b| !b.is_empty()),
                )
            })
        };
        let ran = ran.and_then(|said| {
            let Some(said) = said else { return Ok(None) };
            let mut changed = parts.headers.clone();
            hooks::apply(&mut changed, &shown, &said.headers)?;
            Ok(Some((said.status, changed, said.body)))
        });
        let body = match ran {
            Ok(Some((status, headers, body))) => {
                parts.status = StatusCode::from_u16(status).unwrap_or(parts.status);
                parts.headers = headers;
                match (body, &rest) {
                    // sigue llegando de la app
                    (None, Some(_)) => None,
                    (body, _) => Some(body.unwrap_or_default()),
                }
            }
            Ok(None) => whole,
            // lo que diría la app no se puede mandar a medias
            Err(_) if self.strict && source == "app" => {
                return (seen, answer(StatusCode::BAD_GATEWAY, html));
            }
            Err(_) => whole,
        };
        let empty = [StatusCode::NO_CONTENT, StatusCode::NOT_MODIFIED].contains(&parts.status);
        let body = match (body, rest) {
            (None, Some(rest)) => rest,
            (Some(_), Some(rest)) if bodiless => rest,
            (body, _) => {
                parts.headers.remove(header::TRANSFER_ENCODING);
                parts.headers.remove(header::CONTENT_LENGTH);
                let body = body.filter(|_| !empty).unwrap_or_default();
                if !empty {
                    let length = HeaderValue::from(body.len());
                    parts.headers.insert(header::CONTENT_LENGTH, length);
                }
                Full::new(body).map_err(|e| match e {}).boxed()
            }
        };
        (seen, Out::from_parts(parts, body))
    }

    /// Anota un rechazo de `before`: la petición ya había entrado.
    pub fn cut(&self, counted: bool, seen: &Seen) {
        // el de tamaño ya se anotó
        let late = counted || seen.rule == rules::SIZE;
        match (late, seen.stopped) {
            (false, stopped) => self.engine.cut(&self.app, stopped),
            (true, true) if seen.rule != rules::SIZE => self.engine.turned_down(&self.app),
            _ => {}
        }
    }
}

/// Un archivo, o algo que se manda por partes: no se guarda.
fn streams(headers: &HeaderMap) -> bool {
    let kind = text(headers, "content-type").trim().to_ascii_lowercase();
    [
        "multipart/",
        "image/",
        "video/",
        "audio/",
        "application/octet-stream",
    ]
    .iter()
    .any(|k| kind.starts_with(k))
}

/// El cuerpo completo; `None` si pasa de `most` bytes.
async fn collect(mut body: ReqBody, most: u64) -> Result<Option<Bytes>, Fault> {
    if body.size_hint().lower() > most {
        drain(body);
        return Ok(None);
    }
    let mut first: Option<Bytes> = None;
    let mut more = BytesMut::new();
    while let Some(frame) = body.frame().await.transpose()? {
        let Ok(data) = frame.into_data() else {
            continue;
        };
        let so_far = first.as_ref().map_or(0, Bytes::len).max(more.len());
        if (so_far + data.len()) as u64 > most {
            drain(body);
            return Ok(None);
        }
        match &first {
            None => first = Some(data),
            Some(start) => {
                if more.is_empty() {
                    more.extend_from_slice(start);
                }
                more.extend_from_slice(&data);
            }
        }
    }
    Ok(Some(if more.is_empty() {
        first.unwrap_or_default()
    } else {
        more.freeze()
    }))
}

fn build(said: Answer) -> Out {
    let status = StatusCode::from_u16(said.status).unwrap_or(StatusCode::BAD_GATEWAY);
    let body = Full::new(said.body.unwrap_or_default());
    let mut res = Out::new(body.map_err(|e| match e {}).boxed());
    *res.status_mut() = status;
    let headers = res.headers_mut();
    if hooks::apply(headers, &serde_json::Map::new(), &said.headers).is_err() {
        headers.clear();
    }
    res
}
