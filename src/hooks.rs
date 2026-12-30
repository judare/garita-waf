//! El código de un proyecto (`onRequest` y `onResponse`): uno solo, que ve cada petición antes de revisarla y cada
//! respuesta antes de mandarla, y puede cambiarlas. Abre lo que la app manda a su manera, y le pone su forma a los
//! rechazos del WAF. Cómo se escribe: `docs/codigo.md`.
//!
//! No es una regla: si falla, la petición no se puede dar por revisada (`Failure`).

use crate::{
    scripts::{Failing, Fault},
    store::now,
    tools::{self, Scene},
};
use bytes::Bytes;
use hyper::{
    HeaderMap,
    header::{HeaderName, HeaderValue},
};
use regex::Regex;
use rquickjs::{
    CatchResultExt, CaughtError, Context, Ctx, Function, Module, Object, Persistent, Runtime,
};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::{
    cell::RefCell,
    collections::HashMap,
    sync::{
        Arc, LazyLock, Mutex, OnceLock, PoisonError, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

/// Lo que puede gastar JavaScript en cada función. Lo que hace Rust va por aparte (`tools::free`).
const TIME: Duration = Duration::from_millis(50);
const MEMORY: usize = 32 << 20;
const STACK: usize = 256 << 10;

/// Lo que no se cambia desde el código: lo calcula el WAF.
const FIXED: [&str; 4] = [
    "content-length",
    "transfer-encoding",
    "connection",
    "x-waf-secret",
];

/// Lo que dijo `onRequest`.
#[derive(Debug)]
pub enum Said {
    /// Sigue, con esto
    On {
        headers: Map<String, Value>,
        body: Option<Bytes>,
        /// `request.state`, para `onResponse`
        state: Value,
        /// Pidió ver el cuerpo de la respuesta
        read: bool,
    },
    /// Contesta el código. Con su `request.state`, que `onResponse` también ve
    Reply(Answer, Value),
}

/// Una respuesta, como la dejó el código.
#[derive(Debug)]
pub struct Answer {
    pub status: u16,
    pub headers: Map<String, Value>,
    pub body: Option<Bytes>,
}

struct Set {
    version: u64,
    code: String,
    /// Las que trae: se averiguan la primera vez que alguien pregunta
    has: OnceLock<Functions>,
}

/// Qué funciones trae el código que está corriendo.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct Functions {
    pub request: bool,
    pub response: bool,
}

static VERSION: AtomicU64 = AtomicU64::new(1);

#[derive(Default)]
pub struct Hooks {
    sets: RwLock<HashMap<String, Arc<Set>>>,
    failing: Mutex<HashMap<String, Failing>>,
}

type Kept = Persistent<Function<'static>>;

/// El orden importa: lo guardado se suelta antes que su contexto, y todo antes que el motor.
struct Loaded {
    version: u64,
    request: Option<Kept>,
    response: Option<Kept>,
    on_request: Kept,
    on_response: Kept,
    context: Context,
}

struct Js {
    loaded: HashMap<String, Loaded>,
    runtime: Runtime,
}

thread_local! {
    static ENGINE: RefCell<Option<Js>> = const { RefCell::new(None) };
}

fn plain(message: impl Into<String>) -> Fault {
    Fault {
        message: message.into(),
        line: None,
    }
}

fn fault(error: CaughtError) -> Fault {
    static LINE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"codigo\.js:(\d+)").expect("expresión válida"));
    if tools::late() {
        return plain("Se demoró demasiado");
    }
    match error {
        CaughtError::Exception(e) => Fault {
            message: e.message().unwrap_or_else(|| "Error".into()),
            line: e
                .stack()
                .and_then(|s| LINE.captures(&s)?[1].parse::<u32>().ok()),
        },
        CaughtError::Value(v) => plain(
            v.as_string()
                .and_then(|s| s.to_string().ok())
                .unwrap_or_else(|| "Lanzó un error".into()),
        ),
        CaughtError::Error(e) => plain(e.to_string()),
    }
}

fn runtime() -> Result<Runtime, Fault> {
    let runtime = Runtime::new().map_err(|e| plain(e.to_string()))?;
    runtime.set_memory_limit(MEMORY);
    runtime.set_max_stack_size(STACK);
    runtime.set_interrupt_handler(Some(Box::new(tools::late)));
    Ok(runtime)
}

fn load(runtime: &Runtime, set: &Set) -> Result<Loaded, Fault> {
    let context = Context::full(runtime).map_err(|e| plain(e.to_string()))?;
    let (request, response, on_request, on_response) = context.with(|ctx: Ctx| {
        let tools: Object = tools::install(&ctx).catch(&ctx).map_err(fault)?;
        for name in ["bytes", "crypto", "memory", "secrets", "respond"] {
            let tool: rquickjs::Value = tools.get(name).catch(&ctx).map_err(fault)?;
            ctx.globals().set(name, tool).catch(&ctx).map_err(fault)?;
        }
        let (module, ready) = Module::declare(ctx.clone(), "codigo.js", set.code.as_str())
            .and_then(Module::eval)
            .catch(&ctx)
            .map_err(fault)?;
        ready.finish::<()>().catch(&ctx).map_err(fault)?;
        let own = |name: &str| -> Result<Option<Kept>, Fault> {
            let space = module.namespace().catch(&ctx).map_err(fault)?;
            let found: rquickjs::Value = space.get(name).catch(&ctx).map_err(fault)?;
            if found.is_undefined() {
                return Ok(None);
            }
            let f = found.into_function();
            let f = f.ok_or_else(|| plain(format!("{name} no es una función")))?;
            Ok(Some(Persistent::save(&ctx, f)))
        };
        let tool = |name: &str| -> Result<Kept, Fault> {
            let f: Function = tools.get(name).catch(&ctx).map_err(fault)?;
            Ok(Persistent::save(&ctx, f))
        };
        let (request, response) = (own("onRequest")?, own("onResponse")?);
        if request.is_none() && response.is_none() {
            return Err(plain("Falta `export function onRequest` u `onResponse`"));
        }
        Ok::<_, Fault>((request, response, tool("onRequest")?, tool("onResponse")?))
    })?;
    Ok(Loaded {
        version: set.version,
        request,
        response,
        on_request,
        on_response,
        context,
    })
}

/// ¿Está bien escrito?
pub fn check(code: &str) -> Result<Functions, Fault> {
    let set = Set {
        version: 0,
        code: code.into(),
        has: OnceLock::new(),
    };
    tools::enter(Scene::default());
    tools::allow(Some(TIME * 4));
    let checked = runtime().and_then(|rt| {
        load(&rt, &set).map(|l| Functions {
            request: l.request.is_some(),
            response: l.response.is_some(),
        })
    });
    tools::allow(None);
    checked
}

fn read(ctx: &Ctx, out: Object) -> Result<(Answer, Value, bool), Fault> {
    let get = || -> rquickjs::Result<_> {
        let (status, headers): (u16, String) = (out.get("status")?, out.get("headers")?);
        let (body, state): (i32, String) = (out.get("body")?, out.get("state")?);
        Ok((status, headers, body, state, out.get::<_, bool>("read")?))
    };
    let (status, headers, body, state, read) = get().catch(ctx).map_err(fault)?;
    let headers = serde_json::from_str(&headers).unwrap_or_default();
    let answer = Answer {
        status,
        headers,
        body: tools::take(body),
    };
    Ok((
        answer,
        serde_json::from_str(&state).unwrap_or_default(),
        read,
    ))
}

impl Hooks {
    /// Pone el código de un proyecto, o lo quita. Cada hilo lo vuelve a compilar en su siguiente petición.
    pub fn set(&self, app: &str, code: Option<&str>) {
        let mut sets = self.sets.write().unwrap_or_else(PoisonError::into_inner);
        let _ = match code {
            None => sets.remove(app),
            Some(code) => sets.insert(
                app.into(),
                Arc::new(Set {
                    version: VERSION.fetch_add(1, Ordering::Relaxed),
                    code: code.into(),
                    has: OnceLock::new(),
                }),
            ),
        };
        let mut failing = self.failing.lock().unwrap_or_else(PoisonError::into_inner);
        failing.remove(app);
    }

    pub fn has(&self, app: &str) -> bool {
        let sets = self.sets.read().unwrap_or_else(PoisonError::into_inner);
        sets.contains_key(app)
    }

    /// `None` = no tiene código prendido.
    pub fn functions(&self, app: &str) -> Option<Functions> {
        let set = {
            let sets = self.sets.read().unwrap_or_else(PoisonError::into_inner);
            sets.get(app).cloned()?
        };
        Some(*set.has.get_or_init(|| check(&set.code).unwrap_or_default()))
    }

    pub fn failure(&self, app: &str) -> Option<Failing> {
        let failing = self.failing.lock().unwrap_or_else(PoisonError::into_inner);
        failing.get(app).cloned()
    }

    fn failed(&self, app: &str, last: Fault) {
        let mut failing = self.failing.lock().unwrap_or_else(PoisonError::into_inner);
        let count = failing.get(app).map_or(0, |f| f.count) + 1;
        if count == 1 {
            eprintln!(
                "{}",
                json!({ "level": "error", "app": app, "msg": format!("código del proyecto: {}", last.message), "line": last.line })
            );
        }
        let failing_now = Failing {
            count,
            at: now(),
            last,
        };
        failing.insert(app.into(), failing_now);
    }

    fn run<T>(
        &self,
        scene: Scene,
        work: impl FnOnce(&Ctx, &Loaded) -> Result<T, Fault>,
    ) -> Result<T, Fault> {
        let app = scene.app.clone();
        let set = {
            let sets = self.sets.read().unwrap_or_else(PoisonError::into_inner);
            sets.get(&app).cloned()
        };
        // lo quitaron mientras esta petición iba en camino
        let set = set.ok_or_else(|| plain("El proyecto ya no tiene código"))?;
        tools::enter(scene);
        let done = ENGINE.with_borrow_mut(|engine| {
            let js = match engine {
                Some(js) => js,
                None => engine.insert(Js {
                    loaded: HashMap::new(),
                    runtime: runtime()?,
                }),
            };
            if js.loaded.get(&app).is_none_or(|l| l.version != set.version) {
                // compilar pasa una vez por hilo: no le quita tiempo a la petición
                tools::allow(Some(TIME * 4));
                js.loaded.remove(&app);
                let loaded = load(&js.runtime, &set)?;
                js.loaded.insert(app.clone(), loaded);
            }
            tools::allow(Some(TIME));
            let loaded = &js.loaded[&app];
            loaded.context.with(|ctx| work(&ctx, loaded))
        });
        tools::allow(None);
        tools::leave();
        done.inspect_err(|e| self.failed(&app, e.clone()))
    }

    /// `request` = lo que ven las reglas propias, sin el cuerpo.
    pub fn request(
        &self,
        scene: Scene,
        request: &Value,
        body: Option<Bytes>,
    ) -> Result<Said, Fault> {
        let raw = request.to_string();
        self.run(scene, |ctx, js| {
            let id = body.clone().map_or(-1, tools::keep);
            let Some(own) = &js.request else {
                return Ok(Said::On {
                    headers: request["headers"].as_object().cloned().unwrap_or_default(),
                    body,
                    state: json!({}),
                    read: false,
                });
            };
            let restore = |f: &Kept| f.clone().restore(ctx).catch(ctx).map_err(fault);
            let out: Object = restore(&js.on_request)?
                .call((restore(own)?, raw, id))
                .catch(ctx)
                .map_err(fault)?;
            let (answer, state, read) = read(ctx, out)?;
            Ok(match answer.status {
                0 => Said::On {
                    headers: answer.headers,
                    body: answer.body,
                    state,
                    read,
                },
                _ => Said::Reply(answer, state),
            })
        })
    }

    /// `None` = el código no mira respuestas.
    pub fn response(
        &self,
        scene: Scene,
        request: &Value,
        response: &Value,
        body: Option<Bytes>,
    ) -> Result<Option<Answer>, Fault> {
        let (raw, answer) = (request.to_string(), response.to_string());
        self.run(scene, |ctx, js| {
            let Some(own) = &js.response else {
                return Ok(None);
            };
            let id = body.map_or(-1, tools::keep);
            let restore = |f: &Kept| f.clone().restore(ctx).catch(ctx).map_err(fault);
            let out: Object = restore(&js.on_response)?
                .call((restore(own)?, raw, answer, id))
                .catch(ctx)
                .map_err(fault)?;
            Ok(Some(read(ctx, out)?.0))
        })
    }
}

/// Los encabezados como los ve el código: en minúsculas, y los repetidos en uno solo.
pub fn shown(headers: &HeaderMap, hidden: &[&str]) -> Map<String, Value> {
    let mut out = Map::new();
    for name in headers.keys().filter(|n| !hidden.contains(&n.as_str())) {
        let mark = if name == "cookie" { "; " } else { ", " };
        let all: Vec<_> = headers.get_all(name).iter().collect();
        let all: Vec<_> = all
            .iter()
            .map(|v| String::from_utf8_lossy(v.as_bytes()))
            .collect();
        out.insert(name.as_str().into(), json!(all.join(mark)));
    }
    out
}

/// Pasa a los de verdad solo lo que el código cambió: lo demás queda intacto, repetidos incluidos.
pub fn apply(
    headers: &mut HeaderMap,
    before: &Map<String, Value>,
    after: &Map<String, Value>,
) -> Result<(), Fault> {
    let after: Map<_, _> = after
        .iter()
        .filter(|(_, v)| !v.is_null())
        .map(|(name, v)| (name.to_lowercase(), v.clone()))
        .collect();
    for name in before.keys().filter(|n| !after.contains_key(*n)) {
        if !FIXED.contains(&name.as_str()) {
            headers.remove(name.as_str());
        }
    }
    for (name, value) in &after {
        if FIXED.contains(&name.as_str()) || before.get(name) == Some(value) {
            continue;
        }
        let text = match value {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        let wrong = || plain(format!("El encabezado {name} no se puede mandar"));
        let name: HeaderName = name.parse().map_err(|_| wrong())?;
        let text = HeaderValue::from_bytes(text.as_bytes()).map_err(|_| wrong())?;
        headers.insert(name, text);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{memory::Memory, secrets::Secrets};
    use std::time::Instant;

    fn scene() -> Scene {
        Scene {
            app: "a".into(),
            ip: "1.1.1.1".into(),
            memory: Arc::new(Memory::default()),
            ..Scene::default()
        }
    }

    fn asked(url: &str) -> Value {
        json!({ "method": "POST", "url": url, "headers": { "content-type": "text/plain" } })
    }

    fn hooks(code: &str) -> Hooks {
        let hooks = Hooks::default();
        hooks.set("a", Some(code));
        hooks
    }

    fn on(code: &str, body: Option<&str>) -> Result<Said, Fault> {
        hooks(code).request(
            scene(),
            &asked("/x?a=1"),
            body.map(|b| b.to_string().into()),
        )
    }

    #[test]
    fn dice_que_funciones_trae() {
        let hooks = Hooks::default();
        assert_eq!(hooks.functions("a"), None);
        hooks.set("a", Some("export function onResponse(q, r) {}"));
        let only = Functions {
            request: false,
            response: true,
        };
        assert_eq!(hooks.functions("a"), Some(only));
        hooks.set("a", None);
        assert_eq!(hooks.functions("a"), None);
    }

    #[test]
    fn abre_y_cierra() {
        let h = hooks(
            "export function onRequest(r) {
                const [mark, seed, data] = r.body.split('.');
                r.state.seed = seed.text();
                r.body = crypto.xor(data.fromBase64url(), 'xoshiro128**', seed.fromBase64url());
                r.headers['content-type'] = 'application/json';
                delete r.headers['x-key'];
                r.readResponse = true;
            }
            export function onResponse(r, a) {
                const seed = bytes(r.state.seed).fromBase64url();
                a.body = bytes('X.', r.state.seed, '.', crypto.xor(a.body, 'xoshiro128**', seed).toBase64url());
                a.headers['x-from'] = a.source;
            }",
        );
        let seed = "AAECAwQFBgcICQoLDA0ODw";
        let plain = r#"{"q":"ñandú"}"#;
        let close = |text: &str| {
            let answer = json!({ "status": 200, "headers": {}, "source": "app" });
            let request = json!({ "url": "/", "headers": {}, "state": { "seed": seed } });
            let body = Some(text.to_string().into());
            h.response(scene(), &request, &answer, body)
                .unwrap()
                .unwrap()
        };
        let sent = close(plain);
        assert_eq!(sent.headers["x-from"], "app");
        let said = h.request(scene(), &asked("/"), sent.body).unwrap();
        let Said::On {
            headers,
            body,
            state,
            read,
        } = said
        else {
            panic!("no siguió")
        };
        assert_eq!(body.unwrap(), plain);
        assert_eq!(headers["content-type"], "application/json");
        assert_eq!(state["seed"], seed);
        assert!(read);
    }

    #[test]
    fn corta_con_una_respuesta() {
        let code = "export const onRequest = (r) => respond(429, { url: r.url, a: r.query.a }, { 'Retry-After': 5 })";
        let Said::Reply(a, _) = on(code, None).unwrap() else {
            panic!("siguió")
        };
        assert_eq!(
            (a.status, a.headers["retry-after"].clone()),
            (429, json!(5))
        );
        assert_eq!(a.body.unwrap(), r#"{"url":"/x?a=1","a":"1"}"#);
        let quiet = "export function onRequest() {}";
        assert!(matches!(
            on(quiet, Some("x")),
            Ok(Said::On { body: Some(b), .. }) if b == "x"
        ));
        assert!(
            hooks(quiet)
                .response(scene(), &asked("/"), &json!({}), None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn recuerda_entre_solicitudes() {
        let h = hooks(
            "export function onRequest(r) {
                if (memory.user) return respond(500);
                const { total, expiresIn } = memory.ip.add('n', 1, 60);
                if (total > 2) return respond(429, `${total} ${expiresIn}`);
                memory.key('celular', 300).set('visto', { total }, 60);
                if (memory.key('celular', 300).get('visto').total !== total) return respond(500);
            }",
        );
        let same = scene();
        let go = |s: &Scene| h.request(s.clone(), &asked("/"), None).unwrap();
        assert!(matches!(go(&same), Said::On { .. }));
        assert!(matches!(go(&same), Said::On { .. }));
        let Said::Reply(a, _) = go(&same) else {
            panic!("siguió")
        };
        assert_eq!(a.body.unwrap(), "3 60");
        let other = Scene {
            ip: "2.2.2.2".into(),
            ..same
        };
        assert!(matches!(go(&other), Said::On { .. }));
    }

    #[test]
    fn lo_que_falla_se_nota() {
        let started = Instant::now();
        for code in [
            "export function onRequest() { while (true) {} }",
            "export function onRequest(r) { while (true) crypto.sha256('x') }",
            "export function onRequest() { nada() }",
            "export function onRequest() { return true }",
            "export async function onRequest() {}",
            "export function onRequest() { return respond(99) }",
            "export function onRequest() { secrets.get('NADA') }",
            "export function onRequest(r) { crypto.xor(r.body, 'otro', r.body) }",
            "export function onRequest() { memory.ip.set('x', 1) }",
            "export function onRequest() { const a = []; while (true) a.push('x'.repeat(1e6) + a.length) }",
        ] {
            assert!(on(code, Some("x")).is_err(), "{code}");
        }
        assert!(started.elapsed() < Duration::from_secs(5));
        for code in [
            "",
            "function onRequest() {}",
            "export const onRequest = 1",
            "export {",
        ] {
            assert!(check(code).is_err(), "{code}");
        }
        let h = hooks("export function onRequest() {\n\n  nada()\n}");
        assert!(h.request(scene(), &asked("/"), None).is_err());
        assert_eq!(h.failure("a").unwrap().last.line, Some(3));
        h.set("a", Some("export function onRequest() {}"));
        assert!(h.failure("a").is_none());
        assert!(h.request(scene(), &asked("/"), None).is_ok());
    }

    #[test]
    fn un_cuerpo_grande_no_gasta_su_tiempo() {
        let big = "a".repeat(10 << 20);
        let code = "export function onRequest(r) {
            const seed = crypto.sha256('x').slice(0, 16);
            const open = crypto.xor(r.body.toBase64url().fromBase64url(), 'xoshiro128**', seed);
            r.body = crypto.xor(open, 'xoshiro128**', seed);
        }";
        assert!(matches!(on(code, Some(&big)), Ok(Said::On { body: Some(b), .. }) if b == big));
    }

    #[test]
    fn solo_toca_los_encabezados_que_cambiaron() {
        let mut h = HeaderMap::new();
        for (name, value) in [("set-cookie", "a=1"), ("set-cookie", "b=2"), ("x-a", "1")] {
            h.append(name, value.parse().unwrap());
        }
        let before = shown(&h, &[]);
        let mut after = before.clone();
        after.remove("x-a");
        after.insert("X-B".into(), json!(2));
        after.insert("content-length".into(), json!(9));
        apply(&mut h, &before, &after).unwrap();
        assert_eq!(h.get_all("set-cookie").iter().count(), 2);
        assert!(!h.contains_key("x-a") && !h.contains_key("content-length"));
        assert_eq!(h["x-b"], "2");
        after.insert("x-c".into(), json!("a\nb"));
        assert!(apply(&mut h, &before, &after).is_err());
    }

    #[test]
    fn los_secretos_son_de_cada_proyecto() {
        let dir = std::env::temp_dir().join(format!("waf-hooks-{}", std::process::id()));
        let secrets = Secrets::open(&dir, [].into_iter());
        secrets.set("a", "LLAVE", Some("uno")).unwrap();
        secrets.set("b", "OTRA", Some("dos")).unwrap();
        let scene = Scene {
            secrets: Arc::new(secrets),
            ..scene()
        };
        let read = |name: &str| {
            let code =
                format!("export const onRequest = () => respond(200, secrets.get('{name}'))");
            hooks(&code).request(scene.clone(), &asked("/"), None)
        };
        assert!(
            matches!(read("LLAVE"), Ok(Said::Reply(a, _)) if a.body.as_deref() == Some(b"uno"))
        );
        assert!(read("OTRA").is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
