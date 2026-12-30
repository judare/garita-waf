//! Reglas propias en JavaScript (QuickJS). Cada una es el cuerpo de una función que recibe `request` y puede devolver
//! `block("motivo")`, `ban("motivo")`, `log("motivo")` o `true` (= `block`). No ven red ni disco, y de otras peticiones
//! solo lo que guardaron en `memory`. Tienen tope de tiempo y memoria: una que falla o se demora se anota y la petición
//! sigue.

use crate::{
    config::Mode,
    store::{Custom, now},
    tools::{self, Scene},
};
use regex::Regex;
use rquickjs::{CatchResultExt, CaughtError, Context, Ctx, Function, Object, Persistent, Runtime};
use serde::Serialize;
use serde_json::Value;
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    sync::{
        Arc, LazyLock, Mutex, MutexGuard, PoisonError, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

/// Para todas las reglas de una petición.
const TIME: Duration = Duration::from_millis(10);
const MEMORY: usize = 16 << 20;
const STACK: usize = 256 << 10;

/// `build` arma lo que ve la regla y `run` la corre y resume lo que devolvió.
const PRELUDE: &str = r#"(() => {
  const act = (action) => (reason) => ({ action, reason: reason === undefined ? '' : String(reason) })
  const [block, ban, log] = [act('block'), act('ban'), act('log')]
  const text = (s) => { try { return decodeURIComponent(s.replaceAll('+', ' ')) } catch { return s } }
  const pairs = (s) => {
    const out = {}
    for (const part of (s || '').split('&')) {
      if (!part) continue
      const i = part.indexOf('=')
      out[text(i < 0 ? part : part.slice(0, i))] = i < 0 ? '' : text(part.slice(i + 1))
    }
    return out
  }
  const build = (raw) => {
    const r = JSON.parse(raw)
    const at = r.url.indexOf('?')
    r.path = at < 0 ? r.url : r.url.slice(0, at)
    r.query = Object.freeze(pairs(at < 0 ? '' : r.url.slice(at + 1)))
    r.userAgent = r.headers['user-agent'] || ''
    Object.freeze(r.headers)
    if (r.user) Object.freeze(r.user)
    let data
    Object.defineProperty(r, 'data', { enumerable: true, get() {
      if (data === undefined) {
        const form = (r.headers['content-type'] || '').includes('x-www-form-urlencoded')
        try { data = r.body === null ? null : form ? pairs(r.body) : JSON.parse(r.body) } catch { data = null }
      }
      return data
    } })
    return Object.freeze(r)
  }
  const run = (rule, request) => {
    const out = rule(request, block, ban, log)
    if (out === true) return 'block\n'
    return out && ['block', 'ban', 'log'].includes(out.action) ? out.action + '\n' + out.reason : ''
  }
  return { build, run }
})()"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Act {
    /// Rechazar
    Block,
    /// Rechazar y bloquear la IP
    Ban,
    /// Dejar pasar y anotar
    Log,
}

/// Lo que dijo una regla.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    pub name: String,
    pub act: Act,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Fault {
    pub message: String,
    pub line: Option<u32>,
}

/// Cómo ha fallado una regla desde que se guardó.
#[derive(Debug, Clone, Serialize)]
pub struct Failing {
    pub count: u64,
    pub at: u64,
    #[serde(flatten)]
    pub last: Fault,
}

struct Rule {
    id: String,
    name: String,
    code: String,
    mode: Mode,
    /// Mira el cuerpo: solo se puede correr cuando ya llegó
    body: bool,
    /// Vale también para los de confianza. Corre al final, como las que miran el cuerpo: antes, ellos no se revisan
    trusted: bool,
}

/// Las reglas de un proyecto que no están apagadas.
#[derive(Default)]
pub struct Set {
    version: u64,
    rules: Vec<Rule>,
}

impl Set {
    /// ¿Alguna mira el cuerpo (`true`) o no lo mira (`false`)?
    pub fn any(&self, body: bool) -> bool {
        self.rules.iter().any(|r| r.body == body)
    }

    /// ¿Alguna vale también para los de confianza?
    pub fn for_friends(&self) -> bool {
        self.rules.iter().any(|r| r.trusted)
    }
}

/// Una sola cuenta: con ella cada hilo sabe si lo que compiló sigue al día.
static VERSION: AtomicU64 = AtomicU64::new(1);

#[derive(Default)]
pub struct Scripts {
    sets: RwLock<HashMap<String, Arc<Set>>>,
    failing: Mutex<HashMap<String, Failing>>,
}

thread_local! {
    static DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
    static ENGINE: RefCell<Option<Js>> = const { RefCell::new(None) };
}

type Kept = Persistent<Function<'static>>;

/// El orden importa: lo guardado se suelta antes que su contexto, y todo antes que el motor.
struct Loaded {
    version: u64,
    build: Kept,
    run: Kept,
    rules: Vec<Result<Kept, Fault>>,
    context: Context,
}

struct Js {
    loaded: HashMap<String, Loaded>,
    runtime: Runtime,
}

fn plain(message: impl Into<String>) -> Fault {
    Fault {
        message: message.into(),
        line: None,
    }
}

fn fault(error: CaughtError) -> Fault {
    static LINE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r":(\d+):\d+").expect("expresión válida"));
    if DEADLINE.get().is_some_and(|t| Instant::now() > t) {
        return plain("Se demoró demasiado");
    }
    match error {
        CaughtError::Exception(e) => Fault {
            message: e.message().unwrap_or_else(|| "Error".into()),
            // el código empieza en la segunda línea: la primera es la función que lo envuelve
            line: e.stack().and_then(|s| {
                let at: u32 = LINE.captures(&s)?[1].parse().ok()?;
                Some(at.saturating_sub(1).max(1))
            }),
        },
        CaughtError::Value(v) => plain(
            v.as_string()
                .and_then(|s| s.to_string().ok())
                .unwrap_or_else(|| "Lanzó un error".into()),
        ),
        CaughtError::Error(e) => plain(e.to_string()),
    }
}

fn compile<'js>(ctx: &Ctx<'js>, code: &str) -> Result<Function<'js>, Fault> {
    // lo que falta por cerrar se nota después del código: se señala su última línea
    let last = code.trim_end().lines().count().max(1) as u32;
    let source = format!("(function (request, block, ban, log) {{ 'use strict';\n{code}\n}})");
    ctx.eval::<Function, _>(source).catch(ctx).map_err(|e| {
        let mut wrong = fault(e);
        wrong.line = wrong.line.map(|l| l.min(last));
        wrong
    })
}

fn load(runtime: &Runtime, version: u64, codes: &[&str]) -> Result<Loaded, Fault> {
    let context = Context::full(runtime).map_err(|e| plain(e.to_string()))?;
    let (build, run, rules) = context.with(|ctx| {
        let own: Object = tools::install(&ctx).catch(&ctx).map_err(fault)?;
        let memory: Object = own.get("memory").catch(&ctx).map_err(fault)?;
        (ctx.globals().set("memory", memory).catch(&ctx)).map_err(fault)?;
        let tools: Object = ctx.eval(PRELUDE).catch(&ctx).map_err(fault)?;
        let tool = |name: &str| -> Result<Kept, Fault> {
            let f: Function = tools.get(name).catch(&ctx).map_err(fault)?;
            Ok(Persistent::save(&ctx, f))
        };
        let rules = codes
            .iter()
            .map(|c| compile(&ctx, c).map(|f| Persistent::save(&ctx, f)))
            .collect();
        Ok::<_, Fault>((tool("build")?, tool("run")?, rules))
    })?;
    Ok(Loaded {
        version,
        build,
        run,
        rules,
        context,
    })
}

fn runtime() -> Result<Runtime, Fault> {
    let runtime = Runtime::new().map_err(|e| plain(e.to_string()))?;
    runtime.set_memory_limit(MEMORY);
    runtime.set_max_stack_size(STACK);
    runtime.set_interrupt_handler(Some(Box::new(|| {
        DEADLINE.get().is_some_and(|t| Instant::now() > t)
    })));
    Ok(runtime)
}

impl Loaded {
    /// Corre las que pidan sobre una petición, hasta la primera que rechace.
    fn play(
        &self,
        raw: &str,
        // cuál, y con qué nombre se anota lo que se demora
        which: impl Iterator<Item = (usize, String)>,
        mut each: impl FnMut(usize, Result<Option<(Act, String)>, Fault>) -> bool,
    ) {
        self.context.with(|ctx| {
            let restore = |f: &Kept| f.clone().restore(&ctx).catch(&ctx).map_err(fault);
            let tools = restore(&self.build).and_then(|build| {
                let request: Object = build.call((raw,)).catch(&ctx).map_err(fault)?;
                Ok((request, restore(&self.run)?))
            });
            for (i, key) in which {
                let said = crate::cost::timed(key, || {
                    let (request, run) = tools.as_ref().map_err(Clone::clone)?;
                    let rule = restore(self.rules[i].as_ref().map_err(Clone::clone)?)?;
                    let out: String = run
                        .call((rule, request.clone()))
                        .catch(&ctx)
                        .map_err(fault)?;
                    Ok(out.split_once('\n').map(|(act, reason)| {
                        let act = match act {
                            "ban" => Act::Ban,
                            "log" => Act::Log,
                            _ => Act::Block,
                        };
                        (act, reason.to_string())
                    }))
                });
                if !each(i, said) {
                    break;
                }
            }
        });
    }
}

/// ¿Está bien escrita?
pub fn check(code: &str) -> Result<(), Fault> {
    DEADLINE.set(Some(Instant::now() + TIME * 10));
    let checked = runtime().and_then(|rt| {
        let mut loaded = load(&rt, 0, &[code])?;
        loaded.rules.remove(0).map(|_| ())
    });
    DEADLINE.set(None);
    checked
}

/// Prueba un código contra peticiones que ya pasaron. Devuelve lo que diría de cada una.
pub fn rehearse(
    code: &str,
    requests: &[Value],
    total: Duration,
) -> Result<Vec<Result<Option<(Act, String)>, Fault>>, Fault> {
    check(code)?;
    let runtime = runtime()?;
    let loaded = load(&runtime, 0, &[code])?;
    let end = Instant::now() + total;
    let mut out = Vec::with_capacity(requests.len());
    // la suya, que se bota al terminar: probar no cambia lo que recuerda el proyecto
    let memory = Arc::default();
    for request in requests {
        if Instant::now() > end {
            break;
        }
        let id = |name: &str| match &request["user"][name] {
            Value::Null => None,
            Value::String(id) => Some(id.clone()),
            id => Some(id.to_string()),
        };
        tools::enter(Scene {
            ip: request["ip"].as_str().unwrap_or_default().into(),
            user: id("userId"),
            client: id("customerId"),
            memory: Arc::clone(&memory),
            ..Scene::default()
        });
        DEADLINE.set(Some(Instant::now() + TIME));
        loaded.play(
            &request.to_string(),
            [(0, String::new())].into_iter(),
            |_, said| {
                out.push(said);
                true
            },
        );
    }
    DEADLINE.set(None);
    tools::leave();
    Ok(out)
}

impl Scripts {
    fn failing(&self) -> MutexGuard<'_, HashMap<String, Failing>> {
        self.failing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Pone las reglas de un proyecto. Cada hilo las vuelve a compilar en su siguiente petición.
    pub fn set(&self, app: &str, list: &[Custom]) {
        static BODY: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"\b(?:body|data)\b").expect("expresión válida"));
        let rules = list
            .iter()
            .filter(|c| c.mode != Mode::Off)
            .map(|c| Rule {
                id: c.id.clone(),
                name: c.name.clone(),
                code: c.code.clone(),
                mode: c.mode,
                body: c.trusted || BODY.is_match(&c.code),
                trusted: c.trusted,
            })
            .collect();
        let version = VERSION.fetch_add(1, Ordering::Relaxed);
        let mut sets = self.sets.write().unwrap_or_else(PoisonError::into_inner);
        sets.insert(app.into(), Arc::new(Set { version, rules }));
    }

    pub fn of(&self, app: &str) -> Option<Arc<Set>> {
        let sets = self.sets.read().unwrap_or_else(PoisonError::into_inner);
        sets.get(app).filter(|s| !s.rules.is_empty()).cloned()
    }

    pub fn failure(&self, id: &str) -> Option<Failing> {
        self.failing().get(id).cloned()
    }

    /// Se guardó de nuevo o se borró: sus errores ya no dicen nada.
    pub fn forgive(&self, id: &str) {
        self.failing().remove(id);
    }

    /// Corre las reglas que miran el cuerpo (`body = Some(true)`), las que no, o todas (`None`). A un amigo, solo las que
    /// también son para él.
    pub fn run(
        &self,
        scene: Scene,
        set: &Set,
        body: Option<bool>,
        friend: bool,
        request: &Value,
    ) -> Vec<Said> {
        let app = &scene.app.clone();
        let wanted: Vec<usize> = (0..set.rules.len())
            .filter(|i| body.is_none_or(|b| set.rules[*i].body == b))
            .filter(|i| !friend || set.rules[*i].trusted)
            .collect();
        if wanted.is_empty() {
            return vec![];
        }
        let mut said = vec![];
        tools::enter(scene);
        DEADLINE.set(Some(Instant::now() + TIME));
        let done = ENGINE.with_borrow_mut(|engine| {
            let js = match engine {
                Some(js) => js,
                None => engine.insert(Js {
                    loaded: HashMap::new(),
                    runtime: runtime()?,
                }),
            };
            if js.loaded.get(app).is_none_or(|l| l.version != set.version) {
                // compilar pasa una vez por hilo: no le quita tiempo a la petición
                DEADLINE.set(Some(Instant::now() + TIME * 10));
                let codes: Vec<&str> = set.rules.iter().map(|r| r.code.as_str()).collect();
                let loaded = load(&js.runtime, set.version, &codes)?;
                js.loaded.insert(app.into(), loaded);
                DEADLINE.set(Some(Instant::now() + TIME));
            }
            let which = wanted
                .iter()
                .map(|i| (*i, format!("custom:{}", set.rules[*i].id)));
            js.loaded[app].play(&request.to_string(), which, |i, result| {
                let rule = &set.rules[i];
                match result {
                    Ok(None) => true,
                    Ok(Some((act, reason))) => {
                        let act = match rule.mode {
                            Mode::Monitor => Act::Log,
                            Mode::Deny if act == Act::Ban => Act::Block,
                            _ => act,
                        };
                        said.push(Said {
                            name: rule.name.clone(),
                            act,
                            reason: crate::stats::clip(&reason, 120),
                        });
                        act == Act::Log
                    }
                    Err(last) => {
                        self.failed(&rule.id, last);
                        true
                    }
                }
            });
            Ok::<_, Fault>(())
        });
        DEADLINE.set(None);
        if let Err(last) = done {
            for i in wanted {
                self.failed(&set.rules[i].id, last.clone());
            }
        }
        said
    }

    fn failed(&self, id: &str, last: Fault) {
        let mut failing = self.failing();
        let count = failing.get(id).map_or(0, |f| f.count) + 1;
        failing.insert(
            id.into(),
            Failing {
                count,
                at: now(),
                last,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn request(url: &str, body: Option<&str>) -> Value {
        json!({ "ip": "1.1.1.1", "country": "CO", "vpn": false, "method": "POST", "url": url, "headers": { "user-agent": "x", "content-type": "application/json" }, "body": body })
    }

    fn try_one(code: &str, r: Value) -> Result<Option<(Act, String)>, Fault> {
        rehearse(code, &[r], Duration::from_secs(2))
            .unwrap()
            .remove(0)
    }

    #[test]
    fn decide() {
        let r = || request("/a/b?x=1&y=dos+tres", Some(r#"{"monto": 500}"#));
        for (code, want) in [
            (
                "return request.path === '/a/b'",
                Some((Act::Block, String::new())),
            ),
            (
                "if (request.query.y === 'dos tres') return ban('y')",
                Some((Act::Ban, "y".into())),
            ),
            (
                "if (request.data.monto > 100) return log(request.data.monto)",
                Some((Act::Log, "500".into())),
            ),
            ("if (request.country === 'RU') return block()", None),
            ("return { hola: 1 }", None),
        ] {
            assert_eq!(try_one(code, r()), Ok(want), "{code}");
        }
        assert_eq!(
            try_one("return request.data === null", request("/", None)),
            Ok(Some((Act::Block, String::new())))
        );
    }

    #[test]
    fn errores_con_su_linea() {
        assert_eq!(
            check("const a = 1\nreturn a +* 2").unwrap_err().line,
            Some(2)
        );
        let e = try_one("\n\nreturn request.headers.nada.length", request("/", None)).unwrap_err();
        assert_eq!(e.line, Some(3), "{e:?}");
    }

    #[test]
    fn con_tope() {
        let r = || request("/", None);
        let started = Instant::now();
        for code in [
            "while (true) {}",
            "try { while (true) {} } catch { return true }",
            "return /^(a+)+$/.test('a'.repeat(40) + 'b')",
            "const a = []; while (true) a.push('x'.repeat(1e6) + a.length)",
            "const f = () => f(); return f()",
            "return 'x'.repeat(1e9).length > 1",
        ] {
            assert!(try_one(code, r()).is_err(), "{code}");
        }
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn guarda_y_cambia() {
        let s = Scripts::default();
        let rule = |code: &str, mode| Custom {
            id: "1".into(),
            name: "Mía".into(),
            code: code.into(),
            conditions: Value::Null,
            mode,
            trusted: false,
            at: 0,
        };
        let run = |body| {
            let set = s.of("a").unwrap();
            let scene = Scene {
                app: "a".into(),
                ..Scene::default()
            };
            s.run(scene, &set, body, false, &request("/", Some("{}")))
        };
        s.set("a", &[rule("return block('uno')", Mode::Block)]);
        assert_eq!(run(Some(false))[0].reason, "uno");
        assert!(run(Some(true)).is_empty());
        s.set("a", &[rule("return ban(request.body)", Mode::Monitor)]);
        assert!(run(Some(false)).is_empty());
        assert_eq!(run(Some(true))[0].act, Act::Log);
        s.set("a", &[rule("nada()", Mode::Block)]);
        run(None);
        run(None);
        assert_eq!(s.failure("1").unwrap().count, 2);
        s.set("a", &[rule("return true", Mode::Off)]);
        assert!(s.of("a").is_none());
    }
}
