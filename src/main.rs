use hyper::{Request, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{
    convert::Infallible, io::BufRead, net::IpAddr, process::ExitCode, sync::Arc, time::Duration,
};
use tokio::{net::TcpListener, sync::watch};
use waf::{alerts, cli, config, engine::Engine, link, proxy, rules, scripts, stats, store};

/// Conexiones abiertas: al apagar se espera a que terminen (un deploy no corta una respuesta a medias).
static OPEN: AtomicUsize = AtomicUsize::new(0);
const DRAIN: Duration = Duration::from_secs(30);

#[derive(Clone, Copy)]
enum Door {
    Proxy,
    Check,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if let Some(done) = cli::command(&args).await {
        return finish(done);
    }
    let result = match args[..] {
        ["version" | "--version"] => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        ["update"] => update(),
        ["connect", path] => match config::Config::load(path) {
            Ok(config) => link::connect(&config).await,
            Err(e) => Err(e),
        },
        ["replay", path] => replay(path),
        ["bodies"] => bodies(),
        ["rule", path] => rule(path),
        ["check", path] => {
            config::Config::load(path).map(|c| println!("OK: {} proyectos", c.apps.len()))
        }
        ["remotes", path] => config::Config::load(path).map(|c| {
            for app in c.remotes() {
                println!("{} {}", app.ip(), app.port());
            }
        }),
        [path] if path.contains('.') => serve(path).await,
        _ => Err("No se entiende. Mira `garita help`".into()),
    };
    finish(result)
}

fn finish(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("waf: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Lo hace el instalador de la versión nueva, que sabe volver atrás si no arranca.
fn update() -> Result<(), String> {
    let done = std::process::Command::new("bash")
        .args(["-c", include_str!("update.sh")])
        .env("GARITA_NOW", env!("CARGO_PKG_VERSION"))
        .status()
        .map_err(|e| format!("bash: {e}"))?;
    if done.success() {
        Ok(())
    } else {
        Err("no se actualizó".into())
    }
}

async fn serve(path: &str) -> Result<(), String> {
    let config = config::Config::load(path)?;
    let store = store::Store::open(&config.data_dir)?;
    let stats = stats::Stats::open(&config.data_dir);
    let doors = [
        (config.proxy_listen.clone(), Door::Proxy),
        (config.check_listen.clone(), Door::Check),
    ];
    let engine = Arc::new(Engine::new(config, store, stats));
    let proxy = Arc::new(proxy::Proxy::new(engine.clone()));
    let (stopping, stopped) = watch::channel(false);
    let mut listeners = tokio::task::JoinSet::new();
    for (address, door) in doors {
        let listener = TcpListener::bind(&address)
            .await
            .map_err(|e| format!("{address}: {e}"))?;
        listeners.spawn(accept(listener, door, proxy.clone(), stopped.clone()));
    }
    // también sin cloud: por ahí pregunta `garita status` y lo demás de `cli.rs`
    match link::panel(engine.clone()) {
        Ok(panel) => drop(listeners.spawn(panel)),
        Err(e) if engine.config.cloud.is_some() => return Err(e),
        // proteger va primero
        Err(e) => eprintln!(
            "{}",
            serde_json::json!({ "level": "error", "msg": format!("sin `garita …`: {e}") })
        ),
    }
    println!(
        "{{\"level\":\"info\",\"msg\":\"waf listo\",\"apps\":{}}}",
        engine.config.apps.len()
    );

    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| e.to_string())?;
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    let mut ticks = 0u64;
    loop {
        let stop = tokio::select! {
            _ = tick.tick() => false,
            _ = terminate.recv() => true,
            _ = tokio::signal::ctrl_c() => true,
        };
        ticks += 1;
        if stop {
            // sin quien escuche, nginx manda lo nuevo directo a cada app mientras esto termina
            listeners.shutdown().await;
            let _ = stopping.send(true);
            let limit = tokio::time::Instant::now() + DRAIN;
            while OPEN.load(Ordering::Relaxed) > 0 && tokio::time::Instant::now() < limit {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        let audits = engine.store().take_audits();
        let audits = engine.activity.needed(audits);
        let captures = if audits.is_empty() {
            vec![]
        } else {
            engine.stats().activity(&audits)
        };
        let unsaved = {
            let mut store = engine.store();
            if ticks % 12 == 0 {
                store.sweep();
                engine.geo.refresh();
                engine.lists.refresh();
            }
            store.take_unsaved()
        };
        let mail = alerts::due(&engine, store::now());
        let stats = (stop || ticks % 12 == 0).then(|| engine.stats().snapshot());
        let saved = {
            let engine = engine.clone();
            tokio::task::spawn_blocking(move || {
                // primero los bloqueos: lo demás puede fallar sin quitar protección
                unsaved.save()?;
                if let Some((path, bytes)) = stats {
                    store::replace(&path, &bytes)?;
                }
                if let Some(mail) = mail {
                    alerts::send(&engine.config.data_dir, store::now(), &mail)?;
                }
                engine.activity.save(captures)?;
                if stop {
                    engine.stats().save_recent()?;
                }
                Ok::<_, std::io::Error>(())
            })
        }
        .await;
        if let Ok(Err(e)) = saved {
            eprintln!("{{\"level\":\"error\",\"msg\":\"no se guardó el estado: {e}\"}}");
        }
        if stop {
            return Ok(());
        }
    }
}

async fn accept(
    listener: TcpListener,
    door: Door,
    proxy: Arc<proxy::Proxy>,
    stopping: watch::Receiver<bool>,
) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(ok) => ok,
            Err(e) => {
                // sin descriptores libres: esperar en vez de girar en vacío
                eprintln!("{{\"level\":\"error\",\"msg\":\"accept: {e}\"}}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let peer: IpAddr = peer.ip();
        let (proxy, mut stopping) = (proxy.clone(), stopping.clone());
        OPEN.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            let _open = Open;
            let service = service_fn(move |req: Request<Incoming>| {
                let proxy = proxy.clone();
                async move {
                    Ok::<_, Infallible>(match door {
                        Door::Proxy => proxy.handle(req, peer).await,
                        Door::Check => proxy.consult(&req, peer),
                    })
                }
            });
            let connection = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(75))
                .preserve_header_case(true)
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades();
            let mut connection = std::pin::pin!(connection);
            tokio::select! {
                _ = connection.as_mut() => {}
                () = async { stopping.wait_for(|stop| *stop).await.ok(); } => {
                    // termina la solicitud en curso y cierra; una conexión quieta se cierra ya
                    connection.as_mut().graceful_shutdown();
                    let _ = connection.await;
                }
            }
        });
    }
}

/// Resta la conexión aunque su tarea falle.
struct Open;
impl Drop for Open {
    fn drop(&mut self) {
        OPEN.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Pasa un `access.log` de nginx (formato combined) por las reglas y dice qué habría detectado: para ver los falsos
/// positivos de un proyecto antes de ponerlo a bloquear. No toca el estado.
/// Prueba una regla propia con casos escritos a mano (`docs/reglas-propias.md`).
fn rule(path: &str) -> Result<(), String> {
    use serde_json::{Value, json};
    let code = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let mut cases = vec![];
    for (i, line) in std::io::stdin().lines().map_while(Result::ok).enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let given: serde_json::Map<String, Value> =
            serde_json::from_str(&line).map_err(|e| format!("caso {}: {e}", i + 1))?;
        let mut case = json!({ "method": "GET", "url": "/", "headers": {}, "body": null, "ip": "203.0.113.7", "country": "CO", "city": null, "vpn": false, "tor": false, "device": "Computador", "bot": null, "requests": 1, "user": null, "session": null });
        for (name, value) in given {
            if name != "expect" && case.get(&name).is_none() {
                return Err(format!("caso {}: `{name}` no existe", i + 1));
            }
            case[name] = value;
        }
        cases.push(case);
    }
    let said = scripts::rehearse(&code, &cases, Duration::from_secs(10)).map_err(|f| {
        let line = f.line.map_or(String::new(), |l| format!("línea {l}: "));
        format!("{line}{}", f.message)
    })?;
    let mut wrong = 0;
    for (case, said) in cases.iter().zip(said) {
        let (got, why) = match said {
            Ok(None) => ("pass".to_string(), String::new()),
            Ok(Some((act, reason))) => (format!("{act:?}").to_lowercase(), reason),
            Err(fault) => ("error".to_string(), fault.message),
        };
        let bad = got == "error" || case["expect"].as_str().is_some_and(|e| e != got);
        wrong += usize::from(bad);
        let mark = if bad { "MAL" } else { "ok " };
        let text = |v: &Value| v.as_str().unwrap_or("").to_string();
        println!(
            "{mark} {got}\t{} {}\t{why}",
            text(&case["method"]),
            text(&case["url"])
        );
    }
    if wrong > 0 {
        return Err(format!("{wrong} de {} no dieron lo esperado", cases.len()));
    }
    Ok(())
}

/// Textos reales, uno por línea: cuántos daría por ataque cada regla. No muestra ningún texto.
fn bodies() -> Result<(), String> {
    let (mut total, mut hits) = (0u64, std::collections::BTreeMap::<&str, u64>::new());
    for line in std::io::stdin().lock().split(b'\n').map_while(Result::ok) {
        total += 1;
        if let Some(hit) = rules::inspect_body(&String::from_utf8_lossy(&line), false, &|_| true) {
            *hits.entry(hit.rule.id).or_default() += 1;
        }
    }
    println!("{total} textos, {} detectados", hits.values().sum::<u64>());
    for (rule, n) in hits {
        println!("{n}\t{rule}");
    }
    Ok(())
}

fn replay(path: &str) -> Result<(), String> {
    config::Config::load(path)?;
    let (mut total, mut hits) = (
        0u64,
        std::collections::BTreeMap::<(String, String, String), u64>::new(),
    );
    for line in std::io::stdin().lock().split(b'\n').map_while(Result::ok) {
        let line = String::from_utf8_lossy(&line);
        let quoted: Vec<&str> = line.split('"').collect();
        let (Some(request), Some(rest)) = (quoted.get(1), quoted.get(2)) else {
            continue;
        };
        let Some(uri) = request.split(' ').nth(1) else {
            continue;
        };
        total += 1;
        let agent = quoted.get(5).copied().unwrap_or("");
        if let Some(hit) = rules::inspect(uri, agent, &|r| !r.strict) {
            let status = rest.trim().split(' ').next().unwrap_or("").to_string();
            let what = if hit.rule.kind == rules::Kind::Probe {
                uri.split('?').next().unwrap_or("").into()
            } else {
                hit.sample
            };
            *hits.entry((status, hit.rule.id.into(), what)).or_default() += 1;
        }
    }
    println!(
        "{total} peticiones, {} detectadas",
        hits.values().sum::<u64>()
    );
    for ((status, rule, what), n) in hits {
        println!("{status}\t{n}\t{rule}\t{what}");
    }
    Ok(())
}
