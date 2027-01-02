use hyper::{Request, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    convert::Infallible, io::BufRead, net::IpAddr, process::ExitCode, sync::Arc, time::Duration,
};
use tokio::{net::TcpListener, time::timeout};
use waf::{
    alerts, cli, config, drain, engine::Engine, handoff, link, memory, proxy, rules, scripts,
    stats, store,
};

/// Al apagar, lo que se espera a que terminen las respuestas en curso.
const DRAIN: Duration = Duration::from_secs(30);
/// Lo mismo cuando ya hay otro recibiendo: nadie espera por este.
const LEAVE: Duration = Duration::from_secs(120);

/// Por qué se guarda.
#[derive(Clone, Copy, PartialEq)]
enum Why {
    Tick,
    Stop,
    /// Sigue otro proceso (`handoff.rs`)
    Hand,
}

#[derive(Clone, Copy)]
enum Door {
    Proxy,
    Check,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if !matches!(args[..], ["connect", _] | []) && !args[0].contains('.') {
        // `garita blocks | head`: que se cierre la salida no es un error
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    }
    if let Some(done) = cli::command(&args).await {
        return finish(done);
    }
    let result = match args[..] {
        ["version" | "--version"] => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        ["update"] => update(None),
        ["update", "--wait", wait] => update(Some(wait)),
        ["connect", _] if renamed() => Ok(()),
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
        [path] if path.contains('.') && renamed() => Ok(()),
        [path] if path.contains('.') => serve(path).await,
        _ => Err("No se entiende. Mira `garita help`".into()),
    };
    finish(result)
}

/// En `ps` y en `top` se ve el nombre con que se arrancó. El instalador deja `garita` al lado de `waf`: si está, sigue con
/// ese nombre, en el mismo proceso y con los mismos puertos abiertos, sin tocar el servicio. No vuelve si lo logra.
fn renamed() -> bool {
    use std::os::unix::process::CommandExt;
    let mut args = std::env::args_os();
    let Some(now) = args.next().map(std::path::PathBuf::from) else {
        return false;
    };
    let named = now.with_file_name("garita");
    if now.file_name() != Some("waf".as_ref()) || !now.is_absolute() || !named.is_file() {
        return false;
    }
    let e = std::process::Command::new(named).args(args).exec();
    // con el otro nombre funciona igual
    eprintln!("waf: garita: {e}");
    false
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
fn update(wait: Option<&str>) -> Result<(), String> {
    if let Some(wait) = wait {
        cli::patience(wait)?;
    }
    let mut bash = std::process::Command::new("bash");
    if let Some(wait) = wait {
        bash.env(cli::WAIT, wait);
    }
    let done = bash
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
    let mut listeners = tokio::task::JoinSet::new();
    // primero todos: si uno falla, este no alcanzó a recibir a nadie y lo que está en la fila lo toma el de antes
    let mut open = vec![];
    for (address, door) in doors {
        let listener = handoff::door(&address)
            .await
            .map_err(|e| format!("{address}: {e}"))?;
        open.push((address, listener, door));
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
    for (address, listener, door) in open {
        listeners.spawn(accept(address, listener, door, proxy.clone()));
    }
    if engine.config.cloud.is_some() {
        listeners.spawn(engine.reputation.clone().run());
    }
    println!(
        "{{\"level\":\"info\",\"msg\":\"waf listo\",\"apps\":{}}}",
        engine.config.apps.len()
    );

    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| e.to_string())?;
    handoff::ready();
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    let mut ticks = 0u64;
    loop {
        let why = tokio::select! {
            _ = tick.tick() => Why::Tick,
            () = handoff::asked() => Why::Hand,
            _ = terminate.recv() => Why::Stop,
            _ = tokio::signal::ctrl_c() => Why::Stop,
        };
        ticks += 1;
        // también al pasarle a otro: lee lo que este deje escrito
        let stop = why != Why::Tick;
        if why == Why::Hand {
            drain::pause();
        }
        if why == Why::Stop {
            // sin quien escuche, nginx manda lo nuevo directo a cada app mientras esto termina
            drain::close();
            let limit = tokio::time::Instant::now() + DRAIN;
            loop {
                // también la primera vez: lo que estaba en la fila apenas se está recibiendo
                tokio::time::sleep(Duration::from_millis(100)).await;
                if drain::left().0 == 0 || tokio::time::Instant::now() >= limit {
                    break;
                }
            }
            listeners.shutdown().await;
        }
        let audits = engine.store().take_audits();
        let audits = engine.activity.needed(audits);
        let captures = if audits.is_empty() {
            vec![]
        } else {
            engine.stats().activity(&audits)
        };
        // lo que el cloud corrige vale enseguida
        engine.geo.correct();
        let unsaved = {
            let mut store = engine.store();
            if ticks % 12 == 0 {
                store.sweep();
                engine.geo.refresh();
                engine.lists.refresh();
                engine.reputation.sweep();
                engine.kept.sweep();
                engine.fields.sweep();
            }
            store.take_unsaved()
        };
        if !stop {
            engine.learn();
        }
        engine.teach();
        let mail = alerts::due(&engine, store::now());
        let stats = (stop || ticks % 12 == 0).then(|| engine.stats().snapshot());
        let fields = (stop || ticks % 12 == 0)
            .then(|| engine.fields.unsaved())
            .flatten();
        let usage = (stop || ticks % 12 == 0)
            .then(|| engine.usage.unsaved(store::now()))
            .flatten();
        let findings = (stop || ticks % 12 == 0)
            .then(|| engine.findings.unsaved(store::now()))
            .flatten();
        let private = |app: &str| engine.config.apps.iter().any(|a| a.id == app && a.private);
        let kept = (stop || ticks % 12 == 0)
            .then(|| engine.kept.unsaved(private))
            .flatten();
        let saved = {
            let engine = engine.clone();
            tokio::task::spawn_blocking(move || {
                // primero los bloqueos: lo demás puede fallar sin quitar protección
                unsaved.save()?;
                if let Some((path, bytes)) = stats {
                    store::replace(&path, &bytes)?;
                }
                if let Some((path, bytes)) = kept {
                    memory::Memory::save(&path, &bytes)?;
                }
                for (path, bytes) in [fields, usage, findings].into_iter().flatten() {
                    store::replace(&path, &bytes)?;
                }
                if let Some(mail) = mail {
                    alerts::send(&engine.config.data_dir, store::now(), &mail)?;
                }
                engine.activity.save(captures)?;
                engine.honeypot.save(stop)?;
                engine.settle(stop)?;
                if stop {
                    engine.stats().save_recent()?;
                }
                Ok::<_, std::io::Error>(())
            })
        }
        .await;
        let kept = matches!(saved, Ok(Ok(())));
        if let Ok(Err(e)) = saved {
            eprintln!("{{\"level\":\"error\",\"msg\":\"no se guardó el estado: {e}\"}}");
        }
        if why == Why::Stop {
            return Ok(());
        }
        if why == Why::Hand {
            let path = path.to_string();
            if let Err(e) = engine.leave_turns() {
                eprintln!("{{\"level\":\"error\",\"msg\":\"no se pasaron los turnos: {e}\"}}");
            }
            let given = match kept {
                true => tokio::task::spawn_blocking(move || handoff::give(&path))
                    .await
                    .unwrap_or_else(|e| Err(e.to_string())),
                false => Err("no se guardó el estado".into()),
            };
            if let Err(e) = given {
                drain::resume();
                eprintln!(
                    "{}",
                    serde_json::json!({ "level": "error", "msg": format!("sigue el de antes: {e}") })
                );
                handoff::answer(Err(e));
                continue;
            }
            // desde aquí no se escribe nada: el estado es del otro
            listeners.shutdown().await;
            handoff::answer(Ok(()));
            let limit = tokio::time::Instant::now() + LEAVE;
            // un segundo al menos: systemd tiene que leer quién sigue antes de que este se vaya
            tokio::time::sleep(Duration::from_secs(1)).await;
            while drain::left() != (0, 0) && tokio::time::Instant::now() < limit {
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_millis(100)) => {}
                    _ = terminate.recv() => break,
                }
            }
            return Ok(());
        }
    }
}

/// Recibe mientras no se pida lo contrario (`drain.rs`).
async fn accept(address: String, first: TcpListener, door: Door, proxy: Arc<proxy::Proxy>) {
    let mut closed = drain::watch();
    let mut listener = Some(first);
    loop {
        let open = match listener.take() {
            Some(open) => open,
            None => match TcpListener::bind(&address).await {
                Ok(open) => {
                    handoff::opened(&address, &open);
                    open
                }
                Err(e) => {
                    eprintln!("{{\"level\":\"error\",\"msg\":\"{address}: {e}\"}}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            },
        };
        loop {
            let next = tokio::select! {
                _ = closed.wait_for(|closed| *closed) => break,
                next = open.accept() => next,
            };
            match next {
                Ok((stream, peer)) => serve_one(stream, peer.ip(), door, proxy.clone()),
                Err(e) => {
                    // sin descriptores libres: esperar en vez de girar en vacío
                    eprintln!("{{\"level\":\"error\",\"msg\":\"accept: {e}\"}}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
        if drain::keeps() {
            listener = Some(open);
            if closed.wait_for(|closed| !*closed).await.is_err() {
                return;
            }
            continue;
        }
        handoff::closed(&address);
        // las que ya estaban en la fila: cerrar con ellas adentro les corta la conexión
        while let Ok(Ok((stream, peer))) = timeout(Duration::from_millis(1), open.accept()).await {
            serve_one(stream, peer.ip(), door, proxy.clone());
        }
        drop(open);
        if closed.wait_for(|closed| !*closed).await.is_err() {
            return;
        }
    }
}

fn serve_one(stream: tokio::net::TcpStream, peer: IpAddr, door: Door, proxy: Arc<proxy::Proxy>) {
    let _ = stream.set_nodelay(true);
    let open = drain::Count::connection();
    let mut closed = drain::watch();
    tokio::spawn(async move {
        let _open = open;
        let begun = Arc::new(AtomicBool::new(false));
        let service = service_fn({
            let begun = begun.clone();
            move |req: Request<Incoming>| {
                begun.store(true, Ordering::Relaxed);
                let proxy = proxy.clone();
                async move {
                    Ok::<_, Infallible>(match door {
                        Door::Proxy => proxy.handle(req, peer).await,
                        Door::Check => proxy.consult(req, peer).await,
                    })
                }
            }
        });
        let connection = http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(75))
            .preserve_header_case(true)
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades();
        let mut connection = std::pin::pin!(connection);
        // la recién abierta alcanza a decir qué quiere antes de que se le cierre
        let end = async {
            closed.wait_for(|closed| *closed).await.ok();
            for _ in 0..100 {
                if begun.load(Ordering::Relaxed) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::select! {
            _ = connection.as_mut() => {}
            () = end => {
                // termina la solicitud en curso y cierra; una conexión quieta se cierra ya
                connection.as_mut().graceful_shutdown();
                let _ = connection.await;
            }
        }
    });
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
        if let Some(hit) = rules::inspect(uri, agent, &|r| !r.strict).or_else(|| {
            let from = quoted.get(3).and_then(|v| v.parse().ok())?;
            let headers = hyper::HeaderMap::from_iter([(hyper::header::REFERER, from)]);
            rules::inspect_headers(&headers, &|r| !r.strict)
        }) {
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
