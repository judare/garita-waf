//! `garita-cloud <garita.toml>`: el panel, y a donde se conectan los agentes (`src/cloud`).

use hyper::{Request, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{convert::Infallible, process::ExitCode, sync::Arc, time::Duration};
use tokio::net::TcpListener;
use waf::cloud::{Cloud, Config, catalog, server::Server};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args[..] {
        ["check", path] => Config::load(path).map(|_| println!("OK")),
        // lo mismo que al arrancar, sin atender a nadie: para probar la mudanza con una copia
        ["move", path] => Config::load(path)
            .and_then(Cloud::new)
            .map(|_| println!("OK")),
        ["flaw", path] => catalog::add(path).map(|said| println!("{said}")),
        ["flaws", path] => catalog::reseed(path).map(|said| println!("{said}")),
        [path] => serve(path).await,
        _ => Err("uso: garita-cloud <garita.toml> | garita-cloud check <garita.toml> | garita-cloud flaw <huella.json>".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("garita: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn serve(path: &str) -> Result<(), String> {
    let cloud = Arc::new(Cloud::new(Config::load(path)?)?);
    let address = cloud.config.listen.clone();
    let listener = TcpListener::bind(&address).await;
    let listener = listener.map_err(|e| format!("{address}: {e}"))?;
    let server = Arc::new(Server::new(cloud.clone()));
    println!("{{\"level\":\"info\",\"msg\":\"garita lista en {address}\"}}");
    let accept = tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let server = server.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| {
                    let server = server.clone();
                    async move { Ok::<_, Infallible>(server.handle(req, peer.ip()).await) }
                });
                let _ = http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(Duration::from_secs(75))
                    .serve_connection(TokioIo::new(stream), service)
                    .with_upgrades()
                    .await;
            });
        }
    });
    let term = tokio::signal::unix::SignalKind::terminate();
    let mut term = tokio::signal::unix::signal(term).map_err(|e| e.to_string())?;
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    loop {
        let stop = tokio::select! {
            _ = tick.tick() => false,
            _ = term.recv() => true,
            _ = tokio::signal::ctrl_c() => true,
        };
        if stop {
            accept.abort();
        }
        let cloud = cloud.clone();
        let _ = tokio::task::spawn_blocking(move || cloud.tick()).await;
        if stop {
            return Ok(());
        }
    }
}
