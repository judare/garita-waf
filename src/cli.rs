//! `garita …`: lo que un administrador hace en su servidor sin abrir el panel. Le pregunta al WAF por la misma puerta que
//! `waf connect` (`<data_dir>/panel.sock`): vale igual, y queda igual, que hacerlo en el panel. Sirve sin cloud.

use crate::{
    audit::Author,
    config::Config,
    ip,
    link::{self, ask},
    store::{DAY, HOUR, MINUTE, now},
};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    process::Command,
    time::{Duration, Instant},
};

const HELP: &str = "\
Garita: el WAF de este servidor. Casi todo pide sudo.

Ver
  garita status                    versión, conexión con el panel y cada proyecto
  garita attacks [texto]           los últimos ataques; el texto busca IP, ruta o regla
  garita blocks                    a quién se bloqueó, y hasta cuándo
  garita trusted                   las IP de confianza
  garita logs [-f]                 el registro; -f sigue mostrando lo nuevo

Decidir quién entra
  garita block <ip> [cuánto]       30m, 12h, 7d o forever; si no se dice, 24h
  garita unblock <ip>
  garita trust <ip> [nota]         entra sin revisión
  garita distrust <ip>
  garita import <proyecto> <archivo>
                                   trae de otro WAF los bloqueos y la confianza, con sus fechas; se puede repetir

Proyectos y servicio
  garita mode <proyecto> <modo>    block, deny (rechaza sin bloquear la IP), monitor (solo anota) u off
  garita script <proyecto> <archivo>
                                   su código: onRequest y onResponse; off lo quita
  garita secret set <proyecto> <NOMBRE>
                                   un secreto para ese código; el valor se pega o llega por la entrada
  garita secret list <proyecto>    solo los nombres
  garita secret remove <proyecto> <NOMBRE>
  garita memory <proyecto> [texto] lo que recuerda de cada IP, usuario, cliente o llave
  garita forget <proyecto> <dueño> como sale en memory: ip 1.2.3.4, key celular 300
  garita project add <archivo>     agrega o cambia un proyecto; reinicia el WAF
  garita project remove <id>       lo quita; reinicia el WAF
  garita check                     revisa la configuración sin aplicarla
  garita restart                   reinicia el WAF sin cortarle a nadie
  garita update                    pasa a la última versión; espera igual antes de reiniciar
  garita version

Opciones
  --wait <cuánto>                  si no se pudo sin cortar: lo que esperan restart y update, 2m si
                                   no se dice; al final corta lo que quede. Mientras, nada se revisa
  --app <proyecto>                 solo ese proyecto; si no, todos
  --json                           para scripts: status, attacks, blocks y trusted
  --config <archivo>               si no es /etc/waf/waf.toml";

const BAD: &str = "No se entiende. Mira `garita help`";

#[derive(Default)]
struct Options {
    app: Option<String>,
    json: bool,
    config: Option<String>,
    wait: Option<String>,
}

/// Saca las opciones; lo demás queda en su orden.
fn split(args: &[&str]) -> Result<(Vec<String>, Options), String> {
    let (mut words, mut options) = (vec![], Options::default());
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut value = || args.next().map(|v| v.to_string()).ok_or(BAD);
        match *arg {
            "--app" => options.app = Some(value()?),
            "--config" => options.config = Some(value()?),
            "--wait" => options.wait = Some(value()?),
            "--json" => options.json = true,
            "-f" => words.push("-f".into()),
            other if other.starts_with('-') => {
                return Err(format!("No existe la opción {other}. Mira `garita help`"));
            }
            other => words.push(other.into()),
        }
    }
    Ok((words, options))
}

/// `30m`, `12h`, `7d` en minutos; `None` es para siempre.
fn minutes(text: &str) -> Result<Option<u64>, String> {
    if text == "forever" {
        return Ok(None);
    }
    let bad = || format!("No se entiende cuánto: {text}. Como 30m, 12h, 7d o forever");
    let unit = text.chars().last().ok_or_else(bad)?;
    let each = match unit {
        'm' => 1,
        'h' => 60,
        'd' => 24 * 60,
        _ => return Err(bad()),
    };
    let n: u64 = text[..text.len() - 1].parse().map_err(|_| bad())?;
    // el WAF no guarda más de un año
    if n == 0 || n > 365 * 24 * 60 / each {
        return Err(format!("{text}: entre 1m y 365d, o forever"));
    }
    Ok(Some(n * each))
}

/// `12 min`, `3 h`, `5 d`
fn span(ms: u64) -> String {
    match ms {
        n if n < MINUTE => "menos de 1 min".into(),
        n if n < HOUR => format!("{} min", n / MINUTE),
        n if n < 2 * DAY => format!("{} h", n / HOUR),
        n => format!("{} d", n / DAY),
    }
}

/// Lo que llega de afuera puede traer órdenes para la terminal: sin caracteres de control.
fn clean(text: &str, max: usize) -> String {
    let mut out: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max)
        .collect();
    if text.chars().count() > max {
        out.push('…');
    }
    out
}

fn text<'a>(value: &'a Value, name: &str) -> &'a str {
    value[name].as_str().unwrap_or_default()
}

/// Columnas parejas; la última, tan larga como sea.
fn table(rows: &[Vec<String>]) {
    let columns = rows.first().map_or(0, Vec::len);
    let wide: Vec<usize> = (0..columns)
        .map(|i| rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0))
        .collect();
    for row in rows {
        let cells = row.iter().zip(&wide).map(|(c, w)| format!("{c:<w$}"));
        println!("{}", cells.collect::<Vec<_>>().join("  ").trim_end());
    }
}

fn run(program: &str, args: &[&str]) -> Result<(), String> {
    let done = Command::new(program).args(args).status();
    match done.map_err(|e| format!("{program}: {e}"))?.success() {
        true => Ok(()),
        false => Err(format!("{program} falló")),
    }
}

/// ¿Está prendido el servicio? `None` si aquí no hay systemd.
fn active(unit: &str) -> Option<bool> {
    let done = Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .status();
    done.ok().map(|s| s.success())
}

struct Waf {
    config: Config,
    apps: Vec<String>,
    options: Options,
}

impl Waf {
    async fn ask(&self, action: &str, body: Value) -> Result<Value, String> {
        reply(&self.config, action, body).await
    }

    /// Lo mismo en cada proyecto pedido, sin repetir lo que vale para todos.
    async fn each(&self, action: &str, list: &str, body: Value) -> Result<Vec<Value>, String> {
        let (mut all, mut seen) = (vec![], HashSet::new());
        for app in &self.apps {
            let mut body = body.clone();
            body["app"] = json!(app);
            for mut item in self.ask(action, body).await?[list]
                .as_array_mut()
                .map(std::mem::take)
                .unwrap_or_default()
            {
                if item["all"] != true {
                    item["app"] = json!(app);
                }
                if seen.insert(format!(
                    "{} {} {} {}",
                    item["id"], item["ip"], item["at"], item["app"]
                )) {
                    all.push(item);
                }
            }
        }
        all.sort_by_key(|i| std::cmp::Reverse(i["at"].as_u64()));
        Ok(all)
    }

    /// Quita `ip` de una lista. Dice si no estaba: escribir mal la IP no puede parecer que sirvió.
    async fn lift(&self, ip: &str, list: (&str, &str), action: &str) -> Result<(), String> {
        let net = net(ip)?;
        let mine = self.each(list.0, list.1, json!({})).await?;
        if !mine.iter().any(|i| text(i, "ip") == net) {
            return Err(format!("{net} no está en `garita {}`", list.0));
        }
        for app in &self.apps {
            self.ask(action, json!({ "app": app, "ip": net })).await?;
        }
        println!("Listo: {net}");
        Ok(())
    }

    fn whole(&self) -> bool {
        self.options.app.is_none()
    }

    fn place(&self) -> String {
        match &self.options.app {
            Some(app) => format!("en {app}"),
            None => "en todos los proyectos".into(),
        }
    }
}

fn net(ip: &str) -> Result<String, String> {
    let net = ip::parse_net(ip).ok_or(format!("{ip} no es una IP ni un rango"))?;
    Ok(ip::show(&net))
}

async fn reply(config: &Config, action: &str, body: Value) -> Result<Value, String> {
    // con sudo, quien lo corrió y no `root`
    let user = ["SUDO_USER", "USER"]
        .iter()
        .find_map(|v| std::env::var(v).ok());
    let author = Author {
        by: user.unwrap_or_else(|| "root".into()),
        via: "cli".into(),
        ip: "127.0.0.1".into(),
    };
    let sent = ask(&config.data_dir, action, body.to_string(), &author).await;
    let (status, body) = sent.map_err(|e| {
        let denied = e
            .downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
        if denied {
            "Falta permiso: córrelo con sudo".to_string()
        } else {
            "El WAF no contesta: ¿está prendido? Mira `garita logs`".into()
        }
    })?;
    let value: Value = serde_json::from_str(&body).map_err(|e| e.to_string())?;
    match status {
        200 => Ok(value),
        _ => Err(value["error"]
            .as_str()
            .unwrap_or("El WAF no lo aceptó")
            .into()),
    }
}

/// `None`: no es una orden de aquí.
pub async fn command(args: &[&str]) -> Option<Result<(), String>> {
    let known = [
        "help", "--help", "-h", "status", "attacks", "blocks", "trusted", "logs", "block",
        "unblock", "trust", "distrust", "mode", "project", "restart", "drain", "script", "secret",
        "memory", "forget", "import",
    ];
    match args.first() {
        None => {}
        Some(first) if known.contains(first) => {}
        // `garita check`, sin decir cuál archivo
        Some(&"check") if args.len() == 1 => {}
        _ => return None,
    }
    Some(work(args).await)
}

/// Por aquí le llega `--wait` al instalador.
pub const WAIT: &str = "GARITA_WAIT";

/// `90s`, `2m` o `1h`; `0` es no esperar.
pub fn patience(text: &str) -> Result<Duration, String> {
    let bad =
        || format!("No se entiende cuánto esperar: {text}. Como 90s, 2m, 1h, o 0 para no esperar");
    if text == "0" {
        return Ok(Duration::ZERO);
    }
    let each = match text.chars().last() {
        Some('s') => 1,
        Some('m') => 60,
        Some('h') => 3600,
        _ => return Err(bad()),
    };
    let n: u64 = text[..text.len() - 1].parse().map_err(|_| bad())?;
    let all = n.checked_mul(each).filter(|n| *n <= 12 * 3600);
    all.map(Duration::from_secs).ok_or_else(bad)
}

/// El WAF deja de recibir y se espera a que termine lo que tiene abierto; lo nuevo va directo de nginx a cada app. Si algo
/// no lo permite, lo dice y se sigue: reiniciar sin esperar es lo de siempre.
async fn empty(options: &Options) -> Result<(), String> {
    let said = options.wait.clone().or_else(|| std::env::var(WAIT).ok());
    let wait = patience(said.as_deref().unwrap_or("2m"))?;
    if wait.is_zero() {
        return Ok(());
    }
    let path = options.config.as_deref().unwrap_or("/etc/waf/waf.toml");
    let config = Config::load(path)?;
    let port = |address: &str| address.rsplit(':').next().and_then(|p| p.parse().ok());
    let ports: Vec<u16> = [&config.proxy_listen, &config.check_listen]
        .into_iter()
        .filter_map(|a| port(a))
        .collect();
    let nginx = Command::new("nginx").arg("-T").output();
    let fits = match nginx {
        Ok(out) if out.status.success() => {
            crate::drain::backed(&String::from_utf8_lossy(&out.stdout), &ports)
        }
        _ => Err("no se pudo leer la configuración de nginx".into()),
    };
    if let Err(why) = fits {
        println!("Reinicio sin esperar: {why}. Así nadie se queda sin servicio mientras tanto");
        return Ok(());
    }
    let limit = Instant::now() + wait;
    let mut last = String::new();
    loop {
        let Ok(left) = reply(&config, "drain", json!({ "on": true })).await else {
            println!("Reinicio sin esperar: la versión que está corriendo no sabe hacerlo");
            return Ok(());
        };
        let count = |name: &str| left[name].as_u64().unwrap_or_default();
        let (open, sockets) = (count("connections"), count("sockets"));
        if open + sockets == 0 {
            println!("Nada abierto");
            return Ok(());
        }
        let now = format!("Esperando: {open} en curso, {sockets} WebSocket");
        if now != last {
            println!("{now}");
            last = now;
        }
        if Instant::now() >= limit {
            println!("Pasó el tiempo: se corta lo que queda");
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

/// El WAF le pasa sus puertos a uno nuevo. `false` = aquí no se puede, y toca como siempre.
async fn handed(options: &Options) -> Result<bool, String> {
    let path = options.config.as_deref().unwrap_or("/etc/waf/waf.toml");
    let Ok(said) = reply(&Config::load(path)?, "handoff", json!({})).await else {
        // apagado, o de antes de que supiera
        return Ok(false);
    };
    if let Some(why) = said["failed"].as_str() {
        return Err(format!(
            "{why}: sigue el de antes, con lo de antes. Mira `garita logs`"
        ));
    }
    if let Some(why) = said["unable"].as_str() {
        println!("Sin pasar los puertos: {why}");
        return Ok(false);
    }
    Ok(true)
}

fn told(said: Value, done: &str) -> Result<(), String> {
    match said["why"].as_str() {
        Some(why) => Err(why.into()),
        None => {
            println!("{done}");
            Ok(())
        }
    }
}

/// El valor de un secreto: por la entrada, para que no quede en el historial de la terminal.
fn secret() -> Result<String, String> {
    use std::io::{IsTerminal, stdin};
    let shown = stdin().is_terminal();
    if shown {
        eprintln!("Pega el valor y da Enter:");
    }
    let mut value = String::new();
    let read = match shown {
        true => {
            let _ = run("stty", &["-echo"]);
            let read = stdin().read_line(&mut value);
            let _ = run("stty", &["echo"]);
            read
        }
        false => std::io::Read::read_to_string(&mut stdin(), &mut value),
    };
    read.map_err(|e| e.to_string())?;
    Ok(value.trim_end_matches(['\n', '\r']).into())
}

async fn script(config: &Config, app: &str, file: &str) -> Result<(), String> {
    let code = match file {
        "off" => String::new(),
        file => std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?,
    };
    let body = json!({ "app": app, "code": code, "on": true });
    let said = reply(config, "set-code", body).await?;
    if let Some(why) = said["fault"]["message"].as_str() {
        let line = said["fault"]["line"].as_u64();
        let line = line.map_or(String::new(), |n| format!("línea {n}: "));
        return Err(format!("No quedó puesto. {line}{why}"));
    }
    println!("{}", if code.is_empty() { "Quitado" } else { "Puesto" });
    Ok(())
}

fn memory(waf: &Waf, said: &Value) -> Result<(), String> {
    if waf.options.json {
        println!("{}", said["owners"]);
        return Ok(());
    }
    for shelf in said["owners"].as_array().into_iter().flatten() {
        println!(
            "{}",
            clean(shelf["owner"].as_str().unwrap_or_default(), 200)
        );
        for item in shelf["items"].as_array().into_iter().flatten() {
            let left = item["until"].as_u64().unwrap_or_default();
            println!(
                "  {}: {}, vence en {}",
                clean(item["name"].as_str().unwrap_or_default(), 100),
                clean(&item["value"].to_string(), 200),
                span(left.saturating_sub(now()))
            );
        }
    }
    Ok(())
}

async fn work(args: &[&str]) -> Result<(), String> {
    if args
        .first()
        .is_none_or(|a| matches!(*a, "help" | "--help" | "-h"))
    {
        println!("{HELP}");
        return Ok(());
    }
    let (words, options) = split(args)?;
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    // lo que no le pregunta nada al WAF: sirve aunque esté apagado
    match words[..] {
        ["logs"] => {
            return run(
                "journalctl",
                &["-u", "waf", "-u", "waf-cloud", "-n", "50", "--no-pager"],
            );
        }
        ["logs", "-f"] => {
            return run(
                "journalctl",
                &["-u", "waf", "-u", "waf-cloud", "-n", "50", "-f"],
            );
        }
        ["restart"] => {
            if handed(&options).await? {
                println!("Reiniciado, sin cortarle a nadie");
                return Ok(());
            }
            empty(&options).await?;
            run("systemctl", &["restart", "waf"])?;
            println!("Reiniciado");
            return Ok(());
        }
        // lo corre el instalador antes de reiniciar
        ["drain"] => return empty(&options).await,
        ["project", "add", file] => return run("/opt/waf/project.sh", &[file]),
        ["project", "remove", id] => return run("/opt/waf/project.sh", &["--remove", id]),
        _ => {}
    }
    let path = options.config.as_deref().unwrap_or("/etc/waf/waf.toml");
    let config = Config::load(path)?;
    if words == ["check"] {
        println!("OK: {} proyectos", config.apps.len());
        return Ok(());
    }
    let ids: Vec<String> = config.apps.iter().map(|a| a.id.clone()).collect();
    let real = |id: &str| match ids.iter().any(|i| i == id) {
        true => Ok(()),
        false => Err(format!("No existe {id}. Están: {}", ids.join(", "))),
    };
    if let Some(app) = &options.app {
        real(app)?;
    }
    let apps = options.app.clone().map_or(ids.clone(), |app| vec![app]);
    if apps.is_empty() {
        return Err("Aún no hay proyectos: garita project add <archivo.toml>".into());
    }
    let waf = Waf {
        config,
        apps,
        options,
    };
    match words[..] {
        ["status"] => status(&waf).await,
        ["attacks"] => attacks(&waf, "").await,
        ["attacks", q] => attacks(&waf, q).await,
        ["script", app, file] => {
            real(app)?;
            script(&waf.config, app, file).await
        }
        ["secret", "list", app] => {
            real(app)?;
            let said = reply(&waf.config, "code", json!({ "app": app })).await?;
            for name in said["secrets"].as_array().into_iter().flatten() {
                println!("{}", name.as_str().unwrap_or_default());
            }
            Ok(())
        }
        ["secret", "set", app, name] => {
            real(app)?;
            let value = secret()?;
            let body = json!({ "app": app, "name": name, "value": value });
            told(reply(&waf.config, "set-secret", body).await?, "Guardado")
        }
        ["secret", "remove", app, name] => {
            real(app)?;
            let body = json!({ "app": app, "name": name });
            told(reply(&waf.config, "set-secret", body).await?, "Quitado")
        }
        ["memory", app, ref q @ ..] => {
            real(app)?;
            let body = json!({ "app": app, "q": q.join(" ") });
            memory(&waf, &reply(&waf.config, "memory", body).await?)
        }
        ["forget", app, ref owner @ ..] if !owner.is_empty() => {
            real(app)?;
            let body = json!({ "app": app, "owner": owner.join(" ") });
            let said = reply(&waf.config, "forget", body).await?;
            if said["gone"] == 0 {
                return Err("No hay nada guardado con ese dueño".into());
            }
            println!("Olvidado");
            Ok(())
        }
        ["import", app, file] => {
            real(app)?;
            let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
            let mut body: Value =
                serde_json::from_str(&text).map_err(|e| format!("{file}: {e}"))?;
            let fields = body.as_object_mut().ok_or(BAD)?;
            fields.insert("app".into(), json!(app));
            let said = reply(&waf.config, "import", body).await?;
            if let Some(why) = said["failed"].as_str() {
                return Err(format!("No se trajo nada. {why}"));
            }
            println!(
                "Bloqueos: {} IP y {} cuentas\nDe confianza: {} IP y {} cuentas\nYa estaban: {}. Vencidos: {}",
                said["blocks"],
                said["accounts"],
                said["trusted"],
                said["trusted_accounts"],
                said["kept"],
                said["expired"]
            );
            for one in said["skipped"].as_array().into_iter().flatten() {
                println!("Por fuera: {}", one.as_str().unwrap_or_default());
            }
            Ok(())
        }
        ["blocks"] => blocks(&waf).await,
        ["trusted"] => trusted(&waf).await,
        ["block", ip] => block(&waf, ip, "24h").await,
        ["block", ip, time] => block(&waf, ip, time).await,
        ["unblock", ip] => waf.lift(ip, ("blocks", "blocks"), "unblock").await,
        ["distrust", ip] => waf.lift(ip, ("trusted", "trusted"), "distrust").await,
        ["trust", ip, ref note @ ..] => {
            let (net, app) = (net(ip)?, &waf.apps[0]);
            let note = note.join(" ");
            waf.ask(
                "trust",
                json!({ "app": app, "all": waf.whole(), "ip": net, "note": note }),
            )
            .await?;
            println!("{net} entra sin revisión {}", waf.place());
            Ok(())
        }
        ["mode", app, mode @ ("block" | "deny" | "monitor" | "off")] => {
            real(app)?;
            waf.ask("set-app", json!({ "id": app, "mode": mode }))
                .await?;
            println!("{app}: {mode}");
            Ok(())
        }
        _ => Err(BAD.into()),
    }
}

async fn block(waf: &Waf, ip: &str, time: &str) -> Result<(), String> {
    let (net, minutes) = (net(ip)?, minutes(time)?);
    let body = json!({ "app": waf.apps[0], "all": waf.whole(), "ip": net, "minutes": minutes, "note": "garita block" });
    waf.ask("block", body).await?;
    let until = minutes.map_or("hasta que la quites".into(), |_| format!("por {time}"));
    println!("{net} ya no entra {}, {until}", waf.place());
    Ok(())
}

async fn status(waf: &Waf) -> Result<(), String> {
    let mut v = waf.ask("apps", json!({})).await?;
    if let Some(list) = v["apps"].as_array_mut() {
        list.retain(|a| waf.apps.iter().any(|id| id == text(a, "id")));
    }
    let panel = match (&waf.config.cloud, active("waf-cloud")) {
        (None, _) => "sin panel".into(),
        (_, Some(false)) => "servicio apagado (sudo systemctl start waf-cloud)".into(),
        _ => link::state(&waf.config.data_dir).unwrap_or("sin conectar todavía".into()),
    };
    v["panel"] = json!(panel);
    if waf.options.json {
        println!("{v}");
        return Ok(());
    }
    println!("Garita {}", text(&v, "version"));
    println!("Panel: {panel}\n");
    let mut rows = vec![
        [
            "PROYECTO",
            "MODO",
            "SOLICITUDES 24 H",
            "DETENIDAS",
            "ATAQUES",
        ]
        .map(String::from)
        .to_vec(),
    ];
    for a in v["apps"].as_array().into_iter().flatten() {
        let day = &a["day"];
        rows.push(vec![
            text(a, "id").into(),
            text(a, "mode").into(),
            day["requests"].to_string(),
            day["stopped"].to_string(),
            day["attacks"].to_string(),
        ]);
    }
    table(&rows);
    Ok(())
}

/// Una lista, o que no hay.
fn show(waf: &Waf, list: &[Value], none: &str, head: &[&str], row: impl Fn(&Value) -> Vec<String>) {
    if waf.options.json {
        println!("{}", json!(list));
    } else if list.is_empty() {
        println!("{none}");
    } else {
        let mut rows = vec![head.iter().map(|h| h.to_string()).collect::<Vec<_>>()];
        rows.extend(list.iter().map(row));
        table(&rows);
    }
}

/// En qué proyecto vale.
fn scope(item: &Value) -> String {
    match item["all"] == true {
        true => "todos".into(),
        false => text(item, "app").into(),
    }
}

fn ago(item: &Value) -> String {
    span(now().saturating_sub(item["at"].as_u64().unwrap_or(0)))
}

async fn attacks(waf: &Waf, q: &str) -> Result<(), String> {
    let mut list = waf.each("events", "events", json!({ "q": q })).await?;
    list.truncate(30);
    let head = [
        "HACE",
        "PROYECTO",
        "IP",
        "PAÍS",
        "RESULTADO",
        "TIPO",
        "RUTA",
    ];
    show(waf, &list, "Sin ataques", &head, |e| {
        let done = match text(e, "action") {
            "blocked" => "bloqueada",
            "denied" => "rechazada",
            _ => "anotado",
        };
        let path = format!("{} {}", text(e, "method"), text(e, "path"));
        vec![
            ago(e),
            text(e, "app").into(),
            text(e, "ip").into(),
            text(&e["place"], "cc").into(),
            done.into(),
            clean(text(e, "kind"), 30),
            clean(&path, 90),
        ]
    });
    Ok(())
}

async fn blocks(waf: &Waf) -> Result<(), String> {
    let list = waf.each("blocks", "blocks", json!({})).await?;
    let head = ["IP", "VALE EN", "DESDE HACE", "LE QUEDA", "INTENTOS", "POR"];
    show(waf, &list, "Nadie está bloqueado", &head, |b| {
        let left = b["until"].as_u64();
        vec![
            text(b, "ip").into(),
            scope(b),
            ago(b),
            left.map_or("siempre".into(), |u| span(u.saturating_sub(now()))),
            b["hits"].to_string(),
            clean(&format!("{} {}", text(b, "kind"), text(b, "detail")), 80),
        ]
    });
    Ok(())
}

async fn trusted(waf: &Waf) -> Result<(), String> {
    let list = waf.each("trusted", "trusted", json!({})).await?;
    let head = ["IP", "VALE EN", "DESDE HACE", "NOTA"];
    show(waf, &list, "Ninguna IP es de confianza", &head, |t| {
        vec![
            text(t, "ip").into(),
            scope(t),
            ago(t),
            clean(text(t, "note"), 80),
        ]
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{clean, minutes, split};

    #[test]
    fn entiende_cuanto() {
        for (text, want) in [
            ("30m", Some(30)),
            ("12h", Some(720)),
            ("7d", Some(10_080)),
            ("365d", Some(525_600)),
            ("forever", None),
        ] {
            assert_eq!(minutes(text), Ok(want), "{text}");
        }
        for bad in [
            "",
            "0h",
            "5",
            "h",
            "-1h",
            "366d",
            "3 h",
            "7días",
            "99999999999999999999d",
        ] {
            assert!(minutes(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn separa_las_opciones() {
        let (words, o) = split(&["block", "--app", "tienda", "1.2.3.4", "--json", "2h"]).unwrap();
        assert_eq!(words, ["block", "1.2.3.4", "2h"]);
        assert!(o.json && o.app.as_deref() == Some("tienda"));
        assert!(split(&["blocks", "--app"]).is_err() && split(&["blocks", "--ap"]).is_err());
    }

    #[test]
    fn no_manda_ordenes_a_la_terminal() {
        assert_eq!(clean("/a\x1b[31m\nb", 90), "/a [31m b");
        assert_eq!(clean("ñandú", 3), "ñan…");
    }
}
