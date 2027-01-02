//! Los correos: avisos de ataques, y los códigos para confirmar una cuenta o cambiar su contraseña. Salen con Resend.

use crate::{
    alerts::{Alert, Ban, Hit, Level, Line},
    rules,
    store::Action,
};
use serde_json::{Value, json};
use std::time::Duration;

pub struct Mailer {
    pub from: String,
    key: String,
    url: String,
    agent: ureq::Agent,
}

impl Mailer {
    pub fn new(from: String, key: String, url: String) -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(20)))
            .http_status_as_error(false);
        Self {
            from,
            key,
            url,
            agent: config.build().into(),
        }
    }

    /// Lo manda, insistiendo un poco. Con el mismo `once` llega una sola vez. Bloquea: se llama desde un hilo aparte.
    pub fn send(&self, mail: &Value, once: &str) -> Result<(), String> {
        let mut last = String::new();
        for wait in [0, 2, 10] {
            std::thread::sleep(Duration::from_secs(wait));
            let sent = self
                .agent
                .post(&self.url)
                .header("authorization", format!("Bearer {}", self.key))
                .header("content-type", "application/json")
                // si la respuesta se perdió, no llega dos veces
                .header("idempotency-key", once)
                .send(mail.to_string());
            match sent {
                Ok(res) if res.status().is_success() => return Ok(()),
                Ok(mut res) => {
                    let said = res.body_mut().read_to_string().unwrap_or_default();
                    let status = res.status().as_u16();
                    last = format!("{status} {}", crate::stats::clip(&said, 200));
                    // mal hecho: insistir no lo arregla
                    if status < 500 && status != 429 {
                        break;
                    }
                }
                Err(e) => last = e.to_string(),
            }
        }
        Err(last)
    }
}

fn safe(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Una ruta la escribe quien ataca: que no quede como enlace en un correo ni como formato en un chat.
fn plain(path: &str) -> String {
    let odd = |c: char| !c.is_ascii_alphanumeric() && !"/_-.%~@:+,=&{}$".contains(c);
    path.replace("//", "/ /").replace(odd, "·")
}

/// Un punto entre etiquetas: así el correo no convierte `/www.x.co` en un enlace.
fn unlinked(text: &str) -> String {
    safe(text).replace('.', "<span>.</span>")
}

const FONT: &str = "-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif";
/// Una línea fina entre una fila y otra.
const RULE: &str = "border-top:1px solid #e5e5ea";
/// La luz de la ventana cuando no se trata de un ataque.
const LIT: &str = "#ffd60a";

/// Lo que cambia de un correo a otro.
struct Sheet<'a> {
    /// Lo que se lee junto al asunto, sin abrirlo
    peek: &'a str,
    /// El color de la ventana: dice cómo está todo
    lit: &'a str,
    tag: &'a str,
    /// Ya en HTML, como `inside`
    title: &'a str,
    inside: &'a str,
    foot: &'a str,
}

/// Todos los correos se ven igual: arriba la garita de noche, con la luz de su ventana, y abajo lo demás.
/// La garita son celdas y no una imagen: se ve aunque el correo las bloquee. En el celular se encoge.
fn sheet(s: &Sheet) -> String {
    let Sheet {
        peek,
        lit,
        tag,
        title,
        inside,
        foot,
    } = s;
    let peek = safe(peek);
    let open = "role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\"";
    let wall = "background:#2c2c2e;font-size:0;line-height:0";
    format!(
        "<!doctype html><html lang=\"es\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"color-scheme\" content=\"light only\"><meta name=\"supported-color-schemes\" content=\"light only\"><style>\
@media(max-width:600px){{.out{{padding:0!important}}.card,.top{{border-radius:0!important}}.in{{padding-left:24px!important;padding-right:24px!important}}.say{{padding-left:24px!important}}.h{{font-size:25px!important;line-height:30px!important}}\
.art{{width:95px!important;padding:44px 24px 0 12px!important}}.tall{{width:41px!important;height:97px!important;border-radius:41px 0 0 0!important}}.gap{{width:13px!important}}.lit{{width:41px!important;height:47px!important;border-radius:0 41px 0 0!important}}.air{{height:13px!important}}.low{{width:41px!important;height:37px!important}}}}</style></head>\
<body style=\"margin:0;padding:0;background:#ececef\"><div style=\"display:none;max-height:0;overflow:hidden\">{peek}</div>\
<table {open} width=\"100%\" style=\"background:#ececef\"><tr><td class=\"out\" align=\"center\" style=\"padding:36px 16px\">\
<table class=\"card\" {open} width=\"100%\" style=\"max-width:580px;border-collapse:separate;background:#fff;border-radius:20px\">\
<tr><td class=\"top\" bgcolor=\"#0b0b0c\" style=\"background:#0b0b0c;border-radius:20px 20px 0 0\"><table {open} width=\"100%\"><tr>\
<td class=\"say\" align=\"left\" valign=\"top\" style=\"padding:30px 0 34px 40px;font-family:{FONT}\"><div style=\"font-size:16px;line-height:20px;font-weight:600;letter-spacing:-.02em;color:#fff\">Garita</div>\
<div style=\"padding:74px 0 10px;font-size:14px;line-height:18px;font-weight:600;color:{lit}\">{tag}</div>\
<h1 class=\"h\" style=\"margin:0;font-size:31px;line-height:36px;font-weight:600;letter-spacing:-.03em;color:#fff;overflow-wrap:anywhere\">{title}</h1></td>\
<td class=\"art\" width=\"186\" align=\"right\" valign=\"bottom\" style=\"width:186px;padding:44px 40px 0 20px\"><table {open}><tr>\
<td valign=\"top\"><div class=\"tall\" style=\"width:71px;height:168px;border-radius:71px 0 0 0;{wall}\">&nbsp;</div></td><td class=\"gap\" width=\"22\" style=\"width:22px;font-size:0\">&nbsp;</td>\
<td valign=\"top\"><div class=\"lit\" style=\"width:71px;height:82px;border-radius:0 71px 0 0;background:{lit};font-size:0;line-height:0\">&nbsp;</div><div class=\"air\" style=\"height:22px;font-size:0;line-height:0\">&nbsp;</div><div class=\"low\" style=\"width:71px;height:64px;{wall}\">&nbsp;</div></td>\
</tr></table></td></tr></table></td></tr>\
<tr><td class=\"in\" align=\"left\" style=\"padding:32px 40px 38px;font-family:{FONT};font-size:15px;line-height:23px;color:#515154\">{inside}</td></tr>\
<tr><td class=\"in\" align=\"left\" style=\"padding:18px 40px 22px;{RULE};font-family:{FONT};font-size:13px;line-height:19px;color:#6e6e73\">{foot}</td></tr>\
</table></td></tr></table></body></html>"
    )
}

fn button(link: &str, says: &str) -> String {
    format!(
        "<p style=\"margin:26px 0 0\"><a href=\"{}\" style=\"display:inline-block;background:#1d1d1f;color:#fff;text-decoration:none;font-size:15px;line-height:20px;font-weight:600;padding:13px 22px;border-radius:12px\">{says}</a></p>",
        safe(link)
    )
}

/// Un nombre en el titular: si es corto, no se parte en dos líneas.
fn whole(name: &str) -> String {
    let short = name.chars().count() <= 18;
    unlinked(&if short {
        name.replace(' ', "\u{a0}")
    } else {
        name.into()
    })
}

fn strong(text: &str) -> String {
    format!("<b style=\"color:#1d1d1f\">{text}</b>")
}

/// Lo que escribió quien ataca, en letra de código.
fn code_of(text: &str) -> String {
    format!(
        "<span style=\"font:13px/20px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:#1d1d1f;word-break:break-all\">{}</span>",
        unlinked(text)
    )
}

/// Dato → valor, una fila por cada uno. El valor ya va en HTML.
fn facts(rows: &[(&str, String)]) -> String {
    let rows = rows.iter().enumerate().map(|(i, (name, value))| {
        let line = if i > 0 { RULE } else { "" };
        format!("<tr><td width=\"96\" valign=\"top\" style=\"width:96px;padding:11px 0;{line};font-size:14px;line-height:20px;color:#6e6e73\">{name}</td><td valign=\"top\" style=\"padding:11px 0;{line};font-size:14px;line-height:20px;color:#1d1d1f\">{value}</td></tr>")
    });
    format!(
        "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"border-collapse:separate;margin:18px 0 0\">{}</table>",
        rows.collect::<String>()
    )
}

impl Level {
    /// Cómo se llama, y su color en un texto sobre blanco.
    fn look(self) -> (&'static str, &'static str) {
        match self {
            Self::Grave => ("Grave", "#d70015"),
            Self::Review => ("Para revisar", "#b25000"),
            Self::Stopped => ("Detenido", "#248a3d"),
        }
    }

    /// El mismo color, encendido: el de la ventana.
    fn lit(self) -> &'static str {
        match self {
            Self::Grave => "#ff6961",
            Self::Review => "#ffb340",
            Self::Stopped => "#30d158",
        }
    }
}

/// Qué buscaba, para quien no sabe de seguridad.
fn means(l: &Line) -> &'static str {
    match l.kind.as_str() {
        "sqli" => "Buscaba leer o cambiar tu base de datos.",
        "rce" => "Buscaba ejecutar comandos en tu servidor.",
        "traversal" => "Buscaba leer archivos de tu servidor.",
        "operator" => "Buscaba alterar una consulta o un objeto para saltarse un control.",
        "xss" => "Buscaba meter código que corra en el navegador de tus usuarios.",
        "mongo" | "redis" | "elastic" => "Buscaba darle órdenes a tu base de datos.",
        "graphql" => "Buscaba conocer tu API o recargarla.",
        "tool" => "Es un programa hecho para buscar fallas.",
        "file" => "Subía un archivo que puede hacer daño.",
        "flood" => "Mandó muchas más solicitudes que una persona.",
        "errors" => "Provocó un error tras otro, como quien prueba a ciegas.",
        "behavior" => "No se portó como los demás en ese proyecto.",
        "fields" => "Esa ruta nunca había recibido ese dato.",
        "identity" if l.rule == rules::RACE => {
            "Mandó lo mismo varias veces al tiempo, para que contara más de una vez."
        }
        "identity" => "Probó muchos tokens de sesión, buscando uno que sirviera.",
        "honeypot" if l.rule == rules::DECOY => {
            "Esa llave es falsa y solo la da el honeypot: alguien se la llevó y la usó."
        }
        "honeypot" => "Ya estaba en el honeypot, y probó algo que Garita no conocía.",
        "scan" | "probe" => "Buscaba archivos o páginas olvidadas.",
        _ => "",
    }
}

/// Qué hacer. Nada, si no hay nada que hacer.
fn todo(l: &Line, level: Level) -> &'static str {
    let passed = l.action == Some(Action::Monitored);
    match l.kind.as_str() {
        "fields" => "Si tu equipo agregó ese dato, es normal. Si no, mira quién lo mandó.",
        _ if level == Level::Grave => {
            "Mira en tu app qué contestó esa ruta. Para que no vuelva a pasar, pon esa protección en Rechazar."
        }
        _ if passed => "Si no es de tu equipo, pon esa protección en Rechazar.",
        _ if l.rule == rules::DECOY => {
            "No perdiste nada: la llave no sirve. Pero esa persona te busca a ti."
        }
        _ if l.hits.iter().any(|h| h.signed) => {
            "Venía con la sesión de un usuario. Mira en el panel de quién es: pudo ser esa persona o alguien con su cuenta."
        }
        _ if level == Level::Review => "Mira en el panel si es alguien de tu equipo.",
        _ => "",
    }
}

fn outcome(l: &Line) -> &'static str {
    match l.action {
        Some(Action::Monitored) => "Llegó a tu app: ahí Garita solo registra.",
        Some(_) => "No llegó a tu app.",
        None => "",
    }
}

fn banned(ban: &Ban) -> String {
    let time = match ban.days {
        _ if let Some(minutes) = ban.minutes => match minutes / 60 {
            0 => format!("{minutes} minutos"),
            1 => "1 hora".into(),
            hours => format!("{hours} horas"),
        },
        None => "sin fecha de salida".into(),
        Some(0 | 1) => "1 día".into(),
        Some(days) => format!("{days} días"),
    };
    let place = if ban.all {
        ", en todos los proyectos"
    } else {
        ""
    };
    format!("IP bloqueada {time}{place}")
}

/// De dónde vino y cómo quedó: `190.0.2.7 · Bogotá, CO` y `3 veces en 24 h · IP bloqueada 30 días`
fn whence(l: &Line, h: &Hit) -> (String, String) {
    let mut from = h.ip.clone();
    if !h.place.is_empty() {
        from += &format!(" · {}", h.place);
    }
    let mut said = vec![];
    if h.signed {
        said.push("con sesión iniciada".into());
    }
    if h.tries > 1 {
        said.push(format!("{} veces en 24 h", h.tries));
    }
    match &h.block {
        Some(ban) => said.push(banned(ban)),
        None if l.action == Some(Action::Monitored) => said.push("sin bloquear".into()),
        None => said.push("puede volver a intentar".into()),
    }
    (from, said.join(" · "))
}

fn capital(text: &str) -> String {
    let mut chars = text.chars();
    chars
        .next()
        .map_or(String::new(), |c| c.to_uppercase().chain(chars).collect())
}

/// El titular del aviso, ya en HTML.
fn headline(lines: &[&Line], level: Option<Level>, subject: &str) -> String {
    let Some(level) = level else {
        return unlinked(subject);
    };
    let worst: Vec<_> = lines.iter().filter(|l| l.level() == Some(level)).collect();
    let count: usize = worst.iter().map(|l| l.count).sum();
    let first = worst[0];
    let place = if worst.iter().all(|l| l.app == first.app) {
        whole(&first.name)
    } else {
        "varios proyectos".into()
    };
    match (level, count) {
        (Level::Grave, 1) => format!("Un ataque llegó a {place}"),
        (Level::Grave, n) => format!("{n} ataques llegaron a {place}"),
        (Level::Review, 1) => format!("Mira esto en {place}"),
        (Level::Review, n) => format!("{n} avisos para revisar en {place}"),
        (Level::Stopped, 1) => format!("Garita detuvo un ataque en {place}"),
        (Level::Stopped, n) => format!("Garita detuvo {n} ataques en {place}"),
    }
}

/// El aviso de un agente: lo más grave primero. `panel` lleva al suyo.
pub fn attacks(from: &str, to: &str, name: &str, alert: &Alert, panel: &str) -> Value {
    report(from, to, name, alert, panel, "", "")
}

/// El mismo aviso, a otro correo de un proyecto: solo lo de ese, y con cómo dejar de recibirlo. `None` si no hay nada suyo.
pub fn shared(
    from: &str,
    (to, app): (&str, &str),
    name: &str,
    alert: &Alert,
    panel: &str,
    leave: &str,
) -> Option<Value> {
    let lines: Vec<_> = alert
        .lines
        .iter()
        .filter(|l| l.app == app)
        .cloned()
        .collect();
    if lines.is_empty() {
        return None;
    }
    // de los que no se detallan no se sabe de qué proyecto son
    let more = if lines.len() == alert.lines.len() {
        alert.more
    } else {
        0
    };
    let mut mail = report(from, to, name, &Alert { lines, more }, panel, "", leave);
    mail["headers"] = json!({ "List-Unsubscribe": format!("<{leave}>") });
    Some(mail)
}

/// A quien alguien quiere que le lleguen los avisos de un proyecto: si no acepta, no recibe nada más.
pub fn offer(from: &str, to: &str, by: &str, project: &str, link: &str) -> Value {
    let html = sheet(&Sheet {
        peek: "Si no lo aceptas, no te llega nada más.",
        lit: LIT,
        tag: "Avisos",
        title: &format!("¿Recibir los avisos de {}?", whole(project)),
        inside: &format!(
            "{} quiere que te lleguen a este correo los avisos de ataques a {}, desde Garita, el firewall que lo cuida.{}",
            strong(&unlinked(by)),
            strong(&unlinked(project)),
            button(link, "Ver y aceptar")
        ),
        foot: "Vence en 7 días. Si no conoces a quien lo pide, no hagas nada: no te llega nada más.",
    });
    json!({
        "from": from,
        "to": [to],
        "subject": format!("¿Recibir los avisos de {project}?"),
        "html": html,
        "text": format!("{by} quiere que te lleguen a este correo los avisos de ataques a {project}, desde Garita, el firewall que lo cuida.\n\nVer y aceptar: {link}\n\nVence en 7 días. Si no conoces a quien lo pide, no hagas nada: no te llega nada más."),
    })
}

/// `note` va antes de todo, si hay algo que decir del correo mismo; `leave`, el enlace para dejar de recibirlos, si no es el
/// de la cuenta.
fn report(
    from: &str,
    to: &str,
    name: &str,
    alert: &Alert,
    panel: &str,
    note: &str,
    leave: &str,
) -> Value {
    let mut lines: Vec<&Line> = alert.lines.iter().take(50).collect();
    // lo de un agente de antes no dice qué tan grave es: va al final
    lines.sort_by_key(|l| l.level().map_or(9, |level| level as u8));
    let total = lines.iter().map(|l| l.count).sum::<usize>() + alert.more;
    let level = lines.first().and_then(|l| l.level());
    let rest = match total.saturating_sub(lines.first().map_or(0, |l| l.count)) {
        0 => String::new(),
        n => format!(", y {n} más"),
    };
    let subject = match (level, &lines[..]) {
        (Some(level), [l, ..]) => {
            let times = if l.count > 1 {
                format!(" ×{}", l.count)
            } else {
                String::new()
            };
            format!("{}: {}{times} en {}{rest}", level.look().0, l.what, l.name)
        }
        (None, [l]) if total == 1 => format!("{}: {}", l.name, l.what.to_lowercase()),
        _ => format!("{total} ataques nuevos en {name}"),
    };
    let (mut html, mut text) = (String::new(), String::new());
    // lo primero que se lee: ¿hay que correr?
    let worst = |level| lines.iter().filter(move |l| l.level() == Some(level));
    let count = |level| worst(level).map(|l| l.count).sum::<usize>();
    let says: String = match level {
        Some(Level::Grave) => match count(Level::Grave) {
            1 => "Un ataque serio llegó a tu app. Míralo ya.".into(),
            n => format!("{n} ataques serios llegaron a tu app. Míralos ya."),
        },
        Some(Level::Review) => "No es urgente, pero alguien debe mirarlo.".into(),
        Some(Level::Stopped) => "Garita lo detuvo. No tienes que hacer nada.".into(),
        None => String::new(),
    };
    if !note.is_empty() {
        html += &format!("<p style=\"margin:0 0 18px;color:#6e6e73\">{note}</p>");
        text += &format!("{note}\n\n");
    }
    if !says.is_empty() {
        text += &format!("{says}\n\n");
    }
    // uno solo se cuenta dato por dato; varios, en una lista
    let single = match &lines[..] {
        [l] if total == 1 => l.hits.first(),
        _ => None,
    };
    if single.is_none() && !says.is_empty() {
        html += &format!("<p style=\"margin:0 0 18px\">{says}</p>");
    }
    for l in &lines {
        let times = if l.count > 1 {
            format!(" ×{}", l.count)
        } else {
            String::new()
        };
        let mut parts = vec![means(l), outcome(l)];
        parts.retain(|p| !p.is_empty());
        let about = if parts.is_empty() {
            l.result.clone()
        } else {
            parts.join(" ")
        };
        let todo = l.level().map_or("", |level| todo(l, level));
        // el nivel de cada uno solo se dice si no son todos iguales
        let tag = l.level().filter(|x| Some(*x) != level).map(Level::look);
        let told = tag.map_or(String::new(), |t| format!(" ({})", t.0.to_lowercase()));
        text += &format!("{}{times} · {}{told}\n{about}\n", l.what, l.name);
        let mut hits = String::new();
        for h in &l.hits {
            let route = format!("{} {}", h.method, plain(&h.path));
            let (source, state) = whence(l, h);
            text += &format!("• {route}\n  {source} · {state}\n");
            hits += &format!(
                "<div style=\"padding-top:8px\">{}<div style=\"font-size:13px;line-height:19px;color:#6e6e73\">{}</div></div>",
                code_of(&route),
                unlinked(&format!("{source} · {state}"))
            );
        }
        if !l.hits.is_empty() && l.count > l.hits.len() {
            let more = l.count - l.hits.len();
            hits += &format!(
                "<div style=\"padding-top:8px;font-size:13px;line-height:19px;color:#6e6e73\">Y {more} más así.</div>"
            );
            text += &format!("Y {more} más así.\n");
        }
        if !todo.is_empty() {
            text += &format!("Qué hacer: {todo}\n");
        }
        text += "\n";
        if let Some(h) = single {
            let (source, state) = whence(l, h);
            let calm = if level == Some(Level::Stopped) {
                " No tienes que hacer nada."
            } else {
                ""
            };
            html += &format!(
                "<p style=\"margin:0\">{} {}{calm}</p>",
                strong(&format!("{}.", unlinked(&l.what))),
                unlinked(&about)
            );
            let mut rows = vec![
                ("Ruta", code_of(&format!("{} {}", h.method, plain(&h.path)))),
                ("Desde", unlinked(&source)),
                ("Estado", unlinked(&capital(&state))),
            ];
            if !todo.is_empty() {
                rows.push(("Qué hacer", todo.into()));
            }
            html += &facts(&rows);
            continue;
        }
        // el proyecto ya lo dice el titular, si es uno solo
        let project = if lines.iter().all(|x| x.app == l.app) && level.is_some() {
            String::new()
        } else {
            format!(" · {}", unlinked(&l.name))
        };
        let tagged = tag.map_or(String::new(), |(called, color)| {
            format!(" <span style=\"color:{color};font-size:13px;font-weight:600\">{called}</span>")
        });
        let todo = if todo.is_empty() {
            String::new()
        } else {
            format!(
                "<div style=\"padding-top:10px\">{} {todo}</div>",
                strong("Qué hacer:")
            )
        };
        html += &format!(
            "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"border-collapse:separate\"><tr><td valign=\"top\" style=\"padding:16px 0;{RULE};font-size:15px;line-height:23px;color:#515154\">{}{project}{tagged}<div style=\"font-size:14px;line-height:20px\">{}</div>{hits}{todo}</td><td width=\"48\" align=\"right\" valign=\"top\" style=\"width:48px;padding:16px 0;{RULE};font-size:20px;line-height:23px;font-weight:600;color:#1d1d1f\">{}</td></tr></table>",
            strong(&unlinked(&l.what)),
            unlinked(&about),
            l.count
        );
    }
    if alert.more > 0 {
        html += &format!("<p>Y {} más, en el panel.</p>", alert.more);
        text += &format!("Y {} más, en el panel.\n\n", alert.more);
    }
    // si todo es de la misma IP, lleva a lo que ha hecho
    let mut ips: Vec<&str> = lines.iter().flat_map(|l| &l.hits).map(|h| &*h.ip).collect();
    ips.dedup();
    let link = match (lines.first(), &ips[..]) {
        (Some(l), [ip]) if total == 1 || l.count == total => {
            format!("{panel}/{}/ataques?q={}", l.app, ip.replace('/', "%2F"))
        }
        (Some(l), _) => format!("{panel}/{}/ataques", l.app),
        _ => panel.into(),
    };
    html += &button(&link, "Ver en el panel");
    text += &format!("Ver en el panel: {link}\n");
    let foot = if leave.is_empty() {
        "Lo mismo desde la misma IP no se repite en un día. De qué te avisamos se cambia en Cuenta › Avisos.".into()
    } else {
        text += &format!("\nDejar de recibir estos avisos: {leave}\n");
        format!(
            "Te llega porque aceptaste los avisos de este proyecto. <a href=\"{}\" style=\"color:#6e6e73\">Dejar de recibirlos</a>",
            safe(leave)
        )
    };
    let html = sheet(&Sheet {
        peek: if says.is_empty() { &subject } else { &says },
        lit: level.map_or(LIT, Level::lit),
        tag: level.map_or("Ataques nuevos", |level| level.look().0),
        title: &headline(&lines, level, &subject),
        inside: &html,
        foot: &foot,
    });
    json!({ "from": from, "to": [to], "subject": subject, "html": html, "text": text })
}

/// El código para confirmar el correo (`reset` = para cambiar la contraseña). Se lee desde la notificación.
pub fn code(from: &str, to: &str, code: &str, reset: bool) -> Value {
    let (what, why) = if reset {
        (
            "cambiar tu contraseña",
            "Si no lo pediste, no hagas nada: tu contraseña sigue igual.",
        )
    } else {
        (
            "confirmar tu correo",
            "Si no creaste una cuenta en Garita, no hagas nada.",
        )
    };
    let html = sheet(&Sheet {
        peek: "Vence en 15 minutos.",
        lit: LIT,
        tag: "Tu código",
        title: &format!(
            "<span style=\"font-size:40px;line-height:48px;letter-spacing:3px;white-space:nowrap\">{code}</span>"
        ),
        inside: &format!("Escríbelo para {what}. Vence en 15 minutos."),
        foot: why,
    });
    json!({
        "from": from,
        "to": [to],
        "subject": format!("{code} es tu código de Garita"),
        "html": html,
        "text": format!("Tu código para {what}: {code}\n\nVence en 15 minutos. {why}"),
    })
}

/// Alguien quiso registrarse con un correo que ya tiene cuenta.
pub fn already(from: &str, to: &str, panel: &str) -> Value {
    let html = sheet(&Sheet {
        peek: "Alguien quiso crear otra con este correo.",
        lit: LIT,
        tag: "Tu cuenta",
        title: "Ya tienes una cuenta en Garita",
        inside: &format!(
            "Alguien quiso crear una cuenta con este correo, pero ya tienes una. Si olvidaste la contraseña, la cambias al entrar.{}",
            button(&format!("{panel}/"), "Entrar")
        ),
        foot: "Si no fuiste tú, no hagas nada: tu cuenta sigue igual.",
    });
    json!({
        "from": from,
        "to": [to],
        "subject": "Ya tienes una cuenta en Garita",
        "html": html,
        "text": format!("Alguien quiso crear una cuenta con este correo, pero ya tienes una. Entra en {panel}/. Si olvidaste la contraseña, ahí mismo la cambias."),
    })
}

/// La invitación a un proyecto. `link` sirve una vez, y solo para `to`.
pub fn invite(from: &str, to: &str, by: &str, project: &str, may: &str, link: &str) -> Value {
    let html = sheet(&Sheet {
        peek: &format!("{by} te invitó. Vence en 7 días."),
        lit: LIT,
        tag: "Invitación",
        title: &format!("Te invitaron a {}", whole(project)),
        inside: &format!(
            "{} te invitó a {} en Garita, el firewall que cuida sus aplicaciones. Vas a poder {may}.{}",
            strong(&unlinked(by)),
            strong(&unlinked(project)),
            button(link, "Ver la invitación")
        ),
        foot: "Vence en 7 días y solo sirve con este correo. Si no conoces a quien te invita, no hagas nada.",
    });
    json!({
        "from": from,
        "to": [to],
        "subject": format!("{by} te invitó a {project} en Garita"),
        "html": html,
        "text": format!("{by} te invitó a {project} en Garita, el firewall que cuida sus aplicaciones.\nVas a poder {may}.\n\nVer la invitación: {link}\n\nVence en 7 días y solo sirve con este correo. Si no conoces a quien te invita, no hagas nada."),
    })
}

/// El correo de prueba del panel: como se ve uno de verdad.
pub fn trial(from: &str, to: &str, panel: &str) -> Value {
    let example = Alert {
        lines: vec![Line {
            app: String::new(),
            name: "Mi tienda".into(),
            what: "Inyección SQL".into(),
            result: String::new(),
            count: 1,
            kind: "sqli".into(),
            rule: String::new(),
            action: Some(Action::Blocked),
            hits: vec![Hit {
                ip: "203.0.113.7".into(),
                place: "Ámsterdam, NL".into(),
                method: "GET".into(),
                path: "/productos".into(),
                tries: 3,
                signed: false,
                block: Some(Ban {
                    days: Some(30),
                    minutes: None,
                    all: true,
                }),
            }],
        }],
        more: 0,
    };
    let note = "Es una prueba: los avisos funcionan. Uno de verdad se ve así:";
    let mut mail = report(from, to, "", &example, panel, note, "");
    // el ejemplo no está en el panel: el enlace lleva al comienzo
    let (from, to) = (
        format!("{panel}//ataques?q=203.0.113.7"),
        format!("{panel}/"),
    );
    for part in ["html", "text"] {
        let said = mail[part].as_str().unwrap_or_default().replace(&from, &to);
        mail[part] = json!(said);
    }
    mail["subject"] = json!("Avisos de Garita: prueba");
    mail
}

/// Un agente dejó de reportar, o volvió.
pub fn turned(from: &str, to: &str, name: &str, back: bool, panel: &str) -> Value {
    let (subject, text, lit, tag, title) = if back {
        (
            format!("{name}: se conectó otra vez"),
            "Lo que pasó mientras tanto ya se ve en el panel.",
            Level::Stopped.lit(),
            "Conectado",
            "se conectó otra vez",
        )
    } else {
        (
            format!("{name}: sin conexión con el panel"),
            "Lleva 5 minutos sin conectarse. Puede ser solo la conexión: tus proyectos siguen protegidos si el WAF está prendido. Míralo en el servidor con: systemctl status waf waf-cloud",
            Level::Review.lit(),
            "Sin conexión",
            "no se conecta con el panel",
        )
    };
    let inside = match text.split_once(" Míralo en el servidor con: ") {
        Some((says, command)) => {
            safe(says)
                + &format!(
                    "<div style=\"padding-top:14px\">En el servidor:<br>{}</div>",
                    code_of(command)
                )
        }
        None => safe(text),
    };
    let html = sheet(&Sheet {
        peek: text,
        lit,
        tag,
        title: &format!("{} {title}", whole(name)),
        inside: &(inside + &button(&format!("{panel}/"), "Abrir Garita")),
        foot: "Este aviso se apaga en el panel, en ese servidor.",
    });
    json!({
        "from": from,
        "to": [to],
        "subject": subject,
        "html": html,
        "text": format!("{text}\n\n{panel}/"),
    })
}

/// `ana@tienda.co`, sin nada raro alrededor.
pub fn is_mail(text: &str) -> bool {
    let odd = |c: char| c.is_whitespace() || c.is_control() || "<>,;\"()".contains(c);
    text.len() <= 200
        && !text.contains(odd)
        && text.split_once('@').is_some_and(|(name, domain)| {
            !name.is_empty()
                && !domain.contains('@')
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correo_bien_escrito() {
        assert!(is_mail("ana.b+waf@tienda.com.co"));
        for wrong in [
            "ana",
            "a@b",
            "a b@c.co",
            "A <a@b.co>",
            "a@b.co,c@d.co",
            "@b.co",
        ] {
            assert!(!is_mail(wrong), "{wrong}");
        }
        let line = |count| Line {
            app: "a".into(),
            name: "<b>A".into(),
            what: "XSS".into(),
            result: "Rechazado".into(),
            count,
            kind: String::new(),
            rule: String::new(),
            action: None,
            hits: vec![],
        };
        let one = |lines, more| {
            let alert = Alert { lines, more };
            attacks("W <w@x.co>", "a@b.co", "Uno", &alert, "https://x.co/g/#s")
        };
        assert_eq!(one(vec![line(1)], 0)["subject"], "<b>A: xss");
        let made = one(vec![line(3)], 2);
        assert_eq!(made["subject"], "5 ataques nuevos en Uno");
        let html = made["html"].as_str().unwrap();
        assert!(html.contains("&lt;b&gt;A") && html.contains(">3</td>"));
        assert!(html.contains("https://x.co/g/#s/a/ataques"));
    }

    #[test]
    fn el_aviso_dice_que_tan_grave_y_que_hacer() {
        let line = |kind: &str, action, path: &str| Line {
            app: "tienda".into(),
            name: "Tienda".into(),
            what: "Inyección SQL".into(),
            result: "Rechazado".into(),
            count: 1,
            kind: kind.into(),
            rule: String::new(),
            action: Some(action),
            hits: vec![Hit {
                ip: "203.0.113.7".into(),
                place: "Bogotá, CO".into(),
                method: "GET".into(),
                path: path.into(),
                tries: 1,
                signed: false,
                block: None,
            }],
        };
        let of = |lines| {
            let made = attacks(
                "W <w@x.co>",
                "a@b.co",
                "Uno",
                &Alert { lines, more: 0 },
                "https://x.co/s",
            );
            ["subject", "text", "html"].map(|k| made[k].as_str().unwrap().to_string())
        };
        let [subject, text, _] = of(vec![line("sqli", Action::Denied, "/a")]);
        assert_eq!(subject, "Detenido: Inyección SQL en Tienda");
        assert!(text.contains("GET /a") && text.contains("203.0.113.7 · Bogotá, CO"));
        assert!(text.contains("tienda/ataques?q=203.0.113.7") && !text.contains("Qué hacer"));
        // lo más grave manda, aunque llegue de último
        let [subject, text, _] = of(vec![
            line("sqli", Action::Denied, "/a"),
            line("sqli", Action::Monitored, "/b"),
        ]);
        assert_eq!(subject, "Grave: Inyección SQL en Tienda, y 1 más");
        assert!(text.find("/b") < text.find("/a") && text.contains("Qué hacer"));
        // la ruta la escribe quien ataca: ni enlaces ni formato
        let [_, text, html] = of(vec![line(
            "sqli",
            Action::Denied,
            "/[entra](https://malo.co)<img>",
        )]);
        assert!(!text.contains("https://malo") && !text.contains("](") && !html.contains("<img"));
        assert!(!html.contains("malo.co"));
        let made = trial("W <w@x.co>", "a@b.co", "https://x.co/app");
        assert!(!made["html"].as_str().unwrap().contains("//ataques"));
    }
}
