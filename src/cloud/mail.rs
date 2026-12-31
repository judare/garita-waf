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

/// Todos los correos se ven igual: el nombre arriba, y lo demás.
fn sheet(inside: &str) -> String {
    format!(
        "<div style=\"font:15px/1.5 -apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;color:#1d1d1f;max-width:560px;margin:0 auto;padding:24px 4px\"><p style=\"margin:0 0 22px;font-size:14px;font-weight:600\">Garita</p>{inside}</div>"
    )
}

fn button(link: &str, says: &str) -> String {
    format!(
        "<p style=\"margin:26px 0 0\"><a href=\"{}\" style=\"display:inline-block;background:#1d1d1f;color:#fff;text-decoration:none;font-weight:600;padding:11px 20px;border-radius:12px\">{says}</a></p>",
        safe(link)
    )
}

impl Level {
    /// Cómo se llama y de qué color va.
    fn look(self) -> (&'static str, &'static str) {
        match self {
            Self::Grave => ("Grave", "#d70015"),
            Self::Review => ("Para revisar", "#b25000"),
            Self::Stopped => ("Detenido", "#248a3d"),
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

/// `190.0.2.7 · Bogotá, CO · IP bloqueada 30 días`
fn whence(l: &Line, h: &Hit) -> String {
    let mut said = vec![h.ip.clone()];
    if !h.place.is_empty() {
        said.push(h.place.clone());
    }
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
    said.join(" · ")
}

/// El aviso de un agente: lo más grave primero. `panel` lleva al suyo.
pub fn attacks(from: &str, to: &str, name: &str, alert: &Alert, panel: &str) -> Value {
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
    let says = match level {
        Some(Level::Grave) => match count(Level::Grave) {
            1 => "Un ataque serio llegó a tu app. Míralo ya.".into(),
            n => format!("{n} ataques serios llegaron a tu app. Míralos ya."),
        },
        Some(Level::Review) => "No es urgente, pero alguien debe mirarlo.".into(),
        Some(Level::Stopped) => "Garita lo detuvo. No tienes que hacer nada.".into(),
        None => String::new(),
    };
    if let Some(level) = level {
        let (called, color) = level.look();
        html += &format!(
            "<p style=\"margin:0;font-size:26px;line-height:1.2;font-weight:700;letter-spacing:-.02em;color:{color}\">{called}</p><p style=\"margin:6px 0 10px;font-size:17px\">{says}</p>"
        );
        text += &format!("{says}\n\n");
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
        // el nivel de cada uno solo se dice si no son todos iguales
        let tag = l.level().filter(|x| Some(*x) != level).map(Level::look);
        let tagged = tag.map_or(String::new(), |(called, color)| {
            format!(" <span style=\"color:{color};font-size:13px;font-weight:600\">{called}</span>")
        });
        html += &format!(
            "<div style=\"padding:18px 0;border-top:1px solid #e5e5ea\"><b>{}{times}</b> · {}{tagged}<br><span style=\"color:#6e6e73\">{}</span>",
            safe(&l.what),
            safe(&l.name),
            safe(&about)
        );
        let tag = tag.map_or(String::new(), |t| format!(" ({})", t.0.to_lowercase()));
        text += &format!("{}{times} · {}{tag}\n{about}\n", l.what, l.name);
        for h in &l.hits {
            let (route, whence) = (format!("{} {}", h.method, plain(&h.path)), whence(l, h));
            html += &format!(
                "<div style=\"margin-top:10px;padding:10px 14px;background:#f5f5f7;border-radius:12px\"><span style=\"font:13px/1.5 ui-monospace,Menlo,Consolas,monospace;word-break:break-all\">{}</span><br><span style=\"font-size:13px;color:#6e6e73\">{}</span></div>",
                unlinked(&route),
                unlinked(&whence)
            );
            text += &format!("• {route}\n  {whence}\n");
        }
        if !l.hits.is_empty() && l.count > l.hits.len() {
            let more = l.count - l.hits.len();
            html += &format!(
                "<p style=\"margin:8px 0 0;font-size:13px;color:#6e6e73\">Y {more} más así.</p>"
            );
            text += &format!("Y {more} más así.\n");
        }
        let todo = l.level().map_or("", |level| todo(l, level));
        if !todo.is_empty() {
            html += &format!("<p style=\"margin:12px 0 0\"><b>Qué hacer:</b> {todo}</p>");
            text += &format!("Qué hacer: {todo}\n");
        }
        html += "</div>";
        text += "\n";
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
    html += "<p style=\"margin:22px 0 0;font-size:13px;color:#6e6e73\">Lo mismo desde la misma IP no se repite en un día. De qué te avisamos se cambia en Cuenta › Avisos.</p>";
    text += &format!("Ver en el panel: {link}\n");
    json!({ "from": from, "to": [to], "subject": subject, "html": sheet(&html), "text": text })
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
    json!({
        "from": from,
        "to": [to],
        "subject": format!("{code} es tu código de Garita"),
        "html": format!("<div style=\"font:15px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;color:#1d1d1f;max-width:560px\"><p>Tu código para {what}:</p><p style=\"font-size:32px;font-weight:700;letter-spacing:4px;margin:12px 0\">{code}</p><p style=\"color:#6e6e73\">Vence en 15 minutos. {why}</p></div>"),
        "text": format!("Tu código para {what}: {code}\n\nVence en 15 minutos. {why}"),
    })
}

/// Alguien quiso registrarse con un correo que ya tiene cuenta.
pub fn already(from: &str, to: &str, panel: &str) -> Value {
    json!({
        "from": from,
        "to": [to],
        "subject": "Ya tienes una cuenta en Garita",
        "html": format!("<p>Alguien quiso crear una cuenta con este correo, pero ya tienes una.</p><p><a href=\"{0}/\">Entrar</a>. Si olvidaste la contraseña, ahí mismo la cambias.</p>", safe(panel)),
        "text": format!("Alguien quiso crear una cuenta con este correo, pero ya tienes una. Entra en {panel}/. Si olvidaste la contraseña, ahí mismo la cambias."),
    })
}

/// La invitación a un proyecto. `link` sirve una vez, y solo para `to`.
pub fn invite(from: &str, to: &str, by: &str, project: &str, may: &str, link: &str) -> Value {
    json!({
        "from": from,
        "to": [to],
        "subject": format!("{by} te invitó a {project} en Garita"),
        "html": format!("<div style=\"font:15px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;color:#1d1d1f;max-width:560px\"><p><b>{}</b> te invitó a <b>{}</b> en Garita, el firewall que cuida sus aplicaciones.</p><p>Vas a poder {may}.</p><p style=\"margin:24px 0\"><a href=\"{}\" style=\"background:#1d1d1f;color:#fff;text-decoration:none;font-weight:600;padding:12px 20px;border-radius:12px\">Ver la invitación</a></p><p style=\"font-size:13px;color:#6e6e73\">Vence en 7 días y solo sirve con este correo. Si no conoces a quien te invita, no hagas nada.</p></div>", safe(by), safe(project), safe(link)),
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
    let mut mail = attacks(from, to, "", &example, panel);
    // el ejemplo no está en el panel: el enlace lleva al comienzo
    let (from, to) = (
        format!("{panel}//ataques?q=203.0.113.7"),
        format!("{panel}/"),
    );
    let note = "Es una prueba: los avisos funcionan. Uno de verdad se ve así:";
    for (part, note) in [
        ("html", format!("<p style=\"color:#6e6e73\">{note}</p>")),
        ("text", format!("{note}\n\n")),
    ] {
        let said = mail[part].as_str().unwrap_or_default().replace(&from, &to);
        mail[part] = json!(note + &said);
    }
    mail["subject"] = json!("Avisos de Garita: prueba");
    mail
}

/// Un agente dejó de reportar, o volvió.
pub fn turned(from: &str, to: &str, name: &str, back: bool, panel: &str) -> Value {
    let (subject, text) = if back {
        (
            format!("{name}: se conectó otra vez"),
            "Lo que pasó mientras tanto ya se ve en el panel.",
        )
    } else {
        (
            format!("{name}: sin conexión con el panel"),
            "Lleva 5 minutos sin conectarse. Puede ser solo la conexión: tus proyectos siguen protegidos si el WAF está prendido. Míralo en el servidor con: systemctl status waf waf-cloud",
        )
    };
    json!({
        "from": from,
        "to": [to],
        "subject": subject,
        "html": sheet(&format!("<p style=\"margin:0 0 8px;font-size:20px;font-weight:700\">{}</p><p style=\"margin:0\">{}</p>{}", safe(&subject), safe(text), button(&format!("{panel}/"), "Abrir Garita"))),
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
        assert!(html.contains("&lt;b&gt;A") && html.contains("×3"));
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
