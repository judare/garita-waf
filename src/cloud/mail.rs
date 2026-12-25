//! Los correos: avisos de ataques, y los códigos para confirmar una cuenta o cambiar su contraseña. Salen con Resend.

use crate::alerts::{Alert, Line};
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

/// El aviso de un agente. `panel` lleva al suyo.
pub fn attacks(from: &str, to: &str, name: &str, alert: &Alert, panel: &str) -> Value {
    let lines: Vec<&Line> = alert.lines.iter().take(50).collect();
    let total = lines.iter().map(|l| l.count).sum::<usize>() + alert.more;
    let subject = match lines[..] {
        [l] if total == 1 => format!("{}: {}", l.name, l.what.to_lowercase()),
        _ => format!("{total} ataques nuevos en {name}"),
    };
    let mut html = String::from(
        "<div style=\"font:15px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;color:#1d1d1f;max-width:560px\">",
    );
    let mut text = String::new();
    for l in &lines {
        let times = if l.count > 1 {
            format!(" × {}", l.count)
        } else {
            String::new()
        };
        html += &format!(
            "<div style=\"padding:14px 0;border-bottom:1px solid #e5e5ea\"><b>{}</b>{times} · {}<br><span style=\"color:#6e6e73\">{}</span></div>",
            safe(&l.what),
            safe(&l.name),
            safe(&l.result)
        );
        text += &format!("{}{times} · {}\n{}\n\n", l.what, l.name, l.result);
    }
    if alert.more > 0 {
        html += &format!("<p>Y {} más.</p>", alert.more);
        text += &format!("Y {} más.\n\n", alert.more);
    }
    let link = match lines.first() {
        Some(l) => format!("{panel}/{}/ataques", l.app),
        None => panel.into(),
    };
    html += &format!(
        "<p><a href=\"{}\" style=\"color:#0071e3\">Ver de dónde vienen</a></p><p style=\"font-size:13px;color:#6e6e73\">Lo mismo desde la misma IP no se repite en un día. Se cambia en el panel: Cuenta › Avisos.</p></div>",
        safe(&link)
    );
    text += &format!("Ver de dónde vienen: {link}\n");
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

/// El correo de prueba del panel.
pub fn trial(from: &str, to: &str) -> Value {
    json!({
        "from": from,
        "to": [to],
        "subject": "Avisos de Garita: prueba",
        "html": "<p>Los avisos funcionan. Cuando haya un ataque nuevo llega aquí.</p>",
        "text": "Los avisos funcionan. Cuando haya un ataque nuevo llega aquí.",
    })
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
        "html": format!("<p>{}</p><p><a href=\"{}/\">Abrir Garita</a></p>", safe(text), safe(panel)),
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
        };
        let one = |lines, more| {
            let alert = Alert { lines, more };
            attacks("W <w@x.co>", "a@b.co", "Uno", &alert, "https://x.co/g/#s")
        };
        assert_eq!(one(vec![line(1)], 0)["subject"], "<b>A: xss");
        let made = one(vec![line(3)], 2);
        assert_eq!(made["subject"], "5 ataques nuevos en Uno");
        let html = made["html"].as_str().unwrap();
        assert!(html.contains("&lt;b&gt;A") && html.contains("× 3"));
        assert!(html.contains("https://x.co/g/#s/a/ataques"));
    }
}
