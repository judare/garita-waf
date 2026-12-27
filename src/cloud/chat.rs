//! Los avisos en Telegram, Slack y Discord. El enlace o el token los pone cada cuenta: solo se le habla a esos tres
//! servicios, nunca a la dirección que alguien escriba. Dicen lo mismo que el correo: sin IP ni rutas.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Telegram,
    Slack,
    Discord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Chat {
    pub id: String,
    pub kind: Kind,
    /// Cómo se llama el chat; solo lo dice Telegram
    #[serde(default)]
    pub name: String,
    /// El token del bot, o lo que sigue de la dirección del webhook. Nunca sale de aquí
    key: String,
    /// El chat de Telegram
    #[serde(default)]
    to: i64,
    /// El último no llegó
    #[serde(default)]
    pub failed: bool,
}

/// Lo que se entiende de lo que pegó la persona.
fn clean(kind: Kind, text: &str) -> Option<String> {
    let text = text.trim();
    let safe = |s: &str| {
        !s.is_empty()
            && s.len() <= 200
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    };
    match kind {
        Kind::Telegram => {
            let (bot, key) = text.split_once(':')?;
            let number = bot.bytes().all(|b| b.is_ascii_digit());
            (number && safe(bot) && safe(key)).then(|| text.into())
        }
        Kind::Slack => {
            let rest = text.strip_prefix("https://hooks.slack.com/services/")?;
            let parts: Vec<_> = rest.split('/').collect();
            (parts.len() == 3 && parts.iter().all(|p| safe(p))).then(|| rest.into())
        }
        Kind::Discord => {
            let rest = [
                "discord.com",
                "discordapp.com",
                "ptb.discord.com",
                "canary.discord.com",
            ]
            .iter()
            .find_map(|host| text.strip_prefix(&format!("https://{host}/api/webhooks/")))?;
            let (id, key) = rest.split_once('/')?;
            let number = id.bytes().all(|b| b.is_ascii_digit());
            (number && safe(id) && safe(key)).then(|| rest.into())
        }
    }
}

pub struct Chats {
    agent: ureq::Agent,
    /// Para las pruebas: va adelante de la dirección, en vez de `https://`
    base: String,
}

impl Chats {
    pub fn new(base: &str) -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(10)))
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false);
        Self {
            agent: config.build().into(),
            base: if base.is_empty() { "https://" } else { base }.into(),
        }
    }

    /// Conecta uno: manda el primer mensaje y, si llega, sirve. Bloquea, como `send`.
    pub fn connect(&self, kind: Kind, text: &str) -> Result<Chat, &'static str> {
        let key = clean(kind, text).ok_or(match kind {
            Kind::Telegram => "Ese no es el token de un bot de Telegram",
            Kind::Slack => "Debe empezar por https://hooks.slack.com/services/",
            Kind::Discord => "Debe empezar por https://discord.com/api/webhooks/",
        })?;
        let mut chat = Chat {
            id: crate::random::<6>(),
            kind,
            name: String::new(),
            key,
            to: 0,
            failed: false,
        };
        if kind == Kind::Telegram {
            (chat.to, chat.name) = self.find(&chat.key)?;
        }
        if !self.send(&chat, "Listo: aquí llegan los avisos de Garita.") {
            return Err("No llegó el mensaje de prueba. Revisa que esté bien copiado");
        }
        Ok(chat)
    }

    /// El último chat que le escribió al bot.
    fn find(&self, key: &str) -> Result<(i64, String), &'static str> {
        const WRONG: &str = "Telegram no reconoce ese token";
        let url = format!("{}api.telegram.org/bot{key}/getUpdates", self.base);
        let res = self.agent.get(&url).call();
        let mut res = res.map_err(|_| "Telegram no contestó. Intenta otra vez")?;
        match res.status().as_u16() {
            200 => {}
            409 => return Err("Ese bot ya lo usa otro programa. Crea uno solo para Garita"),
            _ => return Err(WRONG),
        }
        let said = res.body_mut().read_to_string().map_err(|_| WRONG)?;
        let said: Value = serde_json::from_str(&said).map_err(|_| WRONG)?;
        let all = said["result"].as_array().into_iter().flatten().rev();
        let chat = all
            .flat_map(|u| ["message", "channel_post", "my_chat_member"].map(|k| &u[k]["chat"]))
            .find(|c| c["id"].is_i64());
        let chat = chat.ok_or("Escríbele algo a tu bot en Telegram y conecta otra vez")?;
        let name = chat["title"].as_str().or(chat["first_name"].as_str());
        let name = crate::stats::clip(name.unwrap_or_default(), 60);
        Ok((chat["id"].as_i64().unwrap_or_default(), name))
    }

    /// ¿Llegó? Lo que falle no dice la dirección: lleva la llave.
    pub fn send(&self, chat: &Chat, text: &str) -> bool {
        let key = &chat.key;
        let text = crate::stats::clip(text, 1800);
        let (url, body) = match chat.kind {
            Kind::Telegram => (
                format!("api.telegram.org/bot{key}/sendMessage"),
                json!({ "chat_id": chat.to, "text": text, "link_preview_options": { "is_disabled": true } }),
            ),
            Kind::Slack => {
                // sin esto, un nombre con `<!channel>` le avisaría a todo el canal
                let text = text.replace('&', "&amp;");
                let text = text.replace('<', "&lt;").replace('>', "&gt;");
                (
                    format!("hooks.slack.com/services/{key}"),
                    json!({ "text": text, "unfurl_links": false }),
                )
            }
            Kind::Discord => (
                format!("discord.com/api/webhooks/{key}"),
                json!({ "content": text, "allowed_mentions": { "parse": [] } }),
            ),
        };
        for wait in [0, 3] {
            std::thread::sleep(Duration::from_secs(wait));
            let sent = self
                .agent
                .post(format!("{}{url}", self.base))
                .header("content-type", "application/json")
                .send(body.to_string());
            match sent {
                Ok(res) if res.status().is_success() => return true,
                Ok(res) if res.status().as_u16() < 500 && res.status().as_u16() != 429 => break,
                _ => {}
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solo_a_los_tres_servicios() {
        let hook = "https://hooks.slack.com/services/T0/B0/xyz";
        assert_eq!(clean(Kind::Slack, hook).as_deref(), Some("T0/B0/xyz"));
        let hook = " https://discordapp.com/api/webhooks/123/ab-C_ ";
        assert_eq!(clean(Kind::Discord, hook).as_deref(), Some("123/ab-C_"));
        assert!(clean(Kind::Telegram, "123456:AAF-x_y").is_some());
        for (kind, bad) in [
            (
                Kind::Slack,
                "https://hooks.slack.com.x.co/services/T0/B0/xyz",
            ),
            (Kind::Slack, "http://hooks.slack.com/services/T0/B0/xyz"),
            (Kind::Slack, "https://hooks.slack.com/services/../../x"),
            (Kind::Slack, "https://hooks.slack.com/services/T0/B0/x?y=1"),
            (Kind::Discord, "https://discord.com/api/webhooks/123/a/../b"),
            (Kind::Discord, "https://127.0.0.1/api/webhooks/123/ab"),
            (Kind::Telegram, "123456:AA/../x"),
            (Kind::Telegram, "abc:AAF"),
        ] {
            assert_eq!(clean(kind, bad), None, "{bad}");
        }
    }
}
