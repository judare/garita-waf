//! Quién no es una persona navegando. Dos clases: lo que no deja duda (lo dice el propio cliente, o su IP desmiente a
//! quien dice ser) y lo que solo es raro, que se registra y nunca se rechaza.

use crate::{config::Mode, lists::Lists};
use hyper::HeaderMap;
use regex::Regex;
use std::{net::IpAddr, sync::LazyLock};

pub const KIND: &str = "bot";

pub struct Bot {
    pub id: &'static str,
    pub about: &'static str,
    pub detail: &'static str,
    pub mode: Mode,
    /// Sin duda: se puede rechazar. Si no, solo se registra
    pub sure: bool,
}

const fn bot(
    id: &'static str,
    about: &'static str,
    detail: &'static str,
    mode: Mode,
    sure: bool,
) -> Bot {
    Bot {
        id,
        about,
        detail,
        mode,
        sure,
    }
}

/// En orden: se dice el primero que coincida. Nada se rechaza hasta que el proyecto lo pida.
pub static BOTS: [Bot; 5] = [
    bot(
        "bot-automated",
        "Navegadores automáticos",
        "Puppeteer, Playwright, Selenium, PhantomJS",
        Mode::Monitor,
        true,
    ),
    bot(
        "bot-fake",
        "Se hacen pasar por Google o Bing",
        "Dicen ser su buscador desde una IP que no es suya",
        Mode::Monitor,
        true,
    ),
    bot(
        "bot-crawler",
        "Rastreadores de IA y SEO",
        "GPTBot, ClaudeBot, AhrefsBot, SemrushBot. Los buscadores no cuentan",
        Mode::Off,
        true,
    ),
    bot(
        "bot-program",
        "Programas",
        "curl, Python, Go, axios. También así llegan integraciones y webhooks",
        Mode::Off,
        true,
    ),
    bot(
        "bot-odd",
        "Navegador dudoso",
        "Dice ser Chrome pero no se comporta como él. Puede ser alguien real: nunca se bloquea",
        Mode::Monitor,
        false,
    ),
];

pub fn get(id: &str) -> Option<&'static Bot> {
    BOTS.iter().find(|b| b.id == id)
}

static AUTOMATED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)headlesschrome|headlessedg|phantomjs|slimerjs|puppeteer|playwright|selenium|webdriver|\bcypress/|\bjsdom/|\bhtmlunit").expect("expresión válida")
});
static CRAWLER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:gptbot|claudebot|anthropic-ai|ccbot|bytespider|amazonbot|perplexitybot|meta-externalagent|cohere-ai|diffbot|imagesiftbot|ahrefsbot|semrushbot|mj12bot|dotbot|blexbot|dataforseobot|petalbot|serankingbacklinksbot|barkrowler|megaindex)\b").expect("expresión válida")
});
static PROGRAM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:curl/|wget/|python-|python/|aiohttp/|scrapy/|go-http-client/|java/|apache-httpclient/|libwww-perl/|ruby|guzzlehttp/|axios/|node-fetch|undici|node$|got[ /(]|httpie/|postmanruntime/|insomnia/|faraday )").expect("expresión válida")
});
static CHROME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^Mozilla/5\.0 \((?:Windows NT|Macintosh|X11)[^)]*\) AppleWebKit/537\.36 \(KHTML, like Gecko\) Chrome/(\d{3})\.[\d.]+ Safari/537\.36$").expect("expresión válida")
});

/// `ip` sirve para comprobar a los buscadores; sin su lista descargada no se acusa a nadie.
pub fn find(
    agent: &str,
    headers: Option<&HeaderMap>,
    ip: IpAddr,
    lists: &Lists,
) -> Option<&'static Bot> {
    let header = |name: &str| {
        let value = headers.and_then(|h| h.get(name));
        value.and_then(|v| v.to_str().ok()).unwrap_or("")
    };
    // Puppeteer con el User-Agent cambiado se olvida de este otro
    if AUTOMATED.is_match(agent) || AUTOMATED.is_match(header("sec-ch-ua")) {
        return get("bot-automated");
    }
    for (name, list) in [("Googlebot", "google"), ("bingbot", "bing")] {
        if agent.contains(name) {
            let real = lists.has(list, ip);
            return if real == Some(false) {
                get("bot-fake")
            } else {
                None
            };
        }
    }
    if CRAWLER.is_match(agent) {
        return get("bot-crawler");
    }
    if PROGRAM.is_match(agent) {
        return get("bot-program");
    }
    // Chrome manda estos tres desde hace años en toda petición por HTTPS; que falten todos es raro, no una prueba
    let chrome = CHROME.captures(agent)?;
    let recent = chrome[1].parse::<u32>().is_ok_and(|v| v >= 100);
    let silent = ["sec-ch-ua", "sec-fetch-mode", "accept-language"]
        .iter()
        .all(|n| header(n).is_empty());
    (recent && headers.is_some() && silent).then(|| get("bot-odd"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: &str =
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko)";

    #[test]
    fn reconoce_y_no_acusa_de_mas() {
        let dir = std::env::temp_dir().join(format!("waf-bots-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("google.txt"), "66.249.64.0/19\n").unwrap();
        let lists = Lists::new(dir);
        let mut full = HeaderMap::new();
        full.insert("accept-language", "es".parse().unwrap());
        full.insert("sec-fetch-mode", "navigate".parse().unwrap());
        let mut hidden = full.clone();
        hidden.insert("sec-ch-ua", r#""HeadlessChrome";v="159""#.parse().unwrap());
        let chrome = format!("{MAC} Chrome/159.0.0.0 Safari/537.36");
        let google = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
        let bing = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)";
        let iphone = "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Mobile/15E148 Safari/604.1";
        let webview = "Mozilla/5.0 (Linux; Android 14; SM-A155M; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/150.0.0.0 Mobile Safari/537.36";
        let none = HeaderMap::new();
        for (agent, headers, ip, want) in [
            (
                &*format!("{MAC} HeadlessChrome/159.0.0.0 Safari/537.36"),
                &full,
                "1.1.1.1",
                Some("bot-automated"),
            ),
            (&*chrome, &hidden, "1.1.1.1", Some("bot-automated")),
            (&*chrome, &full, "1.1.1.1", None),
            (&*chrome, &none, "1.1.1.1", Some("bot-odd")),
            (google, &none, "1.1.1.1", Some("bot-fake")),
            (google, &none, "66.249.66.1", None),
            // sin la lista de Bing no se sabe
            (bing, &none, "1.1.1.1", None),
            (
                "Mozilla/5.0 (compatible; GPTBot/1.4; +https://openai.com/gptbot)",
                &none,
                "1.1.1.1",
                Some("bot-crawler"),
            ),
            ("curl/8.5.0", &none, "1.1.1.1", Some("bot-program")),
            (iphone, &none, "1.1.1.1", None),
            (webview, &none, "1.1.1.1", None),
            ("", &none, "1.1.1.1", None),
        ] {
            let found = find(agent, Some(headers), ip.parse().unwrap(), &lists);
            assert_eq!(found.map(|b| b.id), want, "{agent}");
        }
    }
}
