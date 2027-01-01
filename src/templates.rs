//! Los archivos que entrega el honeypot: están en `honeypot/files/`, como plantillas de texto, y aquí se dice cuál va en
//! cada ruta y se llena lo que va entre `{{…}}` (`honeypot/README.md`). Uno nuevo: se crea allá y se agrega a `FILES`.

use crate::decoy::{Ask, Fake, HTML, JSON, Seed, TEXT, fake};
use regex::RegexSet;
use std::sync::LazyLock;

pub struct File {
    /// Dentro de `honeypot/files/`; su extensión dice de qué tipo se entrega
    pub name: &'static str,
    /// De `decoy::TYPES`
    pub decoy: &'static str,
    /// Cómo se llama la respuesta, para el panel
    pub reply: &'static str,
    /// Cómo termina la ruta. `^` = es la ruta entera; `*` = lo que sea, sin `/`. Vacía: la pide el código por su nombre
    pub at: &'static [&'static str],
    /// También podría ser de la app: solo se contesta si ella no la usa (`Bite::own`)
    pub maybe: bool,
    text: &'static str,
}

macro_rules! file {
    ($decoy:literal, $reply:literal, $name:literal, [$($at:literal),*]) => {
        file!($decoy, $reply, $name, [$($at),*], false)
    };
    ($decoy:literal, $reply:literal, $name:literal, [$($at:literal),*], $maybe:literal) => {
        File {
            name: $name,
            decoy: $decoy,
            reply: $reply,
            at: &[$($at),*],
            maybe: $maybe,
            text: include_str!(concat!("../honeypot/files/", $name)),
        }
    };
}

/// Gana la primera que coincide.
#[rustfmt::skip]
pub static FILES: &[File] = &[
    file!("env", "env", "env/env.txt", []),
    file!("env", "env", "env/dev-vars.txt", ["/.dev.vars", "/.dev.vars.*"]),

    file!("config", "settings", "config/config.js", ["/config.js", "/config.*.js", "/config/*.js", "/env.js", "/env-config.js", "/runtime-config.js", "/app-config.js", "/settings.js", "/constants.js", "/constant.js"]),
    file!("config", "settings", "config/keys.json", ["/api_keys.json", "/api-keys.json", "/keys.json", "/stripe-keys.json", "/stripe_keys.json", "/sendgrid_keys.json", "/sendgrid.json"]),
    file!("config", "settings", "config/settings.json", ["/config.*.json", "/config/production.json", "/config/staging.json", "/config/development.json", "/config/default.json", "/config/local.json", "/config/runtime.json", "/env.json", "/runtime-config.json", "/app-config.json"]),
    file!("config", "settings", "config/settings.yml", []),
    file!("config", "settings", "config/settings.properties", []),
    file!("config", "settings", "config/settings.py", ["/settings.py", "/settings_*.py", "/local_settings.py", "/config.py"]),
    file!("config", "settings", "config/database.yml", ["/database.yml", "/database.yaml"]),
    file!("config", "config", "config/wp-config.txt", []),

    file!("git", "git", "git/config.txt", []),
    file!("git", "git", "git/description.txt", []),
    file!("git", "git", "git/exclude.txt", []),
    file!("git", "git", "git/packed-refs.txt", []),
    file!("git", "git", "git/info-refs.txt", []),
    file!("git", "git", "git/fetch-head.txt", []),
    file!("git", "git", "git/log.txt", []),
    file!("git", "git", "git/stash-log.txt", []),
    file!("git", "git", "git/README.md", []),
    file!("git", "git", "git/deploy.sh", []),

    file!("ai", "assistant", "ai/claude-credentials.json", ["/.claude/.credentials.json", "/.claude/credentials.json"]),
    file!("ai", "assistant", "ai/claude-settings.json", ["/.claude/settings.json", "/.claude/settings.*.json", "/.claude.json"]),
    file!("ai", "assistant", "ai/codex-auth.json", ["/.codex/auth.json", "/opencode/auth.json"]),
    file!("ai", "assistant", "ai/mcp.json", ["^/mcp.json", "/.mcp.json", "/.cursor/mcp.json", "/.vscode/mcp.json", "/.gemini/settings.json", "/mcp_config.json", "/claude_desktop_config.json"]),
    file!("ai", "assistant", "ai/instructions.md", ["^/claude.md", "^/agents.md", "/.claude/claude.md", "/.cursorrules", "/.github/copilot-instructions.md"], true),
    file!("ai", "n8n", "ai/n8n-settings.json", ["^/rest/settings"], true),
    file!("ai", "n8n", "ai/n8n-workflows.json", ["^/rest/workflows", "^/api/v1/workflows"], true),
    file!("ai", "n8n", "ai/n8n-executions.json", ["^/rest/executions", "^/api/v1/executions"], true),

    file!("cloud", "aws", "cloud/aws-credentials.txt", []),
    file!("cloud", "aws", "cloud/aws.json", ["/aws.json", "/aws-config.json", "/aws_config.json"]),
    file!("cloud", "google", "cloud/firebase-config.js", ["/firebase*config*.js"]),
    file!("cloud", "google", "cloud/firebase-config.json", ["/firebase*config*"]),
    file!("cloud", "google", "cloud/service-account.json", ["/*service-account*.json", "/*service_account*.json", "/*serviceaccount*.json", "/*firebase-admin*.json", "/*firebase_admin*.json", "/*firebaseadmin*.json", "/*gcp*.json", "/*google-credentials*.json", "/*google_credentials*.json", "/*googlecredentials*.json", "/*application_default*.json", "/*application-default*.json"]),
    file!("cloud", "terraform", "cloud/terraform.tfstate.json", ["/*.tfstate", "/*.tfstate.backup", "/.tfstate"]),
    file!("cloud", "terraform", "cloud/terraform.tfvars.txt", ["/*.tfvars"]),
    file!("cloud", "terraform", "cloud/terraform.tfvars.json", ["/*.tfvars.json"]),

    file!("deploy", "npmrc", "deploy/npmrc.txt", ["/.npmrc"]),
    file!("deploy", "compose", "deploy/docker-compose.yml", ["/docker-compose*.yml", "/docker-compose*.yaml", "/compose.yml", "/compose.yaml", "/compose.*.yml", "/compose.*.yaml"]),
    file!("deploy", "hosting", "deploy/vercel.json", ["/vercel.json", "/now.json"]),
    file!("deploy", "hosting", "deploy/vercel-project.json", ["/.vercel/project.json"]),
    file!("deploy", "hosting", "deploy/netlify.toml", ["/netlify.toml"]),
    file!("deploy", "hosting", "deploy/wrangler.toml", ["/wrangler.toml"]),
    file!("deploy", "hosting", "deploy/firebase.json", ["/firebase.json"]),
    file!("deploy", "package", "deploy/package.json", ["/package.json"]),
    file!("deploy", "sftp", "deploy/composer-auth.json", ["/auth.json"]),
    file!("deploy", "sftp", "deploy/sftp.json", ["/sftp.json", "/sftp-config.json", "/ftp-sync.json", "/.remote-sync.json", "/.ftpconfig"]),

    file!("router", "device", "router/hnap.xml", ["/hnap1"]),
];

/// Cada ruta de `FILES`, con el archivo que le toca.
static PATHS: LazyLock<(RegexSet, Vec<usize>)> = LazyLock::new(|| {
    let (mut all, mut of) = (vec![], vec![]);
    for (n, file) in FILES.iter().enumerate() {
        for at in file.at {
            let (start, at) = at.strip_prefix('^').map_or(("", *at), |at| ("^/*", at));
            let at = at.trim_start_matches(if start.is_empty() { "" } else { "/" });
            all.push(format!(
                "{start}{}$",
                regex::escape(at).replace(r"\*", "[^/]*")
            ));
            of.push(n);
        }
    }
    (RegexSet::new(all).expect("se escribió bien"), of)
});

/// El archivo que imita esta ruta, ya sin mayúsculas ni nada codificado.
pub fn find(path: &str) -> Option<&'static File> {
    let (set, of) = &*PATHS;
    let first = set.matches(path.trim_end_matches('/')).into_iter().next()?;
    FILES.get(of[first])
}

/// Uno por su nombre.
pub fn named(name: &str) -> &'static File {
    let file = FILES.iter().find(|f| f.name == name);
    file.unwrap_or_else(|| panic!("falta {name} en FILES"))
}

impl File {
    fn kind(&self) -> &'static str {
        match self.name.rsplit_once('.').map_or("", |(_, e)| e) {
            "json" => JSON,
            "js" => "application/javascript; charset=UTF-8",
            "xml" => "text/xml; charset=UTF-8",
            "html" => HTML,
            _ => TEXT,
        }
    }

    /// Lo que se contesta.
    pub fn give(&self, ask: &Ask, seed: &Seed) -> Fake {
        self.with(ask, seed, &[])
    }

    /// Con lo que solo sabe quien lo pide: `{{commit}}`.
    pub fn with(&self, ask: &Ask, seed: &Seed, more: &[(&str, &str)]) -> Fake {
        let (text, keys) = fill(self.text, ask, seed, more);
        let goal = match self.decoy {
            "router" => "network",
            _ if self.reply == "n8n" => "ai",
            _ => "secrets",
        };
        Fake {
            decoy: Some(self.decoy),
            keys,
            ..fake(self.reply, goal, self.kind(), text)
        }
    }
}

/// La plantilla llena, y las llaves señuelo que quedaron adentro.
fn fill(page: &str, ask: &Ask, seed: &Seed, more: &[(&str, &str)]) -> (String, Vec<String>) {
    let (mut out, mut keys) = (String::with_capacity(page.len() * 2), vec![]);
    let mut rest = page;
    while let Some((before, after)) = rest.split_once("{{") {
        out += before;
        let Some((inside, after)) = after.split_once("}}") else {
            break;
        };
        let words: Vec<&str> = inside.split(' ').collect();
        if let Some(text) = value(&words, ask, seed, more) {
            if words[0] == "key" && !keys.contains(&text) {
                keys.push(text.clone());
            }
            out += &text;
        } else {
            debug_assert!(false, "no se entiende {{{{{inside}}}}}");
        }
        rest = after;
    }
    (out + rest, keys)
}

fn value(words: &[&str], ask: &Ask, seed: &Seed, more: &[(&str, &str)]) -> Option<String> {
    let size = |n: &str| n.parse::<usize>().ok();
    let many = |n: &str| n.parse::<u64>().ok();
    // `aws_secret` es el mismo nombre que usa el resto del honeypot: "aws secret"
    let name = words.get(1).map_or(String::new(), |w| w.replace('_', " "));
    Some(match words {
        ["host"] => ask.host.into(),
        ["hint"] => seed.riddle().text,
        // partido: nadie debe tomar una plantilla por una llave de verdad
        ["private"] => "PRIVATE".into(),
        ["mysql"] => seed.mysql(),
        ["key", _, n] => seed.key(&name, "", size(n)?),
        ["key", _, n, before] => seed.key(&name, before, size(n)?),
        ["mixed", _, n] => seed.mixed(&name, size(n)?),
        ["hex", _, n] => seed.hex(&name, size(n)?),
        ["number", _, below] => seed.number(&name, many(below)?).to_string(),
        ["number", _, below, from] => (many(from)? + seed.number(&name, many(below)?)).to_string(),
        ["lines", _, count, n, between] => (0..size(count)?)
            .map(|i| Some(seed.mixed(&format!("{name} {i}"), size(n)?)))
            .collect::<Option<Vec<_>>>()?
            .join(between),
        [one] => more.iter().find(|(k, _)| k == one)?.1.into(),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decoy, honeypot::Bite};
    use std::{collections::BTreeSet, fs, path::Path};

    fn names(at: &Path, all: &mut BTreeSet<String>) {
        for entry in fs::read_dir(at).unwrap().flatten() {
            if entry.path().is_dir() {
                names(&entry.path(), all);
            } else if entry.file_name() != ".DS_Store" {
                let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("honeypot/files");
                all.insert(
                    entry
                        .path()
                        .strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
    }

    #[test]
    fn todo_archivo_se_entrega_y_queda_lleno() {
        let mut on_disk = BTreeSet::new();
        names(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("honeypot/files"),
            &mut on_disk,
        );
        let listed: BTreeSet<_> = FILES.iter().map(|f| f.name.to_string()).collect();
        assert_eq!(on_disk, listed, "honeypot/files y FILES no dicen lo mismo");
        let bite = Bite::default();
        let ask = Ask::new("GET", "/x", "", "tienda.example.com", &bite, 0);
        let git = ["commit", "stash", "short", "who", "at", "zero", "message"].map(|k| (k, "1"));
        for file in FILES {
            let of = |ip: &str| file.with(&ask, &Seed::new(ip, "MARCAX"), &git);
            let said = of("a");
            let text = String::from_utf8(said.body).unwrap();
            assert!(!text.contains("{{"), "{}: {text}", file.name);
            assert!(decoy::TYPES.contains(&file.decoy), "{}", file.name);
            assert!(
                said.keys
                    .iter()
                    .all(|k| k.contains("MARCAX") && text.contains(k)),
                "{}",
                file.name
            );
            assert_eq!(
                file.text.contains("{{key "),
                !said.keys.is_empty(),
                "{}",
                file.name
            );
            if said.kind == JSON {
                let read = serde_json::from_str::<serde_json::Value>(&text);
                assert!(read.is_ok(), "{}: {read:?}", file.name);
            }
            if file.name.ends_with(".toml") {
                assert!(text.parse::<toml::Table>().is_ok(), "{}", file.name);
            }
        }
    }

    #[test]
    fn cada_ruta_lleva_a_su_archivo() {
        for (path, name) in [
            ("/vercel.json", "deploy/vercel.json"),
            ("/app/vercel.json", "deploy/vercel.json"),
            ("/.dev.vars", "env/dev-vars.txt"),
            ("/config.js", "config/config.js"),
            ("/config.prod.json", "config/settings.json"),
            ("/server/settings_prod.py", "config/settings.py"),
            ("/terraform.tfstate.backup", "cloud/terraform.tfstate.json"),
            (
                "/terraform/terraform.tfvars.json",
                "cloud/terraform.tfvars.json",
            ),
            ("/.codex/auth.json", "ai/codex-auth.json"),
            ("/auth.json", "deploy/composer-auth.json"),
            ("/.claude/.credentials.json", "ai/claude-credentials.json"),
            ("//mcp.json", "ai/mcp.json"),
            ("/rest/settings/", "ai/n8n-settings.json"),
            ("/firebase-config.js", "cloud/firebase-config.js"),
            ("/firebase.json", "deploy/firebase.json"),
            ("/docker-compose.prod.yml", "deploy/docker-compose.yml"),
            ("/gcp-credentials.json", "cloud/service-account.json"),
            ("/.vscode/sftp.json", "deploy/sftp.json"),
        ] {
            assert_eq!(find(path).map(|f| f.name), Some(name), "{path}");
        }
        for path in [
            "/",
            "/carrito",
            "/.well-known/mcp.json",
            "/v1/rest/settings",
            "/mi-vercel.json",
            "/docs/agents.md",
            "/config.js/x",
        ] {
            assert!(find(path).is_none(), "{path}");
        }
    }
}
