//! Traer de otro WAF a quién se bloqueó y en quién se confía, con sus fechas: `garita import <proyecto> <archivo>`.
//! Se puede repetir: lo que ya está no se toca, y lo que alguien haya decidido aquí manda.

use ipnet::IpNet;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    accounts::By,
    ip, rules,
    store::{AccountBlock, AccountTrust, Block, MAX_ACCOUNTS, Store, Trusted, now},
};

/// Lo que cabe en un archivo.
pub const MAX: usize = 5000;
const MAX_TRUSTED: usize = 1000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Import {
    pub app: String,
    #[serde(default)]
    blocks: Vec<Address>,
    #[serde(default)]
    trusted: Vec<Address>,
    #[serde(default)]
    accounts: Vec<Account>,
    #[serde(default)]
    trusted_accounts: Vec<Account>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Address {
    ip: String,
    /// Por qué: `sqli`, `flood`… Uno que no se conoce queda como puesto a mano
    #[serde(default)]
    kind: String,
    #[serde(default)]
    note: String,
    /// Desde cuándo, en milisegundos; si no se dice, ahora
    at: Option<u64>,
    /// `None` = hasta que alguien lo quite
    until: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Account {
    by: By,
    id: String,
    name: Option<String>,
    #[serde(default)]
    note: String,
    at: Option<u64>,
    until: Option<u64>,
}

const KINDS: [&str; 9] = [
    "probe",
    "sqli",
    "rce",
    "traversal",
    "operator",
    "xss",
    "tool",
    "mongo",
    rules::FLOOD,
];

fn clean(text: &str) -> String {
    let text = text.trim().chars().filter(|c| !c.is_control());
    text.take(200).collect()
}

fn nets(list: &[Address], wide: fn(&IpNet) -> bool) -> Result<Vec<IpNet>, String> {
    let read = |a: &Address| {
        let net = ip::parse_net(&a.ip).filter(wide);
        net.ok_or_else(|| format!("No es una IP, o el rango es demasiado grande: {}", a.ip))
    };
    list.iter().map(read).collect()
}

/// Todo o nada: con un dato malo no entra ninguno. Cuenta lo nuevo, lo que ya estaba y lo que se dejó por fuera.
pub fn run(
    store: &mut Store,
    input: Import,
    has_accounts: bool,
    wide: fn(&IpNet) -> bool,
) -> Result<Value, String> {
    let (app, today) = (input.app, now());
    let total = input.blocks.len()
        + input.trusted.len()
        + input.accounts.len()
        + input.trusted_accounts.len();
    if total == 0 {
        return Err("El archivo no trae nada".into());
    }
    if total > MAX {
        return Err(format!("Son demasiados: caben {MAX}"));
    }
    let blocks = nets(&input.blocks, wide)?;
    let trusted = nets(&input.trusted, wide)?;
    let people = || input.accounts.iter().chain(&input.trusted_accounts);
    if people().next().is_some() && !has_accounts {
        return Err("El proyecto no dice de quién es cada sesión: falta [apps.identity]".into());
    }
    if let Some(bad) =
        people().find(|a| a.id.trim().is_empty() || a.id.trim().chars().count() > 120)
    {
        return Err(format!("Esa cuenta no sirve: {:?}", bad.id));
    }
    if store.state.accounts.len() + input.accounts.len() > MAX_ACCOUNTS
        || store.state.trusted_accounts.len() + input.trusted_accounts.len() > MAX_TRUSTED
    {
        return Err("Son demasiadas cuentas".into());
    }

    let (mut added, mut kept, mut expired) = ([0; 4], 0, 0);
    let mut skipped: Vec<String> = vec![];
    let old = |at: Option<u64>| at.unwrap_or(today).min(today);
    let over = |until: Option<u64>| until.is_some_and(|u| u <= today);
    let here = |scope: &Option<String>| scope.as_ref().is_none_or(|s| *s == app);

    // primero la confianza: lo de este archivo que choque con ella no se bloquea
    for (a, net) in input.trusted.iter().zip(trusted) {
        if store.is_trusted(&net, &app) {
            kept += 1;
        } else if store
            .state
            .blocks
            .iter()
            .any(|b| here(&b.scope) && b.until.is_none_or(|u| u > today) && net.contains(&b.net))
        {
            skipped.push(format!("{} está bloqueada aquí", ip::show(&net)));
        } else {
            store.state.trusted.push(Trusted {
                net,
                scope: Some(app.clone()),
                note: clean(&a.note),
                at: old(a.at),
                until: None,
                used: Some(today),
            });
            added[1] += 1;
        }
    }
    for (a, net) in input.blocks.iter().zip(blocks) {
        let now_blocked =
            |b: &Block| b.net == net && here(&b.scope) && b.until.is_none_or(|u| u > today);
        if over(a.until) {
            expired += 1;
        } else if store.state.blocks.iter().any(now_blocked) {
            kept += 1;
        } else if store.is_trusted(&net, &app) {
            skipped.push(format!("{} es de confianza aquí", ip::show(&net)));
        } else {
            let kind = KINDS.iter().find(|k| **k == a.kind);
            let kind = kind.unwrap_or(&rules::MANUAL).to_string();
            store.block(Block {
                net,
                rule: kind.clone(),
                kind,
                app: app.clone(),
                scope: Some(app.clone()),
                detail: clean(&a.note),
                at: old(a.at),
                until: a.until,
                hits: 0,
                account: None,
            });
            added[0] += 1;
        }
    }
    let name = |a: &Account| a.name.as_deref().map(clean).filter(|n| !n.is_empty());
    let trusts = |store: &Store, a: &Account| {
        let mut list = store.state.trusted_accounts.iter();
        list.any(|t| t.app == app && t.by == a.by && t.id == a.id.trim())
    };
    let blocked = |store: &Store, a: &Account| {
        let mut list = store.state.accounts.iter();
        list.any(|b| b.is(&app, a.by, a.id.trim()) && b.until.is_none_or(|u| u > today))
    };
    for a in &input.trusted_accounts {
        if trusts(store, a) {
            kept += 1;
        } else if blocked(store, a) {
            skipped.push(format!("la cuenta {} está bloqueada aquí", a.id.trim()));
        } else {
            store.trust_account(AccountTrust {
                app: app.clone(),
                by: a.by,
                id: a.id.trim().into(),
                name: name(a),
                note: clean(&a.note),
                at: old(a.at),
            });
            added[3] += 1;
        }
    }
    for a in &input.accounts {
        if over(a.until) {
            expired += 1;
        } else if blocked(store, a) {
            kept += 1;
        } else if trusts(store, a) {
            skipped.push(format!("la cuenta {} es de confianza aquí", a.id.trim()));
        } else {
            store.block_account(AccountBlock {
                app: app.clone(),
                by: a.by,
                id: a.id.trim().into(),
                name: name(a),
                note: clean(&a.note),
                at: old(a.at),
                until: a.until,
                ips: false,
                hits: 0,
                nets: vec![],
                own: false,
            });
            added[2] += 1;
        }
    }
    store.touch();
    let [blocks, trusted, accounts, trusted_accounts] = added;
    Ok(json!({
        "blocks": blocks, "trusted": trusted, "accounts": accounts, "trusted_accounts": trusted_accounts,
        "kept": kept, "expired": expired, "skipped": skipped,
    }))
}
