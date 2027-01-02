//! El agente (`waf`) y el cloud (`garita-cloud`, con el feature `cloud`).

pub mod accounts;
pub mod activity;
pub mod admin;
pub mod alerts;
pub mod around;
pub mod audit;
pub mod behavior;
pub mod body;
pub mod bots;
pub mod cli;
#[cfg(feature = "cloud")]
pub mod cloud;
pub mod config;
pub mod cost;
pub mod crowds;
pub mod decoy;
pub mod drain;
pub mod engine;
pub mod fields;
pub mod files;
pub mod findings;
pub mod geo;
pub mod grade;
pub mod handoff;
pub mod honeypot;
pub mod hooks;
pub mod identity;
pub mod import;
pub mod ip;
pub mod link;
pub mod lists;
pub mod lures;
pub mod memory;
pub mod neural;
pub mod proxy;
pub mod reputation;
pub mod rules;
pub mod scripts;
pub mod secrets;
pub mod stats;
pub mod store;
pub mod templates;
pub mod tools;
pub mod trend;
pub mod usage;
pub mod wire;

/// Al azar, en hexadecimal: sirve de llave.
pub fn random<const N: usize>() -> String {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).expect("el sistema da números al azar");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
