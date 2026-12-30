//! Lo que el código de un proyecto necesita y nadie más debe ver (`secrets.get('LLAVE')`). Se pone en el servidor con
//! `garita secret set` y queda en `<data_dir>/secrets/<id>.json`: no pasa por el cloud ni se muestra en el panel.

use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{PoisonError, RwLock},
};

const MAX: usize = 50;
const MAX_VALUE: usize = 16 * 1024;

type Kept = BTreeMap<String, String>;

#[derive(Default)]
pub struct Secrets {
    dir: PathBuf,
    apps: RwLock<BTreeMap<String, Kept>>,
}

impl Secrets {
    pub fn open<'a>(dir: &Path, apps: impl Iterator<Item = &'a str>) -> Self {
        let dir = dir.join("secrets");
        let read = |app: &str| -> Option<Kept> {
            let bytes = fs::read(dir.join(format!("{app}.json"))).ok()?;
            serde_json::from_slice(&bytes).ok()
        };
        let apps = apps.filter_map(|a| Some((a.to_string(), read(a)?)));
        Self {
            apps: RwLock::new(apps.collect()),
            dir,
        }
    }

    pub fn get(&self, app: &str, name: &str) -> Option<String> {
        let apps = self.apps.read().unwrap_or_else(PoisonError::into_inner);
        apps.get(app)?.get(name).cloned()
    }

    /// Solo los nombres.
    pub fn names(&self, app: &str) -> Vec<String> {
        let apps = self.apps.read().unwrap_or_else(PoisonError::into_inner);
        apps.get(app)
            .map(|k| k.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Lo pone, o lo quita si `value` es `None`. Primero queda en disco.
    pub fn set(&self, app: &str, name: &str, value: Option<&str>) -> Result<(), String> {
        let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
        if name.is_empty() || name.len() > 60 || !name.chars().all(word) {
            return Err("El nombre lleva letras, números y _".into());
        }
        if value.is_some_and(|v| v.is_empty() || v.len() > MAX_VALUE) {
            return Err("El secreto está vacío o es demasiado largo".into());
        }
        let mut apps = self.apps.write().unwrap_or_else(PoisonError::into_inner);
        let mut kept = apps.get(app).cloned().unwrap_or_default();
        match value {
            Some(value) => {
                kept.insert(name.into(), value.into());
            }
            None if kept.remove(name).is_none() => return Err("No existe ese secreto".into()),
            None => {}
        }
        if kept.len() > MAX {
            return Err("Ya hay demasiados secretos".into());
        }
        self.write(app, &kept).map_err(|e| e.to_string())?;
        apps.insert(app.into(), kept);
        Ok(())
    }

    fn write(&self, app: &str, kept: &Kept) -> std::io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        let path = self.dir.join(format!("{app}.json"));
        let temp = path.with_extension("tmp");
        let _ = fs::remove_file(&temp);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(&serde_json::to_vec(kept)?)?;
        fs::rename(temp, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn guarda_solo_para_el_waf() {
        let dir = std::env::temp_dir().join(format!("waf-secrets-{}", std::process::id()));
        let s = Secrets::open(&dir, ["a"].into_iter());
        s.set("a", "LLAVE", Some("uno")).unwrap();
        s.set("a", "OTRA", Some("dos")).unwrap();
        s.set("a", "OTRA", None).unwrap();
        for (name, value) in [("", Some("x")), ("A B", Some("x")), ("A", Some(""))] {
            assert!(s.set("a", name, value).is_err());
        }
        assert!(s.set("a", "NADA", None).is_err());
        let s = Secrets::open(&dir, ["a", "b"].into_iter());
        assert_eq!(s.get("a", "LLAVE").as_deref(), Some("uno"));
        assert_eq!(s.get("b", "LLAVE"), None);
        assert_eq!(s.names("a"), ["LLAVE"]);
        let mode = fs::metadata(dir.join("secrets/a.json")).unwrap();
        assert_eq!(mode.permissions().mode() & 0o777, 0o600);
        let _ = fs::remove_dir_all(dir);
    }
}
