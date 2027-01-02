//! La base de datos del cloud. Solo este proceso se conecta a ella: los agentes y el panel le hablan a él.
//! Lo que se usa vive en memoria, y cada cambio se escribe antes de responder: solo las filas que cambiaron, todas en una
//! transacción. Sin `db.url` cada cosa queda en su archivo, para quien monta el suyo sin base. La primera vez que hay base
//! se mete lo que traía el archivo; después ese archivo ya no se lee.

use crate::store::{now, replace};
use mysql::{Conn, Opts, TxOpts, prelude::Queryable};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

/// Sin la letra de más al comparar: `a` y `A` son dos llaves.
pub const CHARSET: &str = "CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin";

/// Lo que puede demorar la base en volver a estar lista tras reiniciar la máquina.
const START: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
pub enum Kind {
    /// Hasta tantas letras
    Short(u16),
    Text,
    Number,
    Real,
    Bool,
    /// Lo que va por dentro: se lee junto con su fila
    Json,
}
use Kind::*;

impl Kind {
    fn sql(self) -> String {
        match self {
            Short(n) => format!("VARCHAR({n}) NULL"),
            Text => "MEDIUMTEXT NULL".into(),
            Number => "BIGINT UNSIGNED NULL".into(),
            Real => "DOUBLE NULL".into(),
            Bool => "BOOLEAN NULL".into(),
            Json => "JSON NULL".into(),
        }
    }

    fn write(self, v: &Value) -> Result<mysql::Value, String> {
        let wrong = || format!("no cabe en la tabla: {}", kind_of(v));
        Ok(match (self, v) {
            (_, Value::Null) => mysql::Value::NULL,
            (Json, v) => v.to_string().into(),
            (Short(_) | Text, Value::String(s)) => s.into(),
            (Number, v) => v.as_u64().ok_or_else(wrong)?.into(),
            (Real, v) => v.as_f64().ok_or_else(wrong)?.into(),
            (Bool, v) => v.as_bool().ok_or_else(wrong)?.into(),
            _ => return Err(wrong()),
        })
    }

    fn read(self, v: mysql::Value) -> Result<Value, String> {
        fn to<T: mysql::prelude::FromValue>(v: mysql::Value) -> Result<T, String> {
            mysql::from_value_opt(v).map_err(|e| e.to_string())
        }
        if v == mysql::Value::NULL {
            return Ok(Value::Null);
        }
        Ok(match self {
            Short(_) | Text => to::<String>(v)?.into(),
            Number => to::<u64>(v)?.into(),
            Real => to::<f64>(v)?.into(),
            Bool => to::<bool>(v)?.into(),
            Json => serde_json::from_str(&to::<String>(v)?).map_err(|e| e.to_string())?,
        })
    }
}

/// Sin el valor: puede ser de una cuenta.
fn kind_of(v: &Value) -> &'static str {
    match v {
        Value::Null => "nada",
        Value::Bool(_) => "sí o no",
        Value::Number(_) => "un número",
        Value::String(_) => "un texto",
        Value::Array(_) => "una lista",
        Value::Object(_) => "un objeto",
    }
}

/// Una lista de los datos, hecha tabla.
pub struct Table {
    pub name: &'static str,
    /// Cómo se llama la lista en los datos; vacío = los datos son la lista
    pub from: &'static str,
    /// Las primeras columnas son su llave
    pub keys: usize,
    /// La columna, el campo que guarda y su tipo. Si los datos son un mapa, el campo vacío es su llave
    pub columns: &'static [(&'static str, &'static str, Kind)],
    /// En qué orden estaban
    pub order: &'static str,
}

/// Llave → la fila completa, en el orden de las columnas.
type Rows = BTreeMap<Vec<String>, Vec<Value>>;

impl Table {
    fn create(&self) -> String {
        let columns = self.columns.iter().enumerate().map(|(i, (name, _, kind))| {
            let sql = kind.sql();
            // una llave nunca está vacía
            let sql = if i < self.keys {
                sql.replace(" NULL", " NOT NULL")
            } else {
                sql
            };
            format!("`{name}` {sql}, ")
        });
        let columns: String = columns.collect();
        format!(
            "CREATE TABLE IF NOT EXISTS `{}` ({columns}PRIMARY KEY ({})) {CHARSET}",
            self.name,
            self.names(self.keys)
        )
    }

    fn names(&self, most: usize) -> String {
        let names = self.columns.iter().take(most);
        let names: Vec<_> = names.map(|(name, ..)| format!("`{name}`")).collect();
        names.join(", ")
    }

    fn rows(&self, data: &Value) -> Result<Rows, String> {
        let list = if self.from.is_empty() {
            data
        } else {
            &data[self.from]
        };
        let one = |key: Option<&String>, item: &Value| {
            let item = item.as_object().ok_or("se esperaba un objeto")?;
            // un campo sin columna se perdería al reiniciar
            if let Some(lost) = item.keys().find(|k| self.columns.iter().all(|c| c.1 != *k)) {
                return Err(format!("{}: `{lost}` no tiene columna", self.name));
            }
            let row = self
                .columns
                .iter()
                .map(|(_, field, _)| match (field.is_empty(), key) {
                    (true, Some(key)) => Value::String(key.clone()),
                    _ => item.get(*field).cloned().unwrap_or_default(),
                });
            let row: Vec<Value> = row.collect();
            let key = row[..self.keys]
                .iter()
                .map(|v| v.as_str().map(String::from));
            let key: Option<Vec<String>> = key.collect();
            Ok((
                key.ok_or_else(|| format!("{}: una fila sin llave", self.name))?,
                row,
            ))
        };
        match list {
            Value::Array(list) => {
                let rows = list.iter().map(|item| one(None, item));
                let rows = rows.collect::<Result<Rows, String>>()?;
                // dos con la misma llave serían una sola fila: mejor no guardar que perder una
                if rows.len() < list.len() {
                    return Err(format!("{}: una fila repetida", self.name));
                }
                Ok(rows)
            }
            Value::Object(map) => map.iter().map(|(key, item)| one(Some(key), item)).collect(),
            _ => Ok(Rows::new()),
        }
    }

    fn read(&self, conn: &mut Conn) -> Result<Value, String> {
        let keyed = self.columns.iter().any(|c| c.1.is_empty());
        let mut list: Vec<Value> = vec![];
        let mut map = Map::new();
        let sql = format!(
            "SELECT {} FROM `{}` ORDER BY {}",
            self.names(usize::MAX),
            self.name,
            self.order
        );
        let rows: Vec<mysql::Row> = conn.exec(sql, ()).map_err(told)?;
        for row in rows {
            let mut item = Map::new();
            let mut key = String::new();
            for ((name, field, kind), v) in self.columns.iter().zip(row.unwrap()) {
                let v = kind
                    .read(v)
                    .map_err(|e| format!("{}.{name}: {e}", self.name))?;
                if field.is_empty() {
                    key = v.as_str().unwrap_or_default().into();
                } else if !v.is_null() {
                    item.insert((*field).into(), v);
                }
            }
            if keyed {
                map.insert(key, item.into());
            } else {
                list.push(item.into());
            }
        }
        Ok(if keyed { map.into() } else { list.into() })
    }

    fn write(&self, tx: &mut mysql::Transaction, old: &Rows, new: &Rows) -> Result<(), String> {
        let wheres = self.columns.iter().take(self.keys);
        let wheres: Vec<_> = wheres.map(|(name, ..)| format!("`{name}` = ?")).collect();
        let delete = format!("DELETE FROM `{}` WHERE {}", self.name, wheres.join(" AND "));
        for key in old.keys().filter(|k| !new.contains_key(*k)) {
            let key: Vec<mysql::Value> = key.iter().map(Into::into).collect();
            tx.exec_drop(&delete, key).map_err(told)?;
        }
        let rest = self.columns.iter().skip(self.keys);
        let rest: Vec<_> = rest
            .map(|(name, ..)| format!("`{name}` = VALUES(`{name}`)"))
            .collect();
        let put = format!(
            "INSERT INTO `{}` ({}) VALUES ({}) ON DUPLICATE KEY UPDATE {}",
            self.name,
            self.names(usize::MAX),
            vec!["?"; self.columns.len()].join(", "),
            rest.join(", ")
        );
        for (_, row) in new.iter().filter(|(key, row)| old.get(*key) != Some(*row)) {
            let values = self.columns.iter().zip(row);
            let values = values.map(|((name, _, kind), v)| {
                kind.write(v)
                    .map_err(|e| format!("{}.{name}: {e}", self.name))
            });
            let values = values.collect::<Result<Vec<_>, _>>()?;
            tx.exec_drop(&put, values).map_err(told)?;
        }
        Ok(())
    }
}

pub fn told(e: mysql::Error) -> String {
    format!("base de datos: {e}")
}

/// Dónde está la base: `db.url`, junto a la llave de Resend. `None` = no hay.
/// `mysql://garita:clave@localhost/garita?socket=/var/run/mysqld/mysqld.sock`
pub fn find() -> Result<Option<Opts>, String> {
    let dir = std::env::var_os("CREDENTIALS_DIRECTORY");
    let path = dir
        .map_or("/etc/garita".into(), PathBuf::from)
        .join("db.url");
    let url = match fs::read_to_string(&path) {
        Ok(url) => url,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    // sin repetir la dirección: lleva la clave
    let opts = Opts::from_url(url.trim());
    opts.map(Some)
        .map_err(|_| format!("{}: no es una dirección de MySQL", path.display()))
}

/// `patience`: cuánto esperar cada respuesta.
pub fn connect(db: &Opts, patience: Duration) -> Result<Conn, String> {
    let opts = mysql::OptsBuilder::from_opts(db.clone())
        .tcp_connect_timeout(Some(patience))
        .read_timeout(Some(patience))
        .write_timeout(Some(patience));
    Conn::new(opts).map_err(told)
}

/// Al arrancar se le espera: tras un reinicio de la máquina puede tardar más que Garita.
pub fn ready(db: &Opts) -> Result<(), String> {
    let start = Instant::now();
    loop {
        match connect(db, Duration::from_secs(5)) {
            Ok(_) => return Ok(()),
            Err(e) if start.elapsed() > START => return Err(e),
            Err(_) => std::thread::sleep(Duration::from_secs(1)),
        }
    }
}

struct Link {
    conn: Option<Conn>,
    /// Lo que hay en la base. `None` = no se sabe (una escritura falló a medias): la próxima lo escribe todo
    saved: Option<Vec<Rows>>,
}

pub struct Tables {
    db: Opts,
    tables: &'static [Table],
    link: Mutex<Link>,
}

impl Tables {
    fn link(&self) -> MutexGuard<'_, Link> {
        self.link.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn rows(&self, data: &impl Serialize) -> Result<Vec<Rows>, String> {
        let data = serde_json::to_value(data).map_err(|e| e.to_string())?;
        self.tables.iter().map(|t| t.rows(&data)).collect()
    }

    /// Una conexión viva: MySQL cierra las que llevan horas quietas.
    fn with<T>(&self, work: impl FnOnce(&mut Conn) -> Result<T, String>) -> Result<T, String> {
        let mut link = self.link();
        self.on(&mut link, work)
    }

    fn on<T>(
        &self,
        link: &mut Link,
        work: impl FnOnce(&mut Conn) -> Result<T, String>,
    ) -> Result<T, String> {
        let alive = link
            .conn
            .take()
            .and_then(|mut conn| conn.ping().is_ok().then_some(conn));
        let mut conn = match alive {
            Some(conn) => conn,
            None => connect(&self.db, Duration::from_secs(5))?,
        };
        let done = work(&mut conn)?;
        link.conn = Some(conn);
        Ok(done)
    }

    fn save(&self, data: &impl Serialize, file: Option<&str>) -> Result<(), String> {
        let new = self.rows(data)?;
        let mut link = self.link();
        if link.saved.as_ref() == Some(&new) && file.is_none() {
            return Ok(());
        }
        let old = link.saved.take();
        self.on(&mut link, |conn| {
            let mut tx = conn.start_transaction(TxOpts::default()).map_err(told)?;
            for (i, table) in self.tables.iter().enumerate() {
                match &old {
                    Some(old) => table.write(&mut tx, &old[i], &new[i])?,
                    None => {
                        let all = format!("DELETE FROM `{}`", table.name);
                        tx.query_drop(all).map_err(told)?;
                        table.write(&mut tx, &Rows::new(), &new[i])?;
                    }
                }
            }
            if let Some(file) = file {
                let sql = "INSERT INTO imports (file, at) VALUES (?, ?)";
                tx.exec_drop(sql, (file, now())).map_err(told)?;
            }
            tx.commit().map_err(told)
        })?;
        link.saved = Some(new);
        Ok(())
    }

    fn undo(&self, file: &str) -> Result<(), String> {
        self.with(|conn| {
            let mut tx = conn.start_transaction(TxOpts::default()).map_err(told)?;
            for table in self.tables {
                tx.query_drop(format!("DELETE FROM `{}`", table.name))
                    .map_err(told)?;
            }
            tx.exec_drop("DELETE FROM imports WHERE file = ?", (file,))
                .map_err(told)?;
            tx.commit().map_err(told)
        })
    }

    fn load<T: DeserializeOwned>(&self) -> Result<T, String> {
        let data = self.with(|conn| {
            if let [Table { from: "", .. }] = self.tables {
                return self.tables[0].read(conn);
            }
            let mut data = Map::new();
            for table in self.tables {
                data.insert(table.from.into(), table.read(conn)?);
            }
            Ok(data.into())
        })?;
        serde_json::from_value(data).map_err(|e| format!("base de datos: {e}"))
    }
}

/// Dónde queda algo: en sus tablas, o en su archivo.
pub enum Home {
    File(PathBuf),
    Db(Tables),
}

impl Home {
    /// Un archivo o una tabla ilegible es un error: seguir borraría lo que había.
    pub fn open<T>(
        dir: &Path,
        file: &str,
        db: Option<&Opts>,
        tables: &'static [Table],
    ) -> Result<(Self, T), String>
    where
        T: Serialize + DeserializeOwned + Default,
    {
        let path = dir.join(file);
        let read = || match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("{file}: {e}")),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(T::default()),
            Err(e) => Err(format!("{file}: {e}")),
        };
        let Some(db) = db else {
            let data = read()?;
            return Ok((Self::File(path), data));
        };
        let home = Tables {
            db: db.clone(),
            tables,
            link: Mutex::new(Link {
                conn: None,
                saved: None,
            }),
        };
        let known: Option<u64> = home.with(|conn| {
            let imports = "CREATE TABLE IF NOT EXISTS imports (file VARCHAR(64) NOT NULL PRIMARY KEY, at BIGINT UNSIGNED NOT NULL)";
            conn.query_drop(format!("{imports} {CHARSET}"))
                .map_err(told)?;
            for table in tables {
                conn.query_drop(table.create()).map_err(told)?;
            }
            conn.exec_first("SELECT at FROM imports WHERE file = ?", (file,))
                .map_err(told)
        })?;
        if known.is_none() {
            // las tablas de alguien más no se pisan
            let found: T = home.load()?;
            if home.rows(&found)?.iter().any(|rows| !rows.is_empty()) {
                return Err(format!(
                    "las tablas de {file} ya tienen datos y no se sabe de dónde"
                ));
            }
            let old: T = read()?;
            let old = home.rows(&old)?;
            home.save(&read()?, Some(file))?;
            // nada se da por pasado sin comparar: si algo quedó distinto, se deshace y sigue valiendo el archivo
            let same = home.load::<T>().and_then(|new| home.rows(&new));
            if same.as_ref() != Ok(&old) {
                home.undo(file)?;
                return Err(format!("{file} no quedó igual en la base: se deshizo"));
            }
            let count: BTreeMap<_, _> = tables
                .iter()
                .zip(&old)
                .map(|(t, rows)| (t.name, rows.len()))
                .collect();
            println!(
                "{}",
                serde_json::json!({ "level": "info", "msg": "ahora vive en la base de datos", "file": file, "rows": count })
            );
        }
        let data: T = home.load()?;
        let rows = home.rows(&data)?;
        home.link().saved = Some(rows);
        Ok((Self::Db(home), data))
    }

    pub fn save(&self, data: &impl Serialize) -> Result<(), String> {
        match self {
            Self::File(path) => {
                let bytes = serde_json::to_vec(data).map_err(|e| e.to_string())?;
                replace(path, &bytes).map_err(|e| format!("{}: {e}", path.display()))
            }
            Self::Db(tables) => tables.save(data, None),
        }
    }
}

/// Las fotos de los proyectos: `icon-<id>` en la carpeta, o la tabla `pictures`.
pub enum Pictures {
    Dir(PathBuf),
    Db(Tables),
}

impl Pictures {
    pub fn open(dir: &Path, db: Option<&Opts>) -> Result<Self, String> {
        let here = Self::Dir(dir.into());
        let Some(db) = db else { return Ok(here) };
        let home = Tables {
            db: db.clone(),
            tables: &[],
            link: Mutex::new(Link {
                conn: None,
                saved: None,
            }),
        };
        let sql = "CREATE TABLE IF NOT EXISTS pictures (id VARCHAR(64) NOT NULL PRIMARY KEY, image MEDIUMBLOB NOT NULL)";
        home.with(|conn| conn.query_drop(format!("{sql} {CHARSET}")).map_err(told))?;
        let there = Self::Db(home);
        let have = there.ids()?;
        for id in here.ids()?.difference(&have) {
            if let Some(image) = here.get(id) {
                there.put(id, &image)?;
            }
        }
        Ok(there)
    }

    pub fn ids(&self) -> Result<BTreeSet<String>, String> {
        match self {
            Self::Dir(dir) => {
                let files = fs::read_dir(dir).map_err(|e| e.to_string())?.flatten();
                let names = files.filter_map(|f| f.file_name().into_string().ok());
                Ok(names
                    .filter_map(|n| n.strip_prefix("icon-").map(String::from))
                    .collect())
            }
            Self::Db(t) => t.with(|conn| {
                let ids: Vec<String> = conn.query("SELECT id FROM pictures").map_err(told)?;
                Ok(ids.into_iter().collect())
            }),
        }
    }

    pub fn get(&self, id: &str) -> Option<Vec<u8>> {
        match self {
            Self::Dir(dir) => fs::read(dir.join(format!("icon-{id}"))).ok(),
            Self::Db(t) => {
                let sql = "SELECT image FROM pictures WHERE id = ?";
                t.with(|conn| conn.exec_first(sql, (id,)).map_err(told))
                    .ok()?
            }
        }
    }

    pub fn put(&self, id: &str, image: &[u8]) -> Result<(), String> {
        match self {
            Self::Dir(dir) => {
                replace(&dir.join(format!("icon-{id}")), image).map_err(|e| e.to_string())
            }
            Self::Db(t) => {
                let sql = "INSERT INTO pictures (id, image) VALUES (?, ?)";
                t.with(|conn| conn.exec_drop(sql, (id, image)).map_err(told))
            }
        }
    }

    pub fn remove(&self, id: &str) -> Result<(), String> {
        match self {
            Self::Dir(dir) => {
                fs::remove_file(dir.join(format!("icon-{id}"))).map_err(|e| e.to_string())
            }
            Self::Db(t) => {
                let sql = "DELETE FROM pictures WHERE id = ?";
                t.with(|conn| conn.exec_drop(sql, (id,)).map_err(told))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::cloud::{lessons, places, users};

    /// Cada campo de los datos tiene su columna: uno sin ella haría fallar todo guardado.
    #[test]
    fn a_ningun_campo_le_falta_columna() {
        for (tables, data) in [users::sample(), lessons::sample(), places::sample()] {
            for table in tables {
                let rows = table.rows(&data).unwrap();
                assert!(!rows.is_empty(), "{} sin ejemplo", table.name);
                for row in rows.values() {
                    for ((name, _, kind), v) in table.columns.iter().zip(row) {
                        let back = kind.write(v).and_then(|v| kind.read(v));
                        assert_eq!(back.as_ref(), Ok(v), "{}.{name}", table.name);
                    }
                }
            }
        }
        let lost = serde_json::json!({ "users": [{ "id": "a", "nuevo": 1 }] });
        assert!(
            users::sample().0[0]
                .rows(&lost)
                .unwrap_err()
                .contains("nuevo")
        );
    }
}
