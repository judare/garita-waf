//! Cambiar de versión o de configuración sin cortarle a nadie, tenga o no nginx un respaldo. El WAF guarda, arranca al que
//! sigue y le pasa sus puertos abiertos: lo que llega mientras tanto espera en la fila del sistema, y lo que estaba en curso
//! lo termina el viejo. Si el nuevo no arranca, el viejo sigue como si nada. Lo pide `garita restart`.

use std::{
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{
            net::{UnixDatagram, UnixStream},
            process::CommandExt,
        },
    },
    path::Path,
    process::Command,
    sync::{LazyLock, Mutex, PoisonError},
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{Notify, oneshot},
};

/// `127.0.0.1:4500=7`: los puertos que deja el anterior, separados por comas
const DOORS: &str = "GARITA_DOORS";
/// Por donde el nuevo avisa que ya recibe
const READY: &str = "GARITA_READY";
/// Lo que se espera a que arranque: si no, sigue el de antes
const START: Duration = Duration::from_secs(20);

/// Los puertos que se están atendiendo
static OPEN: Mutex<Vec<(String, RawFd)>> = Mutex::new(vec![]);
static ASKED: LazyLock<Notify> = LazyLock::new(Notify::new);
static ANSWER: Mutex<Option<oneshot::Sender<Result<(), String>>>> = Mutex::new(None);

fn lock<T>(what: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

fn inherited(name: &str) -> Option<RawFd> {
    std::env::var(name).ok()?.parse().ok()
}

/// Que no lo hereden los demás programas que arranque.
fn keep(fd: RawFd) -> bool {
    // solo cambia una marca del descriptor; si no existe, contesta -1
    unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) == 0 }
}

/// El puerto: el que dejó el anterior o, si no hay, uno nuevo.
pub async fn door(address: &str) -> std::io::Result<TcpListener> {
    let left = std::env::var(DOORS).unwrap_or_default();
    let mut left = left.split(',').filter_map(|d| d.split_once('='));
    let fd = left.find(|(a, _)| *a == address);
    let fd = fd.and_then(|(_, fd)| fd.parse::<RawFd>().ok());
    let listener = match fd.filter(|fd| keep(*fd)) {
        Some(fd) => {
            // lo dejó abierto `give` para este proceso, y nadie más lo toma
            let old = unsafe { std::net::TcpListener::from_raw_fd(fd) };
            old.set_nonblocking(true)?;
            TcpListener::from_std(old)?
        }
        None => TcpListener::bind(address).await?,
    };
    opened(address, &listener);
    Ok(listener)
}

/// El puerto se volvió a abrir (`drain.rs`).
pub fn opened(address: &str, listener: &TcpListener) {
    let mut open = lock(&OPEN);
    open.retain(|(a, _)| a != address);
    open.push((address.into(), listener.as_raw_fd()));
}

/// El puerto se va a cerrar.
pub fn closed(address: &str) {
    lock(&OPEN).retain(|(a, _)| a != address);
}

/// Ya se recibe: el anterior puede irse.
pub fn ready() {
    if let Some(fd) = inherited(READY).filter(|fd| keep(*fd)) {
        // lo dejó abierto `give` para este proceso
        let mut old = unsafe { UnixStream::from_raw_fd(fd) };
        let _ = old.write_all(b"1");
    }
}

/// Por qué aquí no se puede, si no se puede.
pub fn unable() -> Option<&'static str> {
    let set = |name: &str| std::env::var_os(name).is_some();
    if set("INVOCATION_ID") && !set("NOTIFY_SOCKET") {
        // systemd creería que se cayó y levantaría otro encima
        return Some("falta NotifyAccess=main en waf.service");
    }
    if *crate::drain::watch().borrow() {
        return Some("ya se está reiniciando");
    }
    None
}

/// Lo pide el panel local, y espera a que `main` lo haga.
pub async fn ask() -> Result<(), String> {
    let (tell, told) = oneshot::channel();
    *lock(&ANSWER) = Some(tell);
    ASKED.notify_one();
    told.await
        .unwrap_or_else(|_| Err("se pidió otra vez".into()))
}

pub async fn asked() {
    ASKED.notified().await;
}

pub fn answer(done: Result<(), String>) {
    if let Some(tell) = lock(&ANSWER).take() {
        let _ = tell.send(done);
    }
}

/// Arranca al que sigue con los puertos de este, y espera a que reciba. Bloquea.
pub fn give(config: &str) -> Result<(), String> {
    let fail = |e: std::io::Error| e.to_string();
    // no `current_exe`: al actualizar, el archivo de este ya se borró
    let program = std::env::args_os().next().ok_or("sin programa")?;
    let doors = lock(&OPEN).clone();
    let (mut mine, his) = UnixStream::pair().map_err(fail)?;
    let mut fds: Vec<RawFd> = doors.iter().map(|(_, fd)| *fd).collect();
    fds.push(his.as_raw_fd());
    let list: Vec<String> = doors.iter().map(|(a, fd)| format!("{a}={fd}")).collect();
    let mut next = Command::new(program);
    next.arg(config)
        .env(DOORS, list.join(","))
        .env(READY, his.as_raw_fd().to_string());
    // entre fork y exec solo cabe lo que no pide memoria: fcntl
    unsafe {
        next.pre_exec(move || {
            for fd in &fds {
                if libc::fcntl(*fd, libc::F_SETFD, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut child = next.spawn().map_err(fail)?;
    drop(his);
    mine.set_read_timeout(Some(START)).map_err(fail)?;
    let mut word = [0];
    // si se cae, su punta se cierra y no hay nada que leer
    if mine.read_exact(&mut word).is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return Err("el nuevo no arrancó".into());
    }
    if let Some(path) = std::env::var_os("NOTIFY_SOCKET") {
        // desde ahora el servicio es el nuevo; sin esto, systemd lo mataría al irse este
        tell(Path::new(&path), &format!("MAINPID={}", child.id())).map_err(|e| {
            let _ = child.kill();
            let _ = child.wait();
            format!("systemd: {e}")
        })?;
    }
    Ok(())
}

fn tell(path: &Path, text: &str) -> std::io::Result<()> {
    UnixDatagram::unbound()?
        .send_to(text.as_bytes(), path)
        .map(|_| ())
}
