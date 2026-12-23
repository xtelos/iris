//! What the dev-server tests of P8-32 share: a private root (the home, the state files and the checkout `~/fakerepo` of one test), a port outside the
//! ephemeral range, the frozen Python's `servers.start` and `servers.stop` run as a SEPARATE PROCESS (so a record is written by one implementation and
//! read by the other, and the leader's parent is gone as it is after a real `iris serve`), and the cleanup that ends only what a test started.
//!
//! No process is found by its name: a pid here is one the test spawned, one a result named (`survivors`, a port only this test chose) or one a script
//! of the test wrote to a file, and it is ended through a pidfd after its identity was read.
#![allow(dead_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use iris_proc::pin::pin;
use iris_proc::snapshot;
use iris_proc::sys::Sig;
use iris_ritual::servers::{self, Clock, DevProfile, RealClock};
use iris_verdict::Value;

static SERIAL: Mutex<()> = Mutex::new(());

pub fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A port nothing listens on and the kernel will not hand to an outgoing connection: below `ip_local_port_range`. (`bind` is the probe; a port
/// found free here is only held by something naming this exact number.)
pub fn port_outside_the_ephemeral_range() -> i64 {
    let range = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").unwrap_or_default();
    let low: i64 = range.split_whitespace().next().and_then(|t| t.parse().ok()).unwrap_or(32768);
    let ceiling = low.min(49152) - 1;
    let seed = i64::from(std::process::id()) + i64::from(Instant::now().elapsed().subsec_nanos());
    for i in 0..400 {
        let port = 20000 + (seed + i * 7919) % (ceiling - 20000).max(1);
        if std::net::TcpListener::bind(("127.0.0.1", port as u16)).is_ok() {
            return port;
        }
    }
    panic!("no free port below {ceiling} outside the ephemeral range");
}

/// One test's world: `HOME` with a checkout `fakerepo`, the two state files, a private `TMPDIR`.
pub struct Private {
    pub root: PathBuf,
    pub env: HashMap<String, String>,
    /// False for a world another process made (`attach`): it is that process's to remove.
    owned: bool,
}

impl Private {
    pub fn new(name: &str) -> Private {
        static NEXT: Mutex<u32> = Mutex::new(0);
        let n = {
            let mut g = NEXT.lock().unwrap();
            *g += 1;
            *g
        };
        let root = std::env::temp_dir().join(format!("iris-srv-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("fakerepo")).unwrap();
        std::fs::create_dir_all(root.join("tmp")).unwrap();
        let at = |p: &str| root.join(p).to_string_lossy().into_owned();
        let mut env = HashMap::new();
        env.insert("HOME".to_string(), root.to_string_lossy().into_owned());
        env.insert("TMPDIR".to_string(), at("tmp"));
        env.insert("IRIS_STATE".to_string(), at("servers.json"));
        env.insert("IRIS_SESSIONS".to_string(), at("sessions.json"));
        env.insert("XDG_STATE_HOME".to_string(), at("state"));
        env.insert("XDG_CONFIG_HOME".to_string(), at("config"));
        Private { root, env, owned: true }
    }

    /// The world another process of this test made, read from its root: the same environment, and not removed when this value is dropped.
    pub fn attach(root: &Path) -> Private {
        let mut p = Private::new("attached");
        let _ = std::fs::remove_dir_all(&p.root);
        p.owned = false;
        let at = |rel: &str| root.join(rel).to_string_lossy().into_owned();
        p.env.insert("HOME".to_string(), root.to_string_lossy().into_owned());
        p.env.insert("TMPDIR".to_string(), at("tmp"));
        p.env.insert("IRIS_STATE".to_string(), at("servers.json"));
        p.env.insert("IRIS_SESSIONS".to_string(), at("sessions.json"));
        p.env.insert("XDG_STATE_HOME".to_string(), at("state"));
        p.env.insert("XDG_CONFIG_HOME".to_string(), at("config"));
        p.root = root.to_path_buf();
        p
    }

    pub fn repo(&self) -> PathBuf {
        self.root.join("fakerepo")
    }

    pub fn profile(&self, port: i64, start: &str) -> DevProfile {
        DevProfile { name: "fakerepo".to_string(), port, host: "localhost".to_string(), scheme: "http".to_string(), start: Some(start.to_string()) }
    }

    pub fn servers_file(&self) -> PathBuf {
        self.root.join("servers.json")
    }

    /// Write an executable script into the checkout.
    pub fn script(&self, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = self.repo().join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

}

impl Drop for Private {
    fn drop(&mut self) {
        if self.owned {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
}

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap().parent().unwrap().to_path_buf()
}

/// A JSON document as the tree's own [`Value`].
pub fn parse_json(text: &str) -> Value {
    iris_state::json::loads(text.as_bytes()).unwrap_or_else(|e| panic!("not JSON ({e:?}): {text}"))
}

pub fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

pub fn survivors_of(v: &Value) -> Vec<i64> {
    match v.get("survivors") {
        Some(Value::List(l)) => l.iter().filter_map(|x| if let Value::Int(n) = x { Some(*n) } else { None }).collect(),
        _ => Vec::new(),
    }
}

/// End whatever still listens on `port`, one pid at a time, each through a pin (a process read and held before the signal), retried: a test that
/// spawns an escaping process cleans up without trusting the code it is testing.
pub fn clear_port(port: i64) {
    for _ in 0..20 {
        match servers::listeners(port as u32, true) {
            // nobody holds it, or lsof cannot run at all (nothing more to do from here)
            servers::Listeners::Read(held) if held.is_empty() => return,
            servers::Listeners::Unreadable => return,
            servers::Listeners::Read(held) => {
                for pid in held {
                    if let Ok(p) = pin(pid) {
                        let _ = p.signal(Sig::Kill, None);
                    }
                }
            }
            // a listener lsof did not name on this look (a child that bound a moment after it ran, or one it may not see): ask again, never return and leave it running
            servers::Listeners::HeldUnseen => {}
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// End one process this test knows by pid AND start time (the pair it read when it first saw it), through a pin: a reused number is not touched.
pub fn end_known(pid: u32, starttime: u64) {
    if let Ok(p) = pin(pid) {
        if p.snapshot().is_some_and(|s| s.starttime == starttime) {
            let _ = p.signal(Sig::Kill, None);
        }
    }
}

/// Is `pid` still THE process with this start time and running? (A number reused by another process is a different start time: not it.)
pub fn running_as(pid: u32, starttime: u64) -> bool {
    snapshot::read(pid).is_some_and(|s| s.starttime == starttime && s.is_running())
}

pub fn wait_until(what: &str, secs: f64, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs_f64(secs);
    while !f() {
        assert!(Instant::now() < end, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Read a pid a test script wrote to `path`, waiting for it.
pub fn pid_file(path: &Path) -> u32 {
    let mut pid = 0;
    wait_until(&format!("{} to be written", path.display()), 10.0, || {
        pid = std::fs::read_to_string(path).ok().and_then(|t| t.trim().parse().ok()).unwrap_or(0);
        pid != 0
    });
    pid
}

pub fn real() -> &'static RealClock {
    &RealClock
}

/// A `Clock` is a trait object in `Ctx`; this names the real one.
pub fn clock() -> &'static dyn Clock {
    &RealClock
}
