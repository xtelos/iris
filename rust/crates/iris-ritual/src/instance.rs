//! The THROWAWAY INSTANCE of an app iris launches: one folder that holds everything the app and whatever it starts may write, the exact environment that points
//! them there, and the teardown that ends every process of it and removes the folder.
//!
//! **Isolation.** The child inherits NOTHING of iris's environment. It gets `PATH`, `USER`, `LOGNAME`, `LANG`, `SHELL` and `DISPLAY` (and the X authority file, which
//! `HOME` would otherwise hide), and every place a program keeps state is inside the folder: `HOME`, `TMPDIR`, the XDG directories, the runtime directory and
//! the app's own variables the profile names (`isolate`). The session bus is switched off, so no keyring of the user's is read or written.
//!
//! **Which processes are the instance's.** Only those that name the folder: a variable of their environment points into it, or a `--switch=<folder>/...` of their
//! command line does (Chromium's helpers overwrite their environment block), and the descendants of the app recorded while it was alive. The folder's name is
//! random and made by this run, so a process of the user's own copy of the app can never match. A daemon that detaches and outlives the app is found by the
//! first test. Each signal goes through a pidfd, after the match is read again.
//!
//! **The end.** Drop (after the app's own process group is gone), an interrupt, and, for an iris that was SIGKILLed, the next iris that reaps (any verb) or launches
//! an app: a folder whose recorded creator is dead is ended and removed (only one made in this pid namespace: from another, a live creator looks dead).
//! Each look also records the descendants of whatever it finds, so a child that a background service handed a clean environment goes with that service.
//! What could not be ended or removed is said in [`Leftover`], which the verb turns into `leaked-server`.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use iris_os::{files, path};
use iris_proc::{marked, snapshot};
use iris_proc::sys::Sig;
use iris_session::localprofiles::App;
use iris_state::dirs::Env;

/// The name every instance folder starts with.
pub const PREFIX: &str = "iris-app-";
/// The longest folder path an instance is made at: an app's unix sockets lie below it and a socket path has 108 bytes.
const MAX_ROOT: usize = 64;
/// How long the processes of an instance are given after SIGTERM before SIGKILL, and the whole teardown's budget.
const TERM_GRACE: Duration = Duration::from_secs(3);
const REAP_BUDGET: Duration = Duration::from_secs(20);
/// The teardown is over when this many looks in a row find nobody: a daemon that was still being started has appeared by then.
const QUIET_LOOKS: u32 = 4;
const LOOK_EVERY: Duration = Duration::from_millis(250);

/// What the teardown could not end or remove (`None`: everything is gone). Shared with the verb that launched the app, which reads it after the run.
pub type Leftover = Arc<Mutex<Option<String>>>;

/// One instance: its folder, the environment for the child and what was recorded of its tree.
pub struct Instance {
    root: PathBuf,
    env: Vec<(String, String)>,
    recorded: Arc<Mutex<Vec<(u32, u64)>>>,
    leftover: Leftover,
    _interrupt: iris_proc::interrupt::Cleanup,
}

impl Instance {
    /// Make the folder under `tmp` and the environment for `app`, after ending whatever a dead iris left behind there.
    ///
    /// # Errors
    /// The sentence that says why no instance could be made: no display, a folder that cannot be made or whose path is too long for a socket under it.
    pub fn create(tmp: &Path, app: &App, env: &dyn Env, leftover: Leftover) -> Result<Instance, String> {
        let display = env.get("DISPLAY").filter(|d| !d.is_empty()).ok_or("the app opens a window and DISPLAY is not set, so iris cannot launch it here")?;
        sweep_dead(tmp);
        let me = std::process::id();
        let started = snapshot::read(me).map(|s| s.starttime).ok_or("this process's start time cannot be read, so no instance folder could be claimed")?;
        let root = tmp.join(format!("{PREFIX}{me}-{}", random_hex().map_err(|e| format!("no random name ({e})"))?));
        let Some(root_text) = root.to_str().map(str::to_string) else { return Err("the temporary directory's path is not UTF-8".to_string()) };
        if root_text.len() > MAX_ROOT {
            return Err(format!("the temporary directory is too deep for an app: {} bytes, and an app's unix socket path has 108 (set TMPDIR to a shorter one)", root_text.len()));
        }
        let make = |p: &Path| files::dir_builder(0o700).create(p).map_err(|e| format!("could not make {} ({e})", p.display()));
        make(&root)?;
        let recorded: Arc<Mutex<Vec<(u32, u64)>>> = Arc::default();
        let (job_root, job_recorded) = (root.clone(), recorded.clone());
        // registered before the app is spawned, so an interrupt runs it after the app's own group is gone (latest first)
        let interrupt = iris_proc::interrupt::register(move || {
            let _ = end(&job_root, &lock(&job_recorded));
        });
        let mut instance = Instance { root, env: Vec::new(), recorded, leftover, _interrupt: interrupt };
        fs::write(instance.root.join("owner"), format!("{me} {started} {}", snapshot::own_pid_namespace())).map_err(|e| format!("could not claim {root_text} ({e})"))?;
        let mut vars: Vec<(String, String)> = Vec::new();
        for (name, value) in [("PATH", "/usr/local/bin:/usr/bin:/bin"), ("USER", ""), ("LOGNAME", ""), ("LANG", ""), ("SHELL", "/bin/sh")] {
            let value = env.get(name).unwrap_or_else(|| value.to_string());
            if !value.is_empty() {
                vars.push((name.to_string(), value));
            }
        }
        vars.push(("DISPLAY".to_string(), display));
        let authority = env.get("XAUTHORITY").filter(|a| !a.is_empty()).or_else(|| env.get("HOME").map(|h| path::separated(&h, ".Xauthority")).filter(|a| Path::new(a).is_file()));
        if let Some(a) = authority {
            vars.push(("XAUTHORITY".to_string(), a));
        }
        vars.push(("DBUS_SESSION_BUS_ADDRESS".to_string(), "disabled:".to_string()));
        for (name, dir) in [("HOME", "h"), ("TMPDIR", "t"), ("XDG_CONFIG_HOME", "c"), ("XDG_CACHE_HOME", "k"), ("XDG_DATA_HOME", "d"), ("XDG_STATE_HOME", "s"), ("XDG_RUNTIME_DIR", "r")] {
            make(&instance.root.join(dir))?;
            vars.push((name.to_string(), path::separated(&root_text, dir)));
        }
        for (i, name) in app.isolate.iter().enumerate() {
            let dir = format!("i{i}");
            make(&instance.root.join(&dir))?;
            vars.push((name.clone(), path::separated(&root_text, &dir)));
        }
        instance.env = vars;
        Ok(instance)
    }

    #[must_use]
    pub fn env(&self) -> &[(String, String)] {
        &self.env
    }

    /// The instance's own `HOME`: the working directory of an app that names none.
    #[must_use]
    pub fn home(&self) -> PathBuf {
        self.root.join("h")
    }

    /// A guard that remembers who descends from `leader` when it is dropped, while the parent links still say so: the holder drops it BEFORE the app.
    #[must_use]
    pub fn recorder(&self, leader: u32) -> Recorder {
        Recorder { recorded: self.recorded.clone(), leader }
    }

    /// The instance's folder.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The same on an interrupt. Register it AFTER the app is spawned: jobs run latest first, so it looks before the app's own job kills it.
    #[must_use]
    pub fn record_on_interrupt(&self, leader: u32) -> iris_proc::interrupt::Cleanup {
        let recorded = self.recorded.clone();
        iris_proc::interrupt::register(move || record_into(&recorded, leader))
    }
}

/// See [`Instance::recorder`].
pub struct Recorder {
    recorded: Arc<Mutex<Vec<(u32, u64)>>>,
    leader: u32,
}

impl Drop for Recorder {
    fn drop(&mut self) {
        record_into(&self.recorded, self.leader);
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        if let Some(why) = end(&self.root, &lock(&self.recorded)) {
            *lock(&self.leftover) = Some(why);
        }
    }
}

fn record_into(recorded: &Mutex<Vec<(u32, u64)>>, leader: u32) {
    let found = snapshot::descendants_of(leader);
    lock(recorded).extend(found.iter().map(|d| (d.pid, d.starttime)));
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn random_hex() -> std::io::Result<String> {
    let mut bytes = [0u8; 4];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// The live processes of the instance at `root`: those that carry its folder and those recorded, still the same processes.
fn members(root: &str, recorded: &[(u32, u64)]) -> Vec<u32> {
    let mut found = marked::naming(root);
    for (pid, start) in recorded {
        if !found.contains(pid) && snapshot::running_start_in("/proc", *pid) == Some(*start) {
            found.push(*pid);
        }
    }
    found
}

/// End every process of the instance and remove its folder. `None` when both are gone, else the sentence that says what is left.
fn end(root: &Path, recorded: &[(u32, u64)]) -> Option<String> {
    let text = root.to_str()?;
    let mut recorded = recorded.to_vec();
    let began = Instant::now();
    let mut first_seen: std::collections::BTreeMap<u32, Instant> = std::collections::BTreeMap::new();
    let mut quiet = 0;
    let mut left = Vec::new();
    while quiet < QUIET_LOOKS {
        left = members(text, &recorded);
        // while their parent still lives: a child handed a clean environment has no other mark
        for pid in &left {
            for child in snapshot::descendants_of(*pid) {
                if child.pid != std::process::id() && !recorded.contains(&(child.pid, child.starttime)) {
                    recorded.push((child.pid, child.starttime));
                }
            }
        }
        quiet = if left.is_empty() { quiet + 1 } else { 0 };
        for pid in &left {
            let since = *first_seen.entry(*pid).or_insert_with(Instant::now);
            // pinned first, matched again, then signalled: the number cannot have been reused in between
            let Ok(pinned) = iris_proc::pin::pin(*pid) else { continue };
            if marked::names(*pid, text) || recorded.iter().any(|(p, start)| p == pid && snapshot::running_start_in("/proc", *pid) == Some(*start)) {
                let sig = if since.elapsed() < TERM_GRACE { Sig::Term } else { Sig::Kill };
                let _ = pinned.signal(sig, None);
            }
        }
        if began.elapsed() > REAP_BUDGET {
            break;
        }
        std::thread::sleep(LOOK_EVERY);
    }
    // a dying process can still write one file behind the first pass
    for _ in 0..10 {
        let ours = fs::symlink_metadata(root).is_ok_and(|m| m.is_dir() && Some(files::owner_uid(&m)) == snapshot::own_uid());
        if !ours || fs::remove_dir_all(root).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let mut said = Vec::new();
    if !left.is_empty() {
        said.push(format!("processes of the app's throwaway instance are still running: {left:?}"));
    }
    if root.exists() {
        said.push(format!("its folder {text} could not be removed"));
    }
    (!said.is_empty()).then(|| said.join("; "))
}

/// End and remove every instance under `tmp` whose creator is dead (an iris that was SIGKILLed ran no teardown). A folder whose creator is alive, or that does
/// not say who made it, is left alone.
pub fn sweep_dead(tmp: &Path) {
    let Ok(entries) = fs::read_dir(tmp) else { return };
    for entry in entries.flatten() {
        let ours = entry.file_name().to_string_lossy().starts_with(PREFIX) && entry.metadata().is_ok_and(|m| m.is_dir() && Some(files::owner_uid(&m)) == snapshot::own_uid());
        if !ours {
            continue;
        }
        let Ok(owner) = fs::read_to_string(entry.path().join("owner")) else { continue };
        let mut fields = owner.split_whitespace();
        let (Some(Ok(pid)), Some(Ok(start)), Some(namespace)) = (fields.next().map(str::parse::<u32>), fields.next().map(str::parse::<u64>), fields.next()) else { continue };
        if namespace == snapshot::own_pid_namespace() && snapshot::running_start_in("/proc", pid) != Some(start) {
            let _ = end(&entry.path(), &[]);
        }
    }
}
