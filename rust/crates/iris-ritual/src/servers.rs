//! Dev servers, supervised as TREES (P8-32): `servers.start`, `servers.stop`, `appearing`, `survivors` and the listener checks, a port of
//! the frozen `iris/servers.py` over the supervisor (`iris-proc`) and the registry (`iris-state`).
//!
//! **What a dev server is.** `npx vite` and `npm run dev` are WRAPPERS: the process iris starts forks the real server and may exit. So
//! the unit iris owns is a process GROUP (the child is the leader of its own session, `pgid == pid`), the record names the leader's
//! identity `(exe, start time)` and the recorded command, and a teardown signals the group. A dev server is started
//! [`Lifetime::Detached`](iris_proc::supervise::Lifetime): `iris serve` exits and the server stays up, to be stopped by a LATER
//! `iris down` that holds nothing but the record. Every signal it sends goes through a pidfd of a process whose identity it just read
//! (`iris_state::signals`), and NO process is ever found by its name.
//!
//! **Two clocks, deliberately.** The start wait ([`start`]) and the wait for a wrapper's child to bind ([`appearing`]) are DURATIONS and
//! are read on the monotonic clock (C-10): the dev box's wall clock is stepped forward 2.5 to 3.5 s about every 32 s, and a step inside
//! either wait used to end it early and leave a server nobody accounted for. The record's `started_at` is a wall reading, as the
//! Python's is. [`Clock`] is how a test steps the wall clock on demand.
//!
//! **What this does not change from the Python, on purpose.** After a start-timeout, [`survivors`] reads the port and waits only while it is
//! HELD, so a child that binds a moment later than that read is missed (the frozen Python's behaviour; the owner has not approved changing
//! it). A start path never sweeps the children a wrapper moved out of its group: it REPORTS them (`survivors`), as the Python does. `iris
//! down` is where they are collected (`ProcSignals::sweeping`, Linux only).

use std::io::Read;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use iris_os::path;
use iris_proc::supervise::{Spec, Supervisor};
use iris_script::sandboxes::{self, Resolved};
use iris_session::shipped;
use iris_state::contain::TempRoot;
use iris_state::dirs::{self, Env, Platform};
use iris_state::doors::{Doors, PortLook};
use iris_state::identity::LinuxProc;
use iris_state::registry::Store;
use iris_state::servers::{self, ServerKind};
use iris_state::session::self_holder;
use iris_state::signals::ProcSignals;
use iris_state::teardown::{teardown, Waits};
use iris_state::testclock;
use iris_verdict::pystr;
use iris_verdict::text;
use iris_verdict::Value;

use crate::preflight;

/// The one sentence both remote refusals say (`servers._REMOTE_WHY`).
pub const REMOTE_WHY: &str = "iris starts a dev server with Popen and stops it by signalling the recorded pid's process group. A pid means nothing on another host, so the only thing iris could signal here is an unrelated process on THIS box. iris can look at a remote app and will not manage one.";

/// How long `iris serve` waits for the server to answer (`servers.start`'s default).
pub const START_TIMEOUT: f64 = 20.0;

/// What the waits read. The monotonic clock is the one a duration is timed on; the wall clock is the record's `started_at`; `sleep`
/// is how a wait yields. A test supplies one whose wall clock steps.
pub trait Clock {
    fn mono(&self) -> f64;
    fn wall(&self) -> f64;
    fn sleep(&self, seconds: f64);
}

/// The real clocks.
pub struct RealClock;

impl Clock for RealClock {
    fn mono(&self) -> f64 {
        static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        BASE.get_or_init(Instant::now).elapsed().as_secs_f64()
    }

    fn wall(&self) -> f64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
    }

    fn sleep(&self, seconds: f64) {
        std::thread::sleep(Duration::from_secs_f64(seconds.max(0.0)));
    }
}

/// A profile as far as starting and stopping a server reads one.
#[derive(Clone, Debug, PartialEq)]
pub struct DevProfile {
    pub name: String,
    pub port: i64,
    pub host: String,
    pub scheme: String,
    /// `profile.start`: the shell command that brings the server up, `None` when something else owns that server.
    pub start: Option<String>,
}

impl DevProfile {
    /// A shipped profile by name, with its `start` command (`None` for one whose server is owned by something else).
    #[must_use]
    pub fn shipped(name: &str) -> Option<DevProfile> {
        let row = iris_session::listing::shipped_row(name)?;
        Some(DevProfile { name: row.name.to_string(), port: i64::from(row.port), host: row.host.to_string(), scheme: row.scheme.to_string(), start: row.start.map(str::to_string) })
    }

    /// A profile FILE's: `localhost` over `http` with no `start` unless the file is format 2 and says otherwise (its `host`, `scheme` and `start` are powers the guard
    /// let through). A file that names a remote host has no `start` (the loader refuses both together) and is remote here, so it reaches neither `start` nor `stop`.
    #[must_use]
    pub fn of_file(p: &iris_session::localprofiles::Profile) -> DevProfile {
        DevProfile { name: p.name.clone(), port: p.port, host: p.host.clone(), scheme: p.scheme_or_http().to_string(), start: p.start.clone() }
    }

    /// `profiles.url_for(profile, "/")`.
    #[must_use]
    pub fn url(&self) -> String {
        format!("{}://{}:{}/", self.scheme, self.host, self.port)
    }

    /// `profiles.is_remote(profile)`: served from a host that is not this box. The shipped table's second source of remoteness (a name captured at compile time,
    /// `_REMOTE_REPOS`) went with the shipped profiles; for a profile FILE the second source is the file's own `"remote": true`, which the loader requires beside a
    /// non-loopback host and refuses beside a loopback one (`localprofiles`), and which [`stop`] also reads off a file the guard refused.
    #[must_use]
    pub fn is_remote(&self) -> bool {
        shipped::is_remote_host(&self.host)
    }
}

/// What a call reads: the environment (where the state files are, `HOME`) and the clock.
pub struct Ctx<'a> {
    pub env: &'a dyn Env,
    pub clock: &'a dyn Clock,
}

fn pair(k: &str, v: Value) -> (String, Value) {
    (k.to_string(), v)
}

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// `servers._res(state, profile, reason, **extra)`.
fn res(state: &str, profile: &DevProfile, reason: String, extra: Vec<(String, Value)>) -> Value {
    let mut d = vec![pair("state", s(state)), pair("repo", s(&profile.name)), pair("port", Value::Int(profile.port)), pair("reason", Value::Str(reason))];
    d.extend(extra);
    Value::Dict(d)
}

// ---------------------------------------------------------------------------------------------------------------------
// the port: who listens
// ---------------------------------------------------------------------------------------------------------------------

/// What a `lsof` read said. THE EMPTY ANSWERS ARE DIFFERENT FACTS and the Python's `[]` ran them together: `lsof` that could not run (absent,
/// failed, out of its five seconds) knows nothing about the port, `lsof` that ran and found nobody while the kernel's own socket table lists a
/// listener on the port saw a holder it may not look at (another user's process, a service, a docker-published port, a `hidepid` `/proc`: `lsof -ti`
/// ends 1 with no output for those exactly as it does for a free port), and only `lsof` that ran and found nobody with no listener in the kernel's
/// table says the port has no holder NOW.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Listeners {
    /// `lsof` is absent, could not be started, was killed at its bound, or ended with a status that is neither "listed" (0) nor "found none" (1).
    Unreadable,
    /// `lsof` ran and named no pid, and `/proc/net/tcp` or `tcp6` lists a socket in `LISTEN` on the port: something holds it that iris cannot name
    /// (`iris_proc::procnet`). Never "free", never "nothing survived", and no pid to show.
    HeldUnseen,
    /// `lsof` ran and answered: these pids hold the port (none, and no listener in the kernel's table: nobody does).
    Read(Vec<u32>),
}

impl Listeners {
    /// The pids, with an unreadable answer and an unnamed holder as no pid: the Python's `except (OSError, SubprocessError): return []`. ONLY for a
    /// caller that acts the same on "could not look", "held by someone unnamed" and "nobody there" (and says so); a caller that is asking WHO
    /// ANSWERED must match on the variants.
    #[must_use]
    pub fn pids_or_none(self) -> Vec<u32> {
        match self {
            Listeners::Unreadable | Listeners::HeldUnseen => Vec::new(),
            Listeners::Read(pids) => pids,
        }
    }

    /// A holder is known: a pid `lsof` named, or a listener `lsof` could not name (the kernel lists it). The negation of "free" for a caller that wants
    /// the port held and does not care by whom; [`Listeners::Unreadable`] is neither.
    #[must_use]
    pub fn is_held(&self) -> bool {
        matches!(self, Listeners::HeldUnseen) || matches!(self, Listeners::Read(pids) if !pids.is_empty())
    }

    /// `lsof` ran and found nobody and the kernel lists no listener: the one answer that proves a port is free (an unreadable one proves nothing, and
    /// neither does a holder iris could not name).
    #[must_use]
    pub fn is_free(&self) -> bool {
        matches!(self, Listeners::Read(pids) if pids.is_empty())
    }
}

/// `preflight.listeners(port, listening_only)`: the pids with a TCP socket on `port`, from `lsof -ti tcp:PORT` (and `-sTCP:LISTEN` for the
/// narrow reading), bounded at five seconds. No `lsof`, or one that fails, is [`Listeners::Unreadable`] (the Python's `return []`, which could not
/// tell it from an empty list); one that ran is [`Listeners::Read`], empty when nobody holds the port. `lsof -t` ends 0 with pids listed and 1
/// when it found none, so any other status is a failure to look. STATUS 1 WITH NO OUTPUT IS NOT ALWAYS "NOBODY": `lsof` says the same for a holder it
/// may not look at, so when no pid came back and the kernel's table lists a `LISTEN` socket on the port lsof runs once more and only a second empty answer is [`Listeners::HeldUnseen`]
/// ([`read_listeners`], `iris_proc::procnet`; with no readable table, as on another platform, the answer is what `lsof` said).
///
/// THE DEFAULT IS WIDER THAN THE NAME: `lsof -ti tcp:P` matches every socket whose local OR foreign port is `P`, a browser tab left open on
/// the app included. [`owns_listener`] wants that wide reading, [`survivors`] and [`appearing`] the narrow one.
#[must_use]
pub fn listeners(port: u32, listening_only: bool) -> Listeners {
    read_listeners(port, listening_only, &lsof_read, &|p| u16::try_from(p).is_ok_and(iris_proc::procnet::is_listening))
}

/// [`listeners`] over its two reads, so a test can script them: `lsof` (only ever [`Listeners::Read`] or [`Listeners::Unreadable`]) and `listening`
/// (does the kernel's table list a `LISTEN` socket on the port).
///
/// THE TWO READS ARE NOT ONE: a child that binds after `lsof` looked and before the table was read is a listener `lsof` has not seen YET, not one it may
/// not see. Answering [`Listeners::HeldUnseen`] on that single pair ended an `appearing` wait on a server iris itself had started (measured: 10 of 80
/// runs of `a_wall_clock_step_inside_the_appearing_wait_does_not_lose_the_child_that_binds_late` under load, 0 of 80 on main). So when the first `lsof`
/// names no pid and the table lists a listener, `lsof` runs ONCE MORE: the socket existed before the second run started, so a holder of this user is
/// named by it ([`Listeners::Read`]); only an answer that is still empty is [`Listeners::HeldUnseen`] (another user's process, a service, a container's).
/// A second run that could not look leaves the listener the table showed, never a clear port.
fn read_listeners(port: u32, listening_only: bool, lsof: &dyn Fn(u32, bool) -> Listeners, listening: &dyn Fn(u32) -> bool) -> Listeners {
    match lsof(port, listening_only) {
        Listeners::Read(pids) if pids.is_empty() && listening(port) => match lsof(port, listening_only) {
            Listeners::Read(again) if !again.is_empty() => Listeners::Read(again),
            _ => Listeners::HeldUnseen,
        },
        first => first,
    }
}

/// One `lsof -ti tcp:PORT` run: the pids it listed, or [`Listeners::Unreadable`]. It never says [`Listeners::HeldUnseen`] (that needs the kernel's table).
fn lsof_read(port: u32, listening_only: bool) -> Listeners {
    let mut cmd = Command::new("lsof");
    cmd.arg("-ti").arg(format!("tcp:{port}"));
    if listening_only {
        cmd.arg("-sTCP:LISTEN");
    }
    let Ok(mut child) = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() else { return Listeners::Unreadable };
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(out) = stdout.as_mut() {
            let _ = out.read_to_end(&mut buf);
        }
        buf
    });
    let drain = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(err) = stderr.as_mut() {
            let _ = err.read_to_end(&mut buf);
        }
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let out = reader.join().unwrap_or_default();
    let _ = drain.join();
    if !status.is_some_and(|s| matches!(s.code(), Some(0 | 1))) {
        return Listeners::Unreadable;
    }
    Listeners::Read(String::from_utf8_lossy(&out).split(pystr::is_space).filter(|t| !t.is_empty() && t.chars().all(|c| c.is_ascii_digit())).filter_map(|t| t.parse().ok()).collect())
}

/// A port a listener question may be asked about: a whole number in `1..=65535`. The state file is user-writable, so anything else (a string, a
/// bool, zero, a negative, out of range) is `[]` and never reaches `lsof`.
fn port_arg(port: i64) -> Option<u32> {
    u32::try_from(port).ok().filter(|p| (1..65536).contains(p))
}

/// `servers.appearing(port, settle)`: what holds `port` within `settle` seconds, waiting for something to APPEAR. The opposite question to
/// [`survivors`]: the wrapper has just exited and the question is whether its child is about to bind, and a single read answers `[]` for a child
/// that takes 200 ms to come up.
///
/// MONOTONIC, not the wall clock (C-10): the wait is a duration, and a forward step of the wall clock inside the window used to end it after ONE
/// read, so a child that bound a second later was an orphan reported as a plain `start-failed`.
///
/// THE ANSWER IS A [`Listeners`], NOT A LIST OF PIDS: [`Listeners::Unreadable`] is the last read having failed to run `lsof` (absent, killed at its
/// bound, a status that is not "listed" or "found none"), and a caller must say "iris could not check", never "nothing holds the port".
/// [`Listeners::HeldUnseen`] is a holder that appeared and that `lsof` could not name: it ends the wait like a named one.
#[must_use]
pub fn appearing(clock: &dyn Clock, port: i64, settle: f64) -> Listeners {
    appearing_read(clock, port, settle, &listeners)
}

/// [`appearing`] over a reader that answers a bare list (a test's, to say when the child binds): every answer of it is a read that ran.
#[must_use]
pub fn appearing_with(clock: &dyn Clock, port: i64, settle: f64, read: &dyn Fn(u32, bool) -> Vec<u32>) -> Vec<u32> {
    appearing_read(clock, port, settle, &|p, narrow| Listeners::Read(read(p, narrow))).pids_or_none()
}

/// [`appearing`] over a [`Listeners`] reader. Ends at once on a read that names a holder, else at `settle` with the LAST read (so a wait that ended on
/// a failed look is unreadable, whatever an earlier look said).
#[must_use]
pub fn appearing_read(clock: &dyn Clock, port: i64, settle: f64, read: &dyn Fn(u32, bool) -> Listeners) -> Listeners {
    let Some(port) = port_arg(port) else { return Listeners::Read(Vec::new()) };
    let deadline = clock.mono() + settle;
    loop {
        let held = read(port, true);
        if matches!(&held, Listeners::Read(pids) if !pids.is_empty()) || held == Listeners::HeldUnseen || clock.mono() >= deadline {
            return held;
        }
        clock.sleep(0.1);
    }
}

/// `servers.survivors(port, settle)`: what is still LISTENING on `port` after a teardown, once it has had a moment. Polled while the port IS
/// held (a process that has just been signalled releases its socket a moment later), and answered at once when it is not: the Python's
/// behaviour, and why a child that binds after the first read is missed (not changed here).
///
/// [`Listeners::Unreadable`] is `lsof` that could not run, and it is NOT "no survivors": the Python's `[]` ran the two together, so a teardown on a
/// box with no `lsof` claimed a port it never looked at. A holder seen on an earlier poll stays in the answer when a later look fails (the last
/// thing iris read is that the port was held). [`Listeners::HeldUnseen`] is a holder `lsof` could not name (the kernel lists the socket): a survivor
/// of unknown identity, never "no survivors", and polled for like a named one while the port is held.
#[must_use]
pub fn survivors(clock: &dyn Clock, port: i64, settle: f64) -> Listeners {
    let Some(port) = port_arg(port) else { return Listeners::Read(Vec::new()) };
    // monotonic: a step of the wall clock ends this wait early with the process still reported, never missing; the monotonic form never does
    let deadline = clock.mono() + settle;
    let mut held = listeners(port, true);
    while (held == Listeners::HeldUnseen || matches!(&held, Listeners::Read(pids) if !pids.is_empty())) && clock.mono() < deadline {
        clock.sleep(0.1);
        match listeners(port, true) {
            Listeners::Unreadable => break,
            next => held = next,
        }
    }
    held
}

/// `servers._owns_listener(entry, port)`: is the process holding the listening socket on `port` one iris started? The recorded pid's whole GROUP
/// counts (npx spawns vite, so the real listener is a group member). When ownership cannot be resolved because `lsof` could not RUN (absent, failed,
/// out of its bound) the port answer is trusted, the Python's stated residual. When `lsof` ran and found NOBODY, the answer is NOT ours: what
/// answered the preflight was a stranger that has let go of the port since (a dev server restarting, a previous instance shutting down), and the
/// command iris ran has not listened. The Python's `[]` ran the two together, and `serve` said `started` over a server it never got listening.
fn owns_listener(entry: &Value, port: i64) -> bool {
    let Some(p) = port_arg(port) else { return true };
    let pids = match listeners(p, false) {
        Listeners::Unreadable => return true,
        // a holder `lsof` could not name is not the server iris started (that one is this user's, so `lsof` would have listed it): a stranger's
        Listeners::HeldUnseen => return false,
        Listeners::Read(pids) => pids,
    };
    let pgid = entry.get("pgid").and_then(|v| if let Value::Int(n) = v { Some(*n) } else { None });
    let pid = entry.get("pid").and_then(|v| if let Value::Int(n) = v { Some(*n) } else { None });
    for lpid in pids {
        if Some(i64::from(lpid)) == pid {
            return true;
        }
        if let (Some(g), Some(seen)) = (pgid, iris_proc::snapshot::read(lpid)) {
            if i64::from(seen.pgid) == g {
                return true;
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------------------------------------------------
// where things are
// ---------------------------------------------------------------------------------------------------------------------

/// `paths.find_repo(name)`: `~/name`, else the first (sorted) `~/*/name` that exists. Never a hardcoded path. A hidden directory is not a `*`.
#[must_use]
pub fn find_repo(env: &dyn Env, name: &str) -> Option<String> {
    let home = dirs::home(env).ok()?;
    let direct = path::separated(&home, name);
    if Path::new(&direct).is_dir() {
        return Some(direct);
    }
    let mut hits: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(if home.is_empty() { "/" } else { &home }).ok()?.flatten() {
        let Some(dir) = entry.file_name().to_str().map(str::to_string) else { continue };
        if dir.starts_with('.') {
            continue;
        }
        let candidate = path::separated(&path::separated(&home, &dir), name);
        if std::fs::symlink_metadata(&candidate).is_ok() {
            hits.push(candidate);
        }
    }
    hits.sort();
    hits.into_iter().next()
}

struct Where {
    servers_file: String,
    sessions_file: String,
    tmp: TempRoot,
}

fn where_of(env: &dyn Env) -> Option<Where> {
    let servers_file = dirs::servers_file(Platform::current(), env).ok()?;
    let sessions_file = dirs::sessions_file(Platform::current(), env).ok()?;
    let tmp = TempRoot::new(&dirs::temp_dir(env).ok()?)?;
    Some(Where { servers_file, sessions_file, tmp })
}

// ---------------------------------------------------------------------------------------------------------------------
// the children this process started
// ---------------------------------------------------------------------------------------------------------------------

/// The leaders THIS process spawned and has not reaped (`servers._OWN_POPENS`). A teardown never reaps (whoever holds the child owns its exit
/// status), so a `serve` then `down` inside ONE long-lived process (the MCP server) would leave a zombie for the life of the process; this map
/// is where the corpse is collected. Across processes it is moot: the first process's exit reparents the child to init, which reaps it.
static OWN: Mutex<Vec<(u32, std::process::Child)>> = Mutex::new(Vec::new());

/// Collect every leader this process holds that has exited. Never waits.
pub fn reap_own() {
    if let Ok(mut own) = OWN.lock() {
        own.retain_mut(|(_, child)| !matches!(child.try_wait(), Ok(Some(_)) | Err(_)));
    }
}

/// How many spawned leaders this process still holds unreaped (for a test that asserts none is left a zombie).
#[must_use]
pub fn own_held() -> usize {
    OWN.lock().map_or(0, |o| o.len())
}

// ---------------------------------------------------------------------------------------------------------------------
// start
// ---------------------------------------------------------------------------------------------------------------------

fn exit_code(status: ExitStatus) -> i64 {
    match (status.code(), iris_os::sys::terminating_signal(status)) {
        (Some(c), _) => i64::from(c),
        (None, Some(sig)) => -i64::from(sig),
        _ => -1,
    }
}

/// `servers.start(profile, timeout)`: bring a profile's dev server up. Every outcome is a named state: `refused:remote`, `refused:test-clock`,
/// `refused:not-ours`, `already-up`, `refused:no-repo`, `started`, `started-unrecorded`, `start-failed`, `start-timeout`.
///
/// Order matters, as in the Python. "Remote" is judged FIRST and needs neither repo nor port: this is the function that spawns and writes the pid
/// every teardown later signals. "No repo" is judged BEFORE any spawn, because a command run with no cwd would run in whatever directory iris
/// inherited.
pub fn start(ctx: &Ctx, profile: &DevProfile, timeout: f64) -> Value {
    if profile.is_remote() {
        return res("refused:remote", profile, format!("{} is served from {}, which is not this box. {}", profile.name, profile.host, REMOTE_WHY), Vec::new());
    }
    if testclock::arm(ctx.env).is_some() {
        // P8-13 (C-30): this function spawns, then waits on a deadline for a port to answer. Neither is honest on a virtual clock.
        return res(testclock::REFUSED, profile, testclock::refusal("start a dev server"), Vec::new());
    }
    let Some(cmd) = profile.start.clone() else {
        return res(
            "refused:not-ours",
            profile,
            format!("{}'s server is owned by something else (a systemd unit, a seeding launcher); iris must not spawn a second one", profile.name),
            Vec::new(),
        );
    };
    if preflight::check(&profile.url(), Duration::from_secs(2)).is_ok_and(|p| p.ok) {
        return res("already-up", profile, format!("something already answers on :{}; iris started nothing and recorded nothing", profile.port), Vec::new());
    }
    let Some(repo) = find_repo(ctx.env, &profile.name) else {
        return res(
            "refused:no-repo",
            profile,
            format!(
                "no checkout of {name} found at ~/{plain} or ~/*/{plain}; iris will not run {cmd} from an unrelated directory",
                name = pystr::str_repr(&profile.name),
                plain = profile.name,
                cmd = pystr::str_repr(&cmd)
            ),
            Vec::new(),
        );
    };
    let Some(w) = where_of(ctx.env) else {
        return res("start-failed", profile, "iris could not find where its state lives, so it will not start a server it could not record".to_string(), Vec::new());
    };
    let procs = LinuxProc::default();
    // The child is its own session AND group leader (pgid == pid): that is what lets a teardown take the whole tree ("npx vite" is a wrapper whose
    // real work is a child; killing the wrapper alone leaves vite holding the port, measured 2026-07-17). Detached: it outlives this process.
    // The operator's interrupt, from here until the start has an answer: it must not leave a process group no state file names (P6-17, L-05). The
    // Python's `except BaseException` around everything after the spawn is this: tear the group down by its recorded identity, drop the record,
    // and let the interrupt go on.
    let watch = iris_proc::sys::InterruptWatch::install().ok();
    let spawn_cmd = cmd.clone();
    let spawn_dir = repo.clone();
    let spawned = Supervisor::global().and_then(|sup| {
        sup.spawn(Spec::dev_server("/bin/sh"), move |c| {
            c.arg("-c").arg(&spawn_cmd).current_dir(&spawn_dir);
        })
    });
    let child = match spawned {
        Ok(c) => c,
        Err(e) => {
            // The Python's Popen raises here (an OSError no handler catches); a named state is the honest answer for the same fact.
            return res("start-failed", profile, format!("{} could not be started in {repo}: {e}", pystr::str_repr(&cmd)), Vec::new());
        }
    };
    let ident = child.identity().clone();
    let entry = Value::Dict(vec![
        pair("pid", Value::Int(i64::from(child.pid()))),
        pair("pgid", Value::Int(i64::from(child.pgid()))),
        pair("exe", ident.exe.clone().map_or(Value::Null, Value::Str)),
        pair("starttime", ident.starttime.and_then(|t| i64::try_from(t).ok()).map_or(Value::Null, Value::Int)),
        pair("port", Value::Int(profile.port)),
        pair("cmd", Value::Str(cmd.clone())),
        pair("started_at", Value::Float(ctx.clock.wall())),
        pair("holder", self_holder("cli", std::process::id(), &procs)),
    ]);
    let kind = ServerKind { procs: &procs };
    let store = Store::new(&w.servers_file, &kind, &procs);
    // EVERYTHING FROM HERE ON, because the child exists and nothing but this process knows it: the record exists before the first poll (state
    // `starting`), so a hard kill of this process leaves a record `iris down` can act on and the registry's identity rules can reap, and every
    // failure arm below tears the group down by its recorded identity and drops that record.
    let mut starting = entry.clone();
    if let Value::Dict(d) = &mut starting {
        d.push(pair("state", s("starting")));
    }
    let early = place(&store, &procs, &profile.name, &starting);
    let out = await_start(ctx, profile, &repo, child, &entry, timeout, early, &store, &procs);
    // EVERY ANSWER passes this check, whatever arm made it (P8-32 round 2, review 7): the Python raises `KeyboardInterrupt` wherever the signal lands, in the
    // successful preflight or the `lsof` of the last poll included, and its `except BaseException` tears the group down. The flag is only read at the top of
    // the poll, so an interrupt that landed later was lost and `serve` said `started` over a server nobody had been told was interrupted. A teardown of a
    // group already torn down is a no-op, so the failure arms cost nothing here.
    if iris_proc::sys::interrupted() {
        abandon(&store, &procs, &profile.name, &entry);
    }
    drop(watch);
    out
}

/// An interrupt arrived during the start: tear down what was started by its recorded identity, forget its record, and end this process by the
/// interrupt (`servers._abandon`, then the `KeyboardInterrupt` the Python lets through). Never returns.
fn abandon(store: &Store<'_>, procs: &LinuxProc, repo: &str, entry: &Value) -> ! {
    teardown_entry(entry, procs);
    forget_own(store, repo, entry);
    iris_proc::sys::die_by_interrupt()
}

/// `servers._place` + `_record`: persist a record without displacing another start's; whether the write landed.
fn place(store: &Store<'_>, procs: &LinuxProc, repo: &str, entry: &Value) -> bool {
    store.update(|data| {
        servers::place(data, repo, entry, procs);
    })
    .persisted
}

#[allow(clippy::too_many_arguments)]
fn await_start(
    ctx: &Ctx,
    profile: &DevProfile,
    repo: &str,
    mut child: iris_proc::supervise::Supervised,
    entry: &Value,
    timeout: f64,
    early: bool,
    store: &Store<'_>,
    procs: &LinuxProc,
) -> Value {
    let pid = child.pid();
    let cmd = profile.start.clone().unwrap_or_default();
    let shown_cmd = pystr::str_repr(&cmd);
    // MONOTONIC (C-10, the same hole as `appearing`): a forward step of the wall clock ended this wait early, and the survivor check after the
    // teardown below reads the port ONCE, so a detached child that had not bound yet was an orphan behind `iris tore down what it started`.
    let deadline = ctx.clock.mono() + timeout;
    // Did something answer the preflight that `owns_listener` then refused? Only a stranger's answer sets it, and the answers below say so: "never
    // answered" would be false for a start that was answered by somebody else.
    let mut other_answered = false;
    while ctx.clock.mono() < deadline {
        if iris_proc::sys::interrupted() {
            abandon(store, procs, &profile.name, entry);
        }
        let answered = preflight::check(&profile.url(), Duration::from_secs(1)).is_ok_and(|p| p.ok);
        let ours = answered && owns_listener(entry, profile.port);
        if answered && !ours {
            other_answered = true;
        }
        if ours {
            if !place(store, procs, &profile.name, entry) {
                let why = store.blocked_reason().unwrap_or_else(|| store.path().display().to_string());
                if early {
                    // The `starting` record DID land, so `iris down` still finds and stops the server; only the promotion to a plain record failed.
                    // THE SERVER STAYS UP, as the Python's does (`return _res(...)` with nothing ended): the answer names a server `iris down` will stop,
                    // and the guard's drop would have ended it (P8-32 round 2, review 2).
                    leave(child);
                    return res(
                        "started",
                        profile,
                        format!(
                            "started {shown_cmd} in {repo}; answering on :{}. The state file could not be rewritten ({why}), so the record still reads `starting`; `iris down {}` will still stop it",
                            profile.port, profile.name
                        ),
                        vec![pair("pid", Value::Int(i64::from(pid)))],
                    );
                }
                // The server is up and answering, but iris could not write the record, so `iris down` will have nothing to find while the server
                // holds the port forever. "started" here would be the false green this state exists to refuse. The server is deliberately NOT torn
                // down: it is a thing the human asked for and can still use and kill by port.
                leave(child);
                return res(
                    "started-unrecorded",
                    profile,
                    format!(
                        "started {shown_cmd} in {repo} and it answers on :{}, but the state file could not be written ({why}), so iris cannot track it: `iris down {}` will not find it. Kill pid {pid} yourself.",
                        profile.port, profile.name
                    ),
                    vec![pair("pid", Value::Int(i64::from(pid)))],
                );
            }
            leave(child);
            return res("started", profile, format!("started {shown_cmd} in {repo}; answering on :{}", profile.port), vec![pair("pid", Value::Int(i64::from(pid)))]);
        }
        if let Ok(Some(status)) = child.try_wait() {
            let rc = exit_code(status);
            // Never a fixed sleep, and never a timeout for a crash: the process is gone, so waiting out the bound would be waiting on nothing.
            teardown_entry(entry, procs);
            // The start failed, so ITS `starting` record goes with it (and only its own).
            forget_own(store, &profile.name, entry);
            // AND THE SAME SURVIVOR CHECK the start-timeout arm makes. "The command exited" is a claim about the WRAPPER, and `npm run dev` forks the
            // real server and exits (measured 2026-09-04 on a site started by `npm run dev`: exit code 0 while the dev server kept running and bound its port).
            let looked = appearing(ctx.clock, profile.port, 2.0);
            if iris_proc::sys::interrupted() {
                abandon(store, procs, &profile.name, entry);
            }
            let unchecked = looked == Listeners::Unreadable;
            let unseen = looked == Listeners::HeldUnseen;
            let left = looked.pids_or_none();
            if !left.is_empty() {
                return res(
                    "start-failed",
                    profile,
                    format!(
                        "{shown_cmd} exited with code {rc}, and the port :{} is STILL held by pid(s) {}: {}. iris did not record those pids and will not hunt them: kill them yourself.{}",
                        profile.port,
                        pids_text(&left),
                        if other_answered {
                            "either the command iris ran is a WRAPPER that forked the real server and exited, or they are whatever else answered on the port while iris waited"
                        } else {
                            "the command iris ran is a WRAPPER that forked the real server and exited"
                        },
                        stranger_note(other_answered, profile.port, true)
                    ),
                    vec![pair("survivors", pids_value(&left))],
                );
            }
            if unchecked {
                // `lsof` could not run, so "the command exited" is all iris knows: a wrapper that forked the real server and left is NOT ruled out
                return res(
                    "start-failed",
                    profile,
                    then_note(
                        format!("{shown_cmd} exited with code {rc} before answering on :{}{}", profile.port, stranger_note(other_answered, profile.port, false)),
                        &port_unchecked_note(profile.port, "a wrapper that forked the real server and exited"),
                    ),
                    vec![port_unchecked_field()],
                );
            }
            if unseen {
                // `lsof` named nobody and the kernel lists a listener: something holds the port that iris cannot name, so "the command exited" is not the whole story
                return res(
                    "start-failed",
                    profile,
                    then_note(
                        format!("{shown_cmd} exited with code {rc} before answering on :{}{}", profile.port, stranger_note(other_answered, profile.port, false)),
                        &port_unseen_note(profile.port, "a wrapper that forked the real server and exited"),
                    ),
                    vec![port_unseen_field()],
                );
            }
            return res("start-failed", profile, format!("{shown_cmd} exited with code {rc} before answering on :{}{}", profile.port, stranger_note(other_answered, profile.port, false)), Vec::new());
        }
        ctx.clock.sleep(0.2);
    }
    teardown_entry(entry, procs);
    forget_own(store, &profile.name, entry);
    // "iris tore down what it started" is a claim, and the teardown signals the recorded GROUP: a child that has left it survives both the signal and
    // the verification. This is the arm the measured orphan came out of.
    let looked = survivors(ctx.clock, profile.port, 2.0);
    if iris_proc::sys::interrupted() {
        abandon(store, procs, &profile.name, entry);
    }
    let unchecked = looked == Listeners::Unreadable;
    let unseen = looked == Listeners::HeldUnseen;
    let left = looked.pids_or_none();
    if !left.is_empty() {
        return res(
            "start-timeout",
            profile,
            format!(
                "{shown_cmd} never answered on :{} within {timeout:.0}s, and after teardown the port is STILL held by pid(s) {}. iris did not record those pids and will not hunt them: kill them yourself.{}",
                profile.port,
                pids_text(&left),
                stranger_note(other_answered, profile.port, true)
            ),
            vec![pair("survivors", pids_value(&left))],
        );
    }
    if unchecked {
        // "iris tore down what it started" is a claim about the recorded group; "and nothing is left on the port" was never said, but it was read out of it
        return res(
            "start-timeout",
            profile,
            then_note(
                format!("{shown_cmd} is still running but never answered on :{} within {timeout:.0}s; iris tore down the group it recorded{}", profile.port, stranger_note(other_answered, profile.port, false)),
                &port_unchecked_note(profile.port, "a child that left the group"),
            ),
            vec![port_unchecked_field()],
        );
    }
    if unseen {
        // `lsof` named nobody and the kernel lists a listener: the recorded group is torn down, and something iris cannot name still holds the port
        return res(
            "start-timeout",
            profile,
            then_note(
                format!("{shown_cmd} is still running but never answered on :{} within {timeout:.0}s; iris tore down the group it recorded{}", profile.port, stranger_note(other_answered, profile.port, false)),
                &port_unseen_note(profile.port, "a child that left the group"),
            ),
            vec![port_unseen_field()],
        );
    }
    res(
        "start-timeout",
        profile,
        format!("{shown_cmd} is still running but never answered on :{} within {timeout:.0}s; iris tore down what it started{}", profile.port, stranger_note(other_answered, profile.port, false)),
        Vec::new(),
    )
}

/// The field a teardown's answer carries when the survivor check could not run: `lsof` is absent, or failed, or was killed at its bound. Beside
/// `survivors` (which names pids and appears only when there are some), never in its place: an answer with neither says the port was READ and clear.
const PORT_CHECK: &str = "port_check";
const PORT_CHECK_UNAVAILABLE: &str = "unavailable";

/// The other value of the same field: `lsof` RAN and named nobody, and the kernel's socket table lists a listener on the port. The check was not
/// unavailable, and the port was not read clear: something holds it that iris cannot name (another user's process, a service, a container's).
const PORT_CHECK_HELD_UNSEEN: &str = "held-unseen";

fn port_unchecked_field() -> (String, Value) {
    pair(PORT_CHECK, s(PORT_CHECK_UNAVAILABLE))
}

fn port_unseen_field() -> (String, Value) {
    pair(PORT_CHECK, s(PORT_CHECK_HELD_UNSEEN))
}

/// `message` then `note` as a new sentence: one full stop between them, never two.
fn then_note(message: String, note: &str) -> String {
    if message.ends_with('.') {
        format!("{message} {note}")
    } else {
        format!("{message}. {note}")
    }
}

/// The sentence a reason adds with [`port_unchecked_field`]: says what was NOT looked at and what that leaves open, and names the token the stop
/// path already used (`port-check-unavailable`, `iris-state` `servers_stop`).
fn port_unchecked_note(port: i64, left_open: &str) -> String {
    format!("(port-check-unavailable: `lsof` could not be read, so whether anything still holds :{port} is not known, and {left_open} is not ruled out)")
}

/// The sentence a reason adds with [`port_unseen_field`]: the port is held, by something `lsof` could not name, so the port is not known to be clear.
fn port_unseen_note(port: i64, left_open: &str) -> String {
    format!("(port-check-held-unseen: :{port} is held by a process `lsof` could not name (another user's, a service or a container's), so iris cannot say it is clear, and {left_open} is not ruled out)")
}

/// What a start's answer adds when the port DID answer but `owns_listener` refused it: an `lsof` read did not tie the port to the command's pid or
/// process group, so iris did not take the answer for the server. It says only that (one lsof read is what iris knows), not whose the answer was.
/// `after_full_stop`: the message it follows already ends a sentence, so the note is a new one after a space; otherwise it closes the clause first.
/// Empty when nothing answered.
fn stranger_note(other_answered: bool, port: i64, after_full_stop: bool) -> String {
    if !other_answered {
        return String::new();
    }
    let sep = if after_full_stop { " " } else { ". " };
    format!("{sep}Something else answered on :{port} meanwhile, and iris could not tie it to that command's process or process group, so it did not take it for the server.")
}

fn pids_text(pids: &[u32]) -> String {
    pids.iter().map(u32::to_string).collect::<Vec<_>>().join(", ")
}

fn pids_value(pids: &[u32]) -> Value {
    Value::List(pids.iter().map(|p| Value::Int(i64::from(*p))).collect())
}

/// Hand the leader over to [`OWN`] and let it run on: the server is a thing the human asked for, stopped by a later `iris down`. The guard is
/// consumed, so its drop never ends the server.
fn leave(child: iris_proc::supervise::Supervised) {
    if let Some(c) = child.leave_running() {
        if let Ok(mut own) = OWN.lock() {
            own.push((c.id(), c));
        }
    }
}

/// `servers._teardown(entry)` (the recorded identity, never a re-snapshot), then the reap of a leader this process holds.
fn teardown_entry(entry: &Value, procs: &LinuxProc) {
    let signals = ProcSignals::new();
    let _ = teardown(entry, procs, &signals, Waits::default());
    reap_own();
}

/// `servers._forget_own(repo, entry)`.
fn forget_own(store: &Store<'_>, repo: &str, entry: &Value) {
    store.update(|data| servers::forget_own(data, repo, entry));
}

// ---------------------------------------------------------------------------------------------------------------------
// stop
// ---------------------------------------------------------------------------------------------------------------------

/// What `stop` reads of the profile a name resolves to.
struct Resolution {
    /// `profiles.get(repo)`'s port and host: a valid profile file of that name, or the sandbox copy a `<base>@<sandbox>` name declares. `None` for a name nothing answers to
    /// (a sandbox that does not resolve, a name no valid file carries).
    target: Option<(i64, String)>,
    /// A profile file of this name (or of the base of a `<base>@<sandbox>` name) that was REFUSED, by the guard or at parse or for any other reason, and whose document says
    /// it is remote (`"remote": true`, or a host that is not this box), or the base of a `<base>@<sandbox>` name is a guarded remote file whatever the sandbox does. A
    /// refused file is no profile (nothing loads it), but it is still a statement that this name is a remote app, and the barrier that no pid is ever signalled for one reads
    /// it: with the shipped table's compile-time name list gone, this is what keeps `iris down NAME` from taking the unknown-name path for a remote file whose directory or
    /// mode failed the guard, or that still carries a `start` and so fails to parse.
    declared_remote: bool,
    /// No document could be read for this name (or for the base of a `<base>@<sandbox>` name), so it cannot say it is not remote and `down` does not guess while a server is
    /// recorded under the name: a file of this name was refused BEFORE any document came out of it (not JSON, not UTF-8, not an object, a mode or owner or link the file-level
    /// check refuses), or the profiles directory could not be listed at all (or is a link to nowhere), or the configuration directory could not be named, or the listing
    /// stopped at its cap before it reached this name, or the file sorts past the first 64 and is never opened.
    unreadable: Option<Unreadable>,
}

/// Why no document could be read for a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unreadable {
    File,
    Directory,
    /// The profiles directory is a link that points nowhere: something stands where it should be, and nothing can be read through it.
    DanglingLink,
    /// The configuration directory itself could not be named (`XDG_CONFIG_HOME` is not UTF-8, or no home directory): there is no table to ask.
    Config(dirs::DirsError),
    /// The profiles directory holds more files than iris lists, and this name has no row: its file may be one that was never seen.
    ListingCut,
    PastCap,
}

impl Unreadable {
    /// The first clause of the refusal: what could not be read, and why.
    fn clause(self, who: &str) -> String {
        match self {
            Unreadable::File => format!("the profile file for {who} could not be read"),
            Unreadable::Directory => format!("the profiles directory could not be listed, so the profile file for {who} could not be read"),
            Unreadable::DanglingLink => format!("the profiles directory is a link that points nowhere, so the profile file for {who} could not be read"),
            Unreadable::Config(dirs::DirsError::NotUnicode(var)) => {
                format!("iris could not name its configuration directory ({var} is set to bytes that are not UTF-8), so the profile file for {who} could not be read")
            }
            Unreadable::Config(dirs::DirsError::NoHome) => format!("iris could not name its configuration directory (no home directory), so the profile file for {who} could not be read"),
            Unreadable::ListingCut => format!(
                "the profiles directory holds more than {} profile files and iris stopped listing it before it saw one for {who}, so that file could not be read",
                iris_session::localprofiles::MAX_LISTED
            ),
            Unreadable::PastCap => format!("the profile file for {who} sorts past the first {} that iris reads, so it could not be read", iris_session::localprofiles::MAX_FILES),
        }
    }
}

/// `profiles.get(repo)` as far as `stop` reads it, with the profiles directory read ONCE (a second read could answer another file than the first). A name with `@` is a
/// sandbox copy of a REMOTE profile and either resolves or does not; it never degrades to its base.
fn resolved(env: &dyn Env, repo: &str) -> Resolution {
    // A configuration directory that cannot be named leaves no table to ask, and that is not an empty table: every name is unread (`unreadable`)
    let config = dirs::config_dir(Platform::current(), env);
    let config_error = config.as_ref().err().copied();
    let table = config.ok().map(|config| (iris_session::localprofiles::read(&path::separated(&config, "profiles")), config));
    let says_remote = |name: &str| {
        table.as_ref().is_some_and(|(t, _)| {
            t.powered.iter().any(|row| row.name == name && row.remote && row.refused.is_some()) || t.remote_standing(name) == Some(iris_session::localprofiles::Standing::Remote)
        })
    };
    let unreadable = |name: &str| -> Option<Unreadable> {
        let Some((t, _)) = table.as_ref() else { return config_error.map(Unreadable::Config) };
        if t.state == "unreadable" {
            // no row can exist for a directory nobody could list: every name under it is unread
            Some(if t.note.as_deref() == Some(iris_session::localprofiles::DANGLING_LINK) { Unreadable::DanglingLink } else { Unreadable::Directory })
        } else if t.is_past_cap(name) {
            Some(Unreadable::PastCap)
        } else if t.remote_standing(name) == Some(iris_session::localprofiles::Standing::Unread) {
            Some(Unreadable::File)
        } else if t.unseen(name) {
            Some(Unreadable::ListingCut)
        } else {
            None
        }
    };
    if let Some((base, _)) = repo.split_once('@') {
        let target = table.as_ref().and_then(|(_, config)| match sandboxes::resolve(repo, &path::separated(config, "sandboxes.json")) {
            Ok(Resolved::Found(sbx)) => Some((sbx.port, sbx.base_host.clone())),
            _ => None,
        });
        // the base is remote when a guarded file of its name says so (a sandbox that is not declared, or that does not resolve, is still a copy of a REMOTE app: `down` never
        // signals for it), or when a guard-refused file of its name says it is
        let base_is_remote_file = table.as_ref().is_some_and(|(t, _)| t.profiles.get(base).is_some_and(|p| shipped::is_remote_host(&p.host)));
        return Resolution { target, declared_remote: says_remote(base) || base_is_remote_file, unreadable: unreadable(base) };
    }
    let target = table
        .as_ref()
        .and_then(|(t, _)| t.profiles.get(repo))
        .map(|local| (local.port, local.host.clone()))
        .or_else(|| iris_session::listing::shipped_row(repo).map(|r| (i64::from(r.port), r.host.to_string())));
    Resolution { target, declared_remote: says_remote(repo), unreadable: unreadable(repo) }
}

/// Does the registry hold a live server of `repo`? A read; false when the state cannot be located.
fn has_record(env: &dyn Env, repo: &str) -> bool {
    let Some(w) = where_of(env) else { return false };
    let procs = LinuxProc::default();
    let signals = ProcSignals::new();
    let now = || 0.0;
    Doors::new(&w.sessions_file, &w.servers_file, w.tmp, &procs, &signals, &now).servers_recorded(repo)
}

/// `servers.stop(repo)`: stop a recorded server. This is the dangerous door, and the one the remote barrier most needs: it takes a repo NAME and
/// everything it signals comes out of the state file, which is user-writable and outlives reboots. So a record keyed by a remote profile's name is a pid this function
/// would otherwise hand straight to teardown, and that pid is a local process nobody asked iris to touch. The refusal is on the NAME and the
/// profile, before the file is even read.
///
/// `sweep` is the Linux tree sweep of `iris down` (`ProcSignals::sweeping`): the children the server moved out of its group are ended through their
/// pins. Every state the Python names is the same.
#[must_use]
pub fn stop(ctx: &Ctx, repo: &str, sweep: bool) -> Value {
    let found = resolved(ctx.env, repo);
    let prof = found.target;
    if found.declared_remote || prof.as_ref().is_some_and(|(_, host)| shipped::is_remote_host(host)) {
        let host = prof.as_ref().map_or("another host", |(_, h)| h.as_str());
        // A name can be remote NOW and have been a local one with a `start` when iris recorded a server under it (the file was edited, or the guard began to refuse it).
        // That server is not iris's to signal on behalf of a remote profile (a pid means nothing for one), so it is LEFT RUNNING with its record, and the answer says so
        // instead of "iris never started it", which would be false.
        let recorded = has_record(ctx.env, repo);
        let who = text::printable(repo, Some(60)).into_string();
        let reason = if recorded {
            format!(
                "{who} is now served from {host}, which is not this box, and iris holds a record of a server it started under this name before that: that server is left running and its record is kept, because iris will not signal anything on behalf of a remote profile. {REMOTE_WHY} Stop that process yourself, or make the profile file local again and run `iris down {who}`."
            )
        } else {
            format!("{who} is served from {host}, which is not this box, so iris never started it and will not signal anything on its behalf. {REMOTE_WHY}")
        };
        return Value::Dict(vec![
            pair("state", s("refused:remote")),
            pair("repo", s(repo)),
            pair("port", prof.as_ref().map_or(Value::Null, |(p, _)| Value::Int(*p))),
            pair("reason", Value::Str(reason)),
        ]);
    }
    // A file that exists under this name but gave no document cannot say it is NOT remote (a remote file that lost its mode, or was saved half-written). With a server
    // recorded under the name that is the one case `down` cannot tell from a remote profile, so it takes the conservative answer: the server and its record are left alone and
    // the file's trouble is named. With nothing recorded there is nothing to signal and the answer is the unknown-name one it always was.
    if let Some(why_unread) = found.unreadable.filter(|_| has_record(ctx.env, repo)) {
        let who = text::printable(repo, Some(60)).into_string();
        let clause = why_unread.clause(&who);
        return Value::Dict(vec![
            pair("state", s("refused:profile-invalid")),
            pair("repo", s(repo)),
            pair("port", Value::Null),
            pair(
                "reason",
                Value::Str(format!(
                    "{clause}, so iris cannot tell whether it says this app is remote, and iris holds a record of a server it started under this name: that server is left running and its record is kept, because iris will not signal for a name it cannot tell is local. {REMOTE_WHY} Run `iris doctor` to see why the file is refused, then fix or remove it and run `iris down {who}`."
                )),
            ),
        ]);
    }
    let Some(w) = where_of(ctx.env) else {
        return Value::Dict(vec![
            pair("state", s("state-unreadable")),
            pair("repo", s(repo)),
            pair("port", Value::Null),
            pair("reason", s("iris could not find where its state lives, so it cannot say whether it started this server and will not guess. Run `iris doctor`.")),
        ]);
    };
    let procs = LinuxProc::default();
    let signals = if sweep { ProcSignals::sweeping() } else { ProcSignals::new() };
    let clock = testclock::arm(ctx.env);
    let now = || match &clock {
        Some(c) => c.time(),
        None => ctx.clock.wall(),
    };
    let doors = Doors::new(&w.sessions_file, &w.servers_file, w.tmp, &procs, &signals, &now);
    let out = doors.servers_stop_with(repo, &|port| match survivors(ctx.clock, port, 2.0) {
        Listeners::Read(pids) => PortLook::Read(pids),
        Listeners::Unreadable => PortLook::Unreadable,
        Listeners::HeldUnseen => PortLook::HeldUnseen,
    });
    reap_own();
    out
}

#[cfg(test)]
mod stranger_note_tests {
    use super::stranger_note;

    #[test]
    fn the_note_is_one_sentence_after_either_kind_of_message_and_never_a_double_full_stop() {
        assert_eq!(stranger_note(false, 4321, true), "");
        assert_eq!(stranger_note(false, 4321, false), "");
        let after_stop = format!("kill them yourself.{}", stranger_note(true, 4321, true));
        let after_clause = format!("before answering on :4321{}", stranger_note(true, 4321, false));
        for text in [&after_stop, &after_clause] {
            assert!(!text.contains(".."), "{text}");
            assert!(text.contains(". Something else answered on :4321 meanwhile"), "{text}");
            assert!(text.ends_with("did not take it for the server."), "{text}");
        }
        // one lsof read is all iris knows: the note says it could not tie the port to the command, never whose the answer was
        assert!(!after_stop.contains("not a process of that command"), "{after_stop}");
        assert!(after_stop.contains("could not tie it to that command's process or process group"), "{after_stop}");
    }
}

#[cfg(test)]
mod read_listeners_tests {
    use super::{read_listeners, Listeners};
    use std::cell::Cell;

    /// The reads of `listeners`, scripted: `lsof` answers the next of `answers` each time it runs (the last one again after that), and `listening` is the
    /// kernel table's answer. Returns the result and how many times `lsof` ran.
    fn run(answers: Vec<Listeners>, listening: bool) -> (Listeners, usize) {
        let ran = Cell::new(0usize);
        let lsof = |_p: u32, _narrow: bool| {
            let n = ran.get();
            ran.set(n + 1);
            answers.get(n).unwrap_or_else(|| answers.last().expect("one answer")).clone()
        };
        let got = read_listeners(4321, true, &lsof, &|_p| listening);
        (got, ran.get())
    }

    #[test]
    fn a_child_that_binds_between_the_lsof_read_and_the_table_read_is_named_by_the_second_lsof_and_not_held_unseen() {
        // lsof ran before the child bound and named nobody; the table, read after, lists the listener; the SECOND lsof names it
        let (got, ran) = run(vec![Listeners::Read(vec![]), Listeners::Read(vec![4242])], true);
        assert_eq!(got, Listeners::Read(vec![4242]), "a server this user started was called a holder lsof could not name");
        assert_eq!(ran, 2);
    }

    #[test]
    fn a_listener_the_second_lsof_still_cannot_name_is_held_unseen_and_never_free() {
        let (got, ran) = run(vec![Listeners::Read(vec![]), Listeners::Read(vec![])], true);
        assert_eq!(got, Listeners::HeldUnseen);
        assert_eq!(ran, 2);
        // a second run that could not look still leaves the listener the table showed: not free, and not a claim that nothing is known
        let (got, _) = run(vec![Listeners::Read(vec![]), Listeners::Unreadable], true);
        assert_eq!(got, Listeners::HeldUnseen);
    }

    #[test]
    fn the_second_lsof_runs_only_when_the_table_lists_a_listener_and_the_first_named_nobody() {
        // no listener in the table: the plain `free`, one lsof
        assert_eq!(run(vec![Listeners::Read(vec![])], false), (Listeners::Read(vec![]), 1));
        // a named pid is final: the table is not even asked
        assert_eq!(run(vec![Listeners::Read(vec![7])], true), (Listeners::Read(vec![7]), 1));
        // an lsof that could not run is unreadable, and is not retried
        assert_eq!(run(vec![Listeners::Unreadable], true), (Listeners::Unreadable, 1));
    }
}
