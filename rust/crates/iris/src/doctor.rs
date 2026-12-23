//! `iris doctor` (without `--media`: the launch-based check is handed over by the route and this module must never name it, because the MCP server runs THIS module): can iris actually look at anything on this box? A port of
//! `cli.cmd_doctor`, `cli._state_report` and `cli._slots_report`, with the frozen Python's answer for every key.
//!
//! READS AND MEASURES; WRITES NOTHING. `iris_doctor` keeps its `readOnlyHint` only because that was measured (invariant I-10): with
//! `HOME`, `TMPDIR`, the XDG directories and `IRIS_SESSIONS` pointed at empty directories the call creates no file in any of them
//! (`rust/crates/iris/tests/doctor_native.rs` repeats the measurement for this implementation, for an empty root, a populated
//! profiles directory and a registry the reaper drops a record from, and the conformance cases `bt-ro-cli-doctor-*` list the whole
//! root afterwards with the real browser). One transient write is the Python's too and no before-and-after listing can see it:
//! `tempfile.gettempdir()` makes and removes a probe file in `TMPDIR` to decide the temporary directory, and `dirs::temp_dir` does the
//! same (the Python's own write-free claim has always meant "leaves nothing behind"). The probe execs the browser with `--version` and nothing else; a registry is READ (the reaper
//! runs on the way in, as `cli.main` runs it for every verb, and acts only on records it can confirm).
//!
//! The one place the answer differs from the Python's is the reworded no-browser note: it names `iris browser install` (SPEC D-6,
//! C-21) where the Python says `npx playwright install chromium`. `IRIS_CHROME` is read exactly as the Python reads it (C-28): a
//! path that exists is the browser and is probed, one that does not is named in the note and never replaced by another.

use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use iris_browser::discover::{self, Discovery};
use iris_browser::pin::Target;
use iris_browser::probe::{self, Probe};
use iris_proc::slots as pslots;
use iris_session::{localprofiles, policy};
use iris_state::contain::{normpath, TempRoot};
use iris_state::dirs::{self, Env, Platform, ProcessEnv};
use iris_state::doors::Doors;
use iris_state::identity::LinuxProc;
use iris_state::registry::{Fallback, Store};
use iris_state::servers::ServerKind;
use iris_state::signals::ProcSignals;
use iris_state::testclock;
use iris_verdict::numeric::py_repr;
use iris_verdict::pystr;
use iris_verdict::text;
use iris_verdict::Value;

use crate::route::Answer;

/// `paths._STRAY_TIMEOUT`.
const STRAY_TIMEOUT: Duration = Duration::from_secs(10);

/// Everything the report reads from outside itself, so a test gives it a private world.
pub struct World<'a> {
    pub env: &'a dyn Env,
    /// `IRIS_CHROME` as the raw bytes the process was given.
    pub chrome_override: Option<OsString>,
    /// `IRIS_ALLOW_SCHEMES`.
    pub scheme_env: Option<String>,
    /// `IRIS_ARTIFACT_ROOT`.
    pub artifact_env: Option<String>,
    pub platform: Platform,
    pub target: Target,
    /// The checkout the front runs from (its `flows/` is the fallback flows directory), when it can be found.
    pub checkout: Option<PathBuf>,
    /// Whether to reap expired sessions first (`cli.main` does, for every verb).
    pub reap: bool,
    /// Which browser discovery this report speaks for: the table decides (`route::Table::browser_discovery`), so `doctor` can never count a
    /// browser that a verb which answers would not run (P8-27).
    pub discovery: discover::Mode,
}

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

fn opt(x: Option<String>) -> Value {
    x.map_or(Value::Null, Value::Str)
}

fn pr(x: &str) -> String {
    text::printable(x, None).into_string()
}

/// `cli._printable`: what a surrogate becomes. Rust strings hold none, so this is the identity (kept as a name so the call sites
/// read as the Python's do).
pub(crate) fn printable(x: &str) -> String {
    x.to_string()
}

// ---------------------------------------------------------------------------------------------------------------------
// registry.writability
// ---------------------------------------------------------------------------------------------------------------------

/// `registry.writability`, measured and never tried: the function moved to `iris_state::writability` (P8-32 round 2) so the dev-server start can say the
/// same reason `Store::blocked_reason` ends in.
#[must_use]
pub fn writability(path: &str) -> (bool, Option<String>) {
    iris_state::writability::writability(path)
}

fn dirname(path: &str) -> String {
    iris_state::contain::dirname(path)
}

// ---------------------------------------------------------------------------------------------------------------------
// the registries and the session listing
// ---------------------------------------------------------------------------------------------------------------------

/// `round(x, 1)`: Python rounds the exact binary value half to even, which is what a fixed-precision format of it does.
fn round1(x: f64) -> f64 {
    format!("{x:.1}").parse().unwrap_or(x)
}

pub(crate) fn owner_label(holder: Option<&Value>) -> Value {
    iris_ritual::listing::owner_label(holder)
}

/// `session.list_sessions`, one row per recorded session, newest first (a CLI process holds no handle, so `live_here` is false everywhere; the MCP server's rows say which sessions
/// its own host can still drive).
pub(crate) fn listing(records: &[(String, Value)], now: f64, procs: &LinuxProc) -> Vec<Value> {
    let held = crate::mcp::shared::get().map(|s| s.host.live_ids()).unwrap_or_default();
    iris_ritual::listing::listing(records, now, procs, std::process::id(), &|sid| held.iter().any(|h| h == sid))
}

// ---------------------------------------------------------------------------------------------------------------------
// the slot pool
// ---------------------------------------------------------------------------------------------------------------------

const SLOTS_FIX: &str = "Point IRIS_SESSIONS (or XDG_STATE_HOME) at a directory iris can write, fix the path named above, or set IRIS_BROWSER_SLOTS=off to run without the box-wide limit (concurrency is then unbounded)";

struct SlotEnv<'a>(&'a dyn Env);

impl pslots::Env for SlotEnv<'_> {
    fn get(&self, name: &str) -> Option<String> {
        self.0.get(name)
    }
}

/// `process_age`: whole seconds since `pid` started, from the kernel's own table.
fn process_age(pid: u32) -> Option<i64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let ticks = iris_state::identity::starttime_from_stat(&stat)?;
    let uptime: f64 = fs::read_to_string("/proc/uptime").ok()?.split_whitespace().next()?.parse().ok()?;
    // SAFETY: `sysconf` takes an integer name and returns a number.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
    Some(((uptime - ticks as f64 / hz) as i64).max(0))
}

fn tree_cost(pid: u32) -> Value {
    let mut seen: Vec<u32> = Vec::new();
    let mut todo = vec![pid];
    let (mut pss, mut pss_known, mut ticks, mut ticks_known) = (0u64, false, 0u64, false);
    while let Some(cur) = todo.pop() {
        if seen.len() >= 512 {
            break;
        }
        if seen.contains(&cur) {
            continue;
        }
        seen.push(cur);
        if let Ok(text) = fs::read_to_string(format!("/proc/{cur}/smaps_rollup")) {
            if let Some(kb) = text.lines().find_map(|l| l.strip_prefix("Pss:")).and_then(|r| r.split_whitespace().next()).and_then(|n| n.parse::<u64>().ok()) {
                pss += kb;
                pss_known = true;
            }
        }
        if let Ok(stat) = fs::read_to_string(format!("/proc/{cur}/stat")) {
            if let Some(after) = stat.rfind(')').map(|i| &stat[i + 2..]) {
                let f: Vec<&str> = after.split_whitespace().collect();
                if let (Some(u), Some(sy)) = (f.get(11).and_then(|v| v.parse::<u64>().ok()), f.get(12).and_then(|v| v.parse::<u64>().ok())) {
                    ticks += u + sy;
                    ticks_known = true;
                }
            }
        }
        if let Ok(tasks) = fs::read_dir(format!("/proc/{cur}/task")) {
            for t in tasks.flatten() {
                if let Ok(c) = fs::read_to_string(t.path().join("children")) {
                    todo.extend(c.split_whitespace().filter_map(|x| x.parse::<u32>().ok()));
                }
            }
        }
    }
    // SAFETY: `sysconf` takes an integer name and returns a number.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
    Value::Dict(vec![
        ("procs".to_string(), Value::Int(seen.len() as i64)),
        ("pss_mb".to_string(), if pss_known { Value::Float(round1(pss as f64 / 1024.0)) } else { Value::Null }),
        ("cpu_s".to_string(), if ticks_known { Value::Float(round1(ticks as f64 / hz)) } else { Value::Null }),
    ])
}

fn holders(list: &[pslots::Holder]) -> Value {
    Value::List(
        list.iter()
            .map(|h| {
                Value::Dict(vec![
                    ("slot".to_string(), Value::Int(h.slot as i64)),
                    ("pid".to_string(), Value::Int(i64::from(h.pid))),
                    ("age".to_string(), process_age(h.pid).map_or(Value::Null, Value::Int)),
                    ("tree".to_string(), tree_cost(h.pid)),
                ])
            })
            .collect(),
    )
}

/// `slots.status` and `cli._slots_report`: the pool as it stands, READ ONLY, with the held-session count beside it.
pub(crate) fn slots_report(world: &World, sessions_file: &str, held: usize) -> Value {
    let env = SlotEnv(world.env);
    let (k, note) = pslots::slot_count(&env, pslots::default_slots());
    let (wait, wait_note) = pslots::slot_wait(&env);
    let joined = |extra: Option<String>| -> Option<String> {
        let parts: Vec<String> = [note.clone(), wait_note.clone()].into_iter().chain(extra).filter(|n| !n.is_empty()).collect();
        if parts.is_empty() { None } else { Some(parts.join("; ")) }
    };
    let mut state = "ok";
    let (mut occupied, mut free) = (Value::Int(0), Value::Int(k as i64));
    let (mut hold, mut beyond) = (Value::List(Vec::new()), Value::List(Vec::new()));
    let mut unusable: Vec<(String, Value)> = Vec::new();
    let (mut dir, mut reason, mut fix) = (Value::Null, Value::Null, Value::Null);
    let mut extra_note: Option<String> = None;
    if pslots::disabled(&env) {
        state = "off";
        occupied = Value::Null;
        free = Value::Null;
        reason = s(&format!("IRIS_BROWSER_SLOTS=off: the box-wide browser limit is switched off for this caller, so concurrency is unbounded"));
    } else {
        let slot_dir = pslots::slot_dir(Path::new(sessions_file));
        dir = s(&slot_dir.to_string_lossy());
        let status = pslots::status(&slot_dir, k);
        for (name, why) in &status.unusable {
            unusable.push((name.clone(), s(why)));
        }
        match &status.state {
            pslots::State::NotCreated => {
                let (creatable, why) = writability(&slot_dir.join("slot-0").to_string_lossy());
                if creatable {
                    state = "not-created";
                } else {
                    state = "unavailable";
                    free = Value::Int(0);
                    occupied = Value::Null;
                    fix = s(SLOTS_FIX);
                    reason = s(&format!("{} cannot be created: {}", slot_dir.display(), why.unwrap_or_default()));
                }
            }
            pslots::State::Unavailable(why) => {
                state = "unavailable";
                free = Value::Int(0);
                occupied = Value::Null;
                fix = s(SLOTS_FIX);
                reason = s(why);
            }
            pslots::State::Unreadable => {
                state = "unreadable";
                occupied = Value::Null;
                free = Value::Null;
            }
            pslots::State::Ok => {
                occupied = Value::Int(status.holders.len() as i64);
                free = Value::Int(k.saturating_sub(status.holders.len()) as i64);
                hold = holders(&status.holders);
                beyond = holders(&status.beyond_k);
                if !status.beyond_k.is_empty() {
                    extra_note = Some(format!(
                        "{} slot(s) at index {k} or above are held by callers started with a larger IRIS_BROWSER_SLOTS; this caller's K is {k} and they are listed in beyond_k, not counted in free",
                        status.beyond_k.len()
                    ));
                }
            }
        }
    }
    let shown = |v: Value| match v {
        Value::Str(x) => Value::Str(printable(&x)),
        other => other,
    };
    Value::Dict(vec![
        ("slots".to_string(), Value::Int(k as i64)),
        ("wait".to_string(), Value::Float(wait)),
        ("dir".to_string(), shown(dir)),
        ("state".to_string(), s(state)),
        ("occupied".to_string(), occupied),
        ("free".to_string(), free),
        ("holders".to_string(), hold),
        ("beyond_k".to_string(), beyond),
        ("unusable".to_string(), Value::Dict(unusable.into_iter().map(|(k, v)| (printable(&k), shown(v))).collect())),
        ("reason".to_string(), shown(reason)),
        ("fix".to_string(), fix),
        ("note".to_string(), opt(joined(extra_note).map(|n| printable(&n)))),
        ("held_sessions".to_string(), Value::Int(held as i64)),
    ])
}

// ---------------------------------------------------------------------------------------------------------------------
// the rest of the report
// ---------------------------------------------------------------------------------------------------------------------

fn absolute(path: &str) -> String {
    if path.starts_with('/') {
        return normpath(path);
    }
    match std::env::current_dir() {
        Ok(cwd) => normpath(&format!("{}/{path}", cwd.display())),
        Err(_) => normpath(path),
    }
}

/// `paths.artifact_root_info`: `(root, source)`.
fn artifact_root_info(world: &World, sessions_file: &str) -> (String, &'static str) {
    let configured = world.artifact_env.clone().unwrap_or_default();
    if !configured.is_empty() && configured.starts_with('/') {
        return (normpath(&configured), "env");
    }
    let derived = dirname(sessions_file);
    let (root, ignored) = if derived.starts_with('/') {
        (absolute(&format!("{derived}/artifacts")), false)
    } else {
        let override_ = world.env.get("IRIS_SESSIONS").filter(|o| o.starts_with('/'));
        let base = match override_ {
            Some(o) => dirname(&o),
            None => {
                let xdg = world.env.get("XDG_STATE_HOME").filter(|x| x.starts_with('/'));
                let xdg = xdg.unwrap_or_else(|| format!("{}/.local/state", dirs::home(world.env).unwrap_or_default()));
                format!("{xdg}/iris")
            }
        };
        (absolute(&format!("{base}/artifacts")), true)
    };
    if !configured.is_empty() {
        return (root, "default:env-relative-ignored");
    }
    (root, if ignored { "default:state-relative-ignored" } else { "default" })
}

fn git_strays(root: &Path) -> (Vec<String>, Option<String>) {
    use std::process::{Command, Stdio};
    if !root.is_dir() {
        return (Vec::new(), None);
    }
    let spawned = Command::new("git").arg("-C").arg(root).args(["ls-files", "--others", "--exclude-standard"]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn();
    let mut child = match spawned {
        Ok(c) => c,
        Err(_) => return (Vec::new(), Some("git is not available, so iris cannot tell a stray recording from one it ships".to_string())),
    };
    let mut stdout = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(out) = stdout.as_mut() {
            let _ = out.read_to_end(&mut buf);
        }
        buf
    });
    let deadline = Instant::now() + STRAY_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let Some(status) = status else {
        let _ = reader.join();
        return (Vec::new(), Some(format!("git did not answer within {}s, so iris cannot tell a stray recording from one it ships", STRAY_TIMEOUT.as_secs())));
    };
    let out = reader.join().unwrap_or_default();
    if !status.success() {
        return (Vec::new(), Some("the iris checkout is not a git repo here, so iris cannot tell a stray recording from one it ships".to_string()));
    }
    let mut paths: Vec<String> = String::from_utf8_lossy(&out)
        .lines()
        .map(|l| l.trim_matches(pystr::is_space))
        .filter(|l| !l.is_empty())
        .map(|l| format!("{}/{l}", root.to_string_lossy().trim_end_matches('/')))
        .collect();
    paths.sort();
    (paths, None)
}

pub(crate) fn now_seconds(env: &dyn Env) -> f64 {
    match testclock::arm(env) {
        Some(clock) => clock.time(),
        None => SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64()),
    }
}

/// `cli._state_report` over the two stores: `(sessions_writable, servers_writable, sessions_note, servers_note, blocked)`.
struct StateReport {
    sessions_writable: bool,
    servers_writable: bool,
    sessions_note: Option<String>,
    servers_note: Option<String>,
    blocked: Vec<String>,
}

fn state_report(sessions_file: &str, servers_file: &str, sessions: &Store<'_>, servers: &Store<'_>) -> StateReport {
    let (s_ok, s_why) = writability(sessions_file);
    let (v_ok, v_why) = writability(servers_file);
    let blocked_of = |store: &Store<'_>, file: &str| store.blocked_reason().or_else(|| writability(file).1);
    let blocked = [("sessions", blocked_of(sessions, sessions_file)), ("servers", blocked_of(servers, servers_file))];
    let mut notes: [Vec<String>; 2] = [Vec::new(), Vec::new()];
    if let Some(w) = s_why {
        notes[0].push(w);
    }
    if let Some(w) = v_why {
        notes[1].push(w);
    }
    for (i, (view, b)) in [(sessions.read(), &blocked[0].1), (servers.read(), &blocked[1].1)].into_iter().enumerate() {
        if let Some(f @ (Fallback::Corrupt | Fallback::Unreadable | Fallback::UnsupportedVersion)) = view.fallback {
            notes[i].push(format!("the state file is {}, so what iris lists here is not the whole truth and it will not act on it", f.word()));
            if let Some(reason) = b {
                notes[i].push(reason.clone());
            }
        }
    }
    let consequences = [("sessions", "sessions cannot be opened"), ("servers", "dev servers cannot be recorded")];
    let note = |n: &[String]| {
        let joined = printable(&n.join("; "));
        if joined.is_empty() { None } else { Some(joined) }
    };
    StateReport {
        sessions_writable: s_ok,
        servers_writable: v_ok,
        sessions_note: note(&notes[0]),
        servers_note: note(&notes[1]),
        blocked: blocked
            .iter()
            .zip(consequences)
            .filter_map(|((_, reason), (_, consequence))| reason.as_ref().map(|r| printable(&format!("{r}, so {consequence}"))))
            .collect(),
    }
}

/// The whole report as a `Value`, and whether the browser is `ok` (the exit code).
pub fn report(world: &World) -> Result<(Value, bool), String> {
    let sessions_file = dirs::sessions_file(world.platform, world.env).map_err(|e| format!("iris: no state location ({e:?})"))?;
    let servers_file = dirs::servers_file(world.platform, world.env).map_err(|e| format!("iris: no state location ({e:?})"))?;
    let tmp_dir = dirs::temp_dir(world.env).map_err(|e| format!("iris: no usable temporary directory ({e:?})"))?;
    let tmp = TempRoot::new(&tmp_dir).ok_or_else(|| "iris: the temporary directory is not an absolute path".to_string())?;
    let procs = LinuxProc::default();
    let signals = ProcSignals::new();
    let now = || now_seconds(world.env);
    let doors = Doors::new(&sessions_file, &servers_file, tmp, &procs, &signals, &now);
    if world.reap {
        let _ = doors.reap_expired();
    }

    let disc = discover::discover_with(world.discovery, world.chrome_override.as_deref(), world.env, world.target);
    let shown_shell: Option<String> = disc.path().map(printable);
    let shown_override: Option<String> = world.chrome_override.as_deref().filter(|v| !v.is_empty()).map(discover::lossy_os);

    let sessions_store = doors.sessions();
    let view = sessions_store.read();
    let live = listing(&view.registry.listed(), now_seconds(world.env), &procs);
    let server_kind = ServerKind { procs: &procs };
    let servers_store = Store::new(&servers_file, &server_kind, &procs);
    let state = state_report(&sessions_file, &servers_file, &sessions_store, &servers_store);

    let (probe, mut note): (Probe, String) = match &disc {
        Discovery::Found { exec, path, .. } => {
            let armed = testclock::arm(world.env).map(|_| testclock::refusal("run the browser probe"));
            let p = probe::probe_shell(exec, probe::TIMEOUT, armed.as_deref());
            let shown = printable(path);
            let n = match p.state {
                "ok" => "ready".to_string(),
                "unprobed" => format!("iris could not check the binary at {shown}: {}", p.error.clone().unwrap_or_default()),
                _ => format!("chrome-headless-shell is installed at {shown} and will not run: {}", p.error.clone().unwrap_or_default()),
            };
            (p, n)
        }
        Discovery::InstalledRefused { reason } => (Probe { state: "absent", exit_status: None, version: None, error: None }, reason.clone()),
        Discovery::OverrideMissing { .. } | Discovery::Absent => {
            let p = Probe { state: "absent", exit_status: None, version: None, error: None };
            let n = match &shown_override {
                Some(o) => format!("{}={o}, and iris cannot see anything there", discover::IRIS_CHROME_ENV),
                None => "chrome-headless-shell not installed; run: iris browser install".to_string(),
            };
            (p, n)
        }
    };
    let slot_report = slots_report(world, &sessions_file, live.len());
    match slot_report.get("state").and_then(Value::as_str) {
        Some("unavailable") => {
            let r = slot_report.get("reason").map_or(String::new(), py_str);
            let f = slot_report.get("fix").map_or(String::new(), py_str);
            note = format!("{note}; browser slots unusable, so every one-shot browser is refused (refused:slots-unavailable): {r}. {f}");
        }
        Some("off") => {
            note = format!("{note}; browser slots are OFF (IRIS_BROWSER_SLOTS=off), so concurrency is unbounded");
        }
        _ => {}
    }
    if !state.blocked.is_empty() {
        note = format!("{note}; {}", state.blocked.join("; "));
    }

    let config = dirs::config_dir(world.platform, world.env).map_err(|e| format!("iris: no configuration location ({e:?})"))?;
    let flows_dir = format!("{config}/flows");
    let profiles_dir = format!("{config}/profiles");
    // A shipped build reads nothing from a checkout (`world.checkout` is `None`) and ships no flow of its own (owner's ruling, 2026-12-18): every flow is a file in `flows_dir`.
    // The three keys stay in the shape: `flows_fallback_dir` is null (there is no second place), `flows_in_checkout` is 0 and `flows_in_checkout_note` says so. With a checkout (a
    // conformance build) the keys are the frozen Python's, unchanged.
    let checkout_flows = world.checkout.as_ref().map(|c| c.join("flows").to_string_lossy().into_owned());
    let (strays, stray_reason) = checkout_flows.as_deref().map_or((Vec::new(), None), |f| git_strays(Path::new(f)));
    let (root_path, root_source) = artifact_root_info(world, &sessions_file);
    let strays_note = match (&checkout_flows, &stray_reason, strays.is_empty()) {
        (None, _, _) => Value::Str("this iris reads no checkout and ships no flows of its own; every flow is read from flows_dir".to_string()),
        (_, Some(r), _) => Value::Str(r.clone()),
        (Some(dir), None, false) => Value::Str(format!(
            "{} recording(s) live in the checkout at {dir}. `git clean` deletes them and a fresh clone does not have them; move them to {flows_dir}, which iris now reads first.",
            strays.len()
        )),
        (_, None, true) => Value::Null,
    };
    let fallback_shown = checkout_flows.clone().map_or(Value::Null, |dir| Value::Str(dir));
    let table = localprofiles::read(&profiles_dir);
    let ok = probe.state == "ok";
    let out = Value::dict(vec![
        ("chrome_shell".to_string(), opt(shown_shell)),
        ("flows_dir".to_string(), s(&flows_dir)),
        ("flows_fallback_dir".to_string(), fallback_shown),
        ("flows_in_checkout".to_string(), Value::Int(strays.len() as i64)),
        ("flows_in_checkout_note".to_string(), strays_note),
        ("chrome_shell_state".to_string(), s(probe.state)),
        ("chrome_version".to_string(), opt(probe.version.clone())),
        ("chrome_exit_status".to_string(), probe.exit_status.map_or(Value::Null, |c| Value::Int(i64::from(c)))),
        ("chrome_error".to_string(), opt(probe.error.clone())),
        ("ok".to_string(), Value::Bool(ok)),
        ("note".to_string(), Value::Str(note)),
        ("full_chromium_is_not_a_fallback".to_string(), s("it hangs on this box even on a data: URL; iris will not use it")),
        ("sessions_open".to_string(), Value::Int(live.len() as i64)),
        ("slots".to_string(), slot_report),
        ("sessions_state".to_string(), s(&sessions_file)),
        ("sessions_state_writable".to_string(), Value::Bool(state.sessions_writable)),
        ("sessions_state_note".to_string(), opt(state.sessions_note)),
        ("servers_state".to_string(), s(&servers_file)),
        ("servers_state_writable".to_string(), Value::Bool(state.servers_writable)),
        ("servers_state_note".to_string(), opt(state.servers_note)),
        ("target_policy".to_string(), policy::describe(world.scheme_env.as_deref())),
        (
            "artifact_root".to_string(),
            Value::Dict(vec![("path".into(), s(&root_path)), ("source".into(), s(root_source)), ("escape".into(), s("--outside-root / outside_root: true"))]),
        ),
        ("profiles".to_string(), localprofiles::report(&table)),
        ("sessions".to_string(), Value::List(live)),
    ]);
    Ok((out, ok))
}

/// `str(value)` as `%s` formats it.
fn py_str_repr(v: &Value) -> String {
    py_repr(v).unwrap_or_default()
}

pub(crate) fn py_str(v: &Value) -> String {
    match v {
        Value::Str(x) => x.clone(),
        other => py_repr(other).unwrap_or_default(),
    }
}

/// `cli._emit_rows(payload, "sessions", as_json)`.
#[must_use]
pub fn render(payload: Value, as_json: bool) -> String {
    render_rows(payload, "sessions", as_json)
}

/// `cli._emit(obj, as_json)`: the document as JSON, or one `key   value` line per key (a string as it is, anything else as its repr).
#[must_use]
pub fn render_flat(payload: Value, as_json: bool) -> String {
    let mut payload = iris_verdict::userinfo::seal_value(&payload);
    if as_json {
        iris_verdict::arms::stamp(&mut payload);
        return format!("{}\n", iris_script::pyrepr::dumps_indent2(&payload));
    }
    let Value::Dict(items) = &payload else { return String::new() };
    let verdict_shaped = payload.get("verdict").is_some();
    let mut out = String::new();
    for (k, v) in items {
        let shown = match v {
            Value::Str(s) => iris_script::pyrepr::for_stdout(s),
            // `allow_hosts` of a verdict is a TUPLE in the frozen Python (`tuple(allow_hosts or ())`), which only the human form shows: `()`, `('h',)`, `('a', 'b')`
            Value::List(hosts) if verdict_shaped && k == "allow_hosts" => {
                let parts: Vec<String> = hosts.iter().map(py_str_repr).collect();
                match parts.len() {
                    1 => format!("({},)", parts[0]),
                    _ => format!("({})", parts.join(", ")),
                }
            }
            other => py_str(other),
        };
        out.push_str(&format!("{k:<16} {shown}\n"));
    }
    out
}

/// `cli._emit_rows(payload, rows_key, as_json)`: the document as JSON, or one line per key and one per row.
#[must_use]
pub fn render_rows(payload: Value, rows_key: &str, as_json: bool) -> String {
    let mut payload = iris_verdict::userinfo::seal_value(&payload);
    if as_json {
        iris_verdict::arms::stamp(&mut payload);
        return format!("{}\n", iris_script::pyrepr::dumps_indent2(&payload));
    }
    let Value::Dict(items) = &payload else { return String::new() };
    let mut out = String::new();
    for (k, v) in items {
        if k != rows_key {
            out.push_str(&format!("{k:<16} {}\n", printable(&py_str(v))));
        }
    }
    if let Some(Value::List(rows)) = payload.get(rows_key) {
        for row in rows {
            if let Value::Dict(cells) = row {
                let line: Vec<String> = cells.iter().map(|(k, v)| format!("{k}={}", printable(&py_str(v)))).collect();
                out.push_str(&format!("  {}\n", line.join("  ")));
            }
        }
    }
    out
}

/// The repo the front runs from: the checkout that holds `bin/iris` and `iris/cli.py` (its `flows/` is the fallback flows directory).
///
/// **A shipped build has none** (cutover): the planted pages, the graduation ledger and the vendored encoder are compiled in, and the checkout's `flows/` fallback is dropped,
/// so a binary reads nothing from the tree it sits in and behaves the same copied anywhere. Only a conformance build looks for a tree (`IRIS_FRONT_PYTHON`, else the layout above
/// the binary), because the harness's cases are recorded against the frozen Python's own checkout and a case may edit a copy of it.
pub(crate) fn checkout() -> Option<PathBuf> {
    if !crate::CONFORMANCE_BUILD {
        return None;
    }
    let python = std::env::var_os(crate::FRONT_PYTHON_VAR).map(PathBuf::from);
    let bin_iris = match python {
        Some(p) => p,
        None => crate::handoff::locate_from(&std::env::current_exe().ok()?).ok()?,
    };
    bin_iris.parent()?.parent().map(Path::to_path_buf)
}

/// Run `f` over this process's own world: its environment, platform and checkout. `reap` is on, because `cli.main` reaps for every verb.
pub(crate) fn here<R>(f: impl FnOnce(&World) -> R) -> R {
    here_in(discover::Mode::PythonParity, f)
}

/// Whether a verb reaps on the way in (`cli.main` does, once per process). The MCP server turns it OFF for its tool calls (P8-40): the Python server's `_dispatch` has no reap
/// (P7-18, the reaper runs on the server's own timer, so a tool that claims `readOnlyHint` has nothing to be dishonest about), and the server reaps once at its own entry.
pub(crate) static ENTRY_REAP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// [`here`] for a browser discovery mode (the table's: `route::Table::browser_discovery`).
pub(crate) fn here_in<R>(discovery: discover::Mode, f: impl FnOnce(&World) -> R) -> R {
    let env = ProcessEnv;
    let world = World {
        discovery,
        env: &env,
        chrome_override: std::env::var_os(discover::IRIS_CHROME_ENV),
        scheme_env: std::env::var_os(policy::ENV).map(|v| v.to_string_lossy().into_owned()),
        artifact_env: std::env::var_os("IRIS_ARTIFACT_ROOT").map(|v| v.to_string_lossy().into_owned()),
        platform: Platform::current(),
        target: Target::current(),
        checkout: checkout(),
        reap: ENTRY_REAP.load(std::sync::atomic::Ordering::SeqCst),
    };
    f(&world)
}

/// What a verb that lists the registry reads: where it is and its confirmed records as `session.list_sessions` rows.
pub(crate) struct SessionsView {
    pub file: String,
    pub rows: Vec<Value>,
}

/// `session.reap_expired()` on the way in (`cli.main` does it for every verb, after the parse and before the verb), and, when `rows`
/// is asked for, the registry's rows read AFTER it, as `session.list_sessions()` reads them.
///
/// The reaper writes nothing when there is nothing to do (a lock-free view first), acts only on a record it can CONFIRM (identity,
/// a contained profile directory), and never acts on a missing, unreadable, corrupt, newer-format or previous-boot file.
pub(crate) fn entry(world: &World, rows: bool) -> Result<Option<SessionsView>, String> {
    let sessions_file = dirs::sessions_file(world.platform, world.env).map_err(|e| format!("iris: no state location ({e:?})"))?;
    let servers_file = dirs::servers_file(world.platform, world.env).map_err(|e| format!("iris: no state location ({e:?})"))?;
    let tmp_dir = dirs::temp_dir(world.env).map_err(|e| format!("iris: no usable temporary directory ({e:?})"))?;
    let tmp = TempRoot::new(&tmp_dir).ok_or_else(|| "iris: the temporary directory is not an absolute path".to_string())?;
    let procs = LinuxProc::default();
    let signals = ProcSignals::new();
    // ONE clock for the whole call: under the test seam every reading advances the same timeline, so the listing reads the instant AFTER
    // the reaper's (the Python's `time.time()` is one process-wide clock, and the clock-seam cases compare `age` and `expires_in` Exact)
    let clock = testclock::arm(world.env);
    let now = || match &clock {
        Some(c) => c.time(),
        None => std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64()),
    };
    let doors = Doors::new(&sessions_file, &servers_file, tmp, &procs, &signals, &now);
    if world.reap {
        let _ = doors.reap_expired();
    }
    if !rows {
        return Ok(None);
    }
    let view = doors.sessions().read();
    let rows = listing(&view.registry.listed(), now(), &procs);
    Ok(Some(SessionsView { file: sessions_file, rows }))
}

/// Answer `iris doctor [--json]` from this process's own environment.
#[must_use]
pub fn answer(as_json: bool, discovery: discover::Mode) -> Answer {
    let reported = here_in(discovery, report);
    match reported {
        Ok((payload, ok)) => Answer { stdout: render(payload, as_json), stderr: String::new(), code: i32::from(!ok) },
        Err(message) => Answer { stdout: String::new(), stderr: format!("{message}\n"), code: 1 },
    }
}

#[allow(dead_code)]
fn _unused(_: &str) -> String {
    pr("")
}

#[cfg(test)]
mod human_form_tests {
    use super::*;

    #[test]
    fn a_verdicts_allow_hosts_prints_as_the_tuple_the_frozen_python_holds() {
        let hosts = |n: usize| Value::List((0..n).map(|i| Value::Str(format!("h{i}"))).collect());
        let shown = |hosts: Value, verdict: bool| {
            let mut items = vec![("allow_hosts".to_string(), hosts)];
            if verdict {
                items.insert(0, ("verdict".to_string(), Value::Str("pass".into())));
            }
            render_flat(Value::Dict(items), false)
        };
        assert!(shown(hosts(0), true).contains("allow_hosts      ()\n"));
        assert!(shown(hosts(1), true).contains("allow_hosts      ('h0',)\n"));
        assert!(shown(hosts(2), true).contains("allow_hosts      ('h0', 'h1')\n"));
        assert!(shown(hosts(2), false).contains("allow_hosts      ['h0', 'h1']\n"), "a dict that is no verdict keeps a list");
    }
}
