//! The record half of `iris/servers.py`: when a recorded dev server is still positively the process iris started, and the
//! key rules that let two starts of one repo coexist in `servers.json`.
//!
//! The spawn half (`start`, `_await_start`, the port checks) is the supervisor's (`iris-proc`, P8-18). A server record is not
//! released on a drop (there is no directory to delete): the registry only forgets it.

use iris_verdict::Value;

use crate::identity::{Observed, Procs};
use crate::registry::{Confirmation, Kind, Registry};
use crate::session::{pid_of, starttime_equals};

/// The key set every recorded server carries (`servers.ENTRY_KEYS`).
pub const ENTRY_KEYS: [&str; 8] = ["pid", "pgid", "exe", "starttime", "port", "cmd", "started_at", "holder"];

/// What joins a repo name to the pid of a start that could not have the plain repo key (`servers._SIDE`). A profile name never
/// contains it.
pub const SIDE: char = '#';

/// The live process a server record's claims hold for: `servers._confirmed`, claim for claim. The pid is validated FIRST (a `-1` is a
/// broadcast to `kill` and a `0` a group), then the process must be alive and BOTH its exe and its start time must equal the recorded
/// ones; an unrecorded exe or start time is unconfirmed, never "skip that check". ONE observation (P8-18).
fn observed_claims(entry: &Value, procs: &dyn Procs) -> Option<Observed> {
    let pid = pid_of(entry.get("pid"))?;
    let seen = procs.observe(pid).filter(|o| o.running)?;
    let (exe, start) = (entry.get("exe")?, entry.get("starttime")?);
    if matches!(exe, Value::Null) || matches!(start, Value::Null) {
        return None;
    }
    // The recorded exe must BE a string: `None == None` (an unreadable exe against a non-string) is not a confirmation.
    let same = exe.as_str().is_some_and(|e| seen.exe.as_deref() == Some(e)) && seen.starttime.is_some_and(|actual| starttime_equals(start, actual));
    same.then_some(seen)
}

/// `servers._confirmed` exactly: `(exe, start time)` and nothing else. This is what the FROZEN PYTHON confirms a server by, and it is
/// the predicate the differential test compares with it; the Rust reaper acts on [`confirmation`], which asks for more.
#[must_use]
pub fn confirmed(entry: &Value, procs: &dyn Procs) -> bool {
    observed_claims(entry, procs).is_some()
}

/// What iris makes of a server record: the Python's claims ([`confirmed`]) AND, for the Rust, the process's own command line.
///
/// **The strongest evidence the frozen Python writes** (`servers._spawn_entry`) is `cmd`: the start command it ran with
/// `Popen(profile.start, shell=True, start_new_session=True)`, which execs `/bin/sh -c <cmd>`. The record's other fields (`port`,
/// `started_at`, `holder`) are not about the process: `port` is the profile's, `started_at` a clock reading, and `holder` is the iris
/// process that started it, which a detached server outlives. So the compared field is `cmd` against the live process's own
/// `/proc/<pid>/cmdline`, and the match is [`iris_proc::snapshot::cmdline_is_shell_c`]: exactly `<argv0> -c <cmd>` (measured on this
/// box: `/bin/sh\0-c\0<cmd>\0`). A record whose process is a stranger with the same exe and start time but another command line (an
/// interactive shell, any node process) is [`Confirmation::Held`]: kept, never signalled, never forgotten, and `down` answers
/// `identity-unconfirmed` as it does for a session whose process does not name its profile directory.
///
/// What this does NOT stop: a same-uid forger who copies `cmd` from the victim's own `/proc/<pid>/cmdline` (world-readable) when the
/// victim IS a `<sh> -c <that command>` process (a tool's shell, a `watch` loop). The recorded evidence and the live evidence are both
/// ones the forger can read, so this raises the bar from "any group leader" to "a shell running a command line the forger can see";
/// the real defence is the registry's own permissions. A shell that exec-optimises a simple command (bash) leaves the command's own
/// argv, which does not match: such a server is held, not signalled (the safe direction, and a cost the row that ports
/// `servers.start` on macOS must decide).
#[must_use]
pub fn confirmation(entry: &Value, procs: &dyn Procs) -> Confirmation {
    let Some(seen) = observed_claims(entry, procs) else { return Confirmation::NotOurs };
    let matches_cmd = entry
        .get("cmd")
        .and_then(Value::as_str)
        .is_some_and(|cmd| seen.cmdline.as_deref().is_some_and(|line| iris_proc::snapshot::cmdline_is_shell_c(line, cmd)));
    if matches_cmd { Confirmation::Ours } else { Confirmation::Held }
}

/// The servers registry's kind.
pub struct ServerKind<'a> {
    pub procs: &'a dyn Procs,
}

impl Kind for ServerKind<'_> {
    fn name(&self) -> &'static str {
        "servers"
    }

    fn judge(&self, record: &Value) -> Confirmation {
        confirmation(record, self.procs)
    }

    fn confirm(&self, record: &Value) -> bool {
        self.judge(record) == Confirmation::Ours
    }

    fn hold(&self, record: &Value) -> bool {
        self.judge(record) == Confirmation::Held
    }
}

/// `servers._same_start`: do two records name one spawn? Identity is `(pid, starttime)`, never the pid alone.
#[must_use]
pub fn same_start(a: Option<&Value>, b: Option<&Value>) -> bool {
    let (Some(a @ Value::Dict(_)), Some(b @ Value::Dict(_))) = (a, b) else { return false };
    match (a.get("pid"), b.get("pid"), a.get("starttime"), b.get("starttime")) {
        (Some(pa), Some(pb), Some(sa), Some(sb)) => {
            !matches!(pa, Value::Null) && pa == pb && !matches!(sa, Value::Null) && sa == sb
        }
        _ => false,
    }
}

/// `servers._keys_of`: the keys of `servers` that belong to `repo`: the plain key and every side key.
#[must_use]
pub fn keys_of(data: &Registry, repo: &str) -> Vec<String> {
    let prefix = format!("{repo}{SIDE}");
    data.records().iter().map(|(k, _)| k).filter(|k| *k == repo || k.starts_with(&prefix)).cloned().collect()
}

/// The keys of `repo` whose record the Kind HOLDS (a live process with the recorded exe and start time that is not running the recorded
/// command): in the file, in no view.
#[must_use]
pub fn held_keys_of(data: &Registry, repo: &str) -> Vec<String> {
    let prefix = format!("{repo}{SIDE}");
    data.held().iter().map(|(k, _)| k).filter(|k| *k == repo || k.starts_with(&prefix)).cloned().collect()
}

/// `servers._place`'s decision, as a mutation of the registry (the Python runs it inside one `update`): a record for the same
/// spawn is replaced in place (how a `starting` record is promoted); otherwise the plain repo key is taken when it is free or
/// holds a record that cannot be confirmed, and when it holds ANOTHER live start the record goes under `repo#pid`, so two
/// starts of one repo at once coexist. Returns the key it landed under.
pub fn place(data: &mut Registry, repo: &str, entry: &Value, procs: &dyn Procs) -> String {
    for key in keys_of(data, repo) {
        if same_start(data.get(&key), Some(entry)) {
            data.insert(&key, entry.clone());
            return key;
        }
    }
    // a record the Kind HOLDS at the plain key is somebody's live process: a new start goes under a side key and never replaces it
    let plain_is_live = data.get(repo).is_some_and(|cur| confirmed(cur, procs)) || data.held().iter().any(|(k, _)| k == repo);
    let key = if plain_is_live {
        let pid = entry.get("pid").and_then(iris_verdict::numeric::py_repr).unwrap_or_else(|| "None".to_string());
        format!("{repo}{SIDE}{pid}")
    } else {
        repo.to_string()
    };
    data.insert(&key, entry.clone());
    key
}

/// `servers._forget_own`: drop the record(s) of THIS spawn, identified by `(pid, starttime)`, and nothing else.
pub fn forget_own(data: &mut Registry, repo: &str, entry: &Value) {
    for key in keys_of(data, repo) {
        if same_start(data.get(&key), Some(entry)) {
            data.remove(&key);
        }
    }
}

/// `servers._forget_key`: the record under `key`, only while it still names the process that was just torn down.
pub fn forget_key(data: &mut Registry, key: &str, entry: &Value) {
    if same_start(data.get(key), Some(entry)) {
        data.remove(key);
    }
}
