//! The one `Host` of the MCP server process (P8-40, the P8-34/35/36 owed line).
//!
//! The frozen server is ONE process that declares itself the holder (`procs.declare_holder_kind("iris mcp")`) and keeps every session it opens in one table. The
//! front's CLI verbs each build a `Host` of their own with holder kind `cli`, which is right for a shell (every invocation is its own process) and wrong inside the
//! server: a session opened through a second `Host` is not in the table the next call reads, and a one-shot's record would name the wrong holder. So the server installs
//! ONE `Host` here, and the verbs it runs through [`crate::route::decide`] reach it through [`host`], which gives a CLI process its own as before.

use std::collections::BTreeMap;
use std::ops::Deref;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, TryLockError};

use iris_browser::discover::{self, Mode};
use iris_browser::pin::Target;
use iris_ritual::live_film::TypedRead;
use iris_ritual::oneshot::World;
use iris_ritual::sessions::{Host, HOLDER_CLI, HOLDER_MCP};
use iris_ritual::uploads;
use iris_session::policy;
use iris_state::dirs::{Platform, ProcessEnv};
use iris_verdict::Value;

/// What the server holds for its whole life.
pub struct Shared {
    pub host: Host<'static>,
    /// How this server finds its browser (`paths.chrome_shell()`), which a saved or replayed flow's header names as `browser_build`.
    pub discovery: Mode,
    /// `IRIS_UPLOAD_ROOTS` as the human listed it, each realpath'd and judged (`uploads.human_roots`). Set once, from the server's own environment, and never from a tool argument.
    pub upload_roots: Vec<String>,
    /// The entries of `IRIS_UPLOAD_ROOTS` that were dropped, each with its reason: said on the server's stderr, where only the human reads it.
    pub upload_notes: Vec<String>,
}

static ENV: ProcessEnv = ProcessEnv;
static SHARED: OnceLock<Shared> = OnceLock::new();

fn world(discovery: Mode) -> World<'static> {
    World {
        env: &ENV,
        chrome_override: std::env::var_os(discover::IRIS_CHROME_ENV),
        platform: Platform::current(),
        target: Target::current(),
        discovery,
        scheme_env: std::env::var_os(policy::ENV).map(|v| v.to_string_lossy().into_owned()),
    }
}

/// Install the server's host. A second call returns the first.
///
/// # Errors
/// No usable state location or temporary directory (the words the CLI prints).
pub fn install(discovery: Mode) -> Result<&'static Shared, String> {
    if let Some(s) = SHARED.get() {
        return Ok(s);
    }
    let checkout = crate::doctor::checkout().map(|c| c.to_string_lossy().into_owned());
    let host = Host::new(world(discovery), HOLDER_MCP)?.with_checkout(checkout.clone()).with_typed_secrets(typed_secrets_of);
    let (upload_roots, upload_notes) = uploads::Judge::new(&ENV, Platform::current(), checkout).human_roots(&ENV);
    Ok(SHARED.get_or_init(|| Shared { host, discovery, upload_roots, upload_notes }))
}

/// The server's host, when this process is the server.
#[must_use]
pub fn get() -> Option<&'static Shared> {
    SHARED.get()
}

/// The host a verb runs on: the server's, or a fresh CLI one over `world`.
pub enum HostRef<'a> {
    Own(Host<'a>),
    Server(&'static Host<'static>),
}

impl<'a> Deref for HostRef<'a> {
    type Target = Host<'a>;

    fn deref(&self) -> &Host<'a> {
        match self {
            HostRef::Own(h) => h,
            HostRef::Server(h) => h,
        }
    }
}

/// [`HostRef`] for a verb: inside the MCP server the one shared host (and `world` is not used), else a CLI host built over `world`.
///
/// # Errors
/// No usable state location or temporary directory.
pub fn host(world: World<'_>) -> Result<HostRef<'_>, String> {
    match SHARED.get() {
        Some(shared) => Ok(HostRef::Server(&shared.host)),
        None => Host::new(world, HOLDER_CLI).map(HostRef::Own),
    }
}

/// Is this process the MCP server (a verb then keeps a session the CLI would close, and reads the human's upload roots)?
#[must_use]
pub fn is_server() -> bool {
    SHARED.get().is_some()
}

// ---------------------------------------------------------------------------------------------------------------------
// what the server keeps of each session between calls (P8-40, stage 4)
// ---------------------------------------------------------------------------------------------------------------------

/// What the frozen server's `Session` holds besides its browser: the ref table (`sess.refs`), the credentials typed into it and the held input (the browser's own
/// `_iris_typed_secrets` and `held_input`, here an [`ActState`]), the pointer and the last observation's nodes (`sess.last_nodes`).
///
/// Made at the first use of a LIVE id and dropped when a close or `require_live` says the session is gone ([`prune`]); never written to a record or a log.
pub struct SessionState {
    pub refs: iris_ritual::observe::RefTable,
    pub act: iris_ritual::act::real::ActState,
    pub pointer: iris_ritual::act::pointer::Pointer,
    pub last_nodes: Value,
}

impl Default for SessionState {
    fn default() -> SessionState {
        SessionState { refs: iris_ritual::observe::RefTable::default(), act: iris_ritual::act::real::ActState::default(), pointer: iris_ritual::act::pointer::Pointer::new(), last_nodes: Value::Null }
    }
}

type States = BTreeMap<String, Arc<Mutex<SessionState>>>;

static STATES: Mutex<States> = Mutex::new(BTreeMap::new());

fn states() -> MutexGuard<'static, States> {
    STATES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The state of session `sid`, made empty at the first use. The calls on one session are serialised by the server's gate, so its lock is held for a whole call and never contended.
#[must_use]
pub fn state_of(sid: &str) -> Arc<Mutex<SessionState>> {
    Arc::clone(states().entry(sid.to_string()).or_default())
}

/// The credential values typed into session `sid` (an `iris_act` type into a credential field, the sign-in at open), for the one door of the library that quotes the page's
/// dialog message ([`Host::require_live`]). Reads the state a session already has and never makes one: a session nothing was typed into answers empty.
#[must_use]
pub fn typed_secrets_of(sid: &str) -> Vec<String> {
    let held = states().get(sid).map(Arc::clone);
    held.map(|state| state.lock().unwrap_or_else(PoisonError::into_inner).act.secrets.clone()).unwrap_or_default()
}

/// What a live take's camera asks of the session's state ([`iris_ritual::live_film::TypedRead`]): the typed credentials, `Absent` when the server holds no state for the session, and `Busy` when
/// a call holds it. NEVER WAITS ON THE STATE'S LOCK: the camera asks from inside the registry's lock, and a call that holds the state asks the registry for the pointer's watchers, so a read
/// that waited could meet that call and hang the server (P8-46 security audit L-1). A poisoned lock is read through, as everywhere else.
#[must_use]
pub fn typed_secrets_read(sid: &str) -> TypedRead {
    let Some(held) = states().get(sid).map(Arc::clone) else { return TypedRead::Absent };
    #[allow(clippy::let_and_return)] // the guard must drop before `held` does
    let read = match held.try_lock() {
        Ok(state) => TypedRead::Held(state.act.secrets.clone()),
        Err(TryLockError::Poisoned(state)) => TypedRead::Held(state.into_inner().act.secrets.clone()),
        Err(TryLockError::WouldBlock) => TypedRead::Busy,
    };
    read
}

/// Forget one session's state (its typed credentials are wiped as the state drops).
pub fn forget(sid: &str) {
    let gone = states().remove(sid);
    drop(gone);
}

/// Keep the state of the sessions this process still holds and drop every other.
pub fn prune(live: &[String]) {
    let gone: Vec<Arc<Mutex<SessionState>>> = {
        let mut table = states();
        let stale: Vec<String> = table.keys().filter(|k| !live.contains(k)).cloned().collect();
        stale.iter().filter_map(|k| table.remove(k)).collect()
    };
    drop(gone);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_typed_values_of_a_session_are_read_and_a_read_makes_no_state() {
        let sid = "s-typed-secrets-reader-test";
        assert!(typed_secrets_of(sid).is_empty(), "a session nothing was typed into answers empty");
        assert!(!states().contains_key(sid), "a read never makes a state (it would outlive the session it was made for)");
        state_of(sid).lock().unwrap_or_else(PoisonError::into_inner).act.secrets = vec!["canary-one".to_string(), "canary-two".to_string()];
        assert_eq!(typed_secrets_of(sid), vec!["canary-one".to_string(), "canary-two".to_string()]);
        forget(sid);
        assert!(typed_secrets_of(sid).is_empty(), "a forgotten session's values are gone with its state");
    }

    #[test]
    fn a_camera_read_says_held_absent_or_busy_and_never_waits_on_a_call_that_holds_the_state() {
        let sid = "s-typed-secrets-camera-read-test";
        assert_eq!(typed_secrets_read(sid), TypedRead::Absent, "a session nothing was typed into has no state, and a read makes none");
        assert!(!states().contains_key(sid));
        let state = state_of(sid);
        state.lock().unwrap_or_else(PoisonError::into_inner).act.secrets = vec!["canary-one".to_string()];
        assert_eq!(typed_secrets_read(sid), TypedRead::Held(vec!["canary-one".to_string()]));
        // a call holds the state (an act in flight): the read answers at once and says so, instead of joining the wait
        let held = state.lock().unwrap_or_else(PoisonError::into_inner);
        let (tx, rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || tx.send(typed_secrets_read("s-typed-secrets-camera-read-test")).unwrap());
        let answered = rx.recv_timeout(std::time::Duration::from_secs(5));
        drop(held);
        reader.join().unwrap();
        assert_eq!(answered, Ok(TypedRead::Busy), "the read waited on the state's lock");
        // the reaper's prune drops it (`forget` is its one-session form: a whole-table prune would take the other tests' states): Absent, which a camera that read it before knows is a state that went
        forget(sid);
        assert_eq!(typed_secrets_read(sid), TypedRead::Absent);
    }
}
