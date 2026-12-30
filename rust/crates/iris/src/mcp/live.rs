//! `iris_record_start` and `iris_record_stop` (P8-46, `mcp_server._record_start` and `_record_stop`), the tools of the live take.
//!
//! Stage 1 of the P8-46 plan: everything a call decides BEFORE a camera exists, in the frozen order. The human's switch is judged first (a server with recording off looks at
//! nothing: not the arguments, not the session, no lease), then the closed argument check, the session lookup, `require_live` (a dialog is allowed), the out path, and last the
//! take. The take is not native yet: a start that passes every refusal answers `refused:not-native` at exactly that point, never a half take (the answer is a tool error, as every
//! not-yet-ported tool answers), and a stop finds no take to end because none can exist, so it is the frozen answer for "no live take" in every case that can reach it.

use iris_mcp::Done;
use std::time::Instant;

use iris_ritual::live_film::{self, CameraSpec};
use iris_ritual::live_registry::{self as registry, StartSpec};
use iris_ritual::live_take as lt;
use iris_ritual::sessions;
use iris_state::dirs::ProcessEnv;
use iris_state::outpath::Door;
use iris_verdict::{text, Value};

use super::{held, shared, FrontBackend};

/// `_live_take_args`: a key the tool does not take is refused by name (bounded, escaped), and `session` is a string. The flag is judged BEFORE this.
fn closed_args(tool: &str, args: &Value, allowed: &[&str]) -> Result<(), String> {
    let Value::Dict(items) = args else { return Ok(()) };
    let mut unknown: Vec<&str> = items.iter().map(|(k, _)| k.as_str()).filter(|k| !allowed.contains(k)).collect();
    unknown.sort_unstable();
    if !unknown.is_empty() {
        let named: Vec<String> = unknown.iter().map(|k| text::printable(k, Some(40)).into_string()).collect();
        return Err(format!("{tool} takes no argument {}", named.join(", ")));
    }
    match args.get("session") {
        Some(Value::Str(_)) => Ok(()),
        _ => Err(format!("{tool} `session` must be a string")),
    }
}

/// An optional argument that is either absent (or null) or a bool: a client's text "false" is truthy, and these are the opt-ins that film typing and lift the root.
fn optional_bool(args: &Value, key: &str) -> Option<Result<bool, ()>> {
    match args.get(key) {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(Ok(*b)),
        Some(_) => Some(Err(())),
    }
}

/// `_live_take_session`: the session this server can drive, else the refusal in the take's shape. `Ok(sid)` is a handle this process holds.
fn session_of(host: &sessions::Host<'_>, args: &Value) -> Result<String, Value> {
    let sid = args.get("session").and_then(Value::as_str).unwrap_or_default();
    if let Some(bad) = sessions::validate_sid(sid) {
        return Err(lt::result("refused:session-id", None, Some(&bad)));
    }
    if host.live_ids().iter().any(|l| l == sid) {
        return Ok(sid.to_string());
    }
    Err(if host.is_recorded(sid) {
        lt::result("refused:not-live-here", Some(sid), Some(&format!("session {sid} is recorded but was opened by another process, which is the only one that can record it")))
    } else {
        lt::result("no-such-session", Some(sid), Some(&format!("iris has no record of a session {sid}")))
    })
}

/// Is this one of the two live-take tools?
pub(super) fn handles(name: &str) -> bool {
    lt::OWN_TOOLS.contains(&name)
}

/// The answer of a live-take tool. The lease is decided by the caller from [`inert`].
pub(super) fn call(backend: &FrontBackend, name: &str, args: &Value) -> Done {
    if name == "iris_record_start" {
        start(backend, args)
    } else {
        stop(backend, args)
    }
}

/// `inert`: the two live-take tools with recording OFF take no lease (the lease is a write, and `end_call` pushes the idle deadline out, so a refused call would still change the
/// session: "off does nothing" is the contract).
pub(super) fn inert(name: &str) -> bool {
    lt::OWN_TOOLS.contains(&name) && !lt::enabled(&ProcessEnv)
}

fn expected(backend: &FrontBackend, detail: &str) -> Done {
    Done { payload: Err(backend.expected("ValueError", detail)), who: iris_mcp::Who::Rust }
}

fn not_native(name: &str, what: &str) -> Done {
    Done::refused(format!("{name} is not served by the Rust MCP server yet: {what} is not available over MCP yet. refused:not-native"))
}

fn start(backend: &FrontBackend, args: &Value) -> Done {
    if !lt::enabled(&ProcessEnv) {
        return Done::rust(lt::off());
    }
    if let Err(detail) = closed_args("iris_record_start", args, &["session", "out", "outside_root", "show_typing"]) {
        return expected(backend, &detail);
    }
    if let Some(Err(())) = optional_bool(args, "show_typing") {
        return expected(backend, "iris_record_start `show_typing` must be true or false");
    }
    let out = match args.get("out") {
        None | Some(Value::Null) => None,
        Some(Value::Str(s)) if !s.is_empty() => Some(s.clone()),
        Some(_) => return expected(backend, "iris_record_start `out` must be a non-empty path string"),
    };
    let outside = match optional_bool(args, "outside_root") {
        Some(Err(())) => return expected(backend, "iris_record_start `outside_root` must be true or false"),
        Some(Ok(b)) => b,
        None => false,
    };
    let Some(shared) = shared::get() else { return not_native("iris_record_start", "a session this server holds") };
    let host = &shared.host;
    let sid = match session_of(host, args) {
        Ok(sid) => sid,
        Err(refusal) => return Done::rust(refusal),
    };
    if let Some((state, reason)) = held::gate(host, &sid, true) {
        return Done::rust(lt::result(&state, Some(&sid), Some(&reason)));
    }
    if host.with_session(&sid, |s| s.app.is_some()) == Some(true) {
        return Done::rust(lt::result("refused:use", Some(&sid), Some("refused:use: a recording is not available on a session over an app profile, so nothing was started")));
    }
    // `refusal_for_start`: one take per session and one per server, judged BEFORE the out path (the frozen order), and a take whose session is gone is forgotten here
    let token = host.token_of(&sid).unwrap_or(0);
    if let Some((state, reason)) = host.takes().refusal_for_start(&sid, token, &|s| host.token_of(s)) {
        return Done::rust(lt::result(&state, Some(&sid), Some(&reason)));
    }
    let door = Door::new(&ProcessEnv);
    let defaulted = out.is_none();
    let resolved = match out {
        Some(path) => {
            let (why, resolved) = lt::check_out(&door, &path, outside);
            if let Some(why) = why {
                return Done::rust(lt::result("refused:out", Some(&sid), Some(&why)));
            }
            resolved
        }
        None => {
            // NO `out`: the film goes in the session's own artifact directory as `take-<k>.mp4`, judged by the SAME door as a caller's path
            let artifact_dir = host.with_session(&sid, |s| s.artifact_dir.clone()).unwrap_or_default();
            let guess = match lt::default_out(&door, &sid, &artifact_dir) {
                Ok(guess) => guess,
                Err(why) => return Done::rust(lt::result("refused:out", Some(&sid), Some(&why))),
            };
            let (why, resolved) = lt::check_out(&door, &guess, false);
            if let Some(why) = why {
                return Done::rust(lt::result("refused:out", Some(&sid), Some(&format!("the default place for the film (the session's artifact directory) was refused: {why}. Pass `out`"))));
            }
            resolved
        }
    };
    let show_typing = matches!(optional_bool(args, "show_typing"), Some(Ok(true)));
    begin(host, &sid, token, resolved, defaulted, outside, show_typing)
}

/// The take itself: the pump and the camera over the session's browser and page, handed to the registry. A camera that cannot start leaves a take that LOGS (and says why); a start that
/// loses the race for the server drops what it built (the camera closes its own target) and answers the frozen refusal.
fn begin(host: &sessions::Host<'_>, sid: &str, token: u64, resolved: Option<String>, defaulted: bool, outside: bool, show_typing: bool) -> Done {
    let door = Door::new(&ProcessEnv);
    let began = Instant::now();
    // how the camera asks for the credential values typed into this session: as each call ends and once at the finish, never waiting on the state's lock (the camera keeps what it read, because
    // the server prunes a session's state once its handle is gone, which a close does before it finishes the take)
    let secrets: iris_ritual::live_film::SecretsReader = {
        let sid = sid.to_string();
        std::sync::Arc::new(move || shared::typed_secrets_read(&sid))
    };
    let built = host.with_session(sid, |s| {
        let browser = s.browser_weak().upgrade()?;
        let window = s.browser().emulated().window;
        let page = s.page().session.clone();
        let target_id = s.page().target_id.clone();
        let started_at_step = s.steps.len();
        let steps = s.steps.clone();
        let built = match resolved.clone() {
            Some(out) => live_film::build(&browser, &page, CameraSpec { out, outside_root: outside, defaulted, show_typing, began, window, target_id, secrets: Some(secrets) }),
            // no resolved path means no film can be written: a pump that logs, and a camera that never started
            None => live_film::Built::logging(&browser, &page),
        };
        Some((built, started_at_step, steps))
    });
    let Some(Some((built, started_at_step, steps))) = built else {
        return Done::rust(lt::result("no-such-session", Some(sid), Some(&format!("iris has no record of a session {sid}"))));
    };
    let live_film::Built { pump, camera, camera_failed } = built;
    let spec = StartSpec {
        sid: sid.to_string(),
        token,
        out: resolved,
        outside_root: outside,
        started_at_step,
        pump: Some(pump),
        camera: camera.map(|c| Box::new(c) as Box<dyn registry::Camera>),
        camera_failed,
    };
    match host.takes().start_if_free(spec, &door, &steps) {
        Ok(block) => Done::rust(block),
        Err(_dropped) => Done::rust(lt::result(lt::ELSEWHERE, Some(sid), Some("this server already records another session; there is one live take per server, so stop that one (iris_record_stop) first"))),
    }
}

fn stop(backend: &FrontBackend, args: &Value) -> Done {
    if !lt::enabled(&ProcessEnv) {
        return Done::rust(lt::off());
    }
    if let Err(detail) = closed_args("iris_record_stop", args, &["session"]) {
        return expected(backend, &detail);
    }
    let Some(shared) = shared::get() else { return not_native("iris_record_stop", "a session this server holds") };
    let host = &shared.host;
    let sid = match session_of(host, args) {
        Ok(sid) => sid,
        Err(refusal) => return Done::rust(refusal),
    };
    // `live_take.stop`: the take on this session handle, or the finished log it left. No camera exists yet, so no take can have been started here and this is the frozen answer for
    // "nothing to stop"; the registry is what a started take will answer through.
    let token = host.token_of(&sid).unwrap_or(0);
    let steps = host.with_session(&sid, |s| s.steps.clone()).unwrap_or_default();
    match host.takes().stop(&sid, token, &|s| host.token_of(s), &Door::new(&ProcessEnv), &steps) {
        Some(block) => Done::rust(block),
        None => Done::rust(lt::result(lt::NO_TAKE, Some(&sid), Some(&format!("session {sid} has no live take to stop (none was started, or it already ended)")))),
    }
}
