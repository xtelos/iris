//! Isolated worlds (SPEC I-7, T-12, T-13): every measuring probe runs in iris's own JavaScript world, never the page's.
//!
//! A page can redefine `innerWidth`, `devicePixelRatio`, `JSON.stringify`, `Array.prototype.*`, `getBoundingClientRect`,
//! `getComputedStyle`... and move every probe that runs where it can (measured, P6-13: 21 of 22 probe families moved, and a lie
//! aimed at each check turned `fail:overflow`, `fail:occluded` and `fail:images` into `pass`). `Page.createIsolatedWorld` gives a
//! second world on the SAME document: layout, computed style, canvas pixels and the DOM are shared (a probe still reads the real
//! boxes) while the globals, the intrinsics and the wrappers of the DOM interfaces are the world's own.
//!
//! **By construction, not by discipline.**
//! * The probe API takes a [`World`] handle: [`Browser::probe`] has no overload that takes a session and an expression, so a
//!   caller cannot evaluate in the page's world by omission.
//! * The raw door [`Browser::call`] REFUSES a method that would run in the page's world without naming a world
//!   ([`check_world_rule`]).
//! * The one way in is [`Browser::page_world`] (and its `page_world_evaluate` wrapper), and its call sites are the closed list
//!   [`MAIN_WORLD_SITES`], pinned by `tests/worlds_sites.rs`: a call in a function not listed fails the suite, and so does a
//!   listing that is no longer a site (`worlds.MAIN_WORLD_SITES` in the frozen Python).
//! * A world that cannot be created is [`CdpError::WorldUnavailable`] and NOTHING is sent into the page: not an evaluate in the
//!   page's world, never a pass.
//!
//! **Facts measured and carried (browser-cdp#25, `iris/worlds.py`):** `createIsolatedWorld` with a name the frame already has
//! answers the same context id; a navigation clears the contexts and Chrome re-creates the world by name for the new document
//! (the reader tracks `executionContextCreated` with `name: iris`), so a remembered id that Chrome no longer knows is met by
//! "Cannot find context" and replaced ONCE; a world is per frame; a named element is `window.<name>` in every world, so a probe
//! reads no bare global it did not assign (T-13: a `<form>`'s controls shadow its methods in every world, so a probe calls the
//! PROTOTYPE's method).

use std::sync::atomic::{AtomicI64, Ordering};

use crate::browser::Browser;
use crate::codec::{self, Value};
use crate::deadline::Deadline;
use crate::error::CdpError;
use crate::generated::page;

/// The name every iris world carries.
pub const WORLD_NAME: &str = "iris";

/// Every function that evaluates in the PAGE's world, with the reason. A call of `page_world` or `page_world_evaluate` in a
/// function not named here fails `tests/worlds_sites.rs`. The reasons are what the Python's `MAIN_WORLD_SITES` gives: the page's
/// own state (a handler property, a value an expando keeps), a fault `prove` injects on purpose, and the tests' door.
pub const MAIN_WORLD_SITES: &[(&str, &str)] = &[
    ("page_world_evaluate", "the page's own world on purpose: the tests' door for reading fixtures, and the readers of the page's own state (a handler property, an expando's value) that the isolated world cannot see"),
    ("send_handlers", "`iris_ritual::reach::send_handlers`: WHICH ELEMENTS HOLD A CLICK HANDLER PROPERTY (`el.onclick`, `<div onclick>`) is the page's own word: handlers are stored per JavaScript world and the isolated world sees none (`onclick` reads null there). The page's world dispatches a private event at each such element and an isolated-world listener collects them. A hostile page can hide its handlers, and a page that breaks the pass makes the sweep unread or short, never clean; every other reading the sweep takes is the isolated world's"),
    ("main_resolve_node", "`iris_ritual::act::real::main_resolve_node`: `DOM.resolveNode` of an element INTO the page's own world, asked only by the act's readbacks (`read_state`: a `value` or `checked` an element keeps on its own wrapper, a custom element whose class defines the accessor; `gate::page_disabled`: the page's own `disabled`). It is the page's CLAIM about itself, marked `value_from_page` / `checked_from_page` / `disabled_from_page`, which a page can forge: `effect_verdict` never lets one lift a step to `acted`, and a page-claimed `disabled` can only REFUSE a press, never license one"),
    ("apply_fault", "`iris_ritual::prove::apply_fault`: the fault `iris prove` injects on purpose. `Page.addScriptToEvaluateOnNewDocument` runs a deliberate break (a thrown error, an emptied body, a dialog) in EVERY new document of the page's OWN world, because the point is to change what the page does; it measures nothing and no verdict is read through it"),
    ("evaluate", "`visual::Scratch::evaluate`: the scratch `about:blank` target iris created and owns, which holds no page script that could lie and which only iris's own pixel functions run in"),
    ("evaluate_within", "`visual::Scratch::evaluate_within`: the same scratch `about:blank` target as `evaluate` with a bound of its own, which the take's compositor is read and stopped through (the stop, the stamp, cursor and film banks, each chunk of the film pulled out of the browser); the target is iris's own and holds no page script"),
    ("eval", "`iris_media::cut::chrome::ScratchTarget::eval`: the one evaluate of `iris cut`'s scratch target, a `file:` page iris wrote into its own `iris-cut-*` profile directory in a browser it launched for the pass (network-blackholed). It loads the take as a Blob, draws the planned crop and records the canvas; no page under test ever runs there, so there is no page to override a reading. It is a function of its own rather than `Scratch::evaluate` because the cut reads the exception's DESCRIPTION (`unverified:cut-failed`, `the scratch page threw (...)`), which the shared door does not carry. `iris doctor --media` (`iris_media::doctor_media`) reads its WebCodecs probe through the same function, in the same kind of target (a `file:` page iris wrote into its own `iris-media-*` profile directory, network-blackholed), and treats a thrown page as `unchecked`, never as a claim"),
];

/// Every function that mints a [`crate::ScratchSender`] (a `Runtime.evaluate` with no context id, sent to ONE scratch session), `(file under crates/, function, reason)`.
pub const SCRATCH_SENDER_SITES: &[(&str, &str, &str)] = &[(
    "iris-ritual/src/relay.rs",
    "start",
    "`iris_ritual::relay::Relay::start`: the take's relay mints the one sender, for the COMPOSITOR's scratch session (`Scratch::session`, an `about:blank` target iris created and owns, where no page script ever ran). It pushes frames, cursor moves, stamps and captions at that document and asks it to collect garbage; a page's own session is never passed here",
)];

/// A handle to iris's isolated world in one frame.
#[derive(Debug)]
pub struct World {
    pub session: String,
    pub frame_id: String,
    context: AtomicI64,
}

impl World {
    #[must_use]
    pub fn context_id(&self) -> i64 {
        self.context.load(Ordering::SeqCst)
    }
}

/// How the raw door judges a method that can run script.
enum Rule {
    /// Allowed only when one of these parameters names the world (or an object, which carries its own).
    Needs(&'static [&'static str]),
    /// Allowed only without this parameter, which would run script in the page's world.
    Without(&'static str),
    /// Never through the raw door: it runs in the page's world and names no other.
    Never,
}

/// EVERY method of the pinned protocol (`protocol/browser_protocol.json`, `js_protocol.json`) that takes a script source, an
/// expression, a function, a condition or a script id, and what the door asks of it. Compared against the protocol for P8-19's
/// review: the only commands whose parameters hold script text or run a compiled script are the ones below, plus the ones that do
/// not run in a page world at all (`Debugger.getScriptSource`, `searchInContent`, `Page.produceCompilationCache` read or cache,
/// they do not run) and `Runtime.getProperties`, `awaitPromise`, `releaseObject`, which act on an object id that carries its own
/// world. `Runtime.queryObjects` and `Runtime.getExceptionDetails` take an object id too. The test
/// `tests/protocol_pin.rs::every_script_running_method_of_the_protocol_is_judged_by_the_raw_door` re-derives that list from the
/// pinned JSON, so a protocol re-pin that adds one fails there.
const RULES: &[(&str, Rule)] = &[
    ("Runtime.evaluate", Rule::Needs(&["contextId", "uniqueContextId"])),
    ("Runtime.callFunctionOn", Rule::Needs(&["objectId", "executionContextId", "uniqueContextId"])),
    ("Runtime.compileScript", Rule::Needs(&["executionContextId"])),
    ("Runtime.runScript", Rule::Needs(&["executionContextId"])),
    ("Runtime.globalLexicalScopeNames", Rule::Needs(&["executionContextId"])),
    ("Runtime.addBinding", Rule::Needs(&["executionContextName", "executionContextId"])),
    ("DOM.resolveNode", Rule::Needs(&["executionContextId"])),
    ("Page.addScriptToEvaluateOnNewDocument", Rule::Needs(&["worldName"])),
    ("Page.addScriptToEvaluateOnLoad", Rule::Never),
    ("Page.reload", Rule::Without("scriptToEvaluateOnLoad")),
    ("Debugger.evaluateOnCallFrame", Rule::Never),
    ("Debugger.setScriptSource", Rule::Never),
    ("Debugger.setBreakpoint", Rule::Without("condition")),
    ("Debugger.setBreakpointByUrl", Rule::Without("condition")),
    ("Debugger.setBreakpointOnFunctionCall", Rule::Without("condition")),
];

/// Is `url` a `javascript:` URL as a browser reads it: leading C0 controls and spaces stripped, tabs and newlines removed anywhere
/// (the URL Standard's basic URL parser does both before it reads the scheme), the scheme compared without case.
#[must_use]
pub fn is_javascript_url(url: &str) -> bool {
    let cleaned: String = url.trim_start_matches(|c: char| c <= ' ').chars().filter(|c| !matches!(c, '\t' | '\n' | '\r')).take(11).collect();
    cleaned.eq_ignore_ascii_case("javascript:")
}

/// The methods the door judges, for the protocol cross-check.
#[must_use]
pub fn judged_methods() -> Vec<&'static str> {
    RULES.iter().map(|(m, _)| *m).collect()
}

/// Refuse a call that would run in the page's world without naming a world.
pub(crate) fn check_world_rule(method: &str, params: &Value) -> Result<(), CdpError> {
    // review P8-19 round 2, L1: a `javascript:` URL through `Page.navigate` runs in the page's main world (measured), and no parameter
    // NAME gives it away, so the protocol cross-check cannot find it. Refused here. (Markup-borne handlers in `Page.setDocumentContent`
    // run there too: a known gap, recorded in docs/gotchas/browser-cdp.md, since refusing markup is not a parameter rule.)
    if method == "Page.navigate" && params.get("url").and_then(Value::as_str).is_some_and(is_javascript_url) {
        return Err(CdpError::Refused(
            "Page.navigate to a javascript: URL would run script in the page's world: use Browser::probe with a World".to_string(),
        ));
    }
    let Some((_, rule)) = RULES.iter().find(|(m, _)| *m == method) else { return Ok(()) };
    let present = |k: &str| params.get(k).is_some_and(|v| *v != Value::Null);
    let refusal = |why: String| Err(CdpError::Refused(format!("{method} {why}: use Browser::probe with a World, or the listed page_world door")));
    match rule {
        Rule::Needs(needs) if needs.iter().any(|k| present(k)) => Ok(()),
        Rule::Needs(needs) => refusal(format!("without {} would run in the page's world", needs.join(" or "))),
        Rule::Without(k) if !present(k) => Ok(()),
        Rule::Without(k) => refusal(format!("with `{k}` would run script in the page's world")),
        Rule::Never => refusal("runs in the page's world and names no other".to_string()),
    }
}

impl Browser {
    /// iris's isolated world in `frame_id` of `session`: the remembered one, or a new one. A refusal is `WorldUnavailable`; a page
    /// too busy to answer is a TIMEOUT ("the page is slow"), never `WorldUnavailable` ("no world").
    pub fn world(&self, session: &str, frame_id: &str, deadline: Deadline) -> Result<World, CdpError> {
        let key = (session.to_string(), frame_id.to_string());
        if let Some(id) = self.shared.lock().worlds.get(&key).copied() {
            return Ok(World { session: key.0, frame_id: key.1, context: AtomicI64::new(id) });
        }
        let id = self.create_world(session, frame_id, deadline)?;
        Ok(World { session: key.0, frame_id: key.1, context: AtomicI64::new(id) })
    }

    fn create_world(&self, session: &str, frame_id: &str, deadline: Deadline) -> Result<i64, CdpError> {
        let cmd = page::CreateIsolatedWorld { frame_id: frame_id.to_string(), world_name: Some(WORLD_NAME.to_string()), grant_univeral_access: None, content_security_policy: None };
        match self.command(Some(session), &cmd, deadline) {
            Ok(r) => {
                self.shared.lock().worlds.insert((session.to_string(), frame_id.to_string()), r.execution_context_id);
                Ok(r.execution_context_id)
            }
            Err(CdpError::Remote { message, .. }) => Err(CdpError::WorldUnavailable(message)),
            Err(other) => Err(other),
        }
    }

    /// Evaluate `expression` in `world`, by value, awaiting a promise. `undefined` reads as `Null`. A thrown exception is
    /// [`CdpError::Threw`]. A context Chrome no longer knows ("Cannot find context", a navigation replaced the document) is
    /// replaced ONCE and the evaluate retried.
    pub fn probe(&self, world: &World, expression: &str, deadline: Deadline) -> Result<Value, CdpError> {
        self.probe_with(world, expression, true, deadline)
    }

    /// [`Browser::probe`] with `awaitPromise` chosen: the frozen Python sends it only when a caller asks (`browser.py` `probe`), and the
    /// `document.readyState` poll does not, so a stand-in replaying the Python's recorded questions sees the same one.
    pub fn probe_with(&self, world: &World, expression: &str, await_promise: bool, deadline: Deadline) -> Result<Value, CdpError> {
        self.probe_inner(world, expression, await_promise, true, deadline)
    }

    /// [`Browser::probe_with`] that NEVER replaces a context Chrome no longer knows: `Cannot find context` is the error, as the frozen Python's
    /// `worlds.evaluate_raw` (`Runtime.evaluate` with the remembered context id and no retry) raises it. A caller whose question is about THIS document
    /// (the hover watch: the registry it reads lives in the world of the document the mouse landed on) must not be answered by the next document's world.
    pub fn probe_once(&self, world: &World, expression: &str, await_promise: bool, deadline: Deadline) -> Result<Value, CdpError> {
        self.probe_inner(world, expression, await_promise, false, deadline)
    }

    fn probe_inner(&self, world: &World, expression: &str, await_promise: bool, retry: bool, deadline: Deadline) -> Result<Value, CdpError> {
        let mut replaced = !retry;
        loop {
            let mut pairs = vec![
                ("expression", Value::Str(expression.to_string())),
                ("contextId", Value::Int(world.context_id())),
                ("returnByValue", Value::Bool(true)),
            ];
            if await_promise {
                pairs.push(("awaitPromise", Value::Bool(true)));
            }
            let params = codec::dict(pairs);
            match self.call_unchecked(Some(&world.session), "Runtime.evaluate", params, deadline) {
                Ok(mut v) => {
                    if let Some(details) = v.get("exceptionDetails") {
                        let text = details.get("exception").and_then(|e| e.get("description")).and_then(Value::as_str).or_else(|| details.get("text").and_then(Value::as_str)).unwrap_or("(no text)");
                        return Err(CdpError::Threw(iris_verdict::text::printable(&iris_verdict::userinfo::mask_text(text), Some(300)).into_string()));
                    }
                    // moved out of the reply (a by-value probe can return a very large value)
                    return Ok(v.remove("result").and_then(|mut r| r.remove("value")).unwrap_or(Value::Null));
                }
                Err(CdpError::Remote { message, .. }) if !replaced && message.contains("Cannot find context") => {
                    replaced = true;
                    self.shared.lock().worlds.remove(&(world.session.clone(), world.frame_id.clone()));
                    let id = self.create_world(&world.session, &world.frame_id, deadline)?;
                    world.context.store(id, Ordering::SeqCst);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// THE PAGE-WORLD DOOR: any method, with no world named. Separate from [`Browser::probe`] on purpose, and every function that
    /// calls it is listed in [`MAIN_WORLD_SITES`] with its reason (pinned by `tests/worlds_sites.rs`). Reads here are the PAGE's
    /// word, which a page can rewrite: never the basis of a verdict by themselves.
    pub fn page_world(&self, session: Option<&str>, method: &str, params: Value, deadline: Deadline) -> Result<Value, CdpError> {
        self.call_unchecked(session, method, params, deadline)
    }

    /// `Runtime.evaluate` in the page's own world (the default context), by value. The page's word, not a measurement.
    pub fn page_world_evaluate(&self, session: &str, expression: &str, deadline: Deadline) -> Result<Value, CdpError> {
        let params = codec::dict(vec![("expression", Value::Str(expression.to_string())), ("returnByValue", Value::Bool(true)), ("awaitPromise", Value::Bool(true))]);
        let mut v = self.page_world(Some(session), "Runtime.evaluate", params, deadline)?;
        if let Some(details) = v.get("exceptionDetails") {
            let text = details.get("text").and_then(Value::as_str).unwrap_or("(no text)");
            return Err(CdpError::Threw(iris_verdict::text::printable(&iris_verdict::userinfo::mask_text(text), Some(300)).into_string()));
        }
        Ok(v.remove("result").and_then(|mut r| r.remove("value")).unwrap_or(Value::Null))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_raw_door_refuses_what_would_run_in_the_pages_world() {
        let ok = |m: &str, k: &str| check_world_rule(m, &codec::dict(vec![(k, Value::Int(1))])).is_ok();
        let bare = |m: &str| check_world_rule(m, &codec::dict(vec![("expression", Value::Str("1".into()))]));
        for m in ["Runtime.evaluate", "Runtime.callFunctionOn", "DOM.resolveNode", "Page.addScriptToEvaluateOnNewDocument", "Runtime.addBinding", "Runtime.compileScript", "Runtime.runScript", "Runtime.globalLexicalScopeNames", "Page.addScriptToEvaluateOnLoad", "Debugger.evaluateOnCallFrame", "Debugger.setScriptSource"] {
            assert!(matches!(bare(m), Err(CdpError::Refused(_))), "{m}");
        }
        // the ones that are fine without a parameter and refused with the one that runs script
        for (m, k) in [("Page.reload", "scriptToEvaluateOnLoad"), ("Debugger.setBreakpoint", "condition"), ("Debugger.setBreakpointByUrl", "condition"), ("Debugger.setBreakpointOnFunctionCall", "condition")] {
            assert!(check_world_rule(m, &codec::dict(vec![])).is_ok(), "{m} without {k}");
            assert!(matches!(check_world_rule(m, &codec::dict(vec![(k, Value::Str("1".into()))])), Err(CdpError::Refused(_))), "{m} with {k}");
        }
        assert!(ok("Runtime.runScript", "executionContextId") && ok("Runtime.compileScript", "executionContextId") && ok("Runtime.globalLexicalScopeNames", "executionContextId"));
        // `Never` stays refused whatever it is given
        assert!(check_world_rule("Page.addScriptToEvaluateOnLoad", &codec::dict(vec![("worldName", Value::Str("iris".into()))])).is_err());
        assert!(ok("Runtime.evaluate", "contextId") && ok("DOM.resolveNode", "executionContextId") && ok("Page.addScriptToEvaluateOnNewDocument", "worldName"));
        assert!(check_world_rule("Page.navigate", &codec::dict(vec![])).is_ok());
        // a null context is no context
        assert!(check_world_rule("Runtime.evaluate", &codec::dict(vec![("contextId", Value::Null)])).is_err());
    }

    #[test]
    fn a_javascript_url_through_navigate_is_refused_however_it_is_spelled() {
        // review P8-19 round 2, L1: measured running in the page's main world through the raw door
        let nav = |u: &str| check_world_rule("Page.navigate", &codec::dict(vec![("url", Value::Str(u.into()))]));
        for u in ["javascript:alert(1)", "JavaScript:1", " \u{1}javascript:1", "java\tscript:1", "jav\nascript:1", "\u{0}JAVASCRIPT:void 0"] {
            assert!(matches!(nav(u), Err(CdpError::Refused(_))), "{u:?}");
        }
        for u in ["http://localhost:1/", "about:blank", "data:text/html,<p>x</p>", "https://example.org/javascript:1", "javascripts:1", "javascript"] {
            assert!(nav(u).is_ok(), "{u:?}");
        }
    }
}
