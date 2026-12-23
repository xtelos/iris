//! P8-36, against the real browser: the act verbs on pages built to move a reading.
//!
//! * **T-14, `Input.insertText` fires no keydown.** A page whose UI reacts only to `keydown` sees every key of a plain `type` and none of a `fast` one; the fast step still reads the
//!   value as landed, so the step's own detail must SAY it fired no key events (`fires_key_events: false`, `typed_with: insertText`): a value check that passes while the UI never
//!   reacted is disclosed, not rounded up. A character with no key descriptor is inserted the same way and counted.
//! * **`--hold`.** A held key repeats at the OS rate and is released ONCE (`keyup`), a held click is one `pointerdown` and one `pointerup` the hold apart, and the record of what is down
//!   is clear afterwards.
//! * **The gate and its readbacks.** A covered control is `fail:actionability` naming the cover and dispatches nothing; a disabled one is refused; a cover that appears on hover is found
//!   BEFORE the press (`unverified:moved-under-cursor`); a cover a page-level capture handler raises at the press itself is `unverified:intercepted`; `check` clicks only when the box
//!   is not already in the state asked for; a `select` that matches nothing names the options and sends nothing; a `wheel` reads the scroll back.
//! * **I-5, a credential never reaches a reason, a step detail or a transcript.** A value typed into a password field is withheld from the detail and the reason, and a page that
//!   echoes it into its title and its console on the NEXT step does not carry it into that step's result either, in any of the forms the scrub knows.
//! * **A drag with a pointer model glides** (the Python's `_perform_drag` asks for a path whenever it holds a pointer; `humanize` only paces it, P8-44).
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::time::Duration;

use common::*;
use iris_cdp::{Browser, Deadline, DialogPolicy, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_ritual::act::acts::{act, ActArgs, NoHooks};
use iris_ritual::act::at::act_at;
use iris_ritual::act::doors::act_locator;
use iris_ritual::act::hold::tap_key;
use iris_ritual::act::input::parse_key;
use iris_ritual::act::{Drive, Raise};
use iris_ritual::act::steps::ledger_verdict;
use iris_ritual::act::offtree::act_offtree;
use iris_ritual::act::pointer::Pointer;
use iris_ritual::act::real::{ActState, RealDrive};
use iris_ritual::observe::{self, RefTable};
use iris_ritual::settle::RealClock;
use iris_state::json;
use iris_verdict::Value;

fn within(secs: u64) -> Deadline {
    Deadline::after(Duration::from_secs(secs))
}

struct Rig {
    browser: Browser,
    page: Page,
    state: ActState,
    refs: RefTable,
    _profile: ProfileDir,
}

impl Rig {
    fn new() -> Rig {
        Rig::with(1, DialogPolicy::Dismiss)
    }

    /// A rig at a device pixel ratio, and a dialog policy (`Hold` is a held session's: a `confirm` is never answered).
    fn with(dpr: i64, dialogs: DialogPolicy) -> Rig {
        let profile = ProfileDir::create(&std::env::temp_dir()).expect("profile dir");
        let mut opts = LaunchOptions::new(chrome(), profile.path());
        opts.dpr = dpr;
        opts.dialogs = dialogs;
        let browser = Browser::launch(&opts).unwrap_or_else(|e| panic!("launch: {e}"));
        // "the caller sets them once the browser is up" (`Emulated`): the launch window and ratio, which `emulation::scale_of` reads for a pixel act's picture
        {
            let mut st = browser.emulated();
            st.window = Some((i64::from(opts.window.0), i64::from(opts.window.1)));
            st.dpr = Some(dpr as f64);
        }
        let page = browser.attach_page(within(15)).unwrap_or_else(|e| panic!("attach: {e}"));
        Rig { browser, page, state: ActState::default(), refs: RefTable::default(), _profile: profile }
    }

    fn open(&mut self, body: &str) -> Fixture {
        let html = format!("<!doctype html><meta charset=utf-8><title>t</title><style>body{{margin:0;font:16px sans-serif}}</style>{body}");
        let site = Fixture::start(move |_, _| Reply::html(&html));
        self.browser.navigate(&self.page, &site.url("/"), within(20)).expect("navigate");
        self.browser.evidence_arm();
        self.refs = RefTable::default();
        observe::observe(&self.browser, &self.page, &mut self.refs, observe::DEFAULT_BUDGET, observe::TIMEOUT, 0.0, None, &RealClock::new());
        site
    }

    fn token(&self, role: &str, name: &str) -> String {
        self.refs.observed().iter().find(|r| r.role == role && r.name.trim() == name).unwrap_or_else(|| panic!("no {role} {name:?} in the listing: {:?}", self.refs.observed().iter().map(|r| (r.role.clone(), r.name.clone())).collect::<Vec<_>>())).token.clone()
    }

    fn act(&mut self, role: &str, name: &str, args: &ActArgs) -> Value {
        let token = self.token(role, name);
        let mut d = RealDrive::new(&self.browser, &self.page, &mut self.state);
        act(&mut d, &self.refs, &token, args, None, &mut NoHooks).expect("a step")
    }

    fn js(&self, expr: &str) -> Value {
        self.browser.page_world_evaluate(&self.page.session, &format!("JSON.stringify({expr})"), within(10)).map_or(Value::Null, |v| match v {
            Value::Str(s) => json::loads_probe(s.as_bytes()).expect("json"),
            other => other,
        })
    }
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_else(|| panic!("{key} is not text in {v:?}"))
}

fn with(verb: &str, f: impl FnOnce(&mut ActArgs)) -> ActArgs {
    let mut a = ActArgs::new(verb);
    f(&mut a);
    a
}

fn arr(items: &[&str]) -> Value {
    Value::List(items.iter().map(|i| Value::Str((*i).to_string())).collect())
}

impl Rig {
    fn locate(&mut self, role: Value, name: &str, nth: Option<i64>, mode: Option<&str>, args: &ActArgs) -> Value {
        let mode = mode.map(|m| Value::Str(m.to_string()));
        let nth = nth.map(Value::Int);
        let mut d = RealDrive::new(&self.browser, &self.page, &mut self.state);
        act_locator(&mut d, &mut self.refs, &role, &Value::Str(name.to_string()), nth.as_ref(), mode.as_ref(), args, None, &mut NoHooks).expect("a step")
    }
}

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

const KEYS_PAGE: &str = "<input id=q aria-label='Search'><script>window.kd=0;window.log=[];var q=document.getElementById('q');\
q.addEventListener('keydown',function(e){window.kd++;window.log.push('d:'+e.key+':'+(e.repeat?'r':'n'))});\
q.addEventListener('keyup',function(e){window.log.push('u:'+e.key)});</script>";

#[test]
fn t14_input_inserttext_fires_no_keydown_and_the_step_says_so() {
    let _g = serial();
    let mut rig = Rig::new();
    let _site = rig.open(KEYS_PAGE);
    let plain = rig.act("textbox", "Search", &with("type", |a| a.value = s("ab")));
    assert_eq!(text(&plain, "state"), "acted", "{plain:?}");
    let detail = plain.get("detail").expect("detail");
    assert_eq!(detail.get("typed_with"), Some(&s("dispatchKeyEvent")));
    assert_eq!(detail.get("fires_key_events"), Some(&Value::Bool(true)));
    assert_eq!(rig.js("window.kd"), Value::Int(2), "a plain type is one keydown per character");
    // the fast path: the value lands, the page's keydown never runs, and the step does not hide it
    rig.js("(window.kd=0,document.getElementById('q').value='',window.log=[],0)");
    let fast = rig.act("textbox", "Search", &with("type", |a| {
        a.value = s("xy");
        a.fast = true;
    }));
    let detail = fast.get("detail").expect("detail");
    assert_eq!(detail.get("typed_with"), Some(&s("insertText")));
    assert_eq!(detail.get("fires_key_events"), Some(&Value::Bool(false)), "the step must say the UI was never keyed: {fast:?}");
    assert_eq!(detail.get("landed"), Some(&Value::Bool(true)), "the value did land, which is exactly why a bare value check would pass");
    assert_eq!(rig.js("window.kd"), Value::Int(0), "insertText fired no keydown");
    assert_eq!(rig.js("document.getElementById('q').value"), s("xy"));
    // a character with no key descriptor is inserted, and counted
    rig.js("(document.getElementById('q').value='',window.kd=0,0)");
    let plus = rig.act("textbox", "Search", &with("type", |a| a.value = s("a+")));
    let detail = plus.get("detail").expect("detail");
    assert_eq!(detail.get("fires_key_events"), Some(&Value::Bool(false)));
    assert_eq!(detail.get("chars_inserted_without_key_events"), Some(&Value::Int(1)));
    assert_eq!(rig.js("window.kd"), Value::Int(1), "only the `a` was a key");
}

#[test]
fn a_held_key_repeats_and_is_released_once_and_a_held_click_is_one_press() {
    let _g = serial();
    let mut rig = Rig::new();
    let _site = rig.open(&format!(
        "{KEYS_PAGE}<button id=b>Hold me</button><script>var b=document.getElementById('b');b.addEventListener('pointerdown',function(){{window.t0=performance.now()}});\
b.addEventListener('pointerup',function(){{window.t1=performance.now()}});</script>"
    ));
    let held = rig.act("textbox", "Search", &with("press", |a| {
        a.value = s("a");
        a.hold = Some(Value::Float(0.9));
    }));
    assert_eq!(text(&held, "state"), "acted", "{held:?}");
    let detail = held.get("detail").expect("detail");
    assert_eq!(detail.get("released"), Some(&Value::Bool(true)));
    let Some(Value::Int(repeats)) = detail.get("repeats") else { panic!("repeats: {detail:?}") };
    assert!(*repeats >= 5, "0.4 s past the repeat delay at 30 a second is a dozen, got {repeats}");
    let log = rig.js("window.log");
    let Value::List(log) = log else { panic!("the log") };
    let ups = log.iter().filter(|e| e.as_str().is_some_and(|x| x.starts_with("u:"))).count();
    assert_eq!(ups, 1, "released ONCE: {log:?}");
    assert_eq!(log.first(), Some(&s("d:a:n")), "the first keydown is not a repeat");
    assert!(log.iter().any(|e| e == &s("d:a:r")), "a held key repeats and the page can tell: {log:?}");
    assert!(rig.state.held.is_none(), "nothing is left down");
    // a long press: one pointerdown, one pointerup, the hold apart
    let click = rig.act("button", "Hold me", &with("click", |a| a.hold = Some(Value::Float(0.5))));
    assert_eq!(text(&click, "state"), "acted", "{click:?}");
    let gap = match rig.js("window.t1-window.t0") {
        Value::Float(f) => f,
        Value::Int(n) => n as f64,
        other => panic!("the gap: {other:?}"),
    };
    assert!((0.45 * 1000.0..1500.0).contains(&gap), "pointerdown and pointerup are the hold apart, got {gap} ms");
    assert!(rig.state.held.is_none());
}

#[test]
fn the_gate_refuses_a_covered_control_a_disabled_one_and_dispatches_nothing() {
    let _g = serial();
    let mut rig = Rig::new();
    let _site = rig.open(
        "<button id=b style='position:absolute;left:20px;top:20px;width:120px;height:40px'>Buy</button>\
<div id=cover style='position:absolute;left:0;top:0;width:400px;height:200px;background:#fff'></div>\
<button id=off disabled style='position:absolute;left:20px;top:300px'>Off</button>\
<script>window.n=0;document.getElementById('b').addEventListener('click',function(){window.n++});</script>",
    );
    let covered = rig.act("button", "Buy", &with("click", |a| a.deadline = 0.3));
    assert_eq!(text(&covered, "state"), "fail:actionability", "{covered:?}");
    assert!(text(&covered, "reason").contains("div#cover"), "the cover is named: {}", text(&covered, "reason"));
    assert_eq!(rig.js("window.n"), Value::Int(0), "nothing was dispatched at a covered control");
    let off = rig.act("button", "Off", &with("click", |a| a.deadline = 0.3));
    assert_eq!(text(&off, "state"), "fail:actionability", "{off:?}");
    assert!(text(&off, "reason").contains("disabled"), "{}", text(&off, "reason"));
}

#[test]
fn a_cover_that_appears_on_hover_is_found_before_the_press() {
    let _g = serial();
    let mut rig = Rig::new();
    let _site = rig.open(
        "<button id=b style='position:absolute;left:20px;top:20px;width:120px;height:40px'>Delete</button>\
<div id=cover style='position:absolute;left:0;top:0;width:400px;height:200px;display:none'></div>\
<script>window.n=0;var b=document.getElementById('b');b.addEventListener('click',function(){window.n++});\
b.addEventListener('mouseover',function(){document.getElementById('cover').style.display='block'});</script>",
    );
    let res = rig.act("button", "Delete", &with("click", |_| {}));
    assert_eq!(text(&res, "state"), "unverified:moved-under-cursor", "{res:?}");
    assert_eq!(rig.js("window.n"), Value::Int(0), "the press never went out: what is under a cover may be destructive");
    assert_eq!(res.get("detail").and_then(|d| d.get("pressed")), Some(&Value::Bool(false)));
}

#[test]
fn a_cover_mounted_by_the_press_itself_is_intercepted_not_acted() {
    let _g = serial();
    let mut rig = Rig::new();
    let _site = rig.open(
        "<button id=b style='position:absolute;left:20px;top:20px;width:120px;height:40px'>Pay</button>\
<div id=cover style='position:absolute;left:0;top:0;width:400px;height:200px;display:none'></div>\
<script>window.n=0;document.getElementById('b').addEventListener('click',function(){window.n++});\
window.addEventListener('pointerdown',function(){document.getElementById('cover').style.display='block'},true);</script>",
    );
    let res = rig.act("button", "Pay", &with("click", |_| {}));
    assert_eq!(text(&res, "state"), "unverified:intercepted", "{res:?}");
    assert!(text(&res, "reason").contains("NOT on the target"), "{}", text(&res, "reason"));
}

#[test]
fn check_clicks_only_when_the_box_is_not_already_in_the_state_asked_for() {
    let _g = serial();
    let mut rig = Rig::new();
    let _site = rig.open("<label><input type=checkbox id=c> Agree</label><script>window.clicks=0;document.getElementById('c').addEventListener('click',function(){window.clicks++});</script>");
    let first = rig.act("checkbox", "Agree", &with("check", |_| {}));
    assert_eq!(text(&first, "state"), "acted", "{first:?}");
    assert_eq!(first.get("detail").and_then(|d| d.get("took")), Some(&Value::Bool(true)));
    let again = rig.act("checkbox", "Agree", &with("check", |_| {}));
    assert_eq!(again.get("detail").and_then(|d| d.get("clicked")), Some(&Value::Bool(false)), "a checked box is not clicked again (that would UNCHECK it): {again:?}");
    assert_eq!(rig.js("window.clicks"), Value::Int(1));
    assert_eq!(rig.js("document.getElementById('c').checked"), Value::Bool(true));
    let off = rig.act("checkbox", "Agree", &with("check", |a| a.value = s("false")));
    assert_eq!(off.get("detail").and_then(|d| d.get("checked_after")), Some(&Value::Bool(false)));
}

#[test]
fn select_names_the_options_when_none_matches_and_sends_nothing() {
    let _g = serial();
    let mut rig = Rig::new();
    let _site = rig.open("<label>Size <select id=s><option value=a>Small</option><option value=b>Large</option></select></label><script>window.ch=0;document.getElementById('s').addEventListener('change',function(){window.ch++});</script>");
    let bad = rig.act("combobox", "Size", &with("select", |a| a.value = s("Huge")));
    assert_eq!(text(&bad, "state"), "unverified:no-option", "{bad:?}");
    assert!(text(&bad, "reason").contains("\"Small\"") && text(&bad, "reason").contains("\"Large\""), "{}", text(&bad, "reason"));
    assert_eq!(rig.js("window.ch"), Value::Int(0), "a refusal fires no change event");
    let good = rig.act("combobox", "Size", &with("select", |a| a.value = s("Large")));
    assert_eq!(text(&good, "state"), "acted", "{good:?}");
    assert_eq!(rig.js("document.getElementById('s').value"), s("b"));
}

#[test]
fn a_wheel_reads_the_scroll_back_and_a_clear_reads_the_field() {
    let _g = serial();
    let mut rig = Rig::new();
    let _site = rig.open("<input id=q aria-label='Notes' value='hello'><div id=pane style='height:100px;overflow:auto'><button id=top>Top</button><div style='height:2000px'>tall</div></div>");
    let cleared = rig.act("textbox", "Notes", &with("clear", |_| {}));
    assert_eq!(text(&cleared, "state"), "acted", "{cleared:?}");
    assert_eq!(cleared.get("detail").and_then(|d| d.get("cleared")), Some(&Value::Bool(true)));
    assert_eq!(rig.js("document.getElementById('q').value"), s(""));
    let wheel = rig.act("button", "Top", &with("wheel", |a| a.value = Value::Int(300)));
    assert_eq!(text(&wheel, "state"), "acted", "{wheel:?}");
    let detail = wheel.get("detail").expect("detail");
    assert_eq!(detail.get("moved"), Some(&Value::Bool(true)), "the scroll is read back, not assumed: {detail:?}");
    assert_eq!(detail.get("ticks"), Some(&Value::Int(2)), "round(300 / 120) is 2 in Python (ties to even)");
    let top = match rig.js("document.getElementById('pane').scrollTop") {
        Value::Float(f) => f,
        Value::Int(n) => n as f64,
        other => panic!("scrollTop: {other:?}"),
    };
    assert!(top > 100.0, "the pane scrolled: {top}");
}

#[test]
fn i5_a_credential_typed_into_a_password_field_never_reaches_a_reason_a_detail_or_the_next_step() {
    let _g = serial();
    let mut rig = Rig::new();
    let secret = "hunter2-ZQXJ-secret";
    let _site = rig.open(
        "<label>Password <input id=p type=password></label><button id=go>Go</button>\
<script>document.getElementById('go').addEventListener('click',function(){var v=document.getElementById('p').value;document.title='echo '+v;console.error('bad login '+v)});</script>",
    );
    let typed = rig.act("textbox", "Password", &with("type", |a| a.value = s(secret)));
    let after = rig.act("button", "Go", &with("click", |_| {}));
    for (which, res) in [("the typing", &typed), ("the next step", &after)] {
        let everything = format!("{res:?}");
        assert!(!everything.contains(secret), "{which} carries the credential: {everything}");
        let dumped = iris_ritual::pagejs::dumps(res);
        assert!(!dumped.contains(secret), "{which} carries it in the JSON it prints");
        assert!(!dumped.contains("hunter2"), "{which} carries a piece of it");
    }
    assert_eq!(typed.get("sensitive"), Some(&Value::Bool(true)), "{typed:?}");
    let detail = typed.get("detail").expect("detail");
    for key in ["value_before", "value_after", "text"] {
        assert!(matches!(detail.get(key), None | Some(Value::Null)) || detail.get(key) == Some(&s("[redacted]")) || detail.get(key) == Some(&s("")), "{key} in {detail:?}");
    }
    // the page DID take it (the effect is real), and what the page echoed into its console on the next step is the scrub's to remove
    assert_eq!(rig.js("document.title"), s(&format!("echo {secret}")));
    let errors = after.get("console_errors").cloned().unwrap_or(Value::Null);
    assert!(format!("{errors:?}").contains("bad login"), "the console error is reported, scrubbed: {errors:?}");
}

#[test]
fn a_drag_with_a_pointer_model_glides_as_the_python_does_even_with_humanize_off() {
    let _g = serial();
    let mut rig = Rig::new();
    let _site = rig.open(
        "<div id=src draggable=true role=button aria-label='Card' style='position:absolute;left:20px;top:20px;width:80px;height:40px;background:#ccc'>Card</div>\
<div id=dst role=region aria-label='Drop here' style='position:absolute;left:300px;top:20px;width:120px;height:80px;background:#9c9'>Drop</div>\
<script>window.dropped=0;var dst=document.getElementById('dst');dst.addEventListener('dragover',function(e){e.preventDefault()});dst.addEventListener('drop',function(e){e.preventDefault();window.dropped++});</script>",
    );
    let token = rig.token("button", "Card");
    let dest = "360,60".to_string();
    let mut pointer = Pointer::new();
    let args = with("drag", |a| a.to = Some(s(&dest)));
    let res = {
        let mut d = RealDrive::new(&rig.browser, &rig.page, &mut rig.state);
        act(&mut d, &rig.refs, &token, &args, Some(&mut pointer), &mut NoHooks).expect("a step")
    };
    assert_eq!(text(&res, "state"), "acted", "{res:?}");
    let detail = res.get("detail").expect("detail");
    // `_perform_drag` asks `pointer.path_to` whenever it is handed a pointer that knows where it is (the press `moved_to`s it first); `humanize` only decides whether the moves are SLEPT out
    assert_eq!(detail.get("glided"), Some(&Value::Bool(true)), "a drag with a session's pointer glides, humanize or not (gotcha, pointer-humanize.md)");
    assert!(matches!(detail.get("moves"), Some(Value::Int(n)) if *n > 12), "{detail:?}");
    assert_eq!(res.get("humanize"), Some(&Value::Bool(false)), "and the step still says humanize was off");
    assert_eq!(rig.js("window.dropped"), Value::Int(1), "a complete HTML5 drag and drop");
    assert!(pointer.position.is_some(), "the model follows the cursor on every path");
}

#[test]
fn a_locator_acts_with_no_observe_first_and_never_guesses() {
    let _g = serial();
    let mut rig = Rig::new();
    let _site = rig.open(
        "<button id=a>Save</button> <button id=b>Save</button> <button id=c>Save draft (3)</button> <a href='#x'>Save draft (4)</a> <button id=d>Approve</button>\
<script>window.log=[];['a','b','c','d'].forEach(function(i){document.getElementById(i).addEventListener('click',function(){window.log.push(i)})});</script>",
    );
    // two buttons share a name: no nth is `unverified:ambiguous`, and nothing is dispatched
    let amb = rig.locate(s("button"), "Save", None, None, &with("click", |_| {}));
    assert_eq!(text(&amb, "state"), "unverified:ambiguous", "{amb:?}");
    assert_eq!(rig.js("window.log"), Value::List(vec![]), "an ambiguous locator dispatches nothing");
    // nth picks the second, and the step says which node it resolved
    let second = rig.locate(s("button"), "Save", Some(1), None, &with("click", |_| {}));
    assert_eq!(text(&second, "state"), "acted", "{second:?}");
    assert_eq!(rig.js("window.log"), arr(&["b"]));
    assert_eq!(second.get("resolved").and_then(|r| r.get("nth")), Some(&Value::Int(1)));
    assert_eq!(second.get("ref_generation").and_then(|g| g.get("changed")), Some(&Value::Bool(false)), "an act never starts a generation");
    // nothing matches: fail:locator with the nearest names, a hint and never a retarget
    let miss = rig.locate(s("button"), "Sav", None, None, &with("click", |_| {}));
    assert_eq!(text(&miss, "state"), "fail:locator", "{miss:?}");
    let near = miss.get("near").cloned().unwrap_or(Value::Null);
    assert!(format!("{near:?}").contains("similar-name"), "{near:?}");
    assert_eq!(rig.js("window.log"), arr(&["b"]), "a miss dispatches nothing");
    // the name modes (P7-31)
    let prefix = rig.locate(s("button"), "save d", None, Some("prefix"), &with("click", |_| {}));
    assert_eq!(text(&prefix, "state"), "acted", "{prefix:?}");
    assert_eq!(rig.js("window.log"), arr(&["b", "c"]));
    let pattern = rig.locate(s("button"), "appr*", None, Some("pattern"), &with("click", |_| {}));
    assert_eq!(text(&pattern, "state"), "acted", "{pattern:?}");
    // an any-of role list sees the button AND the link whose names match, so it is ambiguous, and the reason names each by role
    let anyof = rig.locate(arr(&["button", "link"]), "save d", None, Some("prefix"), &with("click", |_| {}));
    assert_eq!(text(&anyof, "state"), "unverified:ambiguous", "{anyof:?}");
    assert!(text(&anyof, "reason").contains("link \"Save draft (4)\"") && text(&anyof, "reason").contains("button \"Save draft (3)\""), "{}", text(&anyof, "reason"));
    // a bad mode and a bad pattern are refused before any browser is read
    let bad = rig.locate(s("button"), "Save", None, Some("fuzzy"), &with("click", |_| {}));
    assert_eq!(text(&bad, "state"), "unverified:no-target", "{bad:?}");
    let wild = rig.locate(s("button"), "*", None, Some("pattern"), &with("click", |_| {}));
    assert_eq!(text(&wild, "state"), "unverified:no-target", "{wild:?}");
}

#[test]
fn a_want_passed_to_observe_is_held_on_its_first_call_past_the_budget() {
    let _g = serial();
    let mut rig = Rig::new();
    let rows: String = (1..=60).map(|i| format!("<button>Item number {i}</button>")).collect();
    let _site = rig.open(&rows);
    let mut refs = RefTable::default();
    let want = |role: &str, name: &str| role == "button" && name == "Item number 58";
    let seen = observe::observe(&rig.browser, &rig.page, &mut refs, 400, observe::TIMEOUT, 0.0, Some(&want), &RealClock::new());
    assert!(matches!(seen.get("omitted"), Some(Value::Int(n)) if *n > 0), "the listing was cut by the budget: {seen:?}");
    let tail = seen.get("tail").cloned().expect("a tail");
    let Some(Value::List(found)) = tail.get("rows") else { panic!("tail rows: {tail:?}") };
    assert_eq!(found.len(), 1, "{tail:?}");
    assert_eq!(found[0].get("name"), Some(&s("Item number 58")), "the want finds the node PAST the budget");
    assert!(found[0].get("ref").is_some(), "and it was issued a ref");
}

#[test]
fn act_offtree_drives_a_node_with_no_role_and_the_stamp_is_on_the_ref_not_the_door() {
    let _g = serial();
    let mut rig = Rig::new();
    let _site = rig.open(
        "<div class=card style='width:200px;height:40px;cursor:pointer' onclick='window.n=(window.n||0)+1'>Open</div>\
<div class=dup style='width:200px;height:30px;cursor:pointer' onclick='window.d=(window.d||0)+1'>Twin</div><div class=dup style='width:200px;height:30px;cursor:pointer' onclick='window.d=(window.d||0)+1'>Twin</div>\
<button id=ok>Fine</button>",
    );
    let args = with("click", |_| {});
    let res = {
        let mut d = RealDrive::new(&rig.browser, &rig.page, &mut rig.state);
        act_offtree(&mut d, &mut rig.refs, &s("div.card"), Some(&s("Open")), None, &args, &mut NoHooks).expect("a step")
    };
    assert_eq!(text(&res, "state"), "unverified:offtree", "driving a node with no role cannot buy a clean `acted`: {res:?}");
    assert_eq!(rig.js("window.n"), Value::Int(1), "the dispatch itself happened");
    assert!(res.get("drove_offtree").is_some_and(|v| !matches!(v, Value::Null)), "{res:?}");
    // the stamp is on the REF: coming back through the ordinary door with the minted token is the same state, and the stamp is what says so
    let token = text(res.get("ref").expect("ref"), "ref").to_string();
    let again = {
        let mut d = RealDrive::new(&rig.browser, &rig.page, &mut rig.state);
        act(&mut d, &rig.refs, &token, &args, None, &mut NoHooks).expect("a step")
    };
    assert_eq!(text(&again, "state"), "unverified:offtree", "re-entering through --ref buys nothing: {again:?}");
    assert_eq!(rig.js("window.n"), Value::Int(2));
    // two nodes answer the same want: ambiguous, NOTHING is minted and nothing is dispatched
    let before = rig.refs.observed().len();
    let amb = {
        let mut d = RealDrive::new(&rig.browser, &rig.page, &mut rig.state);
        act_offtree(&mut d, &mut rig.refs, &s("div.dup"), Some(&s("Twin")), None, &args, &mut NoHooks).expect("a step")
    };
    assert_eq!(text(&amb, "state"), "unverified:ambiguous", "{amb:?}");
    assert_eq!(rig.refs.observed().len(), before, "nothing is minted for an ambiguous want");
    assert_eq!(rig.js("window.d"), Value::Null);
    // nth picks one
    let nth = {
        let mut d = RealDrive::new(&rig.browser, &rig.page, &mut rig.state);
        act_offtree(&mut d, &mut rig.refs, &s("div.dup"), Some(&s("Twin")), Some(&Value::Int(1)), &args, &mut NoHooks).expect("a step")
    };
    assert_eq!(text(&nth, "state"), "unverified:offtree", "{nth:?}");
    assert_eq!(rig.js("window.d"), Value::Int(1));
    // a node that is gone is `fail:offtree`, and the minted token goes stale (reidentify), never `current`
    rig.js("(document.querySelector('div.card').remove(),0)");
    let gone = {
        let mut d = RealDrive::new(&rig.browser, &rig.page, &mut rig.state);
        act(&mut d, &rig.refs, &token, &args, None, &mut NoHooks).expect("a step")
    };
    assert_eq!(text(&gone, "state"), "unverified:stale-ref", "{gone:?}");
}

#[test]
fn act_offtree_does_not_forward_the_callers_destination() {
    // `actions.act_offtree` hands `act` value, fast, deadline, timeout and hold and nothing else: a drag has no destination of its own off the tree
    let _g = serial();
    let mut rig = Rig::new();
    let _site = rig.open("<div class=card style='width:200px;height:40px;cursor:pointer' onclick='window.n=(window.n||0)+1'>Open</div>");
    let drag = with("drag", |a| a.to = Some(s("300,300")));
    let res = {
        let mut d = RealDrive::new(&rig.browser, &rig.page, &mut rig.state);
        act_offtree(&mut d, &mut rig.refs, &s("div.card"), Some(&s("Open")), None, &drag, &mut NoHooks).expect("a step")
    };
    assert_eq!(text(&res, "state"), "unverified:no-destination", "the destination is not forwarded: {res:?}");
    assert_eq!(rig.js("window.n"), Value::Null, "nothing was dispatched");
}

#[test]
fn act_offtree_does_not_forward_the_callers_typing_cadence() {
    let _g = serial();
    let mut rig = Rig::new();
    let _site = rig.open("<div class=field tabindex=0 onclick='window.k=1' style='width:200px;height:30px;cursor:pointer'>Type here</div>");
    let typed = with("type", |a| {
        a.value = s("ab");
        a.cadence = Value::Float(5.0);
    });
    let res = {
        let mut d = RealDrive::new(&rig.browser, &rig.page, &mut rig.state);
        act_offtree(&mut d, &mut rig.refs, &s("div.field"), Some(&s("Type here")), None, &typed, &mut NoHooks).expect("a step")
    };
    let detail = res.get("detail").unwrap_or_else(|| panic!("a type step carries detail: {res:?}"));
    assert_eq!(detail.get("cadence"), Some(&Value::Float(0.0)), "the typing cadence is not forwarded: {res:?}");
    assert_eq!(detail.get("typing_seconds"), Some(&Value::Float(0.0)), "{res:?}");
}

#[test]
fn measure_by_role_and_name_resolves_into_a_scratch_table_and_burns_no_ref() {
    let _g = serial();
    let mut rig = Rig::new();
    let _site = rig.open("<button style='margin-left:30px;width:90px;height:30px'>Save</button><button>Cancel</button>");
    let held = rig.refs.observed().len();
    let generation = rig.refs.generation;
    let targets = iris_ritual::measure::targets_from_flags(&[], &[], Some("button"), Some("Save"), None).expect("a locator target");
    let res = iris_ritual::measure::read(&rig.browser, &rig.page, &mut rig.refs, &targets, &[], 0.0, iris_ritual::measure::DEADLINE);
    assert_eq!(text(&res, "state"), "measured", "{res:?}");
    let Some(Value::List(rows)) = res.get("measures") else { panic!("measures: {res:?}") };
    let rect = rows[0].get("rect").cloned().unwrap_or(Value::Null);
    assert!(matches!(rect.get("width"), Some(Value::Float(w)) if (*w - 90.0).abs() < 1.0) || matches!(rect.get("width"), Some(Value::Int(90))), "the node's own box: {rect:?}");
    assert_eq!(rig.refs.observed().len(), held, "a locator resolves into a scratch table: no ref of the session is burnt");
    assert_eq!(rig.refs.generation, generation);
    // a name nothing carries is `fail:locator` with the nearest names, and `nth` alone is a refusal before any browser
    let miss = iris_ritual::measure::targets_from_flags(&[], &[], Some("button"), Some("Sav"), None).expect("a target");
    // at `--settle 0` the listing says `PAGE NEVER HELD STILL` (observed-partial) and an absence over it is `unverified:locator`; with a settle the listing is whole and the miss is a fail
    let res = iris_ritual::measure::read(&rig.browser, &rig.page, &mut rig.refs, &miss, &[], 1.0, iris_ritual::measure::DEADLINE);
    let Some(Value::List(rows)) = res.get("measures") else { panic!("measures") };
    assert_eq!(rows[0].get("state"), Some(&s("fail:locator")), "{rows:?}");
    assert!(text(&rows[0], "reason").contains("similar-name"), "{}", text(&rows[0], "reason"));
    assert_eq!(iris_ritual::measure::targets_from_flags(&[], &[], None, None, Some(&Value::Int(2))).unwrap_err(), "nth needs a role or a name to count among");
}

impl Rig {
    fn at(&mut self, x: i64, y: i64, verb: &str, hold: Option<Value>) -> Value {
        let mut d = RealDrive::new(&self.browser, &self.page, &mut self.state);
        act_at(&mut d, &mut self.refs, &Value::Int(x), &Value::Int(y), verb, 15.0, None, hold.as_ref(), &mut NoHooks).expect("a step")
    }
}

#[test]
fn a_pixel_click_is_unverified_pixel_on_the_ref_and_the_stamp_is_sticky() {
    let _g = serial();
    let mut rig = Rig::new();
    let _site = rig.open(
        "<button id=b style='position:absolute;left:100px;top:100px;width:120px;height:40px'>Buy</button>\
<script>window.n=0;document.getElementById('b').addEventListener('click',function(){window.n++});</script>",
    );
    let res = rig.at(150, 120, "click", None);
    assert_eq!(text(&res, "state"), "unverified:pixel", "a click on a coordinate is never `acted`: {res:?}");
    assert_eq!(rig.js("window.n"), Value::Int(1), "the dispatch itself happened, and landed on the button");
    assert!(text(&res, "reason").contains("button#b"), "what sat under the point is said: {}", text(&res, "reason"));
    assert_eq!(res.get("drove_pixel").and_then(|p| p.get("x")), Some(&Value::Int(150)));
    assert!(matches!(res.get("effect"), Some(Value::Dict(_))), "the pixels are read beside the step: {res:?}");
    // THE STAMP IS ON THE REF: re-entering through the minted token is refused as what it is, never a clean `acted` for the same click
    let token = text(&res, "ref").to_string();
    let again = {
        let mut d = RealDrive::new(&rig.browser, &rig.page, &mut rig.state);
        act(&mut d, &rig.refs, &token, &ActArgs::new("click"), None, &mut NoHooks).expect("a step")
    };
    assert_eq!(text(&again, "state"), "unverified:pixel", "{again:?}");
    assert_eq!(rig.js("window.n"), Value::Int(1), "the token dispatched nothing");
    // sticky on the ledger: a clean step after it does not wash it away
    let clean = rig.act("button", "Buy", &with("click", |_| {}));
    assert_eq!(text(&clean, "state"), "acted", "{clean:?}");
    let (verdict, from) = ledger_verdict(&[res.clone(), clean]);
    assert_eq!(verdict, "unverified:pixel", "the session that drove a coordinate cannot come back clean");
    assert!(from.is_some());
    // a long press on a point is refused by name, and a point outside the viewport or over nothing dispatches nothing
    let held = rig.at(150, 120, "click", Some(Value::Float(0.5)));
    assert_eq!(text(&held, "state"), "unverified:bad-value", "{held:?}");
    let off = rig.at(5000, 5000, "click", None);
    assert_eq!(text(&off, "state"), "unverified:offscreen", "{off:?}");
    let typed = {
        let mut d = RealDrive::new(&rig.browser, &rig.page, &mut rig.state);
        act_at(&mut d, &mut rig.refs, &Value::Int(150), &Value::Int(120), "type", 15.0, None, None, &mut NoHooks).expect("a step")
    };
    assert_eq!(text(&typed, "state"), "unverified:unknown-verb", "a point carries no text: {typed:?}");
    let before = rig.js("window.n");
    assert_eq!(before, Value::Int(2), "only the two real clicks reached the page");
}

#[test]
fn a_pixel_click_aimed_at_a_cover_that_appears_on_the_move_is_refused_with_nothing_pressed() {
    let _g = serial();
    let mut rig = Rig::new();
    let _site = rig.open(
        "<button id=b style='position:absolute;left:100px;top:100px;width:120px;height:40px'>Delete</button><div id=cover style='position:absolute;left:0;top:0;width:500px;height:300px;display:none'></div>\
<script>window.n=0;document.getElementById('b').addEventListener('click',function(){window.n++});document.getElementById('b').addEventListener('mouseover',function(){document.getElementById('cover').style.display='block'});</script>",
    );
    let res = rig.at(150, 120, "click", None);
    assert_eq!(text(&res, "state"), "unverified:moved-under-cursor", "{res:?}");
    assert_eq!(rig.js("window.n"), Value::Int(0), "pressing now would have hit whatever appeared over it");
}

#[test]
fn describe_at_reads_what_is_under_a_point_and_moves_no_mouse() {
    let _g = serial();
    let mut rig = Rig::new();
    let _site = rig.open(
        "<button id=b style='position:absolute;left:100px;top:100px;width:120px;height:40px'>Buy</button>\
<script>window.moves=0;window.addEventListener('mousemove',function(){window.moves++},true);window.addEventListener('pointerdown',function(){window.moves+=100},true);</script>",
    );
    // Chrome itself sends one `mousemove` when a document is laid out under a pointer, so the claim is that DESCRIBING adds none
    let moves_before = rig.js("window.moves");
    let looked = iris_ritual::look::describe_at(&rig.browser, &rig.page, &Value::Int(150), &Value::Int(120), 15.0);
    assert_eq!(text(&looked, "state"), "looked", "{looked:?}");
    assert!(text(&looked, "reason").contains("button#b"), "{}", text(&looked, "reason"));
    let boxes = looked.get("boxes").cloned().unwrap_or(Value::Null);
    assert!(format!("{boxes:?}").contains("addressable\", Bool(true)"), "a button is something a locator could name: {boxes:?}");
    assert_eq!(rig.js("window.moves"), moves_before, "describe --at moves no mouse and dispatches nothing");
    let off = iris_ritual::look::describe_at(&rig.browser, &rig.page, &Value::Int(9000), &Value::Int(9000), 15.0);
    assert_eq!(text(&off, "state"), "unverified:offscreen", "{off:?}");
    let nowhere = iris_ritual::look::describe_at(&rig.browser, &rig.page, &Value::Float(f64::INFINITY), &Value::Int(1), 15.0);
    assert_eq!(text(&nowhere, "state"), "unverified:no-target", "{nowhere:?}");
    assert_eq!(iris_ritual::look::parse_point(" 640 , 320 "), Ok((640, 320)));
    assert!(iris_ritual::look::parse_point("1;2").unwrap_err().contains("x,y in CSS pixels"));
    assert!(iris_ritual::look::parse_point("a,2").unwrap_err().contains("whole numbers"));
}

const CTX_BODY: &str = "<button id=b aria-label=Menu style='width:200px;height:60px'>menu</button><script>";
const CTX_SWALLOW: &str = "window.addEventListener('contextmenu',function(e){if(e.isTrusted){e.stopImmediatePropagation();}},true);";
const CTX_FORGE: &str = "window.addEventListener('pointerdown',function(e){if(e.button===2){var s=new MouseEvent('contextmenu',{bubbles:true,cancelable:true,composed:true});\
s.preventDefault();document.getElementById('b').dispatchEvent(s);}},true);";

/// `tests.test_worlds_review.TestAnUntrustedContextmenuDoesNotArmTheListener` (the ledger's three owed tests of P8-30, held here): the readback of what the PAGE did with a right click is
/// only believed when iris's own listener saw the TRUSTED event.
#[test]
fn an_untrusted_contextmenu_does_not_arm_the_listener() {
    let _g = serial();
    let mut rig = Rig::new();
    // a page that swallows the real event: iris's listener never runs, so the step cannot say what happened to the menu
    let _a = rig.open(&format!("{CTX_BODY}{CTX_SWALLOW}</script>"));
    let swallowed = rig.act("button", "Menu", &with("contextmenu", |_| {}));
    assert_eq!(text(&swallowed, "state"), "unverified:effect", "{swallowed:?}");
    assert_eq!(swallowed.get("detail").and_then(|d| d.get("iris_listener_ran")), Some(&Value::Bool(false)), "{swallowed:?}");
    // a page that swallows the real event AND dispatches a prevented one of its own: the forged event does not arm iris's listener, so it is never `acted`
    let _b = rig.open(&format!("{CTX_BODY}{CTX_SWALLOW}{CTX_FORGE}</script>"));
    let forged = rig.act("button", "Menu", &with("contextmenu", |_| {}));
    let detail = forged.get("detail").expect("detail");
    assert_ne!(detail.get("iris_listener_ran"), Some(&Value::Bool(true)), "{forged:?}");
    assert_ne!(detail.get("native_menu_suppressed"), Some(&Value::Bool(true)), "{forged:?}");
    assert_eq!(text(&forged, "state"), "unverified:effect", "{forged:?}");
    // a real page that takes the menu over: read, and `acted`
    let _c = rig.open(&format!("{CTX_BODY}document.getElementById('b').addEventListener('contextmenu',function(e){{e.preventDefault()}});</script>"));
    let real = rig.act("button", "Menu", &with("contextmenu", |_| {}));
    let detail = real.get("detail").expect("detail");
    assert_eq!(detail.get("iris_listener_ran"), Some(&Value::Bool(true)), "{real:?}");
    assert_eq!(detail.get("default_prevented"), Some(&Value::Bool(true)), "{real:?}");
    assert_eq!(text(&real, "state"), "acted", "{real:?}");
}

// ---------------------------------------------------------------------------------------------------------------- P8-36 round 2: the tests the walk listed as GAPs

#[test]
fn a_pixel_act_at_device_pixel_ratio_two_reads_css_pixels_and_says_so() {
    let _g = serial();
    let mut rig = Rig::with(2, DialogPolicy::Dismiss);
    let _site = rig.open(
        "<button id=b style='position:absolute;left:100px;top:100px;width:120px;height:40px;background:#fff' onclick=\"this.style.background='#c00'\">Buy</button>",
    );
    assert_eq!(rig.js("window.devicePixelRatio"), Value::Int(2), "the rig really renders at ratio 2");
    let res = rig.at(150, 120, "click", None);
    assert_eq!(text(&res, "state"), "unverified:pixel", "{res:?}");
    // the point is CSS pixels (`--at` reads CSS pixels): the page was hit where it was aimed, and the stamp carries the ratio
    assert_eq!(rig.js("document.getElementById('b').style.background"), Value::Str("rgb(204, 0, 0)".into()), "the click landed on the button at (150, 120) CSS");
    let stamp = res.get("drove_pixel").unwrap_or_else(|| panic!("no drove_pixel in {res:?}"));
    assert_eq!(stamp.get("x"), Some(&Value::Int(150)), "{stamp:?}");
    assert_eq!(stamp.get("dpr"), Some(&Value::Float(2.0)), "the stamp names the page's ratio: {stamp:?}");
    assert!(text(&res, "reason").contains("on a page rendering at devicePixelRatio 2.0 (a screenshot of it is 2.0x larger in both axes, so a coordinate read off one has to be divided)"), "the result says a coordinate read off a screenshot has to be divided: {res:?}");
    // the effect reading is in CSS pixels beside the device pixels
    let effect = res.get("effect").unwrap_or_else(|| panic!("no effect in {res:?}"));
    assert_eq!(effect.get("dpr"), Some(&Value::Float(2.0)), "{effect:?}");
    let (Some(Value::Int(device)), Some(Value::Int(css))) = (effect.get("changed_pixels"), effect.get("changed_css_pixels")) else { panic!("the effect counts changed pixels in both units: {effect:?}") };
    assert!(*device > 0 && (*device as f64 / *css as f64 - 4.0).abs() < 0.2, "{device} device pixels are {css} CSS pixels at ratio 2 (a quarter): {effect:?}");
    // an act through the ref the click minted stays refused as a pixel act at this ratio too
    assert_eq!(text(&rig.at(5000, 5000, "click", None), "state"), "unverified:offscreen", "a point is offscreen by the CSS viewport, not the picture");
}

#[test]
fn a_dialog_in_a_hold_session_is_acted_only_when_the_press_landed_and_is_never_answered() {
    let _g = serial();
    // THE CLICK HANDLER ITSELF raises the confirm: the receipt saw the press land before the page blocked, so the step is `acted`, says the dialog is OPEN, and the press is confirmed
    let mut rig = Rig::with(1, DialogPolicy::Hold);
    let _site = rig.open("<button id=b onclick=\"window.answer=confirm('Delete everything?')\">Delete</button>");
    let res = rig.act("button", "Delete", &with("click", |_| {}));
    assert_eq!(text(&res, "state"), "acted", "{res:?}");
    assert_eq!(res.get("detail").and_then(|d| d.get("press_confirmed")), Some(&Value::Bool(true)), "{res:?}");
    assert_eq!(res.get("detail").and_then(|d| d.get("interrupted")), Some(&Value::Bool(true)), "{res:?}");
    assert!(text(&res, "reason").contains("raised a confirm dialog ('Delete everything?') that is OPEN now"), "{res:?}");
    // never answered: it is still pending, and the next step is refused by name with nothing dispatched
    let pending = rig.browser.pending_dialog().expect("the held session keeps the dialog it was never asked to answer");
    assert_eq!(pending.message, "Delete everything?");
    let again = {
        let token = rig.token("button", "Delete");
        let mut d = RealDrive::new(&rig.browser, &rig.page, &mut rig.state);
        act(&mut d, &rig.refs, &token, &with("click", |_| {}), None, &mut NoHooks).expect("a step")
    };
    assert_ne!(text(&again, "state"), "acted", "{again:?}");
    assert!(text(&again, "reason").contains("dialog"), "the refusal says a dialog is open: {again:?}");
    assert!(rig.browser.pending_dialog().is_some(), "and the refusal answered nothing either");
    // A DIALOG RAISED BEFORE THE PRESS (the pointer's arrival fires `mouseover`) proves only that SOMETHING reached the page: `unverified:dialog`, the press NOT confirmed
    let mut rig = Rig::with(1, DialogPolicy::Hold);
    let _site = rig.open("<button id=b style='position:absolute;left:400px;top:300px' onmouseover=\"confirm('Hovered?')\">Delete</button>");
    let res = rig.act("button", "Delete", &with("click", |_| {}));
    assert_eq!(text(&res, "state"), "unverified:dialog", "{res:?}");
    assert_eq!(res.get("detail").and_then(|d| d.get("press_confirmed")), Some(&Value::Bool(false)), "{res:?}");
    assert!(text(&res, "reason").contains("the press is NOT confirmed delivered"), "{res:?}");
    assert!(rig.browser.pending_dialog().is_some(), "a held session never answers one for itself");
}

#[test]
fn a_click_that_navigates_keeps_its_receipt_and_is_acted() {
    let _g = serial();
    let mut rig = Rig::new();
    let site = Fixture::start(|seen, _| {
        if seen.path.starts_with("/next") {
            Reply::html("<!doctype html><title>next</title><p id=landed>landed</p>")
        } else {
            Reply::html("<!doctype html><meta charset=utf-8><title>start</title><a id=go href=\"/next\" style='position:absolute;left:20px;top:20px'>Go on</a>")
        }
    });
    rig.browser.navigate(&rig.page, &site.url("/"), within(20)).expect("navigate");
    rig.browser.evidence_arm();
    rig.refs = RefTable::default();
    observe::observe(&rig.browser, &rig.page, &mut rig.refs, observe::DEFAULT_BUDGET, observe::TIMEOUT, 0.0, None, &RealClock::new());
    let res = rig.act("link", "Go on", &with("click", |_| {}));
    assert_eq!(text(&res, "state"), "acted", "the receipt (a binding that survives the navigation) was read after the page changed: {res:?}");
    assert_eq!(rig.js("document.title"), Value::Str("next".into()), "and the click really navigated");
    assert!(site.requests().iter().any(|r| r.path.starts_with("/next")), "the next page was asked for");
}

#[test]
fn tap_key_presses_and_releases_one_key_refuses_an_unknown_one_and_never_replaces_a_record() {
    let _g = serial();
    let mut rig = Rig::new();
    let _site = rig.open(KEYS_PAGE);
    rig.js("(document.getElementById('q').focus(), 1)");
    {
        let mut d = RealDrive::new(&rig.browser, &rig.page, &mut rig.state);
        tap_key(&mut d, "a", 5.0, None).expect("a key is tapped");
        assert!(d.held_input().is_none(), "the record is clear once the key went up");
    }
    assert_eq!(rig.js("window.log"), Value::List(vec![Value::Str("d:a:n".into()), Value::Str("u:a".into())]), "one keydown and one keyup, in that order");
    // an unknown key dispatches nothing and says so
    let before = rig.js("window.log.length");
    {
        let mut d = RealDrive::new(&rig.browser, &rig.page, &mut rig.state);
        match tap_key(&mut d, "NoSuchKey", 5.0, None) {
            Err(Raise::UnknownKey(m)) => assert!(m.contains("nothing was dispatched"), "{m}"),
            other => panic!("an unknown key is refused by name: {other:?}"),
        }
    }
    assert_eq!(rig.js("window.log.length"), before, "nothing was dispatched for it");
    // beside an earlier step's key it refuses, dispatches nothing, and leaves that record exactly as it was
    let (descriptor, mask) = parse_key(&Value::Str("ArrowDown".into())).expect("a key");
    let record = Value::Dict(vec![
        ("kind".to_string(), s("key")),
        ("spec".to_string(), s("ArrowDown")),
        ("descriptor".to_string(), descriptor),
        ("mask".to_string(), Value::Int(mask)),
        ("since".to_string(), Value::Float(1.0)),
    ]);
    rig.state.held = Some(record.clone());
    {
        let mut d = RealDrive::new(&rig.browser, &rig.page, &mut rig.state);
        match tap_key(&mut d, "a", 5.0, None) {
            Err(Raise::Browser { message, .. }) => assert!(message.contains("left so by an earlier step"), "{message}"),
            other => panic!("a key beside a held one is refused: {other:?}"),
        }
    }
    assert_eq!(rig.state.held, Some(record), "the only trace of the earlier key is untouched");
    assert_eq!(rig.js("window.log.length"), before, "and no key went down");
}

#[test]
fn type_and_select_with_no_value_are_refused_before_the_gate_and_dispatch_nothing() {
    let _g = serial();
    let mut rig = Rig::new();
    let _site = rig.open(&format!("{KEYS_PAGE}<select id=s aria-label='Pick'><option>One</option><option>Two</option></select>"));
    let typed = rig.act("textbox", "Search", &with("type", |_| {}));
    assert_eq!(text(&typed, "state"), "unverified:no-value", "{typed:?}");
    assert!(text(&typed, "reason").contains("type needs text and none was given; nothing was dispatched"), "{typed:?}");
    assert_eq!(rig.js("window.kd"), Value::Int(0), "not one keystroke went to the page");
    let picked = rig.act("combobox", "Pick", &with("select", |_| {}));
    assert_eq!(text(&picked, "state"), "unverified:no-value", "{picked:?}");
    assert!(text(&picked, "reason").contains("select needs an option and none was given; nothing was dispatched"), "{picked:?}");
    assert_eq!(rig.js("document.getElementById('s').selectedIndex"), Value::Int(0), "the select did not move");
    // an explicit empty string IS a caller's stated intent: typing nothing is acted, not refused
    let empty = rig.act("textbox", "Search", &with("type", |a| a.value = s("")));
    assert_eq!(text(&empty, "state"), "acted", "{empty:?}");
}

#[test]
fn a_page_can_only_refuse_a_click_with_its_own_disabled_never_license_one() {
    let _g = serial();
    let mut rig = Rig::new();
    // an element with no native `disabled` (a `div` that is a button by role) is the only one the page's own claim is asked about: the page can BLOCK a click
    let _site = rig.open("<div id=b role=button tabindex=0>Go</div><script>window.n=0;var b=document.getElementById('b');b.addEventListener('click',function(){window.n++});Object.defineProperty(b,'disabled',{get:function(){return true}});</script>");
    let res = rig.act("button", "Go", &with("click", |_| {}));
    assert_eq!(text(&res, "state"), "fail:actionability", "{res:?}");
    assert_eq!(res.get("actionable").and_then(|g| g.get("checked")).and_then(|c| c.get("disabled_from_page")), Some(&Value::Bool(true)), "the refusal says it came from the page's claim: {res:?}");
    assert_eq!(rig.js("window.n"), Value::Int(0), "nothing was dispatched");
    // a page that rewrites JSON.stringify so its answer is not a bool is a page iris cannot read: a read that is not exactly `disabled: false` is a refusal, never an enabled control
    let mut rig = Rig::new();
    let _site = rig.open("<div id=b role=button tabindex=0>Go</div><script>window.n=0;document.getElementById('b').addEventListener('click',function(){window.n++});JSON.stringify=function(){return '{\"disabled\": null}'};</script>");
    let res = rig.act("button", "Go", &with("click", |_| {}));
    assert_eq!(text(&res, "state"), "fail:actionability", "an answer the page forged to be neither true nor false licenses nothing: {res:?}");
    // read raw: the forged page has rewritten the `JSON.stringify` the rig's own reader uses
    let clicks = rig.browser.page_world_evaluate(&rig.page.session, "window.n", within(10)).expect("evaluate");
    assert!(matches!(clicks, Value::Int(0)) || clicks == Value::Float(0.0), "nothing was dispatched: {clicks:?}");
    // and the same control with an honest page is clicked: the page's silence is not a refusal
    let mut rig = Rig::new();
    let _site = rig.open("<div id=b role=button tabindex=0>Go</div><script>window.n=0;document.getElementById('b').addEventListener('click',function(){window.n++});</script>");
    let res = rig.act("button", "Go", &with("click", |_| {}));
    assert_eq!(text(&res, "state"), "acted", "{res:?}");
    assert_eq!(rig.js("window.n"), Value::Int(1));
}

#[test]
fn i5_a_clear_and_a_single_key_on_a_credential_field_are_sensitive_too() {
    let _g = serial();
    let mut rig = Rig::new();
    let _site = rig.open("<label>Password <input id=p type=password></label>");
    rig.act("textbox", "Password", &with("type", |a| a.value = s("pw-ZQXJ")));
    // a `clear` reads the field's value before and after, and a single character pressed into it IS the credential: both are marked sensitive and carry none of it
    let cleared = rig.act("textbox", "Password", &with("clear", |_| {}));
    assert_eq!(cleared.get("sensitive"), Some(&Value::Bool(true)), "{cleared:?}");
    assert!(!format!("{cleared:?}").contains("pw-ZQXJ"), "{cleared:?}");
    let pressed = rig.act("textbox", "Password", &with("press", |a| a.value = s("x")));
    assert_eq!(pressed.get("sensitive"), Some(&Value::Bool(true)), "{pressed:?}");
    // a named key (Enter) is not text and is not hidden
    let enter = rig.act("textbox", "Password", &with("press", |a| a.value = s("Enter")));
    assert_eq!(enter.get("sensitive"), Some(&Value::Bool(false)), "{enter:?}");
}

#[test]
fn i5_a_batch_never_types_a_credential_and_the_refusal_names_the_verb_and_never_the_value() {
    let _g = serial();
    let mut rig = Rig::new();
    let _site = rig.open("<label>Password <input id=p type=password value='kept-ZQXJ'></label><input id=q aria-label='Search'>");
    // `refuse_credential` is a batch's: a text verb aimed at a credential field is refused with NOTHING dispatched, and `clear` reads the field's contents so it is one too
    for (verb, value) in [("type", Some("typed-ZQXJ")), ("clear", None), ("press", Some("x"))] {
        let res = rig.act("textbox", "Password", &with(verb, |a| {
            a.refuse_credential = true;
            if let Some(v) = value {
                a.value = s(v);
            }
        }));
        assert_eq!(text(&res, "state"), "refused:credential-step", "{verb}: {res:?}");
        assert_eq!(res.get("sensitive"), Some(&Value::Bool(true)), "{verb}: {res:?}");
        assert!(!format!("{res:?}").contains("ZQXJ"), "{verb}: the refusal carries no value: {res:?}");
    }
    assert_eq!(rig.js("document.getElementById('p').value"), s("kept-ZQXJ"), "nothing was dispatched to the field");
    // a named key and a field that is no credential are not refused
    let named = rig.act("textbox", "Password", &with("press", |a| {
        a.refuse_credential = true;
        a.value = s("Tab");
    }));
    assert_ne!(text(&named, "state"), "refused:credential-step", "{named:?}");
    let plain = rig.act("textbox", "Search", &with("type", |a| {
        a.refuse_credential = true;
        a.value = s("hello");
    }));
    assert_eq!(text(&plain, "state"), "acted", "{plain:?}");
}

/// LEAD-A of the P8-46 security audit. A field the GATE read as plain and the verb's own reading (after the focus) found to be a credential, typed into until the page raises a dialog on the
/// second key: the act is not a raise that escapes, it is the dialog arm's step, and that step carries `sensitive` (`sens` over the `track` the focus reading marked), exactly as the frozen
/// `actions._act` builds it. So a live take's `call_end` sees a step with `sensitive` and the shield sticks; the raises that DO escape `act` (a ref with no node id, `KeyboardInterrupt`) happen
/// before anything is typed and log no step in either tree.
#[test]
fn a_dialog_raised_part_way_through_typing_into_a_field_only_the_focus_reading_calls_a_credential_is_a_sensitive_step() {
    let _g = serial();
    let mut rig = Rig::with(1, DialogPolicy::Hold);
    let _site = rig.open(
        "<label>Code <input id=p type=text onfocus=\"this.type='password'\"></label>\
<script>window.k=0;document.getElementById('p').addEventListener('keydown',function(){window.k++;if(window.k==2){confirm('second key?')}});</script>",
    );
    let res = rig.act("textbox", "Code", &with("type", |a| a.value = s("secretvalue")));
    // the gate said plain (it read a text input): the credential was found by the verb's own reading, and the step is still the sensitive one
    let gate_said = res.get("actionable").and_then(|g| g.get("checked")).and_then(|c| c.get("credential_field"));
    assert_ne!(gate_said, Some(&Value::Bool(true)), "the gate must not have known: {res:?}");
    assert_eq!(res.get("sensitive"), Some(&Value::Bool(true)), "{res:?}");
    assert!(text(&res, "reason").contains("dialog"), "the page's confirm interrupted the typing: {res:?}");
    assert!(!format!("{res:?}").contains("secretvalue"), "and the step carries no part of the value: {res:?}");
    assert!(rig.browser.pending_dialog().is_some(), "a held session never answers one for itself");
}
