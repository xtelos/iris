//! P8-37: the batch runner (`act --steps`) through the Rust port and through the frozen Python over the SAME page, compared key for key and in key order.
//!
//! Each scenario starts from a fresh load of one page and a fresh listing, then runs its ops in order in a real Chrome twice: here (`batch::steps_plan`, `batch::act_steps` over `RealDrive` and
//! `RealHooks`, then `check`, `wait::run_step` and `wait::navigate_step` for the other step kinds a session runs between batches) and in `tests/batch_differential_worker.py` (the frozen
//! `cli._steps_plan` and `cli._act_steps`, which drive the frozen `batch.py` and `_act_once`). The answer of a batch op is what `_act_steps` handed `_emit_rows`, its exit code and the
//! session's step log. **What is masked, and why:** `elapsed` of a batch, a wait, a check and a navigation, and `polls`/`waited` of the last two (the clock: the one thing two runs of one step
//! differ in), the `at` of a ledger row (wall time), and the seconds a wait or navigation sentence prints. Nothing else. **Without a browser these tests FAIL and never skip** (`common::chrome`).
//!
//! A batch holds act and dialog steps only (`batch.STEP_KEYS` has no key for a check, a wait or a navigation): those are the ops BETWEEN batches here.

mod common;

use std::time::Duration;

use common::*;
use iris_cdp::{Browser, Deadline, DialogPolicy, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_ritual::act::gate::DEFAULT_DEADLINE;
use iris_ritual::act::hooks::RealHooks;
use iris_ritual::act::real::{ActState, RealDrive};
use iris_ritual::batch::{self, Ledger, SessionView};
use iris_ritual::check::{check, Ask};
use iris_ritual::locators::locator;
use iris_ritual::observe::{self, RefTable};
use iris_ritual::settle::RealClock;
use iris_ritual::wait;
use iris_state::json;
use iris_verdict::Value;

const PAGE: &str = r##"<!doctype html><meta charset=utf-8><title>Batch</title>
<div id=log></div>
<button onclick="L('S')">Save</button>
<div class=hot onclick="L('H')" style="cursor:pointer;padding:4px">Hot spot</div>
<button onclick="L('C')">Cancel</button>
<button onclick="L('T1')">Twin</button><button onclick="L('T2')">Twin</button>
<button onclick="L(confirm('Proceed?')?'Y':'N')">Ask</button>
<button onclick="L('P:'+prompt('Name?','dflt'))">Prompt</button>
<button onclick="alert('heads up');L('A')">Alert</button>
<input type=password aria-label=Secret><input type=text aria-label=Notes>
<script>function L(c){document.getElementById('log').textContent+=c}</script>"##;

const SCENARIOS: &str = r#"[
 {"id": "a single act through each of the four doors, then a credential typed on its own", "ops": [
   {"op": "once", "verb": "click", "ref": "@ref:button:Save@"},
   {"op": "once", "verb": "click", "role": "button", "name": "Cancel"},
   {"op": "once", "verb": "click", "offtree": "div.hot", "offtree_text": "Hot spot"},
   {"op": "once", "verb": "click", "at": "20,15"},
   {"op": "once", "verb": "hover", "at": "nope"},
   {"op": "once", "verb": "click", "role": "button", "name": "Nope"},
   {"op": "once", "verb": "type", "ref": "@ref:textbox:Secret@", "value": "hunter2-never-printed"},
   {"op": "batch", "steps": [{"verb": "click", "role": "button", "name": "Save"}]},
   {"op": "check", "check": "text", "expected": "SC"}]},
 {"id": "act-steps by locator and by ref", "ops": [
   {"op": "batch", "steps": [
     {"verb": "type", "role": "textbox", "name": "Notes", "value": "hello"},
     {"verb": "click", "role": "button", "name": "Save"},
     {"verb": "click", "ref": "@ref:button:Cancel@"},
     {"verb": "hover", "role": "button", "name": "Ask", "deadline": 2},
     {"verb": "press", "role": "textbox", "name": "Notes", "value": "Tab", "fast": true}]},
   {"op": "check", "check": "text", "role": "button", "name": "Save", "expected": "Save"}]},
 {"id": "a confirm answered by a dialog step inside the batch", "ops": [
   {"op": "batch", "steps": [
     {"verb": "click", "role": "button", "name": "Ask"},
     {"verb": "dialog", "value": "accept"},
     {"verb": "click", "role": "button", "name": "Save"}]},
   {"op": "check", "check": "text", "expected": "YS"}]},
 {"id": "a confirm dismissed, then a prompt answered with text", "ops": [
   {"op": "batch", "steps": [
     {"verb": "click", "role": "button", "name": "Ask"},
     {"verb": "dialog", "value": "dismiss"},
     {"verb": "click", "role": "button", "name": "Prompt"},
     {"verb": "dialog", "value": "accept", "text": "typed by the batch"}]},
   {"op": "check", "check": "text", "expected": "NP:typed by the batch"}]},
 {"id": "a dialog left open by one batch is the first step of the next", "ops": [
   {"op": "batch", "steps": [{"verb": "click", "role": "button", "name": "Ask"}]},
   {"op": "batch", "steps": [{"verb": "click", "role": "button", "name": "Save"}]},
   {"op": "batch", "steps": [{"verb": "dialog", "value": "accept"}, {"verb": "click", "role": "button", "name": "Save"}]}]},
 {"id": "an alert the click raised is answered on its own and named", "ops": [
   {"op": "batch", "steps": [{"verb": "click", "role": "button", "name": "Alert"}, {"verb": "click", "role": "button", "name": "Save"}]}]},
 {"id": "a dialog step with nothing open stops the batch and is not logged", "ops": [
   {"op": "batch", "steps": [{"verb": "click", "role": "button", "name": "Save"}, {"verb": "dialog", "value": "accept"}, {"verb": "click", "role": "button", "name": "Cancel"}]}]},
 {"id": "a batch stops at the first failing step", "ops": [
   {"op": "batch", "steps": [
     {"verb": "click", "role": "button", "name": "Save"},
     {"verb": "click", "role": "button", "name": "Nope"},
     {"verb": "click", "role": "button", "name": "Cancel"},
     {"verb": "click", "role": "button", "name": "Cancel"}]},
   {"op": "wait", "step": {"until": "present", "locator": {"role": "button", "name": "Save"}, "timeout": 2}}]},
 {"id": "an ambiguous name stops the batch", "ops": [
   {"op": "batch", "steps": [{"verb": "click", "role": "button", "name": "Twin"}, {"verb": "click", "role": "button", "name": "Save"}]},
   {"op": "batch", "steps": [{"verb": "click", "role": "button", "name": "Twin", "nth": 1}, {"verb": "click", "role": "button", "name": "Twin", "nth": 7}]}]},
 {"id": "a credential field is never typed into and the value reaches nothing", "ops": [
   {"op": "batch", "steps": [
     {"verb": "click", "role": "button", "name": "Save"},
     {"verb": "type", "role": "textbox", "name": "Secret", "value": "hunter2-never-printed"},
     {"verb": "click", "role": "button", "name": "Cancel"}]},
   {"op": "batch", "steps": [{"verb": "press", "role": "textbox", "name": "Secret", "value": "a"}, {"verb": "clear", "role": "textbox", "name": "Secret"}]},
   {"op": "check", "check": "text", "expected": "S"}]},
 {"id": "a credential placeholder refuses the whole batch before anything runs", "ops": [
   {"op": "batch", "steps": [{"verb": "click", "role": "button", "name": "Save"}, {"verb": "type", "role": "textbox", "name": "Notes", "value": "{{pass}}"}]},
   {"op": "batch", "steps": [{"verb": "type", "ref": "@ref:textbox:Notes@", "value": "{{user}}"}]},
   {"op": "check", "check": "text", "expected": "S"}]},
 {"id": "a batch the validator refuses names the step and runs nothing", "ops": [
   {"op": "batch", "steps": [{"verb": "click", "role": "button", "name": "Save"}, {"verb": "fly"}, {"verb": "click", "ref": "e1", "role": "button", "name": "Go"}]},
   {"op": "batch", "steps": [{"verb": "click", "ref": "e1", "offtree": "div"}, {"verb": "type", "role": "textbox", "name": "Notes", "value": 5}]},
   {"op": "batch", "steps": [{"verb": "dialog", "value": "maybe"}, {"verb": "click", "role": "button", "name": "Save", "hold": 0.5, "cadence": 3}]},
   {"op": "batch", "steps": []},
   {"op": "batch", "text": "not json"},
   {"op": "batch", "text": "{\"verb\": \"click\"}"},
   {"op": "batch", "text": "[1, \"two\"]"},
   {"op": "batch", "steps": [{"verb": "upload", "role": "button", "name": "Pick", "value": "/etc/hostname"}]},
   {"op": "batch", "steps": [{"verb": "check", "check": "visible", "role": "button", "name": "Save"}]},
   {"op": "batch", "steps": [{"verb": "wait", "until": "network-idle"}, {"verb": "navigate", "url": "http://127.0.0.1:9/"}]}]},
 {"id": "a lone surrogate escape in a step's name, value or text is read as the Python reads it, and a credential beside one is still never printed", "ops": [
   {"op": "batch", "text": "[{\"verb\": \"click\", \"role\": \"button\", \"name\": \"\\ud800\"}]"},
   {"op": "batch", "text": "[{\"verb\": \"click\", \"role\": \"button\", \"name\": \"\\udc00 Save\\ud83c\"}]"},
   {"op": "batch", "text": "[{\"verb\": \"click\", \"role\": \"button\", \"name\": \"Prompt\"}, {\"verb\": \"dialog\", \"value\": \"accept\", \"text\": \"lone \\ud83c\"}]"},
   {"op": "batch", "text": "[{\"verb\": \"type\", \"role\": \"textbox\", \"name\": \"Secret\", \"value\": \"\\ud800lone-canary-never-printed\"}]"},
   {"op": "batch", "text": "[{\"verb\": \"\\ud800\"}]"},
   {"op": "batch", "text": "[{\"verb\": \"click\", \"role\": \"button\", \"name\": \"Save\", \"name\": \"\\ud800\"}]"}]},
 {"id": "the steps text is read as json.loads reads it: NaN and the infinities, a repeated key, trailing data, a huge integer, a BOM and a document too deep", "ops": [
   {"op": "batch", "text": "[{\"verb\": \"click\", \"role\": \"button\", \"name\": \"Save\", \"nth\": NaN}]"},
   {"op": "batch", "text": "[{\"verb\": \"click\", \"role\": \"button\", \"name\": \"Save\", \"deadline\": NaN}]"},
   {"op": "batch", "text": "[{\"verb\": \"click\", \"role\": \"button\", \"name\": \"Save\", \"deadline\": Infinity}]"},
   {"op": "batch", "text": "[{\"verb\": \"click\", \"role\": \"button\", \"name\": \"Save\", \"cadence\": -Infinity}]"},
   {"op": "batch", "text": "[{\"verb\": \"click\", \"role\": \"button\", \"name\": \"Save\", \"name\": \"Cancel\"}]"},
   {"op": "batch", "text": "[{\"verb\": \"click\", \"role\": \"button\", \"name\": \"Save\"}] trailing"},
   {"op": "batch", "text": "[{\"verb\": \"click\", \"role\": \"button\", \"name\": \"Save\", \"nth\": 123456789012345678901234567890}]"},
   {"op": "batch", "text": "[{\"verb\": \"click\", \"role\": \"button\", \"name\": \"Save\", \"nth\": @BIG@}]"},
   {"op": "batch", "text": "\ufeff[{\"verb\": \"click\", \"role\": \"button\", \"name\": \"Save\"}]"},
   {"op": "batch", "text": "\r\n\t [{\"verb\": \"click\", \"role\": \"button\", \"name\": \"Save\"}]\r\n"},
   {"op": "batch", "text": "@DEEP@"},
   {"op": "batch", "text": ""}]},
 {"id": "twenty-one steps are too many", "ops": [
   {"op": "batch", "steps": [
     {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"},
     {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"},
     {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"},
     {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"},
     {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"},
     {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"},
     {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"}]},
   {"op": "batch", "steps": [
     {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"},
     {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"},
     {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"},
     {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"},
     {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"},
     {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"},
     {"verb": "hover", "role": "button", "name": "Save"}, {"verb": "hover", "role": "button", "name": "Save"}]}]},
 {"id": "act, check, wait, navigate and dialog in one session", "ops": [
   {"op": "batch", "steps": [{"verb": "click", "role": "button", "name": "Ask"}, {"verb": "dialog", "value": "accept"}, {"verb": "click", "role": "button", "name": "Save"}]},
   {"op": "check", "check": "visible", "role": "button", "name": "Save"},
   {"op": "wait", "step": {"until": "present", "text": "YS", "timeout": 2}},
   {"op": "navigate", "step": {"url": "/second"}},
   {"op": "check", "check": "text", "expected": "second page"},
   {"op": "batch", "steps": [{"verb": "click", "role": "button", "name": "Back"}]},
   {"op": "navigate", "step": {"url": "@URL@"}},
   {"op": "batch", "steps": [{"verb": "click", "ref": "@ref:button:Save@"}]}]}
]"#;

/// The scenarios, with the two placeholders a literal could not hold filled in: `@BIG@` (a 5000-digit integer, past the interpreter's digit limit) and `@DEEP@` (a document 1000 lists deep, past its recursion limit).
fn scenarios_text() -> String {
    SCENARIOS.replace("@BIG@", &"9".repeat(5000)).replace("@DEEP@", &"[".repeat(1000))
}

fn within(secs: u64) -> Deadline {
    Deadline::after(Duration::from_secs(secs))
}

fn site() -> Fixture {
    Fixture::start(|seen, _| match seen.path.as_str() {
        "/second" => Reply::html("<!doctype html><title>second</title><p>second page</p><button onclick=\"L()\">Back</button><script>function L(){}</script>"),
        _ => Reply::html(PAGE),
    })
}

fn armed() -> (Browser, Page, ProfileDir) {
    let profile = ProfileDir::create(&std::env::temp_dir()).expect("profile dir");
    let mut opts = LaunchOptions::new(chrome(), profile.path());
    opts.dialogs = DialogPolicy::Hold;
    let browser = Browser::launch(&opts).unwrap_or_else(|e| panic!("launch: {e}"));
    {
        let mut st = browser.emulated();
        st.window = Some((i64::from(opts.window.0), i64::from(opts.window.1)));
        st.dpr = Some(1.0);
    }
    let page = browser.attach_page(within(15)).unwrap_or_else(|e| panic!("attach: {e}"));
    // the opener's order: target discovery on before the first navigation, so the popup tracker has something to fold
    assert!(browser.discover_targets(&page.target_id, within(5)), "Chrome took target discovery");
    browser.call(Some(&page.session), "Network.enable", iris_cdp::codec::dict(vec![]), within(15)).expect("Network.enable");
    iris_ritual::console::arm(&browser, &page).expect("console");
    browser.evidence_arm();
    (browser, page, profile)
}

fn as_list(v: Value) -> Vec<Value> {
    match v {
        Value::List(l) => l,
        other => panic!("{other:?}"),
    }
}

struct Session<'a> {
    browser: &'a Browser,
    page: &'a Page,
    state: ActState,
    refs: RefTable,
    nodes: Vec<Value>,
    ledger: Ledger,
    env: &'a std::collections::HashMap<String, String>,
    url: String,
}

impl Session<'_> {
    fn listing(&mut self) {
        self.refs = RefTable::default();
        let res = observe::observe(self.browser, self.page, &mut self.refs, observe::DEFAULT_BUDGET, observe::TIMEOUT, 0.0, None, &RealClock::new());
        self.nodes = match res.get("nodes") {
            Some(Value::List(l)) => l.clone(),
            other => panic!("the listing carries no nodes: {other:?}"),
        };
    }

    fn fill(&self, text: &str) -> String {
        let mut out = text.to_string();
        for r in self.refs.observed() {
            out = out.replace(&format!("@ref:{}:{}@", r.role, r.name.trim()), &r.token);
        }
        out
    }

    fn op(&mut self, op: &Value) -> Value {
        let kind = op.get("op").and_then(Value::as_str).unwrap();
        match kind {
            "batch" => {
                let text = match op.get("text") {
                    Some(Value::Str(t)) => t.clone(),
                    _ => self.fill(&iris_script::pyrepr::dumps_indent2(op.get("steps").unwrap())),
                };
                let plan = match batch::steps_plan(&text) {
                    Ok(p) => p,
                    Err(refusal) => return Value::Dict(vec![("refusal".into(), refusal)]),
                };
                let mut hooks = RealHooks::new(self.env);
                let res = {
                    let mut d = RealDrive::new(self.browser, self.page, &mut self.state);
                    let mut view = SessionView { refs: &mut self.refs, nodes: Some(&self.nodes), ledger: &mut self.ledger, pointer: None };
                    batch::act_steps(&mut d, &mut view, &mut hooks, &plan, DEFAULT_DEADLINE).expect("a result")
                };
                let (verdict, _, _) = self.ledger.verdict_keys();
                let exit = i64::from(!(verdict == "acted" && res.get("state").and_then(Value::as_str) == Some("acted")));
                Value::Dict(vec![("result".into(), res), ("exit".into(), Value::Int(exit)), ("ledger".into(), Value::List(self.ledger.steps.clone()))])
            }
            "once" => {
                let mut a = batch::OnceArgs::new(op.get("verb").and_then(Value::as_str).unwrap(), DEFAULT_DEADLINE);
                a.ref_ = op.get("ref").and_then(Value::as_str).map(|r| self.fill(r));
                a.offtree = op.get("offtree").cloned();
                a.offtree_text = op.get("offtree_text").cloned();
                a.offtree_nth = op.get("offtree_nth").cloned();
                a.at = op.get("at").and_then(Value::as_str).map(str::to_string);
                a.role = op.get("role").cloned();
                a.name = op.get("name").cloned();
                a.nth = op.get("nth").cloned();
                a.value = op.get("value").cloned().unwrap_or(Value::Null);
                let mut hooks = RealHooks::new(self.env);
                let res = {
                    let mut d = RealDrive::new(self.browser, self.page, &mut self.state);
                    let mut view = SessionView { refs: &mut self.refs, nodes: Some(&self.nodes), ledger: &mut self.ledger, pointer: None };
                    batch::act_once(&mut d, &mut view, &mut hooks, &a, false).expect("a result")
                };
                let (verdict, worst, steps) = self.ledger.verdict_keys();
                let mut res = res;
                res.insert("session_verdict", Value::Str(verdict));
                res.insert("session_worst_step", worst);
                res.insert("session_steps", steps);
                Value::Dict(vec![("result".into(), res), ("ledger".into(), Value::List(self.ledger.steps.clone()))])
            }
            "check" => {
                let field = |k: &str| op.get(k).filter(|v| !matches!(v, Value::Null));
                let loc = if field("role").is_some() || field("name").is_some() {
                    let role = iris_script::locators::canonical_role(op.get("role").unwrap_or(&Value::Null));
                    let nth = match op.get("nth") {
                        Some(Value::Int(n)) => Some(*n),
                        _ => None,
                    };
                    Some(locator(&role, op.get("name").unwrap_or(&Value::Null), nth, field("name_mode")))
                } else {
                    None
                };
                let deadline = Value::Float(0.3);
                let mut ask = Ask::new(op.get("check").and_then(Value::as_str).unwrap(), &deadline);
                ask.locator = loc.as_ref();
                ask.expected = field("expected");
                ask.target_url = Some(&self.url);
                let mut d = RealDrive::new(self.browser, self.page, &mut self.state);
                Value::Dict(vec![("result".into(), check(&mut d, Some(&mut self.refs), &ask))])
            }
            "wait" => {
                let mut d = RealDrive::new(self.browser, self.page, &mut self.state);
                Value::Dict(vec![("result".into(), wait::run_step(&mut d, op.get("step").unwrap(), None, None))])
            }
            "navigate" => {
                let step = json::loads(iris_script::pyrepr::dumps_indent2(op.get("step").unwrap()).replace("@URL@", &self.url).as_bytes()).unwrap();
                let res = {
                    let mut d = RealDrive::new(self.browser, self.page, &mut self.state);
                    wait::navigate_step(&mut d, Some(&mut self.refs), &step, None, None, Some(&[]))
                };
                self.listing();
                Value::Dict(vec![("result".into(), res)])
            }
            other => panic!("{other}"),
        }
    }
}

/// The clock, and wall time: the only things two runs of one step differ in.
fn mask(v: &Value) -> Value {
    match v {
        Value::List(l) => Value::List(l.iter().map(mask).collect()),
        Value::Dict(d) => {
            let verb = d.iter().find(|(k, _)| k == "verb").and_then(|(_, v)| v.as_str());
            let clocked = matches!(verb, Some("wait" | "navigate"));
            Value::Dict(
                d.iter()
                    .map(|(k, v)| {
                        let masked = match k.as_str() {
                            "at" => Value::Null,
                            "elapsed" | "polls" | "waited" => Value::Null,
                            "reason" if clocked => Value::Str(clean(v.as_str().unwrap_or(""))),
                            _ => mask(v),
                        };
                        (k.clone(), masked)
                    })
                    .collect(),
            )
        }
        other => other.clone(),
    }
}

/// The seconds a wait's or a navigation's sentence prints.
fn clean(reason: &str) -> String {
    let mut out = reason.to_string();
    if let Some(a) = out.find(" after ") {
        if let Some(b) = out[a..].find("): ") {
            out.replace_range(a..a + b + 1, " after <T>");
        }
    }
    if let Some(at) = out.find(" in ") {
        let tail = &out[at + 4..];
        let digits = tail.bytes().take_while(|b| b.is_ascii_digit() || *b == b'.').count();
        if digits > 0 && tail[digits..].starts_with('s') {
            out.replace_range(at + 4..at + 4 + digits, "<T>");
        }
    }
    out
}

/// THE ONE INTENDED DIFFERENCE, applied to the frozen Python's answer (`conformance/ALLOWED-DIFFERENCES.md`, `a-prompt-answer-is-never-saved`): its ledger row of a `dialog` step held the text the
/// caller gave; this one holds none and says `text_withheld`, with `text_answered` where the text went into a prompt that was accepted.
fn intended(v: &Value) -> Value {
    match v {
        Value::List(l) => Value::List(l.iter().map(intended).collect()),
        Value::Dict(d) => {
            let mut out: Vec<(String, Value)> = d.iter().map(|(k, v)| (k.clone(), intended(v))).collect();
            let dialog = v.get("action").and_then(Value::as_str) == Some("dialog") && v.get("text").is_some_and(|t| !matches!(t, Value::Null));
            if dialog {
                if let Some(slot) = out.iter_mut().find(|(k, _)| k == "text") {
                    slot.1 = Value::Null;
                }
                out.push(("text_withheld".to_string(), Value::Bool(true)));
                if v.get("value").and_then(Value::as_str) == Some("accept") {
                    out.push(("text_answered".to_string(), Value::Bool(true)));
                }
            }
            Value::Dict(out)
        }
        other => other.clone(),
    }
}

/// The first place two values differ, as a path and the two sides, bounded: a whole answer is thousands of lines.
fn first_diff(a: &Value, b: &Value, path: &str) -> Option<String> {
    let short = |v: &Value| {
        let t = dump(v);
        if t.len() > 300 { format!("{}...", &t[..300]) } else { t }
    };
    match (a, b) {
        (Value::Dict(x), Value::Dict(y)) => {
            for (i, (k, v)) in x.iter().enumerate() {
                match y.get(i) {
                    Some((k2, v2)) if k2 == k => {
                        if let Some(d) = first_diff(v, v2, &format!("{path}.{k}")) {
                            return Some(d);
                        }
                    }
                    other => return Some(format!("{path}: key {i} is {k:?} here and {:?} there", other.map(|(k, _)| k))),
                }
            }
            (y.len() != x.len()).then(|| format!("{path}: {} keys here, {} there", x.len(), y.len()))
        }
        (Value::List(x), Value::List(y)) => {
            for (i, (v, v2)) in x.iter().zip(y).enumerate() {
                if let Some(d) = first_diff(v, v2, &format!("{path}[{i}]")) {
                    return Some(d);
                }
            }
            (y.len() != x.len()).then(|| format!("{path}: {} items here, {} there", x.len(), y.len()))
        }
        _ => (a != b).then(|| format!("{path}: rust {} / python {}", short(a), short(b))),
    }
}

fn dump(v: &Value) -> String {
    iris_script::pyrepr::dumps_indent2(v)
}

fn text_at<'a>(op: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = op;
    for k in path {
        cur = cur.get(k)?;
    }
    cur.as_str()
}

/// How many tests the scenarios are spread over (nextest runs each as its own process, so the cost of the real browser is shared by the box's CPUs). Scenario `i` belongs to shard `i % SHARDS`, so every
/// scenario is in exactly one shard by construction, and `the_scenarios_the_shards_run_reach_every_row_and_refusal_the_done_when_names` holds what the shards cannot see between them.
const SHARDS: usize = 5;

/// What the answers of a set of ops reach, counted the same way for what this run answered and for what the frozen Python answered (recorded): every row and refusal state (in order), the dialog rows and
/// the credential refusals.
fn reached(answers: &[Value]) -> (Vec<String>, usize, usize) {
    let (mut states, mut dialog_steps, mut credential_steps) = (Vec::<String>::new(), 0, 0);
    for ours in answers {
        if let Some(Value::List(rows)) = ours.get("result").and_then(|r| r.get("steps")) {
            for r in rows {
                states.push(r.get("state").and_then(Value::as_str).unwrap_or("").to_string());
                match r.get("verb").and_then(Value::as_str) {
                    Some("dialog") => dialog_steps += 1,
                    _ if r.get("state").and_then(Value::as_str) == Some("refused:credential-step") => credential_steps += 1,
                    _ => {}
                }
            }
        }
        if let Some(state) = text_at(ours, &["refusal", "state"]) {
            states.push(state.to_string());
        }
    }
    (states, dialog_steps, credential_steps)
}

/// The scenarios (in this run's spellings) and the frozen Python's recorded answers over them, with the page they ran on.
struct World {
    site: Fixture,
    url: String,
    scenarios: Vec<Value>,
    theirs: Vec<Value>,
}

fn world() -> World {
    let site = site();
    let url = site.url("/");
    let scenarios_text = scenarios_text();
    let scenarios = as_list(json::loads(scenarios_text.as_bytes()).expect("scenarios"));
    // what the frozen Python's `cli._steps_plan` and `cli._act_steps` answered over the same page and scenarios (recorded; no Python runs here). The recording is a file the frozen Python
    // wrote: `json.dump` writes a lone surrogate (an echoed name) as `\ud800`, which the strict reader refuses
    let theirs = as_list(json::loads_standin(&frozen("batch_differential", &[("$URL", url.as_str()), ("$PORT", port_of(&url).as_str())])).unwrap());
    assert_eq!(theirs.len(), scenarios.len());
    World { site, url, scenarios, theirs }
}

/// One shard: its scenarios, in order, each from a fresh load of the page and a fresh listing in one real Chrome, compared op by op with the frozen Python's recorded answers.
fn run_shard(shard: usize) {
    let _serial = serial();
    let w = world();
    let url = &w.url;
    let private = Private::new(&format!("batch-diff-{shard}"));
    let (browser, page, _profile) = armed();
    let mut ops_equal = 0;
    let (mut our_answers, mut their_answers) = (Vec::<Value>::new(), Vec::<Value>::new());
    let mut scenarios_run = 0;
    for (at, (scenario, theirs)) in w.scenarios.iter().zip(&w.theirs).enumerate() {
        if at % SHARDS != shard {
            continue;
        }
        scenarios_run += 1;
        if browser.pending_dialog().is_some() {
            browser.answer_dialog_with(false, None, within(5)).expect("a leftover dialog");
        }
        browser.navigate(&page, url, within(20)).expect("navigate");
        let mut s = Session { browser: &browser, page: &page, state: ActState::default(), refs: RefTable::default(), nodes: vec![], ledger: Ledger::default(), env: &private.env, url: url.clone() };
        s.listing();
        let id = scenario.get("id").and_then(Value::as_str).unwrap();
        assert_eq!(theirs.get("id").and_then(Value::as_str), Some(id));
        let their_ops = as_list(theirs.get("ops").cloned().unwrap());
        let ops = as_list(scenario.get("ops").cloned().unwrap());
        assert_eq!(ops.len(), their_ops.len(), "{id}");
        for (i, (op, theirs)) in ops.iter().zip(&their_ops).enumerate() {
            let ours = s.op(op);
            if let Some(d) = first_diff(&mask(&ours), &mask(&intended(theirs)), "") {
                let why = |v: &Value| v.get("result").and_then(|r| r.get("reason")).and_then(Value::as_str).unwrap_or("").chars().take(400).collect::<String>();
                panic!("scenario {id:?}, op {i}: {d}\nrust reason:   {}\npython reason: {}", why(&ours), why(theirs));
            }
            ops_equal += 1;
            // THE CREDENTIAL: the value typed into a password field is in no answer, no row, no reason and no ledger row
            assert!(!dump(&ours).contains("hunter2-never-printed"), "{id}: a credential reached the answer");
            assert!(!dump(&ours).contains("lone-canary-never-printed"), "{id}: a credential that began with a lone surrogate reached the answer");
            our_answers.push(ours);
            their_answers.push(theirs.clone());
        }
    }
    assert!(scenarios_run > 0, "shard {shard} of {SHARDS} holds no scenario");
    // what this shard's answers reach (rows, refusals, dialog rows, credential refusals) is what the frozen Python's reached over the same scenarios: the done-when's coverage and its floors are held over the
    // WHOLE recording by `the_scenarios_the_shards_run_reach_every_row_and_refusal_the_done_when_names`, and this equality makes that count the count of what THIS code answered
    assert_eq!(reached(&our_answers), reached(&their_answers), "shard {shard}: the rows and refusals this run's answers reach are not the frozen Python's");
    let (_, dialog_steps, credential_steps) = reached(&our_answers);
    eprintln!("batch differential, shard {shard} of {SHARDS}: {ops_equal} ops in {scenarios_run} scenarios equal to the frozen Python ({dialog_steps} dialog rows, {credential_steps} credential refusals)");
    drop(w.site);
}

macro_rules! shard_tests {
    ($($name:ident = $k:expr),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                run_shard($k);
            }
        )*
    };
}

shard_tests! {
    shard_0_of_5_every_batch_runs_as_the_frozen_python_runs_it_and_the_credential_reaches_nothing = 0,
    shard_1_of_5_every_batch_runs_as_the_frozen_python_runs_it_and_the_credential_reaches_nothing = 1,
    shard_2_of_5_every_batch_runs_as_the_frozen_python_runs_it_and_the_credential_reaches_nothing = 2,
    shard_3_of_5_every_batch_runs_as_the_frozen_python_runs_it_and_the_credential_reaches_nothing = 3,
    shard_4_of_5_every_batch_runs_as_the_frozen_python_runs_it_and_the_credential_reaches_nothing = 4,
}

/// What the shards cannot see between them, held over the frozen Python's whole recording (which each shard's last assertion makes the answers of this code too): that the scenarios between them reach every
/// row and refusal the done-when names, with the dialog rows and credential refusals it asks for, and that no scenario is in no shard. It runs no browser.
#[test]
fn the_scenarios_the_shards_run_reach_every_row_and_refusal_the_done_when_names() {
    let w = world();
    assert!(w.scenarios.len() >= SHARDS, "fewer scenarios ({}) than shards ({SHARDS}): a shard would hold none", w.scenarios.len());
    let every: Vec<Value> = w.theirs.iter().flat_map(|s| as_list(s.get("ops").cloned().unwrap())).collect();
    let (states, dialog_steps, credential_steps) = reached(&every);
    for want in ["acted", "not-attempted", "fail:locator", "unverified:ambiguous", "refused:credential-step", "unverified:no-dialog", "refused:steps", "refused:too-many-steps", "refused:dialog-open"] {
        assert!(states.iter().any(|s| s == want), "no row or refusal reached {want}: {states:?}");
    }
    assert!(dialog_steps >= 5, "the dialog steps the done-when asks about: {dialog_steps}");
    assert!(credential_steps >= 2, "{credential_steps}");
    let (all, in_a_shard): (usize, usize) = (w.scenarios.len(), (0..SHARDS).map(|k| (0..w.scenarios.len()).filter(|at| at % SHARDS == k).count()).sum());
    assert_eq!(all, in_a_shard, "a scenario is in no shard");
}
