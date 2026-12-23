//! P8-36, Done-when 2: the frozen `tests/data/perform_golden.json` (a copy of the frozen tree's `tests/perform_golden.json`, held byte-identical while that tree stands by `rust/crates/iris/tests/frozen_copies.rs`) replays EQUAL against the Rust verb table through a recording stand-in.
//!
//! `tests/data/perform_golden.json` is a digest per case of what the frozen Python's `_perform` did (265 cases, 16,505 runs): every CDP call and its parameters in order, what it
//! returned (a dict keeps its key ORDER) or the exception it raised with its attributes, and what it left behind (the held input, the track holder, the pointer's log, `land`'s
//! log, the page's value, the scroll, the virtual clock). This file is that harness written over `act::Drive`: the recording fake browser, the cooperative receipt page, the virtual
//! clock (every clock read advances it, so the NUMBER of reads is part of the digest), a counting `os.urandom`, and the same matrix. A case is a verb with one choice of arguments,
//! `land` and page, run once clean and once per (operation number, fault kind). The record text is built in Python's own `canon` spelling (dict order kept, a tuple a tuple, `repr`
//! of every string and float), and a digest that differs is dumped with `PERFORM_DUMP=<case id>[:<kind>:<k>]` to be diffed against the Python's text.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use iris_ritual::act::glide::Path;
use iris_ritual::act::pointer::PointerModel;
use iris_ritual::act::verbs::{perform, Opts};
use iris_ritual::act::{Drive, Pt, Raise, R};
use iris_ritual::graduation::sha256_hex;
use iris_ritual::pagejs;
use iris_script::pyrepr;
use iris_verdict::{pystr, Value};

const TIMEOUT: f64 = 7.25;
const SPEED: f64 = 2.5;
const POINT: Pt = (101.5, 202.5);
const DRAG_TO: Pt = (305.0, 180.0);
const BACKEND: i64 = 11;
const KINDS: [&str; 7] = ["browser", "timeout", "dialog", "nonbrowser", "interrupt", "browser_from", "timeout_from"];

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

fn f(x: f64) -> String {
    pystr::float_repr(x)
}

fn rs(x: &str) -> String {
    pyrepr::str_repr(x)
}

fn tup(p: Pt) -> String {
    format!("({}, {})", f(p.0), f(p.1))
}

/// `canon(value)`: dict ORDER kept, every string and float as `repr`; the keys named here hold TUPLES in the Python (`point`, `scrolled_to`, `at`).
fn canon(v: &Value, key: Option<&str>) -> String {
    match v {
        Value::List(items) if matches!(key, Some("point" | "scrolled_to" | "at")) => format!("({})", items.iter().map(|x| canon(x, None)).collect::<Vec<_>>().join(", ")),
        Value::List(items) => format!("[{}]", items.iter().map(|x| canon(x, None)).collect::<Vec<_>>().join(", ")),
        Value::Dict(items) => format!("{{{}}}", items.iter().map(|(k, x)| format!("{}: {}", rs(k), canon(x, Some(k)))).collect::<Vec<_>>().join(", ")),
        other => pyrepr::repr_or_big(other),
    }
}

/// A log entry: a tuple of strings and ints, in `canon`'s tuple spelling (no trailing comma on a 1-tuple).
fn entry(parts: &[String]) -> String {
    format!("({})", parts.join(", "))
}

struct Page {
    hit: bool,
    by: String,
    armed: Vec<(String, (String, Vec<String>))>,
    calls: Vec<(String, Vec<String>)>,
}

impl Page {
    fn after_input(&mut self, params: &Value) {
        let kind = match params.get("type").and_then(Value::as_str) {
            Some("mousePressed") => "pointerdown",
            Some("mouseReleased") => "mouseup",
            Some("mouseMoved") => "mousemove",
            Some("mouseWheel") => "wheel",
            _ => return,
        };
        let mut events = vec![kind];
        if kind == "pointerdown" {
            events.push("mousedown");
            if params.get("button").and_then(Value::as_str) == Some("right") {
                events.push("contextmenu");
            }
        }
        let armed = self.armed.clone();
        for (name, (nonce, types)) in armed {
            for one in &events {
                if types.iter().any(|t| t == one) {
                    let line = format!("{}|{}|{}|{}", nonce, one, i32::from(self.hit), self.by);
                    match self.calls.iter_mut().find(|(n, _)| *n == name) {
                        Some((_, v)) => v.push(line),
                        None => self.calls.push((name.clone(), vec![line])),
                    }
                }
            }
        }
    }
}

struct Case {
    verb: Value,
    value: Option<Value>,
    point: Pt,
    fast: bool,
    land: &'static str,
    drag_to: Option<Pt>,
    pointer: bool,
    paced: bool,
    secret: bool,
    hold: Option<f64>,
    cadence: f64,
    track_dict: bool,
    ref_: Value,
    checked: bool,
    toggle: bool,
    prevented: Value,
    took: bool,
    credential: bool,
    value_now: String,
    dialog_on_pump: Option<i64>,
    hit: bool,
}

impl Case {
    fn new(verb: Value) -> Case {
        Case {
            verb,
            value: None,
            point: POINT,
            fast: false,
            land: "none",
            drag_to: None,
            pointer: false,
            paced: false,
            secret: false,
            hold: None,
            cadence: 0.0,
            track_dict: false,
            ref_: Value::Dict(vec![("backend_node_id".to_string(), Value::Int(BACKEND))]),
            checked: false,
            toggle: false,
            prevented: Value::Bool(true),
            took: true,
            credential: false,
            value_now: String::new(),
            dialog_on_pump: None,
            hit: true,
        }
    }
}

struct Fake {
    case: Rc<Case>,
    fault: Option<(&'static str, i64)>,
    n: i64,
    log: Vec<String>,
    pumps: i64,
    page: Page,
    value: String,
    checked: bool,
    selected_all: bool,
    scroll_y: f64,
    held: Option<Value>,
    pending: Option<Value>,
    t: f64,
    urandom_n: i64,
    read_state: String,
    read_page_state: &'static str,
    scroll_state: &'static str,
    select_option: &'static str,
    read_contextmenu: &'static str,
}

fn json(v: &Value) -> Value {
    Value::dict(vec![("result".to_string(), Value::dict(vec![("value".to_string(), Value::Str(pagejs::dumps(v)))]))])
}

fn d(pairs: Vec<(&str, Value)>) -> Value {
    Value::Dict(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

impl Fake {
    fn new(case: Rc<Case>, fault: Option<(&'static str, i64)>) -> Fake {
        let page = Page { hit: case.hit, by: "button#b".to_string(), armed: vec![], calls: vec![] };
        let value = case.value_now.clone();
        let checked = case.checked;
        Fake {
            case,
            fault,
            n: 0,
            log: vec![],
            pumps: 0,
            page,
            value,
            checked,
            selected_all: false,
            scroll_y: 0.0,
            held: None,
            pending: None,
            t: 1000.0,
            urandom_n: 0,
            read_state: pagejs::act_read_state(),
            read_page_state: pagejs::act_read_page_state(),
            scroll_state: pagejs::act_scroll_state(),
            select_option: pagejs::act_select_option(),
            read_contextmenu: pagejs::act_read_contextmenu(),
        }
    }

    fn op(&mut self, what: &str) -> R<()> {
        self.n += 1;
        if let Some((kind, k)) = self.fault {
            if k == self.n || (kind.ends_with("_from") && self.n >= k) {
                self.log.push(entry(&[rs("FAULT"), rs(kind), self.n.to_string()]));
                return Err(match kind {
                    "browser" | "browser_from" => Raise::browser(format!("boom {} in {}", self.n, what)),
                    "timeout" | "timeout_from" => Raise::Browser { timeout: true, message: format!("slow {} in {}", self.n, what) },
                    "dialog" => Raise::Dialog { dialog: d(vec![("type", s("alert")), ("message", Value::Str(format!("hello {}", self.n))), ("url", s("u"))]), receipt: None },
                    "nonbrowser" => Raise::ValueError(format!("odd {} in {}", self.n, what)),
                    _ => Raise::Interrupt,
                });
            }
        }
        Ok(())
    }

    /// `ReceiptPage.call`: `Some(result)` when `method` is the receipt's own plumbing.
    fn page_call(&mut self, method: &str, params: &Option<Value>) -> Option<Value> {
        let p = params.clone().unwrap_or(Value::Null);
        match method {
            "Runtime.addBinding" => Some(Value::Dict(vec![])),
            "Runtime.removeBinding" => Some(Value::Dict(vec![])),
            "DOM.resolveNode" => Some(d(vec![("object", d(vec![("objectId", s("obj-receipt"))]))])),
            "Runtime.releaseObject" => Some(Value::Dict(vec![])),
            "Runtime.callFunctionOn" => {
                let fnd = p.get("functionDeclaration").and_then(Value::as_str).unwrap_or("");
                let args: Vec<Value> = match p.get("arguments") {
                    Some(Value::List(l)) => l.iter().map(|a| a.get("value").cloned().unwrap_or(Value::Null)).collect(),
                    _ => vec![],
                };
                if fnd.contains("function(name, nonce, types, expect, near)") {
                    let name = args[0].as_str().unwrap_or("").to_string();
                    let nonce = args[1].as_str().unwrap_or("").to_string();
                    let types: Vec<String> = match &args[2] {
                        Value::List(l) => l.iter().filter_map(|t| t.as_str().map(str::to_string)).collect(),
                        _ => vec![],
                    };
                    self.page.armed.retain(|(n, _)| *n != name);
                    self.page.armed.push((name, (nonce, types)));
                    return Some(json(&d(vec![("armed", Value::Bool(true))])));
                }
                if fnd.contains("Symbol.for(name)") && fnd.contains("function(name)") {
                    let name = args[0].as_str().unwrap_or("").to_string();
                    self.page.armed.retain(|(n, _)| *n != name);
                    return Some(json(&d(vec![("disarmed", Value::Bool(true))])));
                }
                None
            }
            _ => None,
        }
    }
}

impl Drive for Fake {
    fn call(&mut self, method: &str, params: Option<Value>, timeout: Option<f64>, kw: &[(&str, Value)]) -> R<Value> {
        let kw_text = format!("{{{}}}", kw.iter().map(|(k, v)| format!("{}: {}", rs(k), canon(v, None))).collect::<Vec<_>>().join(", "));
        self.log.push(entry(&[
            rs("call"),
            rs(method),
            rs(&params.as_ref().map_or("None".to_string(), |p| canon(p, None))),
            rs(&timeout.map_or("None".to_string(), f)),
            rs(&kw_text),
        ]));
        self.op(method)?;
        if let Some(out) = self.page_call(method, &params) {
            return Ok(out);
        }
        let p = params.unwrap_or(Value::Dict(vec![]));
        match method {
            "Input.dispatchMouseEvent" => {
                self.page.after_input(&p);
                if p.get("type").and_then(Value::as_str) == Some("mouseReleased") && self.case.toggle {
                    self.checked = !self.checked;
                }
                if p.get("type").and_then(Value::as_str) == Some("mouseWheel") {
                    self.scroll_y += match p.get("deltaY") {
                        Some(Value::Float(x)) => *x,
                        Some(Value::Int(n)) => *n as f64,
                        _ => 0.0,
                    };
                }
                Ok(Value::Dict(vec![]))
            }
            "Input.dispatchKeyEvent" => {
                if matches!(p.get("type").and_then(Value::as_str), Some("keyDown" | "rawKeyDown" | "char")) {
                    let modifiers = match p.get("modifiers") {
                        Some(Value::Int(m)) => *m,
                        _ => 0,
                    };
                    let key = p.get("key").and_then(Value::as_str);
                    if key == Some("a") && modifiers & 2 != 0 {
                        self.selected_all = true;
                    } else if key == Some("Delete") {
                        if self.selected_all {
                            self.value.clear();
                        } else {
                            self.value.pop();
                        }
                        self.selected_all = false;
                    } else if let Some(Value::Str(text)) = p.get("text").filter(|t| iris_ritual::act::is_truthy(t)) {
                        self.value.push_str(text);
                    }
                }
                Ok(Value::Dict(vec![]))
            }
            "Input.insertText" => {
                if let Some(Value::Str(t)) = p.get("text") {
                    self.value.push_str(t);
                }
                Ok(Value::Dict(vec![]))
            }
            "Runtime.callFunctionOn" => {
                let fnd = p.get("functionDeclaration").and_then(Value::as_str).unwrap_or("").to_string();
                if fnd == self.read_state {
                    return Ok(json(&d(vec![
                        ("value", Value::Str(self.value.clone())),
                        ("editable_text", Value::Null),
                        ("tag", s("input")),
                        ("credential_field", Value::Bool(self.case.credential)),
                        ("checked", Value::Bool(self.checked)),
                        ("readonly", Value::Bool(false)),
                    ])));
                }
                if fnd == self.read_page_state {
                    return Ok(json(&d(vec![("value", Value::Null), ("checked", Value::Null)])));
                }
                if fnd == self.scroll_state {
                    return Ok(json(&d(vec![("window_y", Value::Float(self.scroll_y)), ("container_y", Value::Int(0))])));
                }
                if fnd == self.select_option {
                    let took = self.case.took;
                    return Ok(json(&d(vec![
                        ("took", Value::Bool(took)),
                        ("label", s("Bee")),
                        ("value", s("b")),
                        ("tag", s(if took { "select" } else { "div" })),
                        ("options", Value::List(vec![s("Aye"), s("Bee")])),
                        ("before", s("a")),
                        ("after", s(if took { "b" } else { "a" })),
                    ])));
                }
                if fnd == self.read_contextmenu {
                    return Ok(json(&d(vec![("fired", Value::Bool(true)), ("prevented", self.case.prevented.clone())])));
                }
                Ok(json(&Value::Null))
            }
            _ => Ok(Value::Dict(vec![])),
        }
    }

    fn probe(&mut self, expression: &str, timeout: f64, _main: bool) -> R<Value> {
        self.log.push(entry(&[rs("evaluate"), rs(&rs(expression)), rs(&format!("{{'timeout': {}}}", f(timeout)))]));
        self.op("evaluate")?;
        Ok(s("div#drop"))
    }

    fn resolve_node(&mut self, backend_node_id: i64, timeout: f64, _main: bool) -> R<Value> {
        self.call("DOM.resolveNode", Some(d(vec![("backendNodeId", Value::Int(backend_node_id))])), Some(timeout), &[])
    }

    fn pump(&mut self, seconds: f64, stop_when: bool, buffer: bool) -> R<()> {
        let mut kw: Vec<(&str, bool)> = vec![];
        if buffer {
            kw.push(("buffer", true));
        }
        if stop_when {
            kw.push(("stop_when", true));
        }
        let kw_text = format!("[{}]", kw.iter().map(|(k, v)| format!("({}, {})", rs(k), if *v { "True" } else { "False" })).collect::<Vec<_>>().join(", "));
        self.log.push(entry(&[rs("pump"), rs(&f(iris_ritual::measure::py_round(seconds, 6))), rs(&kw_text)]));
        self.op("pump")?;
        self.pumps += 1;
        self.t += seconds.max(0.0);
        if self.case.dialog_on_pump == Some(self.pumps) {
            self.pending = Some(d(vec![("type", s("alert")), ("message", s("held")), ("url", s("u"))]));
        }
        Ok(())
    }

    fn binding_calls(&mut self, name: &str) -> Vec<String> {
        self.log.push(entry(&[rs("binding_calls")]));
        self.page.calls.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone()).unwrap_or_default()
    }

    fn held_input(&self) -> Option<Value> {
        self.held.clone()
    }
    fn set_held_input(&mut self, record: Option<Value>) {
        self.held = record;
    }
    fn target_id(&self) -> Option<String> {
        Some("tab-1".to_string())
    }
    fn pending_dialog(&self) -> Option<Value> {
        self.pending.clone()
    }
    fn monotonic(&mut self) -> f64 {
        self.t += 0.0005;
        self.t
    }
    fn time(&mut self) -> f64 {
        self.t += 0.0005;
        self.t
    }
    fn sleep(&mut self, seconds: f64) {
        self.t += seconds.max(0.0);
    }
    fn urandom(&mut self, n: usize) -> Vec<u8> {
        self.urandom_n += 1;
        (0..n).map(|i| ((self.urandom_n as usize + i) % 256) as u8).collect()
    }
}

struct FakePointer {
    log: Rc<RefCell<Vec<String>>>,
}

impl PointerModel for FakePointer {
    fn moved_to(&mut self, point: Pt) {
        self.log.borrow_mut().push(entry(&[rs("moved_to"), rs(&tup(point))]));
    }
    fn path_to(&mut self, dest: Pt, speed: f64, _target_size: f64) -> R<Option<Path>> {
        self.log.borrow_mut().push(entry(&[rs("path_to"), rs(&tup(dest)), rs(&f(speed))]));
        let (x0, y0) = POINT;
        let points = vec![(0.0, x0, y0), (0.02, (x0 + dest.0) / 2.0, (y0 + dest.1) / 2.0), (0.05, dest.0, dest.1)];
        Ok(Some(Path { points, seconds: 0.05, overshot: false, adjusted: vec![] }))
    }
    fn passing(&mut self, xy: Pt) {
        self.log.borrow_mut().push(entry(&[rs("passing"), rs(&tup(xy))]));
    }
}

fn raised_attrs(e: &Raise) -> String {
    let none = Value::Null;
    let (mut record, mut why, mut state, mut reason, mut detail, mut dialog, mut receipt, mut gate, mut at) = (none.clone(), none.clone(), none.clone(), none.clone(), none.clone(), none.clone(), none.clone(), none.clone(), none);
    match e {
        Raise::ReleaseFailed { record: r, why: w } => {
            record = r.clone();
            why = s(w);
        }
        Raise::Refusal { state: st, reason: re, detail: de } => {
            state = s(st);
            reason = s(re);
            detail = de.clone().unwrap_or(Value::Null);
        }
        Raise::Dialog { dialog: di, receipt: rc } => {
            dialog = di.clone();
            receipt = rc.clone().unwrap_or(Value::Null);
        }
        Raise::Covered { gate: g, at: a } => {
            gate = g.clone();
            at = Value::List(vec![Value::Float(a.0), Value::Float(a.1)]);
        }
        _ => {}
    }
    canon(&d(vec![("record", record), ("why", why), ("state", state), ("reason", reason), ("detail", detail), ("dialog", dialog), ("receipt", receipt), ("gate", gate), ("at", at)]), None)
}

fn outcome(case: &Rc<Case>, fault: Option<(&'static str, i64)>) -> String {
    let mut fake = Fake::new(case.clone(), fault);
    let plog = Rc::new(RefCell::new(vec![]));
    let llog = Rc::new(RefCell::new(vec![]));
    let mut track = if case.track_dict { Some(Value::Dict(vec![])) } else { None };
    let mut pointer = FakePointer { log: plog.clone() };
    let land_kind = case.land;
    let llog2 = llog.clone();
    let mut land = move |_d: &mut dyn Drive, p: Pt| -> R<Pt> {
        llog2.borrow_mut().push(entry(&[rs("land"), rs(&tup(p))]));
        match land_kind {
            "covered" => Err(Raise::Covered { gate: d(vec![("reason", s("covered by div#cover"))]), at: (p.0, p.1) }),
            "shift" => Ok((p.0 + 3.0, p.1 - 2.0)),
            _ => Ok(p),
        }
    };
    let opts = Opts {
        cadence: Value::Float(case.cadence),
        drag_to: case.drag_to,
        pointer: if case.pointer { Some(&mut pointer) } else { None },
        speed: SPEED,
        paced: case.paced,
        land: if land_kind == "none" { None } else { Some(&mut land) },
        secret: case.secret,
        track: track.as_mut(),
        hold: case.hold.map(Value::Float),
        // the Python driver hands `_perform` a tuple of floats, so the echo has none to keep
        point_as_given: None,
    };
    let value = case.value.clone().unwrap_or(Value::Null);
    let ret = perform(&mut fake, &case.verb, &case.ref_, case.point, &value, case.fast, TIMEOUT, opts);
    let result = match &ret {
        Ok(v) => format!("return {}", canon(v, None)),
        Err(e) => format!("raise {} {} {}", e.class(), rs(&e.message()), raised_attrs(e)),
    };
    let bindings = Value::Dict(fake.page.calls.iter().map(|(k, v)| (k.clone(), Value::List(v.iter().map(|x| s(x)).collect()))).collect());
    let held = fake.held.clone().map_or("None".to_string(), |h| canon(&h, None));
    let state = format!(
        "{{'log': [{}], 'n': {}, 'held_input': {}, 'track': {}, 'pointer': [{}], 'land': [{}], 'value': {}, 'clock': {}, 'scroll': {}, 'pending': {}, 'bindings': {}}}",
        fake.log.join(", "),
        fake.n,
        held,
        track.as_ref().map_or("None".to_string(), |t| canon(t, None)),
        plog.borrow().join(", "),
        llog.borrow().join(", "),
        rs(&fake.value),
        f(iris_ritual::measure::py_round(fake.t, 6)),
        f(fake.scroll_y),
        fake.pending.as_ref().map_or("None".to_string(), |p| canon(p, None)),
        canon(&bindings, None)
    );
    format!("{result}\n{state}")
}

fn ops_of(record: &str) -> i64 {
    let state = record.split_once('\n').map_or("", |(_, b)| b);
    let at = state.find("'n': ").expect("a state line") + 5;
    state[at..].split(|c: char| !c.is_ascii_digit()).next().unwrap_or("0").parse().expect("an op count")
}

fn r(x: &Value) -> String {
    pyrepr::repr_or_big(x)
}

fn cases() -> Vec<(String, Case)> {
    let mut out: Vec<(String, Case)> = vec![];
    let lands = ["none", "id", "shift", "covered"];
    let sv = |x: &str| Value::Str(x.to_string());
    let py_bool = |b: bool| if b { "True" } else { "False" };
    for value in [Value::Null, Value::Int(120), Value::Int(5000), sv("abc")] {
        for land in lands {
            let mut c = Case::new(sv("wheel"));
            c.value = Some(value.clone());
            c.land = land;
            out.push((format!("wheel/{}/{}", r(&value), land), c));
        }
    }
    for drag_to in [None, Some(POINT), Some(DRAG_TO)] {
        for pointer in [false, true] {
            for paced in [false, true] {
                for land in lands {
                    let mut c = Case::new(sv("drag"));
                    c.drag_to = drag_to;
                    c.pointer = pointer;
                    c.paced = paced;
                    c.land = land;
                    let name = match drag_to {
                        None => "none",
                        Some(p) if p == POINT => "same",
                        Some(_) => "far",
                    };
                    out.push((format!("drag/{}/ptr{}/paced{}/{}", name, i32::from(pointer), i32::from(paced), land), c));
                }
            }
        }
    }
    for point in [POINT, (0.0, 0.0)] {
        let mut c = Case::new(sv("hover"));
        c.point = point;
        out.push((format!("hover/{}", tup(point)), c));
    }
    for value in [Value::Null, sv("false"), sv("0"), sv("no"), sv("yes")] {
        for checked in [false, true] {
            for land in lands {
                for toggle in [false, true] {
                    let mut c = Case::new(sv("check"));
                    c.value = Some(value.clone());
                    c.checked = checked;
                    c.land = land;
                    c.toggle = toggle;
                    out.push((format!("check/{}/{}/{}/toggle{}", r(&value), py_bool(checked), land, i32::from(toggle)), c));
                }
            }
        }
    }
    for prevented in [Value::Bool(true), Value::Null] {
        for land in lands {
            let mut c = Case::new(sv("contextmenu"));
            c.prevented = prevented.clone();
            c.land = land;
            out.push((format!("contextmenu/{}/{}", if prevented == Value::Null { "None" } else { "True" }, land), c));
        }
    }
    for verb in ["click", "dblclick"] {
        for hold in [None, Some(0.3)] {
            for land in lands {
                let mut c = Case::new(sv(verb));
                c.hold = hold;
                c.land = land;
                out.push((format!("{}/{}/{}", verb, hold.map_or("None".to_string(), f), land), c));
            }
        }
    }
    {
        let mut c = Case::new(sv("click"));
        c.hold = Some(0.4);
        c.land = "id";
        c.dialog_on_pump = Some(1);
        out.push(("click/hold-dialog".to_string(), c));
    }
    out.push(("scroll".to_string(), Case::new(sv("scroll"))));
    for value in [Some(sv("Enter")), Some(sv("a")), Some(sv("zz")), Some(sv("Control+a")), None, Some(sv(""))] {
        for secret in [false, true] {
            for hold in [None, Some(0.2)] {
                let mut c = Case::new(sv("press"));
                c.value = value.clone();
                c.secret = secret;
                c.hold = hold;
                c.track_dict = true;
                out.push((format!("press/{}/secret{}/hold{}", r(&value.clone().unwrap_or(Value::Null)), i32::from(secret), hold.map_or("None".to_string(), f)), c));
            }
        }
    }
    {
        let mut c = Case::new(sv("press"));
        c.value = Some(sv("Enter"));
        c.hold = Some(0.5);
        c.dialog_on_pump = Some(1);
        out.push(("press/hold-dialog".to_string(), c));
        let mut c = Case::new(sv("press"));
        c.value = Some(sv("Enter"));
        c.hold = Some(0.9);
        out.push(("press/hold-repeat".to_string(), c));
    }
    for secret in [false, true] {
        for track in ["none", "dict"] {
            for credential in [false, true] {
                let mut c = Case::new(sv("clear"));
                c.secret = secret;
                c.track_dict = track == "dict";
                c.credential = credential;
                c.value_now = "hunter2".to_string();
                out.push((format!("clear/secret{}/{}/cred{}", i32::from(secret), track, i32::from(credential)), c));
            }
        }
    }
    for value in [Some(sv("b")), None] {
        for took in [true, false] {
            let mut c = Case::new(sv("select"));
            c.value = value.clone();
            c.took = took;
            out.push((format!("select/{}/{}", r(&value.clone().unwrap_or(Value::Null)), py_bool(took)), c));
        }
    }
    for text in [Some(sv("hi")), Some(sv("")), Some(sv("a+")), Some(sv("ab")), None, Some(Value::Int(12))] {
        for fast in [false, true] {
            for secret in [false, true] {
                for cadence in [0.0, 0.02] {
                    let mut c = Case::new(sv("type"));
                    c.value = text.clone();
                    c.fast = fast;
                    c.secret = secret;
                    c.cadence = cadence;
                    c.track_dict = true;
                    c.value_now = if text == Some(sv("ab")) { "ab".to_string() } else { String::new() };
                    out.push((format!("type/{}/fast{}/secret{}/cad{}", r(&text.clone().unwrap_or(Value::Null)), i32::from(fast), i32::from(secret), f(cadence)), c));
                }
            }
        }
    }
    {
        let mut c = Case::new(sv("type"));
        c.value = Some(sv("pw"));
        c.track_dict = true;
        c.credential = true;
        out.push(("type/credential-field".to_string(), c));
    }
    out.push(("unknown/bogus".to_string(), Case::new(sv("bogus"))));
    out.push(("unknown/none".to_string(), Case::new(Value::Null)));
    out.push(("unknown/unhashable".to_string(), Case::new(Value::List(vec![sv("wheel")]))));
    out.push(("unknown/case".to_string(), Case::new(sv("Wheel"))));
    {
        let mut c = Case::new(sv("click"));
        c.ref_ = d(vec![("role", s("button"))]);
        out.push(("stale/no-backend".to_string(), c));
        let mut c = Case::new(sv("hover"));
        c.ref_ = Value::Dict(vec![]);
        out.push(("stale/empty-ref".to_string(), c));
    }
    out
}

type Digests = BTreeMap<String, (String, i64, String)>;

fn read_golden(text: &str) -> Digests {
    let table = iris_state::json::loads(text.as_bytes()).expect("the golden parses");
    let Value::Dict(items) = table else { panic!("a dict") };
    items
        .into_iter()
        .map(|(k, v)| {
            let Value::List(row) = v else { panic!("a row") };
            let (Value::Str(a), Value::Int(n), Value::Str(b)) = (&row[0], &row[1], &row[2]) else { panic!("a row of three") };
            (k, (a.clone(), *n, b.clone()))
        })
        .collect()
}

/// How many tests the matrix is spread over (nextest runs each as its own process, so the cost of the replay is shared by the box's CPUs). A case belongs to the shard `index % SHARDS`, so every
/// case is in exactly one shard by construction, and `the_shards_cover_the_whole_matrix_and_its_run_count` holds the case set and the run count to the committed golden.
const SHARDS: usize = 8;

/// The digests this verb table produces for the cases of `shard`, and the run count.
fn replay(shard: usize) -> (Digests, i64) {
    let mut out = BTreeMap::new();
    let mut runs = 0;
    let dump = std::env::var("PERFORM_DUMP").ok();
    for (at, (id, case)) in cases().into_iter().enumerate() {
        if at % SHARDS != shard {
            continue;
        }
        let case = Rc::new(case);
        let clean = outcome(&case, None);
        if let Some(spec) = &dump {
            let mut it = spec.splitn(3, ':');
            if it.next() == Some(id.as_str()) {
                match (it.next(), it.next()) {
                    (Some(kind), Some(k)) => {
                        let kind = KINDS.iter().find(|x| **x == kind).expect("a kind");
                        println!("{}", outcome(&case, Some((kind, k.parse().expect("k")))));
                    }
                    _ => println!("{clean}"),
                }
            }
        }
        let ops = ops_of(&clean);
        let mut all_faults = String::new();
        for kind in KINDS {
            for k in 1..=ops {
                all_faults.push_str(&outcome(&case, Some((kind, k))));
                runs += 1;
            }
        }
        out.insert(id, (sha256_hex(clean.as_bytes())[..16].to_string(), ops, sha256_hex(all_faults.as_bytes())[..16].to_string()));
    }
    (out, runs)
}

/// The Done-when, one shard of it: the digests of the Python's `_perform` over the cases of this shard, replayed against THIS verb table, and held to the committed `tests/data/perform_golden.json`
/// itself (the frozen suite's own record, regenerated with its own tool after the C-10 form-control fix changed the JavaScript every receipt and readback sends; the regeneration changed the
/// digest of 176 of the 265 cases and nothing else, shown by `conformance/tools/perform_golden_js_only.py`).
fn replay_shard_equals_the_golden(shard: usize) {
    let committed = read_golden(include_str!("data/perform_golden.json"));
    let (got, runs) = replay(shard);
    assert!(!got.is_empty(), "shard {shard} holds no case: the matrix is the Python's {} cases", committed.len());
    let wrong: Vec<String> = got
        .iter()
        .filter(|(id, row)| committed.get(*id) != Some(row))
        .map(|(id, row)| format!("{id}: {row:?} (the golden: {:?})", committed.get(id)))
        .collect();
    println!("shard {shard} of {SHARDS}: {} cases, {runs} runs, {} different from the committed golden", got.len(), wrong.len());
    assert!(wrong.is_empty(), "{} case(s) differ from the committed golden:\n{}", wrong.len(), wrong.iter().take(40).cloned().collect::<Vec<_>>().join("\n"));
}

macro_rules! shard_tests {
    ($($name:ident = $k:expr),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                replay_shard_equals_the_golden($k);
            }
        )*
    };
}

shard_tests! {
    shard_0_of_8_of_the_matrix_replays_equal_to_the_committed_golden = 0,
    shard_1_of_8_of_the_matrix_replays_equal_to_the_committed_golden = 1,
    shard_2_of_8_of_the_matrix_replays_equal_to_the_committed_golden = 2,
    shard_3_of_8_of_the_matrix_replays_equal_to_the_committed_golden = 3,
    shard_4_of_8_of_the_matrix_replays_equal_to_the_committed_golden = 4,
    shard_5_of_8_of_the_matrix_replays_equal_to_the_committed_golden = 5,
    shard_6_of_8_of_the_matrix_replays_equal_to_the_committed_golden = 6,
    shard_7_of_8_of_the_matrix_replays_equal_to_the_committed_golden = 7,
}

/// What the eight shards cannot see between them: that together they are the WHOLE matrix (each case id once, the same set as the committed golden's, so no case was dropped or invented) and that the
/// matrix's run count is the Python's. A case's runs are one per (fault kind, operation number), and each shard holds its case's operation count to the golden's, so the total is the golden's.
#[test]
fn the_shards_cover_the_whole_matrix_and_its_run_count() {
    let committed = read_golden(include_str!("data/perform_golden.json"));
    let ids: Vec<String> = cases().into_iter().map(|(id, _)| id).collect();
    let mut sorted = ids.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), ids.len(), "a case id appears twice in the matrix");
    assert_eq!(ids.len(), committed.len(), "the matrix is the Python's: {} cases", committed.len());
    let golden_ids: Vec<&String> = committed.keys().collect();
    assert_eq!(sorted.iter().collect::<Vec<_>>(), golden_ids, "the matrix and the committed golden name different cases");
    for k in 0..SHARDS {
        assert!(ids.iter().enumerate().any(|(at, _)| at % SHARDS == k), "shard {k} holds no case");
    }
    let runs: i64 = committed.values().map(|(_, ops, _)| ops * KINDS.len() as i64).sum();
    assert_eq!(runs, 16_240, "the matrix's run count");
}
