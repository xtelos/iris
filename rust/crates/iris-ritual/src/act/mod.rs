//! ACTING (`iris/actions*.py`, `iris/receipt.py`, `iris/pointer.py` with `humanize` off; P8-36): the thirteen verbs, one at a time.
//!
//! **The shape.** Every verb is written against [`Drive`], the browser as the act sees it (the frozen Python's `Browser` surface that `actions_*.py` touches:
//! `call`, a probe in iris's world, `pump`, the binding reports, the held input, the clock). One implementation drives a real Chrome ([`real::RealDrive`], over
//! the pipe and the isolated world); the other is a recording stand-in (`tests/perform_golden.rs`), which is how the frozen `tests/perform_golden.json`, a digest
//! of every CDP call, return value and side effect of the Python's `_perform` over 265 cases and 16,505 fault runs, replays equal against THIS verb table.
//! Because that digest hashes the clock reads too (each `time.monotonic()` of the Python's fake advances a virtual clock), a verb here reads the clock through
//! [`Drive`] in the Python's order and as many times, and a fault is raised as the Python's exception class with its message.
//!
//! **What is native from the CLI (T-25).** An act needs a live session and only the process that holds the CDP pipe can drive it, so `iris act` from a shell
//! answers the registry's refusal (`no-such-session`, `refused:not-live-here`), decided from argv and the registry alone (`iris::act_cli`). The verbs themselves
//! are driven by a held session: the tests here, and the MCP server (P8-40), which stays Python until then. `act --steps` (the batch runner) is `crate::batch` (P8-37), over these doors; the `dialog` verb is `dialogs::answer_dialog`.

pub mod acts;
pub mod at;
pub mod dialogs;
pub mod effect;
pub mod doors;
pub mod hold;
pub mod hooks;
pub mod humanize;
pub mod offtree;
pub mod input;
pub mod pacing;
pub mod pointer;
pub mod pixel;
pub mod gate;
pub mod glide;
pub mod pyrandom;
pub mod readbacks;
pub mod real;
pub mod receipt;
pub mod steps;
pub mod verbs;
pub mod vocab;

use iris_verdict::Value;

/// A point in CSS pixels.
pub type Pt = (f64, f64);

/// What an operation of a verb can raise, as the Python's exception classes. `Browser` is `BrowserError` (and `CdpTimeout`, its subclass), `Dialog` is
/// `DialogOpen`, `ValueError` is a `ValueError` (a number the caller chose), `Interrupt` is `KeyboardInterrupt` (a `BaseException`: only a `finally` sees it).
#[derive(Clone, Debug, PartialEq)]
pub enum Raise {
    /// `BrowserError`; `timeout` is `CdpTimeout`.
    Browser { timeout: bool, message: String },
    /// `DialogOpen(dialog)`, with the receipt the listener had reported when it interrupted a pointer verb (`DialogOpen.receipt`).
    Dialog { dialog: Value, receipt: Option<Value> },
    /// `_Refusal`: something iris knows exactly, with a state of its own.
    Refusal { state: String, reason: String, detail: Option<Value> },
    /// `_UnknownKey`.
    UnknownKey(String),
    /// `_ReleaseFailed`: a hold finished and its release did not happen.
    ReleaseFailed { record: Value, why: String },
    /// `_Covered`: the gate no longer certifies the target once the pointer is on it.
    Covered { gate: Value, at: Pt },
    /// `ValueError`.
    ValueError(String),
    /// Any other `Exception` the Python raises and nothing catches (`KeyError` for a ref with no `backend_node_id`): its class name and `str()`.
    Other { class: &'static str, message: String },
    /// `KeyboardInterrupt`.
    Interrupt,
}

/// The result of an operation of a verb.
pub type R<T> = Result<T, Raise>;

impl Raise {
    /// `BrowserError(message)`.
    #[must_use]
    pub fn browser(message: impl Into<String>) -> Raise {
        Raise::Browser { timeout: false, message: message.into() }
    }

    /// `type(exc).__name__`.
    #[must_use]
    pub fn class(&self) -> &'static str {
        match self {
            Raise::Browser { timeout: false, .. } => "BrowserError",
            Raise::Browser { timeout: true, .. } => "CdpTimeout",
            Raise::Dialog { .. } => "DialogOpen",
            Raise::Refusal { .. } => "_Refusal",
            Raise::UnknownKey(_) => "_UnknownKey",
            Raise::ReleaseFailed { .. } => "_ReleaseFailed",
            Raise::Covered { .. } => "_Covered",
            Raise::ValueError(_) => "ValueError",
            Raise::Other { class, .. } => class,
            Raise::Interrupt => "KeyboardInterrupt",
        }
    }

    /// `str(exc)`.
    #[must_use]
    pub fn message(&self) -> String {
        use iris_script::pyrepr;
        match self {
            Raise::Browser { message, .. } | Raise::UnknownKey(message) | Raise::ValueError(message) | Raise::Other { message, .. } => message.clone(),
            Raise::Dialog { dialog, .. } => format!(
                "a {} dialog is open on the page ({}) and every page-level call blocks until it is answered: answer it with the `dialog` verb (accept or dismiss)",
                pyrepr::str_of(dialog.get("type").unwrap_or(&Value::Null)),
                pyrepr::repr_or_big(dialog.get("message").unwrap_or(&Value::Null))
            ),
            Raise::Refusal { reason, .. } => reason.clone(),
            Raise::ReleaseFailed { why, .. } => why.clone(),
            Raise::Covered { gate, .. } => match gate.get("reason") {
                Some(Value::Str(s)) => s.clone(),
                Some(other) => pyrepr::str_of(other),
                None => "None".to_string(),
            },
            Raise::Interrupt => String::new(),
        }
    }

    /// Is this a `BrowserError` (a `DialogOpen` and a `CdpTimeout` included): what `except _browser.BrowserError` catches.
    #[must_use]
    pub fn is_browser_error(&self) -> bool {
        matches!(self, Raise::Browser { .. } | Raise::Dialog { .. })
    }

    /// Is this an `Exception` (not a `KeyboardInterrupt`): what `except Exception` catches.
    #[must_use]
    pub fn is_exception(&self) -> bool {
        !matches!(self, Raise::Interrupt)
    }
}

/// How a navigation the browser was asked for did not end in a loaded document (`Browser.navigate`'s three exceptions, each carrying the sentence the Python's `str(exc)` gives).
#[derive(Clone, Debug, PartialEq)]
pub enum NavFail {
    /// `NoDocument`: Chrome made no document (a download, a 204, a cancelled navigation). The reason is `exc.navigation["reason"]`.
    NoDocument(String),
    /// `LoadTimeout`: the document never reached `readyState` `complete` inside the timeout.
    LoadTimeout(String),
    /// Any other `BrowserError` (a CDP timeout, an open dialog, a closed pipe).
    Browser(String),
}

/// The browser, as the act sees it. Written to the Python's `Browser` surface that `actions_*.py` and `receipt.py` use, so a verb reads the same here.
pub trait Drive {
    /// `b.call(method, params, timeout=, **kw)`: the CDP result object. `kw` are the extra keyword arguments (`session_id=`), in call order.
    fn call(&mut self, method: &str, params: Option<Value>, timeout: Option<f64>, kw: &[(&str, Value)]) -> R<Value>;

    /// `worlds.probe(b, expression, timeout=, main=)`: the value of `expression` read in iris's world (the page's with `main`). A double with no world is
    /// answered through its `evaluate`.
    fn probe(&mut self, expression: &str, timeout: f64, main: bool) -> R<Value>;

    /// `worlds.resolve_node(b, backend_node_id, timeout, main=)`: the `DOM.resolveNode` result, whose object lives in iris's world (the page's with `main`).
    fn resolve_node(&mut self, backend_node_id: i64, timeout: f64, main: bool) -> R<Value>;

    /// `b.pump(seconds, stop_when=, buffer=)`: read the pipe for `seconds`, ending early on a held dialog when `stop_when` is set.
    fn pump(&mut self, seconds: f64, stop_when: bool, buffer: bool) -> R<()>;

    /// `b.binding_calls(name)`: every payload the page has reported through the binding `name`, in arrival order.
    fn binding_calls(&mut self, name: &str) -> Vec<String>;

    /// `b.held_input`: the key or button iris pressed and could not release (a record dict), or `None`.
    fn held_input(&self) -> Option<Value>;
    /// Set or clear `b.held_input`.
    fn set_held_input(&mut self, record: Option<Value>);
    /// `b.target_id`.
    fn target_id(&self) -> Option<String>;
    /// `_browser.pending_dialog(b)`: the dialog a hold browser is waiting on (`type`, `message`, `url`, ...), or `None`.
    fn pending_dialog(&self) -> Option<Value>;

    /// `time.monotonic()`.
    fn monotonic(&mut self) -> f64;
    /// `time.time()`.
    fn time(&mut self) -> f64;
    /// `time.sleep(seconds)`.
    fn sleep(&mut self, seconds: f64);
    /// `os.urandom(n)`: the receipt's channel name and nonce. A double counts instead, so a run is a pure function of the code.
    fn urandom(&mut self, n: usize) -> Vec<u8>;

    /// The values typed into credential fields on this browser (`b._iris_typed_secrets`), for the scrub of every later step. Memory only, bounded by the caller.
    fn typed_secrets(&self) -> Vec<String> {
        Vec::new()
    }
    /// Replace the remembered values.
    fn set_typed_secrets(&mut self, _secrets: Vec<String>) {}

    /// `b.events()`: how many CDP events the shared buffer holds (a step reads from a MARK, never a wipe).
    fn events_len(&mut self) -> usize {
        0
    }
    /// `b.events()[mark:]`: the events after `mark`, oldest first (`{method, params}` dicts).
    fn events_since(&mut self, _mark: usize) -> Vec<std::sync::Arc<iris_cdp::log::EventData>> {
        Vec::new()
    }
    /// `b.dropped_event_count()`.
    fn dropped_event_count(&mut self) -> i64 {
        0
    }
    /// `_browser.dialog_mark(b)`.
    fn dialog_mark(&self) -> i64 {
        0
    }
    /// `_browser.dialogs_since(b, mark)`: copies of the dialogs seen since `mark`, oldest first.
    fn dialogs_since(&self, _mark: i64) -> Vec<Value> {
        Vec::new()
    }
    /// `signin._scrub_dialogs(b, password)`: rewrite every `message` and `url` of the browser's own dialog log through `scrub`, IN PLACE. A double has no log.
    fn scrub_dialog_log(&mut self, _scrub: &dyn Fn(&str) -> String) {}
    /// `b.download_policy == "allow"` (P7-29's opt-in save).
    fn downloads_allowed(&self) -> bool {
        false
    }

    /// `b.borrow_network()`: switch the Network domain on for a wait if nobody has. `Ok(true)` when the caller must give it back.
    ///
    /// # Errors
    /// The browser refused `Network.enable`.
    fn borrow_network(&mut self) -> R<bool> {
        Ok(false)
    }
    /// `b.return_network()`: give the domain back. Never fails.
    fn return_network(&mut self) {}
    /// `b.network_in_flight()`: requests seen started and not finished.
    fn network_in_flight(&mut self) -> usize {
        0
    }
    /// `b.network_idle_for()`: seconds with no request in flight, or `None` while one is or when the domain was never on (or the tracker lost events).
    fn network_idle_for(&mut self) -> Option<f64> {
        None
    }

    /// `b.navigate(url, timeout=)`: send the navigation and wait for the NEW document to be complete. `Ok` carries the `errorText` Chrome answered `Page.navigate` with (a refused
    /// connection and an unresolvable host set one and commit an error document, which is a document), or `None`.
    ///
    /// # Errors
    /// [`NavFail`]: no document, a load that did not finish, or the browser did not take it.
    fn navigate(&mut self, _url: &str, _timeout: f64) -> Result<Option<String>, NavFail> {
        Err(NavFail::Browser("this driver cannot navigate".to_string()))
    }

    /// `_browser.dialog_mode(b)`: `dismiss` or `hold`, or `None` for a double with no mode.
    fn dialog_mode(&self) -> Option<&'static str> {
        None
    }
    /// `b.answer_dialog(accept, text=, timeout=)`: answer the dialog a hold browser is waiting on. `text` answers a prompt and is never recorded.
    ///
    /// # Errors
    /// `BrowserError` (none open, or the browser did not take the answer).
    fn answer_dialog(&mut self, _accept: bool, _text: Option<&str>, _timeout: f64) -> R<()> {
        Err(Raise::browser("no dialog is open"))
    }
    /// `_device.settle_viewport(b)`: retry a per-call viewport a dialog kept from being cleared. `Some((tried, restored))` when it tried, `None` when nothing was stale.
    fn settle_viewport(&mut self) -> Option<bool> {
        None
    }

    /// The real browser and page behind this driver, for the readers that still take them directly (`observe::resolve`, the refs diff, the fingerprint). A double has none, and
    /// the readers then answer "could not read" exactly as the Python's do for a browser that cannot be asked.
    fn real(&self) -> Option<(&iris_cdp::Browser, &iris_cdp::Page)> {
        None
    }

    /// `_browser.gate_wants(b, kind)`: does a live take's camera ask for the extra reading `kind`? False unless a camera opted in (P8-46).
    fn gate_wants(&self, _kind: &str) -> bool {
        false
    }
    /// `_browser.note_gate(b, info)`: tell a live take's camera what a gate or focus found. Nothing comes back.
    fn note_gate(&mut self, _info: Value) {}
}

/// A dict from pairs, in the order given (a Python dict literal with distinct keys).
#[macro_export]
macro_rules! pydict {
    ($($k:expr => $v:expr),* $(,)?) => {
        ::iris_verdict::Value::Dict(vec![$(($k.to_string(), $v)),*])
    };
}

pub fn vs(s: &str) -> Value {
    Value::Str(s.to_string())
}

pub(crate) fn vf(f: f64) -> Value {
    Value::Float(f)
}

/// `[x, y]` as a Value list of floats.
pub(crate) fn vpt(p: Pt) -> Value {
    Value::List(vec![Value::Float(p.0), Value::Float(p.1)])
}

/// Python truthiness of a JSON-shaped value.
pub fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Int(n) => *n != 0,
        Value::BigInt(_) => true,
        Value::Float(f) => *f != 0.0,
        Value::Str(s) => !s.is_empty(),
        Value::List(l) => !l.is_empty(),
        Value::Dict(d) => !d.is_empty(),
    }
}

/// Python `==` of two JSON-shaped values: an `int` equals the `float` of the same value (`0 == 0.0`), so a reading of `0` and one of `0.0` are the same scroll.
pub fn py_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Int(x), Value::Float(y)) | (Value::Float(y), Value::Int(x)) => (*x as f64) == *y,
        (Value::List(x), Value::List(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| py_eq(p, q)),
        (Value::Dict(x), Value::Dict(y)) => x.len() == y.len() && x.iter().all(|(k, v)| y.iter().find(|(k2, _)| k2 == k).is_some_and(|(_, v2)| py_eq(v, v2))),
        _ => a == b,
    }
}

/// Python truthiness, for the test harness that replays the frozen golden.
#[must_use]
pub fn is_truthy(v: &Value) -> bool {
    truthy(v)
}

/// Python's `int(text)` of a string (`strip`, an optional sign, digits, single underscores between digits): for the one place a caller's `nth` arrives as text.
pub(crate) fn pacing_int(t: &str) -> Option<i64> {
    let t = t.trim_matches(iris_verdict::pystr::is_space);
    let digits = t.strip_prefix(['+', '-']).unwrap_or(t);
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') || digits.contains("__") || !digits.chars().all(|c| c.is_ascii_digit() || c == '_') {
        return None;
    }
    t.replace('_', "").parse::<i64>().ok()
}
