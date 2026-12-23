//! A receipt: who the page says received the mouse event iris dispatched (`iris/receipt.py`, P6-02, P8-36).
//!
//! `Input.dispatchMouseEvent` answers "sent", never "received". A capture-phase listener on the element's OWN window, armed just before the press and removed after, reports
//! each trusted event it sees BY CALLING A BINDING that lives in iris's isolated world (`executionContextName`), so the report arrives over the pipe at the instant the page
//! makes it and survives a click that navigates. THREE ANSWERS, and the third is not rounded up: `on_target` is `true`, `false` (`received_by` names who got it) or `null`
//! (iris's listener saw nothing: iris cannot say, which is NOT a pass). The listener's channel is held by nothing the page can name: a per-arm nonce, a name taken off
//! `window`, a Symbol key for the disarm; `parse` believes a report only when it carries the nonce.

use iris_verdict::{pystr, text, Value};

use super::readbacks::on_element;
use super::{vs, Drive, Raise, R};
use crate::act::gate::on_page;
use crate::{pagejs, pydict};

/// `receipt.WAIT`: how long to wait for the page's reports after the dispatch.
pub const WAIT: f64 = 0.3;
const POLL: f64 = 0.02;
const KNOWN_TYPES: [&str; 6] = ["pointerdown", "mousedown", "mouseup", "contextmenu", "mousemove", "wheel"];

/// Where a receipt's functions run: on the element (`this` is the node) or on the page with no element (a point).
#[derive(Clone, Copy, Debug)]
pub enum Target {
    Element { backend_node_id: i64, timeout: f64 },
    Point { timeout: f64 },
}

/// `receipt.JUDGED[kind]`: the event types the kind judges, and whether only the first counts.
fn judged_of(kind: &str) -> (Vec<&'static str>, bool) {
    match kind {
        "press" | "contextmenu" => (vec!["pointerdown"], false),
        "hover" => (vec!["mousemove"], true),
        "wheel" => (vec!["wheel"], true),
        other => panic!("no receipt for {other}"),
    }
}

/// `receipt.RECORDED.get(kind, ())`: reported with the receipt and never judged.
fn recorded_of(kind: &str) -> Vec<&'static str> {
    match kind {
        "press" => vec!["mousedown", "mouseup"],
        "contextmenu" => vec!["mousedown", "mouseup", "contextmenu"],
        _ => vec![],
    }
}

/// `receipt.Receipt`: arm, let iris dispatch, then [`Receipt::collect`]. Use [`with_receipt`] so it always disarms.
pub struct Receipt {
    target: Target,
    kind: String,
    judged: Vec<&'static str>,
    first_only: bool,
    types: Vec<&'static str>,
    settle: Vec<&'static str>,
    want: Vec<(String, i64)>,
    expect: Option<Value>,
    name: String,
    nonce: String,
    bound: bool,
    armed: bool,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl Receipt {
    /// `Receipt(b, call, kind, want=, expect=)`. `want` None is one of each judged type. The two `os.urandom` reads are in the Python's order (name, then nonce).
    pub fn new(d: &mut dyn Drive, target: Target, kind: &str, want: Option<Vec<(String, i64)>>, expect: Option<Value>) -> Receipt {
        let (judged, first_only) = judged_of(kind);
        let mut types = judged.clone();
        for t in recorded_of(kind) {
            if !judged.contains(&t) {
                types.push(t);
            }
        }
        let settle = recorded_of(kind).into_iter().filter(|t| *t == "mouseup" || *t == "contextmenu").collect();
        let want = want.unwrap_or_else(|| judged.iter().map(|t| ((*t).to_string(), 1)).collect());
        let name = format!("iris_rcpt_{}", hex(&d.urandom(6)));
        let nonce = hex(&d.urandom(8));
        Receipt { target, kind: kind.to_string(), judged, first_only, types, settle, want, expect, name, nonce, bound: false, armed: false }
    }

    fn run(&self, d: &mut dyn Drive, function: &str, args: &[Value]) -> R<Value> {
        match self.target {
            Target::Element { backend_node_id, timeout } => on_element(d, backend_node_id, function, timeout, Some(args), false),
            Target::Point { timeout } => on_page(d, function, &Value::List(args.to_vec()), timeout),
        }
    }

    /// `Receipt.__enter__`: the binding in iris's world and nowhere else, then the listener. A failure here disarms what was done and raises.
    pub fn enter(&mut self, d: &mut dyn Drive) -> R<()> {
        let armed = (|| -> R<()> {
            d.call("Runtime.addBinding", Some(pydict! {"name" => vs(&self.name), "executionContextName" => vs(iris_cdp::worlds::WORLD_NAME)}), None, &[])?;
            self.bound = true;
            let types = Value::List(self.types.iter().map(|t| vs(t)).collect());
            let args = [vs(&self.name), vs(&self.nonce), types, self.expect.clone().unwrap_or(Value::Null), Value::Bool(self.kind == "wheel")];
            let armed = self.run(d, &pagejs::receipt_arm(), &args)?;
            if !(matches!(&armed, Value::Dict(_)) && is_truthy(armed.get("armed"))) {
                return Err(Raise::browser("iris could not arm the press listener on the page"));
            }
            self.armed = true;
            Ok(())
        })();
        if let Err(mut e) = armed {
            self.exit(d, Some(&mut e))?;
            return Err(e);
        }
        Ok(())
    }

    /// `Receipt.__exit__`: hand the dialog the receipt the listener had reported (the only evidence the press landed before the page blocked), then disarm and remove the
    /// binding, BEST EFFORT both (a press that navigated has destroyed the realm the listener lived in).
    pub fn exit(&mut self, d: &mut dyn Drive, raised: Option<&mut Raise>) -> R<()> {
        if let Some(Raise::Dialog { receipt, .. }) = raised {
            if self.armed && receipt.is_none() {
                *receipt = self.collect(d).ok();
            }
        }
        if self.armed {
            match self.run(d, receipt_disarm(), &[vs(&self.name)]) {
                Ok(_) => {}
                Err(e) if e.is_browser_error() || matches!(e, Raise::ValueError(_)) => {}
                Err(e) => return Err(e),
            }
            self.armed = false;
        }
        if self.bound {
            match d.call("Runtime.removeBinding", Some(pydict! {"name" => vs(&self.name)}), None, &[]) {
                Ok(_) => {}
                Err(e) if e.is_browser_error() => {}
                Err(e) => return Err(e),
            }
            self.bound = false;
        }
        Ok(())
    }

    fn events(&self, d: &mut dyn Drive) -> Vec<Event> {
        d.binding_calls(&self.name).iter().filter_map(|p| self.parse(p)).collect()
    }

    /// `Receipt._parse`: `nonce|type|hit|name`, or `None` for anything that is not the listener's own (a report without this arm's nonce is dropped, never believed).
    fn parse(&self, payload: &str) -> Option<Event> {
        let parts: Vec<&str> = payload.splitn(4, '|').collect();
        if parts.len() != 4 || parts[0] != self.nonce {
            return None;
        }
        let (kind, hit, by) = (parts[1], parts[2], parts[3]);
        if !KNOWN_TYPES.contains(&kind) || (hit != "0" && hit != "1") {
            return None;
        }
        Some(Event { kind: kind.to_string(), hit: hit == "1", by: pystr::unquote(by) })
    }

    fn satisfied(&self, events: &[Event]) -> bool {
        self.want.iter().all(|(t, n)| events.iter().filter(|e| &e.kind == t).count() as i64 >= *n)
    }

    fn settled(&self, events: &[Event]) -> bool {
        self.settle.iter().all(|t| events.iter().any(|e| e.kind == *t))
    }

    /// `Receipt.collect`: the receipt as a dict, waiting a bounded moment for it. Never raises (but a `KeyboardInterrupt`).
    pub fn collect(&self, d: &mut dyn Drive) -> R<Value> {
        let end = d.monotonic() + WAIT;
        let mut events = self.events(d);
        while !(self.satisfied(&events) && self.settled(&events)) && d.monotonic() < end {
            let left = (end - d.monotonic()).max(0.0);
            match d.pump(POLL.min(left), false, false) {
                Ok(()) => {}
                Err(e) if e.is_browser_error() => break,
                Err(e) => return Err(e),
            }
            events = self.events(d);
        }
        let mut judged: Vec<&Event> = events.iter().filter(|e| self.judged.contains(&e.kind.as_str())).collect();
        if self.first_only {
            judged.truncate(1);
        }
        let (on_target, by) = if judged.is_empty() {
            (Value::Null, None)
        } else {
            let misses: Vec<&&Event> = judged.iter().filter(|e| !e.hit).collect();
            let by = misses.first().map_or(judged[0], |m| **m).by.clone();
            (Value::Bool(misses.is_empty()), Some(by))
        };
        let flat = |s: &str| vs(text::flat(s, Some(60), false).as_str());
        Ok(pydict! {
            "on_target" => on_target,
            "received_by" => by.as_deref().map_or(Value::Null, flat),
            "judged" => Value::List(self.judged.iter().map(|t| vs(t)).collect()),
            "events" => Value::List(events.iter().map(|e| pydict! {"type" => vs(&e.kind), "hit" => Value::Bool(e.hit), "by" => flat(&e.by)}).collect()),
            "pressed" => Value::List(events.iter().map(|e| vs(&e.kind)).collect()),
        })
    }
}

fn receipt_disarm() -> &'static str {
    pagejs::receipt_disarm()
}

fn is_truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Int(n)) => *n != 0,
        Some(Value::Float(f)) => *f != 0.0,
        Some(Value::Str(s)) => !s.is_empty(),
        Some(Value::List(l)) => !l.is_empty(),
        Some(Value::Dict(d)) => !d.is_empty(),
        Some(Value::BigInt(_)) => true,
    }
}

struct Event {
    kind: String,
    hit: bool,
    by: String,
}

/// `with Receipt(...) as rc:` around `body`: the receipt is armed first, and ALWAYS disarmed (`__exit__` runs on every way out, and a dialog the body raised is handed the
/// receipt).
pub fn with_receipt<T>(
    d: &mut dyn Drive,
    target: Target,
    kind: &str,
    want: Option<Vec<(String, i64)>>,
    expect: Option<Value>,
    body: impl FnOnce(&mut dyn Drive, &Receipt) -> R<T>,
) -> R<T> {
    let mut rc = Receipt::new(d, target, kind, want, expect);
    rc.enter(d)?;
    let mut out = body(d, &rc);
    rc.exit(d, out.as_mut().err())?;
    out
}

/// `receipt.note(receipt, verb)`: the sentence a step reason carries when the receipt is not a hit. "" when it is one.
#[must_use]
pub fn note(receipt: &Value, verb: &str) -> String {
    let Value::Dict(_) = receipt else { return String::new() };
    if receipt.get("on_target") == Some(&Value::Bool(true)) {
        return String::new();
    }
    let got = receipt.get("received_by").and_then(Value::as_str);
    let judged: Vec<&str> = match receipt.get("judged") {
        Some(Value::List(l)) => l.iter().filter_map(Value::as_str).collect(),
        _ => vec![],
    };
    let kinds = if judged.is_empty() { "event".to_string() } else { judged.join("/") };
    if receipt.get("on_target") == Some(&Value::Bool(false)) {
        let released: Vec<&Value> = match receipt.get("events") {
            Some(Value::List(l)) => l.iter().filter(|e| e.get("type").and_then(Value::as_str) == Some("mouseup")).collect(),
            _ => vec![],
        };
        let what = match verb {
            "contextmenu" => "right-clicked",
            "hover" => "hovered",
            "wheel" => "scrolled over",
            _ => "pressed",
        };
        return format!(
            "; the {verb} was dispatched and the page received its {kinds} on {}, NOT on the target, so the target was never {what}. Something sat between iris's gate and the press (a cover that mounted after the last check), and whatever was under it may have been the thing pressed{}",
            got.filter(|g| !g.is_empty()).unwrap_or("something else"),
            released.first().map_or(String::new(), |r| format!("; the release went to {}", iris_script::pyrepr::str_of(r.get("by").unwrap_or(&Value::Null))))
        );
    }
    format!("; the {verb} was dispatched and iris's listener saw no {kinds} reach the page, so it cannot say the target received it (a handler registered earlier on window that stops propagation, a plugin or embedded content that takes its own input, or a press that navigated before it was reported)")
}
