//! Perception: what can an agent interact with on this page, and can it still? (`iris/observe.py`, P8-35).
//!
//! [`observe`] reads the accessibility tree, prunes it to things worth acting on, and renders a compact listing with a ref per row. [`resolve`] answers
//! the other half: is a ref an agent is holding still pointing at what it named. Everything here is shaped by measurement (`docs/gotchas/observe-and-settle.md`):
//!
//! 1. THE TREE IS ENORMOUS, so pruning and a budget are the feature. 2. AN AX NAME DOES NOT IDENTIFY A NODE (an `InlineTextBox` has no
//!    `backendDOMNodeId` at all), so a node without an id is counted and never addressed. 3. A STALE REF ANSWERS (T-22): re-reading a `backendNodeId`
//!    whose element was replaced does not raise, it returns a well-formed node with `ignored: true` and role `none`, so only comparing role and name
//!    catches it. 4. AFTER A NAVIGATION THE SAME CALL RAISES. 5. `getFullAXTree` WITH NO `frameId` RETURNS ONLY THE MAIN FRAME (T-23), so every frame is
//!    read by id and a frame that cannot be read is COUNTED AND STATED. 6. THE TREE COMES BREADTH-FIRST, so the order is rebuilt from `childIds`.
//!
//! THE THREE STATES, and the line between them is the whole product: `observed` (everything the page EXPOSES TO THE ACCESSIBILITY TREE, in every
//! frame, and it held still), `observed-partial` (iris looked and cannot claim it saw everything: an unread frame, a page still changing, a listing
//! the budget cut, an off-tree clickable, NOTHING TO ACT ON AT ALL), `observe-failed` (iris could not look at all).
//!
//! The pieces that were already ported for the settle watch (`ax`: the read, the harvest, the signature; `settle::settled_snapshot`: the watch;
//! `presence`: the row's text and the name digest) are used as they are, so a listing and a readiness wait cannot disagree about a row.

use std::time::Duration;

use iris_cdp::{codec, Browser, CdpError, Deadline, Page};
use iris_verdict::{pystr, standin, text, Value};

use crate::ax::{self, Kind, Snap};
use crate::closed;
use crate::identity::{self, Fp};
use crate::measure::py_round;
use crate::presence::{annotations, display_name, name_digest, row_line};
use crate::reach;
use crate::settle::{self, Clock, Reads};
use crate::{consts, pagejs};

/// `observe.DEFAULT_BUDGET`: the character budget of a listing's node lines.
pub const DEFAULT_BUDGET: i64 = 2000;
/// `observe.KEEP_GENERATIONS`: how many past generations of refs stay recognisable.
pub const KEEP_GENERATIONS: i64 = 8;
/// `observe.TAIL_CAP`: the most rows [`tail`] issues refs for.
pub const TAIL_CAP: usize = 64;
/// `observe._CONTEXT_MARK`: the ref column of a row shown for context.
const CONTEXT_MARK: &str = "[ctx]";
/// The timeout of `observe`'s own calls (`timeout=20.0`).
pub const TIMEOUT: f64 = 20.0;

/// `observe.RESULT_KEYS`: every key an observe result carries, on EVERY path.
pub const RESULT_KEYS: [&str; 30] = [
    "state", "arm", "session", "url", "title", "reason", "generation", "nodes", "total", "shown", "omitted", "unaddressable", "landmarks", "context", "landmarks_shown", "frames", "frames_unread",
    "frames_empty", "offtree_clickable", "offtree", "settled", "watched", "stable_for", "truncated", "budget", "listing", "blackhole", "isolation", "observation", "teardown",
];

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

fn int(n: usize) -> Value {
    Value::Int(n as i64)
}

/// `observe.result`: a full-shaped observe result. A caller reading `res["nodes"]` must not KeyError at exactly the moment the page was broken.
#[must_use]
pub fn result(state: &str, reason: &str, extra: Vec<(&str, Value)>) -> Value {
    let mut out = Value::Dict(RESULT_KEYS.iter().map(|k| ((*k).to_string(), Value::Null)).collect());
    for (k, v) in [
        ("state", s(state)),
        ("reason", s(reason)),
        ("nodes", Value::List(vec![])),
        ("total", Value::Int(0)),
        ("shown", Value::Int(0)),
        ("omitted", Value::Int(0)),
        ("unaddressable", Value::Int(0)),
        ("landmarks", Value::Int(0)),
        ("landmarks_shown", Value::Int(0)),
        ("context", Value::List(vec![])),
        // TRUE BY DEFAULT, and true of every browser the ONE-SHOT path spawns; a session overwrites it with its own policy
        ("blackhole", Value::Bool(true)),
        ("isolation", s("default")),
        ("frames_unread", Value::List(vec![])),
        ("frames_empty", Value::Int(0)),
        ("truncated", Value::Bool(false)),
        // NOT ZERO. A path that never opened a page has not taken this reading
        ("offtree_clickable", Value::Null),
        ("offtree", Value::Null),
    ] {
        out.insert(k, v);
    }
    for (k, v) in extra {
        out.insert(k, v);
    }
    iris_verdict::arms::stamp(&mut out);
    out
}

// ---------------------------------------------------------------------------------------------------------------------
// the ref table
// ---------------------------------------------------------------------------------------------------------------------

/// One addressable thing on the page, as of one generation. The name is stored WHOLE and RAW even when the listing shows a shortened, escaped one,
/// because it is half of what [`resolve`] compares.
#[derive(Clone, Debug, PartialEq)]
pub struct Ref {
    pub token: String,
    pub backend_node_id: i64,
    pub role: String,
    pub name: String,
    pub generation: i64,
    pub frame: Option<String>,
    /// The `reach.want` this ref was addressed by (P8-36's `act --offtree` mints these), `None` for every ref a listing issued. THE STAMP IS ON THE REF AND
    /// NOT ON THE DOOR: an agent holding the token can reach `act` through the ordinary `--ref` path.
    pub offtree: Option<Value>,
    /// The POINT this ref was addressed by (`act --at`), `None` for every other ref. Sticky on the ledger.
    pub pixel: Option<Value>,
    /// Where the node sat when it was listed. `None` for a ref nobody fingerprinted.
    pub fp: Option<Fp>,
    /// The locator of a node a refs diff ADOPTED, `None` for every ref a listing issued.
    pub where_: Option<Value>,
}

impl Ref {
    /// `_Ref.as_dict`: the row a caller sees. The NAME IS BOUNDED here and raw in the table (an unbounded accessible name is a real payload hazard).
    #[must_use]
    pub fn as_dict(&self) -> Value {
        let shown = display_name(&self.name);
        let mut row = vec![
            ("ref".to_string(), s(&self.token)),
            ("backend_node_id".to_string(), Value::Int(self.backend_node_id)),
            ("role".to_string(), s(&self.role)),
            ("name".to_string(), s(&shown)),
            ("name_chars".to_string(), int(standin::len(&self.name))),
            ("generation".to_string(), Value::Int(self.generation)),
            ("frame".to_string(), self.frame.as_deref().map_or(Value::Null, s)),
            ("offtree".to_string(), self.offtree.clone().unwrap_or(Value::Null)),
            ("pixel".to_string(), self.pixel.clone().unwrap_or(Value::Null)),
        ];
        if shown != self.name {
            // CUT OR ESCAPED FOR DISPLAY: the row carries a digest of the whole name, so a caller that names the whole thing finds it
            row.push(("name_digest".to_string(), s(&name_digest(&self.name))));
        }
        if self.fp == Some(Fp::Unfingerprinted) {
            // The note on the act: this ref was acted on by role and name alone
            row.push(("unfingerprinted".to_string(), Value::Bool(true)));
        }
        Value::Dict(row)
    }
}

/// The refs a session has handed out, and which generation each belongs to.
///
/// TOKENS ARE NEVER REUSED. The counter runs for the life of the session rather than restarting at `e1` on each observation: if the second observation also
/// started at `e1`, an agent still holding `e1` from the first would silently act on a DIFFERENT element and be told it worked. A monotonic counter turns that
/// into a lookup that can say "stale", which is a refusal instead of a wrong action. A generation increments on every observation and on every navigation
/// iris dispatches itself; a navigation the PAGE starts is caught by [`resolve`]'s detached and mismatch arms.
#[derive(Clone, Debug)]
pub struct RefTable {
    pub generation: i64,
    keep: i64,
    /// False for a table nobody acts through (a check's scratch table): `observe` then skips the per-node fingerprint reading.
    pub fingerprint: bool,
    next_index: i64,
    /// Insertion order, so document order within a generation.
    by_token: Vec<Ref>,
    /// The listing signature of the LAST `observe` that wrote this table, or `None`.
    pub last_signature: Option<Value>,
    /// The exact decimal text of a `--budget` past 64 bits (P8-48c stage 4): the work is done with the saturated `budget` argument, which is past every bound, and the answer prints THIS
    /// number back where the Python's unbounded integer prints it (the `budget` key, `char budget N`, `the char budget of N`). `None` for every budget that fits.
    pub budget_print: Option<String>,
}

impl Default for RefTable {
    fn default() -> Self {
        RefTable::new(KEEP_GENERATIONS, true)
    }
}

/// What a lookup of a token says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lookup {
    Current,
    StaleGeneration,
    Unknown,
}

impl Lookup {
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Lookup::Current => "current",
            Lookup::StaleGeneration => "stale-generation",
            Lookup::Unknown => "unknown",
        }
    }
}

impl RefTable {
    #[must_use]
    pub fn new(keep_generations: i64, fingerprint: bool) -> RefTable {
        RefTable { generation: 0, keep: keep_generations, fingerprint, next_index: 1, by_token: Vec::new(), last_signature: None, budget_print: None }
    }

    /// `carry_change_from`: age this table's refs when a SCRATCH reading shows the page is not the one they came from. NO CLAIM WITHOUT TWO SIGNATURES.
    pub fn carry_change_from(&mut self, scratch: &RefTable) -> bool {
        let Some(seen) = scratch.last_signature.as_ref() else { return false };
        match self.last_signature.as_ref() {
            None => return false,
            Some(mine) if mine == seen => return false,
            Some(_) => {}
        }
        self.new_generation();
        self.last_signature = Some(seen.clone());
        true
    }

    /// Start a new generation and forget the ones past the retention bound.
    pub fn new_generation(&mut self) -> i64 {
        self.generation += 1;
        let cutoff = self.generation - self.keep;
        if cutoff > 0 {
            self.by_token.retain(|r| r.generation > cutoff);
        }
        self.generation
    }

    /// The token [`add`](Self::add) would issue next, without issuing it: a row is built before it is known to fit the budget.
    #[must_use]
    pub fn peek_token(&self) -> String {
        format!("e{}", self.next_index)
    }

    pub fn add(&mut self, backend_node_id: i64, role: &str, name: &str, frame: Option<&str>) -> &Ref {
        let token = self.peek_token();
        self.next_index += 1;
        self.by_token.push(Ref { token, backend_node_id, role: role.to_string(), name: name.to_string(), generation: self.generation, frame: frame.map(str::to_string), offtree: None, pixel: None, fp: None, where_: None });
        self.by_token.last().expect("just pushed")
    }

    /// `RefTable.add(backend_node_id, role, name, offtree=, pixel=)`: a ref with the off-tree or pixel STAMP on it (`act --offtree`, `act --at`). THE STAMP IS ON THE REF AND NOT ON THE
    /// DOOR: an agent holding the token that comes back through `--ref` still drives a node iris could not vouch for, and `act` turns the stamp into the sticky state.
    pub fn add_stamped(&mut self, backend_node_id: Option<i64>, role: &str, name: &str, offtree: Option<Value>, pixel: Option<Value>) -> &Ref {
        let token = self.peek_token();
        self.next_index += 1;
        self.by_token.push(Ref { token, backend_node_id: backend_node_id.unwrap_or(0), role: role.to_string(), name: name.to_string(), generation: self.generation, frame: None, offtree, pixel, fp: None, where_: None });
        self.by_token.last().expect("just pushed")
    }

    /// Replace the pixel stamp of a ref (the Python's stamp is one dict that `act_at` goes on filling after the ref is minted).
    pub fn set_pixel(&mut self, token: &str, stamp: Value) {
        if let Some(r) = self.lookup_mut(token) {
            r.pixel = Some(stamp);
        }
    }

    /// Issue a copy of `r` (listed by ANOTHER table) in THIS table's current generation (P6-24): the one way a ref gets into a table without an
    /// observation. The generation is NOT started, so every token the caller already holds stays exactly as good as it was. `None` when `cap` refs are
    /// already held in the current generation.
    pub fn adopt(&mut self, r: &Ref, cap: Option<usize>) -> Option<&Ref> {
        if let Some(cap) = cap {
            if self.by_token.iter().filter(|x| x.generation == self.generation).count() >= cap {
                return None;
            }
        }
        let token = self.peek_token();
        self.next_index += 1;
        self.by_token.push(Ref { token, backend_node_id: r.backend_node_id, role: r.role.clone(), name: r.name.clone(), generation: self.generation, frame: r.frame.clone(), offtree: None, pixel: None, fp: r.fp.clone(), where_: None });
        self.by_token.last()
    }

    /// Every ref this table still holds, oldest first: a READ of what was already observed, never a new observation.
    #[must_use]
    pub fn observed(&self) -> &[Ref] {
        &self.by_token
    }

    /// `(status, ref)`: never raises and never guesses. An unknown token is one this session never issued or has aged out.
    #[must_use]
    pub fn lookup(&self, token: &str) -> (Lookup, Option<&Ref>) {
        match self.by_token.iter().find(|r| r.token == token) {
            None => (Lookup::Unknown, None),
            Some(r) if r.generation != self.generation => (Lookup::StaleGeneration, Some(r)),
            Some(r) => (Lookup::Current, Some(r)),
        }
    }

    fn lookup_mut(&mut self, token: &str) -> Option<&mut Ref> {
        self.by_token.iter_mut().find(|r| r.token == token)
    }

    /// Record where a node a refs diff ADOPTED sat among its role-and-name twins (P6-24 review): without it an act on that id logs no locator and `flow.save` drops the step.
    pub fn set_where(&mut self, token: &str, locator: Value) {
        if let Some(r) = self.lookup_mut(token) {
            r.where_ = Some(locator);
        }
    }

    /// The ref this table holds under `token`, whatever its generation.
    #[must_use]
    pub fn get(&self, token: &str) -> Option<&Ref> {
        self.by_token.iter().find(|r| r.token == token)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the read
// ---------------------------------------------------------------------------------------------------------------------

/// A `BrowserError`'s message as the Python prints it.
fn words(e: &CdpError) -> String {
    match e {
        CdpError::Refused(m) => m.clone(),
        other => crate::oneshot::py_message(other),
    }
}

fn secs(t: f64) -> Deadline {
    Deadline::after(Duration::from_secs_f64(t.max(0.0)))
}

/// `observe._where`: the page's url and title in one round trip, never a raise for either. `Err` is a probe that could not be made.
fn where_(b: &Browser, page: &Page, timeout: f64) -> Result<(Option<String>, Option<String>), CdpError> {
    let raw = closed::probe_top(b, page, pagejs::observe_where(), timeout)?;
    let Value::Str(raw) = raw else { return Ok((None, None)) };
    match iris_state::json::loads_probe(raw.as_bytes()) {
        Ok(Value::List(pair)) if pair.len() == 2 => {
            let get = |v: &Value| match v {
                Value::Str(x) => Some(x.clone()),
                _ => None,
            };
            Ok((get(&pair[0]), get(&pair[1])))
        }
        _ => Ok((None, None)),
    }
}

/// The reads the settle watch makes, over the accessibility tree alone: `observe` has no content digest and no canvas.
struct AxReads<'a> {
    b: &'a Browser,
    page: &'a Page,
}

impl Reads for AxReads<'_> {
    fn ax_enable(&mut self) -> Result<(), String> {
        self.b.call(Some(&self.page.session), "Accessibility.enable", codec::dict(vec![]), secs(TIMEOUT)).map(|_| ()).map_err(|e| words(&e))
    }
    fn ax_snapshot(&mut self) -> Result<Snap, String> {
        ax::snapshot(self.b, self.page, TIMEOUT).map_err(|e| words(&e))
    }
    fn digest(&mut self) -> Option<String> {
        None
    }
    fn canvas_paint(&mut self) -> Option<Vec<i64>> {
        None
    }
    fn release(&mut self) {}
}

/// `observe.observe(b, refs, budget, timeout, settle, want)`: what can be acted on right now. Never fails on CDP.
///
/// A page iris could not fully read must NEVER render as a page with nothing on it: "0 actionable nodes" is a claim about the page, and iris only gets to
/// make it after actually looking at all of it and watching it hold still.
pub fn observe(b: &Browser, page: &Page, refs: &mut RefTable, budget: i64, timeout: f64, settle: f64, want: Option<&dyn Fn(&str, &str) -> bool>, clock: &dyn Clock) -> Value {
    refs.new_generation();
    // THE BASELINE a later check compares against, cleared first so a read that fails leaves none rather than the signature of a page iris is no longer
    // looking at
    refs.last_signature = None;
    let failed = |why: &str, generation: i64| result("observe-failed", &format!("could not read the accessibility tree, so iris does not know what is on this page: {why}"), vec![("generation", Value::Int(generation))]);
    let (url, title) = match where_(b, page, timeout) {
        Ok(w) => w,
        Err(e) => return failed(&words(&e), refs.generation),
    };
    if let Err(e) = b.call(Some(&page.session), &crate::seam::cdp_method("observe", "Accessibility.enable"), codec::dict(vec![]), secs(timeout)) {
        return failed(&words(&e), refs.generation);
    }
    let mut reads = AxReads { b, page };
    let watch = match settle::settled_snapshot(&mut reads, clock, settle) {
        Ok(w) => w,
        Err(why) => return failed(&why, refs.generation),
    };
    // TAKEN AFTER THE WATCH, so it describes the same page the listing does
    let offtree = reach::read(b, page, timeout);
    refs.last_signature = Some(ax::signature(&watch.snap));
    let mut res = render(&watch.snap, refs, budget, url.as_deref(), title.as_deref(), watch.settled, watch.watched, watch.stable_for, offtree, want);
    if refs.fingerprint {
        let missed = fingerprint(b, page, refs, &watch.snap, timeout);
        if missed > 0 {
            res.insert("unfingerprinted", Value::Int(missed as i64));
            let listing = res.get("listing").and_then(Value::as_str).unwrap_or("").to_string();
            res.insert(
                "listing",
                Value::Str(format!("{listing}; {missed} ref(s) not fingerprinted (iris could not read where they sit in time), so an act on one re-reads its role and name alone")),
            );
        }
    }
    res
}

/// `observe._fingerprint`: record, on every ref this observation just issued, where its node sits (P6-35). One reading for the whole listing, taken right
/// after the render so it describes the page the listing did. A node whose (role, name) the listing repeats is the one a keyless re-render can hand to
/// another row, so only those (and nodes in a marked row) keep the row-text digest. A frame ref is not read. A reading that fails (or runs past
/// `identity::DEADLINE`, one deadline for the whole phase) leaves [`Fp::Unfingerprinted`]. Returns how many refs were left that way.
fn fingerprint(b: &Browser, page: &Page, refs: &mut RefTable, snap: &Snap, timeout: f64) -> usize {
    let generation = refs.generation;
    let mut mine: Vec<(String, i64, String, String)> = refs
        .by_token
        .iter()
        .filter(|r| r.generation == generation && r.offtree.is_none() && r.pixel.is_none() && r.frame.is_none())
        .map(|r| (r.token.clone(), r.backend_node_id, r.role.clone(), r.name.clone()))
        .collect();
    if mine.is_empty() {
        return 0;
    }
    let mut counts: Vec<((String, String), usize)> = Vec::new();
    for n in snap.harvested.iter().filter(|n| n.kind == Kind::Actionable) {
        let key = (n.role.clone().unwrap_or_default(), n.name.clone());
        match counts.iter_mut().find(|(k, _)| *k == key) {
            Some(slot) => slot.1 += 1,
            None => counts.push((key, 1)),
        }
    }
    mine.sort_by_key(|m| m.1);
    let repeated: Vec<bool> = mine.iter().map(|(_, _, role, name)| counts.iter().find(|(k, _)| k.0 == *role && k.1 == *name).is_some_and(|(_, c)| *c > 1)).collect();
    let ids: Vec<i64> = mine.iter().map(|m| m.1).collect();
    let read = identity::read(b, page, &ids, None, Some(&repeated), timeout, Some(identity::DEADLINE));
    let mut missed = 0;
    for (((token, ..), row), rep) in mine.iter().zip(&read.rows).zip(&repeated) {
        let fp = identity::keep(row.as_ref(), *rep);
        if fp == Fp::Unfingerprinted {
            missed += 1;
        }
        if let Some(r) = refs.lookup_mut(token) {
            r.fp = Some(fp);
        }
    }
    missed
}

/// `observe.fingerprint_some(b, table, chosen)`: fingerprint just the refs `chosen` (tokens of `table`'s current generation), as `observe` does for every ref it issues (P6-24). A
/// scratch table is read with `fingerprint = false` (a whole-listing pass costs 0.15 s at 300 controls and 1.2 s at 1,200, on every act), and the few refs that become the caller's are
/// fingerprinted here, by the same reader and the same rule: only a node whose role and name the listing REPEATS keeps its row-text digest, and a frame, off-tree or pixel ref is not read.
/// Returns how many were left unfingerprinted.
pub fn fingerprint_some(b: &Browser, page: &Page, table: &mut RefTable, chosen: &[String], timeout: f64) -> usize {
    let generation = table.generation;
    let mut counts: Vec<((String, String), usize)> = Vec::new();
    for r in table.by_token.iter().filter(|r| r.generation == generation && r.offtree.is_none() && r.pixel.is_none()) {
        let key = (r.role.clone(), r.name.clone());
        match counts.iter_mut().find(|(k, _)| *k == key) {
            Some(slot) => slot.1 += 1,
            None => counts.push((key, 1)),
        }
    }
    let mut mine: Vec<(String, i64, String, String)> = chosen
        .iter()
        .filter_map(|t| table.get(t))
        .filter(|r| r.offtree.is_none() && r.pixel.is_none() && r.frame.is_none())
        .map(|r| (r.token.clone(), r.backend_node_id, r.role.clone(), r.name.clone()))
        .collect();
    if mine.is_empty() {
        return 0;
    }
    mine.sort_by_key(|m| m.1);
    let repeated: Vec<bool> = mine.iter().map(|(_, _, role, name)| counts.iter().find(|(k, _)| k.0 == *role && k.1 == *name).is_some_and(|(_, c)| *c > 1)).collect();
    let ids: Vec<i64> = mine.iter().map(|m| m.1).collect();
    let read = identity::read(b, page, &ids, None, Some(&repeated), timeout, Some(identity::DEADLINE));
    let mut missed = 0;
    for (((token, ..), row), rep) in mine.iter().zip(&read.rows).zip(&repeated) {
        let fp = identity::keep(row.as_ref(), *rep);
        if fp == Fp::Unfingerprinted {
            missed += 1;
        }
        if let Some(r) = table.lookup_mut(token) {
            r.fp = Some(fp);
        }
    }
    missed
}

/// `observe._tail`: the rows past the char budget's cut that `want` accepts, in document order. `{"rows": [...], "total": <all that matched>, "capped":
/// <total > len(rows)>}`. The rows are issued refs in `refs` (after every listed row, so no listed token moves) and are NEVER in `nodes` or in the listing text.
fn tail(snap: &Snap, cut: usize, refs: &mut RefTable, want: &dyn Fn(&str, &str) -> bool) -> Value {
    let (mut rows, mut total) = (Vec::new(), 0_usize);
    for n in &snap.harvested[cut..] {
        if n.kind != Kind::Actionable {
            continue;
        }
        let role = n.role.as_deref().unwrap_or("");
        if !want(role, &n.name) {
            continue;
        }
        total += 1;
        if rows.len() < TAIL_CAP {
            let backend = n.backend.unwrap_or_default();
            rows.push(refs.add(backend, role, &n.name, n.frame.as_deref()).as_dict());
        }
    }
    let capped = total > rows.len();
    Value::Dict(vec![("rows".to_string(), Value::List(rows)), ("total".to_string(), int(total)), ("capped".to_string(), Value::Bool(capped))])
}

/// `observe._render`: turn pruned nodes into rows, refs, and an always-stated count.
#[allow(clippy::too_many_arguments)]
fn render(snap: &Snap, refs: &mut RefTable, budget: i64, url: Option<&str>, title: Option<&str>, settled: bool, watched: f64, stable_for: f64, offtree: Option<Value>, want: Option<&dyn Fn(&str, &str) -> bool>) -> Value {
    let actionable = snap.harvested.iter().filter(|n| n.kind == Kind::Actionable).count();
    let landmarks: Vec<&ax::Node> = snap.harvested.iter().filter(|n| n.kind == Kind::Landmark).collect();
    // (role, name) for every landmark row, SHOWN OR NOT: whether a heading exists must not change because the listing ran out of characters
    let context_rows: Vec<Value> = landmarks
        .iter()
        .map(|n| {
            Value::Dict(vec![
                ("role".to_string(), n.role.as_deref().map_or(Value::Null, s)),
                ("name".to_string(), s(&display_name(&n.name))),
                ("name_digest".to_string(), s(&name_digest(&n.name))),
            ])
        })
        .collect();
    let unaddressable = snap.harvested.iter().filter(|n| n.kind == Kind::Unaddressable).count();

    let mut lines: Vec<String> = Vec::new();
    let mut rows: Vec<Value> = Vec::new();
    let (mut used, mut shown, mut landmarks_shown) = (0_i64, 0_usize, 0_usize);
    let mut seen_frames: Vec<&str> = Vec::new();
    let mut cut: Option<usize> = None;
    for (position, n) in snap.harvested.iter().enumerate() {
        if !matches!(n.kind, Kind::Landmark | Kind::Actionable) {
            continue;
        }
        let role = n.role.as_deref().unwrap_or("");
        let fid = n.frame.as_deref();
        let mut prelude: Vec<String> = Vec::new();
        if let Some(f) = fid {
            if !seen_frames.contains(&f) {
                // An agent has to know a control lives in a frame: it is a different document. Keyed by frame ID rather than url
                prelude.push(format!(
                    "--- frame: {} [{}]",
                    text::bounded_listing(&iris_verdict::userinfo::mask_address(n.frame_url.as_deref().unwrap_or("None")), text::URL_LIMIT).as_str(),
                    text::bounded_listing(f, text::FILE_LIMIT).as_str()
                ));
            }
        }
        // MARKED, not merely ref-less: a blank ref column is a difference an agent has to notice and infer
        let line = if n.kind == Kind::Landmark { row_line(CONTEXT_MARK, role, &n.name, &[], false) } else { row_line(&format!("[{}]", refs.peek_token()), role, &n.name, &annotations(role, n), true) };
        let cost = prelude.iter().map(|p| pystr::len(p) as i64 + 1).sum::<i64>() + pystr::len(&line) as i64 + 1;
        if used + cost > budget {
            // Stop at the first row that does not fit rather than skipping it and trying the next: a listing with a hole in document order is one an agent
            // cannot reason about
            cut = Some(position);
            break;
        }
        if let Some(f) = fid {
            if !seen_frames.contains(&f) {
                seen_frames.push(f);
            }
        }
        lines.extend(prelude);
        lines.push(line);
        used += cost;
        if n.kind == Kind::Landmark {
            landmarks_shown += 1;
        } else {
            // Committed only now that the row is known to have been shown, so a token always corresponds to a line the agent actually saw
            rows.push(refs.add(n.backend.unwrap_or_default(), role, &n.name, fid).as_dict());
            shown += 1;
        }
    }

    let omitted = actionable - shown;
    let landmarks_omitted = landmarks.len() - landmarks_shown;
    let tail_value = match (want, cut) {
        (Some(w), Some(c)) if omitted > 0 => Some(tail(snap, c, refs, w)),
        _ => None,
    };
    let header = format!(
        "url: {}   title: {}",
        match url.filter(|u| !u.is_empty()) {
            Some(u) => text::bounded_listing(&iris_verdict::userinfo::mask_address(u), text::URL_LIMIT).into_string(),
            None => "(unknown)".to_string(),
        },
        match title.filter(|t| !t.is_empty()) {
            Some(t) => format!("\"{}\"", text::bounded_listing(t, text::TITLE_LIMIT).as_str()),
            None => "(none)".to_string(),
        }
    );
    let budget_text = refs.budget_print.clone().unwrap_or_else(|| budget.to_string());
    let mut summary = format!("{actionable} actionable node(s), {shown} shown, {omitted} omitted (char budget {budget_text})");
    if !landmarks.is_empty() {
        if landmarks_omitted == 0 {
            summary.push_str(&format!("; {} landmark(s)", landmarks.len()));
        } else {
            summary.push_str(&format!("; {} landmark(s), {landmarks_shown} shown", landmarks.len()));
        }
    }
    if unaddressable > 0 {
        summary.push_str(&format!("; {unaddressable} actionable node(s) had no backendDOMNodeId and cannot be addressed"));
    }
    match snap.frames {
        None => summary.push_str("; frame count UNKNOWN, only the main document was read"),
        Some(f) if f > 1 => {
            summary.push_str(&format!("; {f} frame(s), {} unread", snap.unread.len()));
            if snap.empty > 0 {
                summary.push_str(&format!(", {} empty (an analytics or tag-manager frame looks like this, and so does one that has not navigated yet)", snap.empty));
            }
        }
        Some(_) => {}
    }
    let offtree_clickable = reach::count(offtree.as_ref());
    let offtree_note = reach::summary(offtree.as_ref());
    if !offtree_note.is_empty() {
        summary.push_str("; ");
        summary.push_str(&offtree_note);
    }
    if settled {
        // How long iris actually watched, always, because settling early is the normal case. BOTH numbers, because they answer different questions: `watched`
        // is how long iris looked, `stable_for` is how long the page had been unchanged when it answered
        summary.push_str(&format!("; unchanged for {:.1}s after watching {:.1}s", stable_for, watched));
    } else {
        summary.push_str("; PAGE NEVER HELD STILL, this listing may already be out of date");
    }
    let mut parts = vec![header];
    parts.extend(lines);
    parts.push(summary);
    let listing = parts.join("\n");

    // `state` and `truncated` answer the SAME question, so they are computed from the same list. Whatever makes a listing less than the page goes in here,
    // budget included.
    let mut incomplete: Vec<String> = Vec::new();
    if omitted > 0 || landmarks_omitted > 0 {
        incomplete.push(format!("the char budget of {budget_text} cut the listing short ({omitted} actionable and {landmarks_omitted} landmark row(s) omitted)"));
    }
    if !snap.unread.is_empty() {
        incomplete.push(format!("{} frame(s) could not be read ({})", snap.unread.len(), snap.unread.join(", ")));
    }
    if snap.frames.is_none() {
        incomplete.push("iris could not enumerate this page's frames, so anything inside an iframe is unseen".to_string());
    }
    if offtree_clickable.is_some_and(|n| n != 0) || reach::incomplete(offtree.as_ref()) {
        // THE COMPLETENESS CLAIM IS WHAT THIS TAKES AWAY: iris is not wrong about the tree, it is silent about everything outside it
        incomplete.push(offtree_note.clone());
    } else if offtree.is_none() {
        // A READING IRIS COULD NOT TAKE IS NOT A CLEAN ONE
        incomplete.push("iris could not read this page's DOM, so it cannot say whether there are clickable nodes outside the accessibility tree".to_string());
    }
    if !settled {
        incomplete.push("the page was still changing when iris stopped looking, so this listing may already be wrong".to_string());
    }
    if actionable == 0 {
        // ZERO ACTIONABLE NODES IS NEVER A PASS: iris cannot tell a page that has nothing on it from one that has not finished putting something on it
        incomplete.push(
            "iris found nothing to act on after watching for the whole settle budget, and it cannot tell a page with no controls from one that had not finished rendering; raise --settle if this app is slow to mount"
                .to_string(),
        );
    }
    let mut tail_value = tail_value;
    if let Some(t) = tail_value.as_mut() {
        // Whether anything BUT the char budget makes this listing less than the page
        let budget_cut = omitted > 0 || landmarks_omitted > 0;
        t.insert("others", Value::Bool(incomplete.len() > usize::from(budget_cut)));
    }
    let state = if incomplete.is_empty() { "observed" } else { "observed-partial" };
    let reason = if incomplete.is_empty() { format!("read the accessibility tree at generation {}", refs.generation) } else { format!("iris looked but cannot claim it saw everything: {}", incomplete.join("; ")) };
    // THE TITLE FIELD IS THE PAGE'S TEXT TOO (S-06): the header line above prints it, and the field travels the same pipe, so it is escaped and bounded the
    // same way. `url` is DATA (a caller navigates with it) and stays whole.
    let mut extra: Vec<(&str, Value)> = vec![
        ("url", url.map_or(Value::Null, s)),
        ("title", title.map_or(Value::Null, |t| s(text::bounded_listing(t, text::TITLE_LIMIT).as_str()))),
        ("generation", Value::Int(refs.generation)),
        ("nodes", Value::List(rows)),
        ("total", int(actionable)),
        ("shown", int(shown)),
        ("omitted", int(omitted)),
        ("unaddressable", int(unaddressable)),
        ("landmarks", int(landmarks.len())),
        ("context", Value::List(context_rows)),
        ("landmarks_shown", int(landmarks_shown)),
        ("frames", snap.frames.map_or(Value::Null, int)),
        ("offtree_clickable", offtree_clickable.map_or(Value::Null, Value::Int)),
        ("offtree", offtree.unwrap_or(Value::Null)),
        ("frames_unread", Value::List(snap.unread.iter().map(|u| s(u)).collect())),
        ("frames_empty", int(snap.empty)),
        ("settled", Value::Bool(settled)),
        ("watched", Value::Float(py_round(watched, 2))),
        ("stable_for", Value::Float(py_round(stable_for, 2))),
        ("truncated", Value::Bool(!incomplete.is_empty())),
        ("budget", refs.budget_print.as_deref().and_then(Value::int_from_decimal).unwrap_or(Value::Int(budget))),
        ("listing", s(&listing)),
    ];
    if let Some(t) = tail_value {
        extra.push(("tail", t));
    }
    result(state, &reason, extra)
}

// ---------------------------------------------------------------------------------------------------------------------
// resolve
// ---------------------------------------------------------------------------------------------------------------------

/// `observe._resolved`: bounded, like `as_dict`: an accessible name is unbounded page content.
fn resolved(state: &str, reason: String, r: Option<&Ref>, live_role: Option<&str>, live_name: Option<&str>) -> Value {
    Value::Dict(vec![
        ("state".to_string(), s(state)),
        ("reason".to_string(), Value::Str(reason)),
        ("ref".to_string(), r.map_or(Value::Null, Ref::as_dict)),
        ("live_role".to_string(), live_role.map_or(Value::Null, s)),
        ("live_name".to_string(), live_name.map_or(Value::Null, |n| s(&display_name(n)))),
    ])
}

/// `observe.resolve(b, refs, token, timeout)`: is the element this ref named still there, and still itself? Returns `{"state", "reason", "ref",
/// "live_role", "live_name"}`; only `current` means the ref still points at what it named.
///
/// The measured trap, and the reason this is not a try/except around one call (T-22): re-reading a `backendNodeId` whose element was REPLACED does not
/// raise. It returns a node carrying the id that was asked for, with `ignored: true` and role `none`. So a comparison of role and name is the only thing
/// standing between an agent and a click dispatched at a detached node, reported as a success. A navigation raises instead ("Frame is detached"), which
/// is the easy half. No `frameId` is passed: a `backendNodeId` from a CHILD frame resolves through the main session.
#[must_use]
pub fn resolve(b: &Browser, page: &Page, refs: &RefTable, token: &str, timeout: f64) -> Value {
    let (status, found) = refs.lookup(token);
    if status != Lookup::Current {
        let reason = match found {
            Some(r) => format!("ref {} was issued at generation {} and the page is now at generation {}, so it may name a different element", pystr::str_repr(token), r.generation, refs.generation),
            None => format!("iris never issued a ref {} in this session, or it has aged out; observe again to get current refs", pystr::str_repr(token)),
        };
        return resolved(status.word(), reason, found, None, None);
    }
    let Some(r) = found else { return resolved("unknown", String::new(), None, None, None) };
    if let Some(want) = &r.offtree {
        // AN OFF-TREE REF IS RE-CHECKED BY THE INSTRUMENT THAT FOUND IT, and the accessibility tree is not that instrument (every off-tree node answers `generic` and an
        // empty name, so the arm below would pass while proving nothing). `reach.reidentify` re-runs the whole sweep and requires the want to land on this same backendNodeId,
        // which is strictly more than role and name prove: it also re-asserts the node is still a counted candidate, so a page somebody has since FIXED refuses rather than
        // being driven through a door it no longer needs.
        let out = crate::reach::reidentify(b, page, r.backend_node_id, want, timeout);
        let state = out.get("state").and_then(Value::as_str).unwrap_or("resolve-failed").to_string();
        let reason = out.get("reason").and_then(Value::as_str).unwrap_or("").to_string();
        // `live_role` / `live_name` ONLY on the arm that earned them: filling them from the STORED ref on a refusal would state what iris just said it could no longer confirm
        if state != "current" {
            return resolved(&state, reason, Some(r), None, None);
        }
        return resolved("current", reason, Some(r), Some(&r.role), Some(&r.name));
    }
    let part = b.call(
        Some(&page.session),
        "Accessibility.getPartialAXTree",
        codec::dict(vec![("backendNodeId", Value::Int(r.backend_node_id)), ("fetchRelatives", Value::Bool(false))]),
        secs(timeout),
    );
    let part = match part {
        Ok(p) => p,
        Err(e) => {
            return resolved(
                "stale-detached",
                format!("the element behind ref {} can no longer be read, which is what a navigation looks like from here: {}", pystr::str_repr(token), words(&e)),
                Some(r),
                None,
                None,
            );
        }
    };
    let live = match part.get("nodes") {
        Some(Value::List(nodes)) => nodes.iter().find(|n| matches!(n, Value::Dict(_))),
        _ => None,
    };
    let Some(live) = live else {
        return resolved("resolve-failed", format!("the browser returned no node for ref {}, so iris cannot say whether it is still there", pystr::str_repr(token)), Some(r), None, None);
    };
    if ax::truthy(live.get("ignored")) {
        return resolved("stale-detached", format!("the element behind ref {} is no longer rendered, so it was removed or replaced since it was observed", pystr::str_repr(token)), Some(r), None, None);
    }
    let live_role = ax::role_of(live);
    let live_name = ax::name_of(live);
    if live_role.as_deref() != Some(r.role.as_str()) || live_name != r.name {
        return resolved(
            "stale-mismatch",
            format!(
                "ref {} named {} \"{}\" and that node is now {} \"{}\", so acting on it would act on something else",
                pystr::str_repr(token),
                r.role,
                display_name(&r.name),
                live_role.as_deref().unwrap_or("None"),
                display_name(&live_name)
            ),
            Some(r),
            live_role.as_deref(),
            Some(&live_name),
        );
    }
    if let Some(Fp::Print(stored)) = &r.fp {
        // THE REUSED NODE (P6-35). Role and name are equal, which is all a keyless re-render leaves: the Delete buttons were kept and the row labels beside
        // them rewritten. So the node is asked where it sits NOW, by the same reader that recorded it
        let hops = [stored.get("h").and_then(|h| if let Value::Int(n) = h { Some(*n) } else { None })];
        let want = [!matches!(stored.get("d"), None | Some(Value::Null))];
        let read = identity::read(b, page, &[r.backend_node_id], Some(&hops), Some(&want), timeout, None);
        let now = read.rows.into_iter().next().flatten();
        if let Some(why) = identity::differs(stored, now.as_ref()) {
            return resolved(
                "stale-context",
                format!(
                    "ref {} still reads {} \"{}\" but {}, so acting on it would act on another row than the one listed",
                    pystr::str_repr(token),
                    r.role,
                    display_name(&r.name),
                    text::listing(&why).as_str()
                ),
                Some(r),
                live_role.as_deref(),
                Some(&live_name),
            );
        }
    }
    if r.fp == Some(Fp::Unfingerprinted) {
        return resolved(
            "current",
            format!(
                "ref {} still names {} \"{}\" (iris could not read where it sat when it was listed, so only its role and name were re-read)",
                pystr::str_repr(token),
                r.role,
                display_name(&r.name)
            ),
            Some(r),
            live_role.as_deref(),
            Some(&live_name),
        );
    }
    resolved("current", format!("ref {} still names {} \"{}\"", pystr::str_repr(token), r.role, display_name(&r.name)), Some(r), live_role.as_deref(), Some(&live_name))
}

/// The settle budget as `cmd_observe` hands it on (`args.settle`), the same clamp the sampler applies.
#[must_use]
pub fn settle_of(settle: f64) -> f64 {
    settle::sane_settle(settle)
}

/// `observe.DEFAULT_SETTLE`.
pub const DEFAULT_SETTLE: f64 = consts::OBSERVE_DEFAULT_SETTLE;

#[cfg(test)]
mod tests {
    use super::*;

    fn node(role: &str, name: &str, backend: Option<i64>) -> ax::Node {
        ax::Node { kind: Kind::Actionable, role: Some(role.to_string()), name: name.to_string(), backend, frame: None, disabled: false, checked: None, value: None, frame_url: None }
    }

    #[test]
    fn tokens_are_never_reused_and_a_past_generation_is_stale_then_unknown() {
        let mut t = RefTable::default();
        t.new_generation();
        let a = t.add(10, "button", "Save", None).token.clone();
        assert_eq!(a, "e1");
        assert_eq!(t.lookup("e1").0, Lookup::Current);
        t.new_generation();
        assert_eq!(t.lookup("e1").0, Lookup::StaleGeneration);
        assert_eq!(t.add(11, "button", "Save", None).token, "e2", "the counter runs for the life of the table");
        for _ in 0..KEEP_GENERATIONS {
            t.new_generation();
        }
        assert_eq!(t.lookup("e1").0, Lookup::Unknown, "past the retention bound a token is unknown, never reused");
        assert_eq!(t.peek_token(), "e3");
    }

    #[test]
    fn adopting_a_ref_keeps_the_generation_and_the_fingerprint_and_honours_the_cap() {
        let mut a = RefTable::default();
        a.new_generation();
        a.add(1, "link", "Home", None);
        let mut listed = a.observed()[0].clone();
        listed.fp = Some(Fp::Unfingerprinted);
        let mut b = RefTable::default();
        b.new_generation();
        let got = b.adopt(&listed, Some(1)).unwrap().clone();
        assert_eq!((got.token.as_str(), got.generation), ("e1", 1));
        assert_eq!(got.fp, Some(Fp::Unfingerprinted));
        assert!(b.adopt(&listed, Some(1)).is_none(), "a cap of one refs held in this generation");
        assert_eq!(b.generation, 1, "adopting starts no generation");
    }

    #[test]
    fn a_long_or_escaped_name_carries_a_digest_and_an_unfingerprinted_ref_says_so() {
        let mut t = RefTable::default();
        t.new_generation();
        let long = "x".repeat(100);
        t.add(1, "button", &long, None);
        t.add(2, "button", "plain", None);
        let rows: Vec<Value> = t.observed().iter().map(Ref::as_dict).collect();
        assert!(rows[0].get("name_digest").is_some());
        assert_eq!(rows[0].get("name_chars"), Some(&Value::Int(100)));
        assert!(rows[1].get("name_digest").is_none());
        let mut r = t.observed()[1].clone();
        r.fp = Some(Fp::Unfingerprinted);
        assert_eq!(r.as_dict().get("unfingerprinted"), Some(&Value::Bool(true)));
        let keys: Vec<&str> = match rows[1].clone() {
            Value::Dict(d) => d.into_iter().map(|(k, _)| Box::leak(k.into_boxed_str()) as &str).collect(),
            _ => vec![],
        };
        assert_eq!(keys, ["ref", "backend_node_id", "role", "name", "name_chars", "generation", "frame", "offtree", "pixel"]);
    }

    #[test]
    fn a_scratch_reading_ages_the_refs_only_when_two_signatures_differ() {
        let mut mine = RefTable::default();
        let mut scratch = RefTable::default();
        assert!(!mine.carry_change_from(&scratch), "no signature on either side claims nothing");
        scratch.last_signature = Some(Value::Int(1));
        assert!(!mine.carry_change_from(&scratch), "a table with no baseline has nothing stale");
        mine.last_signature = Some(Value::Int(1));
        assert!(!mine.carry_change_from(&scratch), "equal signatures prove nothing");
        scratch.last_signature = Some(Value::Int(2));
        assert!(mine.carry_change_from(&scratch));
        assert_eq!((mine.generation, mine.last_signature.clone()), (1, Some(Value::Int(2))));
    }

    #[test]
    fn a_result_carries_every_key_in_the_order_the_python_does_and_is_stamped() {
        let r = result("observe-failed", "x", vec![("generation", Value::Int(3))]);
        let Value::Dict(items) = &r else { panic!() };
        let keys: Vec<&str> = items.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, RESULT_KEYS);
        assert_eq!(r.get("generation"), Some(&Value::Int(3)));
        assert_eq!(r.get("blackhole"), Some(&Value::Bool(true)));
        assert!(r.get("arm").is_some());
        let _ = node("button", "x", Some(1));
    }
}
