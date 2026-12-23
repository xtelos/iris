//! The readiness wait's page reads (`iris/presence.py` `read`, `_read_role`, `_read_text`, `_paint_reading`, `_context_nodes`; the subset of
//! `iris/observe.py` and `iris/locators.py` they stand on), P8-30.
//!
//! **WHAT IS HERE AND WHAT IS NOT.** A `--ready-*` condition is one role, one name and maybe a position, or one text (`ready::parse` refuses everything
//! else before a browser exists), read with the default (EXACT) name mode and a settle watch of 0. That closes the locator half: no name mode, no role
//! list, so no row is ever UNDECIDED, and the observe listing is read once with `settled: False`, so a listing is never `complete` and a miss is never
//! called definite. Everything else is the frozen Python's, sentence for sentence:
//!
//! * the observe LISTING (`observe._render`): the rows the 2000-character budget shows, in document order, each costing exactly what its line costs
//!   (the `--- frame:` line of a first row in a frame, the `%-6s %-10s` columns, the annotations), because "was not found among the N node(s) iris
//!   listed" names N and N is where the budget cut; the rows PAST the cut that match the locator (the tail, capped at 64, counted in full); and the
//!   `[ctx]` rows of every heading and landmark, shown or not;
//! * `locators.survey` / `resolve` for that one locator: located, ambiguous, absent, a heading or landmark that has no node in the listing;
//! * `presence._paint_reading`: any one match that PAINTS (`check visible`: `irisBoxVisible` and `irisShows` in the isolated world) is enough, at
//!   most 64 are asked, and a miss is definite only over what was asked;
//! * the painted text of the page (`assertions._evaluate("text")`): open roots through the walk, closed roots through CDP on a miss, a page whose
//!   content is all a frame blind rather than absent.
//!
//! NOT READ: the off-tree clickable count (`reach.read`). Its only effect on a listing is the sentence an INCOMPLETE listing ends in, and a role read at
//! settle 0 never uses that sentence (`presence` builds its own for an absence, and a listing the budget cut is searched past the cut). It is one more page
//! call and nothing in any reading depends on it.
//!
//! The core ([`read_role`]) takes a [`Source`], so it is held to the frozen Python's answers over a corpus of listings
//! (`tests/presence_differential.rs`) without a browser, and the live source is held to a real page (`tests/presence_real.rs`).

use std::time::{Duration, Instant};

use iris_cdp::{Browser, CdpError, Page};
use iris_script::pyrepr;
use iris_verdict::{pystr, text, Value};
use ring::digest;

use crate::ax::{self, Kind, Snap};
use crate::consts;
use crate::ready::{self, Reading, Spec};

/// `observe.DEFAULT_BUDGET`: the character budget of a listing's node lines.
const BUDGET: usize = 2000;
/// `observe.TAIL_CAP`: the rows past the cut a locator keeps.
const TAIL_CAP: usize = 64;
/// `observe.NAME_DISPLAY_CHARS`.
const NAME_DISPLAY_CHARS: usize = 80;
/// `observe._CONTEXT_MARK`.
const CONTEXT_MARK: &str = "[ctx]";
/// The roles whose `value` the listing shows (`observe._annotations`).
const VALUE_ROLES: &[&str] = &["textbox", "searchbox", "combobox", "spinbutton", "slider"];

/// `observe.name_digest`: sixteen hex characters of the SHA-256 of a name's ESCAPED text.
#[must_use]
pub fn name_digest(name: &str) -> String {
    let h = digest::digest(&digest::SHA256, text::listing(name).as_str().as_bytes());
    h.as_ref().iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// `observe._display_name`: the name as a listing shows it, escaped, bounded and honest when it was cut.
#[must_use]
pub fn display_name(name: &str) -> String {
    text::bounded_listing(name, NAME_DISPLAY_CHARS).into_string()
}

/// One row of a listing, as `RefTable.add(...).as_dict()` (a node, with a ref) or a `[ctx]` row (a heading or landmark, none) gives it.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub role: String,
    /// The display name (escaped, cut at 80).
    pub name: String,
    /// A digest of the WHOLE name when the display form is not it (always, for a `[ctx]` row).
    pub digest: Option<String>,
    /// A listed or tail row carries a ref; a `[ctx]` row never does.
    pub has_ref: bool,
    pub backend: Option<i64>,
}

impl Row {
    fn of_node(role: &str, name: &str, backend: Option<i64>) -> Row {
        let shown = display_name(name);
        let digest = (shown != name).then(|| name_digest(name));
        Row { role: role.to_string(), name: shown, digest, has_ref: true, backend }
    }

    fn of_context(role: &str, name: &str, backend: Option<i64>) -> Row {
        Row { role: role.to_string(), name: display_name(name), digest: Some(name_digest(name)), has_ref: false, backend }
    }
}

/// `locators._is_named` (exact mode, the only one a readiness condition has): a row that kept only a cut or escaped display name carries a digest of the
/// whole one and is compared by it; a LISTED node is also its own display name; a row with no digest compares the name itself.
fn is_named(row: &Row, want: &str) -> bool {
    match &row.digest {
        Some(d) => *d == name_digest(want) || (row.has_ref && row.name == want),
        None => row.name == want,
    }
}

/// What the observe listing keeps for a locator (`observe.observe(want=...)`'s `nodes`, `tail`, `context`, `omitted`, `budget`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Seen {
    pub nodes: Vec<Row>,
    pub tail: Option<Tail>,
    pub context: Vec<Row>,
    pub omitted: usize,
    pub budget: usize,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Tail {
    pub rows: Vec<Row>,
    /// Every row past the cut that matched, however many were kept.
    pub total: usize,
}

/// `observe._annotations`.
pub(crate) fn annotations(role: &str, n: &ax::Node) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(v) = &n.value {
        if VALUE_ROLES.contains(&role) {
            out.push(format!("value=\"{}\"", display_name(&pyrepr::str_of(v))));
        }
    }
    if n.disabled {
        out.push("disabled".to_string());
    }
    match &n.checked {
        Some(Value::Str(c)) if c == "true" => out.push("checked".to_string()),
        Some(Value::Str(c)) if c == "mixed" => out.push("checked=mixed".to_string()),
        _ => {}
    }
    out
}

/// `observe._row`: one listing line, always one line.
pub(crate) fn row_line(prefix: &str, role: &str, name: &str, extras: &[String], nameless_matters: bool) -> String {
    let mut parts = vec![format!("{prefix:<6} {role:<10}")];
    if !name.is_empty() {
        parts.push(format!("\"{}\"", display_name(name)));
    } else if nameless_matters {
        parts.push("(no accessible name)".to_string());
    }
    parts.extend(extras.iter().cloned());
    parts.join(" ").trim_end().to_string()
}

/// `observe._render` for what a locator reads of it: the rows the budget shows, the tail past the cut that `want` accepts, and every `[ctx]` row.
#[must_use]
pub fn render(snap: &Snap, budget: usize, want: &dyn Fn(&str, &str) -> bool) -> Seen {
    let actionable = snap.harvested.iter().filter(|n| n.kind == Kind::Actionable).count();
    let context: Vec<Row> = snap.harvested.iter().filter(|n| n.kind == Kind::Landmark).map(|n| Row::of_context(n.role.as_deref().unwrap_or(""), &n.name, n.backend)).collect();
    let (mut used, mut shown, mut next_index) = (0_usize, 0_usize, 1_usize);
    let mut seen_frames: Vec<&str> = Vec::new();
    let mut nodes = Vec::new();
    let mut cut = None;
    for (position, n) in snap.harvested.iter().enumerate() {
        if !matches!(n.kind, Kind::Landmark | Kind::Actionable) {
            continue;
        }
        let role = n.role.as_deref().unwrap_or("");
        let mut prelude = None;
        if let Some(fid) = n.frame.as_deref() {
            if !seen_frames.contains(&fid) {
                prelude = Some(format!("--- frame: {} [{}]", text::bounded_listing(&iris_verdict::userinfo::mask_address(n.frame_url.as_deref().unwrap_or("None")), text::URL_LIMIT).as_str(), text::bounded_listing(fid, text::FILE_LIMIT).as_str()));
            }
        }
        let line = if n.kind == Kind::Landmark {
            row_line(CONTEXT_MARK, role, &n.name, &[], false)
        } else {
            row_line(&format!("[e{next_index}]"), role, &n.name, &annotations(role, n), true)
        };
        let cost = prelude.as_ref().map_or(0, |p| pystr::len(p) + 1) + pystr::len(&line) + 1;
        if used + cost > budget {
            cut = Some(position);
            break;
        }
        if let Some(fid) = n.frame.as_deref() {
            if !seen_frames.contains(&fid) {
                seen_frames.push(fid);
            }
        }
        used += cost;
        if n.kind == Kind::Actionable {
            nodes.push(Row::of_node(role, &n.name, n.backend));
            shown += 1;
            next_index += 1;
        }
    }
    let omitted = actionable - shown;
    let tail = match (cut, omitted) {
        (Some(cut), o) if o > 0 => {
            let (mut rows, mut total) = (Vec::new(), 0);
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
                    rows.push(Row::of_node(role, &n.name, n.backend));
                }
            }
            Some(Tail { rows, total })
        }
        _ => None,
    };
    Seen { nodes, tail, context, omitted, budget }
}

/// `locators._wanted` in exact mode: would a node past the budget's cut be a match? Judged by building the row the listing WOULD have shown for it.
fn wanted<'a>(role: &'a str, name: &'a str) -> impl Fn(&str, &str) -> bool + 'a {
    move |got_role: &str, got_name: &str| got_role == role && is_named(&Row::of_node(got_role, got_name, None), name)
}

/// `observe._frames` and the rest of one read, as a locator asks them of a page. The live one is [`Live`]; a test supplies listings.
pub trait Source {
    /// The listing's read (`observe.observe`: where, `Accessibility.enable`, `_snapshot`). `Err` is the reason it could not read.
    ///
    /// # Errors
    /// The page could not be read: the sentence the Python's `observe-failed` carries after its colon.
    fn observe(&mut self) -> Result<Snap, String>;
    /// `_snapshot` alone, as `_context_nodes` takes it. `Err` is an exception the reading wraps.
    ///
    /// # Errors
    /// The page could not be read.
    fn context(&mut self) -> Result<Snap, String>;
    /// `check visible` of one node: does it paint? `Err` is a node iris could not ask.
    ///
    /// # Errors
    /// The node could not be read.
    fn paints(&mut self, backend: i64) -> Result<bool, String>;
}

/// `locators.describe` for a one-role exact locator.
fn locator_sentence(role: &str, name: &str, nth: Option<i64>) -> String {
    let base = format!("{role} \"{}\"", display_name(name));
    nth.map_or(base.clone(), |n| format!("{base} (nth={n})"))
}

fn unmatched(what: &str, listed: usize) -> Reading {
    // `complete` is False on EVERY path of a settle-0 read: the listing is never `observed` (the page "never held still") and `tail["others"]` is true
    Reading::new(false, &format!("{what} was not found among the {listed} node(s) iris listed, and that listing was incomplete, so iris cannot say it is absent"), Some(false), Some(0))
}

/// `presence._paint_reading`: ask the nodes whether any paints, and say what was and was not asked.
fn paint_reading(src: &mut dyn Source, what: &str, nodes: &[Option<i64>], total: usize, timeout: f64, nth: Option<i64>, listing_complete: bool) -> Reading {
    let cap = usize::try_from(consts::READY_MAX_RENDER_CHECKS).unwrap_or(64);
    let asked = &nodes[..nodes.len().min(cap)];
    let stop = Instant::now() + Duration::from_secs_f64(timeout.max(0.0));
    let mut unread = 0_usize;
    let total_i = i64::try_from(total).unwrap_or(i64::MAX);
    for node in asked {
        let Some(backend) = (*node).filter(|_| Instant::now() <= stop) else {
            unread += 1;
            continue;
        };
        // a node iris could not ask is unread; one it asked and that did not paint is simply not visible
        match src.paints(backend) {
            Ok(true) => {
                let many = if total < 2 || nth.is_some() { String::new() } else { format!(" ({total} match it)") };
                return Reading::new(true, &format!("{what} is present and rendered{many}"), None, Some(total_i));
            }
            Ok(false) => {}
            Err(_) => unread += 1,
        }
    }
    if unread > 0 {
        return Reading::new(false, &format!("{what} is on the page and iris could not read whether {unread} of the {} match(es) it asked about paint", asked.len()), Some(false), Some(total_i));
    }
    if nth.is_some() {
        return Reading::new(false, &format!("{what} is present but not rendered (the match at that position, of {total})"), Some(listing_complete), Some(total_i));
    }
    if asked.len() < total {
        return Reading::new(
            false,
            &format!("{what} is present but none of the first {} of {total} match(es) were visible, and iris did not ask about the other {}, so it cannot say none paints", asked.len(), total - asked.len()),
            Some(false),
            Some(total_i),
        );
    }
    Reading::new(false, &format!("{what} is present but not rendered ({total} match(es), none visible)"), Some(listing_complete), Some(total_i))
}

/// `presence._context_nodes`: the backend ids of every heading or landmark this locator names, in document order, and whether the read was whole.
fn context_nodes(src: &mut dyn Source, role: &str, name: &str) -> Result<(Vec<Option<i64>>, bool), String> {
    let snap = src.context()?;
    let want = name_digest(name);
    let nodes = snap
        .harvested
        .iter()
        .filter(|n| n.kind == Kind::Landmark && n.role.as_deref() == Some(role) && Row::of_context(role, &n.name, n.backend).digest.as_deref() == Some(want.as_str()))
        .map(|n| n.backend)
        .collect();
    Ok((nodes, snap.frames.is_some() && snap.unread.is_empty()))
}

/// `presence._read_role` for a role and name (one role, exact mode, no settle), over a [`Source`].
pub fn read_role(src: &mut dyn Source, role: &str, name: &str, nth: Option<i64>, timeout: f64) -> Reading {
    let what = ready::describe(&Spec::Role { role: role.to_string(), name: name.to_string(), nth });
    let sentence = locator_sentence(role, name, nth);
    let want = wanted(role, name);
    let snap = match src.observe() {
        Ok(s) => s,
        Err(exc) => {
            return Reading::new(
                false,
                &format!("iris could not decide whether {what} is on the page: iris could not read the page, so it cannot say whether {sentence} is on it: could not read the accessibility tree, so iris does not know what is on this page: {exc}"),
                Some(false),
                Some(0),
            );
        }
    };
    let seen = render(&snap, BUDGET, &want);
    // `locators.survey`: every match of the locator on this one reading, the listed controls then the rows searched past the cut, and the `[ctx]` rows
    let listed: Vec<&Row> = seen.nodes.iter().filter(|r| r.role == role && is_named(r, name)).collect();
    let tail_rows: Vec<&Row> = seen.tail.iter().flat_map(|t| t.rows.iter()).filter(|r| r.role == role && is_named(r, name)).collect();
    let ctx = seen.context.iter().filter(|r| r.role == role && is_named(r, name)).count();
    let found: Vec<&Row> = listed.iter().chain(tail_rows.iter()).copied().collect();
    let nodes_total = listed.len() + seen.tail.as_ref().map_or(0, |t| t.total);
    let total = nodes_total + ctx;
    let total_i = i64::try_from(total).unwrap_or(i64::MAX);
    let listed_n = seen.nodes.len();
    let backends = |rows: &[&Row]| rows.iter().map(|r| r.backend).collect::<Vec<_>>();
    if found.is_empty() {
        if ctx > 0 {
            // A HEADING OR LANDMARK: present in the tree, with no node in the listing. Find its node and ask whether it paints.
            let (nodes, complete) = match context_nodes(src, role, name) {
                Ok(x) => x,
                Err(e) => return raised(&what, "BrowserError", &e),
            };
            let mut nodes = nodes;
            let all = nodes.len();
            if let Some(n) = nth {
                if usize::try_from(n).map_or(true, |n| n >= all) {
                    let more = if complete { "" } else { ", and part of the page could not be read, so iris cannot say it is absent" };
                    return Reading::new(false, &format!("{what}: the page has {all} such heading or landmark(s), fewer than that position{more}"), Some(complete), Some(i64::try_from(all).unwrap_or(i64::MAX)));
                }
                nodes = vec![nodes[usize::try_from(n).unwrap_or(0)]];
            }
            if nodes.is_empty() {
                return Reading::new(false, &format!("{what} is in the accessibility tree but iris could not find its node to ask whether it paints"), Some(false), Some(0));
            }
            return paint_reading(src, &what, &nodes, all, timeout, nth, complete);
        }
        return unmatched(&what, listed_n);
    }
    if ctx > 0 && nth.is_some() {
        // unreachable for ONE role (a role is a control or a landmark, never both); kept as the Python's own sentence
        let n = nth.unwrap_or(0);
        return Reading::new(
            false,
            &format!("iris could not decide whether {what} is on the page: {sentence} matches {nodes_total} control(s) and {ctx} heading or landmark(s), and iris cannot order the two kinds in the document, so it cannot say which is at position {n}. Name one kind of role."),
            Some(false),
            Some(total_i),
        );
    }
    if let Some(n) = nth {
        let at = usize::try_from(n).ok().filter(|n| *n < found.len());
        if let Some(i) = at {
            return paint_reading(src, &what, &[found[i].backend], total, timeout, nth, true);
        }
        // `total` is exact even when the issued rows are capped, so a position at or past it is a real miss; one inside it that the tail did not keep is not
        if seen.tail.is_some() && usize::try_from(n).is_ok_and(|n| n < total) {
            let unseen = match &seen.tail {
                Some(t) => format!("its search past the {}-character budget stopped after {} matching rows", seen.budget, t.rows.len()),
                None => String::new(),
            };
            return Reading::new(
                false,
                &format!("iris could not decide whether {what} is on the page: the listing is incomplete: {sentence} asks for the match at position {n}, iris found {}, and {unseen} so the one it meant may be among them", found.len()),
                Some(false),
                Some(i64::try_from(found.len()).unwrap_or(i64::MAX)),
            );
        }
        return unmatched(&what, listed_n);
    }
    // no position: one match is that node, several are every one of them (a readiness condition acts on nothing, so two matches are not blind)
    paint_reading(src, &what, &backends(&found), total, timeout, None, true)
}

fn raised(what: &str, kind: &str, why: &str) -> Reading {
    Reading::new(false, &format!("iris could not evaluate {what}: {kind}: {}", text::flat(why, Some(160), false).as_str()), Some(false), None)
}

// ---------------------------------------------------------------------------------------------------------------- the live page

/// A real page behind a [`Source`].
pub struct Live<'a> {
    pub b: &'a Browser,
    pub page: &'a Page,
    pub timeout: f64,
}

fn said(e: &CdpError, timeout: f64) -> String {
    match e {
        CdpError::Refused(_) => ax::py_text(e),
        other => crate::oneshot::failure_text(other, Duration::from_secs_f64(timeout.max(0.0))),
    }
}

impl Source for Live<'_> {
    fn observe(&mut self) -> Result<Snap, String> {
        // `_where`, then `Accessibility.enable`, then the snapshot: a page that cannot answer the first says so before the tree is asked
        crate::closed::probe_top(self.b, self.page, "JSON.stringify([location.href, document.title])", self.timeout).map_err(|e| said(&e, self.timeout))?;
        self.b.call(Some(&self.page.session), "Accessibility.enable", iris_cdp::codec::dict(vec![]), ax::secs(self.timeout)).map_err(|e| said(&e, self.timeout))?;
        ax::snapshot(self.b, self.page, self.timeout).map_err(|e| said(&e, self.timeout))
    }

    fn context(&mut self) -> Result<Snap, String> {
        ax::snapshot(self.b, self.page, self.timeout).map_err(|e| said(&e, self.timeout))
    }

    fn paints(&mut self, backend: i64) -> Result<bool, String> {
        let state = crate::measure::call_on(self.b, self.page, backend, None, &crate::scripts::element_state(), &[], self.timeout).map_err(|e| format!("{e:?}"))?;
        Ok(ax::truthy(state.get("visible")))
    }
}

/// `presence.read`: ONE reading of the readiness predicate. Never raises a page error: every failure to look is unmet, with its reason.
pub fn read(b: &Browser, page: &Page, spec: &Spec, timeout: f64) -> Reading {
    match spec {
        Spec::Role { role, name, nth } => read_role(&mut Live { b, page, timeout }, role, name, *nth, timeout),
        Spec::Text(t) => read_text(b, page, t, timeout),
    }
}

/// `assertions._evaluate("text")` with no locator, as `presence._read_text` reads it: the page's painted text, open shadow roots included, closed ones
/// through CDP on a miss, and a page whose content is all in a frame (or all in a root iris could not enter) blind and never absent.
fn read_text(b: &Browser, page: &Page, want: &str, timeout: f64) -> Reading {
    let what = ready::describe(&Spec::Text(want.to_string()));
    let blind = |why: &str| Reading::new(false, &format!("iris could not decide whether {what} is on the page: {why}"), Some(false), None);
    let visible = crate::scripts::visible_text();
    let mut got = match crate::closed::probe_top(b, page, &visible, timeout) {
        Ok(Value::Str(s)) => s,
        Ok(_) => String::new(),
        Err(e) => return raised(&what, if matches!(e, CdpError::DialogOpen { .. }) { "DialogOpen" } else { "BrowserError" }, &said(&e, timeout)),
    };
    let mut closed_summary: Option<Value> = None;
    if !got.contains(want) {
        // THE OPEN ROOTS MISSED, SO ASK THE CLOSED ONES: a closed root is hidden from the page's script and not from CDP
        let mut roots = crate::closed::discover(b, page);
        if !roots.object_ids.is_empty() {
            match crate::closed::evaluate_with(b, page, &visible, Some(&roots), timeout) {
                Ok(v) => {
                    if let Value::Str(more) = v {
                        got = more;
                    } else {
                        got = String::new();
                    }
                }
                Err(e @ CdpError::DialogOpen { .. }) => {
                    roots.release(b, page);
                    return raised(&what, "DialogOpen", &said(&e, timeout));
                }
                Err(e) => roots.mark_unreadable(&format!("the read threw: {}", crate::closed::first_line(&e.to_string()))),
            }
        }
        let summary = roots.summary();
        roots.release(b, page);
        let clause = crate::closed::clause(Some(&summary));
        closed_summary = Some(summary);
        if !got.contains(want) && !clause.is_empty() {
            return blind(&format!(
                "the page's visible text ({} chars) does not contain {} and it {clause}, so iris cannot say whether it is on the page",
                pystr::len(&got),
                pyrepr::str_repr(text::listing(want).as_str())
            ));
        }
    }
    if !got.contains(want) && got.is_empty() {
        if let Some(why) = frames_only(b, page, closed_summary.as_ref()) {
            return blind(&format!("the page has no visible text of its own and {why}, so iris cannot say whether {} is on it", pyrepr::str_repr(text::listing(want).as_str())));
        }
    }
    if got.contains(want) {
        Reading::new(true, &format!("{what} is in the page's painted text"), None, None)
    } else {
        Reading::new(false, &format!("{what} is not in the page's painted text ({} chars read)", pystr::len(&got)), Some(true), None)
    }
}

/// `assertions._frames_only`: why this page's own content cannot be said to be empty, or `None` when it can (or the read could not run).
fn frames_only(b: &Browser, page: &Page, closed: Option<&Value>) -> Option<String> {
    let reading = if closed.is_some_and(|c| ax::truthy(c.get("read"))) {
        crate::verify::dom_reading(b, page).ok()?
    } else {
        crate::verify::dom_of(&crate::closed::probe_top(b, page, &crate::scripts::dom_content(), 15.0).ok()?)
    };
    if reading.state != crate::verify::DomState::Unread {
        return None;
    }
    if let Some(cut) = reading.truncated.filter(|c| *c > 0) {
        if reading.frames.is_empty() {
            return Some(format!("iris stopped walking the page's DOM after {cut} nodes without finding any text, so it never looked at the rest"));
        }
    }
    let clause = crate::closed::clause(reading.closed.as_ref());
    if !clause.is_empty() && reading.frames.is_empty() {
        return Some(clause);
    }
    Some("shows a frame whose content iris did not read".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ax::Node;

    fn node(kind: Kind, role: &str, name: &str, backend: i64) -> Node {
        Node { kind, role: Some(role.to_string()), name: name.to_string(), backend: Some(backend), frame: None, disabled: false, checked: None, value: None, frame_url: None }
    }

    struct Fixed {
        snap: Snap,
        paints: Vec<i64>,
    }

    impl Source for Fixed {
        fn observe(&mut self) -> Result<Snap, String> {
            Ok(self.snap.clone())
        }

        fn context(&mut self) -> Result<Snap, String> {
            Ok(self.snap.clone())
        }

        fn paints(&mut self, backend: i64) -> Result<bool, String> {
            Ok(self.paints.contains(&backend))
        }
    }

    fn snap(nodes: Vec<Node>) -> Snap {
        Snap { harvested: nodes, frames: Some(1), unread: Vec::new(), empty: 0 }
    }

    #[test]
    fn a_painted_button_is_met_and_an_unpainted_one_is_not() {
        let nodes = vec![node(Kind::Actionable, "button", "Go", 7)];
        let mut on = Fixed { snap: snap(nodes.clone()), paints: vec![7] };
        let r = read_role(&mut on, "button", "Go", None, 1.0);
        assert!(r.met && r.reason == "button \"Go\" is present and rendered", "{r:?}");
        let mut off = Fixed { snap: snap(nodes), paints: vec![] };
        let r = read_role(&mut off, "button", "Go", None, 1.0);
        assert!(!r.met && r.reason == "button \"Go\" is present but not rendered (1 match(es), none visible)" && r.complete == Some(true), "{r:?}");
    }

    #[test]
    fn an_absent_control_is_never_called_definitely_absent_at_settle_zero() {
        let mut s = Fixed { snap: snap(vec![node(Kind::Actionable, "button", "Other", 1), node(Kind::Landmark, "heading", "Title", 2)]), paints: vec![] };
        let r = read_role(&mut s, "button", "Go", None, 1.0);
        assert_eq!(r.reason, "button \"Go\" was not found among the 1 node(s) iris listed, and that listing was incomplete, so iris cannot say it is absent");
        assert_eq!(r.complete, Some(false));
    }

    #[test]
    fn two_matches_are_present_when_any_one_paints_and_the_sentence_counts_them() {
        let mut s = Fixed { snap: snap(vec![node(Kind::Actionable, "button", "Go", 1), node(Kind::Actionable, "button", "Go", 2)]), paints: vec![2] };
        let r = read_role(&mut s, "button", "Go", None, 1.0);
        assert_eq!(r.reason, "button \"Go\" is present and rendered (2 match it)");
        assert!(r.met);
    }

    #[test]
    fn a_position_names_one_match_and_a_position_past_them_is_a_miss() {
        let nodes = vec![node(Kind::Actionable, "button", "Go", 1), node(Kind::Actionable, "button", "Go", 2)];
        let mut s = Fixed { snap: snap(nodes), paints: vec![2] };
        assert!(!read_role(&mut s, "button", "Go", Some(0), 1.0).met, "the first Go does not paint");
        assert!(read_role(&mut s, "button", "Go", Some(1), 1.0).met);
        let r = read_role(&mut s, "button", "Go", Some(2), 1.0);
        assert!(!r.met && r.reason.starts_with("button \"Go\" (nth=2) was not found among the 2 node(s)"), "{r:?}");
    }

    #[test]
    fn the_budget_cuts_the_listing_where_the_lines_run_out_and_the_rows_past_it_are_still_found() {
        let mut nodes: Vec<Node> = (0..120).map(|i| node(Kind::Actionable, "button", &format!("Filler button number {i}"), 100 + i)).collect();
        nodes.push(node(Kind::Actionable, "button", "Needle", 999));
        let s = snap(nodes);
        let seen = render(&s, BUDGET, &wanted("button", "Needle"));
        assert!(seen.omitted > 0 && seen.nodes.len() < 121, "{}", seen.nodes.len());
        let tail = seen.tail.as_ref().expect("the tail searched past the cut");
        assert_eq!((tail.total, tail.rows.len()), (1, 1));
        let mut src = Fixed { snap: s, paints: vec![999] };
        let r = read_role(&mut src, "button", "Needle", None, 1.0);
        assert!(r.met, "{r:?}");
    }

    #[test]
    fn a_heading_has_no_listed_node_and_is_asked_through_the_tree() {
        let mut s = Fixed { snap: snap(vec![node(Kind::Landmark, "heading", "Welcome", 5)]), paints: vec![5] };
        let r = read_role(&mut s, "heading", "Welcome", None, 1.0);
        assert!(r.met && r.reason == "heading \"Welcome\" is present and rendered", "{r:?}");
        let mut s = Fixed { snap: snap(vec![node(Kind::Landmark, "heading", "Welcome", 5)]), paints: vec![] };
        let r = read_role(&mut s, "heading", "Welcome", Some(3), 1.0);
        assert_eq!(r.reason, "heading \"Welcome\" (nth=3): the page has 1 such heading or landmark(s), fewer than that position");
    }

    #[test]
    fn the_digest_is_the_pythons() {
        // sha256(listing(name))[:16], the form `observe.name_digest` writes (recorded from the frozen Python)
        assert_eq!(name_digest("Save"), "1509f561f2416598");
        assert_eq!(name_digest("Go"), "6cc8519b91584e8b");
    }
}
