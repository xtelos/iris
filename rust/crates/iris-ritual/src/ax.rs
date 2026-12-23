//! The accessibility read the settle sampler watches (`iris/observe.py`: `_frames`, `_snapshot`, `_harvest`, `_document_order`, `_signature`,
//! `_identity`), P8-28.
//!
//! Only what a SETTLE watch reads is here: which nodes are actionable or landmarks and what state they are in. The listing, the ref table, the
//! budget and the rendering are `observe`'s product (P8-35). One read harvests EVERY frame by `frameId` (the default call returns only the main
//! frame), a frame that will not answer is reported in `unread` and never skipped, and the MAIN frame not answering is an error: iris did not
//! look at the page at all, which is a different answer from "iris looked and part was hidden".

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use iris_cdp::{codec, Browser, CdpError, Deadline, Page};
use iris_verdict::Value;

/// `observe.ACTIONABLE_ROLES`.
const ACTIONABLE_ROLES: &[&str] = &[
    "DisclosureTriangle", "button", "checkbox", "combobox", "disclosure triangle", "link", "listbox", "menuitem", "menuitemcheckbox", "menuitemradio", "radio", "searchbox", "slider",
    "spinbutton", "switch", "tab", "textbox", "treeitem",
];
/// `observe.LANDMARK_ROLES`.
const LANDMARK_ROLES: &[&str] = &["alertdialog", "banner", "complementary", "contentinfo", "dialog", "form", "heading", "main", "navigation", "region", "search"];

/// `observe.ACTIONABLE_ROLES`.
#[must_use]
pub fn actionable_roles() -> &'static [&'static str] {
    ACTIONABLE_ROLES
}

/// `observe.LANDMARK_ROLES`.
#[must_use]
pub fn landmark_roles() -> &'static [&'static str] {
    LANDMARK_ROLES
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Actionable,
    Landmark,
    /// An actionable node with no backend node id: counted, never acted on.
    Unaddressable,
}

/// One harvested node, reduced to what the sampler compares (`_signature`).
#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    pub kind: Kind,
    pub role: Option<String>,
    pub name: String,
    pub backend: Option<i64>,
    /// The frame id; `None` for the main frame.
    pub frame: Option<String>,
    pub disabled: bool,
    pub checked: Option<Value>,
    /// The node's `value` (a textbox's text, a slider's number) as the AX tree gave it, for the listing's `value="..."` annotation (`observe._value_of`).
    pub value: Option<Value>,
    /// The url of the frame the node is in (`None` for the main frame), for the listing's `--- frame:` line.
    pub frame_url: Option<String>,
}

/// `_snapshot`'s answer: `(harvested, frame_count, unread, empty_frames)`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Snap {
    pub harvested: Vec<Node>,
    /// `None` when the frame tree could not be asked (the count is unknown, not one).
    pub frames: Option<usize>,
    pub unread: Vec<String>,
    pub empty: usize,
}

fn sub<'a>(node: &'a Value, key: &str) -> Option<&'a Value> {
    node.get(key).filter(|v| matches!(v, Value::Dict(_)))
}

pub(crate) fn role_of(node: &Value) -> Option<String> {
    sub(node, "role").and_then(|r| r.get("value")).and_then(Value::as_str).map(str::to_string)
}

pub(crate) fn name_of(node: &Value) -> String {
    sub(node, "name").and_then(|r| r.get("value")).and_then(Value::as_str).unwrap_or("").to_string()
}

/// `_properties_of`'s two reads: `disabled is True` and `checked`.
fn state_of(node: &Value) -> (bool, Option<Value>) {
    let (mut disabled, mut checked) = (false, None);
    if let Some(Value::List(props)) = node.get("properties") {
        for prop in props {
            let Some(name) = prop.get("name").and_then(Value::as_str) else { continue };
            let value = sub(prop, "value").and_then(|v| v.get("value")).cloned();
            // a later property of the same name replaces an earlier one, as the Python's dict does
            match name {
                "disabled" => disabled = matches!(value, Some(Value::Bool(true))),
                "checked" => checked = value,
                _ => {}
            }
        }
    }
    (disabled, checked)
}

pub(crate) fn truthy(v: Option<&Value>) -> bool {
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

/// `_document_order`: the nodes in DOCUMENT order, by walking `childIds` from the roots (`getFullAXTree` answers breadth-first). A node not
/// reachable from a root is appended in its original order: this reorders, it never loses a node.
pub(crate) fn document_order(nodes: &[Value]) -> Vec<&Value> {
    let mut by_id: HashMap<&str, usize> = HashMap::new();
    for (i, n) in nodes.iter().enumerate() {
        if let (Value::Dict(_), Some(id)) = (n, n.get("nodeId").and_then(Value::as_str)) {
            by_id.entry(id).or_insert(i);
        }
    }
    let is_root = |n: &Value| matches!(n, Value::Dict(_)) && !n.get("parentId").and_then(Value::as_str).is_some_and(|p| by_id.contains_key(p));
    let roots: Vec<usize> = nodes.iter().enumerate().filter(|(_, n)| is_root(n)).map(|(i, _)| i).collect();
    let mut seen: HashSet<usize> = HashSet::new();
    let mut ordered: Vec<usize> = Vec::new();
    let mut stack: Vec<usize> = roots.into_iter().rev().collect();
    while let Some(i) = stack.pop() {
        if !seen.insert(i) {
            continue;
        }
        ordered.push(i);
        if let Some(Value::List(kids)) = nodes[i].get("childIds") {
            for c in kids.iter().rev() {
                if let Some(&j) = c.as_str().and_then(|c| by_id.get(c)) {
                    if !seen.contains(&j) {
                        stack.push(j);
                    }
                }
            }
        }
    }
    for (i, n) in nodes.iter().enumerate() {
        if matches!(n, Value::Dict(_)) && !seen.contains(&i) {
            ordered.push(i);
        }
    }
    ordered.into_iter().map(|i| &nodes[i]).collect()
}

/// `_harvest`: AX nodes to `(kind, node)` in document order, pruned (ignored nodes, nodes with no role, roles in neither set).
#[must_use]
pub fn harvest(nodes: &[Value], frame: Option<&str>) -> Vec<Node> {
    let mut out = Vec::new();
    for node in document_order(nodes) {
        if truthy(node.get("ignored")) {
            continue;
        }
        let Some(role) = role_of(node) else { continue };
        let kind = if ACTIONABLE_ROLES.contains(&role.as_str()) {
            Kind::Actionable
        } else if LANDMARK_ROLES.contains(&role.as_str()) {
            Kind::Landmark
        } else {
            continue;
        };
        let backend = match node.get("backendDOMNodeId") {
            Some(Value::Int(n)) => Some(*n),
            _ => None,
        };
        let kind = if kind == Kind::Actionable && backend.is_none() { Kind::Unaddressable } else { kind };
        let (disabled, checked) = state_of(node);
        let value = sub(node, "value").and_then(|v| v.get("value")).filter(|v| matches!(v, Value::Str(_) | Value::Int(_) | Value::Float(_) | Value::BigInt(_))).cloned();
        out.push(Node { kind, role: Some(role), name: name_of(node), backend, frame: frame.map(str::to_string), disabled, checked, value, frame_url: None });
    }
    out
}

/// `_did_not_load`: `(kind, reason)` for a frame url that means "no content came from here".
#[must_use]
pub fn did_not_load(url: &str) -> Option<(&'static str, &'static str)> {
    if url.starts_with("chrome-error://") {
        return Some(("blocked", "did not load: the frame's host is outside iris's resolver rule, or the server did not answer"));
    }
    if url.is_empty() || url.starts_with("about:blank") {
        return Some(("blank", "no document yet: either a frame that will never have one, or one that has not navigated yet"));
    }
    None
}

pub(crate) fn secs(s: f64) -> Deadline {
    Deadline::after(Duration::from_secs_f64(s.max(0.0)))
}

/// `_frames`: every frame, main first, in frame-tree order. Empty when it cannot be asked.
pub(crate) fn frames(b: &Browser, page: &Page, timeout: f64) -> Vec<(String, String)> {
    fn walk(node: &Value, out: &mut Vec<(String, String)>) {
        let Value::Dict(_) = node else { return };
        let frame = node.get("frame");
        let id = frame.and_then(|f| f.get("id")).and_then(Value::as_str).unwrap_or("").to_string();
        let url = frame.and_then(|f| f.get("url")).and_then(Value::as_str).unwrap_or("").to_string();
        out.push((id, url));
        if let Some(Value::List(kids)) = node.get("childFrames") {
            for k in kids {
                walk(k, out);
            }
        }
    }
    let Ok(tree) = b.call(Some(&page.session), "Page.getFrameTree", codec::dict(vec![]), secs(timeout)) else { return Vec::new() };
    let Some(root) = tree.get("frameTree") else { return Vec::new() };
    let mut out = Vec::new();
    walk(root, &mut out);
    out.into_iter().filter(|(id, _)| !id.is_empty()).collect()
}

/// `_snapshot`: harvest EVERY frame once.
///
/// # Errors
/// The main frame's tree could not be read, or the default read came back with no node list: iris did not look at the page at all.
pub fn snapshot(b: &Browser, page: &Page, timeout: f64) -> Result<Snap, CdpError> {
    let frames = frames(b, page, timeout);
    assemble(&frames, &mut |frame| {
        let params = match frame {
            Some(f) => codec::dict(vec![("frameId", Value::Str(f.to_string()))]),
            None => codec::dict(vec![]),
        };
        let mut tree = b.call(Some(&page.session), "Accessibility.getFullAXTree", params, secs(timeout))?;
        // the node list is MOVED out of the reply: a clone would hold the whole tree beside its own copy
        Ok(match tree.remove("nodes") {
            Some(Value::List(n)) => Some(n),
            _ => None,
        })
    })
}

/// A `BrowserError`'s message as the Python prints it: a refusal made HERE carries its own sentence, with no `refused:` in front of it.
pub fn py_text(e: &CdpError) -> String {
    match e {
        CdpError::Refused(m) => m.clone(),
        other => other.to_string(),
    }
}

/// `_snapshot` over a way to ask for one frame's tree (`None` is the default call, with no `frameId`; an answer of `Ok(None)` is a reply with no node
/// list). Split from [`snapshot`] so the assembly (which frame is unread, which is empty, where the main frame failing is an error) is held to the
/// frozen Python without a browser.
///
/// # Errors
/// The main frame's tree could not be read, or the default read came back with no node list: iris did not look at the page at all.
pub fn assemble(frames: &[(String, String)], read: &mut dyn FnMut(Option<&str>) -> Result<Option<Vec<Value>>, CdpError>) -> Result<Snap, CdpError> {
    if frames.is_empty() {
        let Some(nodes) = read(None)? else {
            return Err(CdpError::Refused("the accessibility tree came back without a node list".to_string()));
        };
        return Ok(Snap { harvested: harvest(&nodes, None), frames: None, unread: Vec::new(), empty: 0 });
    }
    let mut snap = Snap { frames: Some(frames.len()), ..Snap::default() };
    for (index, (fid, furl)) in frames.iter().enumerate() {
        let got = read(Some(fid)).and_then(|n| n.ok_or_else(|| CdpError::Refused(format!("no node list for frame {furl}"))));
        let nodes = match got {
            Ok(n) => n,
            Err(e) if index == 0 => return Err(CdpError::Refused(format!("the main frame's accessibility tree could not be read: {}", py_text(&e)))),
            Err(_) => {
                snap.unread.push(if furl.is_empty() { fid.clone() } else { furl.clone() });
                continue;
            }
        };
        let mut found = harvest(&nodes, if index == 0 { None } else { Some(fid) });
        if index > 0 {
            for n in &mut found {
                n.frame_url = Some(furl.clone());
            }
        }
        let none = found.is_empty();
        snap.harvested.extend(found);
        if index > 0 && none {
            match did_not_load(furl) {
                Some(("blocked", reason)) => snap.unread.push(format!("{furl} ({reason})")),
                Some(("blank", _)) => snap.empty += 1,
                _ => {}
            }
        }
    }
    Ok(snap)
}

/// `_signature`: what has to hold still between two reads for a page to count as settled. `disabled` and `checked` are in it (a form that
/// enables its submit button changes no role, name or id); `value` is deliberately NOT (a scrubber during playback is ordinary).
#[must_use]
pub fn signature(s: &Snap) -> Value {
    let rows: Vec<Value> = s
        .harvested
        .iter()
        .map(|n| {
            Value::List(vec![
                Value::Str(format!("{:?}", n.kind)),
                n.role.clone().map_or(Value::Null, Value::Str),
                Value::Str(n.name.clone()),
                n.backend.map_or(Value::Null, Value::Int),
                n.frame.clone().map_or(Value::Null, Value::Str),
                Value::Bool(n.disabled),
                n.checked.clone().unwrap_or(Value::Null),
            ])
        })
        .collect();
    Value::List(vec![
        Value::List(rows),
        s.frames.map_or(Value::Null, |n| Value::Int(n as i64)),
        Value::List(s.unread.iter().cloned().map(Value::Str).collect()),
        Value::Int(s.empty as i64),
    ])
}

/// `_identity`: WHICH elements are actionable and what STATE they are in. Names and values are excluded on purpose (a countdown relabelling
/// itself is the same page to act on, a re-render that mints fresh node ids is not); landmarks are excluded (a toast must not make a page
/// unobservable).
#[must_use]
pub fn identity(harvested: &[Node]) -> Value {
    Value::List(
        harvested
            .iter()
            .filter(|n| n.kind == Kind::Actionable)
            .map(|n| {
                Value::List(vec![
                    n.role.clone().map_or(Value::Null, Value::Str),
                    n.backend.map_or(Value::Null, Value::Int),
                    n.frame.clone().map_or(Value::Null, Value::Str),
                    Value::Bool(n.disabled),
                    n.checked.clone().unwrap_or(Value::Null),
                ])
            })
            .collect(),
    )
}

/// `_has_actionable`.
#[must_use]
pub fn has_actionable(harvested: &[Node]) -> bool {
    harvested.iter().any(|n| n.kind == Kind::Actionable)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(id: &str, parent: Option<&str>, kids: &[&str], role: &str, backend: Option<i64>) -> Value {
        let mut pairs = vec![
            ("nodeId", Value::Str(id.to_string())),
            ("role", codec::dict(vec![("value", Value::Str(role.to_string()))])),
            ("childIds", Value::List(kids.iter().map(|k| Value::Str((*k).to_string())).collect())),
        ];
        if let Some(p) = parent {
            pairs.push(("parentId", Value::Str(p.to_string())));
        }
        if let Some(b) = backend {
            pairs.push(("backendDOMNodeId", Value::Int(b)));
        }
        codec::dict(pairs)
    }

    #[test]
    fn nodes_come_back_in_document_order_not_in_the_breadth_first_order_chrome_sends() {
        // Chrome: root, A, B, a1 (a1 is A's child). Document order: root, A, a1, B.
        let nodes = vec![n("1", None, &["2", "3"], "main", None), n("2", Some("1"), &["4"], "button", Some(20)), n("3", Some("1"), &[], "button", Some(30)), n("4", Some("2"), &[], "link", Some(40))];
        let got: Vec<i64> = harvest(&nodes, None).iter().filter_map(|x| x.backend).collect();
        assert_eq!(got, vec![20, 40, 30]);
    }

    #[test]
    fn an_unreachable_node_is_appended_and_never_lost_and_an_unaddressable_one_is_counted() {
        let nodes = vec![n("1", None, &[], "main", None), n("9", Some("nowhere"), &[], "button", None), n("2", Some("1"), &[], "button", Some(5))];
        let h = harvest(&nodes, None);
        assert_eq!(h.len(), 3);
        // "9" names a parent that is not there, so it is a root of its own, and it has no backend id
        assert!(h.iter().any(|x| x.kind == Kind::Unaddressable));
    }

    #[test]
    fn a_frame_that_never_loaded_is_classified_by_its_url() {
        assert_eq!(did_not_load("").map(|x| x.0), Some("blank"));
        assert_eq!(did_not_load("about:blank?x").map(|x| x.0), Some("blank"));
        assert_eq!(did_not_load("chrome-error://chromewebdata/").map(|x| x.0), Some("blocked"));
        assert_eq!(did_not_load("http://h/"), None);
    }

    #[test]
    fn the_signature_sees_a_disabled_flip_and_the_identity_sees_it_too_but_neither_sees_a_value() {
        let mut a = Snap { harvested: harvest(&[n("1", None, &[], "button", Some(1))], None), ..Snap::default() };
        let b = a.clone();
        assert_eq!(signature(&a), signature(&b));
        a.harvested[0].disabled = true;
        assert_ne!(signature(&a), signature(&b));
        assert_ne!(identity(&a.harvested), identity(&b.harvested));
    }
}
