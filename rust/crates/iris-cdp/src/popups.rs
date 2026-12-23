//! The popup tracker (`iris/popups.py`'s `Tracker`; P8-37): the pages one browser has opened, fed by its `Target.*` events on the reader's event path. PURE DATA: nothing here
//! sends a command, and the one thing it can ask for (a close) goes through the `close` callback it is given, which must not wait (the reader calls it).
//!
//! THE POLICY IS DENY, AND IT IS NOT A FOLLOW: a popup is reported and CLOSED once the act's settle is over, unless the session keeps tabs (`keep`), in which case a popup whose url
//! iris would open stays as a TAB (`Tracker::keeps`), at most [`TAB_CAP`] at once. THE OPENER FILTER is the whole of "which pages are this act's": a page target counts only when its
//! `openerId` is the page iris drives or a popup already counted. The table is not the truth, Chrome's target list is: the tracker keeps the opener set (`known`), the display rows
//! (`entries`, bounded) and the counter (`seq`) apart, so a flood cannot unparent anything. The orchestration (the collector, the sweep, the rows) is `iris_ritual::popups`.

use std::collections::{HashMap, HashSet};

use iris_session::{chromeurl, policy};
use iris_verdict::{text, Value};

/// Pages listed on a step; `opened_pages_total` counts them all.
pub const LIST_LIMIT: usize = 8;
/// How many popups may be open at once before the next is closed the instant it is created.
pub const OPEN_CAP: usize = 8;
/// Rows kept (a CLOSED older one is dropped first; the running count is not, and an OPEN row never is).
pub const LOG_CAP: usize = 256;
/// Rows that may be OPEN at once. Past this a new popup is counted and closed but gets no row.
pub const HARD_OPEN_CAP: usize = 64;
/// Ids kept as "children of these count" (the opener set), and how many are dropped together when over.
pub const KNOWN_CAP: usize = 4096;
pub const KNOWN_SLACK: usize = 256;
/// At most this long, polling the target list, for a popup whose url Chrome has not reported yet.
pub const URL_WAIT_MS: u64 = 600;
pub const URL_POLL_MS: u64 = 50;
/// The url as kept before the sink cuts it.
pub const URL_KEEP: usize = 4096;
/// With `keep_tabs` the popups a page opened are KEPT as tabs, at most this many at once, the page the session opened on included.
pub const TAB_CAP: usize = 8;
/// Dialogs of background tabs kept in the log, and how much of a dialog's message and url is kept.
pub const DIALOG_LOG_CAP: usize = 32;
pub const DIALOG_TEXT_LIMIT: usize = 200;

/// Is `url` blank (`popups._blank`: not a string, or only whitespace)?
#[must_use]
pub fn blank(url: &str) -> bool {
    url.trim_matches(iris_verdict::pystr::is_space).is_empty()
}

/// Would iris REFUSE `url` as a target (`policy.check_target(url) is not None`)?
#[must_use]
pub fn refused(url: &str) -> bool {
    policy::check_target(url, &[]).is_some()
}

/// A page Chrome listed that this act opened.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub seq: i64,
    pub target: String,
    pub url: String,
    pub title: String,
    pub open: bool,
    pub nested: bool,
    pub can_access_opener: Option<bool>,
    pub close_sent: bool,
    pub closed_by_iris: bool,
    pub opener: Option<String>,
    /// `kept`: decided a TAB.
    pub kept: bool,
    /// `tab`: the opaque tab id of a kept popup.
    pub tab: Option<String>,
    /// The dialog a background tab raised while it was a popup of this act.
    pub dialog: Option<DialogRec>,
}

/// The dialog a BACKGROUND tab is blocked on or raised: `answer` is `held` for a confirm or a prompt (never answered by iris), `dismissed` for an alert and `accepted` for a
/// beforeunload; `answered` once it is over. `session` is the CDP session that saw it open, the only one that can answer it.
#[derive(Clone, Debug, PartialEq)]
pub struct DialogRec {
    pub target: String,
    pub tab: Option<String>,
    pub session: String,
    pub kind: String,
    pub message: String,
    pub url: String,
    pub at_ms: u64,
    pub answer: String,
}

/// The popups one browser has seen.
#[derive(Clone, Debug, Default)]
pub struct Tracker {
    /// `top`: the target iris drives.
    pub top: Option<String>,
    /// `on`: discovery is on.
    pub on: bool,
    /// `seq`: the count of every popup ever seen (the mark an act reads before it dispatches).
    pub seq: i64,
    pub entries: Vec<Row>,
    known: Vec<String>,
    known_set: HashSet<String>,
    /// `stale`: a popup exists that has no row, so the next collector must ask Chrome.
    pub stale: bool,
    /// `carry`: the mark of a step that ended with a dialog held.
    pub carry: Option<i64>,
    /// `keep`: the session's `keep_tabs` opt-in.
    pub keep: bool,
    /// Opaque tab id -> target id, in the order they came to be.
    pub tabs: Vec<(String, String)>,
    tab_for: HashMap<String, String>,
    tab_opener: HashMap<String, Option<String>>,
    tab_seq: i64,
    /// The dialog each BACKGROUND tab is blocked on or raised (target id -> record), oldest first.
    pub dialogs: Vec<DialogRec>,
    pub dialog_total: u64,
}

impl Tracker {
    #[must_use]
    pub fn new() -> Tracker {
        Tracker::default()
    }

    /// Turn `keep_tabs` on with `top` as the first tab.
    pub fn enable_tabs(&mut self, top: &str) {
        self.keep = true;
        self.top = Some(top.to_string());
        self.register(top, None);
    }

    fn register(&mut self, target: &str, opener_target: Option<&str>) -> String {
        self.tab_seq += 1;
        let tab = format!("t{}", self.tab_seq);
        self.tabs.push((tab.clone(), target.to_string()));
        self.tab_for.insert(target.to_string(), tab.clone());
        let opener = opener_target.and_then(|o| self.tab_for.get(o).cloned());
        self.tab_opener.insert(tab.clone(), opener);
        self.remember_key(target);
        tab
    }

    /// The tab id of a target, if it is one.
    #[must_use]
    pub fn tab_of(&self, target: &str) -> Option<&str> {
        self.tab_for.get(target).map(String::as_str)
    }

    /// The target a tab id names.
    #[must_use]
    pub fn target_of(&self, tab: &str) -> Option<&str> {
        self.tabs.iter().find(|(t, _)| t == tab).map(|(_, g)| g.as_str())
    }

    /// The tab id of the tab that opened `tab`, if it is still known (`tab_opener.get(tab)`).
    #[must_use]
    pub fn opener_of(&self, tab: &str) -> Option<&str> {
        self.tab_opener.get(tab).and_then(|o| o.as_deref())
    }

    /// Forget a tab (the page closed or was pruned): the registry's two maps.
    pub fn drop_tab(&mut self, tab: &str) {
        if let Some(i) = self.tabs.iter().position(|(t, _)| t == tab) {
            let (_, target) = self.tabs.remove(i);
            self.tab_for.remove(&target);
        }
    }

    /// `tab_for.pop(target)` and `tabs.pop(tab)`: the registry's two maps for a target that is gone. Returns the tab id.
    pub fn drop_target(&mut self, target: &str) -> Option<String> {
        let tab = self.tab_for.remove(target)?;
        self.tabs.retain(|(t, _)| *t != tab);
        Some(tab)
    }

    #[must_use]
    pub fn is_known(&self, id: &str) -> bool {
        self.known_set.contains(id)
    }

    /// `known[id] = None`: an id whose children count (an existing key keeps its place).
    pub fn remember_key(&mut self, id: &str) {
        if self.known_set.insert(id.to_string()) {
            self.known.push(id.to_string());
        }
    }

    #[must_use]
    pub fn row(&self, target: &str) -> Option<&Row> {
        self.entries.iter().find(|e| e.target == target)
    }

    pub fn row_mut(&mut self, target: &str) -> Option<&mut Row> {
        self.entries.iter_mut().find(|e| e.target == target)
    }

    /// `keeps(entry)`: is this popup a TAB? True once decided (and marked on its row), false when it is to be closed. A tab is a popup that is still open, whose url is known and is
    /// one iris would open, while fewer than [`TAB_CAP`] tabs exist. The decision is made once: a row that is kept stays kept.
    pub fn keeps(&mut self, target: &str) -> bool {
        if !self.keep {
            return false;
        }
        let Some(e) = self.row(target) else { return false };
        if !e.open {
            return false;
        }
        if e.kept {
            return true;
        }
        if blank(&e.url) || refused(&e.url) || self.tabs.len() >= TAB_CAP {
            return false;
        }
        let opener = e.opener.clone();
        let tab = self.register(target, opener.as_deref());
        if let Some(e) = self.row_mut(target) {
            e.kept = true;
            e.tab = Some(tab);
        }
        true
    }

    /// `note_dialog(target, session, params, answer)`: a dialog a background tab raised, recorded ONCE per tab while it is open. Never raises.
    pub fn note_dialog(&mut self, target: &str, session: &str, params: &Value, answer: &str, at_ms: u64) {
        if self.dialogs.iter().any(|d| d.target == target && d.answer == "held") {
            return;
        }
        let rec = DialogRec {
            target: target.to_string(),
            tab: self.tab_for.get(target).cloned(),
            session: session.to_string(),
            kind: printable_of(params.get("type"), Some(20)),
            message: printable_of(params.get("message"), Some(DIALOG_TEXT_LIMIT)),
            url: text::printable(&iris_verdict::userinfo::mask_address(params.get("url").and_then(Value::as_str).unwrap_or("")), Some(DIALOG_TEXT_LIMIT)).into_string(),
            at_ms,
            answer: answer.to_string(),
        };
        self.dialog_total += 1;
        match self.dialogs.iter().position(|d| d.target == target) {
            Some(i) => self.dialogs[i] = rec.clone(),
            None => self.dialogs.push(rec.clone()),
        }
        if self.dialogs.len() > DIALOG_LOG_CAP {
            self.dialogs.remove(0);
        }
        if let Some(e) = self.row_mut(target) {
            e.dialog = Some(rec);
        }
    }

    /// `dialog_closed(target)`: the dialog `target` was blocked on is over: it is no longer held.
    pub fn dialog_closed(&mut self, target: &str) {
        if let Some(d) = self.dialogs.iter_mut().find(|d| d.target == target) {
            if d.answer == "held" {
                "answered".clone_into(&mut d.answer);
            }
        }
    }

    /// The dialog record of `target`.
    #[must_use]
    pub fn dialog_of(&self, target: &str) -> Option<&DialogRec> {
        self.dialogs.iter().find(|d| d.target == target)
    }

    /// `note_pending_url(target, url, close)`: the url a watched popup is navigating to, from its own `Page.frameRequestedNavigation`. It only fills a url the target list has not given.
    pub fn note_pending_url(&mut self, target: &str, url: Option<&str>, close: &mut dyn FnMut(&str)) {
        let Some(url) = url.filter(|u| !u.is_empty()) else { return };
        let Some(e) = self.row_mut(target) else { return };
        if blank(&e.url) {
            url.clone_into(&mut e.url);
            self.judge(target, close);
        }
    }

    #[must_use]
    pub fn open_count(&self) -> usize {
        self.entries.iter().filter(|e| e.open).count()
    }

    /// `note(msg, close)`: take one `Target.*` event. Never raises. `close(target_id)` asks Chrome to close a target, unawaited.
    pub fn note(&mut self, method: &str, params: &Value, close: &mut dyn FnMut(&str)) {
        match method {
            "Target.targetCreated" => self.created(params.get("targetInfo").unwrap_or(&Value::Null), close),
            "Target.targetInfoChanged" => self.changed(params.get("targetInfo").unwrap_or(&Value::Null), close),
            "Target.targetDestroyed" => {
                let Some(tid) = params.get("targetId").and_then(Value::as_str) else { return };
                if let Some(e) = self.row_mut(tid) {
                    e.open = false;
                    e.closed_by_iris = e.close_sent;
                }
                if let Some(tab) = self.tab_for.remove(tid) {
                    self.tabs.retain(|(t, _)| *t != tab);
                }
            }
            _ => {}
        }
    }

    fn new_row(&self, tid: &str, opener: Option<String>, info: &Value) -> Row {
        Row {
            seq: self.seq,
            target: tid.to_string(),
            url: String::new(),
            title: String::new(),
            open: true,
            nested: opener.as_deref() != self.top.as_deref(),
            can_access_opener: bool_of(info.get("canAccessOpener")),
            close_sent: false,
            closed_by_iris: false,
            opener,
            kept: false,
            tab: None,
            dialog: None,
        }
    }

    fn created(&mut self, info: &Value, close: &mut dyn FnMut(&str)) {
        let Some(tid) = info.get("targetId").and_then(Value::as_str) else { return };
        if info.get("type").and_then(Value::as_str) != Some("page") || self.top.is_none() || self.top.as_deref() == Some(tid) {
            return;
        }
        let opener = info.get("openerId").and_then(Value::as_str).map(str::to_string);
        // THE OPENER FILTER. Our own page, or a popup already counted (open, closed or aged out of the rows); nothing else is this act's.
        let counts = opener.as_deref() == self.top.as_deref() || opener.as_deref().is_some_and(|o| self.known_set.contains(o));
        if !counts {
            return;
        }
        self.seq += 1;
        self.remember(tid);
        if self.open_count() >= HARD_OPEN_CAP {
            // Counted, parented and asked to close, but no row: the table is bounded. The next collector asks Chrome rather than trusting a table with a hole in it.
            self.stale = true;
            close(tid);
            return;
        }
        let mut row = self.new_row(tid, opener, info);
        Self::take_into(&mut row, info);
        self.entries.push(row);
        self.prune();
        if self.open_count() > OPEN_CAP {
            if let Some(e) = self.row_mut(tid) {
                e.close_sent = true;
            }
            close(tid);
        } else {
            self.judge(tid, close);
        }
    }

    /// `adopt(info)`: count a page Chrome lists that the events never told us about. Returns its target id, or `None`.
    pub fn adopt(&mut self, info: &Value) -> Option<String> {
        let tid = info.get("targetId").and_then(Value::as_str)?;
        if self.known_set.contains(tid) || self.row(tid).is_some() {
            return None;
        }
        self.seq += 1;
        self.remember(tid);
        let opener = info.get("openerId").and_then(Value::as_str).map(str::to_string);
        let mut row = self.new_row(tid, opener, info);
        Self::take_into(&mut row, info);
        self.entries.push(row);
        self.prune();
        Some(tid.to_string())
    }

    fn remember(&mut self, tid: &str) {
        self.remember_key(tid);
        if self.known.len() <= KNOWN_CAP {
            return;
        }
        let mut drop = self.known.len() - (KNOWN_CAP - KNOWN_SLACK);
        let mut kept = Vec::with_capacity(self.known.len());
        for key in std::mem::take(&mut self.known) {
            let protected = self.entries.iter().any(|e| e.target == key && e.open) || self.tab_for.contains_key(&key);
            if drop > 0 && !protected {
                self.known_set.remove(&key);
                drop -= 1;
            } else {
                kept.push(key);
            }
        }
        self.known = kept;
    }

    /// Keep the rows within [`LOG_CAP`] by dropping CLOSED ones, oldest first, never an open one. The first [`LIST_LIMIT`] rows are kept as well.
    fn prune(&mut self) {
        if self.entries.len() <= LOG_CAP {
            return;
        }
        let mut over = self.entries.len() - LOG_CAP;
        let mut order: Vec<(i64, String)> = self.entries.iter().map(|e| (e.seq, e.target.clone())).collect();
        order.sort();
        let head: HashSet<String> = order.iter().take(LIST_LIMIT).map(|(_, t)| t.clone()).collect();
        let mut drop: HashSet<String> = HashSet::new();
        for (_, key) in &order {
            if over == 0 {
                break;
            }
            let closed = self.entries.iter().any(|e| e.target == *key && !e.open);
            if head.contains(key) || !closed {
                continue;
            }
            drop.insert(key.clone());
            over -= 1;
        }
        self.entries.retain(|e| !drop.contains(&e.target));
    }

    /// `forget_closed(mark)`: drop the closed rows of acts up to `mark`: history no step will list. The opener set keeps the ids.
    pub fn forget_closed(&mut self, mark: i64) {
        self.entries.retain(|e| e.open || e.seq > mark);
    }

    fn changed(&mut self, info: &Value, close: &mut dyn FnMut(&str)) {
        let Some(tid) = info.get("targetId").and_then(Value::as_str) else { return };
        let Some(e) = self.row_mut(tid) else { return };
        Self::take_into(e, info);
        self.judge(tid, close);
    }

    /// `_judge`: close a popup the moment its url names a scheme iris would refuse, not at the end of the act.
    fn judge(&mut self, target: &str, close: &mut dyn FnMut(&str)) {
        let Some(e) = self.row_mut(target) else { return };
        if e.open && !e.close_sent && !blank(&e.url) && refused(&e.url) {
            e.close_sent = true;
            close(target);
        }
    }

    /// `_take(entry, info)`: the url, title and `canAccessOpener` Chrome's target info carries.
    pub fn take(&mut self, target: &str, info: &Value) {
        if let Some(e) = self.row_mut(target) {
            Self::take_into(e, info);
        }
    }

    fn take_into(e: &mut Row, info: &Value) {
        if let Some(url) = info.get("url").and_then(Value::as_str) {
            // An error page REPLACES the address the popup was opened to; keep the address.
            if !blank(url) && !(!e.url.is_empty() && chromeurl::scheme_of(url).as_deref() == Some("chrome-error")) {
                url.clone_into(&mut e.url);
            }
        }
        if let Some(title) = info.get("title").and_then(Value::as_str) {
            title.clone_into(&mut e.title);
        }
        if info.get("canAccessOpener").is_some() {
            e.can_access_opener = bool_of(info.get("canAccessOpener"));
        }
    }
}

fn bool_of(v: Option<&Value>) -> Option<bool> {
    match v {
        Some(Value::Bool(b)) => Some(*b),
        _ => None,
    }
}

/// `text.printable(v, limit)` of a value that may not be a string (`""` for one that is not).
#[must_use]
pub fn printable_of(v: Option<&Value>, limit: Option<usize>) -> String {
    match v {
        Some(Value::Str(s)) => text::printable(s, limit).into_string(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(id: &str, opener: Option<&str>, url: &str) -> Value {
        let mut pairs = vec![("targetId", Value::Str(id.into())), ("type", Value::Str("page".into())), ("url", Value::Str(url.into())), ("title", Value::Str(String::new()))];
        if let Some(o) = opener {
            pairs.push(("openerId", Value::Str(o.into())));
        }
        Value::Dict(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }

    fn created(t: &mut Tracker, id: &str, opener: Option<&str>, url: &str, closes: &mut Vec<String>) {
        let params = Value::Dict(vec![("targetInfo".to_string(), info(id, opener, url))]);
        t.note("Target.targetCreated", &params, &mut |x| closes.push(x.to_string()));
    }

    #[test]
    fn only_a_page_opened_by_the_top_or_a_counted_popup_is_this_acts() {
        let mut t = Tracker::new();
        t.top = Some("TOP".into());
        let mut closes = vec![];
        created(&mut t, "A", Some("TOP"), "", &mut closes);
        created(&mut t, "B", Some("A"), "", &mut closes);
        created(&mut t, "C", Some("STRANGER"), "", &mut closes);
        created(&mut t, "D", None, "", &mut closes);
        assert_eq!(t.seq, 2, "A (opened by the top) and B (nested, opened by a counted popup) count, a stranger's page and an openerless one do not");
        assert!(t.row("B").unwrap().nested && !t.row("A").unwrap().nested);
        assert!(t.row("C").is_none() && t.row("D").is_none());
    }

    #[test]
    fn a_ninth_open_popup_is_closed_the_instant_it_is_created_and_a_refused_scheme_the_moment_its_url_is_known() {
        let mut t = Tracker::new();
        t.top = Some("TOP".into());
        let mut closes = vec![];
        for n in 0..9 {
            created(&mut t, &format!("P{n}"), Some("TOP"), "http://a.test/", &mut closes);
        }
        assert_eq!(closes, vec!["P8".to_string()], "past OPEN_CAP the next is closed at once");
        assert!(t.row("P8").unwrap().close_sent);
        created(&mut t, "Q", Some("TOP"), "", &mut closes);
        let params = Value::Dict(vec![("targetInfo".to_string(), info("Q", Some("TOP"), "blob:http://a.test/x"))]);
        t.note("Target.targetInfoChanged", &params, &mut |x| closes.push(x.to_string()));
        assert_eq!(closes.last().map(String::as_str), Some("Q"), "a blob: popup is closed once its url is known");
    }

    #[test]
    fn a_flood_past_the_hard_cap_gets_no_row_and_marks_the_table_stale() {
        let mut t = Tracker::new();
        t.top = Some("TOP".into());
        let mut closes = vec![];
        for n in 0..70 {
            created(&mut t, &format!("P{n}"), Some("TOP"), "http://a.test/", &mut closes);
        }
        assert_eq!(t.seq, 70, "every popup is counted");
        assert_eq!(t.entries.len(), HARD_OPEN_CAP, "the table is bounded");
        assert!(t.stale && t.is_known("P69"), "the hole is said, and the id still parents its children");
    }

    #[test]
    fn keep_tabs_keeps_a_popup_whose_url_iris_would_open_up_to_the_cap() {
        let mut t = Tracker::new();
        t.enable_tabs("TOP");
        let mut closes = vec![];
        created(&mut t, "A", Some("TOP"), "http://a.test/", &mut closes);
        created(&mut t, "B", Some("TOP"), "", &mut closes);
        assert!(t.keeps("A") && t.row("A").unwrap().tab.as_deref() == Some("t2"));
        assert!(!t.keeps("B"), "a popup with no url yet cannot be judged and is not kept");
        assert_eq!(t.tabs.len(), 2);
        for n in 0..6 {
            created(&mut t, &format!("X{n}"), Some("TOP"), "http://a.test/", &mut closes);
            assert!(t.keeps(&format!("X{n}")), "tab {n}");
        }
        assert_eq!(t.tabs.len(), TAB_CAP);
        created(&mut t, "LAST", Some("TOP"), "http://a.test/", &mut closes);
        assert!(!t.keeps("LAST"), "the ninth tab is closed as it was before");
    }

    #[test]
    fn an_error_page_does_not_replace_the_address_the_popup_was_opened_to() {
        let mut t = Tracker::new();
        t.top = Some("TOP".into());
        let mut closes = vec![];
        created(&mut t, "A", Some("TOP"), "http://a.test/x", &mut closes);
        let params = Value::Dict(vec![("targetInfo".to_string(), info("A", Some("TOP"), "chrome-error://chromewebdata/"))]);
        t.note("Target.targetInfoChanged", &params, &mut |x| closes.push(x.to_string()));
        assert_eq!(t.row("A").unwrap().url, "http://a.test/x");
    }

    #[test]
    fn a_held_dialog_is_recorded_once_per_tab() {
        let mut t = Tracker::new();
        let params = Value::Dict(vec![("type".to_string(), Value::Str("confirm".into())), ("message".to_string(), Value::Str("sure?".into()))]);
        t.note_dialog("T", "S1", &params, "held", 1);
        t.note_dialog("T", "S2", &params, "held", 2);
        assert_eq!(t.dialog_total, 1, "a second one on a tab already held is not recorded again");
        assert_eq!(t.dialog_of("T").unwrap().session, "S1");
        t.dialog_closed("T");
        assert_eq!(t.dialog_of("T").unwrap().answer, "answered");
    }
}
