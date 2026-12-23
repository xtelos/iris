//! TABS (`iris/tabs.py`; P8-37): the result every tab verb carries on every path, and the states they answer.

use iris_verdict::Value;

use crate::act::vs;

/// The refusal states this module answers, each also a row in `arms::STATE_ARMS`.
pub const NO_TABS: &str = "refused:no-tabs";
pub const NO_SUCH_TAB: &str = "refused:no-such-tab";
pub const LAST_TAB: &str = "refused:last-tab";
pub const BUSY: &str = "refused:busy";
pub const DIALOG_OPEN: &str = "refused:dialog-open";
pub const SWITCH_FAILED: &str = "unverified:tab-switch";

/// `tabs.result(state, sid, reason, **extra)`: every key a tab result carries, on EVERY path: `tabs` is the rows (or `None` when iris could not list).
#[must_use]
pub fn result(state: &str, sid: &str, reason: &str, extra: Vec<(&str, Value)>) -> Value {
    let mut out = Value::Dict(
        [("state", vs(state)), ("session", vs(sid)), ("reason", vs(reason))]
            .into_iter()
            .chain(["tabs", "count", "active", "tab", "closed", "switched_to", "loaded"].into_iter().map(|k| (k, Value::Null)))
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    );
    for (k, v) in extra {
        out.insert(k, v);
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// The verbs (`tabs.listing`, `tabs.switch`, `tabs.close`): tabs, listed, switched and closed, on a session opened with `keep_tabs`.
//
// OFF IS THE DEFAULT AND OFF IS P7-28: a popup the page opens is reported and CLOSED by iris after the act's settle. `keep_tabs` is the one opt-in that changes it. A TAB ID IS OPAQUE
// (`t1` is the page the session opened on, `t2` the next, never reused): only a tab iris registered can be switched to or closed, which is what keeps `tab close` from closing a page that is
// not this session's. THE SESSION DRIVES ONE PAGE AT A TIME: `switch` makes another tab the page every other verb acts on (`Browser::switch_target`), and here the session's refs are retired,
// its last observation and its pointer forgotten. A tab is NEVER followed implicitly. The LAST tab cannot be closed (`refused:last-tab`).
//
// **A session is real only in the process that holds the pipe (T-25):** these verbs take the live `Browser` and the page it drives. The CLI answers them with the registry's refusal; the MCP
// server (P8-40) calls them through its session actor.
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------

use std::time::{Duration, Instant};

use iris_cdp::{codec, Browser, Deadline, Page};
use iris_session::policy;
use iris_verdict::{pystr, text, withhold};

use crate::downloads::Scrub;
use crate::popups::{self, Live};
use crate::pydict;

/// A closed target stays in `Target.getTargets` for a few ms (P7-28, measured): wait this long for it to go.
pub const GONE_WAIT: Duration = Duration::from_secs(1);
/// How long a switch waits for the tab it switched to to finish loading.
pub const LOAD_WAIT: f64 = 5.0;
/// How long a switch waits for Chrome to attach the tab and answer its first two commands.
pub const ATTACH_TIMEOUT: Duration = Duration::from_secs(15);
/// The actions `iris_tabs` takes.
pub const ACTIONS: [&str; 3] = ["list", "switch", "close"];

/// What a tab verb needs of the session that holds the browser (the Python's `sess`).
pub trait TabSession {
    fn sid(&self) -> String;
    /// `sess.url = ...`: the url the session reports and scopes by is the new page's.
    fn set_url(&mut self, url: &str);
    /// What the session held about the page it just left: refs (a new generation), the observation, the pointer, and the act state bound to the page (the network-idle tracker).
    fn retire_page(&mut self);
    /// `sess.log_step(name, tab=tab)`.
    fn log_step(&mut self, name: &str, tab: &str);
}

/// A tab row's text that a page can build from a value the caller typed into a credential field (`ROW_FIELDS` of kind `page`).
const PAGE_ROW_FIELDS: [&str; 3] = ["url", "title", "dialog_message"];

fn clean_text(scrub: Option<&Scrub>, v: &Value) -> Value {
    match (scrub, v) {
        (Some(s), Value::Str(t)) => Value::Str(s.apply(t)),
        _ => v.clone(),
    }
}

/// `_scrubbed(b, out)`: `out` (a tab result) with every typed credential removed from its reason and its rows. Never fails.
fn scrubbed(secrets: &[String], out: Value) -> Value {
    let Some(scrub) = Scrub::of(secrets) else { return out };
    let mut out = out;
    if let Some(r) = out.get("reason").cloned() {
        out.insert("reason", clean_text(Some(&scrub), &r));
    }
    if let Some(Value::List(rows)) = out.get("tabs").cloned() {
        let cleaned: Vec<Value> = rows
            .iter()
            .map(|row| match row {
                Value::Dict(items) => Value::Dict(items.iter().map(|(k, v)| (k.clone(), if PAGE_ROW_FIELDS.contains(&k.as_str()) { clean_text(Some(&scrub), v) } else { v.clone() })).collect()),
                other => other.clone(),
            })
            .collect();
        out.insert("tabs", Value::List(cleaned));
    }
    out
}

fn refuse_off(sid: &str) -> Value {
    result(NO_TABS, sid, "this session was not opened with keep_tabs, so every popup the page opens is closed by iris after the act that opened it and there are no tabs to list, switch or close (open the session with --keep-tabs, or keep_tabs: true over MCP)", vec![])
}

fn keeps_tabs(b: &Browser) -> bool {
    popups::on(b) && b.popups(|t| t.keep)
}

fn shown(v: &str, limit: usize) -> String {
    text::printable(v, Some(limit)).into_string()
}

/// `_rows(b, t, live)`: the tab rows, in the order the tabs came to be. Prunes a tab Chrome no longer lists.
fn rows(b: &Browser, current: &Page, secrets: &[String], live: &Live) -> Vec<Value> {
    let scrub = Scrub::of(secrets);
    let typed: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let held = b.pending_dialog();
    b.popups(|t| {
        for (tab, tid) in t.tabs.clone() {
            if !live.iter().any(|(k, _)| *k == tid) {
                t.drop_tab(&tab);
            }
        }
        let mut out = Vec::new();
        for (index, (tab, tid)) in t.tabs.clone().into_iter().enumerate() {
            let info = live.iter().find(|(k, _)| *k == tid).map(|(_, i)| i.clone()).unwrap_or(Value::Null);
            let mut url: Option<String> = info.get("url").and_then(Value::as_str).map(str::to_string);
            let blank = |u: &Option<String>| u.as_deref().is_none_or(iris_cdp::popups::blank);
            if blank(&url) && tid != current.target_id {
                url = t.row(&tid).map(|e| e.url.clone()); // a watched tab's pending url
            }
            let ok: Option<bool> = if blank(&url) { None } else { Some(policy::check_target(url.as_deref().unwrap_or(""), &[]).is_none()) };
            let asked: Option<(String, String)> = if tid == current.target_id && held.is_some() {
                held.as_ref().map(|d| (d.kind.clone(), d.message.clone()))
            } else {
                t.dialog_of(&tid).filter(|d| d.answer == "held").map(|d| (d.kind.clone(), d.message.clone()))
            };
            // the title and a dialog's message are the tab's words: without a run of anything typed (the browser is not locked here: `typed` is the caller's list)
            let asked = asked.map(|(kind, message)| (kind, withhold::scrub_page(&message, &typed)));
            let title = if ok == Some(true) {
                let words = withhold::scrub_page(info.get("title").and_then(Value::as_str).unwrap_or(""), &typed);
                let s = text::printable(&words, Some(text::TITLE_LIMIT)).into_string();
                if s.is_empty() { Value::Null } else { Value::Str(s) }
            } else {
                Value::Null
            };
            let row = pydict! {
                "id" => vs(&tab), "index" => Value::Int(i64::try_from(index + 1).unwrap_or(0)),
                "url" => if blank(&url) { Value::Null } else { Value::Str(policy::redact(url.as_deref().unwrap_or(""), text::URL_LIMIT)) },
                "title" => title,
                "active" => Value::Bool(tid == current.target_id),
                "opener" => t.opener_of(&tab).map_or(Value::Null, vs),
                "scheme_ok" => ok.map_or(Value::Null, Value::Bool),
                "dialog_type" => asked.as_ref().map_or(Value::Null, |(k, _)| vs(k)),
                "dialog_message" => asked.as_ref().map_or(Value::Null, |(_, m)| vs(m))
            };
            let Value::Dict(items) = row else { continue };
            out.push(Value::Dict(items.into_iter().map(|(k, v)| (k.clone(), if PAGE_ROW_FIELDS.contains(&k.as_str()) { clean_text(scrub.as_ref(), &v) } else { v })).collect()));
        }
        out
    })
}

/// `_reconcile(b, t, live)`: judge the popups nobody judged yet: one a page's timer opened between acts, or one the events missed. The same decision the collector makes: a popup whose url
/// iris would open becomes a tab while there is room, every other is closed. Without this a tab opened by a timer would be invisible to `tabs` until the next act.
fn reconcile(b: &Browser, live: &mut Live) {
    let pending: Vec<String> = b.popups(|t| t.entries.iter().filter(|e| e.open && !e.close_sent && !e.kept).map(|e| e.target.clone()).collect());
    for target in pending {
        let Some(e) = b.popups(|t| t.row(&target).cloned()) else { continue };
        if !(e.open && !e.close_sent && !e.kept) {
            continue;
        }
        if let Some((_, info)) = live.iter().find(|(k, _)| *k == target) {
            b.popups(|t| t.take(&target, info));
        }
        if !b.popups(|t| t.keeps(&target)) {
            popups::close(b, &target);
            live.retain(|(k, _)| *k != target);
        }
    }
    for target in popups::sweep(b, live, true) {
        let open = b.popups(|t| t.row(&target).is_some_and(|e| e.open));
        if open && !b.popups(|t| t.keeps(&target)) {
            popups::close(b, &target);
            live.retain(|(k, _)| *k != target);
        }
    }
}

fn snapshot(b: &Browser, current: &Page, secrets: &[String]) -> Result<(Vec<Value>, Live), iris_cdp::CdpError> {
    let mut live = popups::listing(b)?;
    reconcile(b, &mut live);
    Ok((rows(b, current, secrets, &live), live))
}

fn active(rows: &[Value]) -> Option<String> {
    rows.iter().find(|r| r.get("active") == Some(&Value::Bool(true))).and_then(|r| r.get("id").and_then(Value::as_str)).map(str::to_string)
}

fn ids(rows: &[Value]) -> String {
    let all: Vec<&str> = rows.iter().filter_map(|r| r.get("id").and_then(Value::as_str)).collect();
    if all.is_empty() { "none".to_string() } else { all.join(", ") }
}

fn opt_str(s: Option<String>) -> Value {
    s.map_or(Value::Null, Value::Str)
}

fn count(rows: &[Value]) -> Value {
    Value::Int(i64::try_from(rows.len()).unwrap_or(0))
}

/// `tabs.listing(b, sid)`: `iris tabs`: the session's tabs. `listed`, or `refused:no-tabs` on a session that keeps none.
#[must_use]
pub fn listing(b: &Browser, current: &Page, sid: &str, secrets: &[String]) -> Value {
    scrubbed(secrets, listing_inner(b, current, sid, secrets))
}

fn listing_inner(b: &Browser, current: &Page, sid: &str, secrets: &[String]) -> Value {
    if !keeps_tabs(b) {
        return refuse_off(sid);
    }
    let rows = match snapshot(b, current, secrets) {
        Ok((rows, _)) => rows,
        Err(e) => return result(SWITCH_FAILED, sid, &format!("iris could not read the browser's target list ({})", shown(&e.to_string(), 200)), vec![]),
    };
    let act = active(&rows);
    let mut reason = format!("{} tab(s)", rows.len());
    if act.is_none() {
        reason.push_str(", and the page the session was driving is gone (it closed itself): no tab is active, so every other verb will fail until you switch to one");
    }
    result("listed", sid, &reason, vec![("count", count(&rows)), ("active", opt_str(act)), ("tabs", Value::List(rows))])
}

fn dialog_words(kind: &str, message: &str) -> (String, String) {
    (kind.to_string(), pystr::str_repr(message))
}

/// `tabs.switch(b, sess, tab)`: `iris tab switch ID`: make `tab` the page the session drives. `switched`, or a refusal by name. `page` is the page the session holds and is REPLACED by the tab's.
pub fn switch(b: &Browser, page: &mut Page, sess: &mut dyn TabSession, tab: &str, secrets: &[String]) -> Value {
    let out = switch_inner(b, page, sess, Some(tab), secrets);
    scrubbed(secrets, out)
}

fn switch_inner(b: &Browser, page: &mut Page, sess: &mut dyn TabSession, tab: Option<&str>, secrets: &[String]) -> Value {
    let sid = sess.sid();
    if !keeps_tabs(b) {
        return refuse_off(&sid);
    }
    if let Some(held) = b.pending_dialog() {
        let (kind, message) = dialog_words(&held.kind, &held.message);
        return result(DIALOG_OPEN, &sid, &format!("a {kind} dialog is open on the current tab ({message}), so iris did not switch: answer it with the `dialog` verb first"), vec![]);
    }
    if b.navigating() {
        return result(BUSY, &sid, "a navigation iris started is still in flight on the current tab, so iris did not switch: wait for it, then switch", vec![]);
    }
    let (rows, live) = match snapshot(b, page, secrets) {
        Ok(v) => v,
        Err(e) => return result(SWITCH_FAILED, &sid, &format!("iris could not read the browser's target list ({}), so it did not switch", shown(&e.to_string(), 200)), vec![]),
    };
    let listed = |rows: &[Value]| vec![("count", count(rows)), ("active", opt_str(active(rows))), ("tabs", Value::List(rows.to_vec()))];
    let label = shown(tab.unwrap_or("None"), 40);
    let target = tab.and_then(|t| b.popups(|tr| tr.target_of(t).map(str::to_string)));
    let (Some(tab), Some(target)) = (tab, target) else {
        return result(NO_SUCH_TAB, &sid, &format!("this session has no tab {} (its tabs: {})", pystr::str_repr(&label), ids(&rows)), listed(&rows));
    };
    if target == page.target_id {
        return result("switched", &sid, &format!("{tab} is already the session's page, so nothing changed and the refs held are still good"), vec![("count", count(&rows)), ("active", vs(tab)), ("tabs", Value::List(rows.clone())), ("tab", vs(tab))]);
    }
    let info = live.iter().find(|(k, _)| *k == target).map(|(_, i)| i.clone()).unwrap_or(Value::Null);
    if let Some(u) = info.get("url").and_then(Value::as_str).filter(|u| !iris_cdp::popups::blank(u)) {
        if policy::check_target(u, &[]).is_some() {
            popups::close(b, &target);
            return result(NO_SUCH_TAB, &sid, &format!("tab {tab} is on a scheme iris will not open, so iris closed it rather than drive it"), listed(&rows));
        }
    }
    let (new_page, _window) = match b.switch_target(page, &target, Deadline::after(ATTACH_TIMEOUT)) {
        Ok(v) => v,
        Err(e) => {
            return result(
                SWITCH_FAILED,
                &sid,
                &format!("iris could not attach to tab {tab} ({}), so the session is still on {}", shown(&crate::oneshot::py_message(&e), 200), active(&rows).unwrap_or_else(|| "no tab".to_string())),
                listed(&rows),
            );
        }
    };
    *page = new_page;
    sess.retire_page();
    let asked = b.pending_dialog();
    let loaded: Option<bool> = if asked.is_some() { None } else { loaded(b, page, LOAD_WAIT) };
    let (rows, _live) = snapshot(b, page, secrets).unwrap_or_else(|_| (vec![], vec![]));
    // THE URL THE SESSION REPORTS AND SCOPES BY IS THE NEW PAGE'S: `network_ok` is scoped to the origin of `sess.url`, and `snap` and `measure` label their result with it.
    let now = rows.iter().find(|r| r.get("id").and_then(Value::as_str) == Some(tab)).and_then(|r| r.get("url").and_then(Value::as_str)).filter(|u| !u.is_empty()).map(str::to_string);
    if let Some(u) = now {
        sess.set_url(&u);
    }
    sess.log_step("tab-switch", tab);
    let mut said = match loaded {
        Some(true) => String::new(),
        Some(false) => format!("; the tab was STILL LOADING after {LOAD_WAIT:.0}s, so an observe now may see a partial page"),
        None => "; iris could not ask the tab whether it had finished loading".to_string(),
    };
    if let Some(d) = &asked {
        let (kind, message) = dialog_words(&d.kind, &b.page_text(&d.message));
        said = format!("; the tab is BLOCKED on a {kind} dialog ({message}) that iris answered nothing: answer it with the `dialog` verb (accept or dismiss), every other verb is refused until you do");
    }
    result(
        "switched",
        &sid,
        &format!("the session now drives {tab}; refs from the former tab are stale (observe again), and the former tab is still open{said}"),
        vec![("count", count(&rows)), ("active", vs(tab)), ("tabs", Value::List(rows)), ("tab", vs(tab)), ("loaded", loaded.map_or(Value::Null, Value::Bool))],
    )
}

/// `_loaded(b, timeout)`: `true` when the page iris now drives has finished loading the document Chrome says it is on, `false` when it had not after `timeout`, `None` when it could not be
/// asked (a page whose main thread is busy). A tab a page opened loads in the background, and its first document is an `about:blank` that is already `complete` while the real navigation
/// has not committed, so `readyState` alone answers true too early. The document must be `complete` AND be the url the target list gives for the tab. Read from iris's own world.
fn loaded(b: &Browser, page: &Page, timeout: f64) -> Option<bool> {
    let end = Instant::now() + Duration::from_secs_f64(timeout);
    loop {
        let answer = (|| -> Option<bool> {
            let info = b.call(None, "Target.getTargetInfo", codec::dict(vec![("targetId", vs(&page.target_id))]), Deadline::after(Duration::from_secs(2))).ok()?;
            let left = end.saturating_duration_since(Instant::now()).clamp(Duration::from_millis(200), Duration::from_secs(2));
            let frame = b.top_frame(&page.session, Deadline::after(left)).ok()?;
            let world = b.world(&page.session, &frame, Deadline::after(left)).ok()?;
            let v = b.probe(&world, "document.readyState + '|' + location.href", Deadline::after(left)).ok()?;
            let text = v.as_str()?.to_string();
            let (ready, href) = text.split_once('|').unwrap_or((text.as_str(), ""));
            Some(ready == "complete" && Some(href) == info.get("targetInfo").and_then(|i| i.get("url")).and_then(Value::as_str))
        })();
        if answer == Some(true) || Instant::now() >= end {
            return answer;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn gone(b: &Browser, target: &str) -> bool {
    let end = Instant::now() + GONE_WAIT;
    loop {
        if popups::listing(b).is_ok_and(|l| !l.iter().any(|(k, _)| k == target)) {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// `tabs.close(b, sess, tab)`: `iris tab close [ID]`: close a tab (the current one by default). `tab-closed`, or a refusal by name. The current tab goes through `switch` to its opener (else
/// the first remaining) BEFORE it is closed, so the session never holds a dead page. The last tab is `refused:last-tab`.
pub fn close(b: &Browser, page: &mut Page, sess: &mut dyn TabSession, tab: Option<&str>, secrets: &[String]) -> Value {
    let out = close_inner(b, page, sess, tab, secrets);
    scrubbed(secrets, out)
}

fn close_inner(b: &Browser, page: &mut Page, sess: &mut dyn TabSession, tab: Option<&str>, secrets: &[String]) -> Value {
    let sid = sess.sid();
    if !keeps_tabs(b) {
        return refuse_off(&sid);
    }
    if let Some(held) = b.pending_dialog() {
        let (kind, message) = dialog_words(&held.kind, &held.message);
        return result(DIALOG_OPEN, &sid, &format!("a {kind} dialog is open on the current tab ({message}), so iris closed nothing: answer it with the `dialog` verb first"), vec![]);
    }
    let rows = match snapshot(b, page, secrets) {
        Ok((rows, _)) => rows,
        Err(e) => return result(SWITCH_FAILED, &sid, &format!("iris could not read the browser's target list ({}), so it closed nothing", shown(&e.to_string(), 200)), vec![]),
    };
    let current = active(&rows);
    let which: Option<String> = tab.map(str::to_string).or_else(|| current.clone());
    let target = which.as_deref().and_then(|w| b.popups(|t| t.target_of(w).map(str::to_string)));
    let (Some(which), Some(target)) = (which.clone(), target) else {
        let named = if tab.is_some() { shown(tab.unwrap_or(""), 40) } else { "to close".to_string() };
        let label = if tab.is_some() { pystr::str_repr(&named) } else { named };
        return result(NO_SUCH_TAB, &sid, &format!("this session has no tab {label} (its tabs: {})", ids(&rows)), vec![("count", count(&rows)), ("active", opt_str(current)), ("tabs", Value::List(rows))]);
    };
    if b.popups(|t| t.tabs.len()) <= 1 {
        return result(
            LAST_TAB,
            &sid,
            &format!("{which} is the session's last tab, and a session with no page has nothing left to drive: close the session instead"),
            vec![("count", count(&rows)), ("active", opt_str(current)), ("tabs", Value::List(rows))],
        );
    }
    let mut moved: Option<String> = None;
    if target == page.target_id {
        if b.navigating() {
            return result(BUSY, &sid, "a navigation iris started is still in flight on the current tab, so iris closed nothing: wait for it, then close", vec![]);
        }
        let successor = b.popups(|t| {
            let opener = t.opener_of(&which).map(str::to_string);
            let order: Vec<String> = opener.into_iter().chain(t.tabs.iter().map(|(x, _)| x.clone()).filter(|x| *x != which)).collect();
            order.into_iter().find(|x| t.target_of(x).is_some() && *x != which)
        });
        let out = switch_inner(b, page, sess, successor.as_deref(), secrets);
        if out.get("state").and_then(Value::as_str) != Some("switched") {
            let said = out.get("reason").and_then(Value::as_str).unwrap_or("").to_string();
            let st = out.get("state").and_then(Value::as_str).unwrap_or("").to_string();
            return result(
                &st,
                &sid,
                &format!("iris could not leave {which}, so it closed nothing: {said}"),
                vec![("tabs", out.get("tabs").cloned().unwrap_or(Value::Null)), ("count", out.get("count").cloned().unwrap_or(Value::Null)), ("active", out.get("active").cloned().unwrap_or(Value::Null))],
            );
        }
        moved = successor;
    }
    popups::close(b, &target);
    gone(b, &target); // a closed target lingers in the list for a few ms; the registry is ours
    b.popups(|t| {
        t.drop_target(&target);
    });
    let rows = snapshot(b, page, secrets).map(|(r, _)| r).unwrap_or_default();
    sess.log_step("tab-close", &which);
    let said = moved.as_ref().map_or(String::new(), |m| format!("; the session now drives {m}"));
    result(
        "tab-closed",
        &sid,
        &format!("closed {which}{said}"),
        vec![("count", count(&rows)), ("active", opt_str(active(&rows))), ("tabs", Value::List(rows)), ("closed", vs(&which)), ("switched_to", opt_str(moved))],
    )
}
