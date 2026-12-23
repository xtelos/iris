//! The pages an act opened, reported and CLOSED, by one collector every door shares (`iris/popups.py`'s `begin`, `finish`, `collect`, the sweep and the rows; P8-37).
//!
//! THE POLICY IS DENY, AND IT IS NOT A FOLLOW. iris never attaches to a popup to read its content (a `keep_tabs` session attaches a WATCHER with the Page domain on, only to see the
//! dialogs a tab raises, `Browser::watch_tabs`), and CLOSES it (`Target.closeTarget`) once the act's settle is over, so it cannot run in the background, hold a connection or accumulate: the
//! step says `closed_by_iris`. What is reported is what Chrome's own target list says (url, and the title only for a web page), escaped by `text` and cut by the sink. The popup's url goes
//! through the target policy for REPORTING only: a popup on a scheme iris would refuse as a target (`blob:`, `chrome-error:`) is reported with `scheme_ok: false`, the scheme named and no
//! title, and is closed the moment its url is known rather than at the end of the act.
//!
//! THE TABLE IS NOT THE TRUTH, CHROME'S TARGET LIST IS. A `stale` table, or any act that saw a popup, ends with the AUTHORITATIVE SWEEP: `Target.getTargets`, and every page target whose
//! `openerId` chain leads to our page (through the live listing and the opener set) is closed, counted if the events missed it. The tracker itself is [`iris_cdp::popups::Tracker`], fed on the
//! reader's event path.
//!
//! RESIDUALS, SAID: a popup lives from its creation to the end of the act's collector (about 0.25 s, up to [`URL_WAIT`] more while a url is unknown). One a page opens AFTER the collector ran
//! (a timer, a popup's own script while it is being closed, a confirm's answer) is not that act's: it lives until the next act's `begin` or until the browser process ends. A step that ends
//! with a dialog still held says `opened_pages: null` (iris could not look: nothing can be asked of the page).

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use iris_cdp::popups::{blank, DIALOG_TEXT_LIMIT, LIST_LIMIT, URL_KEEP};
use iris_cdp::{codec, Browser, CdpError, Deadline};
use iris_session::policy;
use iris_verdict::{pystr, text, Value};

use crate::act::vs;
use crate::pydict;

/// At most this long, polling the target list, for a popup whose url Chrome has not reported yet.
pub const URL_WAIT: Duration = Duration::from_millis(600);
pub const URL_POLL: Duration = Duration::from_millis(50);

/// `tracker(b)`: is the popup tracker on (target discovery took)?
#[must_use]
pub fn on(b: &Browser) -> bool {
    b.popups(|t| t.on)
}

fn held(b: &Browser) -> bool {
    b.pending_dialog().is_some()
}

/// `begin(b, resume=False)`: the mark an act reads BEFORE it dispatches: popups with a higher `seq` are this act's. Popups still open from before the mark (a page's own timer opened one
/// between acts) are closed here, unreported: they are no act's, and a later act must not inherit a stray. A table with a hole in it (`stale`) is swept against Chrome's own list here too.
/// `resume` is the step that ANSWERS a held dialog: it takes up the mark of the step the dialog blocked. `None` for a browser that cannot say, and then `finish` reports `opened_pages: null`.
pub fn begin(b: &Browser, resume: bool) -> Option<i64> {
    if !on(b) {
        return None;
    }
    let mark = b.popups(|t| {
        let carry = t.carry.take();
        match (resume, carry) {
            (true, Some(c)) => c,
            _ => t.seq,
        }
    });
    if held(b) {
        return Some(mark); // no call can be made at all; the mark is all that can be handed on
    }
    let strays: Vec<String> = b.popups(|t| t.entries.iter().filter(|e| e.open && !e.close_sent && e.seq <= mark && !e.kept).map(|e| e.target.clone()).collect());
    for target in strays {
        if b.popups(|t| t.keeps(&target)) {
            continue; // a popup a timer opened between acts is a tab when the session keeps them
        }
        close(b, &target);
    }
    if b.popups(|t| t.stale) {
        // a sweep that could not run leaves the table stale for the next one
        if let Ok(live) = listing(b) {
            sweep(b, &live, false);
            b.popups(|t| t.stale = false);
        }
    }
    b.popups(|t| {
        t.forget_closed(mark);
    });
    if b.popups(|t| t.keep) {
        b.watch_tabs(true); // until `finish`: only while a step is reading the pipe
    }
    Some(mark)
}

/// `abort(b)`: a step raised between `begin` and `finish`: the tab-dialog watch goes OFF all the same.
pub fn abort(b: &Browser) {
    if on(b) && b.popups(|t| t.keep) {
        b.watch_tabs(false);
    }
}

/// `hold(b, mark)`: a step ended with a dialog held: keep its mark for the step that answers it.
pub fn hold(b: &Browser, mark: Option<i64>) {
    if let (true, Some(m)) = (on(b), mark) {
        b.popups(|t| t.carry = Some(t.carry.map_or(m, |c| c.min(m))));
    }
}

/// `finish(b, mark, res)`: `_finish`, and then the tab-dialog watch OFF again, whatever happened.
pub fn finish(b: &Browser, mark: Option<i64>, res: Value) -> Value {
    let out = finish_inner(b, mark, res);
    if on(b) && b.popups(|t| t.keep) {
        b.watch_tabs(false);
    }
    out
}

/// `_finish(b, mark, res)`: `res` (an act's step) with `opened_pages` and `opened_pages_total` filled from the popups since `mark`. Waits (bounded) for a url, asks Chrome which of them
/// still exist, CLOSES the ones that do, and reads the rows off the tracker. A step Chrome never answered for keeps `opened_pages: null`: it could not look, which is not the same word as
/// none. So does a step that ends with a dialog HELD. Never fails.
fn finish_inner(b: &Browser, mark: Option<i64>, res: Value) -> Value {
    if !matches!(res, Value::Dict(_)) || !on(b) {
        return res;
    }
    let Some(mark) = mark else { return res };
    if held(b) {
        hold(b, Some(mark));
        let mut out = res;
        out.insert("opened_pages", Value::Null);
        out.insert("opened_pages_total", Value::Null);
        return out;
    }
    let Ok((mut rows, total)) = collect(b, mark) else { return res };
    for row in &mut rows {
        page_words(b, row);
    }
    let any = !rows.is_empty();
    let mut out = res.clone();
    out.insert("opened_pages", Value::List(rows.clone()));
    out.insert("opened_pages_total", Value::Int(total));
    if any {
        let mut mine: Vec<iris_cdp::popups::Row> = b.popups(|t| t.entries.iter().filter(|e| e.seq > mark).cloned().collect());
        for dialog in mine.iter_mut().filter_map(|e| e.dialog.as_mut()) {
            dialog.message = b.page_text(&dialog.message);
        }
        let said = match res.get("reason") {
            Some(Value::Str(s)) => s.clone(),
            Some(Value::Null) | None => String::new(),
            Some(other) => iris_script::pyrepr::str_of(other),
        };
        out.insert("reason", Value::Str(reason(&said, &rows, total, &mine)));
    }
    out
}

/// `collect(b, mark)`: `(rows, total)` for the popups opened since `mark`, every one of them closed or asked to close. Chrome's target list is read once and is the authority: a page in it
/// whose opener chain leads to ours is closed whether or not the table has a row for it, and counted if the events never told us.
///
/// # Errors
/// Chrome would not list its targets.
pub fn collect(b: &Browser, mark: i64) -> Result<(Vec<Value>, i64), CdpError> {
    let (fresh, stale, seq) = b.popups(|t| (t.entries.iter().filter(|e| e.seq > mark).map(|e| e.target.clone()).collect::<Vec<_>>(), t.stale, t.seq));
    if fresh.is_empty() && !stale {
        return Ok((vec![], seq - mark));
    }
    let live = target_list(b, &fresh)?;
    let mut all = fresh.clone();
    for target in &fresh {
        if !live.iter().any(|(k, _)| k == target) {
            b.popups(|t| {
                if let Some(e) = t.row_mut(target) {
                    if e.open {
                        e.open = false;
                        e.closed_by_iris = e.close_sent;
                    }
                }
            });
        }
    }
    all.extend(sweep(b, &live, true));
    let mut order: Vec<(i64, String)> = all.iter().filter_map(|t| b.popups(|tr| tr.row(t).map(|e| (e.seq, e.target.clone())))).collect();
    order.sort();
    order.dedup();
    for (_, target) in &order {
        let open = b.popups(|t| t.row(target).is_some_and(|e| e.open));
        if open && !b.popups(|t| t.keeps(target)) {
            close(b, target);
        }
    }
    b.popups(|t| t.stale = false);
    let (rows, seq) = b.popups(|t| (order.iter().take(LIST_LIMIT).filter_map(|(_, target)| t.row(target).map(row)).collect::<Vec<_>>(), t.seq));
    Ok((rows, seq - mark))
}

/// `{target id: info}` of the page targets Chrome has now, in the order it listed them.
pub type Live = Vec<(String, Value)>;

/// `_listing(b)`: the page targets Chrome has now.
///
/// # Errors
/// Chrome would not list its targets.
pub fn listing(b: &Browser) -> Result<Live, CdpError> {
    let r = b.call(None, "Target.getTargets", codec::dict(vec![]), Deadline::after(Duration::from_secs(15)))?;
    let mut live = Vec::new();
    if let Some(Value::List(infos)) = r.get("targetInfos") {
        for info in infos {
            if info.get("type").and_then(Value::as_str) == Some("page") {
                if let Some(id) = info.get("targetId").and_then(Value::as_str) {
                    live.retain(|(k, _): &(String, Value)| k != id);
                    live.push((id.to_string(), info.clone()));
                }
            }
        }
    }
    Ok(live)
}

/// `_chained(t, live)`: the ids in `live` whose `openerId` chain leads to our page, through the listing and the opener set.
fn chained(top: Option<&str>, known: &dyn Fn(&str) -> bool, live: &Live) -> BTreeSet<String> {
    let mut mine: BTreeSet<String> = BTreeSet::new();
    let mut grew = true;
    while grew {
        grew = false;
        for (tid, info) in live {
            if mine.contains(tid) || Some(tid.as_str()) == top {
                continue;
            }
            let opener = info.get("openerId").and_then(Value::as_str);
            if opener.is_some_and(|o| Some(o) == top || known(o) || mine.contains(o)) {
                mine.insert(tid.clone());
                grew = true;
            }
        }
    }
    mine
}

/// `_sweep(b, t, live, adopt)`: close every live page that is ours. Returns the targets adopted (pages the events missed). `adopt` counts a page nobody had counted as this act's (the
/// collector); `begin` closes it unreported. A page the table already has a row for is left to the caller's own loop, which also marks it.
pub fn sweep(b: &Browser, live: &Live, adopt: bool) -> Vec<String> {
    let mut adopted = Vec::new();
    let mine = b.popups(|t| {
        let known = |id: &str| t.is_known(id);
        chained(t.top.as_deref(), &known, live)
    });
    for tid in mine {
        let state = b.popups(|t| t.row(&tid).map(|e| e.open));
        match state {
            None => {
                let got = if adopt { live.iter().find(|(k, _)| *k == tid).and_then(|(_, info)| b.popups(|t| t.adopt(info))) } else { None };
                match got {
                    None => {
                        b.popups(|t| t.remember_key(&tid));
                        close(b, &tid);
                    }
                    Some(target) => adopted.push(target),
                }
            }
            Some(false) => {
                close(b, &tid); // Chrome still lists a page the table believed gone
            }
            Some(true) => {}
        }
    }
    adopted
}

/// `_target_list(b, t, fresh)`: the page targets Chrome has now, waiting a bounded time for pending urls. The target list is the truth about which popups still exist and the only place
/// a popup's pending url (a download popup's attachment, a navigation not yet committed) shows without an event.
fn target_list(b: &Browser, fresh: &[String]) -> Result<Live, CdpError> {
    let end = Instant::now() + URL_WAIT;
    loop {
        let live = listing(b)?;
        let mut waiting = false;
        for target in fresh {
            let Some((_, info)) = live.iter().find(|(k, _)| k == target) else { continue };
            b.popups(|t| t.take(target, info));
            if b.popups(|t| t.row(target).is_some_and(|e| blank(&e.url) && e.open)) {
                waiting = true;
            }
        }
        if !waiting || Instant::now() >= end {
            return Ok(live);
        }
        std::thread::sleep(URL_POLL);
    }
}

/// `_close(b, t, target)`: ask Chrome to close a popup and mark it so. A refusal leaves it open and honest about it.
pub fn close(b: &Browser, target: &str) {
    let ok = b.close_target(target);
    if ok {
        b.popups(|t| {
            if let Some(e) = t.row_mut(target) {
                e.open = false;
                e.closed_by_iris = true;
                e.close_sent = true;
            }
        });
    }
}

/// A row's title and dialog message are the new page's words: without the values typed on this browser (its url is an address, scrubbed whole with the rest of the step).
fn page_words(b: &Browser, row: &mut Value) {
    if let Some(Value::Str(title)) = row.get("title").cloned() {
        row.insert("title", Value::Str(b.page_text(&title)));
    }
    if let Some(dialog @ Value::Dict(_)) = row.get("dialog").cloned() {
        if let Some(Value::Str(message)) = dialog.get("message") {
            let mut clean = dialog.clone();
            clean.insert("message", Value::Str(b.page_text(message)));
            row.insert("dialog", clean);
        }
    }
}

/// `_row(entry)`: one `opened_pages` row. The url is the popup's own text, masked of user information and escaped.
#[must_use]
pub fn row(e: &iris_cdp::popups::Row) -> Value {
    let url = if blank(&e.url) { None } else { Some(policy::redact(&e.url, URL_KEEP)) };
    let refusal = url.as_ref().and_then(|_| policy::check_target(&e.url, &[]));
    let ok: Option<bool> = url.as_ref().map(|_| refusal.is_none());
    let mut out = pydict! {
        "target" => Value::Str(text::printable(&e.target, Some(64)).into_string()),
        "url" => url.map_or(Value::Null, Value::Str),
        // The title is a web page's own text: iris reports it for a page it would open and for no other (a refused scheme's content never reaches a result).
        "title" => if ok == Some(true) { let t = text::printable(&e.title, None).into_string(); if t.is_empty() { Value::Null } else { Value::Str(t) } } else { Value::Null },
        "nested" => Value::Bool(e.nested),
        "can_access_opener" => e.can_access_opener.map_or(Value::Null, Value::Bool),
        "scheme_ok" => ok.map_or(Value::Null, Value::Bool),
        "scheme" => if ok == Some(false) { refusal.as_ref().and_then(|r| r.scheme.clone()).map_or(Value::Null, Value::Str) } else { Value::Null },
        "state" => vs(if e.open { "open" } else { "closed" }),
        "closed_by_iris" => Value::Bool(e.closed_by_iris),
        // P7-29: the opaque tab id of a popup the session KEPT (`keep_tabs`), else None.
        "tab" => if e.kept && e.open { e.tab.clone().map_or(Value::Null, Value::Str) } else { Value::Null }
    };
    if let Some(d) = &e.dialog {
        out.insert("dialog", pydict! {
            "type" => Value::Str(d.kind.clone()),
            "message" => Value::Str(text::printable(&d.message, Some(DIALOG_TEXT_LIMIT)).into_string()),
            "answer" => Value::Str(d.answer.clone())
        });
    }
    out
}

/// `_reason(reason, rows, total, mine)`: the step's reason with the popups said out loud, so a CLI reader of the sentence is not misled. `mine` is every row of this act, not only the
/// listed ones: one that would not close is not hidden by the eight that did, and one that closed itself is not credited to iris.
#[must_use]
pub fn reason(reason: &str, rows: &[Value], total: i64, mine: &[iris_cdp::popups::Row]) -> String {
    let first = &rows[0];
    let shown = match first.get("url") {
        Some(Value::Str(u)) => u.clone(),
        _ => "no url yet".to_string(),
    };
    let kept = mine.iter().filter(|e| e.kept && e.open).count();
    let still = mine.iter().filter(|e| e.open && !e.kept).count();
    let selfclosed = mine.iter().filter(|e| !e.open && !e.closed_by_iris).count();
    let mut tail = if still > 0 {
        format!("{still} could not be closed and are still open")
    } else if kept > 0 {
        if mine.len() > kept {
            format!("iris kept {kept} as tab(s) (`tabs` lists them; none became the session's page) and closed the other {}", mine.len() - kept - selfclosed)
        } else {
            format!("iris kept {kept} as tab(s) (`tabs` lists them), none became the session's page")
        }
    } else if selfclosed > 0 {
        format!("iris closed the rest and {selfclosed} had closed themselves, none was followed")
    } else {
        "iris closed them, none was followed".to_string()
    };
    let asked: Vec<&iris_cdp::popups::DialogRec> = mine.iter().filter_map(|e| e.dialog.as_ref()).collect();
    if let Some(first_ask) = asked.first() {
        let message = pystr::str_repr(&first_ask.message);
        let rest = if first_ask.answer == "held" {
            ": the page is BLOCKED on it and iris answered nothing (`tab switch` to it, then answer with the dialog verb, or `tab close` it)".to_string()
        } else {
            format!(" that iris {}", first_ask.answer)
        };
        tail.push_str(&format!("; {} of them raised a {} dialog ({message}){rest}", asked.len(), first_ask.kind));
    }
    format!("{reason}; it opened {total} new page(s) (the first: {shown}), {tail}")
}
