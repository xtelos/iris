//! The page readings of the checks that need nothing but the page and the accessibility tree (P8-29): `overflow`, `images`, `occlusion`,
//! `offscreen` and the accessibility reading (`a11y`, the check named `unlabeled`), each as the frozen Python's module answers it.
//!
//! **EVERY MEASURING PROBE RUNS IN IRIS'S ISOLATED WORLD (I-7).** The reads below go through [`probe`], which is `closed::probe_top`: the top
//! frame's world made by `Page.createIsolatedWorld`. There is no overload that evaluates in the page's world, a world that cannot be created
//! is an `Err`, and an `Err` is `None`: "iris could not look", which reaches no arm and is never read as a clean page (T-12). A page that
//! redefines `innerWidth`, `JSON` or `getBoundingClientRect` therefore cannot move a reading (`tests/probes_real.rs`).
//!
//! Each `read` returns `None` where the Python returns `None` (the page could not be asked, the answer was not a dict): a reading that was
//! not taken is never a reading of zero.
//!
//! The frame survey (`frames.Survey`, P8-30) adds the readings of same-origin frames under `frames`/`frames_read` and the scope counts of
//! occlusion (`frame_reads`); a reading here is the top document's own, and the survey that follows it adds the frames'.

use std::time::Duration;

use iris_cdp::{codec, Browser, Page};
use iris_script::pyrepr;
use iris_verdict::{pystr, text, Value};

use crate::{ax, closed, netwatch, pagejs};

// ---------------------------------------------------------------------------------------------------------------- helpers

/// A JSON number that is not a bool (`isinstance(x, (int, float)) and not isinstance(x, bool)`).
#[must_use]
pub fn num(v: Option<&Value>) -> Option<f64> {
    match v {
        Some(Value::Int(n)) => Some(*n as f64),
        Some(Value::Float(f)) => Some(*f),
        _ => None,
    }
}

/// An `int` that is not a bool.
#[must_use]
pub fn int(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Int(n)) => Some(*n),
        _ => None,
    }
}

/// `x or 0` for a count the page sent.
#[must_use]
pub fn count(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Int(n)) => *n,
        Some(Value::Float(f)) => *f as i64,
        Some(Value::Bool(true)) => 1,
        _ => 0,
    }
}

/// `"%d" % x` for a number: floats truncate toward zero. A non-number is what the Python raises on; the sentence says `?`.
#[must_use]
pub fn d(v: Option<&Value>) -> String {
    num(v).map_or_else(|| "?".to_string(), |f| format!("{}", f.trunc() as i64))
}

/// `_text.printable(x, limit)`: `""` for anything that is not text.
#[must_use]
pub fn ptxt(v: Option<&Value>, limit: Option<usize>) -> String {
    match v {
        Some(Value::Str(s)) => text::printable(s, limit).into_string(),
        _ => String::new(),
    }
}

/// `'{:,}'.format(n)`.
#[must_use]
pub fn thousands(n: i64) -> String {
    let digits = n.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    if n < 0 { format!("-{out}") } else { out }
}

/// `_worlds.probe(b, expression, timeout=...)` in the top frame, then `json.loads` of the page's own JSON text. `None` is "could not ask".
pub fn probe_json(b: &Browser, page: &Page, expression: &str, timeout: f64) -> Option<Value> {
    let raw = closed::probe_top(b, page, expression, timeout).ok()?;
    let Value::Str(s) = raw else { return None };
    iris_state::json::loads_probe(s.as_bytes()).ok()
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    match v.get(key) {
        Some(Value::List(l)) => l,
        _ => &[],
    }
}

// ---------------------------------------------------------------------------------------------------------------- overflow

/// `overflow.TOLERANCE_PX`.
pub const OVERFLOW_TOLERANCE_PX: f64 = 1.0;
/// `overflow.MAX_NAMED`.
pub const OVERFLOW_MAX_NAMED: usize = 4;
const OVERFLOW_KEYS: [&str; 9] = ["overflow", "scroll_width", "client_width", "culprits", "reachable", "viewport_width", "scrollbar_width", "scanned", "truncated"];

/// `overflow.read`: the page's own horizontal geometry, or `None` if it could not be asked.
pub fn overflow_read(b: &Browser, page: &Page, viewport_width: Option<i64>, survey: Option<&mut crate::frames::Survey>) -> Option<Value> {
    let mut out = probe_json(b, page, &pagejs::overflow_read(), 15.0)?;
    if overflow_unread(Some(&out)) {
        // A DICT WHOSE `overflow` IS NOT A NUMBER IS NOT A READING (`overflow.read`, C-10): the probe answers JSON and a NaN is JSON null, so an XHTML
        // document whose root is a `<form>` holding a control named `scrollWidth` read `{overflow: null, culprits: [...]}` and the page passed. Nothing
        // was read, so it is `None`, as a probe that failed.
        return None;
    }
    out.insert("viewport_width", viewport_width.map_or(Value::Null, Value::Int));
    if b.emulated().device.is_some() {
        // UNDER A NAMED DEVICE THERE IS NO SCROLLBAR TO MEASURE (P6-28 review round 3). Its scrollbars overlay (measured), and `innerWidth - clientWidth` is
        // then the page shrunk to fit its widest content (516 px on an iPhone for a 1500 px page), which the reason would call "this platform's 516px
        // scrollbar" and point at `width: 100vw`. The overflow itself is still the LAYOUT's, so it is read as it was.
        out.insert("scrollbar_width", Value::Int(0));
    }
    let mut reading = Value::Dict(OVERFLOW_KEYS.iter().map(|k| ((*k).to_string(), out.get(k).cloned().unwrap_or(Value::Null))).collect());
    // THE FRAMES (P6-30): the same reading of every same-origin frame iris can read, under `frames` (the ones that pan sideways) and `frames_read`
    // (how many were read). Both keys are ABSENT when no frame was read, so a page without readable frames reads as it always did.
    if let Some(sv) = survey.filter(|sv| !sv.readable().is_empty()) {
        let (found, read) = crate::frame_reads::overflow_frames(b, page, sv, &OVERFLOW_KEYS);
        reading.insert("frames", Value::List(found));
        reading.insert("frames_read", Value::Int(read));
    }
    Some(reading)
}

/// `overflow.unread`: true when `reading` is not a reading of the page's own horizontal geometry, `None` or a dict whose `overflow` is not a finite number.
/// The one test `overflow_read` and the judge share.
#[must_use]
pub fn overflow_unread(reading: Option<&Value>) -> bool {
    !reading.is_some_and(|r| matches!(r, Value::Dict(_)) && num(r.get("overflow")).is_some_and(f64::is_finite))
}

/// `overflow._overflowing_frames`: the frames of a reading that pan sideways, each a reading shaped like the page's own. A widget slot's (`small`)
/// is read and never a verdict.
fn overflowing_frames(reading: &Value) -> Vec<&Value> {
    list(reading, "frames").iter().filter(|e| matches!(e, Value::Dict(_)) && num(e.get("overflow")).is_some_and(|o| o > OVERFLOW_TOLERANCE_PX) && e.get("small") != Some(&Value::Bool(true))).collect()
}

/// `overflow.overflows`: is this a real overshoot, the page's own or a frame's. False for `None`, which is blindness and not a pass.
#[must_use]
pub fn overflows(reading: Option<&Value>) -> bool {
    reading.is_some_and(|r| crate::ax::truthy(Some(r)) && (num(r.get("overflow")).is_some_and(|o| o > OVERFLOW_TOLERANCE_PX) || !overflowing_frames(r).is_empty()))
}

/// `overflow.reason`: states the observation, asserts no cause. A reading with no overflowing frame is the one document's sentence; one with frames
/// names each by its host after the page's own sentence (when the page overflows too), or alone.
#[must_use]
pub fn overflow_reason(reading: &Value) -> String {
    let frames = overflowing_frames(reading);
    if frames.is_empty() {
        return overflow_sentence(reading, "this page");
    }
    let mut parts: Vec<String> = Vec::new();
    if num(reading.get("overflow")).is_some_and(|o| o > OVERFLOW_TOLERANCE_PX) {
        parts.push(overflow_sentence(reading, "this page"));
    }
    for entry in frames.iter().take(OVERFLOW_MAX_NAMED) {
        let host = ptxt(entry.get("frame"), Some(crate::frames::LABEL_LIMIT));
        parts.push(format!("in the frame {}, {}", if host.is_empty() { "?" } else { &host }, overflow_sentence(entry, "that frame")));
    }
    if frames.len() > OVERFLOW_MAX_NAMED {
        parts.push(format!("and {} more frame(s) overflow", frames.len() - OVERFLOW_MAX_NAMED));
    }
    parts.join("; ")
}

fn overflow_sentence(reading: &Value, what: &str) -> String {
    let over = reading.get("overflow");
    let client = reading.get("client_width");
    let culprits = list(reading, "culprits");
    let mut head = if reading.get("reachable") == Some(&Value::Bool(false)) {
        format!("content runs {}px past the {}px viewport AND an ancestor clips the horizontal overflow, so that content cannot be scrolled to at all", d(over), d(client))
    } else {
        format!("content runs {}px past the {}px viewport, so {what} pans sideways", d(over), d(client))
    };
    let bar = num(reading.get("scrollbar_width")).unwrap_or(0.0);
    if bar != 0.0 && num(over).is_some_and(|o| o <= bar) {
        head.push_str(&format!(
            " (that is within this platform's {}px scrollbar, which is what `width: 100vw` overshoots by; a machine with overlay scrollbars would read 0)",
            d(reading.get("scrollbar_width"))
        ));
    }
    if culprits.is_empty() {
        return format!("{head}; iris could not name an element responsible for it");
    }
    let named = culprits
        .iter()
        .map(|c| {
            let t = c.get("text");
            let tail = if crate::ax::truthy(t) { format!(", {}", pystr::str_repr(&ptxt(t, None))) } else { String::new() };
            format!("{} (reaches {}px{tail})", ptxt(c.get("name"), None), d(c.get("right")))
        })
        .collect::<Vec<_>>()
        .join(", ");
    let tail = if crate::ax::truthy(reading.get("truncated")) {
        format!(" (iris looked at the first {} elements only, so a wider one may not be listed)", reading.get("scanned").map_or_else(|| "None".to_string(), pyrepr::str_of))
    } else {
        String::new()
    };
    format!("{head}. Widest element(s) past the edge: {named}{tail}")
}

// ---------------------------------------------------------------------------------------------------------------- images

/// `images.NAME_LIMIT`.
pub const IMAGES_NAME_LIMIT: usize = 60;
/// `images.MAX_NAMED`.
pub const IMAGES_MAX_NAMED: usize = 4;
/// `ritual_capture._IMAGE_RECHECK_SECONDS`: a broken image is looked at once more after this long.
pub const IMAGE_RECHECK_SECONDS: f64 = 0.6;

/// `images._is_foreign`: is this image's source off the page's own scope.
fn is_foreign(src: Option<&Value>, page_url: &str, policy: &str, also_hosts: &[String]) -> bool {
    let Some(Value::Str(src)) = src else { return false };
    if src.trim_matches(|c: char| pystr::is_space(c)).is_empty() {
        return false;
    }
    let mut s = src.as_str();
    for wrapper in ["blob:", "filesystem:"] {
        while let Some(rest) = s.strip_prefix(wrapper) {
            s = rest;
        }
    }
    if netwatch::origin_of(s) == (None, None, None) {
        return false;
    }
    !netwatch::in_scope(page_url, Some(s), policy, also_hosts)
}

fn images_once(b: &Browser, page: &Page, page_url: &str, policy: &str, also_hosts: &[String]) -> Option<Value> {
    let out = probe_json(b, page, &pagejs::images_read(), 15.0)?;
    if !matches!(out, Value::Dict(_)) {
        return None;
    }
    let Some(Value::List(groups)) = out.get("groups") else { return None };
    let (mut mine, mut theirs): (Vec<Value>, Vec<Value>) = (Vec::new(), Vec::new());
    let (mut own_total, mut foreign_total) = (0_i64, 0_i64);
    for g in groups {
        if !matches!(g, Value::Dict(_)) {
            return None;
        }
        let n = count(g.get("count"));
        let foreign = is_foreign(g.get("origin"), page_url, policy, also_hosts);
        if foreign {
            foreign_total += n;
        } else {
            own_total += n;
        }
        for entry in list(g, "entries") {
            let mut e = entry.clone();
            e.insert("third_party", Value::Bool(foreign));
            if foreign { &mut theirs } else { &mut mine }.push(e);
        }
    }
    if own_total + foreign_total != count(out.get("broken_total")) {
        return None;
    }
    let key = |e: &Value| num(e.get("i")).unwrap_or(0.0);
    mine.sort_by(|a, b| key(a).total_cmp(&key(b)));
    theirs.sort_by(|a, b| key(a).total_cmp(&key(b)));
    mine.truncate(IMAGES_NAME_LIMIT);
    theirs.truncate(IMAGES_NAME_LIMIT);
    let or0 = |k: &str| Value::Int(count(out.get(k)));
    Some(Value::Dict(vec![
        ("broken".to_string(), Value::List(mine)),
        ("third_party".to_string(), Value::List(theirs)),
        ("broken_total".to_string(), Value::Int(own_total)),
        ("third_party_total".to_string(), Value::Int(foreign_total)),
        ("total".to_string(), or0("total")),
        ("loading".to_string(), or0("loading")),
        ("sourceless".to_string(), or0("sourceless")),
        ("hidden".to_string(), or0("hidden")),
        ("truncated".to_string(), Value::Bool(own_total > IMAGES_NAME_LIMIT as i64)),
        ("third_party_truncated".to_string(), Value::Bool(foreign_total > IMAGES_NAME_LIMIT as i64)),
        ("unread_scopes".to_string(), or0("unread_scopes")),
    ]))
}

/// `images.read`: every `<img>` that finished loading and produced nothing, split into the page's own and other hosts'. A page that looks
/// broken is read once more after `recheck` seconds (an image still decoding reads broken for a moment).
pub fn images_read(b: &Browser, page: &Page, page_url: &str, policy: &str, also_hosts: &[String], recheck: f64) -> Option<Value> {
    let first = images_once(b, page, page_url, policy, also_hosts);
    if recheck == 0.0 || first.is_none() || !images_broken(first.as_ref()) {
        return first;
    }
    std::thread::sleep(Duration::from_secs_f64(recheck));
    images_once(b, page, page_url, policy, also_hosts).or(first)
}

fn own_total(r: &Value) -> i64 {
    let listed = list(r, "broken").len() as i64;
    listed.max(int(r.get("broken_total")).unwrap_or(0))
}

fn foreign_total(r: &Value) -> i64 {
    let listed = list(r, "third_party").len() as i64;
    listed.max(int(r.get("third_party_total")).unwrap_or(0))
}

/// `images.broken`.
#[must_use]
pub fn images_broken(r: Option<&Value>) -> bool {
    r.is_some_and(|r| crate::ax::truthy(Some(r)) && own_total(r) > 0)
}

fn image_host(url: Option<&Value>) -> String {
    let host = match url {
        Some(Value::Str(u)) => netwatch::origin_of(u).1,
        _ => None,
    };
    text::printable(host.as_deref().unwrap_or("unknown host"), Some(80)).into_string()
}

fn image_named(e: &Value) -> String {
    let address = e.get("src").and_then(Value::as_str).map(|u| Value::Str(iris_verdict::userinfo::mask_ref(u)));
    let mut src = ptxt(address.as_ref().or_else(|| e.get("src")), None);
    let alt = ptxt(e.get("alt"), Some(120));
    if src.chars().count() > 90 {
        let tail: String = src.chars().skip(src.chars().count() - 87).collect();
        src = format!("...{tail}");
    }
    format!("{src}{}", if alt.is_empty() { String::new() } else { format!(" (alt {})", pystr::str_repr(&alt)) })
}

/// `images.reason`.
#[must_use]
pub fn images_reason(r: &Value) -> String {
    let mine = list(r, "broken");
    let theirs = list(r, "third_party");
    let total = own_total(r);
    let named = mine.iter().take(IMAGES_MAX_NAMED).map(image_named).collect::<Vec<_>>().join(", ");
    let more = if mine.len() <= IMAGES_MAX_NAMED { String::new() } else { format!(" and {} more", mine.len() - IMAGES_MAX_NAMED) };
    let mut head = format!(
        "{total} image(s) on this page finished loading and produced nothing, so there is a hole where each one should be: {}{more}",
        if named.is_empty() { "(none could be named)" } else { &named }
    );
    if total > mine.len() as i64 {
        head.push_str(&format!(" ({total} broken image(s) in all; only the first {} are listed)", mine.len()));
    }
    let n_theirs = foreign_total(r);
    if n_theirs > 0 {
        let hosts = theirs.iter().take(IMAGES_MAX_NAMED).map(|e| image_host(e.get("src"))).collect::<Vec<_>>().join(", ");
        head.push_str(&format!(
            ". iris also found {n_theirs} broken image(s) on OTHER hosts ({hosts}), which are not counted here: under the default resolver policy iris killed those itself, and under --allow-all-hosts they are somebody else's"
        ));
    }
    head
}

/// `images.third_party_note`: the sentence a pass carries about broken images on other hosts, or `""`.
#[must_use]
pub fn images_third_party_note(r: Option<&Value>, blackhole: bool) -> String {
    let Some(r) = r else { return String::new() };
    let n_theirs = foreign_total(r);
    if n_theirs == 0 {
        return String::new();
    }
    let hosts = list(r, "third_party").iter().take(IMAGES_MAX_NAMED).map(|e| image_host(e.get("src"))).collect::<Vec<_>>().join(", ");
    let why = if blackhole {
        "under the default resolver policy iris killed those itself, so this verdict says nothing about them"
    } else {
        "iris blackholed NOTHING on this run (--allow-all-hosts), so those really did fail; they are somebody else's and are not counted against this page"
    };
    format!("{n_theirs} image(s) from OTHER hosts produced nothing ({hosts}); {why}")
}

// ---------------------------------------------------------------------------------------------------------------- occlusion

/// `occlusion.MAX_NAMED`.
pub const OCCLUSION_MAX_NAMED: usize = 4;
/// `occlusion.SCAN_LIMIT`.
pub const OCCLUSION_SCAN_LIMIT: i64 = 400;
const OCCLUSION_KEYS: [&str; 14] = [
    "occluded", "scroll_clears", "occluded_total", "scroll_clears_total", "below_fold", "controls", "tested", "hit_testable", "in_view", "not_interactive", "unmeasured", "unreached", "truncated", "unread_scopes",
];

/// `occlusion.read`: controls no scroll position makes clickable, or `None` when it could not be asked.
pub fn occlusion_read(b: &Browser, page: &Page, timeout: f64, survey: Option<&mut crate::frames::Survey>) -> Option<Value> {
    let out = probe_json(b, page, &pagejs::occlusion_sweep(), timeout)?;
    if !matches!(out, Value::Dict(_)) {
        return None;
    }
    let mut reading = Value::Dict(OCCLUSION_KEYS.iter().map(|k| ((*k).to_string(), out.get(k).cloned().unwrap_or(Value::Null))).collect());
    if let Some(sv) = survey.filter(|sv| !sv.readable().is_empty()) {
        crate::frame_reads::occlusion_add_frames(b, page, &mut reading, sv, timeout);
    }
    Some(reading)
}

/// `occlusion.occluded`.
#[must_use]
pub fn occluded(r: Option<&Value>) -> bool {
    r.is_some_and(|r| crate::ax::truthy(Some(r)) && crate::ax::truthy(r.get("occluded")))
}

/// `occlusion.moved_clause`: the page could not be put back after a sweep that scrolled it (frames only, P8-30).
#[must_use]
pub fn occlusion_moved_clause(r: Option<&Value>) -> String {
    let Some(Value::List(failed)) = r.and_then(|r| r.get("restore_failed")) else { return String::new() };
    if failed.is_empty() {
        return String::new();
    }
    let names = failed.iter().filter_map(Value::as_str).take(OCCLUSION_MAX_NAMED).map(|n| text::printable(n, Some(80)).into_string()).collect::<Vec<_>>().join(", ");
    format!(
        "the occlusion sweep scrolled the page to look and iris could not put back the scroll position of {}, so the page it leaves is not the page it was given",
        if names.is_empty() { "a document" } else { &names }
    )
}

/// `occlusion.unreached_clause`.
#[must_use]
pub fn occlusion_unreached_clause(r: Option<&Value>) -> String {
    let Some(n) = r.and_then(|r| int(r.get("unreached"))).filter(|n| *n >= 1) else { return String::new() };
    format!(
        "the occlusion sweep found {n} control(s) in the viewport that no probe point could reach (under the scrollbar or past the edge of the page), so iris cannot say whether anything covers {}",
        if n == 1 { "it" } else { "them" }
    )
}

fn occ_total(r: &Value, key: &str, listed: &[Value]) -> i64 {
    match int(r.get(&format!("{key}_total"))) {
        Some(t) if t >= listed.len() as i64 => t,
        _ => listed.len() as i64,
    }
}


fn occ_counts(r: &Value) -> (i64, Option<i64>) {
    (int(r.get("tested")).unwrap_or(OCCLUSION_SCAN_LIMIT), int(r.get("hit_testable")))
}

fn occlusion_behind(listed: &[Value]) -> String {
    const COVERS: [(&str, &str, &str); 2] = [
        ("modal", "an open modal dialog", "what is under it cannot be used while it is open: close it first, or it is a defect if it should not be open"),
        ("overlay", "a full-viewport overlay", "what is under it cannot be used while it is open: usually a modal's backdrop, so close the modal first, or it is a defect if it should not be open"),
    ];
    let mut parts: Vec<String> = Vec::new();
    for (key, what, meaning) in COVERS {
        let n = listed.iter().filter(|e| e.get("cover").and_then(Value::as_str) == Some(key)).count();
        if n == 0 {
            continue;
        }
        let who = if listed.len() == 1 {
            "it is".to_string()
        } else if n == listed.len() {
            format!("all {n} listed are")
        } else {
            format!("{n} of the {} listed are", listed.len())
        };
        parts.push(format!("{who} behind {what} ({meaning})"));
    }
    if parts.is_empty() { String::new() } else { format!("; {}", parts.join("; ")) }
}

/// `occlusion.reason`.
#[must_use]
pub fn occlusion_reason(r: &Value) -> String {
    let bad = list(r, "occluded");
    let cleared = list(r, "scroll_clears");
    let first: Vec<Value> = bad.iter().take(OCCLUSION_MAX_NAMED).cloned().collect();
    let named = first
        .iter()
        .map(|e| {
            let t = e.get("text");
            let text = if crate::ax::truthy(t) { format!(" ({})", pystr::str_repr(&ptxt(t, None))) } else { String::new() };
            let frame = if crate::ax::truthy(e.get("frame")) { format!(" in the frame {}", ptxt(e.get("frame"), Some(80))) } else { String::new() };
            let by = ptxt(e.get("covered_by"), None);
            format!("{}{text}{frame} covered by {}", ptxt(e.get("name"), None), if by.is_empty() { "something iris could not name".to_string() } else { by })
        })
        .collect::<Vec<_>>()
        .join(", ");
    let mut head = format!("{} of {} control(s) on this page cannot be clicked at any scroll position: {named}", occ_total(r, "occluded", bad), count(r.get("tested")));
    head.push_str(&occlusion_behind(&first));
    if !cleared.is_empty() {
        head.push_str(&format!(
            "; a further {} WERE in the viewport, were covered where they sat, and became clickable once scrolled to, which is what a sticky header does and is not a defect",
            occ_total(r, "scroll_clears", cleared)
        ));
    }
    if crate::ax::truthy(r.get("truncated")) {
        let (tested, total) = occ_counts(r);
        let of = total.map_or_else(String::new, |t| format!(" of {} hit-testable", thousands(t)));
        head.push_str(&format!(
            "; iris hit-tested only {}{of} control(s) (the ones in the viewport first, then in document order), so a further covered one may not be listed",
            thousands(tested)
        ));
    }
    head
}

/// `occlusion.truncation_note`: a pass over a capped sweep says so.
#[must_use]
pub fn occlusion_truncation_note(r: Option<&Value>) -> String {
    let Some(r) = r.filter(|r| matches!(r, Value::Dict(_)) && crate::ax::truthy(r.get("truncated"))) else { return String::new() };
    let (tested, total) = occ_counts(r);
    match total {
        None => format!("occlusion hit-tested only {} control(s), the ones in the viewport first and then in document order, so a covered control among the rest is not ruled out", thousands(tested)),
        Some(t) => format!(
            "occlusion examined {} of {} hit-testable controls, the ones in the viewport first and then in document order; the other {} were not examined, so a covered control among them is not ruled out",
            thousands(tested),
            thousands(t),
            thousands(t - tested)
        ),
    }
}

/// `occlusion.partial_note`: what a frame's controls under the embedding page's cover say (frames, P8-30): none in a top-document reading.
#[must_use]
pub fn occlusion_partial_note(r: Option<&Value>) -> String {
    let Some(Value::List(partly)) = r.and_then(|r| r.get("partly_read")) else { return String::new() };
    let mut bits: Vec<String> = Vec::new();
    for e in partly.iter().take(OCCLUSION_MAX_NAMED) {
        if !matches!(e, Value::Dict(_)) {
            continue;
        }
        let host = ptxt(e.get("frame"), Some(crate::frames::LABEL_LIMIT));
        let host = if host.is_empty() { "a frame".to_string() } else { host };
        if crate::ax::truthy(e.get("covered_total")) {
            let named = list(e, "covered")
                .iter()
                .take(OCCLUSION_MAX_NAMED)
                .filter(|c| matches!(c, Value::Dict(_)))
                .map(|c| {
                    let name = ptxt(c.get("name"), None);
                    let by = ptxt(c.get("covered_by"), None);
                    format!("{} under {}", if name.is_empty() { "a control" } else { &name }, if by.is_empty() { "something iris could not name" } else { &by })
                })
                .collect::<Vec<_>>()
                .join(", ");
            bits.push(format!(
                "{} control(s) in the frame {host} sit under something the embedding page draws ({named}) and iris did not scroll to see whether that clears",
                d(e.get("covered_total"))
            ));
        }
        if crate::ax::truthy(e.get("untested")) {
            bits.push(format!("{} control(s) in the frame {host} could not be tested against the embedding page", d(e.get("untested"))));
        }
    }
    bits.join("; ")
}

// ---------------------------------------------------------------------------------------------------------------- offscreen

const OFFSCREEN_KEYS: [&str; 13] = ["off_left", "off_right", "above", "n_off_left", "n_off_right", "n_above", "sr_only", "off_canvas", "below_fold", "on_screen", "examined", "truncated", "viewport"];

/// `offscreen.read`: text and controls outside the layout viewport, counted and named; `None` when it could not be asked.
pub fn offscreen_read(b: &Browser, page: &Page, timeout: f64) -> Option<Value> {
    // UNDER A DEVICE "THE VIEWPORT" IS WHAT THE PICTURE SHOWS (P6-28 review round 3): a page wider than the 980 layout viewport is shown shrunk to fit, and
    // calling every control between x 980 and the page's width "off to the right" described a part of the page the capture holds. `picture_js` puts the
    // picture's CSS size there; `None` is a page scale iris could not read, and the reading is withheld.
    let expression = crate::emulation::picture_js(b, page, &pagejs::offscreen_read(&[4000, 6, 6, 6])).ok()??;
    let out = probe_json(b, page, &expression, timeout)?;
    if !matches!(out, Value::Dict(_)) {
        return None;
    }
    Some(Value::Dict(OFFSCREEN_KEYS.iter().map(|k| ((*k).to_string(), out.get(k).cloned().unwrap_or(Value::Null))).collect()))
}

/// `offscreen.summary`.
#[must_use]
pub fn offscreen_summary(r: Option<&Value>) -> String {
    let Some(r) = r.filter(|r| crate::ax::truthy(Some(r))) else { return String::new() };
    let (left, right, above) = (count(r.get("n_off_left")), count(r.get("n_off_right")), count(r.get("n_above")));
    let n = left + right + above;
    if n == 0 {
        return String::new();
    }
    let named = (list(r, "off_left").len() + list(r, "off_right").len() + list(r, "above").len()) as i64;
    let mut tail = if named >= n { String::new() } else { format!("; only {named} of them are listed") };
    if crate::ax::truthy(r.get("truncated")) {
        tail.push_str(&format!("; and the sweep stopped after {} element(s), so there may be more it never looked at", count(r.get("examined"))));
    }
    format!(
        "{n} text/control node(s) sit outside the layout viewport ({left} off to the left, {right} off to the right, {above} above), of which {} are inside an off-canvas panel; {} sr-only node(s) and {} below the fold are not counted{tail}",
        count(r.get("off_canvas")),
        count(r.get("sr_only")),
        count(r.get("below_fold"))
    )
}

// ---------------------------------------------------------------------------------------------------------------- a11y

/// `a11y.MAX_NAMED`.
pub const A11Y_MAX_NAMED: usize = 5;
const WALK_LIMIT: usize = 64;
const IMAGE_ROLES: [&str; 4] = ["image", "img", "graphics-document", "graphics-symbol"];

/// `a11y.NOT_READ_NOTE`.
pub const A11Y_NOT_READ_NOTE: &str = "the accessibility tree was not read: iris reads it only when asked (--a11y, or a profile's a11y), so no finding here means nothing was looked for";

/// `a11y.not_read`: a run that was not asked says so; that is NOT a reading with zero findings.
#[must_use]
pub fn a11y_not_read() -> Value {
    Value::Dict(vec![("read".to_string(), Value::Bool(false)), ("note".to_string(), Value::Str(A11Y_NOT_READ_NOTE.to_string()))])
}

fn scan(nodes: &[Value], frame: Option<&str>) -> (Vec<Value>, Vec<Value>, i64) {
    use std::collections::HashMap;
    let mut by_id: HashMap<&str, &Value> = HashMap::new();
    for n in nodes {
        if let (Value::Dict(_), Some(id)) = (n, n.get("nodeId").and_then(Value::as_str)) {
            by_id.insert(id, n);
        }
    }
    let parent = |n: &Value| n.get("parentId").and_then(Value::as_str).and_then(|p| by_id.get(p).copied());
    let stop = |role: &str| role == "RootWebArea" || ax::landmark_roles().contains(&role);
    let named_ancestor = |node: &Value| -> bool {
        let (mut seen, mut cur) = (0, parent(node));
        while let Some(c) = cur {
            if seen >= WALK_LIMIT {
                break;
            }
            if ax::role_of(c).is_some_and(|r| stop(&r)) {
                return false;
            }
            if !ax::name_of(c).trim_matches(|ch: char| pystr::is_space(ch)).is_empty() {
                return true;
            }
            cur = parent(c);
            seen += 1;
        }
        false
    };
    let control_ancestor = |node: &Value| -> bool {
        let (mut seen, mut cur) = (0, parent(node));
        while let Some(c) = cur {
            if seen >= WALK_LIMIT {
                break;
            }
            if ax::role_of(c).is_some_and(|r| ax::actionable_roles().contains(&r.as_str())) {
                return true;
            }
            cur = parent(c);
            seen += 1;
        }
        false
    };
    let (mut unlabeled, mut images, mut checked) = (Vec::new(), Vec::new(), 0_i64);
    for node in ax::document_order(nodes) {
        if ax::truthy(node.get("ignored")) {
            continue;
        }
        let Some(role) = ax::role_of(node) else { continue };
        let is_control = ax::actionable_roles().contains(&role.as_str());
        let is_image = IMAGE_ROLES.contains(&role.as_str());
        if !is_control && !is_image {
            continue;
        }
        checked += 1;
        if !ax::name_of(node).trim_matches(|ch: char| pystr::is_space(ch)).is_empty() {
            continue;
        }
        if is_image && (named_ancestor(node) || control_ancestor(node)) {
            continue;
        }
        let entry = Value::Dict(vec![
            ("role".to_string(), Value::Str(role)),
            ("frame".to_string(), frame.map_or(Value::Null, |f| Value::Str(f.to_string()))),
            ("backend_node_id".to_string(), node.get("backendDOMNodeId").cloned().unwrap_or(Value::Null)),
        ]);
        if is_image { &mut images } else { &mut unlabeled }.push(entry);
    }
    (unlabeled, images, checked)
}


fn a11y_result(unlabeled: &[Value], images: &[Value], checked: i64, frames: Option<usize>, unread: &[String], unread_ids: &[String]) -> Value {
    let cap = A11Y_MAX_NAMED * 4;
    let mut out = Value::Dict(vec![
        ("read".to_string(), Value::Bool(true)),
        ("unlabeled".to_string(), Value::List(unlabeled.iter().take(cap).cloned().collect())),
        ("images".to_string(), Value::List(images.iter().take(cap).cloned().collect())),
        ("n_controls".to_string(), Value::Int(unlabeled.len() as i64)),
        ("n_images".to_string(), Value::Int(images.len() as i64)),
        ("findings".to_string(), Value::Int((unlabeled.len() + images.len()) as i64)),
        ("checked".to_string(), Value::Int(checked)),
        ("frames".to_string(), frames.map_or(Value::Null, |f| Value::Int(f as i64))),
        ("unread_frames".to_string(), Value::Int(unread.len() as i64)),
        ("unread".to_string(), Value::List(unread.iter().take(A11Y_MAX_NAMED).map(|u| Value::Str(u.clone())).collect())),
    ]);
    if !unread_ids.is_empty() {
        out.insert("unread_ids", Value::List(unread_ids.iter().map(|u| Value::Str(u.clone())).collect()));
    }
    out
}

/// THE RUST SIDE OF A `cdp-rename` SEAM CASE (`conformance/README.md`, batch 4): the frozen Python's seam edits one `X.call("Domain.command", ...)` of a
/// module to `Domain.commandNo`, so a REAL Chrome answers its own "wasn't found" and the state the code emits for a refused command is read. The native
/// handler never reads that edited copy, so a conformance build is handed the same rename as `IRIS_CONFORMANCE_CDP_RENAME=module=Domain.command` and the
/// one reading of that module asks the renamed command. Compiled in only with the `conformance-seam` feature: a release build has no such door.
fn seamed(module: &str, method: &str) -> String {
    crate::seam::cdp_method(module, method)
}

/// `a11y.read`: unlabeled controls and images off the accessibility tree of every frame, `None` when the tree could not be read.
pub fn a11y_read(b: &Browser, page: &Page, timeout: f64) -> Option<Value> {
    b.call(Some(&page.session), "Accessibility.enable", codec::dict(vec![]), ax::secs(timeout)).ok()?;
    let frames = ax::frames(b, page, timeout);
    let (mut unlabeled, mut images, mut checked) = (Vec::new(), Vec::new(), 0_i64);
    let mut unread: Vec<String> = Vec::new();
    let mut unread_ids: Vec<String> = Vec::new();
    if frames.is_empty() {
        let tree = b.call(Some(&page.session), "Accessibility.getFullAXTree", codec::dict(vec![]), ax::secs(timeout)).ok()?;
        let Some(Value::List(nodes)) = tree.get("nodes") else { return None };
        let (u, i, c) = scan(nodes, None);
        return Some(a11y_result(&u, &i, c, None, &unread, &unread_ids));
    }
    for (index, (fid, furl)) in frames.iter().enumerate() {
        let got = b
            .call(Some(&page.session), &seamed("a11y", "Accessibility.getFullAXTree"), codec::dict(vec![("frameId", Value::Str(fid.clone()))]), ax::secs(timeout))
            .ok()
            .and_then(|t| match t.get("nodes") {
                Some(Value::List(n)) => Some(n.clone()),
                _ => None,
            });
        let Some(nodes) = got else {
            if index == 0 {
                return None;
            }
            unread.push(if furl.is_empty() { fid.clone() } else { furl.clone() });
            unread_ids.push(fid.clone());
            continue;
        };
        let label = if furl.is_empty() { fid.as_str() } else { furl.as_str() };
        let (u, i, c) = scan(&nodes, if index == 0 { None } else { Some(label) });
        unlabeled.extend(u);
        images.extend(i);
        checked += c;
    }
    Some(a11y_result(&unlabeled, &images, checked, Some(frames.len()), &unread, &unread_ids))
}

/// `a11y.failing`.
#[must_use]
pub fn a11y_failing(r: Option<&Value>) -> bool {
    r.is_some_and(|r| crate::ax::truthy(Some(r)) && crate::ax::truthy(r.get("findings")))
}

/// `a11y.reason`.
#[must_use]
pub fn a11y_reason(r: &Value) -> String {
    let controls = list(r, "unlabeled");
    let pics = list(r, "images");
    let mut bits: Vec<String> = Vec::new();
    let n_controls = int(r.get("n_controls")).unwrap_or(controls.len() as i64);
    let n_images = int(r.get("n_images")).unwrap_or(pics.len() as i64);
    if n_controls != 0 {
        let mut roles: Vec<String> = controls.iter().take(A11Y_MAX_NAMED).map(|e| ptxt(e.get("role"), Some(40))).collect();
        roles.sort();
        roles.dedup();
        bits.push(format!("{n_controls} control(s) with no accessible name ({})", roles.join(", ")));
    }
    if n_images != 0 {
        bits.push(format!("{n_images} image(s) with no alternative text"));
    }
    let mut head = format!(
        "{} accessibility finding(s) across {} node(s) iris checked: {}. A screen reader announces each of these as nothing",
        count(r.get("findings")),
        count(r.get("checked")),
        bits.join("; ")
    );
    let mut where_: Vec<(String, i64)> = Vec::new();
    for e in controls.iter().take(A11Y_MAX_NAMED * 4).chain(pics.iter().take(A11Y_MAX_NAMED * 4)) {
        if let Some(Value::Str(f)) = e.get("frame").filter(|f| crate::ax::truthy(Some(f))) {
            // counted by the HOST of that frame (`frames.label`), so a finding in an embedded document is not read as the page's own
            let name = crate::frames::label(Some(f));
            match where_.iter_mut().find(|(n, _)| *n == name) {
                Some(slot) => slot.1 += 1,
                None => where_.push((name, 1)),
            }
        }
    }
    if !where_.is_empty() {
        where_.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        head.push_str(&format!("; in a frame: {}", where_.iter().take(A11Y_MAX_NAMED).map(|(h, n)| format!("{n} in {h}")).collect::<Vec<_>>().join(", ")));
    }
    let unread = count(r.get("unread_frames"));
    if unread != 0 {
        let names = list(r, "unread").iter().map(pyrepr::str_of).collect::<Vec<_>>().join(", ");
        head.push_str(&format!("; and iris could NOT read {unread} frame(s) ({names}), so this count is a floor rather than a total"));
    }
    head
}

/// `a11y.unread_note`: what a pass says about frames iris could not read.
#[must_use]
pub fn a11y_unread_note(r: Option<&Value>) -> String {
    let Some(r) = r else { return String::new() };
    let unread = count(r.get("unread_frames"));
    if unread == 0 || crate::ax::truthy(r.get("findings")) {
        return String::new();
    }
    let names = list(r, "unread").iter().map(pyrepr::str_of).collect::<Vec<_>>().join(", ");
    format!("iris found no unlabeled control or image, but could NOT read {unread} frame(s) ({names}), so that is not a clean bill for the whole page")
}
