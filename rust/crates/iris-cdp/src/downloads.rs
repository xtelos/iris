//! The download tracker (`iris/downloads.py`'s `Tracker`; P8-37): the downloads one browser has seen since downloads were opted into, fed by `Browser.downloadWillBegin` and
//! `Browser.downloadProgress` on the reader's event path. PURE DATA: it asks for a cancel only through the callback it is given (the reader's, which never waits).
//!
//! THE DEFAULT IS DENY (P7-12): every launch sends `Browser.setDownloadBehavior deny`, and this tracker is off until a SESSION opted in (`Browser::allow_downloads`). The caps are
//! enforced three ways because the progress events arrive about every 500 ms: a known length over the cap is cancelled at the first progress event, an unknown length the moment
//! `receivedBytes` passes it, and [`Tracker::poll_disk`] looks at the growing file between events. The file's name, the move to it and the hash are `iris_state::downloads`.

use std::collections::VecDeque;

use iris_verdict::Value;

use crate::popups::printable_of;

pub const MIB: i64 = 1024 * 1024;
/// The per-file cap a session gets when it names none, the ceiling a caller may raise it to, and the floor.
pub const DEFAULT_MAX_MB: i64 = 25;
pub const MAX_MB: i64 = 256;
pub const MIN_MB: i64 = 1;
/// At most this many files per session (a refused one does not use a place), and this many bytes in total.
pub const MAX_FILES: usize = 16;
pub const TOTAL_MAX_BYTES: i64 = 256 * MIB;
/// How many records one step lists (`download.downloads`); `download.count` is the full number.
pub const LIST_LIMIT: usize = 8;
/// Records kept per session (the oldest is dropped; `Tracker.seq` keeps counting).
pub const ROWS_CAP: usize = 64;
/// GUIDs remembered as "a temp file may be here"; the oldest is forgotten past this.
pub const OPEN_GUIDS_CAP: usize = 1024;

/// `paths.DOWNLOAD_GUID_RE`: `\A[0-9a-fA-F][0-9a-fA-F-]{6,62}[0-9a-fA-F]\Z`, a hex-and-dash token that cannot hold a separator.
#[must_use]
pub fn guid_ok(guid: &str) -> bool {
    let b = guid.as_bytes();
    (8..=64).contains(&b.len()) && b[0].is_ascii_hexdigit() && b[b.len() - 1].is_ascii_hexdigit() && b[1..b.len() - 1].iter().all(|c| c.is_ascii_hexdigit() || *c == b'-')
}

/// A download record (`{seq, guid, state, chrome, chrome_done, adopted, received, total, url, suggested, raw_name, name, bytes, sha256, path, rel, reason}`).
#[derive(Clone, Debug, PartialEq)]
pub struct Rec {
    pub seq: i64,
    pub guid: String,
    /// `in-progress`, `completed`, `canceled`, `failed`, `refused-too-large`, `refused-too-many`, `refused-total-size`.
    pub state: String,
    pub chrome: Option<String>,
    pub chrome_done: bool,
    pub adopted: bool,
    pub renamed: bool,
    pub received: i64,
    pub total: i64,
    pub url: Option<String>,
    pub suggested: Option<String>,
    pub raw_name: Option<String>,
    pub name: Option<String>,
    pub bytes: Option<i64>,
    pub sha256: Option<String>,
    pub path: Option<String>,
    pub rel: Option<String>,
    pub reason: Option<String>,
    pub discarded: bool,
}

impl Rec {
    /// `state.startswith("refused")`.
    #[must_use]
    pub fn refused(&self) -> bool {
        self.state.starts_with("refused")
    }
}

/// The downloads one browser has seen since downloads were opted into.
#[derive(Clone, Debug)]
pub struct Tracker {
    pub on: bool,
    /// The downloads directory Chrome writes into.
    pub dir: Option<String>,
    /// The session's artifact directory.
    pub artifact_dir: Option<String>,
    pub cap: i64,
    pub total_cap: i64,
    pub max_files: usize,
    pub seq: i64,
    pub entries: Vec<Rec>,
    /// The GUIDs whose Chrome temp file may still be in the downloads directory, in the order they began, bounded.
    open_guids: VecDeque<String>,
}

impl Default for Tracker {
    fn default() -> Tracker {
        Tracker { on: false, dir: None, artifact_dir: None, cap: DEFAULT_MAX_MB * MIB, total_cap: TOTAL_MAX_BYTES, max_files: MAX_FILES, seq: 0, entries: Vec::new(), open_guids: VecDeque::new() }
    }
}

impl Tracker {
    #[must_use]
    pub fn new() -> Tracker {
        Tracker::default()
    }

    /// The GUIDs whose Chrome temp file may still be in the downloads directory.
    #[must_use]
    pub fn unadopted(&self) -> Vec<String> {
        self.open_guids.iter().cloned().collect()
    }

    /// Forget a GUID: its file was adopted or discarded.
    pub fn forget_guid(&mut self, guid: &str) {
        self.open_guids.retain(|g| g != guid);
    }

    #[must_use]
    pub fn rec(&self, guid: &str) -> Option<&Rec> {
        self.entries.iter().find(|r| r.guid == guid)
    }

    pub fn rec_mut(&mut self, guid: &str) -> Option<&mut Rec> {
        self.entries.iter_mut().find(|r| r.guid == guid)
    }

    /// `note(msg, cancel)`: take one event. Never raises; asks for a cancel only through `cancel(guid)`.
    pub fn note(&mut self, method: &str, params: &Value, cancel: &mut dyn FnMut(&str)) {
        if !self.on || !matches!(params, Value::Dict(_)) {
            return;
        }
        match method {
            "Browser.downloadWillBegin" => self.begin(params, cancel),
            "Browser.downloadProgress" => self.progress(params, cancel),
            _ => {}
        }
    }

    fn live(&self) -> usize {
        self.entries.iter().filter(|r| r.state == "in-progress" || r.state == "completed").count()
    }

    fn begin(&mut self, params: &Value, cancel: &mut dyn FnMut(&str)) {
        let Some(guid) = params.get("guid").and_then(Value::as_str).filter(|g| guid_ok(g)) else { return };
        if self.rec(guid).is_some() {
            return;
        }
        self.seq += 1;
        if !self.open_guids.iter().any(|g| g == guid) {
            self.open_guids.push_back(guid.to_string());
        }
        if self.open_guids.len() > OPEN_GUIDS_CAP {
            self.open_guids.pop_front();
        }
        let nonempty = |s: String| if s.is_empty() { None } else { Some(s) };
        let mut rec = Rec {
            seq: self.seq,
            guid: guid.to_string(),
            state: "in-progress".to_string(),
            chrome: None,
            chrome_done: false,
            adopted: false,
            renamed: false,
            received: 0,
            total: 0,
            url: nonempty(printable_of(params.get("url"), None)),
            suggested: nonempty(printable_of(params.get("suggestedFilename"), None)),
            raw_name: params.get("suggestedFilename").and_then(Value::as_str).map(str::to_string),
            name: None,
            bytes: None,
            sha256: None,
            path: None,
            rel: None,
            reason: None,
            discarded: false,
        };
        if self.live() >= self.max_files {
            rec.state = "refused-too-many".to_string();
            rec.reason = Some(format!("this session already holds {} downloads (the cap)", self.max_files));
            self.add(rec);
            cancel(guid);
            return;
        }
        self.add(rec);
    }

    /// Keep the row. Past [`ROWS_CAP`] the oldest row that holds no file is dropped first: a saved file's row is what the file-count and total-size caps count, so evicting it
    /// would let a session that saved 16 files and was then refused 50 more save a 17th.
    fn add(&mut self, rec: Rec) {
        self.entries.push(rec);
        while self.entries.len() > ROWS_CAP {
            let victim = self.entries.iter().position(|r| r.state != "in-progress" && r.state != "completed").unwrap_or(0);
            self.entries.remove(victim);
        }
    }

    fn progress(&mut self, params: &Value, cancel: &mut dyn FnMut(&str)) {
        let Some(guid) = params.get("guid").and_then(Value::as_str).map(str::to_string) else { return };
        let Some(i) = self.entries.iter().position(|r| r.guid == guid) else { return };
        let num = |v: Option<&Value>| -> Option<Option<i64>> {
            // `isinstance(x, (int, float)) and not bool`: Some(None) is a number that cannot become an int (the Python's `int()` raises, which ends the event)
            match v {
                Some(Value::Int(n)) => Some(Some(*n)),
                Some(Value::BigInt(_)) => Some(Some(i64::MAX)),
                Some(Value::Float(f)) if f.is_finite() => Some(Some(*f as i64)),
                Some(Value::Float(_)) => Some(None),
                _ => None,
            }
        };
        match num(params.get("receivedBytes")) {
            Some(Some(n)) if n >= 0 => self.entries[i].received = n,
            Some(None) => return,
            _ => {}
        }
        match num(params.get("totalBytes")) {
            Some(Some(n)) if n > 0 => self.entries[i].total = n,
            Some(None) => return,
            _ => {}
        }
        let state = params.get("state").and_then(Value::as_str).map(str::to_string);
        let rec = &mut self.entries[i];
        rec.chrome.clone_from(&state);
        if matches!(state.as_deref(), Some("completed" | "canceled")) {
            rec.chrome_done = true;
        }
        if rec.state != "in-progress" {
            return; // a refusal is sticky: Chrome's own `canceled` is its echo
        }
        if state.as_deref() == Some("canceled") {
            "canceled".clone_into(&mut rec.state);
            rec.reason = Some("Chrome cancelled or interrupted the download (the page or the network ended it)".to_string());
            return;
        }
        self.judge(i, cancel);
    }

    /// Refuse a download whose size passes the cap, or that would pass the session total.
    fn judge(&mut self, i: usize, cancel: &mut dyn FnMut(&str)) {
        let rec = &self.entries[i];
        let size = rec.received.max(rec.total);
        if size > self.cap {
            let why = format!("it is {} than the cap of {} MiB", if rec.total > self.cap { "larger" } else { "already larger" }, self.cap / MIB);
            self.refuse(i, "refused-too-large", cancel, &why);
            return;
        }
        let held: i64 = self.entries.iter().enumerate().filter(|(j, r)| r.adopted && *j != i).map(|(_, r)| r.bytes.unwrap_or(0)).sum();
        let flying: i64 = self.entries.iter().enumerate().filter(|(j, r)| r.state == "in-progress" && !r.adopted && *j != i).map(|(_, r)| r.received.max(r.total)).sum();
        if held.saturating_add(flying).saturating_add(size) > self.total_cap {
            let why = format!("this session's downloads would pass {} MiB in total", self.total_cap / MIB);
            self.refuse(i, "refused-total-size", cancel, &why);
        }
    }

    fn refuse(&mut self, i: usize, state: &str, cancel: &mut dyn FnMut(&str), why: &str) {
        let rec = &mut self.entries[i];
        state.clone_into(&mut rec.state);
        rec.reason = Some(why.to_string());
        let guid = rec.guid.clone();
        cancel(&guid);
    }

    /// `poll_disk(cancel, stat_size)`: refuse a download whose file on disk passed the cap since the last progress event. `stat_size(name)` reads a file in the downloads directory
    /// (a callable so a test needs no directory). The pure half of the mid-stream cap for a length Chrome did not announce.
    pub fn poll_disk(&mut self, cancel: &mut dyn FnMut(&str), stat_size: &mut dyn FnMut(&str) -> Option<i64>) {
        for i in 0..self.entries.len() {
            if self.entries[i].state != "in-progress" || self.entries[i].chrome_done {
                continue;
            }
            let guid = self.entries[i].guid.clone();
            for name in [format!("{guid}.crdownload"), guid.clone()] {
                if let Some(size) = stat_size(&name) {
                    if size > self.cap {
                        self.entries[i].received = self.entries[i].received.max(size);
                        let why = format!("it grew past the cap of {} MiB while it downloaded", self.cap / MIB);
                        self.refuse(i, "refused-too-large", cancel, &why);
                        break;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn begin(t: &mut Tracker, guid: &str, cancels: &mut Vec<String>) {
        let p = Value::Dict(vec![("guid".to_string(), Value::Str(guid.into())), ("url".to_string(), Value::Str("http://a.test/f".into())), ("suggestedFilename".to_string(), Value::Str("f.bin".into()))]);
        t.note("Browser.downloadWillBegin", &p, &mut |g| cancels.push(g.to_string()));
    }

    fn progress(t: &mut Tracker, guid: &str, received: i64, total: i64, state: &str, cancels: &mut Vec<String>) {
        let p = Value::Dict(vec![
            ("guid".to_string(), Value::Str(guid.into())),
            ("receivedBytes".to_string(), Value::Int(received)),
            ("totalBytes".to_string(), Value::Int(total)),
            ("state".to_string(), Value::Str(state.into())),
        ]);
        t.note("Browser.downloadProgress", &p, &mut |g| cancels.push(g.to_string()));
    }

    const G1: &str = "11111111-1111-4111-8111-111111111111";

    #[test]
    fn a_tracker_that_was_never_opted_into_sees_nothing() {
        let mut t = Tracker::new();
        let mut c = vec![];
        begin(&mut t, G1, &mut c);
        assert!(t.entries.is_empty() && t.seq == 0, "deny is the default: the tracker is off until a session opts in");
    }

    #[test]
    fn a_name_that_is_not_a_guid_is_never_joined_to_a_path() {
        for bad in ["", "../../etc/passwd", "abc", "g1111111-1111", "-1111111-1111", "1111111-/1111", "1234567\n", &"a".repeat(65)] {
            assert!(!guid_ok(bad), "{bad:?}");
        }
        assert!(guid_ok(G1) && guid_ok("abcdef12") && guid_ok(&"a".repeat(64)));
    }

    #[test]
    fn a_known_length_over_the_cap_is_cancelled_at_the_first_progress_event() {
        let mut t = Tracker::new();
        t.on = true;
        t.cap = 5 * MIB;
        let mut c = vec![];
        begin(&mut t, G1, &mut c);
        progress(&mut t, G1, 0, 6 * MIB, "inProgress", &mut c);
        assert_eq!(c, vec![G1.to_string()]);
        assert_eq!(t.rec(G1).unwrap().state, "refused-too-large");
        assert!(t.rec(G1).unwrap().reason.as_deref().unwrap().contains("larger than the cap of 5 MiB"));
        progress(&mut t, G1, 6 * MIB, 6 * MIB, "canceled", &mut c);
        assert_eq!(t.rec(G1).unwrap().state, "refused-too-large", "a refusal is sticky: Chrome's own canceled is its echo");
    }

    #[test]
    fn an_unknown_length_is_cancelled_the_moment_received_passes_the_cap_and_the_disk_poll_sees_it_too() {
        let mut t = Tracker::new();
        t.on = true;
        t.cap = MIB;
        let mut c = vec![];
        begin(&mut t, G1, &mut c);
        progress(&mut t, G1, 2 * MIB, 0, "inProgress", &mut c);
        assert_eq!(t.rec(G1).unwrap().state, "refused-too-large");
        let g2 = "22222222-2222-4222-8222-222222222222";
        begin(&mut t, g2, &mut c);
        let mut asked = vec![];
        t.poll_disk(&mut |g| c.push(g.to_string()), &mut |n| {
            asked.push(n.to_string());
            if n == format!("{g2}.crdownload") { Some(3 * MIB) } else { None }
        });
        assert_eq!(t.rec(g2).unwrap().state, "refused-too-large");
        assert!(t.rec(g2).unwrap().reason.as_deref().unwrap().contains("grew past the cap"));
    }

    #[test]
    fn the_file_count_cap_refuses_the_next_and_a_refused_one_does_not_use_a_place() {
        let mut t = Tracker::new();
        t.on = true;
        t.max_files = 2;
        let mut c = vec![];
        let g = |n: u8| format!("{n:08}-0000-4000-8000-000000000000");
        for n in 1..=3 {
            begin(&mut t, &g(n), &mut c);
        }
        assert_eq!(t.rec(&g(3)).unwrap().state, "refused-too-many");
        assert_eq!(c, vec![g(3)]);
        progress(&mut t, &g(1), 5, 5, "canceled", &mut c);
        begin(&mut t, &g(4), &mut c);
        assert_eq!(t.rec(&g(4)).unwrap().state, "in-progress", "a cancelled one frees its place; a refused one never took one");
    }

    #[test]
    fn the_total_cap_counts_what_is_held_and_what_is_flying() {
        let mut t = Tracker::new();
        t.on = true;
        t.cap = 10 * MIB;
        t.total_cap = 12 * MIB;
        let mut c = vec![];
        begin(&mut t, G1, &mut c);
        progress(&mut t, G1, 0, 8 * MIB, "inProgress", &mut c);
        let g2 = "22222222-2222-4222-8222-222222222222";
        begin(&mut t, g2, &mut c);
        progress(&mut t, g2, 0, 5 * MIB, "inProgress", &mut c);
        assert_eq!(t.rec(g2).unwrap().state, "refused-total-size");
        assert_eq!(t.rec(G1).unwrap().state, "in-progress");
    }

    #[test]
    fn rows_are_bounded_and_a_row_that_holds_a_file_is_never_the_victim() {
        let mut t = Tracker::new();
        t.on = true;
        t.max_files = 100;
        let mut c = vec![];
        let g = |n: u32| format!("{n:08x}-0000-4000-8000-000000000000");
        for n in 0..70 {
            begin(&mut t, &g(n), &mut c);
            progress(&mut t, &g(n), 1, 1, "canceled", &mut c);
        }
        assert_eq!(t.entries.len(), ROWS_CAP);
        assert_eq!(t.seq, 70);
        let mut t = Tracker::new();
        t.on = true;
        t.max_files = 100;
        for n in 0..70 {
            begin(&mut t, &g(n), &mut c);
        }
        assert_eq!(t.entries.len(), ROWS_CAP, "when every row is live the oldest goes (the Python's `next(iter(...))`)");
        assert!(t.rec(&g(0)).is_none());
    }
}
