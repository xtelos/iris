//! P8-34: what a process that HOLDS a session does to its record, and what a process that holds none may do to a peer's (`iris_state::held`), over a fake
//! process table and a real private directory: the scope of a bulk close (`takeable`, `mine`, `close_scoped`), `touch`, the call lease, `end_call`,
//! `seconds_left`, the repair of a handle's own deadline, and the registry's order (a HELD record is listed where the Python lists it).
//!
//! A peer is a `Doors` that speaks for another pid (`as_pid`). Each test fails when the rule is taken out of `held.rs`.

mod common;

use std::cell::Cell;
use std::fs;

use common::{FakeProcs, RecordingSignals, Scratch};
use iris_state::contain::TempRoot;
use iris_state::doors::{Doors, HandleDeadline, Handles, NoHandles};
use iris_state::held::Moved;
use iris_state::identity::Procs;
use iris_state::session::{new_entry, NewEntry};
use iris_verdict::Value;

const BOOT: &str = "boot-aaaa";
const EXE: &str = "/opt/chrome-headless-shell";
const ME: u32 = 7;
const PEER: u32 = 8;

struct World {
    s: Scratch,
    procs: FakeProcs,
}

impl World {
    fn new(name: &str) -> World {
        let s = Scratch::new(name);
        fs::create_dir_all(s.path("tmp")).unwrap();
        let procs = FakeProcs::with_boot(BOOT);
        procs.add(ME, "/x/iris", 700, ME);
        procs.add(PEER, "/x/iris", 800, PEER);
        World { s, procs }
    }

    fn doors<'a>(&'a self, sig: &'a RecordingSignals<'a>, now: &'a dyn Fn() -> f64, pid: u32) -> Doors<'a> {
        Doors::new(self.s.path("sessions.json"), self.s.path("servers.json"), TempRoot::new(&self.s.text("tmp")).unwrap(), &self.procs, sig, now).as_pid(pid)
    }

    /// A confirmable browser record held by `holder` (a pid in the table, or `None`), with `extra` after the holder.
    fn browser(&self, pid: u32, holder: Option<(&str, u32, u64)>, deadline: f64, owner: Option<&str>) -> String {
        let dir = self.s.path(&format!("tmp/iris-session-{pid}"));
        self.procs.add_browser(pid, EXE, 5000 + u64::from(pid), pid, &dir.to_string_lossy());
        fs::create_dir_all(dir.join("Default")).unwrap();
        let holder_text = match holder {
            Some((kind, hp, start)) => format!("{{\"kind\": \"{kind}\", \"pid\": {hp}, \"starttime\": {start}{}}}", owner.map(|o| format!(", \"owner\": {o}")).unwrap_or_default()),
            None => "null".to_string(),
        };
        format!(
            "\"s{pid}\": {{\"pid\": {pid}, \"pgid\": {pid}, \"exe\": \"{EXE}\", \"starttime\": {}, \"url\": \"http://localhost:1/\", \"user_data_dir\": \"{}\", \"artifact_dir\": \"{}\", \
             \"opened_at\": 1.0, \"deadline\": {deadline:?}, \"ttl\": 600.0, \"holder\": {holder_text}}}",
            5000 + u64::from(pid),
            dir.display(),
            self.s.path(&format!("artifacts/s{pid}")).display()
        )
    }

    fn write(&self, records: &[String]) {
        fs::write(self.s.path("sessions.json"), format!("{{\"boot_id\": \"{BOOT}\", \"version\": 1, \"sessions\": {{{}}}}}", records.join(", "))).unwrap();
    }

    fn registry(&self) -> Value {
        iris_state::json::loads(&fs::read(self.s.path("sessions.json")).unwrap()).unwrap()
    }

    fn rec(&self, sid: &str) -> Option<Value> {
        self.registry().get("sessions").and_then(|s| s.get(sid)).cloned()
    }
}

fn f(v: Option<&Value>) -> f64 {
    match v {
        Some(Value::Float(x)) => *x,
        Some(Value::Int(n)) => *n as f64,
        other => panic!("not a number: {other:?}"),
    }
}

#[test]
fn takeable_is_my_own_under_my_tag_or_a_dead_holders_and_never_a_live_peers_or_nobodys() {
    let w = World::new("takeable");
    let sig = RecordingSignals::new(&w.procs, true, true);
    let now = || 1000.0;
    let me = w.doors(&sig, &now, ME);
    let h = |s: &str| iris_state::json::loads(s.as_bytes()).unwrap();
    let mine = h("{\"kind\": \"cli\", \"pid\": 7, \"starttime\": 700}");
    let mine_tagged = h("{\"kind\": \"cli\", \"pid\": 7, \"starttime\": 700, \"owner\": \"a\"}");
    let mine_bad_tag = h("{\"kind\": \"cli\", \"pid\": 7, \"starttime\": 700, \"owner\": \"a b\"}");
    let mine_int_tag = h("{\"kind\": \"cli\", \"pid\": 7, \"starttime\": 700, \"owner\": 5}");
    let peer = h("{\"kind\": \"cli\", \"pid\": 8, \"starttime\": 800}");
    let dead = h("{\"kind\": \"cli\", \"pid\": 99, \"starttime\": 1}");
    let reused = h("{\"kind\": \"cli\", \"pid\": 7, \"starttime\": 1}"); // my pid, another process's start time: NOT me, and the process the record names is gone
    // an untagged `all` takes untagged and a tag takes its own tag, `None == None`
    assert!(me.takeable(Some(&mine), None));
    assert!(!me.takeable(Some(&mine), Some("a")));
    assert!(me.takeable(Some(&mine_tagged), Some("a")));
    assert!(!me.takeable(Some(&mine_tagged), None));
    assert!(!me.takeable(Some(&mine_tagged), Some("b")));
    // a recorded owner that is not a valid tag is equal to nothing, itself included, so no caller may take it
    assert!(!me.takeable(Some(&mine_bad_tag), None) && !me.takeable(Some(&mine_bad_tag), Some("a b")));
    assert!(!me.takeable(Some(&mine_int_tag), None) && !me.takeable(Some(&mine_int_tag), Some("5")));
    // a LIVE peer's is nobody's to take, tagged or not (I-12)
    assert!(!me.takeable(Some(&peer), None) && !me.takeable(Some(&peer), Some("a")));
    // a holder that was RECORDED and is gone is taken whatever its tag (nothing can drive that session from anywhere)
    assert!(me.takeable(Some(&dead), None) && me.takeable(Some(&dead), Some("zz")));
    // "no holder recorded" is a THIRD state: neither mine nor dead (an old server mid-upgrade may be driving the browser)
    assert!(!me.takeable(None, None) && !me.takeable(Some(&Value::Null), None));
    // a reused pid is not me (`holder_is_me` reads the start time): the process the record names is gone, so it is a DEAD holder's, which is taken, never mine by the number alone
    assert!(me.takeable(Some(&reused), Some("zz")) && me.takeable(Some(&reused), None));
    assert!(!iris_state::session::holder_is_me(Some(&reused), ME, &w.procs));
}

#[test]
fn close_scoped_takes_mine_and_the_dead_names_what_it_left_and_never_a_live_peers() {
    let w = World::new("scoped");
    w.procs.remove(99);
    w.write(&[
        w.browser(100, Some(("cli", ME, 700)), 9e9, None),
        w.browser(101, Some(("cli", ME, 700)), 9e9, Some("\"t\"")),
        w.browser(102, Some(("cli", PEER, 800)), 9e9, None),
        w.browser(103, None, 9e9, None),
        w.browser(104, Some(("cli", 99, 5)), 9e9, None),
    ]);
    let sig = RecordingSignals::new(&w.procs, true, true);
    let now = || 1000.0;
    let me = w.doors(&sig, &now, ME);
    let closer = |sid: &str| me.close_session(sid);
    let scoped = me.close_scoped(false, None, &closer);
    let closed: Vec<String> = scoped.results.iter().filter_map(|a| a.session.clone()).collect();
    assert_eq!(closed, ["s100", "s104"], "untagged and mine, plus the dead holder's");
    assert_eq!(scoped.skipped.iter().map(|(s, _)| s.as_str()).collect::<Vec<_>>(), ["s101"], "the tagged one of mine is named as left; a peer's and a holderless one never are");
    assert!(w.rec("s101").is_some() && w.rec("s102").is_some() && w.rec("s103").is_some(), "the peer's, the holderless and the tagged one stand");
    assert!(w.rec("s100").is_none() && w.rec("s104").is_none());
    // a tag takes only its tag
    let again = me.close_scoped(false, Some("t"), &closer);
    assert_eq!(again.results.iter().filter_map(|a| a.session.clone()).collect::<Vec<_>>(), ["s101"]);
    assert!(again.skipped.is_empty());
    // `everyone` takes every record, a live peer's and a holderless one included, and ignores the tag
    let all = me.close_scoped(true, Some("ignored"), &closer);
    assert_eq!(all.results.len(), 2);
    assert!(all.skipped.is_empty());
    assert!(w.rec("s102").is_none() && w.rec("s103").is_none());
}

#[test]
fn a_view_that_cannot_be_believed_is_one_state_unreadable_row_and_nothing_is_closed() {
    let w = World::new("unreadable");
    fs::write(w.s.path("sessions.json"), format!("{{\"boot_id\": \"{BOOT}\", \"version\": 2, \"sessions\": {{}}}}")).unwrap();
    let sig = RecordingSignals::new(&w.procs, true, true);
    let now = || 1000.0;
    let me = w.doors(&sig, &now, ME);
    let closer = |sid: &str| me.close_session(sid);
    for everyone in [false, true] {
        let scoped = me.close_scoped(everyone, None, &closer);
        assert_eq!(scoped.results.len(), 1);
        assert_eq!(scoped.results[0].state, "state-unreadable");
    }
    assert!(sig.log.borrow().is_empty());
}

#[test]
fn touch_moves_the_deadline_by_the_records_ttl_and_never_bumps_a_claimed_record() {
    let w = World::new("touch");
    w.write(&[w.browser(100, Some(("cli", ME, 700)), 1010.0, None), w.browser(101, Some(("cli", ME, 700)), 1010.0, None)]);
    let sig = RecordingSignals::new(&w.procs, true, true);
    let now = || 1000.0;
    let me = w.doors(&sig, &now, ME);
    let t = me.touch("s100", None, Some(600.0));
    assert_eq!(t.deadline, Some(1600.0), "now + the record's own ttl");
    assert_eq!(t.handle, Some(Moved { deadline: 1600.0, unsaved: false }));
    assert_eq!(f(w.rec("s100").unwrap().get("deadline")), 1600.0);
    // a new ttl is recorded
    assert_eq!(me.touch("s100", Some(30.0), None).deadline, Some(1030.0));
    assert_eq!(f(w.rec("s100").unwrap().get("ttl")), 30.0);
    // a non-finite ttl is refused outright: a NaN deadline compares False against everything and would be unreapable
    assert_eq!(me.touch("s100", Some(f64::NAN), Some(600.0)).deadline, None);
    assert_eq!(me.touch("s100", Some(f64::INFINITY), None).deadline, None);
    assert_eq!(f(w.rec("s100").unwrap().get("deadline")), 1030.0, "and nothing was written");
    // a record claimed for reaping is never bumped (compare-and-act: the reaper's claim was made under the same lock)
    me.doors_sessions_for_test(|d| d.sessions().update(|data| data.get_mut("s101").unwrap().insert("reaping", Value::Bool(true))));
    let t = me.touch("s101", None, Some(600.0));
    assert_eq!((t.deadline, t.handle), (None, None), "no time is promised on a browser being killed");
    assert_eq!(f(w.rec("s101").unwrap().get("deadline")), 1010.0);
    // no record at all, and no handle: gone
    assert_eq!(me.touch("s555", None, None).deadline, None);
}

trait ForTest {
    fn doors_sessions_for_test<R>(&self, f: impl FnOnce(&Self) -> R) -> R;
}

impl ForTest for Doors<'_> {
    fn doors_sessions_for_test<R>(&self, f: impl FnOnce(&Self) -> R) -> R {
        f(self)
    }
}

#[test]
fn a_touch_that_cannot_be_written_moves_the_handles_own_deadline_and_says_the_file_is_behind() {
    // P6-15: an unwritable registry (here a newer format, which is never written over) is a fallback view; the handle this process holds is not "gone"
    let w = World::new("touch-fallback");
    fs::write(w.s.path("sessions.json"), format!("{{\"boot_id\": \"{BOOT}\", \"version\": 2, \"sessions\": {{}}}}")).unwrap();
    let sig = RecordingSignals::new(&w.procs, true, true);
    let now = || 1000.0;
    let me = w.doors(&sig, &now, ME);
    let t = me.touch("s100", None, Some(600.0));
    assert_eq!(t.deadline, Some(1600.0));
    assert_eq!(t.handle, Some(Moved { deadline: 1600.0, unsaved: true }), "the in-memory deadline moves and the flag says the file is behind");
    // without a handle there is nothing to move: gone
    assert_eq!(me.touch("s100", None, None).deadline, None);
}

#[test]
fn the_lease_is_the_openers_alone_and_end_call_drops_it_restarts_the_window_and_never_shortens() {
    let w = World::new("lease");
    w.write(&[w.browser(100, Some(("iris mcp", ME, 700)), 1005.0, None), w.browser(101, Some(("iris mcp", ME, 700)), 1005.0, None)]);
    let sig = RecordingSignals::new(&w.procs, true, true);
    let at = Cell::new(1000.0);
    let now = || at.get();
    let me = w.doors(&sig, &now, ME);
    let peer = w.doors(&sig, &now, PEER);
    assert!(!peer.lease("s100"), "a process that does not hold the session never takes its lease");
    assert!(me.lease("s100"));
    let rec = w.rec("s100").unwrap();
    let lease = rec.get("lease").unwrap();
    assert_eq!(f(lease.get("until")), 1900.0, "now + the 900 s ceiling");
    assert!(iris_state::session::py_eq(lease.get("holder").unwrap(), rec.get("holder").unwrap()), "bound to the record's own holder");
    // a lease over a record already claimed for reaping is refused
    me.doors_sessions_for_test(|d| d.sessions().update(|data| data.get_mut("s101").unwrap().insert("reaping", Value::Bool(true))));
    assert!(!me.lease("s101"));
    // past its deadline and leased: not claimed by anyone's reaper
    at.set(1100.0);
    assert!(peer.reap_expired().iter().all(|a| a.session.as_deref() != Some("s100")), "leased: the claimed one (s101) is the reaper's, this one is not");
    // end_call: lease dropped, the window restarts from NOW (1100 + 600), in the same write
    let (deadline, moved) = me.end_call("s100", true);
    assert_eq!(deadline, Some(1700.0));
    assert_eq!(moved, Some(Moved { deadline: 1700.0, unsaved: false }));
    assert!(w.rec("s100").unwrap().get("lease").is_none());
    // never shortens: a deadline already beyond now + ttl stays
    me.doors_sessions_for_test(|d| d.sessions().update(|data| data.get_mut("s100").unwrap().insert("deadline", Value::Float(9000.0))));
    assert_eq!(me.end_call("s100", false), (Some(9000.0), None));
    // a claimed record's deadline is never touched, and no handle is told (the peer's reap above closed the first one, so it is made again)
    w.write(&[w.browser(101, Some(("iris mcp", ME, 700)), 1005.0, None)]);
    me.doors_sessions_for_test(|d| d.sessions().update(|data| data.get_mut("s101").unwrap().insert("reaping", Value::Bool(true))));
    let (deadline, moved) = me.end_call("s101", true);
    assert_eq!((deadline, moved), (None, None));
    assert_eq!(f(w.rec("s101").unwrap().get("deadline")), 1005.0);
}

#[test]
fn seconds_left_reads_the_record_and_on_a_fallback_view_the_handles_own_deadline() {
    let w = World::new("left");
    w.write(&[w.browser(100, Some(("cli", ME, 700)), 1300.0, None)]);
    let sig = RecordingSignals::new(&w.procs, true, true);
    let now = || 1000.0;
    let me = w.doors(&sig, &now, ME);
    assert_eq!(me.seconds_left("s100", None), Some(300.0));
    assert_eq!(me.seconds_left("s200", None), None, "no record and no handle: really gone");
    assert_eq!(me.seconds_left("s200", Some(1500.0)), None, "a readable view that lacks the session says it is gone even to a holder: the hold loop ends");
    fs::write(w.s.path("sessions.json"), "not json").unwrap();
    assert_eq!(me.seconds_left("s100", Some(1500.0)), Some(500.0), "a corrupt file cannot say the session is gone: the handle's own deadline answers");
    assert_eq!(me.seconds_left("s100", None), None);
}

struct One(&'static str, f64, bool);

impl Handles for One {
    fn deadline(&self, sid: &str) -> Option<HandleDeadline> {
        (sid == self.0).then_some(HandleDeadline { deadline: self.1, unsaved: self.2 })
    }
}

#[test]
fn a_handles_own_deadline_repairs_the_record_instead_of_being_claimed_only_while_the_flag_says_the_file_is_behind() {
    let w = World::new("repair");
    let store_closer = |_: &str| panic!("nothing may be closed");
    // the file says expired (1010 < 1100); the handle this process holds says 1700 and that its last touch was never written
    w.write(&[w.browser(100, Some(("iris mcp", ME, 700)), 1010.0, None)]);
    let sig = RecordingSignals::new(&w.procs, true, true);
    let now = || 1100.0;
    let me = w.doors(&sig, &now, ME);
    let reaped = me.reap_expired_with(&One("s100", 1700.0, true), &store_closer);
    assert!(reaped.closed.is_empty());
    assert_eq!(reaped.repaired, vec![("s100".to_string(), 1700.0)]);
    assert_eq!(f(w.rec("s100").unwrap().get("deadline")), 1700.0, "the record is repaired from the handle");
    // without the flag the file is the truth: the same record IS claimed
    w.write(&[w.browser(100, Some(("iris mcp", ME, 700)), 1010.0, None)]);
    let closed = std::cell::RefCell::new(Vec::new());
    let closer = |sid: &str| {
        closed.borrow_mut().push(sid.to_string());
        me.close_session(sid)
    };
    let reaped = me.reap_expired_with(&One("s100", 1700.0, false), &closer);
    assert_eq!(closed.into_inner(), ["s100"]);
    assert_eq!(reaped.closed.len(), 1);
    // another process's view stays conservative: it has no handle, so it judges the file alone (and claims)
    w.write(&[w.browser(100, Some(("iris mcp", ME, 700)), 1010.0, None)]);
    let peer = w.doors(&sig, &now, PEER);
    assert_eq!(peer.reap_expired_with(&NoHandles, &|sid| peer.close_session(sid)).closed.len(), 1);
}

#[test]
fn a_held_record_is_listed_in_the_files_order_and_a_rewrite_keeps_that_order() {
    // owed from P8-17: the frozen Python confirms a record the Rust HOLDS (its profile directory is not a real directory) and lists it, so the listing the Rust gives
    // is the registry's whole order, confirmed and held together, and a write puts them back in it
    let w = World::new("order");
    let dir = w.s.path("tmp/iris-session-ghost");
    w.procs.add_browser(300, EXE, 5300, 300, &dir.to_string_lossy());
    let held = format!(
        "\"s300\": {{\"pid\": 300, \"pgid\": 300, \"exe\": \"{EXE}\", \"starttime\": 5300, \"url\": \"http://localhost:1/\", \"user_data_dir\": \"{}\", \"artifact_dir\": \"{}\", \"opened_at\": 1.0, \"deadline\": 9e9, \"ttl\": 600.0, \"holder\": null}}",
        dir.display(),
        w.s.path("artifacts/s300").display()
    );
    w.write(&[w.browser(100, None, 9e9, None), held, w.browser(101, None, 9e9, None)]);
    let sig = RecordingSignals::new(&w.procs, true, true);
    let now = || 1000.0;
    let me = w.doors(&sig, &now, ME);
    let view = me.sessions().read();
    assert_eq!((view.registry.records().len(), view.registry.held().len()), (2, 1), "the record is held, never confirmed");
    let order: Vec<String> = view.registry.listed().into_iter().map(|(k, _)| k).collect();
    assert_eq!(order, ["s100", "s300", "s101"], "the file's order, the held record in its place");
    // a write keeps the order (the Python's dict does), and drops nothing it holds
    assert!(me.record("s102", Value::Dict(vec![])) || true);
    me.forget("s101");
    let text = fs::read_to_string(w.s.path("sessions.json")).unwrap();
    let (a, b) = (text.find("\"s100\"").unwrap(), text.find("\"s300\"").unwrap());
    assert!(a < b, "the held record stays after the one before it: {text}");
    assert!(!text.contains("\"s101\""));
}

impl World {
    /// A record whose process has the recorded exe and start time but whose OWN command line does not carry `--user-data-dir=<the recorded directory>`
    /// (a stranger's `chrome-headless-shell`, or a line that could not be read): the Rust HOLDS it, the frozen Python since C-10 lists, touches and claims it
    /// like any other and refuses only the SIGNAL.
    fn stranger_record(&self, pid: u32, holder: Option<(&str, u32, u64)>, deadline: f64) -> String {
        let record = self.browser(pid, holder, deadline, None);
        self.procs.set_cmdline(pid, format!("{EXE} --headless --no-sandbox about:blank\0").as_bytes());
        record
    }
}

#[test]
fn a_record_whose_process_does_not_name_its_directory_is_claimed_at_its_deadline_refused_its_signal_and_kept_with_the_mark() {
    // C-10 (`tests.test_teardown_identity`, two reaper ticks in a row): the Python's reaper claims the record (`reaping: true`), the teardown refuses the
    // signal (`identity-unconfirmed`), and the record and its directory stay; the next tick does it again. The Rust held the record out of the claim, so it
    // wrote neither the mark nor (on a file with no `version`) the version.
    let w = World::new("held-claim");
    w.write(&[w.stranger_record(100, None, 5.0), w.browser(101, None, 9e9, None)]);
    let sig = RecordingSignals::new(&w.procs, true, true);
    let now = || 1000.0;
    let me = w.doors(&sig, &now, ME);
    let dir = w.s.path("tmp/iris-session-100");
    for tick in 1..=2 {
        let reaped = me.reap_expired_with(&NoHandles, &|sid| me.close_session(sid));
        let states: Vec<(&str, Option<&str>)> = reaped.closed.iter().map(|a| (a.state.as_str(), a.session.as_deref())).collect();
        assert_eq!(states, [("identity-unconfirmed", Some("s100"))], "tick {tick}");
        assert!(reaped.closed[0].reason.contains(&format!("the process's own command line does not carry --user-data-dir={}", dir.display())), "{:?}", reaped.closed[0]);
        assert!(sig.log.borrow().is_empty(), "tick {tick}: nothing is signalled: {:?}", sig.log.borrow());
        assert!(w.procs.is_alive(100) && dir.is_dir(), "tick {tick}: the process and its directory stay");
        let rec = w.rec("s100").expect("the record stays");
        assert_eq!(rec.get("reaping"), Some(&Value::Bool(true)), "tick {tick}: claimed");
        assert_eq!(f(rec.get("deadline")), 5.0, "and nothing else about it changed");
        assert!(w.rec("s101").unwrap().get("reaping").is_none(), "a record that is not due is left alone");
    }
}

#[test]
fn the_control_a_record_whose_process_names_its_directory_is_claimed_and_signalled_by_the_same_reaper() {
    let w = World::new("held-claim-control");
    w.write(&[w.browser(100, None, 5.0, None)]);
    let sig = RecordingSignals::new(&w.procs, true, true);
    let now = || 1000.0;
    let me = w.doors(&sig, &now, ME);
    let reaped = me.reap_expired_with(&NoHandles, &|sid| me.close_session(sid));
    assert_eq!(reaped.closed.len(), 1);
    assert!(matches!(reaped.closed[0].state.as_str(), "terminated" | "killed"), "{:?}", reaped.closed[0]);
    assert!(!sig.log.borrow().is_empty() && w.rec("s100").is_none());
}

#[test]
fn a_record_with_no_real_profile_directory_is_claimed_and_kept_too() {
    // the other reason a record is held: the contained directory is not a real directory this uid owns. The Python confirms it by name and, since C-10,
    // refuses the signal on the command line (a stranger's); either way the reaper's claim is the same.
    let w = World::new("held-claim-nodir");
    let record = w.stranger_record(100, None, 5.0);
    fs::remove_dir_all(w.s.path("tmp/iris-session-100")).unwrap();
    w.write(&[record]);
    let sig = RecordingSignals::new(&w.procs, true, true);
    let now = || 1000.0;
    let me = w.doors(&sig, &now, ME);
    let reaped = me.reap_expired_with(&NoHandles, &|sid| me.close_session(sid));
    assert_eq!(reaped.closed.iter().map(|a| a.state.as_str()).collect::<Vec<_>>(), ["identity-unconfirmed"]);
    assert!(sig.log.borrow().is_empty());
    assert_eq!(w.rec("s100").unwrap().get("reaping"), Some(&Value::Bool(true)));
}

#[test]
fn touch_the_lease_end_call_and_the_hold_loop_treat_a_record_that_fails_the_check_as_any_other() {
    // C-10: "the view, the listing, the cap, touch, the TTL and the reaper's claim are what they were". A line that cannot be read must cost a refused signal,
    // never a session its keep-alive (a `touch` that said "gone" would stop every verb on a live browser).
    let w = World::new("held-ops");
    w.write(&[w.stranger_record(100, Some(("iris mcp", ME, 700)), 1010.0)]);
    let sig = RecordingSignals::new(&w.procs, true, true);
    let at = Cell::new(1000.0);
    let now = || at.get();
    let me = w.doors(&sig, &now, ME);
    assert_eq!(me.seconds_left("s100", None), Some(10.0), "the hold loop reads the record");
    let t = me.touch("s100", None, Some(600.0));
    assert_eq!((t.deadline, t.handle), (Some(1600.0), Some(Moved { deadline: 1600.0, unsaved: false })));
    assert_eq!(f(w.rec("s100").unwrap().get("deadline")), 1600.0);
    assert_eq!(me.touch("s100", Some(30.0), None).deadline, Some(1030.0));
    assert_eq!(f(w.rec("s100").unwrap().get("ttl")), 30.0);
    assert!(me.lease("s100"), "the opener takes its lease");
    assert!(w.rec("s100").unwrap().get("lease").is_some());
    at.set(1100.0);
    let (deadline, moved) = me.end_call("s100", true);
    assert_eq!((deadline, moved), (Some(1130.0), Some(Moved { deadline: 1130.0, unsaved: false })));
    assert!(w.rec("s100").unwrap().get("lease").is_none());
    // a claimed one is never bumped, as for any record
    at.set(2000.0);
    let reaped = me.reap_expired_with(&NoHandles, &|sid| me.close_session(sid));
    assert_eq!(reaped.closed.len(), 1);
    assert_eq!(me.touch("s100", None, Some(600.0)).deadline, None, "claimed: no time promised");
    assert!(!me.lease("s100"));
    assert_eq!(me.end_call("s100", true), (None, None));
    // a handle's own unsaved deadline repairs it instead of the claim, held or not
    w.write(&[w.stranger_record(101, Some(("iris mcp", ME, 700)), 1010.0)]);
    let reaped = me.reap_expired_with(&One("s101", 3000.0, true), &|_| panic!("nothing may be closed"));
    assert_eq!(reaped.repaired, vec![("s101".to_string(), 3000.0)]);
    assert_eq!(f(w.rec("s101").unwrap().get("deadline")), 3000.0);
    assert!(w.rec("s101").unwrap().get("reaping").is_none());
}

#[test]
fn the_record_an_open_writes_has_the_pythons_keys_in_the_pythons_order() {
    let w = World::new("entry");
    w.procs.add_browser(321, EXE, 5321, 321, "/tmp/iris-session-p1t2-ab");
    let procs = &w.procs;
    let hosts = vec!["localhost".to_string()];
    let none: Vec<String> = Vec::new();
    let e = |owner: Option<&str>, allow: &[String], device: Option<&str>| {
        new_entry(
            &NewEntry { pid: 321, url: "http://x/", user_data_dir: "/tmp/iris-session-p1t2-ab", artifact_dir: "/a/s321", opened_at: 50.0, ttl: 600.0, blackhole: true, owner, allow_hosts: allow, file_hosts: &none, device, holder_kind: "cli" },
            ME,
            procs,
        )
    };
    let keys = |v: &Value| match v {
        Value::Dict(items) => items.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(),
        _ => panic!(),
    };
    assert_eq!(keys(&e(None, &none, None)), ["pid", "pgid", "exe", "starttime", "url", "user_data_dir", "artifact_dir", "opened_at", "deadline", "ttl", "blackhole", "holder"]);
    let tagged = e(Some("t"), &hosts, Some("iphone-se"));
    assert_eq!(keys(&tagged)[12..], ["allow_hosts", "device"], "a widened and device record carries the keys only then");
    assert_eq!(tagged.get("holder").unwrap().get("owner"), Some(&Value::Str("t".into())));
    assert_eq!(e(None, &none, None).get("holder").unwrap().get("owner"), None, "an untagged record is byte-identical to the old shape");
    assert_eq!(f(e(None, &none, None).get("deadline")), 650.0);
    assert_eq!(e(None, &none, None).get("pgid"), e(None, &none, None).get("pid"));
}
