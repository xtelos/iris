//! The reaper and its doors over a fake process table and a real private directory: expiry is compare-and-act, a lease protects,
//! a fallback view is never acted on, a refusal keeps its record, a drop releases only what containment grants.

mod common;

use std::fs;
use std::path::PathBuf;

use common::{FakeProcs, RecordingSignals, Scratch};
use iris_state::contain::{Refusal, Removal, TempRoot};
use iris_state::doors::{Answer, Doors};
use iris_state::teardown::Waits;
use std::time::Duration;

const BOOT: &str = "boot-aaaa";
const EXE: &str = "/opt/chrome-headless-shell";

struct World {
    s: Scratch,
    procs: FakeProcs,
}

impl World {
    fn new(name: &str) -> World {
        let s = Scratch::new(name);
        fs::create_dir_all(s.path("tmp")).unwrap();
        fs::create_dir_all(s.path("ext/canary")).unwrap();
        fs::write(s.path("ext/canary/precious.txt"), "canary").unwrap();
        World { s, procs: FakeProcs::with_boot(BOOT) }
    }

    fn sessions(&self) -> PathBuf {
        self.s.path("sessions.json")
    }

    fn servers(&self) -> PathBuf {
        self.s.path("servers.json")
    }

    fn doors<'a>(&'a self, sig: &'a RecordingSignals<'a>, now: &'a dyn Fn() -> f64) -> Doors<'a> {
        let mut d = Doors::new(self.sessions(), self.servers(), TempRoot::new(&self.s.text("tmp")).unwrap(), &self.procs, sig, now);
        d.waits = Waits { timeout: Duration::from_millis(60), poll: Duration::from_millis(5) };
        d
    }

    /// A browser the registry can confirm: a live fake process and a contained profile directory that exists on disk.
    fn browser(&self, pid: u32, deadline: &str, extra: &str) -> String {
        let dir = self.s.path(&format!("tmp/iris-session-{pid}"));
        self.procs.add_browser(pid, EXE, 5000 + u64::from(pid), pid, &dir.to_string_lossy());
        fs::create_dir_all(dir.join("Default")).unwrap();
        fs::write(dir.join("Default/Preferences"), "{}").unwrap();
        format!(
            "\"s{pid}\": {{\"pid\": {pid}, \"pgid\": {pid}, \"exe\": \"{EXE}\", \"starttime\": {}, \"url\": \"http://localhost:1/\", \"user_data_dir\": \"{}\", \
             \"artifact_dir\": \"{}\", \"opened_at\": 1.0, \"deadline\": {deadline}, \"ttl\": 600, \"holder\": null{extra}}}",
            5000 + u64::from(pid),
            dir.display(),
            self.s.path(&format!("artifacts/s{pid}")).display()
        )
    }

    fn write_sessions(&self, version: Option<&str>, records: &[String]) {
        let v = version.map(|v| format!("\"version\": {v}, ")).unwrap_or_default();
        fs::write(self.sessions(), format!("{{\"boot_id\": \"{BOOT}\", {v}\"sessions\": {{{}}}}}", records.join(", "))).unwrap();
    }

    fn registry_text(&self) -> String {
        fs::read_to_string(self.sessions()).unwrap()
    }
}

fn answer(a: &Answer) -> (&str, &str) {
    (&a.state, &a.reason)
}

#[test]
fn an_expired_confirmed_session_is_claimed_then_torn_down_forgotten_and_its_profile_released() {
    let w = World::new("expired");
    w.write_sessions(Some("1"), &[w.browser(100, "10.0", "")]);
    let sig = RecordingSignals::new(&w.procs, true, true);
    let now = || 1000.0;
    let d = w.doors(&sig, &now);
    let closed = d.reap_expired();
    assert_eq!(closed.len(), 1);
    assert_eq!(answer(&closed[0]).0, "terminated");
    assert_eq!(*sig.log.borrow(), vec![("term".to_string(), 100, Some(100))]);
    assert!(!w.s.path("tmp/iris-session-100").exists(), "the profile directory was released through the token");
    assert!(!w.registry_text().contains("s100"), "and the record forgotten");
    assert_eq!(d.released().len(), 1);
    assert_eq!(d.released()[0].profile, Ok(Removal::Removed));
}

#[test]
fn a_reaped_downloads_session_loses_chromes_partials_and_its_empty_downloads_directory_and_keeps_what_iris_named() {
    // P8-37, `_discard_partial_downloads`: the reaper has only the record, so only names shaped exactly like Chrome's temp file go; a file iris named stays, and the artifact directory with it
    let uuid = "0b1f2c3d-4e5f-6789-abcd-ef0123456789";
    for (keep, artifact_survives) in [(false, false), (true, true)] {
        let w = World::new(if keep { "dl-keep" } else { "dl-empty" });
        w.write_sessions(Some("1"), &[w.browser(100, "10.0", "")]);
        let dl = w.s.path("artifacts/s100/downloads");
        fs::create_dir_all(&dl).unwrap();
        fs::write(dl.join(format!("{uuid}.crdownload")), b"half").unwrap();
        if keep {
            fs::write(dl.join("report.pdf"), b"whole").unwrap();
        }
        let sig = RecordingSignals::new(&w.procs, true, true);
        let now = || 1000.0;
        assert_eq!(w.doors(&sig, &now).reap_expired().len(), 1);
        assert!(!dl.join(format!("{uuid}.crdownload")).exists(), "Chrome's partial went (keep={keep})");
        assert_eq!(dl.join("report.pdf").exists(), keep, "a file iris named stays");
        assert_eq!(w.s.path("artifacts/s100").exists(), artifact_survives, "the artifact directory goes only when nothing is left in it (keep={keep})");
    }
}

#[test]
fn a_session_not_yet_expired_is_left_alone_and_nothing_is_written() {
    let w = World::new("fresh");
    w.write_sessions(Some("1"), &[w.browser(100, "9999999999.0", "")]);
    let before = w.registry_text();
    let sig = RecordingSignals::new(&w.procs, true, true);
    let now = || 1000.0;
    let d = w.doors(&sig, &now);
    assert!(d.reap_expired().is_empty());
    assert_eq!(w.registry_text(), before);
    assert!(sig.log.borrow().is_empty());
    assert!(!w.s.path("sessions.json.lock").exists(), "a reaper with nothing to do does not even take the lock");
}

#[test]
fn a_call_lease_protects_a_live_holders_session_and_a_forged_lease_protects_nothing() {
    for (name, lease, protected) in [
        ("live", "{\"until\": 1100.0, \"holder\": {\"kind\": \"iris mcp\", \"pid\": 7, \"starttime\": 700}}", true),
        ("far-future", "{\"until\": 99999.0, \"holder\": {\"kind\": \"iris mcp\", \"pid\": 7, \"starttime\": 700}}", false),
        ("lapsed", "{\"until\": 900.0, \"holder\": {\"kind\": \"iris mcp\", \"pid\": 7, \"starttime\": 700}}", false),
        ("other-holder", "{\"until\": 1100.0, \"holder\": {\"kind\": \"iris mcp\", \"pid\": 8, \"starttime\": 800}}", false),
        ("nan-until", "{\"until\": NaN, \"holder\": {\"kind\": \"iris mcp\", \"pid\": 7, \"starttime\": 700}}", false),
        ("not-a-dict", "5", false),
    ] {
        let w = World::new(&format!("lease-{name}"));
        w.procs.add(7, "/x/iris", 700, 7);
        w.procs.add(8, "/x/iris", 801, 8); // alive, but not the process the lease's holder names (its start time differs)
        let holder = "{\"kind\": \"iris mcp\", \"pid\": 7, \"starttime\": 700}";
        w.write_sessions(Some("1"), &[w.browser(100, "10.0", &format!(", \"holder\": {holder}, \"lease\": {lease}")).replace("\"holder\": null, ", "")]);
        let sig = RecordingSignals::new(&w.procs, true, true);
        let now = || 1000.0;
        let closed = w.doors(&sig, &now).reap_expired();
        assert_eq!(closed.is_empty(), protected, "{name}");
        assert_eq!(sig.log.borrow().is_empty(), protected, "{name}");
    }
}

#[test]
fn a_lease_whose_holder_died_protects_nothing() {
    let w = World::new("lease-dead");
    let lease = "{\"until\": 1100.0, \"holder\": {\"kind\": \"iris mcp\", \"pid\": 7, \"starttime\": 700}}"; // pid 7 is not in the table
    w.write_sessions(Some("1"), &[w.browser(100, "10.0", &format!(", \"lease\": {lease}")).replace("\"holder\": null", "\"holder\": {\"kind\": \"iris mcp\", \"pid\": 7, \"starttime\": 700}")]);
    let sig = RecordingSignals::new(&w.procs, true, true);
    let now = || 1000.0;
    assert_eq!(w.doors(&sig, &now).reap_expired().len(), 1);
}

#[test]
fn a_fallback_view_is_never_acted_on() {
    for (name, version, boot_ok) in [("newer", Some("2"), true), ("far", Some("99999999999999999999"), true), ("bad-version", Some("\"1\""), true), ("stale-boot", Some("1"), false)] {
        let w = World::new(&format!("fallback-{name}"));
        let rec = w.browser(100, "10.0", "");
        let boot = if boot_ok { BOOT } else { "another-boot" };
        let v = version.map(|v| format!("\"version\": {v}, ")).unwrap_or_default();
        fs::write(w.sessions(), format!("{{\"boot_id\": \"{boot}\", {v}\"sessions\": {{{rec}}}}}")).unwrap();
        let before = w.registry_text();
        let sig = RecordingSignals::new(&w.procs, true, true);
        let now = || 1000.0;
        let d = w.doors(&sig, &now);
        assert!(d.reap_expired().is_empty(), "{name}");
        assert!(sig.log.borrow().is_empty(), "{name}: nothing signalled");
        assert_eq!(w.registry_text(), before, "{name}: not rewritten");
        assert!(w.s.path("tmp/iris-session-100").exists(), "{name}: nothing deleted");
        assert!(d.released().is_empty(), "{name}");
    }
}

#[test]
fn a_forged_record_is_dropped_and_releases_only_what_containment_grants() {
    let w = World::new("forged");
    // every one of these names the canary as its profile directory, or a stranger as its pid
    let forged: Vec<String> = [
        ("a", format!("{}", w.s.path("ext/canary").display())),
        ("b", w.s.text("ext/canary/../canary")),
        ("c", format!("{}/hop/../iris-session-x", w.s.text("tmp"))),
        ("d", w.s.text("tmp")),
        ("e", "/".to_string()),
        ("f", String::new()),
    ]
    .iter()
    .map(|(k, dir)| {
        w.procs.add(300 + k.as_bytes()[0] as u32, EXE, 1, 1);
        format!(
            "\"f{k}\": {{\"pid\": {}, \"pgid\": 1, \"exe\": \"{EXE}\", \"starttime\": 999, \"user_data_dir\": \"{dir}\", \"artifact_dir\": \"{dir}\", \"deadline\": 9999999999.0, \"ttl\": 600}}",
            300 + k.as_bytes()[0] as u32
        )
    })
    .collect();
    w.write_sessions(None, &forged);
    let sig = RecordingSignals::new(&w.procs, true, true);
    let now = || 1000.0;
    let d = w.doors(&sig, &now);
    assert!(d.reap_expired().is_empty());
    assert!(sig.log.borrow().is_empty());
    assert_eq!(fs::read_to_string(w.s.path("ext/canary/precious.txt")).unwrap(), "canary");
    assert!(w.registry_text().contains("\"sessions\": {}"), "every forged record was dropped: {}", w.registry_text());
    let released = d.released();
    assert_eq!(released.len(), 6);
    for r in &released {
        assert!(!matches!(r.profile, Ok(Removal::Removed)), "{r:?}");
    }
    assert!(released.iter().any(|r| r.profile == Err(Refusal::WrongParent)));
    assert!(released.iter().any(|r| r.profile == Err(Refusal::NotAPath)));
}

#[test]
fn close_says_what_the_pythons_close_says_and_a_refusal_keeps_its_record() {
    let w = World::new("close");
    w.procs.add(200, "/x/other", 9, 200);
    let rec = w.browser(100, "9999999999.0", "").replace("\"pgid\": 100", "\"pgid\": 200");
    w.write_sessions(Some("1"), &[rec]);
    let sig = RecordingSignals::new(&w.procs, true, true);
    let now = || 1000.0;
    let d = w.doors(&sig, &now);
    let a = d.close_session("s100");
    assert_eq!(a.state, "identity-unconfirmed");
    assert_eq!(a.reason, "recorded pgid 200 does not match pid 100's actual group 100; refusing to signal a group iris cannot confirm");
    assert_eq!(a.holder.as_deref(), Some("no recorded holder"));
    assert!(sig.log.borrow().is_empty() && !a.is_gone());
    assert!(w.registry_text().contains("s100") && w.s.path("tmp/iris-session-100").exists(), "kept: the record and the profile of a browser that still runs");
    let nope = d.close_session("s999");
    assert_eq!(answer(&nope), ("not-recorded", "iris has no record of a session 's999'; it will not go hunting for a browser to kill"));
    let (state, reason, closed) = Doors::down_sessions_summary(&d.close_all_everyone());
    assert_eq!((state.as_str(), reason.as_str(), closed), ("identity-unconfirmed", "1 of 1 session(s) did not go down: identity-unconfirmed", 0));
}

#[test]
fn an_unreadable_registry_answers_state_unreadable_at_every_door_and_is_never_touched() {
    let w = World::new("unreadable");
    let text = "{\"boot_id\": \"boot-aaaa\", \"version\": 2, \"sessions\": {}}";
    fs::write(w.sessions(), text).unwrap();
    fs::write(w.servers(), text.replace("sessions", "servers")).unwrap();
    let sig = RecordingSignals::new(&w.procs, true, true);
    let now = || 1000.0;
    let d = w.doors(&sig, &now);
    let a = d.close_session("s1");
    assert_eq!(a.state, "state-unreadable");
    assert!(a.reason.contains("could not be read, so iris cannot say whether a session 's1' is recorded and will not guess. Run `iris doctor`."));
    let all = d.close_all_everyone();
    assert_eq!(all.len(), 1);
    assert!(all[0].reason.contains("a session None is recorded"));
    let (state, reason, _) = Doors::down_sessions_summary(&all);
    assert_eq!((state.as_str(), reason.as_str()), ("state-unreadable", "1 of 1 session(s) did not go down: state-unreadable"));
    let s = d.servers_stop("canaryrepo");
    assert_eq!(s.state, "state-unreadable");
    assert!(s.reason.contains("it started 'canaryrepo' and will not guess"), "{}", s.reason);
    assert_eq!(fs::read_to_string(w.sessions()).unwrap(), text);
}

#[test]
fn a_server_stop_tears_down_every_start_of_the_repo_and_a_refusal_outranks_a_clean_stop() {
    let w = World::new("servers");
    w.procs.add_server(10, "/usr/bin/node", 100, 10, "npm run dev");
    w.procs.add_server(11, "/usr/bin/node", 101, 11, "npm run dev");
    w.procs.add_server(12, "/usr/bin/node", 102, 12, "npm run dev");
    let entry = |pid: u32, pgid: u32, start: u32| format!("{{\"pid\": {pid}, \"pgid\": {pgid}, \"exe\": \"/usr/bin/node\", \"starttime\": {start}, \"port\": 3000, \"cmd\": \"npm run dev\", \"started_at\": 1.0, \"holder\": null}}");
    fs::write(w.servers(), format!("{{\"boot_id\": \"{BOOT}\", \"version\": 1, \"servers\": {{\"app\": {}, \"app#11\": {}, \"other\": {}}}}}", entry(10, 10, 100), entry(11, 99, 101), entry(12, 12, 102))).unwrap();
    let sig = RecordingSignals::new(&w.procs, true, true);
    let now = || 1000.0;
    let d = w.doors(&sig, &now);
    let a = d.servers_stop("app");
    assert_eq!(a.state, "identity-unconfirmed", "the second start's forged group outranks the first's clean stop");
    assert!(a.note.as_deref().unwrap().contains("recorded pgid 99 does not match pid 11's actual group 11"));
    let after = fs::read_to_string(w.servers()).unwrap();
    assert!(!after.contains("\"app\":") && after.contains("app#11") && after.contains("other"), "the stopped one is forgotten, the refused one kept, another repo untouched:\n{after}");
    assert_eq!(*sig.log.borrow(), vec![("term".to_string(), 10, Some(10))], "only the confirmed start was signalled");
    assert_eq!(d.servers_stop("nobody").state, "not-recorded");
}

#[test]
fn a_server_record_with_another_exe_or_start_is_not_recorded_and_keeps_its_stranger_safe() {
    let w = World::new("server-forged");
    w.procs.add(10, "/usr/bin/node", 100, 10);
    let rec = |exe: &str, start: u32| format!("{{\"pid\": 10, \"pgid\": 10, \"exe\": \"{exe}\", \"starttime\": {start}, \"port\": 1, \"cmd\": [], \"started_at\": 1.0, \"holder\": null}}");
    for (exe, start) in [("/usr/bin/other", 100), ("/usr/bin/node", 101)] {
        fs::write(w.servers(), format!("{{\"boot_id\": \"{BOOT}\", \"servers\": {{\"app\": {}}}}}", rec(exe, start))).unwrap();
        let sig = RecordingSignals::new(&w.procs, true, true);
        let now = || 1000.0;
        let a = w.doors(&sig, &now).servers_stop("app");
        assert_eq!(a.state, "not-recorded", "{exe} {start}");
        assert!(sig.log.borrow().is_empty() && w.procs.is_alive_pub(10));
    }
}

#[test]
fn a_dropped_record_cannot_delete_a_live_records_profile_dir() {
    // audit LOW-4: s100 is a confirmed live session; s999 is a forged DEAD record that names the SAME contained directory. The
    // reaper drops s999 and must not release (delete) the directory a live record stands on. (The frozen Python deletes it.)
    let w = World::new("shared-dir");
    let live = w.browser(100, "9999999999.0", "");
    let dir = w.s.path("tmp/iris-session-100");
    let forged = format!(
        "\"s999\": {{\"pid\": 2147483000, \"pgid\": 1, \"exe\": \"{EXE}\", \"starttime\": 1, \"user_data_dir\": \"{}\", \"artifact_dir\": \"x\", \"deadline\": 9999999999.0, \"ttl\": 600}}",
        w.s.text("tmp/x/../iris-session-100/")
    );
    w.write_sessions(Some("1"), &[live, forged]);
    let sig = RecordingSignals::new(&w.procs, true, true);
    let now = || 1000.0;
    let d = w.doors(&sig, &now);
    assert!(d.reap_expired().is_empty());
    assert!(w.registry_text().contains("s100") && !w.registry_text().contains("s999"), "the forged record was dropped, the live one kept");
    assert!(dir.join("Default/Preferences").exists(), "the live session's profile directory survives");
    let released = d.released();
    assert_eq!(released.len(), 1);
    assert!(!matches!(released[0].profile, Ok(Removal::Removed)), "{released:?}");
}

#[test]
fn a_held_record_is_kept_in_the_file_claimed_at_its_deadline_and_never_signalled() {
    // audit MED-1 at the library level: a live process with a true identity whose profile directory does not exist.
    let w = World::new("held");
    let rec = w.browser(100, "10.0", "");
    fs::remove_dir_all(w.s.path("tmp/iris-session-100")).unwrap();
    w.write_sessions(Some("1"), &[rec]);
    let before = w.registry_text();
    let sig = RecordingSignals::new(&w.procs, true, true);
    let now = || 1000.0;
    let d = w.doors(&sig, &now);
    // C-10: the Python's claim reads no check (that is made at the signal), so an expired held record IS claimed; the close that follows refuses the signal
    // by name and the record stays, changed by the mark alone
    let reaped = d.reap_expired();
    assert_eq!(reaped.iter().map(|a| a.state.as_str()).collect::<Vec<_>>(), ["identity-unconfirmed"], "an expired HELD record is claimed and its signal refused");
    assert!(sig.log.borrow().is_empty());
    let after = w.registry_text();
    assert!(after.contains("\"reaping\": true"), "claimed: {after}");
    let parse = |t: &str| iris_state::json::loads(t.as_bytes()).unwrap();
    let mut want = parse(&before);
    let mut sessions = want.get("sessions").unwrap().clone();
    let mut record = sessions.get("s100").unwrap().clone();
    record.insert("reaping", iris_verdict::Value::Bool(true));
    sessions.insert("s100", record);
    want.insert("sessions", sessions);
    assert_eq!(parse(&after), want, "not forgotten, and nothing but the mark was written: {after}");
    // a held record is an UNCONFIRMED IDENTITY: every door that reaches it refuses by name, as the Python's refusals do, and counts it as not gone
    let a = d.close_session("s100");
    assert_eq!(a.state, "identity-unconfirmed");
    assert!(a.reason.contains("profile directory") && a.reason.contains("iris-session-100"), "{}", a.reason);
    assert!(!a.is_gone());
    let all = d.close_all_everyone();
    assert_eq!(all.len(), 1, "down --sessions sees the held record");
    let (state, reason, closed) = Doors::down_sessions_summary(&all);
    assert_eq!((state.as_str(), reason.as_str(), closed), ("identity-unconfirmed", "1 of 1 session(s) did not go down: identity-unconfirmed", 0));
    assert!(sig.log.borrow().is_empty() && w.registry_text().contains("s100"));
    // the same record once its directory is real is confirmed and claimed
    fs::create_dir_all(w.s.path("tmp/iris-session-100")).unwrap();
    assert_eq!(d.reap_expired().len(), 1);
    assert!(!sig.log.borrow().is_empty());
}

trait AlivePub {
    fn is_alive_pub(&self, pid: u32) -> bool;
}

impl AlivePub for FakeProcs {
    fn is_alive_pub(&self, pid: u32) -> bool {
        use iris_state::identity::Procs;
        self.is_alive(pid)
    }
}

#[test]
fn a_new_start_never_replaces_a_held_server_record_at_the_plain_key() {
    // a held record names a live process (true exe and start time, not running the recorded command): `place` used to see an empty plain
    // key, take it, and the registry's insert dropped the held record.
    use iris_state::registry::Store;
    use iris_state::servers::{place, ServerKind};
    let w = World::new("place-held");
    w.procs.add(10, "/usr/bin/node", 100, 10); // alive, true identity, no command line: held
    let rec = |pid: u32, start: u32| format!("{{\"pid\": {pid}, \"pgid\": {pid}, \"exe\": \"/usr/bin/node\", \"starttime\": {start}, \"port\": 3000, \"cmd\": \"npm run dev\", \"started_at\": 1.0, \"holder\": null}}");
    fs::write(w.servers(), format!("{{\"boot_id\": \"{BOOT}\", \"version\": 1, \"servers\": {{\"app\": {}}}}}", rec(10, 100))).unwrap();
    let kind = ServerKind { procs: &w.procs };
    let store = Store::new(w.servers(), &kind, &w.procs);
    assert_eq!((store.read().registry.records().len(), store.read().registry.held().len()), (0, 1));
    let fresh = iris_state::json::loads(rec(77, 7000).as_bytes()).unwrap();
    let mut landed = String::new();
    let r = store.update(|data| landed = place(data, "app", &fresh, &w.procs));
    assert!(r.persisted);
    assert_eq!(landed, "app#77", "the new start went under a side key");
    let after = fs::read_to_string(w.servers()).unwrap();
    assert!(after.contains("\"app\":") && after.contains("app#77") && after.contains("\"pid\": 10"), "the held record is still in the file:\n{after}");
}
