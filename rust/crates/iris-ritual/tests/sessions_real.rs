//! P8-34, `iris_ritual::sessions::Host` against the real browser: the lifecycle of a session, the record it writes, the per-holder cap, the call lease and the
//! reaper, the refusals that leave nothing behind, and what a peer may and may not do to a session it does not hold.
//!
//! A peer here is a SECOND `Host` that speaks for another pid (`Host::as_pid`) over the SAME registry: in this process it holds no handle, so the registry's
//! holder says whose a record is, which is what two processes of different implementations rely on (`rust/crates/iris/tests/session_interop.rs` runs the real
//! processes). Each test names the rule it holds, and fails when the rule is taken out.
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use iris_browser::discover::Mode;
use iris_browser::pin::Target;
use iris_ritual::oneshot::World;
use iris_ritual::sessions::{Host, OpenRequest};
use iris_state::dirs::Platform;
use iris_verdict::Value;

const PAGE: &str = "<!doctype html><meta charset=utf-8><title>held</title><h1>A held session</h1><p>Real content that renders every time.</p>";

fn world(env: &HashMap<String, String>) -> World<'_> {
    World { env, chrome_override: Some(chrome().into_os_string()), platform: Platform::Linux, target: Target::current(), discovery: Mode::PythonParity, scheme_env: None }
}

fn host<'a>(me: &'a Private, kind: &str) -> Host<'a> {
    Host::new(world(&me.env), kind).expect("a host over the private root")
}

fn open_req(url: &str, held: bool) -> OpenRequest {
    OpenRequest { url: url.to_string(), ttl: Some(Value::Float(120.0)), dpr: 1, held, ..OpenRequest::default() }
}

fn state(v: &Value) -> &str {
    str_of(v, "state")
}

/// The registry file, parsed.
fn registry(me: &Private) -> Value {
    let text = std::fs::read(me.root.join("sessions.json")).expect("the registry file");
    iris_state::json::loads(&text).expect("the registry is JSON")
}

fn record(me: &Private, sid: &str) -> Option<Value> {
    registry(me).get("sessions").and_then(|s| s.get(sid)).cloned()
}

fn pid_of(v: &Value) -> u32 {
    match v.get("pid") {
        Some(Value::Int(n)) => u32::try_from(*n).unwrap(),
        other => panic!("no pid: {other:?}"),
    }
}

fn ok_page() -> Fixture {
    Fixture::start(|_, _| Reply::html(PAGE))
}

#[test]
fn a_held_open_writes_the_pythons_record_and_a_close_leaves_nothing() {
    // C-5: the record a Rust open writes is the frozen Python's, key for key (the Python lists, expires and closes it), and a close takes the browser, the record,
    // the profile directory and an empty artifact directory with it
    let _g = serial();
    let me = Private::new("record");
    let site = ok_page();
    let host = host(&me, "cli");
    let opened = host.open(&open_req(&site.url("/"), true));
    assert_eq!(state(&opened), "opened", "{opened:?}");
    let sid = str_of(&opened, "session").to_string();
    let pid = pid_of(&opened);
    assert_eq!(sid, format!("s{pid}"), "a session id is `s` and the browser's pid");
    // the answer has every key of `RESULT_KEYS`, in order
    let keys: Vec<&str> = match &opened {
        Value::Dict(items) => items.iter().map(|(k, _)| k.as_str()).collect(),
        other => panic!("{other:?}"),
    };
    assert_eq!(keys, iris_ritual::sessions::RESULT_KEYS.to_vec());
    assert_eq!(opened.get("holder"), Some(&Value::Null), "an open names no holder; its record does");
    assert_eq!(opened.get("keep_tabs"), Some(&Value::Bool(false)));
    assert_eq!(opened.get("downloads"), Some(&Value::Dict(vec![("allowed".to_string(), Value::Bool(false))])));
    // the record: the Python's keys, the holder (kind, pid, starttime), nothing else on a default open
    let rec = record(&me, &sid).expect("the registry holds the session");
    let rec_keys: Vec<&str> = match &rec {
        Value::Dict(items) => items.iter().map(|(k, _)| k.as_str()).collect(),
        other => panic!("{other:?}"),
    };
    assert_eq!(rec_keys, ["pid", "pgid", "exe", "starttime", "url", "user_data_dir", "artifact_dir", "opened_at", "deadline", "ttl", "blackhole", "holder"], "a default record is byte-identical in shape to the Python's");
    assert_eq!(rec.get("pgid"), rec.get("pid"), "the browser leads its own group");
    let holder = rec.get("holder").expect("a holder");
    assert_eq!(holder.get("kind"), Some(&Value::Str("cli".into())));
    assert_eq!(holder.get("pid"), Some(&Value::Int(i64::from(std::process::id()))), "the holder is THIS process, not the browser");
    assert!(matches!(holder.get("starttime"), Some(Value::Int(n)) if *n > 0));
    assert_eq!(holder.get("owner"), None, "an untagged record carries no owner key");
    let profile = rec.get("user_data_dir").and_then(Value::as_str).unwrap().to_string();
    assert!(std::path::Path::new(&profile).is_dir() && profile.starts_with(me.tmp().to_str().unwrap()), "a real contained directory: {profile}");
    assert!(profile.rsplit('/').next().unwrap().starts_with("iris-session-p"), "named by its creator: {profile}");
    // the browser's own command line names that directory (the identity the Rust reaper reads before it will signal), so this record is OURS and never HELD
    let view = host.doors(|d| d.sessions().read());
    assert_eq!((view.registry.records().len(), view.registry.held().len()), (1, 0), "the record confirms; it is not held");
    // listed, with this process's handle
    let rows = host.list();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get("live_here"), Some(&Value::Bool(true)));
    assert_eq!(rows[0].get("mine"), Some(&Value::Bool(true)));
    assert_eq!(host.live_ids(), vec![sid.clone()]);
    // a close
    let closed = host.close(&sid, "close");
    assert_eq!(state(&closed), "closed", "{closed:?}");
    assert_eq!(str_of(&closed, "reason"), "closed the session this process opened");
    assert_eq!(str_of(&closed, "holder"), format!("cli pid {}", std::process::id()));
    assert!(pid_gone(pid), "the browser {pid} is gone");
    assert!(record(&me, &sid).is_none(), "the record is gone");
    assert!(!std::path::Path::new(&profile).exists(), "the profile directory is removed");
    assert!(!me.root.join("artifacts").join(&sid).exists(), "an EMPTY artifact directory is not evidence, and is removed");
    assert!(host.live_ids().is_empty());
    // a second close is `not-recorded`, never a hunt
    assert_eq!(state(&host.close(&sid, "close")), "not-recorded");
}

#[test]
fn the_third_held_open_past_the_cap_is_refused_and_evicts_nothing() {
    // P8-34 Done-when, I-12: the per-holder cap REFUSES and never evicts. Two held, a cap of 2, a third: `refused:session-cap` naming both (oldest first), no
    // browser, no profile directory, no record, and the two it counted are still open
    let _g = serial();
    let mut me = Private::new("cap");
    me.set("IRIS_SESSION_CAP", "2");
    let site = ok_page();
    let host = host(&me, "cli");
    let a = host.open(&OpenRequest { owner: Some("one".into()), ..open_req(&site.url("/"), true) });
    std::thread::sleep(Duration::from_millis(1100)); // so the ages differ by a whole displayed second
    let b = host.open(&open_req(&site.url("/"), true));
    assert_eq!((state(&a), state(&b)), ("opened", "opened"));
    let before = me.profile_dirs().len();
    let third = host.open(&open_req(&site.url("/"), true));
    assert_eq!(state(&third), "refused:session-cap", "{third:?}");
    assert_eq!(str_of(&third, "arm"), "refused:session-cap");
    let rows = match third.get("open_sessions") {
        Some(Value::List(l)) => l.clone(),
        other => panic!("open_sessions: {other:?}"),
    };
    assert_eq!(rows.len(), 2, "names every session the process already holds");
    assert_eq!(rows[0].get("session"), a.get("session"), "oldest first");
    assert_eq!(rows[0].get("owner"), Some(&Value::Str("one".into())));
    assert_eq!(rows[1].get("owner"), Some(&Value::Null));
    let reason = str_of(&third, "reason");
    assert!(reason.starts_with("this process already holds 2 session(s), at the cap of 2 (IRIS_SESSION_CAP): "), "{reason}");
    assert!(reason.contains("(owner one, age ") && reason.contains("(untagged, age "), "{reason}");
    assert!(reason.ends_with("iris never closes a session to make room, and a refusal is never a pass"), "{reason}");
    // NOTHING WAS EVICTED, STARTED OR LEFT: both browsers run, both records stand, no third directory
    assert_eq!(host.live_ids().len(), 2);
    for r in [&a, &b] {
        assert!(!pid_gone(pid_of(r)), "an eviction would have ended {r:?}");
        assert!(record(&me, str_of(r, "session")).is_some());
    }
    assert_eq!(me.profile_dirs().len(), before, "a refused open made no profile directory");
    assert!(!me.root.join("artifacts").join("s0").exists());
    // a probe (`held=false`) is a one-shot and is not the cap's to refuse; it takes a box-wide slot instead
    let probe = host.open(&open_req(&site.url("/"), false));
    assert_eq!(state(&probe), "opened", "{probe:?}");
    assert_eq!(host.close(str_of(&probe, "session"), "close").get("state"), Some(&Value::Str("closed".into())));
    // closing one makes room, and the refusal said so
    assert_eq!(state(&host.close(str_of(&a, "session"), "close")), "closed");
    let again = host.open(&open_req(&site.url("/"), true));
    assert_eq!(state(&again), "opened", "{again:?}");
    host.close_own("eof");
    assert!(host.live_ids().is_empty());
}

#[test]
fn two_opens_at_once_under_a_cap_of_one_the_second_is_refused_for_the_first_that_is_still_in_flight() {
    // I-12 and `session._RESERVED`: the cap counts the opens that PASSED it and are not recorded yet, because a browser spawn sits between the check and the
    // record, and two callers that both read "zero held" would both open. The first open is held in its preflight (the page server does not answer its
    // first request until released, and the preflight gives up after 2 s), so at the moment the second asks there is NO handle and NO record: only the
    // reservation says the place is taken
    let _g = serial();
    let mut me = Private::new("cap-inflight");
    me.set("IRIS_SESSION_CAP", "1");
    let release = Arc::new(AtomicBool::new(false));
    let gate = Arc::clone(&release);
    let site = Fixture::start(move |_, n| {
        let waited = Instant::now();
        while n == 1 && !gate.load(Ordering::SeqCst) && waited.elapsed() < Duration::from_secs(8) {
            std::thread::sleep(Duration::from_millis(10));
        }
        Reply::html(PAGE)
    });
    let host = host(&me, "cli");
    std::thread::scope(|s| {
        let first = s.spawn(|| host.open(&open_req(&site.url("/"), true)));
        // the first open is in flight once its preflight request has reached the server (the reservation is taken before any preflight)
        let started = Instant::now();
        while site.requests().is_empty() {
            assert!(started.elapsed() < Duration::from_secs(10), "the first open never reached the page server");
            std::thread::sleep(Duration::from_millis(10));
        }
        let view = host.doors(|d| d.sessions().read());
        assert!(host.live_ids().is_empty() && view.registry.records().is_empty() && view.registry.held().is_empty(), "nothing is recorded or held yet: only the reservation counts");
        let second = host.open(&open_req(&site.url("/"), true));
        assert_eq!(state(&second), "refused:session-cap", "{second:?}");
        let reason = str_of(&second, "reason");
        assert!(reason.contains("already holds 1 session(s), at the cap of 1"), "{reason}");
        assert!(reason.contains("1 more being opened right now"), "the refusal says why: {reason}");
        assert!(matches!(second.get("open_sessions"), Some(Value::List(l)) if l.is_empty()), "an open in flight is no session to name: {second:?}");
        release.store(true, Ordering::SeqCst);
        let first = first.join().expect("the first open's thread");
        assert_eq!(state(&first), "opened", "the second's refusal took nothing of the first: {first:?}");
    });
    assert_eq!(me.profile_dirs().len(), 1, "the refused open made no profile directory, and the first has its own");
    // the reservation is gone with the open: the place now belongs to the handle, so a third is refused for the SESSION and says nothing of an open in flight
    let third = host.open(&open_req(&site.url("/"), true));
    assert_eq!(state(&third), "refused:session-cap", "{third:?}");
    let reason = str_of(&third, "reason");
    assert!(reason.contains("already holds 1 session(s)") && !reason.contains("being opened right now"), "{reason}");
    assert!(matches!(third.get("open_sessions"), Some(Value::List(l)) if l.len() == 1));
    host.close_own("eof");
    assert!(me.profile_dirs().is_empty());
}

#[test]
fn a_held_open_takes_no_box_wide_slot_and_a_probe_takes_one_until_it_is_closed() {
    // gotcha #34: the box-wide browser slots bound the one-shots; a held session is bounded by the per-holder cap and its idle TTL instead and never waits on one.
    // One slot, no wait: a probe holds it, so a second probe is `refused:busy` while a HELD open still opens, and closing the first probe frees the slot
    let _g = serial();
    let mut me = Private::new("slots");
    me.set("IRIS_BROWSER_SLOTS", "1");
    me.set("IRIS_BROWSER_SLOT_WAIT", "0");
    let site = ok_page();
    let host = host(&me, "cli");
    let probe = host.open(&open_req(&site.url("/"), false));
    assert_eq!(state(&probe), "opened", "{probe:?}");
    let second_probe = host.open(&open_req(&site.url("/"), false));
    assert_eq!(state(&second_probe), "refused:busy", "the first probe holds the only slot: {second_probe:?}");
    let held = host.open(&open_req(&site.url("/"), true));
    assert_eq!(state(&held), "opened", "a held open takes no slot and never waits on one: {held:?}");
    assert_eq!(state(&host.close(str_of(&probe, "session"), "close")), "closed");
    let third_probe = host.open(&open_req(&site.url("/"), false));
    assert_eq!(state(&third_probe), "opened", "closing the probe released its slot: {third_probe:?}");
    host.close_own("eof");
    assert!(host.live_ids().is_empty());
}

#[test]
fn the_cap_counts_a_record_this_process_holds_that_has_no_handle_and_not_a_peers() {
    // the count is registry rows whose holder is THIS process UNION the handles: a peer's rows are a peer's, and a record with no holder is nobody's
    let _g = serial();
    let mut me = Private::new("cap-peer");
    me.set("IRIS_SESSION_CAP", "1");
    let site = ok_page();
    let peer = host(&me, iris_ritual::sessions::HOLDER_MCP).as_pid(std::process::id() + 1_000_000);
    let held_by_peer = peer.open(&open_req(&site.url("/"), true));
    assert_eq!(state(&held_by_peer), "opened", "{held_by_peer:?}");
    // this process holds none (the peer's browser is the peer's), so it may open its own one under a cap of 1
    let mine = host(&me, "cli");
    let own = mine.open(&open_req(&site.url("/"), true));
    assert_eq!(state(&own), "opened", "a peer's session is not counted against this process: {own:?}");
    let refused = mine.open(&open_req(&site.url("/"), true));
    assert_eq!(state(&refused), "refused:session-cap", "{refused:?}");
    // and the refusal names only this process's own
    assert!(matches!(refused.get("open_sessions"), Some(Value::List(l)) if l.len() == 1));
    mine.close_own("eof");
    peer.close_own("eof");
}

#[test]
fn a_peer_takes_nothing_of_a_live_holders_session_under_all_and_only_a_named_close_or_everyone_does() {
    // `--all` means MINE (I-12): a peer's `close_scoped` takes a LIVE holder's session for no tag; `everyone` and a named close are the explicit doors
    let _g = serial();
    let me = Private::new("scope");
    let site = ok_page();
    let holder = host(&me, "cli");
    let other = host(&me, "cli").as_pid(std::process::id() + 1_000_000);
    let tagged = holder.open(&OpenRequest { owner: Some("t".into()), ..open_req(&site.url("/"), true) });
    let plain = holder.open(&open_req(&site.url("/"), true));
    let (sid_t, sid_p) = (str_of(&tagged, "session").to_string(), str_of(&plain, "session").to_string());
    // the holder's own scopes: untagged takes untagged, a tag takes its tag, and the rest is named as left
    let (rows, skipped) = holder.close_scoped(false, Some("nobody"));
    assert!(rows.is_empty(), "a tag nobody used takes nothing: {rows:?}");
    assert_eq!(skipped.len(), 2, "and names both it left: {skipped:?}");
    // a PEER's `all`, tagged or not, takes neither: the holder is live and is not the peer
    for owner in [None, Some("t")] {
        let (rows, skipped) = other.close_scoped(false, owner);
        assert!(rows.is_empty() && skipped.is_empty(), "a live peer's session is nobody's to take under `all` ({owner:?}): {rows:?} {skipped:?}");
    }
    assert_eq!(holder.live_ids().len(), 2);
    assert!(record(&me, &sid_t).is_some() && record(&me, &sid_p).is_some());
    // the holder's untagged `all` takes the untagged one only
    let (rows, skipped) = holder.close_scoped(false, None);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].get("session"), Some(&Value::Str(sid_p.clone())));
    assert_eq!(skipped.len(), 1, "the tagged one is named as left: {skipped:?}");
    // a NAMED close by the peer takes the tagged one, whoever holds it (explicit, owner-blind); the holder's handle then closes on its next reap
    let closed = other.close(&sid_t, "close");
    assert!(matches!(state(&closed), "terminated" | "killed"), "a named close from a process that does not hold it ends it by identity: {closed:?}");
    assert!(record(&me, &sid_t).is_none());
    let reaped = holder.reap_expired();
    assert!(reaped.is_empty());
    assert!(holder.live_ids().is_empty(), "the holder reconciled its stranded handle on the reap, closing it properly");
}

#[test]
fn a_call_lease_protects_a_past_deadline_session_from_a_peers_reap_and_end_call_restarts_the_window() {
    // P7-18 over the shared file: the lease is `{until, holder}` on the record, honoured by every reaper while its holder runs; `end_call` drops it and moves the
    // deadline to now + ttl in the same write, never shortening one
    let _g = serial();
    let me = Private::new("lease");
    let site = ok_page();
    let holder = host(&me, iris_ritual::sessions::HOLDER_MCP);
    let peer = host(&me, "cli").as_pid(std::process::id() + 1_000_000);
    let mut req = open_req(&site.url("/"), true);
    req.ttl = Some(Value::Float(1.0));
    let opened = holder.open(&req);
    assert_eq!(state(&opened), "opened", "{opened:?}");
    let sid = str_of(&opened, "session").to_string();
    assert!(holder.lease(&sid), "the opener takes the lease");
    let rec = record(&me, &sid).unwrap();
    let lease = rec.get("lease").expect("the record carries the lease");
    assert_eq!(lease.get("holder"), rec.get("holder"), "bound to the opener: the lease's holder is the record's own");
    assert!(matches!(lease.get("until"), Some(Value::Float(u)) if *u > rec.get("deadline").and_then(|d| if let Value::Float(f) = d { Some(*f) } else { None }).unwrap()));
    assert!(!peer.lease(&sid), "a process that does not hold the session never takes its lease");
    std::thread::sleep(Duration::from_millis(1500));
    // past its deadline and leased: the peer's reaper leaves it alone
    assert!(peer.reap_expired().is_empty(), "a leased session is not claimed");
    assert!(record(&me, &sid).is_some() && !pid_gone(pid_of(&opened)));
    // end_call drops the lease and restarts the idle window from now
    let before = holder.with_session(&sid, |s| s.deadline()).unwrap();
    let after = holder.end_call(&sid).expect("a new deadline");
    assert!(after > before, "the idle window starts again: {before} -> {after}");
    assert!(record(&me, &sid).unwrap().get("lease").is_none(), "the lease is dropped in the same write");
    assert!(peer.reap_expired().is_empty(), "not due: the window restarted");
    // and an unleased, expired record IS claimed by the peer (the TTL is a deadline), and the holder reconciles its stranded handle
    holder.with_session(&sid, |_| ()).unwrap();
    std::thread::sleep(Duration::from_millis(1600));
    let reaped = peer.reap_expired();
    assert_eq!(reaped.len(), 1, "{reaped:?}");
    assert!(matches!(str_of(&reaped[0], "state"), "terminated" | "killed"), "{:?}", reaped[0]);
    let none = holder.reap_expired();
    assert!(none.is_empty());
    assert!(holder.live_ids().is_empty(), "the holder closed its handle to a session reaped under it");
    assert!(pid_gone(pid_of(&opened)));
}

#[test]
fn touch_extends_a_session_and_refuses_a_claimed_one() {
    let _g = serial();
    let me = Private::new("touch");
    let site = ok_page();
    let host = host(&me, "cli");
    let mut req = open_req(&site.url("/"), true);
    req.ttl = Some(Value::Float(30.0));
    let opened = host.open(&req);
    let sid = str_of(&opened, "session").to_string();
    let first = host.with_session(&sid, |s| s.deadline()).unwrap();
    std::thread::sleep(Duration::from_millis(1100));
    let touched = host.touch(&sid, None).expect("a new deadline");
    assert!(touched > first, "{first} -> {touched}");
    assert_eq!(host.with_session(&sid, |s| (s.deadline() - touched).abs() < 1e-6 && !s.deadline_unsaved()), Some(true), "the handle and the record say one deadline");
    // a record claimed for reaping is never bumped: the promise the reaper is about to break
    host.doors(|d| d.sessions().update(|data| data.get_mut(&sid).unwrap().insert("reaping", Value::Bool(true))));
    assert_eq!(host.touch(&sid, None), None, "no time is promised on a browser being killed");
    assert!(host.with_session(&sid, |_| ()).is_some(), "and the handle stays: `require_live` is what closes it");
    let refused = host.require_live(&sid, false).expect("a refusal");
    assert_eq!(refused.0, "no-such-session");
    assert!(refused.1.contains("was reaped or closed"), "{}", refused.1);
    assert!(host.live_ids().is_empty(), "the stranded handle was closed through the one close path");
    assert!(pid_gone(pid_of(&opened)));
    // not a session this process holds
    assert_eq!(host.require_live("s1", false).unwrap().0, "no-such-session");
}

#[test]
fn a_live_handle_whose_record_does_not_name_its_directory_loses_nothing_a_reap_a_verb_a_touch_or_a_close() {
    // C-10 (`tests.test_teardown_identity::test_a_reaper_tick_a_verb_the_hold_loop_and_close_all_lose_no_live_browser`): the check is made at the signal and
    // nowhere else, so a record the Rust HOLDS (its directory is not the one on the browser's command line) is still the session this process opened. The
    // reaper tick, `require_live`, `touch`, the hold loop's `seconds_left` and the listing all read it as any record, and a close goes through the handle.
    let _g = serial();
    let me = Private::new("held-handle");
    let site = ok_page();
    let host = host(&me, "cli");
    let opened = host.open(&open_req(&site.url("/"), true));
    assert_eq!(state(&opened), "opened", "{opened:?}");
    let sid = str_of(&opened, "session").to_string();
    let pid = pid_of(&opened);
    // the record now names a directory iris made and that exists, which the browser's own command line does not carry: HELD, never confirmed
    let other = me.tmp().join("iris-session-pother");
    std::fs::create_dir_all(&other).unwrap();
    host.doors(|d| d.sessions().update(|data| data.get_mut(&sid).unwrap().insert("user_data_dir", Value::Str(other.to_string_lossy().into_owned()))));
    let view = host.doors(|d| d.sessions().read());
    assert_eq!((view.registry.records().len(), view.registry.held().len()), (0, 1), "the premise: the record is held");
    assert!(host.reap_expired().is_empty(), "a reaper tick closes nothing that is not due");
    assert_eq!(host.live_ids(), vec![sid.clone()], "and does not reconcile a handle whose record is only held");
    assert!(host.require_live(&sid, false).is_none(), "a verb on a live handle is not refused");
    assert!(host.touch(&sid, None).is_some(), "the keep-alive reads the record");
    assert!(host.seconds_left(&sid).is_some_and(|s| s > 0.0), "the hold loop does not end");
    assert_eq!(host.list().iter().map(|r| str_of(r, "session").to_string()).collect::<Vec<_>>(), vec![sid.clone()]);
    assert!(!pid_gone(pid), "no live browser was lost");
    // a close goes through the handle and says what it is: the session this process opened, with the record's own holder
    let closed = host.close(&sid, "close");
    assert_eq!(state(&closed), "closed", "{closed:?}");
    assert_eq!(str_of(&closed, "reason"), "closed the session this process opened");
    assert_eq!(str_of(&closed, "holder"), format!("cli pid {}", std::process::id()));
    assert!(pid_gone(pid));
    assert!(record(&me, &sid).is_none(), "the record is forgotten once its process is gone");
}

#[test]
fn a_close_of_a_live_handle_never_signals_the_stranger_a_forged_record_names() {
    // C-10 over the handle's close: after the browser is closed through its handle, a SURVIVOR of the recorded group is a recorded teardown, and the Python's
    // teardown makes the command-line check before it signals (`procs.Registry._kill`). Here the record under the handle's sid is rewritten to name a
    // stranger (a copy of `cat` named like the browser, in a group of its own, with a real `iris-` directory on the record and none on its command line): the
    // close answers `identity-unconfirmed` with the check's own sentence and the stranger is still running.
    use std::os::unix::process::CommandExt;
    use iris_state::identity::{LinuxProc, Procs};
    let _g = serial();
    let me = Private::new("forged-survivor");
    let site = ok_page();
    let host = host(&me, "cli");
    let opened = host.open(&open_req(&site.url("/"), true));
    assert_eq!(state(&opened), "opened", "{opened:?}");
    let sid = str_of(&opened, "session").to_string();
    let pid = pid_of(&opened);
    std::fs::create_dir_all(me.root.join("stranger")).unwrap();
    let shell = me.root.join("stranger/chrome-headless-shell");
    std::fs::copy("/bin/cat", &shell).or_else(|_| std::fs::copy("/usr/bin/cat", &shell)).expect("a copy of cat");
    let mut stranger = std::process::Command::new(&shell)
        .arg0(shell.display().to_string())
        .process_group(0)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("the stranger");
    let procs = LinuxProc::default();
    let (exe, start, spid) = (procs.exe_of(stranger.id()).expect("exe"), procs.starttime_of(stranger.id()).expect("start"), i64::from(stranger.id()));
    let profile = record(&me, &sid).unwrap().get("user_data_dir").and_then(Value::as_str).unwrap().to_string();
    host.doors(|d| {
        d.sessions().update(|data| {
            let rec = data.get_mut(&sid).unwrap();
            rec.insert("pid", Value::Int(spid));
            rec.insert("pgid", Value::Int(spid));
            rec.insert("exe", Value::Str(exe.clone()));
            rec.insert("starttime", Value::Int(i64::try_from(start).unwrap()));
        })
    });
    let view = host.doors(|d| d.sessions().read());
    assert_eq!((view.registry.records().len(), view.registry.held().len()), (0, 1), "the premise: the forged record is held");
    let closed = host.close(&sid, "close");
    let still_running = stranger.try_wait().expect("try_wait").is_none();
    let _ = stranger.kill(); // the child this test started, by its own handle
    let _ = stranger.wait();
    assert!(still_running, "the stranger was signalled by a close of the handle's session: {closed:?}");
    assert_eq!(state(&closed), "identity-unconfirmed", "{closed:?}");
    // the browser's close removed the profile directory the record names, so the refusal says the directory is not a real one (a fact about the disk); with the
    // directory in place it is the command-line sentence (`held_records.rs`). Either way it is a refusal by name that signals nothing.
    let reason = str_of(&closed, "reason");
    assert!(reason.contains(&profile) && reason.ends_with("so iris cannot confirm this process is a browser it started and will not signal it"), "{reason}");
    assert!(pid_gone(pid), "the browser this process opened was closed through its handle");
    assert!(record(&me, &sid).is_some(), "a refusal keeps its record");
}

#[test]
fn a_held_session_holds_a_confirm_and_every_verb_refuses_while_it_stands() {
    // P7-20: a held open builds the browser with the dialog policy HOLD, so a confirm on load is `opened` with the dialog named, `require_live` refuses every verb
    // but the one that answers it, and a probe (`held=false`) dismisses
    let _g = serial();
    let me = Private::new("dialog");
    let site = Fixture::start(|_, _| Reply::html("<!doctype html><meta charset=utf-8><title>d</title><h1>Dashboard</h1><script>window.answer = confirm('Delete everything?');</script>"));
    let host = host(&me, "cli");
    let opened = host.open(&open_req(&site.url("/"), true));
    assert_eq!(state(&opened), "opened", "{opened:?}");
    let sid = str_of(&opened, "session").to_string();
    let dialog = opened.get("dialog_open").expect("dialog_open");
    assert_eq!(dialog.get("type"), Some(&Value::Str("confirm".into())));
    assert_eq!(dialog.get("message"), Some(&Value::Str("Delete everything?".into())));
    assert!(str_of(&opened, "reason").contains("the page raised a confirm dialog ('Delete everything?') while it loaded and it is OPEN"), "{}", str_of(&opened, "reason"));
    assert_eq!(opened.get("moved"), Some(&Value::Null), "where the document landed is unknown with a dialog open, never `did not move`");
    let refusal = host.require_live(&sid, false).expect("refused");
    assert_eq!(refusal.0, "refused:dialog-open");
    assert!(refusal.1.contains("a confirm dialog is open on session") && refusal.1.contains("('Delete everything?')"), "{}", refusal.1);
    assert!(host.require_live(&sid, true).is_none(), "the verb that answers the dialog passes `dialog_ok`");
    // a close always works on a blocked session
    assert_eq!(state(&host.close(&sid, "close")), "closed");
    // a probe has no verb to answer with, so it dismisses and the open is not held
    let probe = host.open(&open_req(&site.url("/"), false));
    assert_eq!(state(&probe), "opened", "{probe:?}");
    assert_eq!(probe.get("dialog_open"), Some(&Value::Null));
    assert!(str_of(&probe, "reason").contains("the page opened confirm('Delete everything?') on load and iris dismissed it"), "{}", str_of(&probe, "reason"));
    let _ = host.close(str_of(&probe, "session"), "close");
}

/// The credential the page below builds its confirm from: what a process that typed it would hold for the session.
const CANARY: &str = "fk7c1e90-d4b2a8-pw";

fn typed_the_canary(_sid: &str) -> Vec<String> {
    vec![CANARY.to_string()]
}

fn typed_something_else(_sid: &str) -> Vec<String> {
    vec!["not-in-the-message-at-all".to_string(), String::new()]
}

#[test]
fn the_dialog_message_a_refusal_quotes_is_scrubbed_of_what_was_typed_into_the_session() {
    // P8-40 review HIGH-1 / audit M-1: the message of a held dialog is the PAGE's, and `session.require_live` scrubs it of the credentials typed into the session before it
    // prints it (`scrub_only` on `{"reason": message}`, before the `%r`). The controls: a door whose reader holds other values (or only an empty one), and a door with no
    // reader at all, print the page's text as it stands, so the redaction is the reader's and the page really did raise the canary.
    let _g = serial();
    let me = Private::new("dialog-scrub");
    let page = format!("<!doctype html><meta charset=utf-8><title>d</title><h1>Dashboard</h1><script>window.answer = confirm('Use {CANARY} now');</script>");
    let site = Fixture::start(move |_, _| Reply::html(&page));
    let scrubbing = host(&me, "cli").with_typed_secrets(typed_the_canary);
    let opened = scrubbing.open(&open_req(&site.url("/"), true));
    assert_eq!(state(&opened), "opened", "{opened:?}");
    let sid = str_of(&opened, "session").to_string();
    let refusal = scrubbing.require_live(&sid, false).expect("refused");
    assert_eq!(refusal.0, "refused:dialog-open");
    assert!(refusal.1.contains("a confirm dialog is open on session") && refusal.1.contains("('Use [redacted] now')"), "{}", refusal.1);
    assert!(!refusal.1.contains(CANARY) && !refusal.1.contains("fk7c1e90"), "the credential reached the reason: {}", refusal.1);
    assert!(scrubbing.require_live(&sid, true).is_none(), "the verb that answers the dialog still passes `dialog_ok`");
    assert_eq!(state(&scrubbing.close(&sid, "close")), "closed");
    for (name, other) in [("a reader of other values", host(&me, "cli").with_typed_secrets(typed_something_else)), ("no reader", host(&me, "cli"))] {
        let opened = other.open(&open_req(&site.url("/"), true));
        let sid = str_of(&opened, "session").to_string();
        let raw = other.require_live(&sid, false).expect("refused");
        assert!(raw.1.contains(&format!("('Use {CANARY} now')")), "{name} prints the page's text as it stands: {}", raw.1);
        let _ = other.close(&sid, "close");
    }
}

#[test]
fn an_unrevealed_open_is_held_but_refused_to_every_other_call_until_it_is_revealed_and_a_close_ends_it() {
    // P8-40 audit, Lead B: an open whose sign-in is still to run publishes its handle (the open drives it) but no other call may: `require_live` answers it as an id nobody holds, with the same
    // words, until `reveal`; a close clears the mark with the handle, so a refused sign-in leaves no mark behind
    let _g = serial();
    let me = Private::new("unrevealed");
    let site = ok_page();
    let host = host(&me, "cli");
    let opened = host.open(&OpenRequest { unrevealed: true, ..open_req(&site.url("/"), true) });
    assert_eq!(state(&opened), "opened", "{opened:?}");
    let sid = str_of(&opened, "session").to_string();
    assert!(host.is_unrevealed(&sid) && host.live_ids().contains(&sid), "held, and marked");
    assert!(host.with_session(&sid, |_| ()).is_some(), "the open itself drives it (the sign-in runs inside `with_session`)");
    let refusal = host.require_live(&sid, false).expect("refused while unrevealed");
    assert_eq!(refusal.0, "no-such-session");
    let unknown = host.require_live("s999999", false).expect("an id nobody holds");
    assert_eq!(refusal.1.replace(&sid, "S"), unknown.1.replace("s999999", "S"), "the same words as for an id this process never held");
    assert!(host.require_live(&sid, true).is_some(), "not even the verb that answers a dialog passes");
    host.reveal(&sid);
    assert!(!host.is_unrevealed(&sid));
    assert!(host.require_live(&sid, false).is_none(), "revealed: an ordinary live session");
    assert_eq!(state(&host.close(&sid, "close")), "closed");
    // a close of an unrevealed one clears the mark
    let again = host.open(&OpenRequest { unrevealed: true, ..open_req(&site.url("/"), true) });
    let sid2 = str_of(&again, "session").to_string();
    assert!(host.is_unrevealed(&sid2));
    assert_eq!(state(&host.close(&sid2, "close")), "closed");
    assert!(!host.is_unrevealed(&sid2), "a closed session leaves no mark");
    // the control: an ordinary open (no sign-in to wait for) is drivable by every call at once
    let plain = host.open(&open_req(&site.url("/"), true));
    let sid3 = str_of(&plain, "session").to_string();
    assert!(!host.is_unrevealed(&sid3) && host.require_live(&sid3, false).is_none());
    let _ = host.close(&sid3, "close");
}

#[test]
fn an_open_on_a_file_url_is_refused_and_leaves_nothing_running() {
    // P7-12: the browser is started before `navigate` raises `NoDocument`, so the refusal closes it and removes its profile directory BEFORE anything is recorded
    let _g = serial();
    let me = Private::new("nodoc");
    let site = Fixture::start(|seen, _| if seen.path == "/doc.pdf" { Reply { status: 200, headers: vec![("Content-Type".into(), "application/pdf".into()), ("Content-Disposition".into(), "attachment".into())], body: b"%PDF-1.4".to_vec() } } else { Reply::html(PAGE) });
    let host = host(&me, "cli");
    let out = host.open(&open_req(&site.url("/doc.pdf"), true));
    assert_eq!(state(&out), "refused:no-document", "{out:?}");
    assert!(str_of(&out, "reason").ends_with("; no session was opened"), "{}", str_of(&out, "reason"));
    assert!(host.live_ids().is_empty());
    assert!(me.profile_dirs().is_empty(), "no profile directory: {:?}", me.profile_dirs());
    let reg = std::fs::read(me.root.join("sessions.json")).ok().and_then(|b| iris_state::json::loads(&b).ok());
    assert!(reg.and_then(|r| r.get("sessions").cloned()).is_none_or(|s| s == Value::Dict(Vec::new())), "no record");
    // and the reservation was released: a held open under a cap of 1 still works
    assert_eq!(state(&host.open(&open_req(&site.url("/"), true))), "opened");
    host.close_own("eof");
}

#[test]
fn a_registry_that_turns_unwritable_while_the_browser_loads_is_refused_unrecordable_and_leaves_nothing() {
    // gotcha #19 and #32: the browser is running and the artifact directory exists BEFORE the record is written, so an open that cannot record undoes both. The
    // page server holds the browser's own navigation (its second request; the first is the preflight) until the test has swapped in a registry from a newer
    // iris, which the open cannot write over: `refused:unrecordable`, the browser gone, no profile directory, no artifact directory, the file untouched
    let _g = serial();
    let mut me = Private::new("unrecordable");
    me.set("IRIS_SESSION_CAP", "1");
    let release = Arc::new(AtomicBool::new(false));
    let gate = Arc::clone(&release);
    let site = Fixture::start(move |_, n| {
        let waited = Instant::now();
        while n == 2 && !gate.load(Ordering::SeqCst) && waited.elapsed() < Duration::from_secs(8) {
            std::thread::sleep(Duration::from_millis(10));
        }
        Reply::html(PAGE)
    });
    let host = host(&me, "cli");
    let boot = iris_state::identity::Procs::boot_id(&iris_state::identity::LinuxProc::default()).expect("a boot id");
    let newer = format!("{{\n  \"boot_id\": \"{boot}\",\n  \"version\": 2,\n  \"sessions\": {{}}\n}}");
    let out = std::thread::scope(|s| {
        let open = s.spawn(|| host.open(&open_req(&site.url("/"), true)));
        let started = Instant::now();
        while site.requests().len() < 2 {
            assert!(started.elapsed() < Duration::from_secs(10), "the browser never asked for the page");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(me.profile_dirs().len() == 1, "the browser is running on its own profile directory: {:?}", me.profile_dirs());
        std::fs::write(me.root.join("sessions.json"), &newer).unwrap();
        release.store(true, Ordering::SeqCst);
        open.join().expect("the open's thread")
    });
    assert_eq!(state(&out), "refused:unrecordable", "{out:?}");
    assert!(str_of(&out, "reason").contains("so nothing could age this browser out or kill it"), "{}", str_of(&out, "reason"));
    assert!(host.live_ids().is_empty());
    assert!(me.profile_dirs().is_empty(), "the profile directory went with the browser: {:?}", me.profile_dirs());
    let artifacts: Vec<_> = std::fs::read_dir(me.root.join("artifacts")).into_iter().flatten().flatten().collect();
    assert!(artifacts.is_empty(), "the artifact directory made before the record is removed: {artifacts:?}");
    assert_eq!(std::fs::read_to_string(me.root.join("sessions.json")).unwrap(), newer, "never written over");
    // the reservation went with the open: with a readable registry again, a held open under a cap of 1 works
    std::fs::remove_file(me.root.join("sessions.json")).unwrap();
    assert_eq!(state(&host.open(&open_req(&site.url("/"), true))), "opened");
    host.close_own("eof");
}

#[test]
fn an_armed_test_clock_refuses_an_open_before_anything_is_created() {
    // C-30: armed, every browser launch is refused with the named state `refused:test-clock` (a slot refusal in shape: `busy` and `slots_unavailable` null), before
    // any existence check, slot or profile directory. The registry is private, so the clock's `touch` and `lease` arithmetic is the registry's
    let _g = serial();
    let mut me = Private::new("clock");
    me.set("IRIS_TEST_CLOCK", "1000000000,1");
    me.set("IRIS_ARTIFACT_ROOT", me.root.join("artifacts").to_str().unwrap());
    let site = ok_page();
    let host = host(&me, "cli");
    let out = host.open(&open_req(&site.url("/"), true));
    assert_eq!(state(&out), "refused:test-clock", "{out:?}");
    assert_eq!(out.get("busy"), Some(&Value::Null));
    assert_eq!(out.get("slots_unavailable"), Some(&Value::Null));
    assert!(me.profile_dirs().is_empty(), "no profile directory");
    assert!(!me.root.join("slots").exists() && !me.root.join("state/iris/slots").exists(), "no slot pool was made");
    assert!(host.live_ids().is_empty());
    // the clock the host reads is the armed one
    assert!(host.now() >= 1_000_000_000.0 && host.now() < 1_000_001_000.0, "{}", host.now());
}

#[test]
fn a_registry_newer_than_this_iris_reads_is_never_written_over_and_nothing_is_opened() {
    // C-29: a format version above what this iris understands is `unsupported-version`: the open answers `state-unreadable` BEFORE a browser is spawned (it cannot
    // count a cap over a file it cannot believe), and the file is left byte for byte
    let _g = serial();
    let me = Private::new("version");
    let site = ok_page();
    let host = host(&me, "cli");
    let boot = iris_state::identity::Procs::boot_id(&iris_state::identity::LinuxProc::default()).expect("a boot id");
    let newer = format!("{{\n  \"boot_id\": \"{boot}\",\n  \"version\": 2,\n  \"sessions\": {{}}\n}}");
    std::fs::write(me.root.join("sessions.json"), &newer).unwrap();
    let out = host.open(&open_req(&site.url("/"), true));
    assert_eq!(state(&out), "state-unreadable", "{out:?}");
    assert!(str_of(&out, "reason").contains("format version 2, newer than the 1 this iris understands"), "{}", str_of(&out, "reason"));
    assert_eq!(std::fs::read_to_string(me.root.join("sessions.json")).unwrap(), newer, "never written over");
    assert!(me.profile_dirs().is_empty());
    // a close and `close_scoped` say the same word, and `list` is a view
    assert_eq!(state(&host.close("s123", "close")), "state-unreadable");
    let (rows, _) = host.close_scoped(false, None);
    assert_eq!((rows.len(), state(&rows[0])), (1, "state-unreadable"));
    assert_eq!(std::fs::read_to_string(me.root.join("sessions.json")).unwrap(), newer);
}

#[test]
fn a_ttl_nobody_can_age_is_the_default_and_an_out_of_range_one_is_clamped_and_said() {
    // L-07: the one door both `--ttl` and the MCP `ttl` go through; a NaN deadline compares False against everything and would make a session unreapable
    let _g = serial();
    let me = Private::new("ttl");
    let site = ok_page();
    let host = host(&me, "cli");
    for (ttl, want_ttl, note) in [
        (Value::Float(f64::NAN), 600.0, Some("ttl was not finite, using 600.0")),
        (Value::Float(f64::INFINITY), 600.0, Some("ttl was not finite, using 600.0")),
        (Value::Float(-1.0), 1.0, Some("ttl -1.0 was below 1, clamped")),
        (Value::Float(1e9), 3600.0, Some("ttl 1000000000.0 was above 3600, clamped")),
        (Value::Float(90.0), 90.0, None),
    ] {
        let out = host.open(&OpenRequest { ttl: Some(ttl.clone()), ..open_req(&site.url("/"), true) });
        assert_eq!(state(&out), "opened", "{ttl:?}: {out:?}");
        let rec = record(&me, str_of(&out, "session")).unwrap();
        assert_eq!(rec.get("ttl"), Some(&Value::Float(want_ttl)), "{ttl:?}");
        let reason = str_of(&out, "reason");
        match note {
            Some(n) => assert!(reason.contains(&format!("({n})")), "{ttl:?}: {reason}"),
            None => assert!(!reason.contains("clamped") && !reason.contains("using"), "{reason}"),
        }
        let _ = host.close(str_of(&out, "session"), "close");
    }
}

/// A page on `127.0.0.1` that loads its script from `localhost` (a second HOST of the same server): the resolver rule's whole question.
fn two_host_page() -> Fixture {
    Fixture::start(|seen, _| {
        if seen.path == "/fill.js" {
            return Reply { status: 200, headers: vec![("Content-Type".into(), "application/javascript".into())], body: b"window.fixtureFillHours = function () { return 1; };".to_vec() };
        }
        let port = seen.host.rsplit(':').next().unwrap_or("0").to_string();
        Reply::html(&format!("<!doctype html><meta charset=utf-8><title>two</title><h1>Two hosts</h1><script src=\"http://localhost:{port}/fill.js\"></script>"))
    })
}

/// `typeof window.fixtureFillHours` in the page's own world.
fn typeof_fill(host: &Host<'_>, sid: &str) -> String {
    host.with_session(sid, |s| s.browser().page_world_evaluate(&s.page().session, "typeof window.fixtureFillHours", iris_cdp::Deadline::after(Duration::from_secs(10))).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_else(|| "?".to_string()))
    .expect("a live session")
}

#[test]
fn an_open_that_names_a_host_records_it_lists_it_and_the_blackhole_stays_on_for_everything_else() {
    // P7-23 / P6-29: a listed host resolves (Chrome reads `--host-resolver-rules` ONCE, at launch, so nothing later can widen it), the record carries the list ONLY
    // when there is one, the listing row reports it, and a default open records no key and lists `[]`
    let _g = serial();
    let me = Private::new("hosts");
    let site = two_host_page();
    let host = host(&me, "cli");
    // the default: the second host is blackholed, no key is recorded, the row says `[]`
    let plain = host.open(&open_req(&site.url("/"), true));
    assert_eq!(state(&plain), "opened", "{plain:?}");
    let sid = str_of(&plain, "session").to_string();
    assert_eq!(typeof_fill(&host, &sid), "undefined", "the default blackholes a second host");
    assert_eq!(plain.get("allow_hosts"), Some(&Value::List(vec![])));
    assert!(!str_of(&plain, "reason").contains("WIDENED"));
    assert!(record(&me, &sid).unwrap().get("allow_hosts").is_none(), "a default record carries no allow_hosts key");
    let row = host.list().into_iter().find(|r| r.get("session") == Some(&Value::Str(sid.clone()))).unwrap();
    assert_eq!(row.get("allow_hosts"), Some(&Value::List(vec![])));
    assert_eq!(row.get("isolation"), Some(&Value::Str("default".into())));
    let _ = host.close(&sid, "close");
    // a listed host: it loads, the record and the row name it, the reason says WIDENED
    let widened = host.open(&OpenRequest { allow_hosts: Some(vec!["localhost".into()]), allow_internal_hosts: true, ..open_req(&site.url("/"), true) });
    assert_eq!(state(&widened), "opened", "{widened:?}");
    let sid = str_of(&widened, "session").to_string();
    assert_eq!(typeof_fill(&host, &sid), "function", "the listed host resolves");
    assert_eq!(widened.get("blackhole"), Some(&Value::Bool(true)), "a host list is not --allow-all-hosts");
    assert_eq!(str_of(&widened, "resolver_rule"), "MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost");
    assert!(str_of(&widened, "reason").contains("WIDENED") && str_of(&widened, "reason").contains("localhost"));
    assert_eq!(record(&me, &sid).unwrap().get("allow_hosts"), Some(&Value::List(vec![Value::Str("localhost".into())])));
    assert_eq!(host.with_session(&sid, |s| s.allow_hosts.clone()), Some(vec!["localhost".to_string()]));
    let row = host.list().into_iter().find(|r| r.get("session") == Some(&Value::Str(sid.clone()))).unwrap();
    assert_eq!(row.get("allow_hosts"), Some(&Value::List(vec![Value::Str("localhost".into())])));
    assert_eq!(row.get("isolation"), Some(&Value::Str("widened-to-internal".into())));
    // a hand-edited file is validated again on every read and is never reported as a list it did not write
    host.doors(|d| d.sessions().update(|data| data.get_mut(&sid).unwrap().insert("allow_hosts", Value::List(vec![Value::Str("*".into())]))));
    let row = host.list().into_iter().find(|r| r.get("session") == Some(&Value::Str(sid.clone()))).unwrap();
    assert_eq!(row.get("allow_hosts"), Some(&Value::Null), "a `*` in the file is never reported as a list");
    let _ = host.close(&sid, "close");
    // `--allow-all-hosts` wins: the list is moot, nothing is recorded as widened, and the second host loads
    let wide = host.open(&OpenRequest { allow_all_hosts: true, allow_hosts: Some(vec!["localhost".into()]), allow_internal_hosts: true, ..open_req(&site.url("/"), true) });
    assert_eq!(state(&wide), "opened", "{wide:?}");
    let sid = str_of(&wide, "session").to_string();
    assert_eq!(typeof_fill(&host, &sid), "function");
    assert_eq!(wide.get("blackhole"), Some(&Value::Bool(false)));
    assert_eq!(wide.get("resolver_rule"), Some(&Value::Null));
    assert!(str_of(&wide, "reason").contains("moot"), "{}", str_of(&wide, "reason"));
    assert!(record(&me, &sid).unwrap().get("allow_hosts").is_none(), "a list moot under allow-all is not recorded");
    let _ = host.close(&sid, "close");
}


#[test]
fn a_session_that_opted_in_to_downloads_and_tabs_says_so_in_its_record_and_a_close_leaves_nothing() {
    // P8-37: the opener makes `<artifact dir>/downloads` (0700) and tells Chrome to save into it BEFORE the first navigation, records both opt-ins the way the Python does, says them in the
    // answer, and a close takes the (empty) downloads directory, the artifact directory, the record and the browser with it
    use std::os::unix::fs::PermissionsExt;
    let _g = serial();
    let me = Private::new("downloads-open");
    let site = ok_page();
    let host = host(&me, "cli");
    let mut req = open_req(&site.url("/"), true);
    req.keep_tabs = true;
    req.allow_downloads = true;
    req.max_download_mb = Some(999.0);
    let opened = host.open(&req);
    assert_eq!(state(&opened), "opened", "{opened:?}");
    let sid = str_of(&opened, "session").to_string();
    let artifact = std::path::PathBuf::from(str_of(&opened, "artifact_dir"));
    let dl = artifact.join("downloads");
    assert_eq!(std::fs::metadata(&dl).unwrap().permissions().mode() & 0o777, 0o700, "a private directory");
    assert_eq!(opened.get("keep_tabs"), Some(&Value::Bool(true)));
    let block = opened.get("downloads").expect("the downloads block");
    assert_eq!(str_of(block, "dir"), dl.to_string_lossy());
    assert_eq!(block.get("max_mb"), Some(&Value::Int(256)), "a cap past the ceiling is clamped");
    let reason = str_of(&opened, "reason");
    assert!(reason.contains("keep_tabs: a popup the page opens stays open as a TAB (at most 8"), "{reason}");
    assert!(reason.contains("downloads are SAVED (opted in) into") && reason.contains("(max_download_mb 999.0 was above 256, clamped)"), "{reason}");
    // the trackers are armed on the live browser, and the page is the first tab
    let (popups_on, kept, first_tab, dl_on, dl_dir) = host
        .with_session(&sid, |sess| {
            let b = sess.browser();
            let (on, keep, tabs) = b.popups(|t| (t.on, t.keep, t.tabs.len()));
            let (d_on, d_dir) = b.downloads(|t| (t.on, t.dir.clone()));
            (on, keep, tabs, d_on, d_dir)
        })
        .expect("the live session");
    assert!(popups_on && kept && first_tab == 1, "target discovery on, tabs kept, this page the first tab");
    assert!(dl_on && dl_dir.as_deref() == Some(dl.to_string_lossy().as_ref()), "Chrome was told to save into the session's directory");
    // the record carries both, like the Python's
    let rec = record(&me, &sid).expect("the record");
    assert_eq!(rec.get("keep_tabs"), Some(&Value::Bool(true)));
    assert_eq!(rec.get("downloads").and_then(|d| d.get("allowed")), Some(&Value::Bool(true)));
    // Chrome's own partial, with the tracker never told: only the session's close sweeps by what it knows, so plant nothing and close
    let closed = host.close(&sid, "close");
    assert_eq!(state(&closed), "closed", "{closed:?}");
    assert!(!dl.exists(), "the empty downloads directory went");
    assert!(!artifact.exists(), "and the artifact directory above it, which holds nothing else");
    assert!(record(&me, &sid).is_none());
}

#[test]
fn a_session_that_does_not_ask_for_tabs_or_downloads_opens_as_before_and_says_neither() {
    let _g = serial();
    let me = Private::new("downloads-off");
    let site = ok_page();
    let host = host(&me, "cli");
    let opened = host.open(&open_req(&site.url("/"), true));
    assert_eq!(state(&opened), "opened", "{opened:?}");
    let sid = str_of(&opened, "session").to_string();
    assert_eq!(opened.get("keep_tabs"), Some(&Value::Bool(false)));
    assert_eq!(opened.get("downloads"), Some(&Value::Dict(vec![("allowed".to_string(), Value::Bool(false))])));
    assert!(!std::path::Path::new(str_of(&opened, "artifact_dir")).join("downloads").exists());
    let rec = record(&me, &sid).expect("the record");
    assert!(rec.get("keep_tabs").is_none() && rec.get("downloads").is_none(), "the record carries only what was asked for");
    let _ = host.close(&sid, "close");
}

#[test]
fn a_keep_tabs_open_beside_a_device_is_still_refused_before_any_browser() {
    let _g = serial();
    let me = Private::new("tabs-device");
    let site = ok_page();
    let host = host(&me, "cli");
    let mut req = open_req(&site.url("/"), true);
    req.keep_tabs = true;
    req.device = Some("iphone-se".to_string());
    let refused = host.open(&req);
    assert_eq!(state(&refused), "refused:keep-tabs", "{refused:?}");
    assert!(me.profile_dirs().is_empty(), "no browser, no profile directory");
}

#[test]
fn a_long_call_on_one_session_does_not_block_another_sessions_call_or_the_reaper() {
    // P8-40, sessions as actors: `with_session` holds the SESSION's lock and nothing of the host's, so a call that runs for a long time on one session (here: until the other
    // session's work is done, so a serial host would deadlock until the 8 s bound) stops neither another session's `with_session`, `lease` and `end_call`, nor `list`, nor the
    // reaper, which closes a session that is past its deadline while the long call is still inside its closure
    let _g = serial();
    let me = Private::new("actors");
    let site = ok_page();
    let host = host(&me, iris_ritual::sessions::HOLDER_MCP);
    let opened_a = host.open(&open_req(&site.url("/"), true));
    assert_eq!(state(&opened_a), "opened", "{opened_a:?}");
    let a = str_of(&opened_a, "session").to_string();
    let mut req_b = open_req(&site.url("/"), true);
    req_b.ttl = Some(Value::Float(1.0));
    let opened_b = host.open(&req_b);
    assert_eq!(state(&opened_b), "opened", "{opened_b:?}");
    let b = str_of(&opened_b, "session").to_string();
    let (a_in, b_done) = (AtomicBool::new(false), AtomicBool::new(false));
    let (quick, saw) = std::thread::scope(|scope| {
        let long = scope.spawn(|| {
            host.with_session(&a, |sess| {
                a_in.store(true, Ordering::SeqCst);
                let until = Instant::now() + Duration::from_secs(8);
                while !b_done.load(Ordering::SeqCst) && Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(10));
                }
                (b_done.load(Ordering::SeqCst), sess.url.clone())
            })
        });
        let until = Instant::now() + Duration::from_secs(10);
        while !a_in.load(Ordering::SeqCst) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(a_in.load(Ordering::SeqCst), "the long call started");
        let t0 = Instant::now();
        // another session's call, its lease, the listing, the deadline and the live ids: none waits for the long call
        assert_eq!(host.with_session(&b, |s| s.sid.clone()), Some(b.clone()));
        assert!(host.lease(&b), "the lease of another session");
        assert!(host.end_call(&b).is_some());
        assert_eq!(host.list().len(), 2, "the listing of both");
        assert!(host.seconds_left(&a).is_some_and(|s| s > 60.0), "the deadline of the session in the long call reads without its lock");
        assert_eq!(host.live_ids().len(), 2);
        // B passes its deadline (1 s after end_call); the reaper closes it while A is still in its closure
        std::thread::sleep(Duration::from_millis(1500));
        let reaped = host.reap_expired();
        assert_eq!(reaped.len(), 1, "the reaper ran and closed the expired one: {reaped:?}");
        assert_eq!(str_of(&reaped[0], "session"), b);
        let quick = t0.elapsed();
        b_done.store(true, Ordering::SeqCst);
        (quick, long.join().expect("the long call returned"))
    });
    assert_eq!(saw.map(|s| s.0), Some(true), "the long call saw the other session's work finish while it was still running: it was never serialised behind it");
    assert!(quick < Duration::from_secs(6), "another session and the reaper were not held up by the long call: {quick:?}");
    assert_eq!(host.live_ids(), vec![a.clone()], "B is closed, A is still held and driveable");
    assert!(host.with_session(&a, |_| ()).is_some());
    let closed = host.close(&a, "close");
    assert_eq!(state(&closed), "closed", "{closed:?}");
}

#[test]
fn a_close_waits_for_the_call_running_on_its_session_and_a_call_after_it_finds_nothing() {
    // the browser must not be torn down under a call that is still driving it: `close` takes the entry out of the table at once (so a NEW call finds no handle) and then waits
    // for the session's own lock, so the call in flight finishes first
    let _g = serial();
    let me = Private::new("actors-close");
    let site = ok_page();
    let host = host(&me, iris_ritual::sessions::HOLDER_MCP);
    let opened = host.open(&open_req(&site.url("/"), true));
    assert_eq!(state(&opened), "opened", "{opened:?}");
    let sid = str_of(&opened, "session").to_string();
    let (in_call, finished) = (AtomicBool::new(false), AtomicBool::new(false));
    let closed = std::thread::scope(|scope| {
        let call = scope.spawn(|| {
            host.with_session(&sid, |sess| {
                in_call.store(true, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(1200));
                let alive = sess.browser().pid() > 0;
                finished.store(true, Ordering::SeqCst);
                alive
            })
        });
        while !in_call.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
        let closed = host.close(&sid, "close");
        assert!(finished.load(Ordering::SeqCst), "the close came back only after the call in flight finished");
        assert_eq!(call.join().unwrap(), Some(true));
        closed
    });
    assert_eq!(state(&closed), "closed", "{closed:?}");
    assert!(host.with_session(&sid, |_| ()).is_none(), "a call after the close finds no handle");
    assert!(host.live_ids().is_empty());
}

/// P8-46, the close hook: a take on a session handle is finished by `Host::close` BEFORE the browser goes and its log rides the result as `live_take`, with the cause that ended it;
/// a close of a session nobody recorded has `live_take` null. The take is bound to the handle (`Session::token`), so the registry's staleness check names it and a recycled id is not it.
#[test]
fn a_close_hands_the_live_take_its_cause_and_a_session_nobody_recorded_has_none() {
    use iris_ritual::live_registry::StartSpec;
    let _g = serial();
    let me = Private::new("live-take-close");
    let site = ok_page();
    let host = host(&me, "mcp");
    let door_env = me.env.clone();
    let door = iris_state::outpath::Door::new(&door_env);
    let a = host.open(&open_req(&site.url("/"), true));
    let b = host.open(&open_req(&site.url("/"), true));
    let (sa, sb) = (str_of(&a, "session").to_string(), str_of(&b, "session").to_string());
    let (ta, tb) = (host.token_of(&sa).expect("a live handle has a token"), host.token_of(&sb).unwrap());
    assert_ne!(ta, tb, "one token per handle");
    assert_eq!(host.token_of("s0"), None);
    // a log-only take on `a`
    let steps_len = host.with_session(&sa, |s| s.steps.len()).unwrap();
    let steps = host.with_session(&sa, |s| s.steps.clone()).unwrap();
    let started = host.takes().start(StartSpec { sid: sa.clone(), token: ta, out: None, outside_root: false, started_at_step: steps_len, pump: None, camera: None, camera_failed: None }, &door, &steps);
    assert_eq!(str_of(&started, "state"), "take-started");
    let live = |sid: &str| host.token_of(sid);
    assert_eq!(host.takes().refusal_for_start(&sb, tb, &live).map(|r| r.0), Some("refused:live-take-elsewhere".to_string()));
    // the other session's close does not touch the take
    let closed_b = host.close(&sb, "close");
    assert_eq!(closed_b.get("live_take"), Some(&Value::Null), "{closed_b:?}");
    assert!(host.takes().is_active());
    // the recorded session's close finishes it, with the cause, and the result carries it
    let closed_a = host.close(&sa, "reap");
    let block = closed_a.get("live_take").expect("a live_take key");
    assert_eq!(str_of(block, "state"), "logged", "{block:?}");
    assert_eq!(str_of(block, "ended_by"), "reap");
    assert_eq!(str_of(block, "session"), sa);
    assert!(!host.takes().is_active());
}
