//! The server over real pipes with a fake backend: both protocol eras, `ping` under load, cancellation, fault isolation, one stamp per call, shutdown.
//! No browser: the tools here sleep on a `Deadline` (which is what a cancelled call's every await is), panic, or answer.

mod common;

use std::sync::atomic::Ordering;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use common::{text_of, with_server, Fake};
use iris_mcp::{Cause, Options};
use iris_verdict::Value;

const WAIT: Duration = Duration::from_secs(10);

fn meta(version: &str) -> String {
    format!("{{\"_meta\":{{\"io.modelcontextprotocol/protocolVersion\":\"{version}\"}}}}")
}

fn err_code(v: &Value) -> Option<i64> {
    match v.get("error")?.get("code")? {
        Value::Int(n) => Some(*n),
        _ => None,
    }
}

fn opts() -> Options {
    Options { impl_log: None, ..Options::default() }
}

#[test]
fn both_eras_answer_as_the_frozen_server_answers() {
    let fake = Fake::default();
    with_server(&fake, opts(), |c| {
        // LEGACY: initialize echoes a version it knows and answers its own for one it does not; nothing is decorated
        let id = c.request("initialize", Some(r#"{"protocolVersion":"2025-03-26","capabilities":{}}"#));
        let r = c.reply(id, WAIT).unwrap();
        assert_eq!(r.get("result").unwrap().get("protocolVersion").and_then(Value::as_str), Some("2025-03-26"));
        assert!(r.get("result").unwrap().get("resultType").is_none());
        let id = c.request("initialize", Some(r#"{"protocolVersion":"1999-01-01"}"#));
        assert_eq!(c.reply(id, WAIT).unwrap().get("result").unwrap().get("protocolVersion").and_then(Value::as_str), Some("2025-06-18"));
        // initialize under modern _meta is STILL undecorated (the one method the modern revision deleted), and never echoes the modern revision
        let id = c.request("initialize", Some(&format!("{{\"protocolVersion\":\"2026-07-28\",\"_meta\":{{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\"}}}}")));
        let r = c.reply(id, WAIT).unwrap();
        assert!(r.get("result").unwrap().get("resultType").is_none());
        assert_eq!(r.get("result").unwrap().get("protocolVersion").and_then(Value::as_str), Some("2025-06-18"));

        // ping: bare in legacy, `resultType: complete` in modern
        let id = c.request("ping", None);
        assert_eq!(c.reply(id, WAIT).unwrap().get("result"), Some(&Value::Dict(vec![])));
        let id = c.request("ping", Some(&meta("2026-07-28")));
        let r = c.reply(id, WAIT).unwrap();
        assert_eq!(r.get("result").unwrap().get("resultType").and_then(Value::as_str), Some("complete"));

        // tools/list: ttlMs and cacheScope only in the modern era
        let id = c.request("tools/list", None);
        let r = c.reply(id, WAIT).unwrap();
        let res = r.get("result").unwrap();
        assert!(res.get("ttlMs").is_none() && res.get("cacheScope").is_none() && res.get("resultType").is_none());
        let Some(Value::List(tools)) = res.get("tools") else { panic!("tools") };
        assert_eq!(tools.len(), 28);
        let id = c.request("tools/list", Some(&meta("2026-07-28")));
        let res = c.reply(id, WAIT).unwrap();
        let res = res.get("result").unwrap();
        assert_eq!(res.get("ttlMs"), Some(&Value::Int(3_600_000)));
        assert_eq!(res.get("cacheScope").and_then(Value::as_str), Some("public"));

        // server/discover is the modern probe
        let id = c.request("server/discover", None);
        let r = c.reply(id, WAIT).unwrap();
        let res = r.get("result").unwrap();
        assert_eq!(res.get("resultType").and_then(Value::as_str), Some("complete"));
        assert_eq!(res.get("supportedVersions"), Some(&Value::List(vec![Value::Str("2026-07-28".to_string())])));

        // a legacy revision in _meta is -32022 with `supported` (modern only) and `requested`
        let id = c.request("ping", Some(&meta("2025-06-18")));
        let r = c.reply(id, WAIT).unwrap();
        assert_eq!(err_code(&r), Some(-32022));
        let data = r.get("error").unwrap().get("data").unwrap();
        assert_eq!(data.get("requested").and_then(Value::as_str), Some("2025-06-18"));
        assert_eq!(data.get("supported"), Some(&Value::List(vec![Value::Str("2026-07-28".to_string())])));

        // unknown method: -32601 in both eras, and an error carries no resultType
        let id = c.request("nope/nothing", None);
        let r = c.reply(id, WAIT).unwrap();
        assert_eq!(err_code(&r), Some(-32601));
        assert_eq!(r.get("error").unwrap().get("message").and_then(Value::as_str), Some("method not found: nope/nothing"));

        // an isError tool result under modern _meta is decorated too (the installed client rejects ANY result without resultType, P7-08)
        let id = c.request("tools/call", Some(&format!("{{\"name\":\"nope\",\"_meta\":{{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\"}}}}")));
        let r = c.reply(id, WAIT).unwrap();
        assert_eq!(r.get("result").unwrap().get("resultType").and_then(Value::as_str), Some("complete"));
        assert_eq!(r.get("result").unwrap().get("isError"), Some(&Value::Bool(true)));
        let id = c.request("tools/call", Some(r#"{"name":"nope"}"#));
        assert!(c.reply(id, WAIT).unwrap().get("result").unwrap().get("resultType").is_none(), "legacy gains no modern field");

        // a notification is never answered, a request with an id for a notification method is -32600, an id-less tools/call runs nothing
        c.notify("notifications/initialized", "{}");
        c.send_raw(r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"iris_doctor"}}"#);
        c.send_raw(r#"{"jsonrpc":"2.0","id":900,"method":"notifications/initialized"}"#);
        let r = c.reply(900, WAIT).unwrap();
        assert_eq!(err_code(&r), Some(-32600));
        // and the loop is alive after all of it
        let id = c.request("ping", None);
        assert!(c.reply(id, WAIT).is_some());
    });
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0, "no tool ran for effect behind a notification");
}

#[test]
fn a_line_that_is_not_a_request_is_answered_by_the_rules_of_the_frozen_server() {
    let fake = Fake::default();
    with_server(&fake, opts(), |c| {
        c.send_raw("this is not json");
        let r = c.replies.recv_timeout(WAIT).unwrap();
        assert_eq!(err_code(&r), Some(-32700));
        assert_eq!(r.get("id"), Some(&Value::Null));
        c.send_raw("[]");
        assert_eq!(err_code(&c.replies.recv_timeout(WAIT).unwrap()), Some(-32600));
        c.send_raw("5");
        assert_eq!(err_code(&c.replies.recv_timeout(WAIT).unwrap()), Some(-32600));
        // a batch is answered as ONE list, each member by its own id, and a notification member adds nothing
        c.send_raw(r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},7,{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"iris_ports","arguments":{"port":80}}}]"#);
        let batch = c.replies.recv_timeout(WAIT).unwrap();
        let Value::List(items) = batch else { panic!("{batch:?}") };
        assert_eq!(items.len(), 3, "{items:?}");
        assert_eq!(items[0].get("id"), Some(&Value::Int(1)));
        assert_eq!(err_code(&items[1]), Some(-32600));
        assert_eq!(items[2].get("id"), Some(&Value::Int(2)));
        // a lone surrogate is refused whole, and the id is echoed only when it is clean
        c.send_raw(r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"iris_ports","arguments":{"port":"\udc80"}}}"#);
        let r = c.replies.recv_timeout(WAIT).unwrap();
        assert_eq!(err_code(&r), Some(-32600));
        assert_eq!(r.get("id"), Some(&Value::Int(5)));
        assert!(r.get("error").unwrap().get("message").and_then(Value::as_str).unwrap().starts_with("invalid request: the input was not valid UTF-8"));
        let id = c.request("ping", None);
        assert!(c.reply(id, WAIT).is_some());
    });
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1, "only the call inside the batch ran; the refused line ran nothing");
}

#[test]
fn a_ping_answers_inside_100_ms_while_another_session_runs_a_long_call() {
    let fake = Fake::default();
    with_server(&fake, opts(), |c| {
        let long = c.call("iris_observe", r#"{"session":"s-long","hold_ms":3000}"#);
        std::thread::sleep(Duration::from_millis(100));
        for _ in 0..5 {
            let started = Instant::now();
            let id = c.request("ping", None);
            assert!(c.reply(id, WAIT).is_some());
            assert!(started.elapsed() < Duration::from_millis(100), "ping waited {:?} behind a long call", started.elapsed());
        }
        // a call on ANOTHER session is not behind it either
        let started = Instant::now();
        let other = c.call("iris_observe", r#"{"session":"s-other","hold_ms":0}"#);
        let r = c.reply(other, WAIT).unwrap();
        assert!(started.elapsed() < Duration::from_millis(1000), "another session's call waited {:?}", started.elapsed());
        assert!(text_of(&r).contains("s-other"));
        assert!(c.reply(long, Duration::from_millis(10)).is_none(), "the long call is still running");
        assert!(c.reply(long, WAIT).is_some(), "and it answers when it is done");
    });
    assert!(fake.max_concurrent.load(Ordering::SeqCst) >= 2, "two sessions ran at once");
}

#[test]
fn calls_on_one_session_are_one_at_a_time_in_arrival_order() {
    let fake = Fake::default();
    with_server(&fake, opts(), |c| {
        let ids: Vec<i64> = (0..4).map(|_| c.call("iris_observe", r#"{"session":"s1","hold_ms":60}"#)).collect();
        for id in ids {
            assert!(c.reply(id, WAIT).is_some());
        }
    });
    assert_eq!(fake.max_concurrent.load(Ordering::SeqCst), 1, "a session's actor runs one call at a time");
}

#[test]
fn a_cancelled_call_returns_unanswered_and_its_session_is_still_usable() {
    let fake = Fake::default();
    with_server(&fake, opts(), |c| {
        let long = c.call("iris_observe", r#"{"session":"s1","hold_ms":30000}"#);
        std::thread::sleep(Duration::from_millis(150));
        let sent = Instant::now();
        c.notify("notifications/cancelled", &format!("{{\"requestId\":{long},\"reason\":\"test\"}}"));
        // the very next call on the SAME session runs as soon as the cancelled one has returned
        let next = c.call("iris_observe", r#"{"session":"s1","hold_ms":0}"#);
        let r = c.reply(next, Duration::from_secs(5)).expect("the session is usable after a cancel");
        assert!(sent.elapsed() < Duration::from_secs(2), "the cancelled call took {:?} to give the session back", sent.elapsed());
        assert!(text_of(&r).contains("observed"));
        assert!(fake.finished_cancelled.load(Ordering::SeqCst) || fake.calls.load(Ordering::SeqCst) == 2);
        assert!(c.reply(long, Duration::from_millis(300)).is_none(), "a cancelled call is never answered");
        // a cancel for an id that finished, never existed, or is not a request id is ignored
        c.notify("notifications/cancelled", &format!("{{\"requestId\":{next}}}"));
        c.notify("notifications/cancelled", r#"{"requestId":9999}"#);
        c.notify("notifications/cancelled", r#"{"requestId":true}"#);
        c.notify("notifications/cancelled", r#"{}"#);
        let id = c.request("ping", None);
        assert!(c.reply(id, WAIT).is_some());
    });
}

#[test]
fn a_call_cancelled_while_it_queues_behind_another_never_runs() {
    let fake = Fake::default();
    with_server(&fake, opts(), |c| {
        let first = c.call("iris_observe", r#"{"session":"s1","hold_ms":400}"#);
        std::thread::sleep(Duration::from_millis(50));
        let queued = c.call("iris_observe", r#"{"session":"s1","hold_ms":0}"#);
        std::thread::sleep(Duration::from_millis(50));
        c.notify("notifications/cancelled", &format!("{{\"requestId\":{queued}}}"));
        assert!(c.reply(first, WAIT).is_some());
        assert!(c.reply(queued, Duration::from_millis(500)).is_none());
    });
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1, "the queued call was dropped before it ran");
}

#[test]
fn one_failing_call_does_not_end_the_server_and_never_echoes_its_message() {
    let fake = Fake::default();
    with_server(&fake, opts(), |c| {
        let id = c.call("iris_ports", r#"{"port":13}"#);
        let r = c.reply(id, WAIT).unwrap();
        assert_eq!(err_code(&r), Some(-32603), "an unplanned fault is JSON-RPC's internal error");
        let msg = r.get("error").unwrap().get("message").and_then(Value::as_str).unwrap();
        assert!(msg.starts_with("internal error: iris_ports raised "), "{msg}");
        assert!(!msg.contains("hunter2"), "the message of a fault is where a credential travels");
        assert!(r.get("result").is_none());
        // an expected exception is a tool error naming the type and the (already scrubbed) detail
        let id = c.call("iris_down", r#"{"repo":"x"}"#);
        let r = c.reply(id, WAIT).unwrap();
        assert_eq!(text_of(&r), "iris_down failed: ValueError: no such repo");
        assert_eq!(r.get("result").unwrap().get("isError"), Some(&Value::Bool(true)));
        // and the server answers the next call as if nothing had happened
        let id = c.call("iris_ports", r#"{"port":80}"#);
        assert!(text_of(&c.reply(id, WAIT).unwrap()).contains("ports"));
    });
}

#[test]
fn every_answered_tool_call_leaves_one_stamp_line_and_nothing_else_does() {
    let dir = std::env::temp_dir().join(format!("iris-mcp-stamp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("impl.log");
    let fake = Fake::default();
    with_server(&fake, Options { impl_log: Some(log.clone().into_os_string()), ..Options::default() }, |c| {
        let r = c.request("initialize", Some(r#"{"protocolVersion":"2025-06-18"}"#));
        c.reply(r, WAIT).unwrap();
        let p = c.request("ping", None);
        c.reply(p, WAIT).unwrap();
        let l = c.request("tools/list", None);
        c.reply(l, WAIT).unwrap();
        // a tools/call under a legacy revision in its `_meta` never reaches a tool, is answered (-32022), and is one answered call: one line
        let legacy = c.request("tools/call", Some(r#"{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-06-18"},"name":"iris_doctor","arguments":{}}"#));
        assert_eq!(c.reply(legacy, WAIT).unwrap().get("error").and_then(|e| e.get("code")).cloned(), Some(Value::Int(-32022)));
        for (tool, args) in [
            ("iris_ports", r#"{"port":80}"#),          // rust
            ("iris_sweep", r#"{"repo":"x"}"#),         // python: a verb a later row ports
            ("nope", r#"{}"#),                         // an unknown tool is answered, so it is stamped
            ("iris_ports", r#"{}"#),                   // a missing argument is answered, so it is stamped
            ("iris_down", r#"{"repo":"x"}"#),          // an expected failure
            ("iris_ports", r#"{"port":13}"#),          // a panic
        ] {
            let id = c.call(tool, args);
            c.reply(id, WAIT).unwrap();
        }
    });
    let stamps = std::fs::read_to_string(&log).unwrap();
    assert_eq!(stamps, "rust\nrust\npython\nrust\nrust\nrust\nrust\n", "one line per tools/call, in order, and none for initialize, ping or tools/list");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn eof_lets_the_calls_in_flight_answer_then_closes_the_sessions_and_exits_zero() {
    let fake = Fake::default();
    let (answered, code) = with_server(&fake, opts(), |c| {
        let id = c.call("iris_observe", r#"{"session":"s1","hold_ms":300}"#);
        c.close_input();
        c.reply(id, WAIT).is_some()
    });
    assert!(answered, "the frozen server answered every queued line before it returned");
    assert_eq!(code, 0);
    assert_eq!(*fake.shutdown.lock().unwrap(), Some(Cause::Eof));
}

#[test]
fn the_reaper_ticks_on_its_own_thread_while_a_call_runs() {
    let fake = Fake::default();
    with_server(&fake, Options { tick: Duration::from_millis(40), ..Options::default() }, |c| {
        let id = c.call("iris_observe", r#"{"session":"s1","hold_ms":600}"#);
        c.reply(id, WAIT).unwrap();
    });
    assert!(fake.ticks.load(Ordering::SeqCst) >= 5, "a long call does not stop the sessions of the others aging: {} ticks", fake.ticks.load(Ordering::SeqCst));
}

#[test]
fn a_flood_past_the_limit_is_refused_by_name_and_the_rest_are_answered() {
    let fake = Fake::default();
    with_server(&fake, Options { max_inflight: 3, ..Options::default() }, |c| {
        let held: Vec<i64> = (0..3).map(|n| c.call("iris_observe", &format!("{{\"session\":\"s{n}\",\"hold_ms\":400}}"))).collect();
        std::thread::sleep(Duration::from_millis(60));
        let over = c.call("iris_observe", r#"{"session":"s9","hold_ms":0}"#);
        let r = c.reply(over, WAIT).unwrap();
        assert!(text_of(&r).contains("calls in flight"), "{}", text_of(&r));
        for id in held {
            assert!(c.reply(id, WAIT).is_some());
        }
    });
}

/// The handlers are process-wide while a server that asked for them runs, so the two signal tests take turns.
static SIGNALS: Mutex<()> = Mutex::new(());

#[test]
fn sigterm_and_sighup_let_the_call_in_flight_answer_and_never_start_a_queued_one_then_close_and_exit_128_plus_it() {
    // the frozen `run`: "a call IN FLIGHT when the signal lands finishes first" (the handler only sets a flag), the loop then answers nothing more, closes every session and
    // exits 128 + the signal. One test for both signals: the handlers are process-wide while a server that asked for them runs, and no other test here asks.
    let _turn = SIGNALS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    for (signal, name, cause, code) in [(libc::SIGTERM, "SIGTERM", Cause::Sigterm, 143), (libc::SIGHUP, "SIGHUP", Cause::Sighup, 129)] {
        let fake = Fake::default();
        let ((first, queued), exit) = with_server(&fake, Options { install_signals: true, ..Options::default() }, |c| {
            let first = c.call("iris_observe", r#"{"session":"s1","hold_ms":900}"#);
            let queued = c.call("iris_observe", r#"{"session":"s1","hold_ms":10}"#);
            std::thread::sleep(Duration::from_millis(200));
            // SAFETY: raising a signal whose handler the server installed.
            unsafe { libc::raise(signal) };
            (c.reply(first, Duration::from_secs(5)).is_some(), c.reply(queued, Duration::from_millis(1500)).is_some())
        });
        assert!(first, "{name}: the call in flight finishes and is ANSWERED");
        assert!(!queued, "{name}: a call that had not started is answered by nothing");
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1, "{name}: and never run");
        assert_eq!(exit, code, "{name}: 128 plus the signal");
        assert_eq!(*fake.shutdown.lock().unwrap(), Some(cause), "{name}: the sessions were closed, with the cause");
        assert!(!fake.finished_cancelled.load(Ordering::SeqCst), "{name}: the call was not cancelled");
    }
}

#[test]
fn a_sigint_cancels_every_call_answers_nothing_more_closes_the_sessions_and_exits_130() {
    // SIGINT is the frozen server's `KeyboardInterrupt` out of its loop: the call in flight is interrupted (never answered), `run`'s `finally` closes the sessions with the
    // cause `sigint`, and the process then dies by the signal (the front does that after `serve` returns; the library returns 128 + 2)
    let _turn = SIGNALS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let fake = Fake::default();
    let started = Instant::now();
    let (answered, exit) = with_server(&fake, Options { install_signals: true, ..Options::default() }, |c| {
        let id = c.call("iris_observe", r#"{"session":"s1","hold_ms":30000}"#);
        std::thread::sleep(Duration::from_millis(200));
        // SAFETY: raising a signal whose handler the server installed.
        unsafe { libc::raise(libc::SIGINT) };
        c.reply(id, Duration::from_secs(3)).is_some()
    });
    assert!(!answered, "a call interrupted by SIGINT is answered by nothing");
    assert_eq!(exit, 130);
    assert_eq!(*fake.shutdown.lock().unwrap(), Some(Cause::Sigint));
    assert!(fake.finished_cancelled.load(Ordering::SeqCst), "the call was cancelled, not waited for");
    assert!(started.elapsed() < Duration::from_secs(8), "the stop did not wait for the 30 s call");
}
