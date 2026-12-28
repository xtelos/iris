//! The transport and the actor (P8-19, SPEC C-7, C-8, I-2, T-25): the pipe on descriptors 3 and 4, one reader, the ordered log, a
//! deadline on every await, no debugging port, no reattach.
//!
//! Most of these use a STAND-IN child (`/bin/sh`) that plays the browser's side of the pipe, because a quiet pipe, a torn frame and
//! a pipe that closes are exactly what a real Chrome refuses to do on demand. The ones about the real thing (no port, no reattach,
//! the protocol pin) launch the pinned `chrome-headless-shell` (tests/common/mod.rs says how it is found and why none is a failure).

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::{chrome, serial, within, Rig};
use iris_cdp::codec::{self, Value};
use iris_cdp::{Browser, CdpError, Cursor, Deadline, DialogPolicy, Entry, LaunchError, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_proc::snapshot;

fn stand_in(script: &str) -> Browser {
    Browser::open_pipe(Path::new("/bin/sh"), vec!["-c".into(), script.into()], DialogPolicy::Dismiss, true).expect("spawn the stand-in")
}

fn version_call(b: &Browser, wait: Duration) -> Result<Value, CdpError> {
    b.call(None, "Browser.getVersion", codec::dict(vec![]), Deadline::after(wait))
}

/// A stand-in that has ALREADY written every reply a `navigate` needs up to its first readyState polls (`polls` of them, each "loading"), and nothing after, so which call goes unanswered
/// is fixed by the script and never by a clock. Returns once the last reply is in the log.
fn loading_then_silent(polls: u64) -> (Browser, Page) {
    let mut replies = String::from(r#"{"id":1,"result":{"frameId":"F","loaderId":"L"}}\0{"id":2,"result":{"frameTree":{"frame":{"id":"F"}}}}\0{"id":3,"result":{"executionContextId":7}}\0"#);
    for n in 0..polls {
        replies.push_str(&format!(r#"{{"id":{},"result":{{"result":{{"type":"string","value":"loading"}}}}}}\0"#, 4 + n));
    }
    let b = stand_in(&format!("printf '{replies}' >&4; exec sleep 30"));
    let last = 3 + polls;
    b.wait_for(Cursor(1), within(20), "the replies", |e| matches!(e.entry, Entry::Response { id, .. } if id == last)).expect("the stand-in wrote its replies");
    (b, Page { session: "S".into(), target_id: "T".into() })
}

fn navigate_for(polls: u64, wait: Duration) -> CdpError {
    let (b, page) = loading_then_silent(polls);
    b.navigate(&page, "http://stand.in/", Deadline::after(wait)).expect_err("the document never completes")
}

/// A load that runs out is `NotReady` even when the last readyState poll was sent with too little of the deadline left to be answered: on a slow box that poll's silence is the deadline's,
/// and calling it a CDP timeout lost the document's state and the stalled-request note.
#[test]
fn a_poll_the_loads_own_deadline_cut_short_is_not_ready_and_not_a_cdp_timeout() {
    let err = navigate_for(1, Duration::from_millis(300));
    assert!(matches!(&err, CdpError::NotReady { last_state, .. } if last_state == "loading"), "{err}");
}

/// The control: a page that stops answering with most of the deadline still left is a busy page and stays the timeout, and so does one that never answered a poll at all.
#[test]
fn a_poll_that_goes_unanswered_with_time_to_spare_or_before_any_answer_stays_a_cdp_timeout() {
    for (polls, wait) in [(1, Duration::from_secs(3)), (0, Duration::from_millis(300))] {
        let err = navigate_for(polls, wait);
        assert!(matches!(&err, CdpError::Timeout { what, .. } if what.starts_with("Runtime.evaluate")), "{polls} answered polls, {wait:?}: {err}");
    }
}

#[test]
fn a_quiet_pipe_gives_a_named_timeout_inside_its_deadline() {
    // the stand-in holds fds 3 and 4 and never writes: a hung renderer, a JS busy loop, any Chrome-side stall
    let b = stand_in("exec sleep 30");
    let wait = Duration::from_millis(400);
    let started = Instant::now();
    let err = version_call(&b, wait).expect_err("nobody answers");
    let took = started.elapsed();
    assert_eq!(err.kind(), "cdp-timeout", "{err}");
    assert!(err.to_string().contains("Browser.getVersion"), "the timeout names the call: {err}");
    assert!(took >= wait - Duration::from_millis(20), "not before the deadline: {took:?}");
    assert!(took < wait + Duration::from_millis(300), "inside the deadline, not after it: {took:?}");
    // and the connection is still usable: a quiet pipe is not a dead one
    assert_eq!(version_call(&b, Duration::from_millis(100)).expect_err("still nobody").kind(), "cdp-timeout");
    assert!(b.is_running());
}

#[test]
fn a_write_to_a_browser_that_is_not_reading_has_a_deadline_too_and_then_refuses_every_later_write() {
    let b = stand_in("exec sleep 30");
    let big = Value::Str("x".repeat(4 << 20));
    let started = Instant::now();
    let err = b.call(None, "Runtime.big", codec::dict(vec![("blob", big)]), Deadline::after(Duration::from_millis(300))).expect_err("the pipe is full");
    assert_eq!(err.kind(), "cdp-timeout", "{err}");
    assert!(started.elapsed() < Duration::from_millis(900), "{:?}", started.elapsed());
    // the message stopped part way, so the stream is torn: nothing more is written into it
    let after = version_call(&b, Duration::from_millis(200)).expect_err("torn");
    assert_eq!(after.kind(), "cdp-write-failed", "{after}");
}

#[test]
fn a_pipe_the_browser_closes_is_a_named_closed_state_at_once_and_never_a_wait_for_the_deadline() {
    let b = stand_in("exit 0");
    let started = Instant::now();
    let err = version_call(&b, Duration::from_secs(10)).expect_err("the browser is gone");
    assert_eq!(err.kind(), "cdp-closed", "{err}");
    assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    // nothing retries through another transport: asking again is the same named state
    assert_eq!(version_call(&b, Duration::from_secs(1)).expect_err("closed").kind(), "cdp-closed");
}

#[test]
fn the_reader_stamps_one_total_order_and_frames_messages_across_reads() {
    // the stand-in plays Chrome's side: an event, junk, the reply to id 1, an event split across two writes
    let script = r#"printf '{"method":"A.one","params":{"n":1}}\0not json at all\0{"id":1,"result":{"ok":true}}\0{"method":"A.th' >&4; sleep 0.3; printf 'ree","params":{"n":3}}\0' >&4; exec sleep 30"#;
    let b = stand_in(script);
    let from = Cursor(1);
    let got = version_call(&b, Duration::from_secs(5)).expect("the reply to id 1");
    assert_eq!(got.get("ok"), Some(&Value::Bool(true)));
    let three = b.wait_for(from, within(5), "A.three", |e| e.event().is_some_and(|ev| ev.method == "A.three")).expect("the split event arrives whole");
    let log = b.read_since(from);
    let seqs: Vec<u64> = log.entries.iter().map(|e| e.seq).collect();
    assert!(seqs.windows(2).all(|w| w[0] < w[1]) && seqs[0] == 1, "one strictly increasing order from 1: {seqs:?}");
    let order: Vec<String> = log
        .entries
        .iter()
        .map(|e| match &e.entry {
            Entry::Event(ev) => ev.method.clone(),
            Entry::Response { id, ok } => format!("response {id} {ok}"),
            Entry::Malformed { .. } => "malformed".to_string(),
            Entry::Closed(_) => "closed".to_string(),
        })
        .collect();
    assert_eq!(order, ["A.one", "malformed", "response 1 true", "A.three"], "arrival order is the log's order");
    assert_eq!(three.event().unwrap().params.get("n"), Some(&Value::Int(3)));
    assert_eq!(b.malformed(), 1, "the junk is counted, never silently dropped");
    // and a timeout says that malformed messages were seen meanwhile
    let err = version_call(&b, Duration::from_millis(150)).expect_err("quiet now");
    assert!(err.to_string().contains("1 malformed"), "{err}");
}

#[test]
fn a_launch_line_with_a_port_or_a_socket_is_refused_before_anything_is_spawned() {
    for bad in ["--remote-debugging-port=0", "--remote-debugging-port=9222", "-remote-debugging-port=0", "--remote-debugging-address=0.0.0.0", "--remote-debugging-socket-name=x"] {
        let err = Browser::open_pipe(Path::new("/bin/sh"), vec!["-c".into(), "exec sleep 30".into(), bad.into()], DialogPolicy::Dismiss, false).err().expect("refused");
        assert!(matches!(err, LaunchError::Forbidden { .. }), "{bad}: {err}");
        let profile = ProfileDir::create(&std::env::temp_dir()).unwrap();
        let mut opts = LaunchOptions::new("/bin/sh", profile.path());
        opts.extra_args = vec![bad.to_string()];
        assert!(matches!(Browser::launch(&opts).err().expect("refused"), LaunchError::Forbidden { .. }), "{bad}");
    }
}

#[test]
fn the_real_browser_runs_on_the_pipe_with_no_port_and_no_listening_socket_anywhere_in_its_tree() {
    let _g = serial();
    let rig = Rig::new();
    let pid = rig.browser.pid();
    let snap = snapshot::read(pid).expect("the browser's own process");
    let cmdline = String::from_utf8_lossy(snap.cmdline.as_deref().unwrap_or(b"")).into_owned();
    assert!(cmdline.contains("--remote-debugging-pipe"), "the pipe is the transport: {cmdline}");
    assert!(!cmdline.contains("remote-debugging-port") && !cmdline.contains("remote-debugging-address") && !cmdline.contains("remote-allow-origins"), "{cmdline}");
    // what the line says is not enough: the process and every descendant hold no socket that is LISTENING
    let listening: Vec<u64> = ["/proc/net/tcp", "/proc/net/tcp6"]
        .iter()
        .flat_map(|f| std::fs::read_to_string(f).unwrap_or_default().lines().skip(1).map(str::to_string).collect::<Vec<_>>())
        .filter_map(|l| {
            let cols: Vec<&str> = l.split_whitespace().collect();
            (cols.get(3) == Some(&"0A")).then(|| cols.get(9).and_then(|i| i.parse().ok())).flatten()
        })
        .collect();
    let mut tree = vec![pid];
    let mut at = 0;
    while at < tree.len() {
        let kids = std::fs::read_to_string(format!("/proc/{0}/task/{0}/children", tree[at])).unwrap_or_default();
        tree.extend(kids.split_whitespace().filter_map(|k| k.parse::<u32>().ok()));
        at += 1;
    }
    assert!(!tree.is_empty());
    for p in &tree {
        for fd in std::fs::read_dir(format!("/proc/{p}/fd")).into_iter().flatten().flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else { continue };
            let target = target.to_string_lossy().into_owned();
            if let Some(ino) = target.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')).and_then(|s| s.parse::<u64>().ok()) {
                assert!(!listening.contains(&ino), "process {p} holds a listening socket ({target}): there is a port");
            }
        }
    }
    // the pipe really is on 3 and 4 of the browser (and nothing else above 2 leaked into it)
    let kinds: Vec<(String, String)> = std::fs::read_dir(format!("/proc/{pid}/fd")).unwrap().flatten().filter_map(|e| Some((e.file_name().to_string_lossy().into_owned(), std::fs::read_link(e.path()).ok()?.to_string_lossy().into_owned()))).collect();
    for n in ["3", "4"] {
        assert!(kinds.iter().any(|(k, t)| k == n && t.starts_with("pipe:")), "descriptor {n} is a pipe: {kinds:?}");
    }
}

#[test]
fn the_installed_browser_is_the_build_the_protocol_was_pinned_for() {
    let _g = serial();
    let rig = Rig::new();
    let v = rig.browser.version().expect("version read at launch");
    let pin = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("protocol/PIN.json")).unwrap();
    let pin = iris_state::json::loads(pin.as_bytes()).unwrap();
    let want_chrome = pin.get("chrome").and_then(Value::as_str).unwrap();
    let want_protocol = pin.get("protocol_version").and_then(Value::as_str).unwrap();
    assert!(v.product.contains(want_chrome), "the protocol in protocol/ was generated for Chrome {want_chrome}; this browser says {}: re-pin and regenerate (iris-cdp-gen)", v.product);
    assert_eq!(v.protocol_version, want_protocol);
}

#[test]
fn a_chrome_whose_pipe_is_closed_exits_by_itself_and_there_is_nothing_to_reattach_to() {
    let _g = serial();
    let rig = Rig::new();
    let pid = rig.browser.pid();
    // T-25: close OUR end of the pipe and send nothing: no signal, no Browser.close
    rig.browser.close_pipe();
    assert!(rig.browser.wait_exit(within(15)), "a Chrome on --remote-debugging-pipe lives and dies with the pipe holder");
    // a session is real only inside the process that holds it: with the pipe gone no call can reach the browser, and there is no
    // other door (no port, no socket name, no websocket url) through which a second process or a later call could
    let err = rig.browser.call(None, "Browser.getVersion", codec::dict(vec![]), within(2)).expect_err("no reattach");
    assert!(matches!(err.kind(), "cdp-closed"), "{err}");
    let snap = snapshot::read(pid);
    assert!(snap.is_none_or(|s| !s.is_running()), "the browser is gone with its pipe");
    // and a second browser is a NEW one: the first one's session id means nothing to it
    let again = Rig::new();
    assert_ne!(again.page.session, rig.page.session);
    assert_ne!(again.browser.pid(), pid);
}

#[test]
fn the_launch_handshake_names_a_browser_that_does_not_answer() {
    // a stand-in that is not a browser: Browser::launch's Browser.getVersion gets no answer inside up_within
    let profile = ProfileDir::create(&std::env::temp_dir()).unwrap();
    let mut opts = LaunchOptions::new("/bin/sleep", profile.path());
    opts.up_within = Duration::from_millis(300);
    // /bin/sleep takes the launch line as operands and refuses them, which is itself the failure: either way it is a NAMED not-up
    let err = Browser::launch(&opts).err().expect("not a browser");
    assert!(matches!(err, LaunchError::NotUp(_)), "{err}");
    let _ = chrome();
}
