//! T-01, T-02 and T-03 against the real `chrome-headless-shell` (P8-19). Each test names the handling it pins, and the mutation sweep
//! in the PR shows it failing when that handling is removed.

mod common;

use std::time::{Duration, Instant};

use common::{serial, within, Reply, Rig, Site};
use iris_cdp::codec::Value;
use iris_cdp::generated::{self, page};
use iris_cdp::{CdpError, Deadline, Entry, LaunchError, LaunchOptions};

fn title(rig: &Rig) -> String {
    let world = rig.browser.world(rig.s(), &frame(rig), within(5)).expect("world");
    match rig.browser.probe(&world, "document.title", within(5)).expect("title") {
        Value::Str(s) => s,
        other => panic!("{other:?}"),
    }
}

fn frame(rig: &Rig) -> String {
    let tree = rig.browser.command(Some(rig.s()), &page::GetFrameTree {}, within(5)).expect("frame tree");
    tree.frame_tree.frame.id
}

/// The deadline of the two stall-note tests. It is only what makes the never-finishing load end, nothing here measures it, and it has to hold the commit, the world and the first readyState
/// answer on a loaded box (1.5 s did not).
const LOAD_GUARD: Duration = Duration::from_secs(6);

/// The frozen Python's `_stall_note`: a load that times out names who it was still waiting on, from the browser's own event buffer (armed, with the
/// Network domain on, as every ritual path does before its first navigation). The clause is part of the reason a caller quotes.
#[test]
fn a_load_timeout_names_the_request_still_in_flight() {
    let _g = serial();
    let site = Site::start(|path| match path {
        "/never.png" => Reply::hang(),
        _ => Reply::html("<title>t</title><body><h1>hello</h1><img src=\"/never.png\"></body>"),
    });
    let rig = Rig::new();
    rig.browser.evidence_arm();
    rig.browser.call(Some(&rig.page.session), "Network.enable", iris_cdp::codec::dict(vec![]), within(5)).expect("Network.enable");
    rig.browser.note_network_on();
    let err = rig.browser.navigate(&rig.page, &site.url("/"), Deadline::after(LOAD_GUARD)).expect_err("load never fires");
    let CdpError::NotReady { stalled, .. } = &err else { panic!("{err}") };
    let host = site.url("").trim_start_matches("http://").to_string();
    assert_eq!(stalled, &format!("; 1 request(s) were still in flight when iris gave up, from {host} (first: {})", site.url("/never.png")));
}

/// The Python buffers the Network events a load timeout names only where `netwatch.arm` (or a direct `Network.enable` of its own) turned the domain on for its evidence. A domain
/// switched on for ANOTHER reason (the sandbox pin's certificate read, `Check::arm_network`) names nothing: the same hanging subresource gives the bare sentence, as the frozen
/// Python's session gives it.
#[test]
fn a_load_timeout_names_nothing_when_the_network_domain_was_not_armed_for_evidence() {
    let _g = serial();
    let site = Site::start(|path| match path {
        "/never.png" => Reply::hang(),
        _ => Reply::html("<title>t</title><body><h1>hello</h1><img src=\"/never.png\"></body>"),
    });
    let rig = Rig::new();
    rig.browser.evidence_arm();
    rig.browser.call(Some(&rig.page.session), "Network.enable", iris_cdp::codec::dict(vec![]), within(5)).expect("Network.enable");
    let err = rig.browser.navigate(&rig.page, &site.url("/"), Deadline::after(LOAD_GUARD)).expect_err("load never fires");
    let CdpError::NotReady { stalled, .. } = &err else { panic!("{err}") };
    assert_eq!(stalled, "", "the domain was on for a certificate read, not for the verdict's evidence");
}

/// T-01: Chrome's one-shot `--screenshot` flag is an unbounded blind wait on `load`, and a socket that never answers means `load` never
/// fires. iris never passes it, captures over CDP, and bounds every wait: a page whose subresource never answers is a NAMED
/// `NotReady` inside its deadline, and the screenshot is still taken over the pipe.
#[test]
fn t01_a_load_that_never_fires_is_a_bounded_named_wait_and_the_screenshot_is_taken_over_cdp() {
    let _g = serial();
    let site = Site::start(|path| match path {
        "/never" => Reply::hang(),
        _ => Reply::html("<title>t</title><body><h1>hello</h1><img src=\"/never\"></body>"),
    });
    let rig = Rig::new();
    let wait = Duration::from_millis(1500);
    let started = Instant::now();
    let err = rig.browser.navigate(&rig.page, &site.url("/"), Deadline::after(wait)).expect_err("load never fires");
    let took = started.elapsed();
    assert!(matches!(&err, CdpError::NotReady { last_state, .. } if last_state == "loading" || last_state == "interactive"), "{err}");
    assert_eq!(err.kind(), "cdp-not-ready");
    assert!(took < wait + Duration::from_millis(600), "bounded by its deadline, not by `load`: {took:?}");
    // the page IS drawn, and CDP can photograph it without waiting for load
    let shot = rig.browser.command(Some(rig.s()), &page::CaptureScreenshot { format: Some("png".into()), quality: None, clip: None, from_surface: None, capture_beyond_viewport: None, optimize_for_speed: None }, within(10)).expect("a screenshot over CDP");
    assert!(shot.data.starts_with("iVBORw0KGgo"), "a PNG: {}", &shot.data[..20.min(shot.data.len())]);
    // and the flag itself cannot be put on a launch line
    let mut opts = LaunchOptions::new("/nonexistent", "/tmp/x");
    opts.extra_args = vec!["--screenshot=/tmp/x.png".into()];
    assert!(matches!(opts.args(), Err(LaunchError::Forbidden { .. })));
}

/// T-02: `Page.navigate` returns on COMMIT in a few milliseconds. `navigate` waits for the new document to be complete before it
/// says it is done, so nothing is evaluated on the strength of the answer.
#[test]
fn t02_page_navigate_answers_on_commit_and_navigate_waits_for_the_document() {
    let _g = serial();
    let site = Site::start(|path| match path {
        "/slow.png" => Reply::png().delayed(Duration::from_millis(1200)),
        _ => Reply::html("<title>pending</title><body><img src=\"/slow.png\" onload=\"document.title='loaded'\"></body>"),
    });
    let rig = Rig::new();
    // the premise, through the raw door: the answer comes back long before the image does
    let started = Instant::now();
    rig.browser.call(Some(rig.s()), "Page.navigate", iris_cdp::codec::dict(vec![("url", Value::Str(site.url("/one")))]), within(10)).expect("raw navigate");
    let raw = started.elapsed();
    assert!(raw < Duration::from_millis(900), "Page.navigate answered on commit: {raw:?}");
    assert_eq!(title(&rig), "pending", "and the document was NOT done when it answered");
    // the shipped path: done means done
    let started = Instant::now();
    rig.browser.navigate(&rig.page, &site.url("/two"), within(20)).expect("navigate");
    let took = started.elapsed();
    assert_eq!(title(&rig), "loaded", "navigate returned only after the document completed");
    assert!(took >= Duration::from_millis(1000), "it waited for the slow image: {took:?}");
}

/// T-03: the `Page.navigate` answer arrives BEFORE the `frameNavigated` it describes, so "no document" is decided from the loader's
/// lifecycle in the ordered log (a STOP with no COMMIT), never from what was or was not seen at the moment of the response.
#[test]
fn t03_the_answer_is_before_its_own_frame_navigated_and_no_document_is_decided_from_the_loader_lifecycle() {
    let _g = serial();
    let closed_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let site = Site::start(|path| match path {
        "/204" => Reply::status(204),
        _ => Reply::html("<title>ok</title><body>fine</body>"),
    });
    let rig = Rig::new();
    // (1) the order is the log's: for each of five documents the response has a lower sequence number than its own frameNavigated
    for n in 0..5 {
        let from = rig.browser.cursor();
        let url = site.url(&format!("/page{n}"));
        rig.browser.call(Some(rig.s()), "Page.navigate", iris_cdp::codec::dict(vec![("url", Value::Str(url.clone()))]), within(10)).expect("raw navigate");
        let navigated = rig
            .browser
            .wait_for(from, within(10), "frameNavigated", |e| e.event().is_some_and(|ev| ev.method == "Page.frameNavigated" && ev.params.get("frame").and_then(|f| f.get("url")).and_then(Value::as_str) == Some(&url)))
            .expect("the commit event");
        let log = rig.browser.read_since(from);
        let response = log.entries.iter().find(|e| matches!(e.entry, Entry::Response { ok: true, .. })).expect("the answer is in the log");
        assert!(response.seq < navigated.seq, "document {n}: the answer ({}) came before its frameNavigated ({})", response.seq, navigated.seq);
    }
    // (2) a healthy navigation is a document, whatever was seen at the moment of the answer
    let ok = rig.browser.navigate(&rig.page, &site.url("/fine"), within(10)).expect("a healthy page");
    assert!(ok.loader_id.is_some() && ok.error_text.is_none());
    // a refused connection sets an errorText and COMMITS chrome-error://chromewebdata/: a document the arms judge, not "no document"
    let refused = rig.browser.navigate(&rig.page, &format!("http://127.0.0.1:{closed_port}/"), within(10)).expect("an error document is a document");
    assert!(refused.error_text.is_some(), "{refused:?}");
    // a 204 stops with no commit: that, and only that, is final
    let none = rig.browser.navigate(&rig.page, &site.url("/204"), within(10)).expect_err("a 204 commits nothing");
    assert!(matches!(&none, CdpError::NoDocument { kind: "stopped", .. }), "{none}");
}

/// Every event the frozen Python reads that this build has a type for decodes from the real browser's own messages: the generated
/// types fit the pinned build, not only the JSON they were generated from.
#[test]
fn the_generated_event_types_decode_what_the_real_browser_sends() {
    let _g = serial();
    let site = Site::start(|_| Reply::html("<title>t</title><script>console.log('hi');setTimeout(()=>{throw new Error('boom')},5)</script><body>x</body>"));
    let rig = Rig::new();
    let from = rig.browser.cursor();
    rig.go(&site.url("/"));
    std::thread::sleep(Duration::from_millis(300));
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    for e in rig.browser.read_since(from).entries {
        let Some(ev) = e.event() else { continue };
        if let Some(decoded) = generated::decode_event(&ev.method, &ev.params) {
            decoded.unwrap_or_else(|err| panic!("{} did not decode: {err}\n{:?}", ev.method, ev.params));
            *seen.entry(ev.method.clone()).or_default() += 1;
        }
    }
    for must in ["Page.frameNavigated", "Page.frameStartedNavigating", "Page.frameStoppedLoading", "Runtime.executionContextCreated", "Runtime.consoleAPICalled", "Runtime.exceptionThrown"] {
        assert!(seen.contains_key(must), "no {must} was decoded: {seen:?}");
    }
    // and typed commands round-trip on real answers
    let version = rig.browser.command(None, &generated::browser::GetVersion {}, within(5)).unwrap();
    assert!(version.product.starts_with("Chrome") || version.product.contains("Chrome"), "{}", version.product);
    let tree = rig.browser.command(Some(rig.s()), &page::GetFrameTree {}, within(5)).unwrap();
    assert!(tree.frame_tree.frame.url.starts_with("http://127.0.0.1"));
}

/// A reply the reader cannot parse is still the reply to ONE call: a DOM nested past the JSON reader's depth limit (128) fails that
/// call AT ONCE as `Unreadable`, counted as malformed, and the connection goes on. Without it the caller would wait out its whole
/// deadline for an answer that arrived in the first millisecond.
#[test]
fn a_reply_nested_past_the_readers_limit_fails_its_call_at_once_and_the_connection_goes_on() {
    let _g = serial();
    let deep = format!("<body>{}x{}</body>", "<div>".repeat(70), "</div>".repeat(70));
    let site = Site::start(move |_| Reply::html(&deep));
    let rig = Rig::new();
    rig.go(&site.url("/"));
    let started = Instant::now();
    let err = rig.browser.call(Some(rig.s()), "DOM.getDocument", iris_cdp::codec::dict(vec![("depth", Value::Int(-1))]), within(20)).expect_err("too deep to read");
    assert_eq!(err.kind(), "cdp-unreadable", "{err}");
    assert!(started.elapsed() < Duration::from_secs(3), "not the 20 s deadline: {:?}", started.elapsed());
    assert_eq!(rig.browser.malformed(), 1);
    let _ = rig.browser.call(Some(rig.s()), "DOM.disable", iris_cdp::codec::dict(vec![]), within(5));
    assert!(rig.browser.command(Some(rig.s()), &page::GetFrameTree {}, within(5)).is_ok(), "the connection is fine");
}

/// P8-48c stage 3: `begin_navigation_with` hands the COMMIT to a callback as it arrives (D-14's leaf read inside `learn`'s film), does not wait for the document to complete, and leaves its
/// reply where `navigation_outcome` reads it, so the same answers `begin_navigation` gives are given after it: a page commits (no outcome), a download is a download.
#[test]
fn begin_navigation_with_shows_the_commit_does_not_wait_for_the_load_and_leaves_the_reply_for_the_outcome() {
    let _g = serial();
    let site = Site::start(|path| match path {
        "/slow.png" => Reply::png().delayed(Duration::from_millis(1500)),
        "/doc.pdf" => Reply { status: 200, content_type: "application/pdf", body: b"%PDF-1.4\n%%EOF\n".to_vec(), delay: Duration::ZERO, hang: false },
        _ => Reply::html("<title>pending</title><body><img src=\"/slow.png\"></body>"),
    });
    let rig = Rig::new();
    // a page: the callback runs at the commit, well inside the 1.5 s the page's image takes, and the tab is not complete yet
    let started = Instant::now();
    let mut seen = None;
    rig.browser
        .begin_navigation_with(&rig.page, &site.url("/"), within(10), &mut |nav| {
            seen = Some(nav.clone());
            Ok(())
        })
        .expect("a page commits");
    assert!(started.elapsed() < Duration::from_millis(1200), "the wait is for the commit and not for the document: {:?}", started.elapsed());
    let nav = seen.expect("the callback ran");
    assert!(nav.loader_id.is_some() && nav.error_text.is_none(), "{nav:?}");
    assert!(rig.browser.navigation_outcome().is_none(), "a committed document is no outcome: the reply is still there and says so");
    // a PDF is a download and commits no document: the callback sees the reply (an errorText and a loader), and the outcome, read AFTER the callback, is the download the plain send reports
    let mut pdf = None;
    let sent = rig.browser.begin_navigation_with(&rig.page, &site.url("/doc.pdf"), within(10), &mut |nav| {
        pdf = Some(nav.clone());
        Ok(())
    });
    assert!(sent.is_ok(), "the reply to a download is not an error: {sent:?}");
    assert!(pdf.is_some_and(|n| n.error_text.is_some()), "a download's reply carries an errorText");
    let until = Instant::now() + Duration::from_secs(10);
    while rig.browser.navigation_outcome().is_none() {
        assert!(Instant::now() < until, "the download was never reported");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(matches!(rig.browser.navigation_outcome(), Some(CdpError::NoDocument { kind: "download", .. })), "{:?}", rig.browser.navigation_outcome());
    // the callback's own refusal is the call's answer, and a reply that does not come inside the deadline is an error and not a hang
    let refused = rig.browser.begin_navigation_with(&rig.page, &site.url("/"), within(10), &mut |_| Err(CdpError::Refused("no".into())));
    assert!(matches!(refused, Err(CdpError::Refused(ref w)) if w == "no"), "{refused:?}");
    let hung = Site::start(|_| Reply::hang());
    let late = rig.browser.begin_navigation_with(&rig.page, &hung.url("/"), Deadline::after(Duration::from_millis(600)), &mut |_| Ok(()));
    assert!(matches!(late, Err(CdpError::Timeout { .. })), "{late:?}");
}
