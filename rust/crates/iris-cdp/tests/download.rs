//! U1 of the P8-19 review: a navigation Chrome reported as a DOWNLOAD is a named no-document state, whatever the lifecycle does.
//!
//! `Page.navigate` answers `{loaderId, errorText, isDownload: true}` and the lifecycle events that would corroborate it (a stop with no
//! commit) may never come. The decision wait ends after `NAV_DECISION` with the loader undecided, and reading on from there polls
//! `readyState` of the document still standing, which is `complete` about the OLD page: an `Ok` that says nothing about the url asked
//! for. The frozen Python (`iris/browser.py` `_navigate`) says `NoDocument("download")` there, because Chrome SAID it is a download and
//! a commit cannot contradict that. A real Chrome decides a download in a few milliseconds, so the silence is made deterministically
//! by a STAND-IN child that plays the browser's side of the pipe: it answers the first call (id 1, the `Page.navigate`) and sends no
//! event at all.

use std::path::Path;
use std::time::{Duration, Instant};

use iris_cdp::{Browser, CdpError, Deadline, DialogPolicy, Page};

fn navigate_with_silent_lifecycle(navigate_reply: &str, within: Duration) -> (Result<iris_cdp::Navigated, CdpError>, Duration) {
    let script = format!("printf '%s\\0' '{navigate_reply}' >&4; exec sleep 30");
    let b = Browser::open_pipe(Path::new("/bin/sh"), vec!["-c".into(), script], DialogPolicy::Dismiss, true).expect("spawn the stand-in");
    let page = Page { session: "S".into(), target_id: "T".into() };
    let started = Instant::now();
    let got = b.navigate(&page, "http://example.invalid/file.bin", Deadline::after(within));
    (got, started.elapsed())
}

#[test]
fn u1_a_reported_download_with_a_silent_lifecycle_is_a_named_download_not_the_old_page() {
    let (got, took) = navigate_with_silent_lifecycle(r#"{"id":1,"result":{"frameId":"F","loaderId":"L","errorText":"net::ERR_ABORTED","isDownload":true}}"#, Duration::from_secs(8));
    let err = got.expect_err("a download commits no document");
    assert!(matches!(&err, CdpError::NoDocument { kind: "download", .. }), "{err}");
    assert_eq!(err.kind(), "cdp-no-document");
    assert!(took >= Duration::from_millis(1900), "it waited the decision window for the lifecycle first: {took:?}");
    assert!(took < Duration::from_secs(4), "and then said so, instead of polling the old document until the deadline: {took:?}");
}

/// The control: the same silence WITHOUT Chrome saying download is not turned into a download (nothing is invented). It reads on, and
/// with no world to ask it is a named non-pass, never an `Ok`. Since P8-27 the first thing it asks is the top frame (`Page.getFrameTree`, as the
/// frozen Python's `_top_frame_id` does), and a browser that never answers THAT is a `Timeout` in the Python's own words (and a world or a probe
/// the page never answers is a `Timeout` too: `NotReady` is only a document that has answered something other than `complete` until the load ran out).
#[test]
fn u1_the_same_silence_without_is_download_is_not_called_a_download() {
    let (got, _) = navigate_with_silent_lifecycle(r#"{"id":1,"result":{"frameId":"F","loaderId":"L","errorText":"net::ERR_ABORTED"}}"#, Duration::from_millis(3200));
    let err = got.expect_err("nothing answers the world lookup");
    // exactly what the code now answers: the first question after `Page.navigate` is the top frame (the Python's recorded order), and a browser
    // that never answers it is a `Timeout` NAMING that call. Take the `Page.getFrameTree` call out and the world lookup asks
    // `Page.createIsolatedWorld` first, which names another call and fails this
    match &err {
        CdpError::Timeout { what, .. } => assert!(what.starts_with("Page.getFrameTree"), "the silent call must be the frame tree, not {what}"),
        other => panic!("expected the frame tree's Timeout, got {other}"),
    }
}
