//! T-16 against the real `chrome-headless-shell` (P8-19): one `DOM.getDocument` turns the DOM agent on for good and floods the event
//! buffer with mutation events, so the DOM agent is switched off after use.

mod common;

use std::time::Duration;

use common::{serial, within, Reply, Rig, Site};
use iris_cdp::codec;
use iris_cdp::generated::dom;

const MUTATING: &str = "<body><script>setInterval(function(){document.body.appendChild(document.createElement('i'))},5)</script></body>";

fn dom_events(rig: &Rig, from: iris_cdp::Cursor) -> usize {
    rig.browser.read_since(from).entries.iter().filter(|e| e.event().is_some_and(|ev| ev.method.starts_with("DOM."))).count()
}

/// T-16: `dom_document` reads the document and then switches the DOM agent off, so a page that mutates every few milliseconds sends no
/// `DOM.*` event afterwards and the ordered log drops nothing. The CONTROL: the same read through the raw door, with no disable,
/// floods the log (so this test can see the flood it claims is absent).
#[test]
fn t16_one_dom_get_document_does_not_leave_the_agent_flooding_the_event_log() {
    let _g = serial();
    let site = Site::start(|_| Reply::html(MUTATING));
    let rig = Rig::new();
    rig.go(&site.url("/"));
    // the control: raw getDocument, agent left on
    rig.browser.call(Some(rig.s()), "DOM.getDocument", codec::dict(vec![("depth", iris_cdp::Value::Int(-1))]), within(10)).expect("raw getDocument");
    let from = rig.browser.cursor();
    std::thread::sleep(Duration::from_millis(600));
    let flood = dom_events(&rig, from);
    assert!(flood > 20, "the control saw only {flood} DOM events: this test could not tell a flood from silence");
    rig.browser.call(Some(rig.s()), "DOM.disable", codec::dict(vec![]), within(5)).expect("clean up the control");
    // the shipped path
    let got = rig.browser.dom_document(rig.s(), -1, within(10)).expect("dom_document");
    assert!(got.root.node_id > 0);
    let from = rig.browser.cursor();
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(dom_events(&rig, from), 0, "no DOM.* event after a discovery");
    assert_eq!(rig.browser.log_dropped(), 0, "and the log dropped nothing");
}

/// The disable is sent on EVERY path: a getDocument that fails still switches the agent off, and the failure is what is reported.
#[test]
fn t16_the_agent_is_switched_off_when_the_document_call_fails_too() {
    let _g = serial();
    let rig = Rig::new();
    rig.go("about:blank");
    let from = rig.browser.sent().len();
    let err = rig.browser.dom_document("no-such-session", 1, within(5)).expect_err("a session that does not exist");
    assert_eq!(err.kind(), "cdp-remote-error", "the getDocument's own failure is the one reported: {err}");
    let sent = rig.browser.sent().split_off(from);
    let (get, off) = (sent.iter().position(|m| m.contains("\"DOM.getDocument\"")), sent.iter().position(|m| m.contains("\"DOM.disable\"")));
    assert!(get.is_some() && off > get, "DOM.disable follows a failed DOM.getDocument: {sent:?}");
    let _ = dom::Disable {};
}
