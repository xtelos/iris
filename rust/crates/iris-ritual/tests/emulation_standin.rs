//! P8-33, the C-10 viewport take-back, on a STAND-IN browser (`/bin/bash` playing Chrome's side of the pipe).
//!
//! Chrome sometimes delivers the `Page.javascriptDialogOpening` a page raised on its resize BEFORE the reply to the `Emulation.setDeviceMetricsOverride` that
//! resized it. The override has landed, the call fails with the dialog, and a record kept only after an acknowledged send would leave the page at the override with
//! nothing to clear it: a later plain `snap` said `snapped` for a 390 picture and a baseline stamped it `1280 launch`. A real Chrome picks the order itself, so this
//! holds it on demand: the stand-in raises a `confirm` (which a session HOLDS), waits, and only then answers the override.
//!
//! What the test reads, in the words of the SESSION-MAP's owed line: `applied: false`, `will_retry: true`, the override's size still on the browser (the page IS at it),
//! the clear sent BEFORE the next step (after the dialog is answered) and a plain size at the session's own afterwards. The Rust-side seam
//! (`IRIS_CONFORMANCE_HOLD_VIEWPORT_REPLY`, `iris_ritual::seam::hold_viewport_reply`) is the same order forced on a REAL Chrome, which P8-40's
//! `st-mcp-seam-viewport-reply-trails-the-dialog-it-raised` replays; it is exercised here against the same stand-in (`--features conformance-seam`).

use std::path::Path;
use std::time::{Duration, Instant};

use iris_cdp::{Browser, Deadline, DialogPolicy, Page};
use iris_ritual::emulation::{self, Asked};
use iris_verdict::Value;

/// A browser that answers every command with `{}`, and answers the 390 override the way the defect orders it: the dialog first, the reply 0.4 s later.
const SCRIPT: &str = r#"
while IFS= read -r -d '' msg <&3; do
  id=$(printf '%s' "$msg" | sed -E 's/.*"id":([0-9]+).*/\1/')
  method=$(printf '%s' "$msg" | sed -E 's/.*"method":"([^"]+)".*/\1/')
  case "$method" in
    Emulation.setDeviceMetricsOverride)
      case "$msg" in *'"width":390'*)
        printf '{"method":"Page.javascriptDialogOpening","params":{"url":"http://x/","message":"resize","type":"confirm","hasBrowserHandler":false},"sessionId":"S1"}\0' >&4
        sleep 0.4 ;;
      esac
      printf '{"id":%s,"result":{}}\0' "$id" >&4 ;;
    Page.handleJavaScriptDialog)
      printf '{"id":%s,"result":{}}\0' "$id" >&4
      printf '{"method":"Page.javascriptDialogClosed","params":{"result":true,"userInput":""},"sessionId":"S1"}\0' >&4 ;;
    *) printf '{"id":%s,"result":{}}\0' "$id" >&4 ;;
  esac
done
"#;

fn session() -> (Browser, Page) {
    let b = Browser::open_pipe(Path::new("/bin/bash"), vec!["-c".into(), SCRIPT.into()], DialogPolicy::Hold, true).expect("spawn the stand-in");
    {
        let mut st = b.emulated();
        st.window = Some((1280, 800));
        st.dpr = Some(1.0);
    }
    (b, Page { session: "S1".to_string(), target_id: "T1".to_string() })
}

fn ask(width: &str) -> emulation::ViewportAsk {
    let n = |t: &str| Asked::Number(Value::int_from_decimal(t).expect("an int"));
    emulation::check_viewport(Some(&n(width)), None, None, None).expect("a valid ask")
}

fn sent_methods(b: &Browser) -> Vec<String> {
    b.sent()
        .iter()
        .filter_map(|m| {
            let at = m.find("\"method\":\"")? + 10;
            Some(m[at..].split('"').next()?.to_string())
        })
        .collect()
}

fn wait_for_no_dialog(b: &Browser) {
    let end = Instant::now() + Duration::from_secs(5);
    while b.pending_dialog().is_some() {
        assert!(Instant::now() < end, "the dialog was never closed");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn run_the_scenario() {
    let (b, page) = session();
    let ((), rec) = emulation::viewport_override(&b, &page, &ask("390"), Some(3.0), Some(0.0), |vp| {
        let vp = vp.expect("a viewport was asked");
        // the override landed and its send raised: nothing here is a picture
        assert!(!vp.applied, "the send did not come back acknowledged");
        assert!(vp.error.as_deref().is_some_and(|e| e.contains("a dialog is open")), "{:?}", vp.error);
        assert_ne!(vp.read_back, Some(true), "never read back, so never photographed");
    });
    let rec = rec.expect("the record comes back");
    // THE SIZE IT CAME FROM WAS KEPT BEFORE THE SEND: this is what marks the record stale instead of leaving the override with nothing to clear it
    assert!(rec.hold.is_some() && rec.sent);
    let block = rec.to_value();
    assert_eq!(block.get("applied"), Some(&Value::Bool(false)), "{block:?}");
    assert_eq!(block.get("will_retry"), Some(&Value::Bool(true)), "{block:?}");
    assert_eq!(block.get("restored"), Some(&Value::Bool(false)));
    // as the Python's `_restore_clause`: an override that was never acknowledged (`applied: false`) has no clause, its stale record is what the next call acts on
    assert_eq!(emulation::restore_clause(&rec), "");
    // the page IS at 390 until the clear: the browser's own fields say so, and a stale record is held for the retry
    {
        let st = b.emulated();
        assert_eq!(st.window, Some((390, 800)), "the page is at the override, and the browser says so");
        assert!(st.viewport_stale.is_some() && st.viewport_live.is_none(), "stale, not live");
        let hold = st.viewport_stale.as_ref().unwrap();
        assert_eq!((hold.prior_window, hold.prior_dpr), ((1280, 800), 1.0), "the size the session came from");
    }
    // a second call while the dialog stands is held: the clear would only block
    assert!(emulation::settle_viewport(&b, &page).is_none(), "nothing is sent while a dialog stands");
    // and a NEW override is refused on top of the stale one, with no command
    let sent_before = sent_methods(&b).len();
    let second = emulation::apply_viewport(&b, &page, &ask("500"), Some(1.0)).expect("a record");
    assert!(!second.applied && second.error.as_deref().is_some_and(|e| e.contains("an earlier viewport override could not be cleared yet")), "{:?}", second.error);
    assert_eq!(sent_methods(&b).len(), sent_before, "refused without a command");
    // THE NEXT STEP ANSWERS THE DIALOG, and the clear goes out BEFORE it runs
    b.answer_dialog(true, Deadline::after(Duration::from_secs(3))).expect("answer the held dialog");
    wait_for_no_dialog(&b);
    let cleared = emulation::settle_viewport(&b, &page).expect("the retry runs once nothing blocks the browser");
    assert!(cleared.restore_error.is_none(), "{:?}", cleared.restore_error);
    {
        let st = b.emulated();
        assert!(st.viewport_stale.is_none(), "the stale record is gone");
        assert_eq!((st.window, st.dpr), (Some((1280, 800)), Some(1.0)), "a plain snap now is at the session's own size");
    }
    assert_eq!(emulation::css_size(&b, &page), Some((1280.0, 800.0)), "the picture a plain snap takes is 1280 x 800 CSS pixels");
    let methods = sent_methods(&b);
    let override_at = methods.iter().position(|m| m == "Emulation.setDeviceMetricsOverride").expect("the override was sent once");
    let answer_at = methods.iter().position(|m| m == "Page.handleJavaScriptDialog").expect("the dialog was answered");
    let clear_at = methods.iter().position(|m| m == "Emulation.clearDeviceMetricsOverride").expect("the clear was sent");
    assert!(override_at < answer_at && answer_at < clear_at, "override, then the answer, then the clear: {methods:?}");
    assert_eq!(methods.iter().filter(|m| *m == "Emulation.setDeviceMetricsOverride").count(), 1, "one override, never a second on top: {methods:?}");
}

#[test]
fn an_override_whose_reply_trails_the_dialog_it_raised_is_a_stale_record_that_the_next_call_clears() {
    run_the_scenario();
}

#[cfg(feature = "conformance-seam")]
#[test]
fn the_rust_side_seam_holds_one_reply_behind_the_dialog_it_raised_the_way_the_mcp_case_will() {
    // the seam names the width: a conformance build forces the order a real Chrome picks only sometimes. A stand-in that answers at once shows it is the SEAM
    // that holds the reply (the override is written, its reply is not waited for, and the dialog the page raises is what the call reads)
    // SAFETY: this binary's tests run one at a time on this variable, and nothing else reads the environment here
    unsafe { std::env::set_var("IRIS_CONFORMANCE_HOLD_VIEWPORT_REPLY", "390") };
    assert!(iris_ritual::seam::hold_viewport_reply(390) && !iris_ritual::seam::hold_viewport_reply(500));
    run_the_scenario();
    unsafe { std::env::remove_var("IRIS_CONFORMANCE_HOLD_VIEWPORT_REPLY") };
}
