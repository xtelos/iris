//! U2 of the P8-19 review: a capture counts only the frames of its OWN stream, proven deterministically.
//!
//! The first capture's `startScreencast` (id 1) times out and its `stopScreencast` (id 2) is queued behind it, as against a pinned
//! renderer. The second capture opens its window and its own start is id 3. A STAND-IN child plays Chrome's side of the pipe on a
//! fixed clock: at 0.8 s it sends the FIRST stream's frame, then the replies to ids 1 and 2 (Chrome answers in the order it ran
//! commands), and at 1.2 s the reply to the second capture's start. The frame before that last reply is the stale stream's, and it
//! sits inside the second capture's window: without the fence it is returned as that capture's `Frames`.

use std::path::Path;
use std::time::Duration;

use iris_cdp::{Browser, Capture, DialogPolicy, StartOutcome};

const FRAME: &str = r#"{"method":"Page.screencastFrame","sessionId":"S","params":{"data":"AAAA","sessionId":1,"metadata":{}}}"#;

fn two_captures(after_own_reply: &str) -> (Capture, Capture) {
    let script = format!(
        "sleep 0.8; printf '%s\\0' '{FRAME}' '{{\"id\":1,\"result\":{{}}}}' '{{\"id\":2,\"result\":{{}}}}' >&4; sleep 0.4; printf '%s\\0' '{{\"id\":3,\"result\":{{}}}}' >&4; {after_own_reply} exec sleep 30"
    );
    let b = Browser::open_pipe(Path::new("/bin/sh"), vec!["-c".into(), script], DialogPolicy::Dismiss, true).expect("spawn the stand-in");
    let first = b.capture_frames("S", Duration::from_millis(300), "jpeg", 1).expect("capture 1");
    let second = b.capture_frames("S", Duration::from_millis(2300), "jpeg", 1000).expect("capture 2");
    (first, second)
}

#[test]
fn u2_a_frame_of_an_earlier_stream_before_this_captures_own_start_reply_is_not_this_captures() {
    let (first, second) = two_captures("");
    assert!(matches!(&first, Capture::NoFrames(n) if n.start == StartOutcome::TimedOut), "capture 1's start was never answered in its window: {first:?}");
    let Capture::NoFrames(none) = &second else { panic!("the second capture's own stream never delivered a frame: {second:?}") };
    assert_eq!(none.start, StartOutcome::Answered);
    assert_eq!(none.unowned, 1, "the stale frame was seen inside the window, counted, and not kept");
}

/// The fence is the reply, not a blanket refusal: a frame that arrives AFTER the second capture's own start reply is its own and is
/// kept, and the stale one before it still is not.
#[test]
fn u2_a_frame_after_this_captures_own_start_reply_is_kept_and_the_stale_one_is_not() {
    let (_, second) = two_captures(&format!("sleep 0.2; printf '%s\\0' '{FRAME}' >&4;"));
    let Capture::Frames(frames) = &second else { panic!("{second:?}") };
    assert_eq!(frames.len(), 1, "only the frame after the reply: {frames:?}");
}

/// No earlier stream is outstanding (no unanswered stop), so a frame that beats the reply to the capture's own start is its own: the
/// fence never costs a first capture the frame that arrives before its start's reply.
#[test]
fn u2_a_frame_that_beats_the_first_captures_own_start_reply_is_kept_when_no_earlier_stream_exists() {
    let script = format!("sleep 0.3; printf '%s\\0' '{FRAME}' '{{\"id\":1,\"result\":{{}}}}' >&4; exec sleep 30");
    let b = Browser::open_pipe(Path::new("/bin/sh"), vec!["-c".into(), script], DialogPolicy::Dismiss, true).expect("spawn the stand-in");
    let got = b.capture_frames("S", Duration::from_millis(1000), "jpeg", 1).expect("capture");
    assert_eq!(got.state(), "frames", "{got:?}");
}
