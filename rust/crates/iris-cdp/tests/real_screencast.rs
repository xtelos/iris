//! T-06, T-07 and T-08 against the real `chrome-headless-shell` (P8-19). The mutation sweep in the PR shows each one failing when
//! its handling is removed.

mod common;

use std::time::{Duration, Instant};

use common::{serial, within, Reply, Rig, Site};
use iris_cdp::codec::{self, Value};
use iris_cdp::{Capture, CaptureLimits, Deadline, StartOutcome};

const ANIMATED: &str = "<body style=\"margin:0\"><div id=b style=\"width:300px;height:300px\"></div><script>let i=0;(function f(){document.getElementById('b').style.background='hsl('+((i++*7)%360)+',80%,50%)';requestAnimationFrame(f)})()</script></body>";

/// Pin the renderer's main thread with a synchronous JS loop for `ms`. The evaluate itself cannot answer until the loop ends, so the
/// call is abandoned at once (its deadline is short and its late reply is dropped); the burn goes on in the page.
fn pin(rig: &Rig, ms: u64) {
    let expr = format!("(function(){{var t=Date.now();while(Date.now()-t<{ms});}})()");
    let params = codec::dict(vec![("expression", Value::Str(expr))]);
    let err = rig.browser.page_world(Some(rig.s()), "Runtime.evaluate", params, Deadline::after(Duration::from_millis(150))).expect_err("the page is busy");
    assert!(err.is_timeout(), "{err}");
}

/// T-06: `screencastFrameAck` is Chrome's flow control. The reader acks every frame as it arrives, so a film of an animating page
/// keeps coming (an unacked stream is exactly three frames, then silence, with nothing raised anywhere).
#[test]
fn t06_every_frame_is_acked_so_the_stream_keeps_coming() {
    let _g = serial();
    let site = Site::start(|_| Reply::html(ANIMATED));
    let rig = Rig::new();
    rig.go(&site.url("/"));
    let got = rig.browser.capture_frames(rig.s(), Duration::from_millis(1500), "jpeg", 1).expect("capture");
    let Capture::Frames(frames) = got else { panic!("no frames from an animating page: {got:?}") };
    assert!(frames.len() >= 10, "Chrome stops at exactly 3 frames when they are not acked; got {}", frames.len());
    assert!(frames.windows(2).all(|w| w[0].seq < w[1].seq), "frames are in log order");
    assert!(frames.iter().all(|f| !f.data.is_empty()));
    // every frame received was acknowledged (the last ack is on its way when the window ends: wait for the counts to meet)
    let end = Instant::now() + Duration::from_secs(2);
    while rig.browser.frame_counts().0 != rig.browser.frame_counts().1 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    let (received, acked) = rig.browser.frame_counts();
    assert!(received >= 10 && received == acked, "received {received}, acked {acked}");
    // and the acks went out on the wire as Chrome's own frame numbers
    let acks = rig.browser.sent().iter().filter(|m| m.contains("\"Page.screencastFrameAck\"")).count() as u64;
    assert_eq!(acks, acked);
}

/// The scene T-08 uses: the renderer is pinned by a synchronous loop, so `Page.startScreencast` (renderer-bound) cannot answer.
fn pinned_capture(rig: &Rig, site: &Site, wall: Duration) -> (Result<Capture, iris_cdp::CdpError>, Duration) {
    rig.go(&site.url("/"));
    pin(rig, 4000);
    let started = Instant::now();
    let got = rig.browser.capture_frames(rig.s(), wall, "jpeg", 1);
    (got, started.elapsed())
}

/// T-07: zero frames is never stillness. A settled page still sends ONE frame (stride 1), so zero means something else; the same
/// settled page filmed with a stride of 2 or more sends none, with `startScreencast` answering success, which is the shape of the
/// real traps (a stream that never really started, nothing acked). That is `refused:no-frames`, with the start's outcome named
/// and no cause asserted: there is no outcome of a capture that means "the page held still".
#[test]
fn t07_zero_frames_is_no_frames_never_stillness() {
    let _g = serial();
    let site = Site::start(|_| Reply::html("<body style=\"margin:0\"><div style=\"width:300px;height:300px;background:#c33\"></div></body>"));
    let rig = Rig::new();
    rig.go(&site.url("/"));
    // the control: a settled page sends its one frame, so one frame is "frames"
    let settled = rig.browser.capture_frames(rig.s(), Duration::from_millis(700), "jpeg", 1).expect("capture");
    assert_eq!(settled.state(), "frames", "a settled page still sends one frame: {settled:?}");
    // zero frames from the same settled page, the stream started and answered: NOT "still"
    let capture = rig.browser.capture_frames(rig.s(), Duration::from_millis(700), "jpeg", 1000).expect("zero frames is not an error of the pipe");
    assert_eq!(capture.state(), "refused:no-frames", "{capture:?}");
    let Capture::NoFrames(none) = capture else { unreachable!() };
    assert_eq!(none.start, StartOutcome::Answered, "the start was answered: this is not a timeout, and the reason asserts no cause");
}

/// T-08: the wall-clock bound covers the CALL, not only the loop. `Page.startScreencast` was measured at 8 s against a pinned page,
/// so a capture asked for 0.8 s returns in about 0.8 s: the start takes what is left of the budget.
#[test]
fn t08_the_wall_clock_bound_covers_the_start_call() {
    let _g = serial();
    let site = Site::start(|_| Reply::html(ANIMATED));
    let rig = Rig::new();
    let wall = Duration::from_millis(800);
    let (_, took) = pinned_capture(&rig, &site, wall);
    assert!(took >= wall - Duration::from_millis(50), "the window was honoured: {took:?}");
    assert!(took < wall + Duration::from_millis(700), "the burn lasts 4 s; a bound that covered only the loop would return after it: {took:?}");
    // and the stop was sent although the start never answered: a call that timed out may still have been processed
    assert!(rig.browser.sent().iter().any(|m| m.contains("\"Page.stopScreencast\"")), "the teardown is sent whenever the start was sent");
    let _ = within(1);
}

/// F1 of the P8-19 review. A capture never returns a set of frames with a gap and calls it complete. An animating page that also
/// logs 400 console messages every 20 ms pushes tens of thousands of events through the ordered log, whose bound evicts the OLDEST:
/// a capture that read its frames back out of the log got the newest 11 of 179 (and "50 received, 32 returned" on a quiet 10 s PNG
/// capture). The frames of a capture live in the capture's own buffer, so every one is kept. Chrome's frame `sessionId` cannot show a
/// hole: it is the ack handle, the same for every frame of one stream and different per stream (1, 3, 5, 7 across successive captures,
/// measured by review in P8-19's round 2), so the proof is the two checks below.
#[test]
fn f1_a_console_flood_cannot_evict_the_frames_of_a_capture() {
    let _g = serial();
    let page = format!("{ANIMATED}<script>setInterval(function(){{for(var i=0;i<400;i++)console.log('flood '+i)}},20)</script>");
    let site = Site::start(move |_| Reply::html(&page));
    let rig = Rig::new();
    rig.go(&site.url("/"));
    let started = Instant::now();
    let got = rig.browser.capture_frames(rig.s(), Duration::from_millis(3000), "jpeg", 1).expect("capture");
    assert!(rig.browser.log_dropped() > 1000, "the flood really did overflow the ordered log ({} evicted): this test would pass for the wrong reason otherwise", rig.browser.log_dropped());
    let Capture::Frames(frames) = got else { panic!("a flood must keep every frame or say it lost some, never a partial set as complete: {got:?}") };
    assert!(frames.len() >= 20, "{}", frames.len());
    // (Chrome's frame `sessionId` is the ack handle, one value for the whole stream, so it cannot show a hole.) Two things can: the film
    // STARTS at the start of the window (the oldest frames are the ones an evicting log loses), and it holds every frame the reader
    // received, with only the few still in flight when the stop was sent left over.
    assert!(frames[0].at.duration_since(started) < Duration::from_millis(600), "the first frame kept is the first frame of the window: {:?} in", frames[0].at.duration_since(started));
    std::thread::sleep(Duration::from_millis(400));
    let (received, _) = rig.browser.frame_counts();
    assert!(received >= frames.len() as u64 && received - (frames.len() as u64) <= 6, "the reader received {received} frames and the capture returned {}", frames.len());
    assert!(frames.windows(2).all(|w| w[0].seq < w[1].seq), "in log order");
}

/// F1: when the capture's own cap is hit, the answer is the NAMED state with the count, never `Frames` (and, when nothing at all fit,
/// never `NoFrames`: frames arrived).
#[test]
fn f1_frames_past_the_captures_own_cap_are_a_named_loss_with_the_count() {
    let _g = serial();
    let site = Site::start(|_| Reply::html(ANIMATED));
    let rig = Rig::new();
    rig.go(&site.url("/"));
    let capped = rig.browser.capture_frames_with(rig.s(), Duration::from_millis(1200), "jpeg", 1, CaptureLimits { max_frames: 5, max_bytes: usize::MAX }).expect("capture");
    assert_eq!(capped.state(), "refused:frames-lost", "{capped:?}");
    let Capture::Lost(lost) = capped else { unreachable!() };
    assert_eq!(lost.kept, 5);
    assert!(lost.lost >= 1 && lost.received == lost.kept + lost.lost, "{lost:?}");
    // a byte cap too small for even one frame: frames ARRIVED, so this is a loss and not "no frames"
    let none_fit = rig.browser.capture_frames_with(rig.s(), Duration::from_millis(800), "jpeg", 1, CaptureLimits { max_frames: 100, max_bytes: 1 }).expect("capture");
    let Capture::Lost(l) = none_fit else { panic!("{none_fit:?}") };
    assert_eq!(l.kept, 0);
    assert!(l.lost >= 1);
    // the browser is not left holding a capture: the next one runs, and it is complete
    let again = rig.browser.capture_frames(rig.s(), Duration::from_millis(800), "jpeg", 1).expect("capture");
    assert_eq!(again.state(), "frames", "{again:?}");
}

/// U2, review's recipe on the REAL browser: pin the renderer, a short stride-1 capture (its start times out), then at once a stride-1000
/// capture of a static page must be `NoFrames`. It passes on this build with and without the fence, because here the renderer runs the
/// first stream's start and stop back to back and no stale frame ever escapes (`unowned` stays 0): the hazard is real in the protocol
/// (replies and frames cross), not reachable on demand on this binary. The deterministic proof is `tests/capture_ownership.rs`, where a
/// stand-in browser makes the stale frame arrive; this test pins the recipe and that the fence costs a capture none of its own frames.
#[test]
fn u2_the_recipe_stride_one_then_stride_a_thousand_after_a_pin_is_no_frames_and_the_fence_costs_no_own_frame() {
    let _g = serial();
    let site = Site::start(|_| Reply::html("<body style=\"margin:0\"><div style=\"width:300px;height:300px;background:#36c\"></div></body>"));
    let rig = Rig::new();
    rig.go(&site.url("/"));
    pin(&rig, 1500);
    let _first = rig.browser.capture_frames(rig.s(), Duration::from_millis(300), "jpeg", 1).expect("capture 1");
    let second = rig.browser.capture_frames(rig.s(), Duration::from_millis(3000), "jpeg", 1000).expect("capture 2");
    assert!(matches!(&second, Capture::NoFrames(_)), "capture 2's own stream (stride 1000, static page) sends nothing: {second:?}");
    // the fence does not cost a capture its own frames: right after, a stride-1 capture of the same settled page is complete
    let third = rig.browser.capture_frames(rig.s(), Duration::from_millis(800), "jpeg", 1).expect("capture 3");
    assert_eq!(third.state(), "frames", "{third:?}");
}
