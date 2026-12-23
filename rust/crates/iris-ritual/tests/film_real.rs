//! P8-31, against the real browser: the screencast film, `--recurrence` and the contact sheet. SPEC requirements T-06 to T-08 (every frame acked, zero
//! frames never stillness, the wall-clock bound covers the calls) at the level the shoot reads them, the Python's own word for a capture that kept some
//! frames and lost others (the mapping of P8-19's `Capture::Lost`, SPEC C-35), the INTENDED DIFFERENCE (no frame is left in the shared event buffer) and
//! invariant I-8 (a film is taken after the verdict and cannot move it).
//!
//! The mutation sweep of the row runs each one with its handling removed in a `bin/sweep-copy` copy and quotes the failure.
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::time::{Duration, Instant};

use common::*;
use iris_cdp::codec::{self, Value as CdpValue};
use iris_cdp::{Browser, Deadline, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_ritual::motion::{self, Ask};
use iris_ritual::oneshot::{Hooks, Judge, Outcome};
use iris_ritual::{filmstrip, recurrence};
use iris_verdict::Value;

const ANIMATED: &str = "<body style=\"margin:0\"><div id=b style=\"width:300px;height:300px\"></div><script>let i=0;(function f(){document.getElementById('b').style.background='hsl('+((i++*7)%360)+',80%,50%)';requestAnimationFrame(f)})()</script></body>";
const STILL: &str = "<body style=\"margin:0\"><div style=\"width:300px;height:300px;background:#c33\"></div></body>";
/// A page that flips one block between two colours every 120 ms: a period, the thing a spinner is, which the settle watch does not see as change.
const FLIPPING: &str = "<body style=\"margin:0\"><div id=b style=\"width:300px;height:300px;background:#c33\"></div><script>let on=false;setInterval(()=>{on=!on;document.getElementById('b').style.background=on?'#33c':'#c33'},120)</script></body>";
/// A page that progresses and never returns to a picture it showed: a bar that only ever grows.
const GROWING: &str = "<body style=\"margin:0\"><div id=b style=\"height:40px;width:1px;background:#393\"></div><script>let w=1;(function f(){document.getElementById('b').style.width=((w+=1.7)|0)+'px';requestAnimationFrame(f)})()</script></body>";

/// A launched browser with one attached page, and the profile directory it runs in (removed after the browser ends).
struct Rig {
    // declaration order is drop order: the browser ends before its profile directory is removed
    browser: Browser,
    page: Page,
    _profile: ProfileDir,
}

impl Rig {
    fn new() -> Rig {
        let profile = ProfileDir::create(&std::env::temp_dir()).expect("profile dir");
        let mut opts = LaunchOptions::new(chrome(), profile.path());
        opts.trace_sent = true;
        let browser = Browser::launch(&opts).unwrap_or_else(|e| panic!("launch: {e}"));
        let page = browser.attach_page(Deadline::after(Duration::from_secs(15))).unwrap_or_else(|e| panic!("attach: {e}"));
        Rig { browser, page, _profile: profile }
    }

    fn go(&self, url: &str) {
        self.browser.navigate(&self.page, url, Deadline::after(Duration::from_secs(20))).unwrap_or_else(|e| panic!("navigate {url}: {e}"));
    }

    /// Pin the renderer's main thread with a synchronous JS loop for `ms`: the evaluate cannot answer until the loop ends, so the call is abandoned at once
    /// (its deadline is short and its late reply is dropped) and the burn goes on in the page.
    fn pin(&self, ms: u64) {
        let expr = format!("(function(){{var t=Date.now();while(Date.now()-t<{ms});}})()");
        let params = codec::dict(vec![("expression", CdpValue::Str(expr))]);
        let err = self.browser.page_world(Some(&self.page.session), "Runtime.evaluate", params, Deadline::after(Duration::from_millis(150))).expect_err("the page is busy");
        assert!(err.is_timeout(), "{err}");
    }
}

fn str_key<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_else(|| panic!("no string {key} in {v:?}"))
}

fn int_key(v: &Value, key: &str) -> i64 {
    match v.get(key) {
        Some(Value::Int(n)) => *n,
        other => panic!("no int {key}: {other:?}"),
    }
}

/// T-06: `screencastFrameAck` is Chrome's flow control. Every frame is acked as it arrives, so a film of an animating page KEEPS COMING: an unacked stream
/// is exactly three frames and then silence, with nothing raised anywhere, which reads as a page that changed briefly and held still.
#[test]
fn t06_a_film_of_an_animating_page_keeps_coming_because_every_frame_is_acked() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html(ANIMATED));
    let rig = Rig::new();
    rig.go(&site.url("/"));
    let series = motion::capture(&rig.browser, &rig.page, &Ask::new(1.5));
    assert_eq!(series.state, "filmed", "{series:?}");
    assert!(series.frame_count() >= 10, "Chrome stops at exactly 3 frames when they are not acked; got {}", series.frame_count());
    assert!(series.frames.windows(2).all(|w| w[0].t <= w[1].t), "frames are in time order");
    assert!(series.frames.iter().all(|f| !f.data.is_empty() && f.bytes == f.data.len()));
    let end = Instant::now() + Duration::from_secs(2);
    while rig.browser.frame_counts().0 != rig.browser.frame_counts().1 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    let (received, acked) = rig.browser.frame_counts();
    assert!(received >= 10 && received == acked, "received {received}, acked {acked}");
}

/// T-07 and I-15: zero frames is NEVER stillness. A screencast is change-driven and a settled page still sends ONE frame, so zero means pinned, unacked or
/// never started. The stream is started and answered here and chrome is asked for every thousandth frame, so it delivers none: that is
/// `refused:no-frames` after every attempt, and the sweep over it is `unverified:recurrence`, never `progressing` ("looked and found nothing").
#[test]
fn t07_zero_frames_is_refused_no_frames_and_a_sweep_over_it_is_unverified_never_progressing() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html(STILL));
    let rig = Rig::new();
    rig.go(&site.url("/"));
    // the control: a settled page still sends its one frame, so one frame is a film
    let settled = motion::capture(&rig.browser, &rig.page, &Ask::new(0.5));
    assert_eq!((settled.state.as_str(), settled.frame_count()), ("filmed", 1), "a settled page still sends one frame: {settled:?}");
    let began = Instant::now();
    let none = motion::capture(&rig.browser, &rig.page, &Ask { every_nth: 60, ..Ask::new(0.3) });
    assert_eq!(none.state, "refused:no-frames", "{none:?}");
    assert_eq!(none.attempts, 4, "the screencast is restarted three times and each said nothing");
    assert!(none.frames.is_empty() && none.reason.contains("NOT the page holding still"), "{}", none.reason);
    assert!(began.elapsed() < Duration::from_secs(4), "the whole retry allowance is 0.3 s x 4, not more: {:?}", began.elapsed());
    // a sweep over the refusal is blindness
    let swept = recurrence::sweep(&rig.browser, &none, 8, &recurrence::DEFAULT_BASES, 150, 30.0);
    assert_eq!(str_key(&swept, "state"), "unverified:recurrence", "{swept:?}");
    assert!(str_key(&swept, "reason").starts_with("iris could not film this page to look for a period in it"));
    assert_eq!(str_key(&swept, "series_state"), "refused:no-frames");
}

/// T-08: the wall-clock bound covers the CALLS, not only the loop. `Page.startScreencast` is renderer-bound (8.00 s measured against a page pinned by a
/// synchronous loop), so a capture documenting a ceiling returned long after it. The start takes what is LEFT of the hard deadline, and a caller's own clock
/// outranks the retry allowance. The page that does this is a wedged renderer, which is not "filming fine": `unverified:motion`, worded as the PAGE not
/// answering and never as the browser going away.
#[test]
fn t08_the_wall_clock_bound_covers_the_start_call_and_a_pinned_page_is_unverified_motion() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html(ANIMATED));
    let rig = Rig::new();
    rig.go(&site.url("/"));
    rig.pin(8000);
    let began = Instant::now();
    let series = motion::capture(&rig.browser, &rig.page, &Ask { deadline: Some(Instant::now() + Duration::from_millis(800)), ..Ask::new(3.0) });
    let took = began.elapsed();
    assert_eq!(series.state, "unverified:motion", "{series:?}");
    assert!(series.reason.starts_with("the page did not answer in time while filming: CDP timeout after"), "a timeout is the page, not the browser going away: {}", series.reason);
    assert!(took < Duration::from_millis(2000), "the caller's deadline was 0.8 s and the burn lasts 8 s; a bound that covered only the loop would return after it: {took:?}");
    assert!(rig.browser.sent().iter().filter(|m| m.contains("\"Page.stopScreencast\"")).count() >= 1, "the stop is sent whenever the start was sent, answered or not");
}

/// A BROWSER THAT DIES INSIDE THE WINDOW (measured against the frozen Python, P8-31 round 1): `Browser.pump` raises `BrowserError("browser closed the pipe")` on
/// the end of the pipe, the film ends THEN, its frames are discarded, and the answer is `unverified:motion` ("the browser went away while filming"). The first
/// Rust slept out the whole window, kept the frames it had and answered `unverified:filmstrip` ("iris filmed N frames and could not read them") seconds later.
/// The browser killed here is the one THIS test launched (its pid, confirmed by `/proc/<pid>/exe` before the signal).
#[test]
fn a_browser_that_dies_inside_the_film_window_is_unverified_motion_and_the_film_ends_at_once() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html(ANIMATED));
    let rig = Rig::new();
    rig.go(&site.url("/"));
    let pid = rig.browser.pid();
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).expect("the browser this test launched is running");
    assert!(exe.to_string_lossy().contains("chrome-headless-shell"), "the pid is the browser's: {exe:?}");
    // a pidfd of the child this test holds unreaped: the signal goes to THAT process and to nothing that could take its number (the census allows no plain kill here)
    let fd = iris_proc::sys::pidfd_open(pid).expect("a pidfd of the browser this test launched");
    let killer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(700));
        iris_proc::sys::pidfd_send_signal(std::os::fd::AsFd::as_fd(&fd), iris_proc::sys::Sig::Kill, 0)
    });
    let began = Instant::now();
    let series = motion::capture(&rig.browser, &rig.page, &Ask::new(5.0));
    let took = began.elapsed();
    killer.join().expect("the killer thread").expect("the signal reached the browser");
    assert_eq!(series.state, "unverified:motion", "{}: {}", series.state, series.reason);
    assert_eq!(series.reason, "the browser went away while filming: browser closed the pipe");
    assert!(series.frames.is_empty(), "the frames of a film that raised are discarded, as the Python's are: {}", series.frame_count());
    assert!(took < Duration::from_secs(3), "the window is 5 s and the browser died at 0.7 s; a film that sleeps the window out returns after it: {took:?}");
    assert_eq!(series.attempts, 1, "a raised film is never retried");
}

/// SPEC C-35, the mapping of P8-19's `Capture::Lost`: the frozen Python never detects a partial capture, and its words for frames that arrived and did
/// not fit are `dropped_frames` beside `filmed` (some kept) or `refused:budget` (none kept). `refused:frames-lost` is never what a caller of `motion` sees.
#[test]
fn frames_that_arrived_and_did_not_fit_are_the_pythons_dropped_frames_or_refused_budget() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html(ANIMATED));
    let rig = Rig::new();
    rig.go(&site.url("/"));
    let capped = motion::capture(&rig.browser, &rig.page, &Ask { max_frames: 5, ..Ask::new(1.0) });
    assert_eq!(capped.state, "filmed", "{capped:?}");
    assert_eq!(capped.frame_count(), 5);
    assert!(capped.dropped_frames > 0 && capped.dropped_bytes > 0, "the cut is counted, with its bytes, beside `filmed`: {capped:?}");
    // a frame dropped for the caller's budget is still ACKED: were it not, the stream would die on the ones after it (chrome sends exactly 3 unacked) and a one-second
    // film of an animating page would count at most 3 frames in all, never a dozen cut
    assert!(capped.dropped_frames >= 8, "frames past the count kept coming, so they were acked: {capped:?}");
    assert!(!capped.reason.contains("frames-lost") && capped.state != "refused:frames-lost");
    let tiny = motion::capture(&rig.browser, &rig.page, &Ask { byte_budget: 1024, ..Ask::new(0.6) });
    assert_eq!(tiny.state, "refused:budget", "frames arrived and none fit a byte budget of 1024: {tiny:?}");
    assert_eq!(tiny.attempts, 1, "a fact about the caller's number, never retried");
    assert!(tiny.dropped_frames >= 1 && tiny.dropped_bytes > 1024, "{tiny:?}");
    assert!(tiny.reason.contains("iris filmed fine, the budget did not fit"));
}

/// THE INTENDED DIFFERENCE (D-12's precedent, `conformance/ALLOWED-DIFFERENCES.md`): the frozen Python keeps frames out of the shared event buffer only
/// inside its own `pump`, so a frame chrome had already sent is read by the `Page.stopScreencast` that follows and IS buffered (0 on a prompt stop, exactly 3,
/// chrome's unacked window, on a stop sent late). Here no frame is ever buffered, on any path, trailing ones included.
#[test]
fn no_frame_is_left_in_the_shared_event_buffer_when_a_capture_stops() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html(ANIMATED));
    let rig = Rig::new();
    rig.go(&site.url("/"));
    rig.browser.evidence_arm();
    let series = motion::capture(&rig.browser, &rig.page, &Ask::new(0.6));
    assert_eq!(series.state, "filmed", "{series:?}");
    // chrome's last frames can still be on the pipe when the stop is sent: let them arrive
    std::thread::sleep(Duration::from_millis(500));
    let (received, _) = rig.browser.frame_counts();
    assert!(received > 5, "the film had frames to leave behind: {received}");
    let (kept, dropped) = rig.browser.evidence();
    assert_eq!(dropped, 0);
    let frames_buffered = kept.iter().filter(|e| e.method == "Page.screencastFrame").count();
    assert_eq!(frames_buffered, 0, "a screencast frame is never evidence: {} events are buffered, {frames_buffered} of them frames", kept.len());
}

/// The contact sheet: a film of a page that moves is read frame by frame and composed in a scratch target, the sheet is a PNG, a long film is SUBSAMPLED (never
/// truncated: first and last kept), and a settled page is ONE frame whose `changed` is null (nothing to compare it against).
#[test]
fn the_contact_sheet_is_a_png_of_the_whole_film_and_a_settled_page_is_one_frame() {
    let _g = serial();
    let site = Fixture::start(|s, _| Reply::html(if s.path == "/still" { STILL } else { ANIMATED }));
    let rig = Rig::new();
    rig.go(&site.url("/"));
    let moving = filmstrip::record(&rig.browser, &rig.page, 2.0);
    assert_eq!(str_key(&moving.result, "state"), "filmed", "{:?}", moving.result);
    let sheet = moving.sheet.as_deref().expect("a sheet was asked for and composed");
    assert_eq!(&sheet[..8], b"\x89PNG\r\n\x1a\n", "the sheet is a PNG");
    let count = int_key(&moving.result, "frame_count");
    assert!(count > 36, "an animating page gives more frames than a sheet holds: {count}");
    assert_eq!(moving.result.get("subsampled"), Some(&Value::Bool(true)));
    assert_eq!(int_key(&moving.result, "tiled"), 36);
    let Some(Value::List(rows)) = moving.result.get("frames") else { panic!("frames") };
    assert_eq!(rows.len(), 36);
    assert_eq!(rows[0].get("index"), Some(&Value::Int(0)), "the first frame is always on the sheet");
    assert_eq!(rows[35].get("index"), Some(&Value::Int(count - 1)), "and so is the last: subsampled across the whole film, never truncated");
    assert_eq!(rows[0].get("changed"), Some(&Value::Null));
    assert_eq!(rows[1].get("changed_from"), Some(&Value::Int(0)));
    assert!(matches!(rows[1].get("changed"), Some(Value::Float(c)) if *c > 0.0), "a moving page changes between frames: {:?}", rows[1]);
    assert!(str_key(&moving.result, "reason").contains("of ") && str_key(&moving.result, "reason").contains("sampled evenly across the frames iris HELD"));

    rig.go(&site.url("/still"));
    let still = filmstrip::record(&rig.browser, &rig.page, 0.6);
    assert_eq!(str_key(&still.result, "state"), "filmed", "{:?}", still.result);
    assert_eq!(int_key(&still.result, "frame_count"), 1, "a settled page sends one frame");
    let Some(Value::List(rows)) = still.result.get("frames") else { panic!("frames") };
    assert_eq!((rows[0].get("changed"), rows[0].get("changed_from")), (Some(&Value::Null), Some(&Value::Null)));
    assert_eq!(still.result.get("subsampled"), Some(&Value::Bool(false)));
}

/// `--recurrence`: a page that comes back to a picture it showed has not settled, a page that progresses and never returns is `progressing` (the negative
/// control: an animated app must never become permanently unverified), and a page that holds still sends too few frames to look for a period in, which is
/// `unverified:recurrence` and never `progressing`.
#[test]
fn recurrence_finds_a_period_and_never_calls_a_progressing_or_a_still_page_one() {
    let _g = serial();
    let site = Fixture::start(|s, _| Reply::html(match s.path.as_str() { "/flip" => FLIPPING, "/grow" => GROWING, _ => STILL }));
    let rig = Rig::new();
    rig.go(&site.url("/flip"));
    let flipped = recurrence::check(&rig.browser, &rig.page, 3.0, Some(Instant::now() + Duration::from_secs(8)), 30.0);
    assert_eq!(str_key(&flipped, "state"), "recurred", "{flipped:?}");
    assert!(int_key(&flipped, "lag") >= int_key(&flipped, "min_lag"), "a cycle, not a flicker: {flipped:?}");
    assert!(matches!(flipped.get("seconds_apart"), Some(Value::Float(s)) if *s >= recurrence::MIN_CYCLE_SECONDS));

    rig.go(&site.url("/grow"));
    let grown = recurrence::check(&rig.browser, &rig.page, 2.0, Some(Instant::now() + Duration::from_secs(8)), 30.0);
    assert_eq!(str_key(&grown, "state"), "progressing", "a bar that only grows never returns to a frame: {grown:?}");
    assert!(int_key(&grown, "compares") > 0 && int_key(&grown, "frames") >= recurrence::MIN_FRAMES as i64);
    assert!(str_key(&grown, "reason").contains("never that it has finished"));

    rig.go(&site.url("/still"));
    let still = recurrence::check(&rig.browser, &rig.page, 1.0, Some(Instant::now() + Duration::from_secs(8)), 30.0);
    assert_eq!(str_key(&still, "state"), "unverified:recurrence", "one frame is too few to look for a period in: {still:?}");
    assert_eq!(int_key(&still, "frames"), 1);
}

fn shoot(me: &Private, url: &str, tweak: impl FnOnce(&mut iris_ritual::oneshot::Request), hooks: &Hooks<'_>) -> Value {
    let mut req = request(url);
    req.judge = Some(Judge { contrast: false, a11y: false, ledger: me.root.join("graduation.json"), planted: iris_ritual::assets::planted_dir(), root: iris_ritual::assets::root() });
    tweak(&mut req);
    let world = iris_ritual::oneshot::World {
        env: &me.env,
        chrome_override: Some(chrome().into_os_string()),
        platform: iris_state::dirs::Platform::Linux,
        target: iris_browser::pin::Target::current(),
        discovery: iris_browser::discover::Mode::PythonParity,
        scheme_env: None,
    };
    match iris_ritual::oneshot::shoot(&req, &world, hooks) {
        Outcome::Result(v) => v,
        Outcome::Reached(r) => panic!("the page was stopped, not judged: {:?}", r.url),
    }
}

/// I-8, the structural half: the film is taken AFTER the verdict is decided and rides on its own key, so a film cannot feed an arm or perturb one. The same
/// page shot with and without `--film` has the same verdict, arm and reason; the film's sheet leaves by its own door and never rides in the result.
#[test]
fn a_film_is_taken_after_the_verdict_and_cannot_move_it() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html("<!doctype html><meta charset=utf-8><title>p</title><body style=\"margin:0\"><h1>Dashboard</h1><p>Real content that renders every time.</p><div id=b style=\"width:300px;height:300px\"></div><script>let i=0;(function f(){document.getElementById('b').style.background='hsl('+((i++*7)%360)+',80%,50%)';requestAnimationFrame(f)})()</script></body>"));
    let me = Private::new("film-i8");
    let plain = shoot(&me, &site.url("/"), |_| {}, &Hooks::default());
    let sheet: std::cell::RefCell<Option<Vec<u8>>> = std::cell::RefCell::new(None);
    let keep = |b: &[u8]| *sheet.borrow_mut() = Some(b.to_vec());
    let filmed = shoot(&me, &site.url("/"), |r| r.film_seconds = Some(1.0), &Hooks { film: Some(&keep), ..Hooks::default() });
    for key in ["verdict", "arm", "reason", "console_errors", "settled"] {
        assert_eq!(plain.get(key), filmed.get(key), "a film moved `{key}`");
    }
    assert_eq!(plain.get("film"), Some(&Value::Null), "no film asked: nothing was filmed and the key is null");
    assert_eq!(str_key(filmed.get("film").unwrap(), "state"), "filmed", "{filmed:?}");
    let bytes = sheet.borrow().clone().expect("the sheet left by its own door");
    assert_eq!(&bytes[..4], b"\x89PNG");
    assert!(!format!("{filmed:?}").contains("iVBOR"), "no base64 of the sheet rides in the result");
}

/// I-8, the half the first test cannot show: a film cannot RESCUE a verdict either. A page that throws is `fail:console` with or without a film, and the
/// film (which is `filmed` here: the page animates) leaves the verdict, the arm and the reason exactly as they were.
#[test]
fn a_film_cannot_turn_a_failing_page_into_a_pass() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html("<!doctype html><meta charset=utf-8><title>p</title><body style=\"margin:0\"><h1>Dashboard</h1><p>Real content that renders every time.</p><div id=b style=\"width:300px;height:300px\"></div><script>let i=0;(function f(){document.getElementById('b').style.background='hsl('+((i++*7)%360)+',80%,50%)';requestAnimationFrame(f)})();throw new Error('boom')</script></body>"));
    let me = Private::new("film-fails");
    let plain = shoot(&me, &site.url("/"), |_| {}, &Hooks::default());
    assert_eq!(str_key(&plain, "verdict"), "fail:console", "{plain:?}");
    let filmed = shoot(&me, &site.url("/"), |r| r.film_seconds = Some(1.0), &Hooks::default());
    assert_eq!(str_key(filmed.get("film").unwrap(), "state"), "filmed", "the page animates, so it filmed: {filmed:?}");
    for key in ["verdict", "arm", "reason"] {
        assert_eq!(plain.get(key), filmed.get(key), "a film moved `{key}`");
    }
}

/// A film that refused is never composed into a sheet: an empty contact sheet is a picture of a page holding still. The series' own refusal is carried
/// verbatim, no sheet is made, and nothing is read in the scratch target.
#[test]
fn a_film_that_refused_is_never_composed_into_a_sheet() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html(STILL));
    let rig = Rig::new();
    rig.go(&site.url("/"));
    let none = motion::capture(&rig.browser, &rig.page, &Ask { every_nth: 60, ..Ask::new(0.3) });
    assert_eq!(none.state, "refused:no-frames");
    let built = filmstrip::build(&rig.browser, &rig.page, &none, true);
    assert!(built.sheet.is_none(), "no sheet out of nothing");
    assert_eq!(str_key(&built.result, "state"), "refused:no-frames", "{:?}", built.result);
    assert_eq!(str_key(&built.result, "series_state"), "refused:no-frames");
    assert_eq!((built.result.get("frame_count"), built.result.get("path"), built.result.get("tiled")), (Some(&Value::Int(0)), Some(&Value::Null), Some(&Value::Int(0))));
    assert_eq!(built.result.get("frames"), Some(&Value::List(vec![])));
    assert_eq!(built.result.get("attempts"), Some(&Value::Int(4)));
}

/// A page that paints 300 ms after load and then flips one block between two colours every 120 ms, which the settle watch does not see as change (the
/// page of the case `st-cli-shoot-recurrence-finds-a-return`).
const LATE_FLIPPER: &str = "<!doctype html><meta charset=utf-8><title>t</title><style>body{margin:0;font:16px sans-serif}#r{width:200px;height:100px}</style><h1>Dashboard</h1><div id=r></div><p id=p></p><script>setTimeout(function(){document.getElementById('p').textContent='Real content that renders every time.'},300);var on=false;setInterval(function(){on=!on;document.getElementById('r').style.background=on?'#c00':'#00c'},120)</script>";

/// `--recurrence` end to end: the pixel evidence can only ever LOWER a settle that held, and it says so on `unverified:unsettled`; off, nothing is filmed
/// and nothing is swept (the settle watch does not see the flipping as change, so the page passes).
#[test]
fn recurrence_turns_a_settled_page_that_comes_back_to_a_picture_into_unsettled_and_off_films_nothing() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html(LATE_FLIPPER));
    let me = Private::new("recurrence-e2e");
    let off = shoot(&me, &site.url("/"), |r| r.settle = Some(3.0), &Hooks::default());
    assert_eq!(off.get("recurrence"), Some(&Value::Null), "off means nothing is filmed and nothing is swept: {off:?}");
    assert_eq!((str_key(&off, "verdict"), off.get("settled")), ("pass", Some(&Value::Bool(true))), "the DOM watch does not see a flip as change: {off:?}");
    let on = shoot(
        &me,
        &site.url("/"),
        |r| {
            r.settle = Some(3.0);
            r.recurrence = true;
        },
        &Hooks::default(),
    );
    let found = on.get("recurrence").expect("a recurrence key");
    assert_eq!(str_key(found, "state"), "recurred", "{on:?}");
    assert_eq!((str_key(&on, "verdict"), str_key(&on, "arm")), ("unverified", "unverified:unsettled"), "{on:?}");
    assert_eq!(on.get("settled"), Some(&Value::Bool(false)));
    assert_eq!(str_key(&on, "reason"), str_key(found, "reason"), "the sentence a caller reads is the recurrence's own");
}

/// P8-43: a film that has to span a LOAD starts first and navigates from INSIDE it (`on_started` and a raw `Page.navigate`, `Browser::begin_navigation`). The page paints at 1.2 s,
/// so a film that started after the load had settled would end before the paint: the last frame's time says which order the film kept.
#[test]
fn a_film_started_first_and_navigated_from_inside_it_spans_the_load() {
    let _g = serial();
    const LATE: &str = "<body style=\"margin:0\"><h1>Home</h1><div id=h></div><script>setTimeout(function(){document.getElementById('h').innerHTML='<div style=\"background:#204020;height:400px;width:100%\"></div>'},1200)</script></body>";
    let site = Fixture::start(|_, _| Reply::html(LATE));
    let rig = Rig::new();
    rig.go("about:blank");
    let url = site.url("/");
    let began = std::sync::atomic::AtomicUsize::new(0);
    let hook = || {
        began.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        rig.browser.begin_navigation(&rig.page, &url)
    };
    let series = motion::capture_with(&rig.browser, &rig.page, &Ask::new(3.0), Some(&hook));
    assert_eq!(series.state, "filmed", "{series:?}");
    assert_eq!(began.load(std::sync::atomic::Ordering::SeqCst), 1, "the hook ran once for the one attempt");
    assert!(series.frame_count() >= 2, "{}", series.frame_count());
    let last = series.frames.last().map_or(0.0, |f| f.t);
    assert!(last > 0.9, "the film did not reach the 1200 ms paint (last frame at {last}): it started after the load");
    // a navigation that produced a document has no `navigation_outcome`: nothing is refused on a guess
    assert!(rig.browser.navigation_outcome().is_none(), "{:?}", rig.browser.navigation_outcome());
}

/// P8-43: the reply of the raw navigation is KEPT, so a film of a PDF is not called a film of the page: `navigation_outcome` says the navigation was a download, as
/// `Browser::navigate` would have raised it. (The unfixed Python version threw the reply away and filmed `about:blank`: finding E8.)
#[test]
fn a_raw_navigation_to_a_file_is_a_download_the_outcome_says_so() {
    let _g = serial();
    let site = Fixture::start(|seen, _| {
        if seen.path.ends_with(".pdf") {
            Reply { status: 200, headers: vec![("Content-Type".into(), "application/pdf".into())], body: b"%PDF-1.4\n%%EOF\n".to_vec() }
        } else {
            Reply::html(STILL)
        }
    });
    let rig = Rig::new();
    rig.go("about:blank");
    let url = site.url("/doc.pdf");
    let hook = || rig.browser.begin_navigation(&rig.page, &url);
    let series = motion::capture_with(&rig.browser, &rig.page, &Ask::new(1.0), Some(&hook));
    let nothing = rig.browser.navigation_outcome().unwrap_or_else(|| panic!("a PDF navigation produced no document and must say so ({series:?})"));
    let text = nothing.to_string();
    assert!(text.contains("download"), "{text}");
}

/// P8-43: a hook that fails is a film that refuses, never a stream left running: the next capture on the same browser starts at once.
#[test]
fn a_hook_that_fails_ends_the_film_and_leaves_no_stream_running() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html(STILL));
    let rig = Rig::new();
    rig.go(&site.url("/"));
    let hook = || -> Result<(), iris_cdp::CdpError> { Err(iris_cdp::CdpError::Refused("the hook failed".to_string())) };
    let series = motion::capture_with(&rig.browser, &rig.page, &Ask::new(1.0), Some(&hook));
    assert_eq!(series.state, "unverified:motion", "{series:?}");
    assert!(series.reason.contains("hook failed"), "{}", series.reason);
    let again = motion::capture(&rig.browser, &rig.page, &Ask::new(0.7));
    assert_eq!(again.state, "filmed", "a failed hook left a capture running on the browser: {again:?}");
}

/// A page with unsaved work and a `beforeunload` handler: Chrome raises the dialog only for a page the user touched (sticky activation), so the test makes a real click.
const EDITOR: &str = "<!doctype html><title>Editor</title><h1>Editor</h1><input id=f type=text aria-label=Notes style=\"width:200px;height:30px\">\
<script>onbeforeunload = function(e){ e.preventDefault(); e.returnValue = ''; };</script>";
/// The page's own answer to `expression`, as text (the tests' door: the page's world, which a verdict path never reads).
fn page_text(rig: &Rig, expression: &str) -> String {
    match rig.browser.page_world_evaluate(&rig.page.session, expression, Deadline::after(Duration::from_secs(5))) {
        Ok(CdpValue::Str(s)) => s,
        other => panic!("{expression}: {other:?}"),
    }
}
const NEXT: &str = "<!doctype html><title>Next</title><h1>Next</h1>";

/// P8-44 (the owed P8-43 lead, SETTLED): a take navigates from a LIVE page with `begin_navigation`, and the page's `beforeunload` is iris's own to accept. The frozen
/// Python's `_navigating()` reads a `begin_navigation` with no reply yet as iris's own; the Rust actor marked only `navigate`, so this navigation was DISMISSED, which cancels
/// it (`net::ERR_ABORTED`, no loader) and a take filmed the page it was leaving. MEASURED before the fix: the navigation did not commit and the dialog log said
/// `(Some(false), false)`. The reply is read, the loader committed, and the dialog is logged as iris's own and accepted.
#[test]
fn a_begin_navigation_from_a_page_with_a_beforeunload_commits_and_the_dialog_is_irises_own() {
    let _g = serial();
    let site = Fixture::start(|seen, _| if seen.path == "/next" { Reply::html(NEXT) } else { Reply::html(EDITOR) });
    let rig = Rig::new();
    rig.go(&site.url("/"));
    // a real gesture (a click in the field) and a real edit, so Chrome has a reason to ask
    let at = page_text(&rig, "(function(){var r=document.getElementById('f').getBoundingClientRect();return [r.x+r.width/2, r.y+r.height/2].join(',')})()");
    let xy: Vec<f64> = at.split(',').map(|n| n.parse().expect("a number")).collect();
    for kind in ["mousePressed", "mouseReleased"] {
        let p = codec::dict(vec![("type", CdpValue::Str(kind.into())), ("x", CdpValue::Float(xy[0])), ("y", CdpValue::Float(xy[1])), ("button", CdpValue::Str("left".into())), ("clickCount", CdpValue::Int(1))]);
        rig.browser.call(Some(&rig.page.session), "Input.dispatchMouseEvent", p, Deadline::after(Duration::from_secs(5))).expect("a real click");
    }
    let url = site.url("/next");
    rig.browser.begin_navigation(&rig.page, &url).expect("sent");
    let until = Instant::now() + Duration::from_secs(10);
    let mut landed = String::new();
    while Instant::now() < until {
        std::thread::sleep(Duration::from_millis(100));
        landed = page_text(&rig, "location.href");
        if landed == url {
            break;
        }
    }
    assert_eq!(landed, url, "the take's own navigation left the page with the handler (a dismissed beforeunload would have kept it there)");
    assert!(rig.browser.navigation_outcome().is_none(), "a navigation that committed is no no-document answer");
    let (log, _) = rig.browser.dialog_log();
    let ours: Vec<_> = log.iter().filter(|d| d.kind == "beforeunload").map(|d| (d.answered, d.own_navigation)).collect();
    assert_eq!(ours, vec![(Some(true), true)], "accepted, and recorded as iris's own: {log:?}");
}
