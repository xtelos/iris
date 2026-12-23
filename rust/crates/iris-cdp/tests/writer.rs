//! The writing half (P8-19 review F2): acquiring the pipe is bounded by the caller's own deadline, and the reader never waits for the
//! pipe, so its acks and dialog answers cannot be held up by a caller's blocked write and Chrome's output keeps being drained.
//!
//! A STAND-IN child plays a browser that has stopped reading its pipe (a hung browser process): it holds descriptors 3 and 4, and
//! these tests need a browser that cannot be asked to hang on demand.

use std::path::Path;
use std::time::{Duration, Instant};

use iris_cdp::codec::{self, Value};
use iris_cdp::{Browser, Deadline, DialogPolicy};

fn stand_in(script: &str) -> Browser {
    Browser::open_pipe(Path::new("/bin/sh"), vec!["-c".into(), script.into()], DialogPolicy::Dismiss, true).expect("spawn the stand-in")
}

fn big() -> Value {
    codec::dict(vec![("blob", Value::Str("x".repeat(4 << 20)))])
}

/// A second caller behind a blocked write is told so inside ITS deadline. Measured by the review: a 300 ms deadline returned after
/// 3.90 s, because the writer's mutex was taken with no bound and held across the holder's wait for room.
#[test]
fn a_second_caller_returns_inside_its_own_deadline_while_the_pipe_is_full() {
    let b = stand_in("exec sleep 30");
    std::thread::scope(|s| {
        let holder = s.spawn(|| b.call(None, "Runtime.big", big(), Deadline::after(Duration::from_secs(3))));
        // wait until the holder really holds the writer (it builds and encodes 4 MiB before it takes it, which a fixed sleep can outrun on a loaded box and
        // let the second caller take the writer first); the stand-in sends nothing, so a held writer is the holder's
        let until = Instant::now() + Duration::from_secs(10);
        while !b.writer_held() {
            assert!(Instant::now() < until, "the holder never took the writer");
            std::thread::sleep(Duration::from_millis(2));
        }
        let started = Instant::now();
        let err = b.call(None, "Browser.getVersion", codec::dict(vec![]), Deadline::after(Duration::from_millis(300))).expect_err("the writer is busy");
        let took = started.elapsed();
        assert_eq!(err.kind(), "cdp-timeout", "{err}");
        assert!(err.to_string().contains("writer"), "the timeout names what it waited for: {err}");
        assert!(took >= Duration::from_millis(280), "{took:?}");
        assert!(took < Duration::from_millis(550), "inside ITS deadline, not the holder's 3 s: {took:?}");
        let held = holder.join().unwrap().expect_err("the holder gives up at its own deadline");
        assert_eq!(held.kind(), "cdp-timeout", "{held}");
    });
}

/// The reader never writes inline: while a caller's 4 MiB write sits blocked on a browser that is not reading, a frame arrives (its
/// ack is QUEUED), and a later event is still read and logged on time. When the browser starts reading, the ack is written, once.
#[test]
fn the_reader_keeps_reading_while_a_write_is_blocked_and_its_ack_goes_out_when_the_pipe_has_room() {
    let out = std::env::temp_dir().join(format!("iris-cdp-writer-{}.bin", std::process::id()));
    let _ = std::fs::remove_file(&out);
    let script = format!(
        "sleep 0.4; printf '{{\"method\":\"Page.screencastFrame\",\"sessionId\":\"S\",\"params\":{{\"data\":\"x\",\"sessionId\":7,\"metadata\":{{}}}}}}\\0' >&4; sleep 1; printf '{{\"method\":\"A.late\",\"params\":{{}}}}\\0' >&4; sleep 1.6; cat <&3 > {}",
        out.display()
    );
    let b = stand_in(&script);
    let cursor = b.cursor();
    let started = Instant::now();
    std::thread::scope(|s| {
        let holder = s.spawn(|| b.call(None, "Runtime.big", big(), Deadline::after(Duration::from_secs(6))));
        // the holder is blocked from ~0 s to ~3 s; the late event (sent at ~1.4 s) must be logged while it still is
        let late = b.wait_for(cursor, Deadline::after(Duration::from_millis(2400)), "A.late", |e| e.event().is_some_and(|ev| ev.method == "A.late"));
        assert!(late.is_ok(), "the reader was blocked behind the caller's write: {late:?}");
        assert!(started.elapsed() < Duration::from_millis(2600), "{:?}", started.elapsed());
        assert_eq!(b.frame_counts(), (1, 0), "the frame was received and its ack is queued: nobody is reading yet");
        let _ = holder.join().unwrap();
    });
    // the stand-in started reading at ~3 s: the queued ack is flushed by the holder's release, whole, exactly once
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        let bytes = std::fs::read(&out).unwrap_or_default();
        let text = String::from_utf8_lossy(&bytes);
        let acks = text.matches("\"method\":\"Page.screencastFrameAck\"").count();
        if acks >= 1 {
            assert_eq!(acks, 1, "{acks} acks for one frame");
            assert!(text.contains("\"params\":{\"sessionId\":7}") && text.contains("\"sessionId\":\"S\""), "the ack carries the frame's number and its session");
            break;
        }
        assert!(Instant::now() < end, "the ack was never written ({} bytes read by the stand-in)", bytes.len());
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(b.frame_counts(), (1, 1));
    assert_eq!(b.control_dropped(), 0);
    let _ = std::fs::remove_file(&out);
}
