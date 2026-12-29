//! The two C-10 owed tests of P8-32: the start path's two waits are DURATIONS and are read on the monotonic clock, so a forward step of the wall
//! clock (systemd-timesyncd steps the dev box's by 2.5 to 3.5 s about every 32 s) cannot end either of them early.
//!
//! * the `appearing` wait: a wrapper that exits at once and a detached child that binds about a second later is `start-failed` with `survivors` and
//!   the WRAPPER reason, with the wall clock jumping 3 s inside the wait; and the control that a port which never binds still ends the wait at its
//!   settle (2 s), a step not shortening it;
//! * the start wait: timeout 3 s, a wrapper that stays alive, a `setsid` child that binds 1.5 s in: `start-timeout` with `survivors`, with the step
//!   inside the wait.
//!
//! The step is made ON DEMAND, by a [`Clock`] whose wall reading jumps 3 s once; the monotonic reading and `sleep` are real. Two kinds of step are
//! used. The unit tests step by READING (the wall clock jumps after its first reading, as the Python's `_WallClockThatJumps` does) and call the
//! wait itself. The whole-`start` tests step by TIME (3 s forward, 0.3 s after the call begins, which lands inside the wait under test): a read
//! count cannot be aimed at one wait from outside `start`, because `started_at` is the first wall reading and a step that began before the wait
//! would move its start and its deadline together. Each test fails when the wait it holds is put on the wall clock (the mutation sweep of the
//! row did exactly that, and the report says what each did).
//!
//! Every process here is one the test started, and every one is ended through a pidfd of a process read just before (the ones that left the group
//! are the pids `survivors` names, listening on a port only this test chose); nothing is found by name.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use iris_ritual::servers::{self, appearing_read, appearing_with, Clock, Ctx, Listeners, RealClock};

mod servers_support;
use servers_support::{clear_port, port_outside_the_ephemeral_range, serial, str_of, survivors_of, Private};

/// A wall clock that steps `step` seconds forward, once. `after_reads`: after that many wall readings (0: from the start). `after`: this long
/// after the clock was made. Whichever comes first. The monotonic clock and `sleep` are the real ones.
struct Stepped {
    born: Instant,
    step: f64,
    after_reads: Option<usize>,
    after: Option<Duration>,
    reads: Mutex<usize>,
    wall_reads_seen: Mutex<usize>,
}

impl Stepped {
    fn by_reads(step: f64, after_reads: usize) -> Stepped {
        Stepped { born: Instant::now(), step, after_reads: Some(after_reads), after: None, reads: Mutex::new(0), wall_reads_seen: Mutex::new(0) }
    }

    fn by_time(step: f64, after: Duration) -> Stepped {
        Stepped { born: Instant::now(), step, after_reads: None, after: Some(after), reads: Mutex::new(0), wall_reads_seen: Mutex::new(0) }
    }

    fn stepped(&self) -> bool {
        self.after_reads.is_some_and(|n| *self.reads.lock().unwrap() > n) || self.after.is_some_and(|d| self.born.elapsed() >= d)
    }
}

impl Clock for Stepped {
    fn mono(&self) -> f64 {
        RealClock.mono()
    }

    fn wall(&self) -> f64 {
        *self.reads.lock().unwrap() += 1;
        *self.wall_reads_seen.lock().unwrap() += 1;
        RealClock.wall() + if self.stepped() { self.step } else { 0.0 }
    }

    fn sleep(&self, seconds: f64) {
        RealClock.sleep(seconds);
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the `appearing` wait, by itself (the Python's `TestAppearingWaitsOnTheMonotonicClock`)
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn a_forward_wall_clock_step_does_not_end_the_appearing_wait() {
    let _guard = serial();
    let clock = Stepped::by_reads(3.0, 1);
    let reads = Mutex::new(Vec::<f64>::new());
    // the child binds on the fourth read of the port
    let listeners = |_port: u32, _only: bool| {
        let mut r = reads.lock().unwrap();
        r.push(RealClock.mono());
        if r.len() >= 4 { vec![4242] } else { Vec::new() }
    };
    let held = appearing_with(&clock, 54321, 2.0, &listeners);
    assert_eq!(
        held,
        vec![4242],
        "the wall clock stepped 3 s forward inside a 2 s wait and the wait ended after {} read(s) of the port, before the child bound",
        reads.lock().unwrap().len()
    );
    assert_eq!(reads.lock().unwrap().len(), 4);
}

#[test]
fn a_port_that_never_binds_still_ends_the_appearing_wait_at_its_settle_and_a_step_does_not_shorten_it() {
    let _guard = serial();
    let clock = Stepped::by_reads(3.0, 1);
    let reads = Mutex::new(Vec::<f64>::new());
    let listeners = |_port: u32, _only: bool| {
        reads.lock().unwrap().push(RealClock.mono());
        Vec::new()
    };
    let held = appearing_with(&clock, 54321, 2.0, &listeners);
    assert_eq!(held, Vec::<u32>::new());
    let r = reads.lock().unwrap();
    let waited = r[r.len() - 1] - r[0];
    assert!(waited >= 1.9, "the wait ended in {waited:.2} s of real time, short of its 2 s settle");
    assert!(waited < 3.0, "the wait ran {waited:.2} s, past its settle: the wall clock's step must not LENGTHEN it either");
    assert!(r.len() > 2, "it read the port {} time(s)", r.len());
}

#[test]
fn an_appearing_wait_whose_every_read_failed_is_unreadable_and_not_an_empty_port() {
    let _guard = serial();
    let reads = Mutex::new(0usize);
    let unreadable = |_port: u32, _only: bool| {
        *reads.lock().unwrap() += 1;
        Listeners::Unreadable
    };
    let began = Instant::now();
    let held = appearing_read(&RealClock, 54321, 0.5, &unreadable);
    assert_eq!(held, Listeners::Unreadable, "lsof never ran and the wait answered as if it had read the port");
    assert!(began.elapsed() >= Duration::from_millis(450), "an unreadable look still waits out the settle: a later look may run");
    assert!(*reads.lock().unwrap() > 2);
    // the control: reads that RAN and found nobody are an empty list, not an unreadable one
    let empty = |_port: u32, _only: bool| Listeners::Read(Vec::new());
    assert_eq!(appearing_read(&RealClock, 54321, 0.2, &empty), Listeners::Read(Vec::new()));
    // a holder is returned at once, and the LAST read decides when none was seen: a failed look at the end is not a clear port
    let late = Mutex::new(0usize);
    let flips = |_port: u32, _only: bool| {
        let mut n = late.lock().unwrap();
        *n += 1;
        if *n >= 2 { Listeners::Unreadable } else { Listeners::Read(Vec::new()) }
    };
    assert_eq!(appearing_read(&RealClock, 54321, 0.5, &flips), Listeners::Unreadable);
    let holder = |_port: u32, _only: bool| Listeners::Read(vec![4242]);
    assert_eq!(appearing_read(&RealClock, 54321, 2.0, &holder), Listeners::Read(vec![4242]));
}

#[test]
fn an_appearing_wait_that_sees_a_holder_it_cannot_name_ends_at_once_and_says_so() {
    let _guard = serial();
    // `lsof` found nobody but the kernel lists a listener: a holder appeared, and waiting out the settle would not name it
    let unseen = |_port: u32, _only: bool| Listeners::HeldUnseen;
    let began = Instant::now();
    assert_eq!(appearing_read(&RealClock, 54321, 5.0, &unseen), Listeners::HeldUnseen);
    assert!(began.elapsed() < Duration::from_secs(2), "the wait ran on after a holder showed");
    assert!(!Listeners::HeldUnseen.is_free(), "a listener nobody could name is not a free port");
}

// ---------------------------------------------------------------------------------------------------------------------
// the whole `start`, with a step inside each wait
// ---------------------------------------------------------------------------------------------------------------------

/// The detached child of a wrapper that has exited (the `npm run dev` shape), up and warm before the wrapper runs: it binds `port` one second after the
/// file `go` appears. iris looks for two seconds, which is its own constant, so on a busy box an interpreter started by the wrapper could use them all.
/// The port is outside the ephemeral range (inside it, a `connect()` elsewhere on the box can take the port in that second, the child then dies of
/// EADDRINUSE, and `start-failed` is TRUE with the message of the defect the test is after). It ends itself after a minute.
fn warm_late_child(port: i64, go: &std::path::Path) -> std::process::Child {
    use std::io::BufRead;
    let program = "import http.server as h,os,signal,sys,time; signal.alarm(60); print('ready',flush=True)\n\
                   while not os.path.exists(sys.argv[2]): time.sleep(0.005)\n\
                   time.sleep(1); h.ThreadingHTTPServer(('',int(sys.argv[1])),h.SimpleHTTPRequestHandler).serve_forever()";
    let mut child = std::process::Command::new("python3")
        .args(["-S", "-c", program, &port.to_string()])
        .arg(go)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("python3 starts");
    let mut line = String::new();
    std::io::BufReader::new(child.stdout.take().expect("piped")).read_line(&mut line).expect("the child speaks");
    assert_eq!(line, "ready\n");
    child
}

/// A detached child that serves HTTP on `port` `after` seconds from its start. Its interpreter comes up DURING that time and not after it: iris looks
/// for two seconds, and a busy machine that took one more second to start an interpreter once the sleep was over bound the port too late to be seen.
/// The moment is read from the time since boot, which a step of the machine's own wall clock does not move. It ends itself after a minute.
fn late_binder(port: i64, after: &str) -> String {
    let program = "import http.server as h,signal,sys,time; signal.alarm(60); \
                   time.sleep(max(0.0,float(sys.argv[1])+float(sys.argv[3])-time.clock_gettime(time.CLOCK_BOOTTIME))); \
                   h.ThreadingHTTPServer((str(),int(sys.argv[2])),h.SimpleHTTPRequestHandler).serve_forever()";
    format!("setsid sh -c 'read -r up _ < /proc/uptime; exec python3 -S -c \"{program}\" \"$up\" {port} {after}' >/dev/null 2>&1 < /dev/null")
}

#[test]
fn a_wall_clock_step_inside_the_appearing_wait_does_not_lose_the_child_that_binds_late() {
    let _guard = serial();
    let port = port_outside_the_ephemeral_range();
    let private = Private::new("appear");
    let clock = Stepped::by_time(3.0, Duration::from_millis(300));
    let ctx = Ctx { env: &private.env, clock: &clock };
    let go = private.root.join("go");
    let mut child = warm_late_child(port, &go);
    let out = servers::start(&ctx, &private.profile(port, &format!("touch '{}'", go.display())), 8.0);
    let left = survivors_of(&out);
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(str_of(&out, "state"), "start-failed", "{}", str_of(&out, "reason"));
    assert!(!left.is_empty(), "the wall clock stepped 3 s forward while iris waited for the wrapper's child to bind, the wait ended early, and the child that bound a moment later is an orphan iris said nothing about: {}", str_of(&out, "reason"));
    assert_eq!(left, [i64::from(child.id())], "the survivor is that child");
    assert!(str_of(&out, "reason").contains("WRAPPER"), "{}", str_of(&out, "reason"));
    assert_eq!(clock.stepped(), true, "the step must have landed (the call outlasted 0.3 s)");
}

#[test]
fn a_wall_clock_step_inside_the_start_wait_does_not_lose_a_child_that_binds_late() {
    let _guard = serial();
    let port = port_outside_the_ephemeral_range();
    let private = Private::new("startwait");
    // the step is as long as the whole wait, so a wait read off the wall clock ends at once. Six seconds, because the child has to come up AND answer
    // inside it: with three it had 1.5 s for both, and a busy box took longer
    let clock = Stepped::by_time(6.0, Duration::from_millis(300));
    let ctx = Ctx { env: &private.env, clock: &clock };
    // a wrapper that STAYS alive while its detached child comes up 1.5 s in: the start never confirms (the child is outside the recorded group), so
    // it times out by design and the survivor check after the teardown is what finds the child
    let start = format!("{} & sleep 30", late_binder(port, "1.5"));
    let began = Instant::now();
    let out = servers::start(&ctx, &private.profile(port, &start), 6.0);
    let took = began.elapsed();
    let left = survivors_of(&out);
    clear_port(port);
    assert_eq!(str_of(&out, "state"), "start-timeout", "{}", str_of(&out, "reason"));
    assert!(!left.is_empty(), "the wall clock stepped 6 s forward inside the 6 s start wait, the wait ended at once, and the child that bound 1.5 s in is an orphan iris said nothing about: {}", str_of(&out, "reason"));
    // the child answered, and it is outside the group iris recorded: iris must have looked at whose answer it was and refused it
    assert!(str_of(&out, "reason").contains("Something else answered"), "{}", str_of(&out, "reason"));
    assert!(took >= Duration::from_millis(5900), "the start wait ended after {took:?}, short of its 6 s");
    assert_eq!(clock.stepped(), true);
}

#[test]
fn a_wrapper_that_exits_and_leaves_nothing_behind_is_a_plain_failure() {
    // The negative control: without it, "always report survivors" would satisfy the tests above and turn every genuine start failure into a leak
    // report.
    let _guard = serial();
    let port = port_outside_the_ephemeral_range();
    let private = Private::new("plain");
    let ctx = Ctx { env: &private.env, clock: &RealClock };
    let out = servers::start(&ctx, &private.profile(port, "exit 3"), 5.0);
    assert_eq!(str_of(&out, "state"), "start-failed", "{}", str_of(&out, "reason"));
    assert!(out.get("survivors").is_none(), "{}", str_of(&out, "reason"));
    assert!(!str_of(&out, "reason").contains("WRAPPER"), "{}", str_of(&out, "reason"));
    assert!(str_of(&out, "reason").contains("exited with code 3"), "{}", str_of(&out, "reason"));
    // and nothing is left recorded
    assert_eq!(str_of(&servers::stop(&ctx, "fakerepo", true), "state"), "not-recorded");
}
