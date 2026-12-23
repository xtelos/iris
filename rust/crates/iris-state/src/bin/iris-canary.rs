//! A process that does nothing, for the tests of the supervisor (P8-18) to be the browser. It ignores its arguments (the tests put
//! `--user-data-dir=<profile directory>` in them, as a browser's command line has) and parks until it is signalled.
//!
//! A test copies this binary to a file named `chrome-headless-shell`, so a record naming it passes the basename check and only its
//! identity `(exe, start time)` and its own command line can protect it. It touches no file, opens no port, and reads nothing.
//!
//! `IRIS_CANARY_LIFETIME_MS=<n>` makes it exit by itself after `n` milliseconds. The one test that must leave a child on purpose (the
//! negative control of the SIGKILL sweep: a child with NO parent-death signal must be seen to survive) sets it, so that child ends
//! on its own and no test ever signals a process it did not spawn.

fn main() {
    let lifetime = std::env::var("IRIS_CANARY_LIFETIME_MS").ok().and_then(|v| v.parse::<u64>().ok());
    match lifetime {
        Some(ms) => std::thread::sleep(std::time::Duration::from_millis(ms)),
        None => loop {
            std::thread::park();
        },
    }
}
