//! What the crate is, structurally (P8-19, SPEC C-7, C-8, I-2): ONE reader of the pipe, and no second way into a browser. These read
//! the source of `iris-cdp/src`, so a second reader or a socket client added later fails here before it is ever run.

use std::fs;
use std::path::{Path, PathBuf};

fn sources() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut out = Vec::new();
    for e in fs::read_dir(&dir).unwrap().flatten() {
        let p: PathBuf = e.path();
        if p.extension().is_some_and(|x| x == "rs") {
            out.push((p.file_name().unwrap().to_string_lossy().into_owned(), fs::read_to_string(&p).unwrap()));
        }
    }
    out
}

fn code_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter(|l| !l.trim_start().starts_with("//"))
}

/// C-7: one reader task per browser. The only `read` of the pipe is in `actor.rs`, in `reader_main`, and the only thread this crate
/// starts is that reader, once, from `Browser::open_pipe`.
#[test]
fn there_is_one_reader_of_the_pipe_and_one_thread_that_runs_it() {
    let src = sources();
    let reads: Vec<&str> = src.iter().filter(|(_, t)| code_lines(t).any(|l| l.contains("libc::read("))).map(|(n, _)| n.as_str()).collect();
    assert_eq!(reads, ["actor.rs"], "libc::read on the pipe is the reader's alone");
    let actor = &src.iter().find(|(n, _)| n == "actor.rs").unwrap().1;
    assert_eq!(code_lines(actor).filter(|l| l.contains("libc::read(")).count(), 1);
    let threads: Vec<(&str, usize)> = src.iter().map(|(n, t)| (n.as_str(), code_lines(t).filter(|l| l.contains("thread::Builder") || l.contains("thread::spawn")).count())).filter(|(_, c)| *c > 0).collect();
    assert_eq!(threads, [("browser.rs", 1)], "the reader is the only thread iris-cdp starts: {threads:?}");
    let browser = &src.iter().find(|(n, _)| n == "browser.rs").unwrap().1;
    assert!(browser.contains("name(\"iris-cdp-reader\".to_string())") && browser.contains("actor::reader_main"));
}

/// C-8, I-2: no debugging port and no fallback transport. Nothing in the crate opens a socket or speaks a URL of the port's
/// protocol, so a pipe that fails is a named state and not a retry through anything else.
#[test]
fn the_crate_has_no_socket_no_websocket_and_no_http_door() {
    for (name, text) in sources() {
        if name == "generated.rs" {
            continue;
        }
        for line in code_lines(&text) {
            for forbidden in ["TcpStream", "TcpListener", "UdpSocket", "UnixStream", "UnixListener", "ws://", "wss://", "/json/version", "/json/protocol", "/json/list", "libc::socket", "libc::connect", "libc::bind", "libc::listen"] {
                assert!(!line.contains(forbidden), "{name}: `{forbidden}` in `{line}`: a second way into the browser");
            }
        }
    }
}
