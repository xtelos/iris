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

/// The `iris-os` files that hold this crate's system calls (the pipes) and the MCP server's wait.
fn os_sources() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../iris-os/src/linux");
    ["pipe.rs", "stop.rs"].iter().map(|n| (format!("iris-os/{n}"), fs::read_to_string(dir.join(n)).unwrap())).collect()
}

/// `(file, count)` for each file whose code holds `needle`.
fn holders<'a>(src: &'a [(String, String)], needle: &str) -> Vec<(&'a str, usize)> {
    src.iter().map(|(n, t)| (n.as_str(), code_lines(t).filter(|l| l.contains(needle)).count())).filter(|(_, c)| *c > 0).collect()
}

fn code_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter(|l| !l.trim_start().starts_with("//"))
}

/// C-7: one reader task per browser. The only read of the pipe is `Receiver::read_within`, called once, in `actor.rs`, in
/// `reader_main`; the one `libc::read` behind it is in `iris-os/src/linux/pipe.rs`; and the only thread this crate starts is that
/// reader, once, from `Browser::open_pipe`.
#[test]
fn there_is_one_reader_of_the_pipe_and_one_thread_that_runs_it() {
    let src = sources();
    assert_eq!(holders(&src, "read_within("), [("actor.rs", 1)], "the read of the pipe is the reader's alone");
    assert_eq!(holders(&src, "libc::"), [], "a system call of this crate's belongs in iris-os");
    assert_eq!(holders(&src, "read_available("), [], "the read of a child's output is not a second way into the pipe");
    assert_eq!(holders(&os_sources()[..1], "libc::read("), [("iris-os/pipe.rs", 1)], "the pipe has one read");
    let planted = [("tabs.rs".to_string(), "let n = pipe.read_within(&mut chunk, wait);".to_string()), ("watch.rs".to_string(), "unsafe { libc::read(fd, p, 1) };".to_string())];
    assert_eq!(holders(&planted, "read_within("), [("tabs.rs", 1)], "a second reader is seen");
    assert_eq!(holders(&planted, "libc::"), [("watch.rs", 1)], "a system call is seen");
    let threads: Vec<(&str, usize)> = src.iter().map(|(n, t)| (n.as_str(), code_lines(t).filter(|l| l.contains("thread::Builder") || l.contains("thread::spawn")).count())).filter(|(_, c)| *c > 0).collect();
    assert_eq!(threads, [("browser.rs", 1)], "the reader is the only thread iris-cdp starts: {threads:?}");
    let browser = &src.iter().find(|(n, _)| n == "browser.rs").unwrap().1;
    assert!(browser.contains("name(\"iris-cdp-reader\".to_string())") && browser.contains("actor::reader_main"));
}

/// C-8, I-2: no debugging port and no fallback transport. Nothing in the crate opens a socket or speaks a URL of the port's
/// protocol, so a pipe that fails is a named state and not a retry through anything else.
#[test]
fn the_crate_has_no_socket_no_websocket_and_no_http_door() {
    for (name, text) in sources().into_iter().chain(os_sources()) {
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
