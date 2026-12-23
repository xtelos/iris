//! P8-34: the Rust front's `session` verbs held to the frozen Python's, byte for byte, over real browsers and a real page server (the cases in `conformance/` hold the
//! same verbs against GOLDENS; this holds them against the answers the frozen `bin/iris` gave to the setups the cases do not spell: RECORDED at the cutover, `tests/data/frozen/session_differential.json`,
//! one run of the frozen tree, the `iris/` tree `c1b1bc7e`, not `f22224b` (`frozen_said::PROVENANCE`), read through `frozen_said`; a missing recording FAILS the test).
//!
//! Each invocation runs by `iris` (this build's front) in a private root of its own and is held to what `bin/iris` answered in one of its own, with the browser pool pinned and the
//! environment cleared. What is compared is stdout, stderr and the exit code, once the names a run owns are turned into tokens: its root, the page's port, the session id, the
//! browser's pid, the holder's pid and the clocks. A held open that blocks (`--hold --ttl 1`) is run to its end, so BOTH documents (the open, then the close) are compared.
//! **Without a browser these tests FAIL and never skip.**
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

mod frozen_said;

fn front() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_iris"))
}

fn chrome() -> PathBuf {
    if let Some(over) = std::env::var_os("IRIS_CHROME").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(over);
        assert!(p.exists(), "IRIS_CHROME names {} and nothing is there: a browser test never falls back to another binary", p.display());
        return p;
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).expect("HOME is not set");
    let cache = home.join(".cache/ms-playwright");
    let mut hits: Vec<PathBuf> = std::fs::read_dir(&cache)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("chromium_headless_shell-")))
        .map(|p| p.join("chrome-headless-shell-linux64/chrome-headless-shell"))
        .filter(|p| p.exists())
        .collect();
    hits.sort();
    hits.pop().unwrap_or_else(|| panic!("no chrome-headless-shell under {}: install the pinned build (or set IRIS_CHROME); this test never skips", cache.display()))
}

/// A page server with a few routes: a plain page, an alert and a confirm on load, a server redirect and a 204.
struct Pages {
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Pages {
    fn start() -> Pages {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut conn, _)) => {
                        let _ = conn.set_nonblocking(false);
                        let _ = conn.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut buf = [0u8; 4096];
                        let n = conn.read(&mut buf).unwrap_or(0);
                        let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                        let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                        let html = |b: &str| format!("HTTP/1.0 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len());
                        let reply = match path.as_str() {
                            "/nc" => "HTTP/1.0 204 No Content\r\nConnection: close\r\n\r\n".to_string(),
                            "/redir" => "HTTP/1.0 302 Found\r\nLocation: /landing.html\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                            "/alert" => html("<!doctype html><title>a</title><h1>x</h1><script>alert('hi')</script>"),
                            "/confirm" => html("<!doctype html><title>a</title><h1>x</h1><script>confirm('sure?')</script>"),
                            _ => html("<!doctype html><meta charset=utf-8><title>t</title><h1>Dash</h1><p>Real content.</p>"),
                        };
                        let _ = conn.write_all(reply.as_bytes());
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(15)),
                }
            }
        });
        Pages { port, stop, thread: Some(thread) }
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Replace every run of digits that `is_name` says belongs to a name this run owns, so two runs compare.
fn scrub(text: &str, root: &str, port: u16) -> String {
    let mut out = text.replace(root, "$ROOT").replace(&format!("127.0.0.1:{port}"), "127.0.0.1:$PORT");
    // a session id: `s` and three or more digits, not inside a word
    let bytes: Vec<char> = out.chars().collect();
    let mut done = String::new();
    let mut i = 0;
    while i < bytes.len() {
        let prev_word = i > 0 && (bytes[i - 1].is_alphanumeric() || bytes[i - 1] == '_');
        if bytes[i] == 's' && !prev_word {
            let digits = bytes[i + 1..].iter().take_while(|c| c.is_ascii_digit()).count();
            if digits >= 3 {
                done.push_str("$SID");
                i += 1 + digits;
                continue;
            }
        }
        done.push(bytes[i]);
        i += 1;
    }
    out = done;
    // the clocks and the process fields, in the JSON form (`"pid": 123,`) and the human form (`pid      123`), and the holder's phrase
    let mut lines = Vec::new();
    for line in out.lines() {
        let t = line.trim_start();
        let key = ["pid", "deadline", "opened_at", "age", "expires_in", "waited"].iter().find(|k| t.starts_with(&format!("\"{k}\": ")) || (t.starts_with(**k) && t[k.len()..].starts_with(' ')));
        match key {
            Some(k) => {
                let indent = &line[..line.len() - t.len()];
                let json = t.starts_with('"');
                lines.push(if json { format!("{indent}\"{k}\": N{}", if t.ends_with(',') { "," } else { "" }) } else { format!("{indent}{k} N") });
            }
            None => lines.push(line.to_string()),
        }
    }
    let joined = lines.join("\n");
    // `cli pid 12345`
    let mut result = String::new();
    let mut rest = joined.as_str();
    while let Some(at) = rest.find("cli pid ") {
        result.push_str(&rest[..at + 8]);
        rest = &rest[at + 8..];
        let n = rest.chars().take_while(char::is_ascii_digit).count();
        result.push('N');
        rest = &rest[n..];
    }
    result.push_str(rest);
    result
}

fn run(bin: &PathBuf, args: &[String], port: u16) -> (String, String, i32) {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
    let root = std::env::temp_dir().join(format!("iris-sdiff-{}-{n:08x}", std::process::id()));
    for d in ["home", "tmp", "state", "config"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    let at = |p: &str| root.join(p).to_string_lossy().into_owned();
    let out = Command::new(bin)
        .args(args)
        .env_clear()
        .env("HOME", at("home"))
        .env("TMPDIR", at("tmp"))
        .env("XDG_STATE_HOME", at("state"))
        .env("XDG_CONFIG_HOME", at("config"))
        .env("IRIS_STATE", at("state/servers.json"))
        .env("IRIS_SESSIONS", at("state/sessions.json"))
        .env("IRIS_CHROME", chrome())
        .env("IRIS_BROWSER_SLOTS", "4")
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .current_dir(&root)
        .stdin(Stdio::null())
        .output()
        .expect("run iris");
    let rootname = root.to_string_lossy().into_owned();
    let answer = (scrub(&String::from_utf8_lossy(&out.stdout), &rootname, port), scrub(&String::from_utf8_lossy(&out.stderr), &rootname, port), out.status.code().unwrap_or(-1));
    let _ = std::fs::remove_dir_all(&root);
    answer
}

#[test]
fn the_session_verbs_answer_what_the_frozen_python_answered_byte_for_byte() {
    let _every = frozen_said::every("session_differential");
    let pages = Pages::start();
    let u = format!("http://127.0.0.1:{}", pages.port);
    let s = |a: &[&str]| a.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
    let cases: Vec<Vec<String>> = vec![
        s(&["session", "open", "--url", &format!("{u}/"), "--json"]),
        s(&["session", "open", "--url", &format!("{u}/")]),
        s(&["session", "open", "--url", &format!("{u}/"), "--keep-open", "--json"]),
        s(&["session", "open", "--url", &format!("{u}/"), "--ttl", "1", "--hold", "--json"]),
        s(&["session", "open", "--url", &format!("{u}/"), "--ttl", "1", "--hold"]),
        s(&["session", "open", "--url", &format!("{u}/"), "--allow-host", "localhost", "--allow-internal-hosts", "--json"]),
        s(&["session", "open", "--url", &format!("{u}/"), "--allow-all-hosts", "--allow-host", "localhost", "--allow-internal-hosts", "--keep-open", "--json"]),
        s(&["session", "open", "--url", &format!("{u}/"), "--owner", "t1", "--keep-open", "--json"]),
        s(&["session", "open", "--url", &format!("{u}/"), "--device", "iphone-se", "--json"]),
        s(&["session", "open", "--url", &format!("{u}/"), "--window", "800x600", "--dpr", "2", "--json"]),
        s(&["session", "open", "--url", &format!("{u}/alert"), "--keep-open", "--json"]),
        s(&["session", "open", "--url", &format!("{u}/confirm"), "--keep-open", "--json"]),
        s(&["session", "open", "--url", &format!("{u}/confirm"), "--json"]),
        s(&["session", "open", "--url", &format!("{u}/redir"), "--keep-open", "--json"]),
        s(&["session", "open", "--url", &format!("{u}/nc"), "--json"]),
        s(&["session", "open", "--url", &format!("{u}/"), "--ttl", "nan", "--keep-open", "--json"]),
        s(&["session", "open", "--url", &format!("{u}/"), "--ttl", "99999", "--json"]),
        s(&["session", "open", "--url", "http://127.0.0.1:1/", "--json"]),
        s(&["session", "open", "--repo", "nope", "--json"]),
        s(&["session", "open", "--url", &format!("{u}/"), "--allow-scheme", "file", "--json"]),
        s(&["session", "open", "--url", "file:///etc/hostname", "--json"]),
        s(&["session", "open", "--url", &format!("{u}/"), "--allow-host", "*", "--json"]),
        s(&["session", "open", "--url", &format!("{u}/"), "--owner", "-x", "--json"]),
        s(&["session", "open", "--url", &format!("{u}/"), "--device", "iphone-se", "--keep-tabs", "--json"]),
        s(&["session", "open", "--url", &format!("{u}/"), "--max-download-mb", "5", "--json"]),
        s(&["session", "open", "--url", &format!("{u}/"), "--max-upload-mb", "5", "--json"]),
        s(&["session", "close", "--json"]),
        s(&["session", "close", "--everyone", "--json"]),
        s(&["session", "close", "--all"]),
        s(&["session", "close", "--all", "--owner", "a", "--json"]),
        s(&["session", "close", "s1"]),
        s(&["session", "close", "s1", "--json"]),
        s(&["session", "list"]),
        s(&["session", "list", "--json"]),
        s(&["sessions"]),
        s(&["session"]),
        s(&["media"]),
        s(&["tab"]),
    ];
    let mut different = Vec::new();
    for args in &cases {
        let rust = run(&front(), args, pages.port);
        let python = frozen_said::said("session_differential", &[]);
        let python = (python.stdout, python.stderr, python.code.expect("an exit code"));
        if rust != python {
            different.push(format!("{args:?}\n  rust:   {rust:?}\n  python: {python:?}"));
        }
    }
    assert!(different.is_empty(), "{} of {} invocations differ:\n{}", different.len(), cases.len(), different.join("\n"));
}
