//! A server in-process over two pipes, and a fake backend that sleeps, panics and counts.

#![allow(dead_code)]

use std::io::{Read, Write};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use iris_mcp::{Backend, Cause, Done, Failure, Options, Tool, Who};
use iris_script::pyjson;
use iris_verdict::Value;

pub fn pipe() -> (RawFd, RawFd) {
    let mut fds = [0 as RawFd; 2];
    // SAFETY: `pipe` fills two descriptors.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    (fds[0], fds[1])
}

pub fn close(fd: RawFd) {
    // SAFETY: closing a descriptor the test made.
    unsafe { libc::close(fd) };
}

/// The fake tools. `iris_observe` is session-bound and holds for `hold_ms` of deadline time (a cancelled call's deadline runs out at once); `iris_ports` with
/// port 13 panics with a message that must never reach the client; `iris_sweep` says `python`.
#[derive(Default)]
pub struct Fake {
    pub calls: AtomicUsize,
    pub finished_cancelled: AtomicBool,
    pub finished_at: Mutex<Option<Instant>>,
    pub ticks: AtomicUsize,
    pub shutdown: Mutex<Option<Cause>>,
    pub concurrent: AtomicUsize,
    pub max_concurrent: AtomicUsize,
}

impl Backend for Fake {
    fn call(&self, tool: &Tool, args: &Value, _cancel: &Arc<AtomicBool>) -> Done {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match tool.name.as_str() {
            "iris_observe" => {
                let now = self.concurrent.fetch_add(1, Ordering::SeqCst) + 1;
                self.max_concurrent.fetch_max(now, Ordering::SeqCst);
                let hold = match args.get("hold_ms") {
                    Some(Value::Int(n)) => u64::try_from(*n).unwrap_or(0),
                    _ => 0,
                };
                let d = iris_cdp::Deadline::after(Duration::from_millis(hold));
                while !d.expired() {
                    std::thread::sleep(Duration::from_millis(5));
                }
                let cancelled = iris_cdp::cancelled();
                self.concurrent.fetch_sub(1, Ordering::SeqCst);
                self.finished_cancelled.store(cancelled, Ordering::SeqCst);
                *self.finished_at.lock().unwrap() = Some(Instant::now());
                Done::rust(Value::dict(vec![("state".to_string(), Value::Str("observed".to_string())), ("session".to_string(), args.get("session").cloned().unwrap_or(Value::Null))]))
            }
            "iris_ports" => {
                if args.get("port") == Some(&Value::Int(13)) {
                    panic!("the secret hunter2 must never be echoed");
                }
                Done::rust(Value::dict(vec![("state".to_string(), Value::Str("ports".to_string()))]))
            }
            "iris_sweep" => Done { payload: Ok(Value::dict(vec![("state".to_string(), Value::Str("swept".to_string()))])), who: Who::Python },
            "iris_down" => Done { payload: Err(Failure::Expected { exc: "ValueError".to_string(), detail: "no such repo".to_string() }), who: Who::Rust },
            _ => Done::rust(Value::dict(vec![("state".to_string(), Value::Str(tool.name.clone()))])),
        }
    }

    fn tick(&self) {
        self.ticks.fetch_add(1, Ordering::SeqCst);
    }

    fn shutdown(&self, cause: Cause) {
        *self.shutdown.lock().unwrap() = Some(cause);
    }
}

struct PipeWriter(RawFd);

impl Write for PipeWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        // SAFETY: writing a slice to a descriptor the test owns.
        let n = unsafe { libc::write(self.0, buf.as_ptr().cast(), buf.len()) };
        if n < 0 { Err(std::io::Error::last_os_error()) } else { Ok(usize::try_from(n).unwrap_or(0)) }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The client's end of a running server.
pub struct Client {
    pub to_server: RawFd,
    pub replies: Receiver<Value>,
    next: i64,
    stash: std::cell::RefCell<Vec<Value>>,
    reader: Option<std::thread::JoinHandle<()>>,
    server_out_read: RawFd,
}

impl Client {
    /// Start the reader of the server's output.
    pub fn new(server_out_read: RawFd, to_server: RawFd) -> Client {
        let (tx, rx) = mpsc::channel();
        let fd = server_out_read;
        let reader = std::thread::spawn(move || {
            // SAFETY: the descriptor is the read end of the pipe the test made; it is closed when this reader returns.
            let mut file = unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(fd) };
            let mut pending = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match file.read(&mut buf) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => {
                        pending.extend_from_slice(&buf[..n]);
                        while let Some(i) = pending.iter().position(|b| *b == b'\n') {
                            let line: Vec<u8> = pending.drain(..=i).collect();
                            if let Ok(v) = pyjson::loads_text(&line[..line.len() - 1]) {
                                let _ = tx.send(v);
                            }
                        }
                    }
                }
            }
        });
        Client { to_server, replies: rx, next: 0, stash: std::cell::RefCell::new(Vec::new()), reader: Some(reader), server_out_read }
    }

    pub fn send_raw(&self, line: &str) {
        let mut w = PipeWriter(self.to_server);
        w.write_all(line.as_bytes()).unwrap();
        w.write_all(b"\n").unwrap();
    }

    /// Send a request, return its id.
    pub fn request(&mut self, method: &str, params: Option<&str>) -> i64 {
        self.next += 1;
        let id = self.next;
        let p = params.map(|p| format!(",\"params\":{p}")).unwrap_or_default();
        self.send_raw(&format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"{method}\"{p}}}"));
        id
    }

    pub fn call(&mut self, tool: &str, arguments: &str) -> i64 {
        self.request("tools/call", Some(&format!("{{\"name\":\"{tool}\",\"arguments\":{arguments}}}")))
    }

    pub fn notify(&self, method: &str, params: &str) {
        self.send_raw(&format!("{{\"jsonrpc\":\"2.0\",\"method\":\"{method}\",\"params\":{params}}}"));
    }

    /// The reply with this id, within `within`.
    pub fn reply(&self, id: i64, within: Duration) -> Option<Value> {
        let end = Instant::now() + within;
        {
            let mut stash = self.stash.borrow_mut();
            if let Some(i) = stash.iter().position(|v| v.get("id") == Some(&Value::Int(id))) {
                return Some(stash.remove(i));
            }
        }
        loop {
            let left = end.saturating_duration_since(Instant::now());
            match self.replies.recv_timeout(left) {
                Ok(v) if v.get("id") == Some(&Value::Int(id)) => return Some(v),
                Ok(other) => self.stash.borrow_mut().push(other),
                Err(_) => return None,
            }
        }
    }

    pub fn close_input(&mut self) {
        if self.to_server >= 0 {
            close(self.to_server);
            self.to_server = -1;
        }
    }

    pub fn finish(mut self) {
        self.close_input();
        if let Some(r) = self.reader.take() {
            let _ = r.join();
        }
        let _ = self.server_out_read;
    }
}

/// Run `body` against a server over `backend`, then close its input and return the server's exit code.
pub fn with_server<R>(backend: &Fake, opts: Options, body: impl FnOnce(&mut Client) -> R) -> (R, i32) {
    let (in_r, in_w) = pipe();
    let (out_r, out_w) = pipe();
    let mut result = None;
    let mut code = -1;
    std::thread::scope(|s| {
        let server = s.spawn(move || {
            let code = iris_mcp::serve(backend, in_r, Box::new(PipeWriter(out_w)), &opts);
            close(out_w);
            close(in_r);
            code
        });
        let mut client = Client::new(out_r, in_w);
        // a failed assertion in `body` must still close the server's input, or the scope waits for it for ever
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(&mut client)));
        client.finish();
        code = server.join().unwrap();
        match ran {
            Ok(r) => result = Some(r),
            Err(p) => std::panic::resume_unwind(p),
        }
    });
    (result.unwrap(), code)
}

pub fn text_of(reply: &Value) -> String {
    reply
        .get("result")
        .and_then(|r| r.get("content"))
        .and_then(|c| if let Value::List(l) = c { l.first().cloned() } else { None })
        .and_then(|c| c.get("text").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_default()
}
