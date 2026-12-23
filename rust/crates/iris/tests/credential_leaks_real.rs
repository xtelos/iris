//! I-5 at the process boundary: a credential reaches no file, no answer and no film. The shipped binary, over its CLI and its `iris mcp` pipes, with a real browser behind it.
//! Each test types (or is handed) a canary and then looks for it in EVERY file the run wrote and every byte it said.
//!
//! **Without a browser these tests FAIL and never skip.**
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use iris_verdict::Value;

const IRIS: &str = env!("CARGO_BIN_EXE_iris");

fn chrome() -> PathBuf {
    if let Some(over) = std::env::var_os("IRIS_CHROME").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(over);
        assert!(p.exists(), "IRIS_CHROME names {} and nothing is there: a browser test never falls back to another binary", p.display());
        return p;
    }
    let cache = PathBuf::from(std::env::var_os("HOME").expect("HOME")).join(".cache/ms-playwright");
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
    hits.pop().expect("no chrome-headless-shell: install the pinned build or set IRIS_CHROME; these tests never skip")
}

// -- the pages ---------------------------------------------------------------------------------------------------------

const LOGIN: &str = "<title>Login</title><h1>Sign in</h1><label for=u>User</label><input id=u type=text autocomplete=off>\
<label for=p>Password</label><input id=p type=password autocomplete=off><button type=button>Go</button>";
/// Echoes what the password box holds, in plain text, the moment it holds it.
const REVEAL: &str = "<title>Reveal</title><label for=p>Password</label><input id=p type=password autocomplete=off><div id=r></div>\
<script>var p=document.getElementById('p');p.addEventListener('input',function(){document.getElementById('r').textContent=p.value});</script>";
const PLAIN: &str = "<title>Plain</title><label for=p>Nickname</label><input id=p type=text autocomplete=off>";
/// An ordinary login demo: the form goes to a page that stands still and is painted one solid green. The password has no name, so it is never in a URL.
const DEMO: &str = "<title>Demo</title><form action=/dash><label for=u>User</label><input id=u type=text autocomplete=off>\
<label for=p>Password</label><input id=p type=password autocomplete=off><button>Log in</button></form>";
const DASH: &str = "<title>Dash</title><body style=\"background:#00ff00\"><h1>Dashboard</h1>";
/// Plays `/art/?f=` frame by frame at 10 per second and says how many of them are solid green.
const DECODE: &str = "<title>Decode</title><button id=r>decoding</button><video id=v muted></video><script>(async function(){\
var v=document.getElementById('v'),c=document.createElement('canvas');c.width=64;c.height=40;var g=c.getContext('2d',{willReadFrequently:true});\
var blob=await (await fetch('/art/'+new URLSearchParams(location.search).get('f'))).blob();v.src=URL.createObjectURL(blob);\
await new Promise(function(ok,no){v.onloadeddata=ok;v.onerror=no});var d=v.duration,n=0,green=[];\
for(var t=0.05;t<d;t+=0.1){v.currentTime=t;await new Promise(function(ok){v.onseeked=ok});g.drawImage(v,0,0,64,40);var p=g.getImageData(0,0,64,40).data,k=0;\
for(var i=0;i<p.length;i+=4){if(p[i]<90&&p[i+1]>180&&p[i+2]<90){k++}}if(k>1280){green.push(n)}n++}\
document.getElementById('r').textContent='decoded '+n+' '+green.length+' '+(green.length?green[green.length-1]:-1)})()\
.catch(function(e){document.getElementById('r').textContent='error '+e});</script>";
/// A password box, a button that echoes it and an ordinary field beside it.
const ECHO: &str = "<title>Echo</title><label for=u>User</label><input id=u type=text autocomplete=off><label for=p>Password</label><input id=p type=password autocomplete=off>\
<button id=e type=button>echo:</button><script>var p=document.getElementById('p');p.addEventListener('input',function(){document.getElementById('e').textContent='echo:'+p.value});</script>";
const ADMIN: &str = "<title>admin console</title><button type=button>Admin panel</button><label for=r>Role</label><input id=r type=text autocomplete=off>";
const HOOK: &str = "<title>Hook</title><label for=w>Webhook URL</label><input id=w type=text autocomplete=off>";
const NAMES: &str = "<title>Names</title><label for=p>Password</label><input id=p type=password><button type=button>Show password</button>";
/// A console error and a request that fails.
const NOISY: &str = "<title>Noisy</title><h1>Noisy</h1><img src=\"/missing.png\" alt=m><script>console.error('noisy page')</script>";
/// A console error raised from a source named as a bundler names one.
const BUNDLED: &str = "<title>Bundled</title><h1>Bundled</h1><script>console.error('hydration failed')\n//# sourceURL=webpack-internal:///(app-pages-browser)/./node_modules/@mui/material/Button.js\n</script>";
/// Buttons to click and drag, and two fields. The drag destination the test names is not on the page, so the page never holds the value it is checked for.
const DRAG: &str = "<title>Drag</title><label for=p>Password</label><input id=p type=password autocomplete=off><button type=button>Latest orders</button><button type=button>Admin panel</button><label for=u>User</label><input id=u type=text autocomplete=off>";
const BOOM: &str = "<title>Boom</title><h1>Cart</h1><script>console.error('cart exploded at checkout')</script>";
/// Logs the password box as it is typed, one record per key, and copies its first six characters wherever a page can put text: a second box, a button's painted text, a dialog and a
/// new page's title. Nothing here shows the whole value except the per-key log.
const LEAKY: &str = "<title>Leaky</title><label for=u>User</label><input id=u type=text autocomplete=off><label for=p>Password</label><input id=p type=password autocomplete=off>\
<input id=m aria-label=Mirror readonly><button id=t type=button aria-label=Echo>idle</button><button id=g type=button>Log</button><button id=a type=button>Ask</button>\
<button id=c type=button>Confirm</button><button id=o type=button>Open</button><p id=w style=\"color:#ececec\">faint</p><button id=s type=button>Shout</button>\
<script>var $=function(i){return document.getElementById(i)},head=function(){return $('p').value.slice(0,6)};\
$('u').addEventListener('input',function(){console.error('user says '+$('u').value)});\
$('p').addEventListener('input',function(){console.error('typed so far '+$('p').value);$('m').value='so far '+head();$('t').textContent='painted '+head();$('w').textContent='faint '+head()});\
$('g').onclick=function(){console.error('again '+head())};$('a').onclick=function(){alert('asking '+head())};$('c').onclick=function(){confirm('sure '+head())};\
$('o').onclick=function(){window.open('/child')};$('s').onclick=function(){window.open('/shout')};</script>";
/// The child tab: it names itself after what the opener's password box holds.
const CHILD: &str = "<title>child</title><h1>Child</h1><script>document.title='child '+opener.document.getElementById('p').value.slice(0,6)</script>";
/// A new tab that says what the opener's password box holds in a dialog of its own.
const SHOUT: &str = "<title>shout</title><script>alert('shout '+opener.document.getElementById('p').value.slice(0,6))</script>";
/// Logs the password box only from its sixth character on, and never more than its first eight.
const LATE: &str = "<title>Late</title><label for=p>Password</label><input id=p type=password autocomplete=off>\
<script>var p=document.getElementById('p');p.addEventListener('input',function(){if(p.value.length>=6){console.error('late '+p.value.slice(0,8))}});</script>";
const PROMPT: &str = "<title>Prompt</title><button onclick=\"var a=window.prompt('password');document.getElementById('b').textContent=a===null?'got nothing':'got '+a.length\">Ask</button><button id=b>idle</button>";

fn serve(root: PathBuf) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let root = root.clone();
            std::thread::spawn(move || {
                let mut stream = stream;
                let mut head = Vec::new();
                let mut chunk = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut chunk) {
                        Ok(n) if n > 0 => head.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                let line = String::from_utf8_lossy(&head);
                let path = line.split_whitespace().nth(1).unwrap_or("/").split('?').next().unwrap_or("/").to_string();
                if let Some(name) = path.strip_prefix("/art/") {
                    let bytes = std::fs::read(root.join("artifacts").join(name)).unwrap_or_default();
                    let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", bytes.len());
                    let _ = stream.write_all(&bytes);
                    return;
                }
                // a redirect whose address carries a userinfo the PAGE chose
                if path == "/redir" {
                    let port = stream.local_addr().map_or(0, |a| a.port());
                    let _ = write!(stream, "HTTP/1.1 302 Found\r\nLocation: http://x:cart%20exploded%20at%20checkout@127.0.0.1:{port}/boom\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    return;
                }
                let (status, body) = match path.as_str() {
                    "/login" => ("200 OK", LOGIN),
                    "/reveal" => ("200 OK", REVEAL),
                    "/plain" => ("200 OK", PLAIN),
                    "/prompt" => ("200 OK", PROMPT),
                    "/demo" => ("200 OK", DEMO),
                    "/dash" => ("200 OK", DASH),
                    "/decode" => ("200 OK", DECODE),
                    "/echo" => ("200 OK", ECHO),
                    "/admin" => ("200 OK", ADMIN),
                    "/hook" => ("200 OK", HOOK),
                    "/names" => ("200 OK", NAMES),
                    "/boom" => ("200 OK", BOOM),
                    "/noisy" => ("200 OK", NOISY),
                    "/bundled" => ("200 OK", BUNDLED),
                    "/drag" => ("200 OK", DRAG),
                    "/leaky" => ("200 OK", LEAKY),
                    "/child" => ("200 OK", CHILD),
                    "/shout" => ("200 OK", SHOUT),
                    "/late" => ("200 OK", LATE),
                    _ => ("404 Not Found", "<title>No</title><h1>No such page</h1>"),
                };
                let body = format!("<!doctype html><meta charset=utf-8><link rel=icon href=\"data:,\">{body}");
                let _ = write!(stream, "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            });
        }
    });
    port
}

// -- the private world -------------------------------------------------------------------------------------------------

struct World {
    root: PathBuf,
    port: u16,
    /// Everything iris said, on every stream and pipe.
    said: String,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl World {
    fn new(name: &str) -> World {
        let root = std::env::temp_dir().join(format!("iris-leak-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["home", "config/iris/flows", "state", "cache", "data", "tmp", "artifacts", "inputs"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let port = serve(root.clone());
        World { root, port, said: String::new() }
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    fn url_as(&self, userinfo: &str, path: &str) -> String {
        format!("http://{userinfo}@127.0.0.1:{}{path}", self.port)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(IRIS);
        c.args(args).current_dir(self.root.join("tmp")).env_clear().env("PATH", "/usr/bin:/bin").env("IRIS_CHROME", chrome());
        for (k, d) in [("HOME", "home"), ("XDG_CONFIG_HOME", "config"), ("XDG_STATE_HOME", "state"), ("XDG_CACHE_HOME", "cache"), ("XDG_DATA_HOME", "data"), ("TMPDIR", "tmp"), ("IRIS_ARTIFACT_ROOT", "artifacts")] {
            c.env(k, self.root.join(d));
        }
        c.env("IRIS_SESSIONS", self.root.join("state/sessions.json")).env("IRIS_STATE", self.root.join("state/servers.json")).env("IRIS_SESSION_CAP", "16");
        c
    }

    /// One CLI run: `(exit code, stdout)`.
    fn cli(&mut self, args: &[&str]) -> (i32, String) {
        let out = self.command(args).output().expect("iris runs");
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        self.said.push_str(&stdout);
        self.said.push_str(&String::from_utf8_lossy(&out.stderr));
        (out.status.code().unwrap_or(-1), stdout)
    }

    fn flow_file(&self, name: &str) -> String {
        std::fs::read_to_string(self.root.join("config/iris/flows").join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
    }

    fn write_input(&self, name: &str, text: &str) -> String {
        let p = self.root.join("inputs").join(name);
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().into_owned()
    }

    /// Every place any spelling of `canary` is: a file under the private root (the screenplays the test wrote aside), a file name, or something iris said.
    fn places(&self, canary: &str) -> Vec<String> {
        let needles = spellings(canary);
        let holds = |bytes: &[u8]| {
            let low = bytes.to_ascii_lowercase();
            needles.iter().any(|n| low.windows(n.len()).any(|w| w == n.as_bytes()))
        };
        let mut found = Vec::new();
        if holds(self.said.as_bytes()) {
            found.push("something iris said".to_string());
        }
        walk(&self.root, &mut |p| {
            if p.starts_with(self.root.join("inputs")) {
                return;
            }
            if holds(p.to_string_lossy().as_bytes()) || std::fs::read(p).is_ok_and(|b| holds(&b)) {
                found.push(p.to_string_lossy().into_owned());
            }
        });
        found
    }
}

fn walk(dir: &Path, f: &mut dyn FnMut(&Path)) {
    let Ok(rows) = std::fs::read_dir(dir) else { return };
    for row in rows.flatten() {
        let p = row.path();
        match row.file_type() {
            Ok(t) if t.is_dir() => walk(&p, f),
            Ok(t) if t.is_file() => f(&p),
            _ => {}
        }
    }
}

/// The canary as it is, percent-encoded, and as JSON writes it, lower-cased.
fn spellings(canary: &str) -> Vec<String> {
    let percent: String = canary.bytes().map(|b| if b.is_ascii_alphanumeric() { (b as char).to_string() } else { format!("%{b:02X}") }).collect();
    let json = canary.replace('\\', "\\\\").replace('"', "\\\"");
    let mut out: Vec<String> = [canary.to_string(), percent, json].iter().map(|s| s.to_ascii_lowercase()).collect();
    out.dedup();
    out
}

// -- `iris mcp` --------------------------------------------------------------------------------------------------------

struct Mcp {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next: i64,
}

impl Mcp {
    fn start(w: &World) -> Mcp {
        Mcp::start_with(w, &[])
    }

    fn start_with(w: &World, env: &[(&str, &str)]) -> Mcp {
        let mut child = w.command(&["mcp"]).envs(env.iter().copied()).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().expect("iris mcp starts");
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        Mcp { child, stdin, stdout, next: 0 }
    }

    /// One tool call: the payload of its answer (the text as it is when it is no JSON). Every byte of the reply is kept as said.
    fn call(&mut self, w: &mut World, tool: &str, args: &str) -> Value {
        self.next += 1;
        let id = self.next;
        let pipe = self.stdin.as_mut().expect("open");
        writeln!(pipe, "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"tools/call\",\"params\":{{\"name\":\"{tool}\",\"arguments\":{args}}}}}").unwrap();
        pipe.flush().unwrap();
        let mut line = String::new();
        assert!(self.stdout.read_line(&mut line).unwrap() > 0, "the server closed during {tool}");
        w.said.push_str(&line);
        let reply = iris_state::json::loads(line.as_bytes()).expect("a JSON reply");
        let text = match reply.get("result").and_then(|r| r.get("content")) {
            Some(Value::List(c)) => c.first().and_then(|x| x.get("text")).and_then(Value::as_str).unwrap_or("").to_string(),
            _ => panic!("{tool} answered no content: {line}"),
        };
        iris_state::json::loads(text.as_bytes()).unwrap_or(Value::Str(text))
    }

    fn open(&mut self, w: &mut World, url: &str) -> String {
        let got = self.call(w, "iris_open", &format!("{{\"url\":{},\"ttl\":120}}", q(url)));
        let sid = got.get("session").and_then(Value::as_str).unwrap_or_else(|| panic!("no session: {got:?}")).to_string();
        self.call(w, "iris_observe", &format!("{{\"session\":{}}}", q(&sid)));
        sid
    }

    fn act(&mut self, w: &mut World, sid: &str, args: &str) -> Value {
        self.call(w, "iris_act", &format!("{{\"session\":{},{args}}}", q(sid)))
    }

    fn save(&mut self, w: &mut World, sid: &str, name: &str) -> Value {
        self.call(w, "iris_flow", &format!("{{\"action\":\"save\",\"session\":{},\"path\":{}}}", q(sid), q(name)))
    }

    /// End the server and wait for it: it closes its sessions and their browsers on the way out.
    fn close(self) {}
}

/// A test that fails part way still waits for its server, so nothing writes into the private root after it is removed.
impl Drop for Mcp {
    fn drop(&mut self) {
        drop(self.stdin.take());
        let _ = self.child.wait();
    }
}

fn q(s: &str) -> String {
    iris_script::pyrepr::dumps(&Value::Str(s.to_string()))
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn rows<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    match v.get(key) {
        Some(Value::List(l)) => l,
        _ => &[],
    }
}

// -- a value iris never read the field of --------------------------------------------------------------------------------

#[test]
fn a_value_whose_field_iris_never_read_reaches_no_flow_and_the_save_names_it() {
    let mut w = World::new("unread");
    let mut m = Mcp::start(&w);
    let login = w.url("/login");
    let cases = [
        ("missed", "\"verb\":\"type\",\"role\":\"textbox\",\"name\":\"Passwrod\",\"value\":\"fkMiss-pw\"", "fkMiss-pw"),
        ("batch", "\"steps\":[{\"verb\":\"type\",\"role\":\"textbox\",\"name\":\"Passwrod\",\"value\":\"fkBatch-pw\"}]", "fkBatch-pw"),
        ("ambiguous-nth", "\"verb\":\"type\",\"role\":\"textbox\",\"name\":\"Password\",\"nth\":7,\"value\":\"fkNth-pw\"", "fkNth-pw"),
        ("stale", "\"verb\":\"type\",\"ref\":\"e999\",\"value\":\"fkStale-pw\"", "fkStale-pw"),
        ("select", "\"verb\":\"select\",\"role\":\"combobox\",\"name\":\"Nothing\",\"value\":\"fkPick-pw\"", "fkPick-pw"),
    ];
    for (name, args, canary) in cases {
        let sid = m.open(&mut w, &login);
        m.act(&mut w, &sid, args);
        let saved = m.save(&mut w, &sid, &format!("{name}.json"));
        assert_eq!(text(&saved, "state"), "saved", "{name}: {saved:?}");
        assert!(!rows(&saved, "skipped").is_empty(), "{name}: a value left out is named, never dropped silently: {saved:?}");
        assert_eq!(w.places(canary), Vec::<String>::new(), "{name}");
        m.call(&mut w, "iris_close", &format!("{{\"session\":{}}}", q(&sid)));
    }
    // a named key is no secret: a press that missed is still the step it was
    let sid = m.open(&mut w, &login);
    m.act(&mut w, &sid, "\"verb\":\"press\",\"role\":\"textbox\",\"name\":\"Passwrod\",\"value\":\"Enter\"");
    m.save(&mut w, &sid, "key.json");
    assert!(w.flow_file("key.json").contains("\"Enter\""));
    // THE CONTROL: a field iris read and found ordinary keeps its text, and replays
    let sid = m.open(&mut w, &login);
    m.act(&mut w, &sid, "\"verb\":\"type\",\"role\":\"textbox\",\"name\":\"User\",\"value\":\"ordinary words\"");
    let saved = m.save(&mut w, &sid, "control.json");
    assert_eq!(rows(&saved, "skipped").len(), 0, "{saved:?}");
    assert!(w.flow_file("control.json").contains("ordinary words"));
    let sid = m.open(&mut w, &login);
    let ran = m.call(&mut w, "iris_flow", &format!("{{\"action\":\"run\",\"session\":{},\"path\":\"control.json\"}}", q(&sid)));
    assert_eq!(text(&ran, "verdict"), "acted", "{ran:?}");
    let read = m.call(&mut w, "iris_check", &format!("{{\"session\":{},\"check\":\"attr\",\"role\":\"textbox\",\"name\":\"User\",\"expected\":\"ordinary words\"}}", q(&sid)));
    assert_eq!(text(&read, "state"), "assert-ok", "{read:?}");
    m.close();
}

#[test]
fn a_check_of_a_field_iris_never_read_keeps_no_expectation() {
    let mut w = World::new("expected");
    let mut m = Mcp::start(&w);
    let at = w.url("/login");
    let sid = m.open(&mut w, &at);
    let got = m.call(&mut w, "iris_check", &format!("{{\"session\":{},\"check\":\"text\",\"role\":\"textbox\",\"name\":\"Passwrod\",\"expected\":\"fkExpect-pw\",\"deadline\":0}}", q(&sid)));
    assert_eq!(text(&got, "state"), "fail:assert", "{got:?}");
    // this answer is the caller's own expectation back at it; what matters is everything after it
    w.said.clear();
    let saved = m.save(&mut w, &sid, "expected.json");
    assert!(!rows(&saved, "skipped").is_empty(), "{saved:?}");
    assert_eq!(w.places("fkExpect-pw"), Vec::<String>::new());
    // THE CONTROL: an ordinary field read and compared keeps its expectation
    let at = w.url("/login");
    let sid = m.open(&mut w, &at);
    m.call(&mut w, "iris_check", &format!("{{\"session\":{},\"check\":\"text\",\"role\":\"textbox\",\"name\":\"User\",\"expected\":\"\",\"deadline\":0}}", q(&sid)));
    m.call(&mut w, "iris_check", &format!("{{\"session\":{},\"check\":\"text\",\"role\":\"textbox\",\"name\":\"User\",\"expected\":\"ordinary words\",\"deadline\":0}}", q(&sid)));
    m.save(&mut w, &sid, "kept.json");
    assert!(w.flow_file("kept.json").contains("ordinary words"));
    m.close();
}

// -- a prompt's answer ---------------------------------------------------------------------------------------------------

#[test]
fn a_prompt_answer_is_never_saved_and_the_save_says_so() {
    let mut w = World::new("prompt");
    let mut m = Mcp::start(&w);
    let ask = "{\"verb\":\"click\",\"role\":\"button\",\"name\":\"Ask\"}";
    for (name, canary, args) in [
        ("accept", "fkAccept-pw", vec!["\"verb\":\"dialog\",\"value\":\"accept\",\"text\":\"fkAccept-pw\"".to_string()]),
        ("dismiss", "fkDismiss-pw", vec!["\"verb\":\"dialog\",\"value\":\"dismiss\",\"text\":\"fkDismiss-pw\"".to_string()]),
        ("batch", "fkBatched-pw", vec![format!("\"steps\":[{ask},{{\"verb\":\"dialog\",\"value\":\"accept\",\"text\":\"fkBatched-pw\"}}]")]),
    ] {
        let at = w.url("/prompt");
        let sid = m.open(&mut w, &at);
        if name != "batch" {
            m.act(&mut w, &sid, "\"verb\":\"click\",\"role\":\"button\",\"name\":\"Ask\"");
        }
        for a in args {
            let got = m.act(&mut w, &sid, &a);
            assert_eq!(text(&got, "state"), "acted", "{name}: {got:?}");
        }
        let saved = m.save(&mut w, &sid, &format!("{name}.json"));
        assert_eq!(w.places(canary), Vec::<String>::new(), "{name}");
        let file = w.flow_file(&format!("{name}.json"));
        assert!(!file.contains("\"text\""), "{name}: {file}");
        if name == "dismiss" {
            // the text never reached the page, so the dismissal is saved without it, and the answer says it was left out
            assert!(file.contains("\"dismiss\"") && text(&saved, "reason").contains("not saved"), "{saved:?}");
        } else {
            assert!(rows(&saved, "skipped").iter().any(|s| text(s, "verb") == "dialog" && text(s, "state") == "refused:credential-step"), "{name}: {saved:?}");
        }
        m.call(&mut w, "iris_close", &format!("{{\"session\":{}}}", q(&sid)));
    }
    // A HAND-WRITTEN flow that holds `text` still runs
    let flow = "{\"format\":3,\"header\":null,\"steps\":[{\"kind\":\"act\",\"verb\":\"click\",\"locator\":{\"role\":\"button\",\"name\":\"Ask\",\"nth\":null},\"value\":null,\"fast\":false},{\"kind\":\"dialog\",\"answer\":\"accept\",\"text\":\"five5\"}]}";
    std::fs::write(w.root.join("config/iris/flows/hand.json"), flow).unwrap();
    let at = w.url("/prompt");
    let sid = m.open(&mut w, &at);
    let ran = m.call(&mut w, "iris_flow", &format!("{{\"action\":\"run\",\"session\":{},\"path\":\"hand.json\"}}", q(&sid)));
    assert_eq!(text(&ran, "verdict"), "acted", "{ran:?}");
    let got = m.call(&mut w, "iris_check", &format!("{{\"session\":{},\"check\":\"visible\",\"role\":\"button\",\"name\":\"got 5\"}}", q(&sid)));
    assert_eq!(text(&got, "state"), "assert-ok", "{got:?}");
    // ... and one that holds a placeholder there is refused before anything is dispatched
    std::fs::write(w.root.join("config/iris/flows/placeholder.json"), flow.replace("five5", "{{pass}}")).unwrap();
    let at = w.url("/prompt");
    let sid = m.open(&mut w, &at);
    let ran = m.call(&mut w, "iris_flow", &format!("{{\"action\":\"run\",\"session\":{},\"path\":\"placeholder.json\"}}", q(&sid)));
    assert_eq!(text(&ran, "state"), "refused:unsubstituted", "{ran:?}");
    let got = m.call(&mut w, "iris_check", &format!("{{\"session\":{},\"check\":\"visible\",\"role\":\"button\",\"name\":\"idle\"}}", q(&sid)));
    assert_eq!(text(&got, "state"), "assert-ok", "nothing was dispatched: {got:?}");
    m.close();
}

// -- a screenplay's own typing -------------------------------------------------------------------------------------------

/// `iris record` of one `type` at the textbox `field` of `page`, then a `navigate` to the ordinary page: `(the answer, the sidecar)`.
fn film(w: &mut World, tag: &str, page: &str, field: &str, value: &str) -> (Value, Value) {
    let sp = format!(
        "{{\"format\":3,\"header\":{{\"record\":{{\"width\":640,\"height\":400,\"fps\":30}}}},\"steps\":[{{\"kind\":\"act\",\"verb\":\"type\",\"locator\":{{\"role\":\"textbox\",\"name\":\"{field}\",\"nth\":null}},\"value\":{},\"dwell\":1.0}},{{\"kind\":\"navigate\",\"url\":{},\"dwell\":2.0}}]}}",
        q(value),
        q(&w.url("/plain"))
    );
    let sp = w.write_input(&format!("{tag}.json"), &sp);
    let url = w.url(page);
    let (code, out) = w.cli(&["record", &sp, "--url", &url, "--out", &format!("{tag}.mp4"), "--json"]);
    let res = iris_state::json::loads(out.as_bytes()).unwrap_or_else(|_| panic!("{out}"));
    assert_eq!((code, text(&res, "state"), text(&res, "verdict")), (0, "recorded", "acted"), "{out}");
    let sidecar = std::fs::read(res.get("sidecar").and_then(Value::as_str).expect("a sidecar")).unwrap();
    (res, iris_state::json::loads(&sidecar).expect("sidecar JSON"))
}

fn shield_gaps(sidecar: &Value) -> Vec<Value> {
    sidecar.get("timeline").map_or_else(Vec::new, |t| rows(t, "film_gaps").iter().filter(|g| text(g, "why") == "shield").cloned().collect())
}

fn shielded_frames(sidecar: &Value) -> i64 {
    match sidecar.get("film").and_then(|f| f.get("shielded_frames")) {
        Some(Value::Int(n)) => *n,
        other => panic!("no shielded_frames: {other:?}"),
    }
}

#[test]
fn a_screenplay_typing_into_a_password_field_films_behind_the_shield_until_a_new_document() {
    let mut w = World::new("film");
    let (_, sidecar) = film(&mut w, "secret", "/reveal", "Password", "fkFilm-pw");
    let gaps = shield_gaps(&sidecar);
    assert!(shielded_frames(&sidecar) > 0 && !gaps.is_empty(), "no shield rose: {gaps:?}");
    // the film is not blind for the rest of the take: the navigate's new document lifts it
    let end = |v: &Value, k: &str| match v.get(k) {
        Some(Value::Float(f)) => *f,
        Some(Value::Int(n)) => *n as f64,
        _ => panic!("no {k} in {v:?}"),
    };
    let film_end = end(sidecar.get("timeline").and_then(|t| t.get("film")).expect("film"), "seconds");
    assert!(end(gaps.last().unwrap(), "t1") < film_end - 0.3, "the shield never lifted: {gaps:?} of {film_end}");
    assert_eq!(w.places("fkFilm-pw"), Vec::<String>::new());
    // THE CONTROL: ordinary typing is filmed
    let (_, sidecar) = film(&mut w, "plain", "/plain", "Nickname", "ordinary words");
    assert_eq!((shielded_frames(&sidecar), shield_gaps(&sidecar).len()), (0, 0));
}

// -- a password in a URL -------------------------------------------------------------------------------------------------

#[test]
fn a_password_in_a_url_reaches_no_answer_and_no_file_and_the_browser_still_gets_the_url() {
    let mut w = World::new("url");
    let (login, missing) = (w.url_as("ann:fkUrlA-pw", "/login"), w.url_as("ann:fk%20UrlB%40pw", "/nope"));
    let (_, out) = w.cli(&["shoot", &login, "--out", "a.png", "--json"]);
    assert!(out.contains(&w.url_as("***", "/login")), "{out}");
    let (_, out) = w.cli(&["shoot", &missing, "--json"]);
    assert!(out.contains("server answered 404"), "{out}");
    w.cli(&["shoot", &login]);
    let weird = format!("http:\\\\ann:fkUrlC-pw@127.0.0.1:{}/nope", w.port);
    w.cli(&["shoot", &weird, "--json"]);
    let token = w.url_as("fkUrlTok-pw", "/nope");
    w.cli(&["shoot", &token, "--json"]);
    let sp = w.write_input("sp.json", &format!("{{\"format\":3,\"header\":{{\"record\":{{\"width\":320,\"height\":200}}}},\"steps\":[{{\"kind\":\"navigate\",\"url\":{}}}]}}", q(&w.url_as("ann:fkUrlNav-pw", "/plain"))));
    let rec = w.url_as("ann:fkUrlRec-pw", "/login");
    let (code, out) = w.cli(&["record", &sp, "--url", &rec, "--out", "f.mp4", "--json"]);
    assert_eq!(code, 0, "{out}");
    let mut m = Mcp::start(&w);
    let shot = format!("{{\"url\":{}}}", q(&w.url_as("ann:fkUrlMcp-pw", "/nope")));
    m.call(&mut w, "iris_shoot", &shot);
    let open = w.url_as("ann:fkUrlOpen-pw", "/login");
    let sid = m.open(&mut w, &open);
    // while the session is OPEN: the registry is on disk
    for canary in ["fkUrlOpen-pw"] {
        let registry = std::fs::read_to_string(w.root.join("state/sessions.json")).unwrap();
        assert!(!registry.contains(canary) && registry.contains("***@"), "{registry}");
    }
    m.call(&mut w, "iris_sessions", "{}");
    m.call(&mut w, "iris_check", &format!("{{\"session\":{},\"check\":\"url\",\"expected\":\"/login\",\"deadline\":0}}", q(&sid)));
    m.call(&mut w, "iris_close", &format!("{{\"session\":{}}}", q(&sid)));
    m.close();
    for canary in ["fkUrlA-pw", "fk%20UrlB%40pw", "fk UrlB@pw", "fkUrlC-pw", "fkUrlTok-pw", "fkUrlNav-pw", "fkUrlRec-pw", "fkUrlMcp-pw", "fkUrlOpen-pw"] {
        assert_eq!(w.places(canary), Vec::<String>::new(), "{canary}");
    }
    // the browser was handed the real URL (the server saw the page asked for), and a URL with no userinfo is printed as it was given
    let harmless = w.url("/nope?mail=a@b.test");
    let (_, out) = w.cli(&["shoot", &harmless, "--json"]);
    assert!(out.contains(&harmless), "{out}");
}

// -- the film after the shield lifts ---------------------------------------------------------------------------------------

/// `(frames, solid green frames, the last green one)` of the film `name` under the artifact root, decoded by Chrome's own player.
fn decoded(w: &mut World, m: &mut Mcp, name: &str) -> (i64, i64, i64) {
    let at = w.url(&format!("/decode?f={name}"));
    let sid = m.open(w, &at);
    let got = m.call(w, "iris_wait", &format!("{{\"session\":{},\"until\":\"visible\",\"role\":\"button\",\"name\":\"decoded\",\"name_mode\":\"prefix\",\"timeout\":60}}", q(&sid)));
    let seen = m.call(w, "iris_observe", &format!("{{\"session\":{}}}", q(&sid)));
    let listing = format!("{seen:?}");
    let tail = listing.split("decoded ").nth(1).unwrap_or_else(|| panic!("the film was not decoded: {got:?} {listing}"));
    let numbers: Vec<i64> = tail.split(|c: char| c != '-' && !c.is_ascii_digit()).filter(|t| !t.is_empty()).take(3).map(|t| t.parse().unwrap()).collect();
    m.call(w, "iris_close", &format!("{{\"session\":{}}}", q(&sid)));
    println!("{name}: frames {} green {} last green {}", numbers[0], numbers[1], numbers[2]);
    (numbers[0], numbers[1], numbers[2])
}

#[test]
fn a_recorded_login_ends_on_the_static_page_that_loaded_behind_the_shield() {
    let mut w = World::new("after-record");
    let steps = "{\"kind\":\"act\",\"verb\":\"type\",\"locator\":{\"role\":\"textbox\",\"name\":\"User\",\"nth\":null},\"value\":\"ann\",\"dwell\":0.3},\
{\"kind\":\"act\",\"verb\":\"type\",\"locator\":{\"role\":\"textbox\",\"name\":\"Password\",\"nth\":null},\"value\":\"fkAfter-pw\",\"dwell\":0.3},\
{\"kind\":\"act\",\"verb\":\"click\",\"locator\":{\"role\":\"button\",\"name\":\"Log in\",\"nth\":null},\"value\":null,\"dwell\":0.5},{\"kind\":\"pause\",\"seconds\":4}";
    let sp = w.write_input("demo.json", &format!("{{\"format\":3,\"header\":{{\"record\":{{\"width\":640,\"height\":400,\"fps\":30}}}},\"steps\":[{steps}]}}"));
    let url = w.url("/demo");
    for flags in [&[][..], &["--no-direction"][..]] {
        let mut args = vec!["record", sp.as_str(), "--url", url.as_str(), "--out", "demo.mp4", "--json"];
        args.extend_from_slice(flags);
        let (code, out) = w.cli(&args);
        assert_eq!(code, 0, "{out}");
        let mut m = Mcp::start(&w);
        let (frames, green, last) = decoded(&mut w, &mut m, "demo.mp4");
        assert!(green >= 10 && last == frames - 1, "{flags:?}: the film does not end on the page that loaded: frames {frames}, green {green}, last green {last}");
        m.close();
    }
    assert_eq!(w.places("fkAfter-pw"), Vec::<String>::new());
}

#[test]
fn a_live_take_of_a_login_shows_the_static_page_that_loaded_behind_the_shield() {
    let mut w = World::new("after-live");
    let mut m = Mcp::start_with(&w, &[("IRIS_LIVE_RECORDING", "1")]);
    // the agent thinks for a while after the click, or holds on the page with `iris_pause`; either way the film ends on the page
    for (out, pause) in [("think.mp4", false), ("pause.mp4", true)] {
        let at = w.url("/demo");
        let sid = m.open(&mut w, &at);
        let started = m.call(&mut w, "iris_record_start", &format!("{{\"session\":{},\"out\":\"{out}\"}}", q(&sid)));
        assert_eq!(text(&started, "state"), "take-started", "{started:?}");
        let got = m.act(&mut w, &sid, "\"verb\":\"type\",\"role\":\"textbox\",\"name\":\"Password\",\"value\":\"fkLive-pw\"");
        assert_eq!(text(&got, "state"), "acted", "{got:?}");
        let got = m.act(&mut w, &sid, "\"verb\":\"click\",\"role\":\"button\",\"name\":\"Log in\"");
        assert_eq!(text(&got, "state"), "acted", "{got:?}");
        if pause {
            m.call(&mut w, "iris_pause", &format!("{{\"session\":{},\"seconds\":4}}", q(&sid)));
        } else {
            std::thread::sleep(std::time::Duration::from_secs(4));
        }
        let stopped = m.call(&mut w, "iris_record_stop", &format!("{{\"session\":{}}}", q(&sid)));
        m.call(&mut w, "iris_close", &format!("{{\"session\":{}}}", q(&sid)));
        assert!(w.root.join("artifacts").join(out).exists(), "no film: {stopped:?}");
        let (frames, green, last) = decoded(&mut w, &mut m, out);
        assert!(green >= 5 && last == frames - 1, "{out}: the live film does not end on the page that loaded: frames {frames}, green {green}, last green {last}");
    }
    m.close();
    assert_eq!(w.places("fkLive-pw"), Vec::<String>::new());
}

// -- a URL's userinfo is masked where it stands, and nothing else moves ------------------------------------------------------

#[test]
fn a_url_password_written_with_raw_characters_is_masked_in_full() {
    let mut w = World::new("raw");
    for tail in ["Secre/tAA11", "Secre#tBB22", "Secre?tCC33", "Secre\\tEE55", "Secre t/GG77", "/tHH88", "Sec<retII99", "Sec\",retJJ10"] {
        let url = w.url_as(&format!("user:{tail}"), "/nope");
        for json in [&["--json"][..], &[][..]] {
            let mut args = vec!["shoot", url.as_str()];
            args.extend_from_slice(json);
            let (_, out) = w.cli(&args);
            let secret = tail.split_once(['/', '#', '?', '\\']).map_or(tail, |(_, b)| b);
            assert_eq!(w.places(secret), Vec::<String>::new(), "{tail} {json:?}: {out}");
        }
    }
}

#[test]
fn a_url_password_changes_no_word_path_name_or_evidence() {
    let mut w = World::new("words");
    let url = w.url_as("user:pass", "/login");
    let (code, out) = w.cli(&["shoot", &url, "--out", "pass-shot.png"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("verdict          pass\n") && out.contains("pass-shot.png") && !out.contains("user:pass"), "{out}");
    let url = w.url("/redir");
    let (_, out) = w.cli(&["shoot", &url, "--json"]);
    assert!(out.contains("console.error: cart exploded at checkout"), "a redirect's userinfo took the evidence out: {out}");
    assert!(!out.contains("cart%20exploded%20at%20checkout@"), "{out}");
    let mut m = Mcp::start(&w);
    let at = w.url("/hook");
    let sid = m.open(&mut w, &at);
    m.act(&mut w, &sid, "\"verb\":\"type\",\"role\":\"textbox\",\"name\":\"Webhook URL\",\"value\":\"https://bot:password@hooks.example.com/x\"");
    let at = w.url_as("ann:Password", "/names");
    let other = m.open(&mut w, &at);
    for name in ["Password", "Show password"] {
        let role = if name == "Password" { "textbox" } else { "button" };
        let got = m.call(&mut w, "iris_check", &format!("{{\"session\":{},\"check\":\"visible\",\"role\":\"{role}\",\"name\":\"{name}\"}}", q(&other)));
        assert_eq!(text(&got, "state"), "assert-ok", "{got:?}");
    }
    let seen = m.call(&mut w, "iris_observe", &format!("{{\"session\":{}}}", q(&other)));
    assert!(!format!("{seen:?}").contains("[redacted]") && format!("{seen:?}").contains("Show password"), "{seen:?}");
    m.close();
}

#[test]
fn a_session_on_a_url_with_a_password_saves_and_replays_what_was_typed_verbatim() {
    let mut w = World::new("verbatim");
    let mut m = Mcp::start(&w);
    let at = w.url_as("admin:admin", "/admin");
    let sid = m.open(&mut w, &at);
    m.act(&mut w, &sid, "\"verb\":\"click\",\"role\":\"button\",\"name\":\"Admin panel\"");
    m.act(&mut w, &sid, "\"verb\":\"type\",\"role\":\"textbox\",\"name\":\"Role\",\"value\":\"admin\"");
    let saved = m.save(&mut w, &sid, "admin.json");
    assert_eq!(rows(&saved, "skipped").len(), 0, "{saved:?}");
    let file = w.flow_file("admin.json");
    assert!(file.contains("\"Admin panel\"") && file.contains("\"admin\"") && !file.contains("[redacted]"), "{file}");
    let sid = m.open(&mut w, &at);
    let ran = m.call(&mut w, "iris_flow", &format!("{{\"action\":\"run\",\"session\":{},\"path\":\"admin.json\"}}", q(&sid)));
    assert_eq!(text(&ran, "verdict"), "acted", "{ran:?}");
    // a URL typed into an ordinary field is the caller's text
    let hook = "https://bot:password@hooks.example.com/x";
    let at = w.url("/hook");
    let sid = m.open(&mut w, &at);
    m.act(&mut w, &sid, &format!("\"verb\":\"type\",\"role\":\"textbox\",\"name\":\"Webhook URL\",\"value\":{}", q(hook)));
    let saved = m.save(&mut w, &sid, "hook.json");
    assert_eq!(rows(&saved, "skipped").len(), 0, "{saved:?}");
    assert!(w.flow_file("hook.json").contains(hook), "{}", w.flow_file("hook.json"));
    let at = w.url("/hook");
    let sid = m.open(&mut w, &at);
    let ran = m.call(&mut w, "iris_flow", &format!("{{\"action\":\"run\",\"session\":{},\"path\":\"hook.json\"}}", q(&sid)));
    assert_eq!(text(&ran, "verdict"), "acted", "{ran:?}");
    let got = m.call(&mut w, "iris_check", &format!("{{\"session\":{},\"check\":\"attr\",\"role\":\"textbox\",\"name\":\"Webhook URL\",\"expected\":{}}}", q(&sid), q(hook)));
    assert_eq!(text(&got, "state"), "assert-ok", "{got:?}");
    m.close();
}

// -- a password iris already knows ------------------------------------------------------------------------------------------

#[test]
fn a_step_holding_a_password_the_session_typed_is_left_out_of_the_flow_and_named() {
    let mut w = World::new("known");
    let mut m = Mcp::start(&w);
    let at = w.url("/echo");
    let sid = m.open(&mut w, &at);
    let secret = "fkKnown-Zq7731";
    let user = |v: &str| format!("\"verb\":\"type\",\"role\":\"textbox\",\"name\":\"User\",\"value\":{}", q(v));
    // the slip: the wrong field first, before iris knows it is a password
    m.act(&mut w, &sid, &user(secret));
    m.act(&mut w, &sid, &user("ann"));
    m.act(&mut w, &sid, &format!("\"verb\":\"type\",\"role\":\"textbox\",\"name\":\"Password\",\"value\":{}", q(secret)));
    m.act(&mut w, &sid, &user(&format!("{secret} and more")));
    for check in [
        format!("\"check\":\"text\",\"role\":\"button\",\"name\":\"echo:\",\"name_mode\":\"prefix\",\"expected\":{}", q(secret)),
        format!("\"check\":\"url\",\"expected\":{},\"deadline\":0", q(&secret.to_uppercase())),
    ] {
        m.call(&mut w, "iris_check", &format!("{{\"session\":{},{check}}}", q(&sid)));
    }
    m.act(&mut w, &sid, &format!("\"verb\":\"click\",\"role\":\"button\",\"name\":{}", q(&format!("echo:{secret}"))));
    m.call(&mut w, "iris_wait", &format!("{{\"session\":{},\"until\":\"url\",\"url\":{},\"timeout\":0}}", q(&sid), q(&format!("/x?t={secret}"))));
    w.said.clear();
    let saved = m.save(&mut w, &sid, "known.json");
    assert_eq!(w.places(secret), Vec::<String>::new(), "{}", w.flow_file("known.json"));
    let skipped = rows(&saved, "skipped");
    assert!(skipped.len() >= 6 && skipped.iter().all(|s| text(s, "state") == "refused:credential-step"), "{saved:?}");
    assert!(w.flow_file("known.json").contains("\"ann\""), "ordinary text is kept: {}", w.flow_file("known.json"));
    m.close();
}

#[test]
fn only_a_step_that_would_be_written_is_named_and_a_short_password_takes_only_whole_words() {
    let mut w = World::new("short");
    let mut m = Mcp::start(&w);
    let type_in = |field: &str, v: &str| format!("\"verb\":\"type\",\"role\":\"textbox\",\"name\":\"{field}\",\"value\":{}", q(v));
    // the password is also in the address the session opened on: the `open` is no step of a flow, so it is not named
    let at = w.url("/drag?test");
    let sid = m.open(&mut w, &at);
    m.act(&mut w, &sid, &type_in("Password", "test"));
    m.act(&mut w, &sid, &type_in("User", "test"));
    m.act(&mut w, &sid, &type_in("User", "contest"));
    m.act(&mut w, &sid, "\"verb\":\"click\",\"role\":\"button\",\"name\":\"Latest orders\"");
    let saved = m.save(&mut w, &sid, "short.json");
    let named: Vec<(&str, &str)> = rows(&saved, "skipped").iter().map(|r| (text(r, "verb"), text(r, "state"))).collect();
    // the typing into the password field itself, and the field that holds the password as its whole value
    assert_eq!(named, [("type", "refused:credential-step"), ("type", "refused:credential-step")], "{saved:?}");
    let file = w.flow_file("short.json");
    assert!(file.contains("\"contest\"") && file.contains("Latest orders") && !file.contains("\"test\""), "{file}");
    // one key pressed into a password field takes out no step that merely holds that letter
    let at = w.url("/drag");
    let sid = m.open(&mut w, &at);
    m.act(&mut w, &sid, "\"verb\":\"press\",\"role\":\"textbox\",\"name\":\"Password\",\"value\":\"a\"");
    m.act(&mut w, &sid, &type_in("User", "pay a bill"));
    let saved = m.save(&mut w, &sid, "letter.json");
    assert!(w.flow_file("letter.json").contains("pay a bill"), "{saved:?}");
    // a drag's destination is checked like a name
    let at = w.url("/drag");
    let sid = m.open(&mut w, &at);
    m.act(&mut w, &sid, "\"verb\":\"drag\",\"role\":\"button\",\"name\":\"Admin panel\",\"to\":{\"role\":\"button\",\"name\":\"fkDrag-Zq9\"}");
    m.act(&mut w, &sid, &type_in("Password", "fkDrag-Zq9"));
    w.said.clear();
    let saved = m.save(&mut w, &sid, "drag.json");
    assert_eq!(w.places("fkDrag-Zq9"), Vec::<String>::new(), "{}", w.flow_file("drag.json"));
    assert!(rows(&saved, "skipped").iter().any(|r| text(r, "verb") == "drag"), "{saved:?}");
    m.close();
}

#[test]
fn a_long_userinfo_is_masked_before_anything_is_cut() {
    let mut w = World::new("long");
    let token = format!("fkLongTok{}", "k".repeat(400));
    let password = format!("fkLongPw{}", "p".repeat(400));
    for userinfo in [token.clone(), format!("user:{password}")] {
        let at = w.url_as(&userinfo, "/noisy");
        let (_, out) = w.cli(&["shoot", &at, "--json"]);
        assert!(out.contains("noisy page") && out.contains("/missing.png"), "{out}");
        w.cli(&["shoot", &at]);
        let mut m = Mcp::start(&w);
        m.call(&mut w, "iris_shoot", &format!("{{\"url\":{}}}", q(&at)));
        let sid = m.open(&mut w, &at);
        m.call(&mut w, "iris_check", &format!("{{\"session\":{},\"check\":\"console_clean\"}}", q(&sid)));
        m.call(&mut w, "iris_check", &format!("{{\"session\":{},\"check\":\"network_ok\"}}", q(&sid)));
        m.act(&mut w, &sid, "\"verb\":\"click\",\"role\":\"heading\",\"name\":\"Noisy\"");
        m.close();
    }
    for canary in ["fkLongTok", "fkLongPw", "kkkkkkkkkkkk", "pppppppppppp"] {
        assert_eq!(w.places(canary), Vec::<String>::new(), "{canary}");
    }
}

#[test]
fn a_bundler_source_name_is_printed_as_the_browser_reports_it() {
    let mut w = World::new("bundled");
    let at = w.url("/bundled");
    let (_, out) = w.cli(&["shoot", &at, "--json"]);
    assert!(out.contains("[source: webpack-internal:///(app-pages-browser)/./node_modules/@mui/material/Button.js]"), "{out}");
}

#[test]
fn a_url_given_as_a_name_is_masked_where_it_is_echoed() {
    let mut w = World::new("named");
    let at = w.url_as("ann:fkNamed-pw", "/login");
    for verb in ["sweep", "serve", "down"] {
        w.cli(&[verb, &at, "--json"]);
        w.cli(&[verb, &at]);
    }
    w.cli(&["snap", "--session", &at, "--json"]);
    let mut m = Mcp::start(&w);
    for (tool, key) in [("iris_sweep", "repo"), ("iris_serve", "repo"), ("iris_observe", "session")] {
        m.call(&mut w, tool, &format!("{{\"{key}\":{}}}", q(&at)));
    }
    m.close();
    assert_eq!(w.places("fkNamed-pw"), Vec::<String>::new());
}

/// A password with a space or a raw `/` in it, quoted back in an error about something else: no reading of the sentence would find its end.
#[test]
fn a_url_the_caller_handed_is_masked_wherever_an_error_quotes_it_back() {
    let mut w = World::new("quoted");
    for tail in ["fkQuoted pw", "fkQuo/tedpw"] {
        let at = w.url_as(&format!("ann:{tail}"), "/login");
        let joined = format!("--url={at}");
        w.cli(&["prove", "--json", &at]);
        w.cli(&["shoot", "http://127.0.0.1:1/", &at]);
        w.cli(&["prove", &joined, "--json", &at]);
        for verb in ["sweep", "serve", "down"] {
            w.cli(&[verb, &at, "--json"]);
        }
        let mut m = Mcp::start(&w);
        for (tool, args) in [("iris_sweep", format!("{{\"repo\":{}}}", q(&at))), ("iris_shoot", format!("{{\"url\":{},\"width\":{}}}", q(&at), q(&at))), ("iris_serve", format!("{{\"repo\":{}}}", q(&at)))] {
            m.call(&mut w, tool, &args);
        }
        m.close();
    }
    for canary in ["fkQuoted pw", "tedpw"] {
        assert_eq!(w.places(canary), Vec::<String>::new(), "{canary}");
    }
}

#[test]
fn a_missed_wheel_is_not_a_withheld_password_and_a_missed_character_is() {
    let mut w = World::new("wheel");
    let mut m = Mcp::start(&w);
    let at = w.url("/login");
    let sid = m.open(&mut w, &at);
    m.act(&mut w, &sid, "\"verb\":\"wheel\",\"role\":\"textbox\",\"name\":\"Passwrod\",\"value\":\"120\"");
    m.act(&mut w, &sid, "\"verb\":\"press\",\"role\":\"textbox\",\"name\":\"Passwrod\",\"value\":\"Q\"");
    let saved = m.save(&mut w, &sid, "wheel.json");
    let state = |verb: &str| rows(&saved, "skipped").iter().filter(|s| text(s, "verb") == verb).map(|s| text(s, "state").to_string()).collect::<Vec<_>>();
    assert_eq!(state("press"), ["refused:credential-step"], "{saved:?}");
    assert!(!state("wheel").contains(&"refused:credential-step".to_string()), "{saved:?}");
    m.close();
}

// -- leading runs of a typed password, in every answer that quotes what the page wrote ------------------------------------------

/// The canary; its first four characters are the shortest leading run the page-text rule takes wherever it stands, so an answer that holds none of them holds no run of four or more.
const RUN_PW: &str = "zqxjkvbwm1234";
const RUN: &str = "zqxj";

/// Is the shortest run anywhere in this answer, in any case?
fn holds_run(answer: &Value) -> bool {
    format!("{answer:?}").to_ascii_lowercase().contains(RUN)
}

/// Note the door whose answer holds a run; every door is asked before any is judged, so a failure names all of them.
fn note(leaks: &mut Vec<String>, door: &str, answer: &Value) {
    if holds_run(answer) {
        leaks.push(door.to_string());
    }
}

/// Type the canary into the password box of the page at `path`, on a session opened with `extra`.
fn typed_session(m: &mut Mcp, w: &mut World, path: &str, extra: &str) -> (String, Value) {
    let at = w.url(path);
    let opened = m.call(w, "iris_open", &format!("{{\"url\":{},\"ttl\":120{extra}}}", q(&at)));
    let sid = text(&opened, "session").to_string();
    m.call(w, "iris_observe", &format!("{{\"session\":{}}}", q(&sid)));
    let typed = m.act(w, &sid, &format!("\"verb\":\"type\",\"role\":\"textbox\",\"name\":\"Password\",\"value\":{}", q(RUN_PW)));
    (sid, typed)
}

fn ask(m: &mut Mcp, w: &mut World, sid: &str, tool: &str, rest: &str) -> Value {
    let sep = if rest.is_empty() { "" } else { "," };
    m.call(w, tool, &format!("{{\"session\":{}{sep}{rest}}}", q(sid)))
}

#[test]
fn a_console_record_holding_a_run_of_a_typed_password_is_quoted_without_it_by_every_door() {
    let mut w = World::new("runs-console");
    let mut m = Mcp::start(&w);
    let mut leaks = Vec::new();
    for path in ["/leaky", "/late"] {
        let (sid, typed) = typed_session(&mut m, &mut w, path, "");
        assert!(!rows(&typed, "console_errors").is_empty(), "{path}: the page logged: {typed:?}");
        note(&mut leaks, &format!("{path}: the typing step"), &typed);
        let check = ask(&mut m, &mut w, &sid, "iris_check", "\"check\":\"console_clean\"");
        assert_eq!(text(&check, "state"), "fail:assert", "{check:?}");
        let logged = rows(&typed, "console_errors").len() as i64;
        assert_eq!(check.get("actual"), Some(&Value::Int(logged)), "{path}: the count does not move: {check:?}");
        assert!(text(&check, "reason").starts_with(&format!("{logged} console error(s): console.error: ")), "{path}: iris's own words stand: {check:?}");
        note(&mut leaks, &format!("{path}: check console_clean"), &check);
        let waited = ask(&mut m, &mut w, &sid, "iris_wait", "\"until\":\"console_clean\",\"timeout\":0.5");
        note(&mut leaks, &format!("{path}: wait console_clean"), &waited);
    }
    // A LATER STEP'S OWN RECORD (the click that logs again) is page text too, and so is a flow's check of it
    let (sid, _) = typed_session(&mut m, &mut w, "/leaky", "");
    let clicked = ask(&mut m, &mut w, &sid, "iris_act", "\"verb\":\"click\",\"role\":\"button\",\"name\":\"Log\"");
    assert!(format!("{clicked:?}").contains("again "), "{clicked:?}");
    note(&mut leaks, "a later step's console_errors", &clicked);
    assert_eq!(leaks, Vec::<String>::new());
    m.close();
    assert_eq!(w.places(RUN_PW), Vec::<String>::new());
}

#[test]
fn a_quoted_element_text_value_dialog_and_tab_title_hold_no_run_of_a_typed_password() {
    let mut w = World::new("runs-doors");
    let mut m = Mcp::start(&w);
    let (sid, _) = typed_session(&mut m, &mut w, "/leaky", ",\"keep_tabs\":true");
    let mut leaks = Vec::new();
    let read = ask(&mut m, &mut w, &sid, "iris_check", "\"check\":\"text\",\"role\":\"button\",\"name\":\"Echo\",\"expected\":\"nothing\"");
    assert_eq!(text(&read, "state"), "fail:assert", "{read:?}");
    note(&mut leaks, "check text", &read);
    let value = ask(&mut m, &mut w, &sid, "iris_check", "\"check\":\"attr\",\"role\":\"textbox\",\"name\":\"Mirror\",\"expected\":\"nothing\"");
    assert_eq!(text(&value, "state"), "fail:assert", "{value:?}");
    assert!(text(&value, "actual").starts_with("so far "), "{value:?}");
    note(&mut leaks, "check attr", &value);
    let waited = ask(&mut m, &mut w, &sid, "iris_wait", "\"until\":\"text\",\"role\":\"button\",\"name\":\"Echo\",\"expected\":\"nothing\",\"timeout\":0.5");
    note(&mut leaks, "wait text", &waited);
    let asked = ask(&mut m, &mut w, &sid, "iris_act", "\"verb\":\"click\",\"role\":\"button\",\"name\":\"Ask\"");
    assert!(format!("{asked:?}").contains("asking "), "the dialog was raised: {asked:?}");
    note(&mut leaks, "the step that raised an alert", &asked);
    // a confirm is HELD: the step, the refusal of the next verb and the answer to it all quote the message
    let held = ask(&mut m, &mut w, &sid, "iris_act", "\"verb\":\"click\",\"role\":\"button\",\"name\":\"Confirm\"");
    assert!(format!("{held:?}").contains("sure "), "{held:?}");
    note(&mut leaks, "the step that raised a confirm", &held);
    let refused = ask(&mut m, &mut w, &sid, "iris_observe", "");
    assert!(format!("{refused:?}").contains("sure "), "{refused:?}");
    note(&mut leaks, "the refusal while it is open", &refused);
    let listed = ask(&mut m, &mut w, &sid, "iris_tabs", "");
    note(&mut leaks, "tabs with a dialog open", &listed);
    let answered = ask(&mut m, &mut w, &sid, "iris_act", "\"verb\":\"dialog\",\"value\":\"dismiss\"");
    assert_eq!(text(&answered, "state"), "acted", "{answered:?}");
    note(&mut leaks, "the dialog verb", &answered);
    let opened = ask(&mut m, &mut w, &sid, "iris_act", "\"verb\":\"click\",\"role\":\"button\",\"name\":\"Open\"");
    note(&mut leaks, "the step that opened a tab", &opened);
    let listed = ask(&mut m, &mut w, &sid, "iris_tabs", "");
    assert!(format!("{listed:?}").contains("child "), "the tab is listed with its title: {listed:?}");
    note(&mut leaks, "tabs", &listed);
    let shouted = ask(&mut m, &mut w, &sid, "iris_act", "\"verb\":\"click\",\"role\":\"button\",\"name\":\"Shout\"");
    assert!(format!("{shouted:?}").contains("shout "), "the new tab's dialog is quoted: {shouted:?}");
    note(&mut leaks, "a new tab's dialog", &shouted);
    let listed = ask(&mut m, &mut w, &sid, "iris_tabs", "");
    note(&mut leaks, "tabs after a tab's dialog", &listed);
    assert_eq!(leaks, Vec::<String>::new());
    assert!(text(&read, "reason").contains("reads 'painted [redacted]'"), "the rest of the page's text stands: {read:?}");
    m.close();
    assert_eq!(w.places(RUN_PW), Vec::<String>::new());
}

#[test]
fn a_verify_whose_after_flow_types_a_password_quotes_no_run_of_it() {
    let mut w = World::new("runs-verify");
    let flow = format!(
        "{{\"format\":3,\"header\":{{}},\"steps\":[{{\"kind\":\"act\",\"verb\":\"type\",\"locator\":{{\"role\":\"textbox\",\"name\":\"Password\",\"nth\":null}},\"value\":{}}},\
{{\"kind\":\"act\",\"verb\":\"click\",\"locator\":{{\"role\":\"button\",\"name\":\"Ask\",\"nth\":null}},\"value\":null}},{{\"kind\":\"check\",\"check\":\"console_clean\"}}]}}",
        q(RUN_PW)
    );
    std::fs::write(w.root.join("config/iris/flows/type.json"), flow).unwrap();
    // a profile over the test's own server, which is already listening
    let profiles = w.root.join("config/iris/profiles");
    std::fs::create_dir_all(&profiles).unwrap();
    std::fs::set_permissions(&profiles, std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = profiles.join("leak.json");
    std::fs::write(&file, format!("{{\"format\":2,\"name\":\"leak\",\"port\":{},\"routes\":[\"/leaky\"],\"start\":\"npx vite --port {} --strictPort\"}}", w.port, w.port)).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (_, out) = w.cli(&["verify", "leak", "/leaky", "--after", "type.json", "--contrast", "--json"]);
    let got = iris_state::json::loads(out.as_bytes()).unwrap_or_else(|_| panic!("{}", w.said));
    assert!(!rows(&got, "console_errors").is_empty(), "the page logged: {out}");
    assert!(format!("{:?}", got.get("contrast")).contains("faint "), "the faint text is one of the readings: {out}");
    let Value::Dict(items) = &got else { panic!("{out}") };
    let leaked: Vec<&str> = items.iter().filter(|(_, v)| holds_run(v)).map(|(k, _)| k.as_str()).collect();
    assert_eq!(leaked, Vec::<&str>::new(), "verify: {out}");
    let (_, plain) = w.cli(&["verify", "leak", "/leaky", "--after", "type.json"]);
    assert!(!plain.to_ascii_lowercase().contains(RUN), "verify, printed: {plain}");
    assert_eq!(w.places(RUN_PW).into_iter().filter(|p| !p.ends_with("flows/type.json")).collect::<Vec<_>>(), Vec::<String>::new());
}

#[test]
fn ordinary_logged_text_and_iris_own_words_are_not_eaten() {
    let mut w = World::new("runs-controls");
    let mut m = Mcp::start(&w);
    let at = w.url("/leaky");
    let sid = m.open(&mut w, &at);
    m.act(&mut w, &sid, "\"verb\":\"type\",\"role\":\"textbox\",\"name\":\"Password\",\"value\":\"password1\"");
    // the page's own console error, about something else, quoted as it is
    let typed = m.act(&mut w, &sid, "\"verb\":\"type\",\"role\":\"textbox\",\"name\":\"User\",\"value\":\"ordinary words\"");
    let logged = format!("{:?}", rows(&typed, "console_errors"));
    assert!(logged.contains("console.error: user says ordinary words [source: "), "an ordinary field's logged text is quoted in full: {typed:?}");
    assert!(text(&typed, "reason").contains("console error(s) appeared"), "{typed:?}");
    let boom_at = w.url("/boom");
    let bsid = m.open(&mut w, &boom_at);
    let boom = ask(&mut m, &mut w, &bsid, "iris_check", "\"check\":\"console_clean\"");
    assert_eq!(text(&boom, "reason"), format!("1 console error(s): console.error: cart exploded at checkout [source: {}]", w.url("/boom")), "{boom:?}");
    let check = ask(&mut m, &mut w, &sid, "iris_check", "\"check\":\"console_clean\"");
    let reason = text(&check, "reason");
    assert!(reason.starts_with(&format!("{} console error(s): console.error: typed so far ", check.get("actual").map_or(0, |v| if let Value::Int(n) = v { *n } else { 0 }))), "iris's own words: {check:?}");
    assert!(!reason.to_ascii_lowercase().contains("pass") && reason.contains("[source: "), "{check:?}");
    m.close();
}
