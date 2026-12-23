//! The GIF pass of `iris cut --gif` (P8-47 stage 4): `read_gif`, the network monitor, `_gif_pass` and `_gif_stage` of the frozen `iris/cut.py`.
//!
//! **A GIF is a derivative of the cut and never evidence.** The cut's own film (the bytes the recorder made, already judged by `mp4::read`) is handed to a SECOND scratch browser as a Blob; the page
//! seeks it frame by frame, draws each frame on a canvas and hands the pixels to the vendored encoder, which runs in that page and nowhere else. iris authors no encoder, no muxer and no
//! codec (I-9): [`read_gif`] below is a READER (a walk of the container's blocks, no LZW), as the frozen one is, and the GIF crates are banned by name.
//!
//! **The page is held to a contract it cannot talk its way out of**, each a named state and nothing written when it breaks:
//!
//! * the browser is network-blackholed (D-19: so is the mp4 pass; here the frozen Python did it too) and the rule is READ BACK from the running process's own command line
//!   ([`rule_in_process`]), never assumed from the list the launch was given: a launch that dropped the flag is `unverified:gif-network`;
//! * `Network.enable` is on for the scratch session and every request it asks for, and every `WebSocket` it creates (which never sends `requestWillBeSent`), is read from the evidence buffer
//!   ([`network_urls`]): anything but a `blob:`, `data:` or `about:` URL, or EXACTLY the scratch page's own address, is `left_the_page`, and a buffer that overflowed is `refused:gif-monitor-overflow`
//!   (an absence of requests that cannot be told from a lost one is not a pass);
//! * every call into the encoder carries `rgb444` (the page records the format it was really handed), and the bytes read back as a whole GIF of the asked size, frame count and delay.
//!
//! The encoder's source is NOT named here: it comes in as the text a re-hash returned (the encoder's own module reads it), so no state in this module can change which file runs.

use std::sync::Arc;
use std::time::{Duration, Instant};

use iris_cdp::log::EventData;
use iris_ritual::pagejs;
use iris_ritual::visual::b64_encode;
use iris_verdict::Value;

use super::args::{gif_film_seconds, gif_frame_count};
use super::chrome::{int_or_zero, pull_output, PassError, ScratchBrowser, World, BLACKHOLE_RULE, SLICE_BYTES};
use super::consts::GIF_FRAMES_MAX;
use super::util::{at, d, f, fv, n, printable, round_to, s};
use super::{CutFailed, CutRefused};

const PUSH_JS: &str = include_str!("../../../iris-js/assets/cut/PUSH_JS.js");
const PREPARE_JS: &str = include_str!("../../../iris-js/assets/cut/PREPARE_JS.js");
const GIFENC_LOAD_JS: &str = include_str!("../../../iris-js/assets/cut/GIFENC_LOAD_JS.js");
const GIF_JS: &str = include_str!("../../../iris-js/assets/cut/GIF_JS.js");
/// `String(location.protocol)` (`gif_pass.1.js`) and `JSON.stringify(window.__iris_gif)` (`gif_pass.2.js`).
const PROTOCOL_JS: &str = include_str!("../../../iris-js/assets/cut/gif_pass.1.js");
const STATE_JS: &str = include_str!("../../../iris-js/assets/cut/gif_pass.2.js");

/// `cut.GIF_FORMAT`: THE OPTION THAT IS PINNED IN CODE (gifenc's default `rgb565` gives a flat background a colour cast, measured: (245,246,248) came out (240,239,253)).
pub const GIF_FORMAT: &str = "rgb444";
/// `cut.GIF_COLOURS`.
pub const GIF_COLOURS: i64 = 256;
/// `cut.GIF_TIMEOUT_BASE_S`: the fixed part of the pass's limit. A `constant` seam may swap it (`cut.GIF_TIMEOUT_BASE_S=-1000.0`, `st-cli-cut-gif-pass-outlasts-its-limit`).
pub const GIF_TIMEOUT_BASE_S: f64 = 60.0;
/// `cut.GIF_TIMEOUT_PER_FRAME_S`.
pub const GIF_TIMEOUT_PER_FRAME_S: f64 = 0.75;
/// `cut.GIF_POLL_S`.
pub const GIF_POLL_S: f64 = 0.2;
/// `cut.GIF_RESOLVER_RULE`: the one host-resolver rule the scratch browser's own command line must carry.
pub const GIF_RESOLVER_RULE: &str = BLACKHOLE_RULE;
/// `cut.LOCAL_SCHEMES`.
pub const LOCAL_SCHEMES: [&str; 3] = ["blob:", "data:", "about:"];

/// The forced edits of this row's GIF cases (`IRIS_CONFORMANCE_FORCED`, a conformance build only; `iris_ritual::seam`). Each is ONE named value, and each of the four compound ones means
/// "the frame count is three (`frames = 3`: a GIF of exactly 3 frames, since the cut's own length is not the same on two runs) AND this check is swapped", exactly the pair of source edits
/// the frozen case makes in its install copy (C4).
pub const FORCED_FORMAT_CHECK: &str = "cut.gif=three-frames+format-check-fires";
pub const FORCED_READ_BACK: &str = "cut.gif=three-frames+read-back-disagrees";
pub const FORCED_LEFT_THE_PAGE: &str = "cut.gif=three-frames+left-the-page-check-fires";
pub const FORCED_EVENTS_DROPPED: &str = "cut.gif=three-frames+events-dropped-check-fires";
/// `cut.GIF_RESOLVER_RULE` swapped for another string (the launch is not given that string: only the expectation moves).
pub const FORCED_RESOLVER_RULE: &str = "cut.gif.resolver_rule=swapped";
/// What the swapped expectation reads (`"MAP * ~NOTFOUND-SWAPPED"`).
pub const SWAPPED_RULE: &str = "MAP * ~NOTFOUND-SWAPPED";

// ---------------------------------------------------------------------------
// read_gif
// ---------------------------------------------------------------------------

/// What [`read_gif`] found: a GIF's own structure, by a walk of its blocks. Never an error: `ok` false says so and `error` names why.
#[derive(Clone, Debug, PartialEq)]
pub struct GifRead {
    pub ok: bool,
    pub error: Option<String>,
    pub version: Option<String>,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub frames: i64,
    pub delays_cs: Vec<i64>,
    pub loop_count: Option<i64>,
    pub global_table: bool,
    pub local_tables: i64,
    pub trailer: bool,
    pub trailing_bytes: Option<i64>,
}

impl GifRead {
    /// The dict the frozen `read_gif` returns, key for key and in its order.
    #[must_use]
    pub fn value(&self) -> Value {
        let opt = |x: Option<i64>| x.map_or(Value::Null, n);
        d(vec![
            ("ok", Value::Bool(self.ok)),
            ("error", self.error.as_deref().map_or(Value::Null, s)),
            ("version", self.version.as_deref().map_or(Value::Null, s)),
            ("width", opt(self.width)),
            ("height", opt(self.height)),
            ("frames", n(self.frames)),
            ("delays_cs", Value::List(self.delays_cs.iter().map(|x| n(*x)).collect())),
            ("loop_count", opt(self.loop_count)),
            ("global_table", Value::Bool(self.global_table)),
            ("local_tables", n(self.local_tables)),
            ("trailer", Value::Bool(self.trailer)),
            ("trailing_bytes", opt(self.trailing_bytes)),
        ])
    }
}

fn u16_at(data: &[u8], at: usize) -> i64 {
    i64::from(u16::from_le_bytes([data[at], data[at + 1]]))
}

/// `sub_blocks(p)`: past a run of length-prefixed blocks to the byte after the zero-length one.
fn sub_blocks(data: &[u8], mut p: usize) -> Result<usize, String> {
    loop {
        if p >= data.len() {
            return Err("a block ran past the end".to_string());
        }
        let size = usize::from(data[p]);
        p += 1;
        if size == 0 {
            return Ok(p);
        }
        p += size;
    }
}

/// `read_gif(data)`: `ok` only for a GIF87a/89a header, a whole block structure, at least one frame and a trailer byte (0x3B) with nothing after it. A reader, not an encoder: no LZW is decoded.
#[must_use]
pub fn read_gif(data: &[u8]) -> GifRead {
    let mut out = GifRead {
        ok: false,
        error: None,
        version: None,
        width: None,
        height: None,
        frames: 0,
        delays_cs: Vec::new(),
        loop_count: None,
        global_table: false,
        local_tables: 0,
        trailer: false,
        trailing_bytes: None,
    };
    if data.len() < 14 || (&data[..6] != b"GIF89a" && &data[..6] != b"GIF87a") {
        out.error = Some("no GIF header".to_string());
        return out;
    }
    if let Err(why) = walk(data, &mut out) {
        out.ok = false;
        out.error = Some(format!("malformed: {why}"));
    }
    out
}

fn walk(data: &[u8], out: &mut GifRead) -> Result<(), String> {
    let n = data.len();
    out.version = Some(String::from_utf8_lossy(&data[..6]).into_owned());
    out.width = Some(u16_at(data, 6));
    out.height = Some(u16_at(data, 8));
    let flags = data[10];
    let mut pos: usize = 13;
    if flags & 0x80 != 0 {
        out.global_table = true;
        pos += 3 * (1usize << ((flags & 7) + 1));
    }
    let mut pending: Option<i64> = None;
    while pos < n {
        let b = data[pos];
        if b == 0x3B {
            out.trailer = true;
            pos += 1;
            break;
        }
        if b == 0x21 {
            if pos + 2 > n {
                return Err("a truncated extension".to_string());
            }
            let label = data[pos + 1];
            if label == 0xF9 && pos + 8 <= n && data[pos + 2] == 4 {
                pending = Some(u16_at(data, pos + 4));
            } else if label == 0xFF && pos + 3 < n && data[pos + 2] == 11 {
                let end = (pos + 14).min(n);
                let body = &data[pos + 3..end];
                if body.starts_with(b"NETSCAPE2.0") && pos + 19 <= n && data[pos + 14] == 3 && data[pos + 15] == 1 {
                    out.loop_count = Some(u16_at(data, pos + 16));
                }
            }
            pos = sub_blocks(data, pos + 2)?;
        } else if b == 0x2C {
            if pos + 10 > n {
                return Err("a truncated image descriptor".to_string());
            }
            let packed = data[pos + 9];
            pos += 10;
            if packed & 0x80 != 0 {
                out.local_tables += 1;
                pos += 3 * (1usize << ((packed & 7) + 1));
            }
            pos += 1; // the LZW minimum code size
            pos = sub_blocks(data, pos)?;
            out.frames += 1;
            out.delays_cs.push(pending.unwrap_or(0));
            pending = None;
        } else {
            return Err(format!("an unknown block 0x{b:02x} at {pos}"));
        }
    }
    out.trailing_bytes = out.trailer.then(|| (n - pos) as i64);
    out.ok = out.trailer && out.frames >= 1 && out.trailing_bytes == Some(0);
    if !out.ok && out.error.is_none() {
        out.error = Some(if !out.trailer {
            "no trailer".to_string()
        } else if out.trailing_bytes.is_some_and(|t| t != 0) {
            format!("{} bytes after the trailer", out.trailing_bytes.unwrap_or(0))
        } else {
            "no frame".to_string()
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// the network monitor
// ---------------------------------------------------------------------------

/// `_is_local_url(url, page_uri)`: true for a request that stays inside the scratch target: a `blob:`, `data:` or `about:` URL, or EXACTLY the scratch page's own `file:` address. Any other `file:` URL
/// (a directory, a secret, the take) is not local: the page has no business reading the filesystem. A URL that is not text is never local.
#[must_use]
pub fn is_local_url(url: &Value, page_uri: Option<&str>) -> bool {
    let Value::Str(u) = url else { return false };
    if page_uri.is_some_and(|p| p == u) {
        return true;
    }
    let lower = iris_verdict::pystr::lower(u);
    LOCAL_SCHEMES.iter().any(|sch| lower.starts_with(sch))
}

/// `network_urls(events)`: every address the scratch session asked for, from the buffered events: each `Network.requestWillBeSent` request URL AND each `Network.webSocketCreated` URL (a WebSocket never
/// emits `requestWillBeSent`). A URL that is not text is kept as the empty string, which is never local. A Worker's own requests are not seen (no auto-attach); the resolver rule is browser-wide, so they
/// are blackholed all the same.
#[must_use]
pub fn network_urls(events: &[Value]) -> Vec<String> {
    let mut urls = Vec::new();
    for ev in events {
        if !matches!(ev, Value::Dict(_)) {
            continue;
        }
        let Some(params @ Value::Dict(_)) = ev.get("params") else { continue };
        let url = match ev.get("method").and_then(Value::as_str) {
            Some("Network.requestWillBeSent") => params.get("request").filter(|r| matches!(r, Value::Dict(_))).and_then(|r| r.get("url")),
            Some("Network.webSocketCreated") => params.get("url"),
            _ => continue,
        };
        urls.push(match url {
            Some(Value::Str(u)) => u.clone(),
            _ => String::new(),
        });
    }
    urls
}

/// An evidence event as the dict `network_urls` reads (`{method, params}`).
fn event_value(e: &Arc<EventData>) -> Value {
    d(vec![("method", s(&e.method)), ("params", e.params.clone())])
}

/// `resolver_rules_in(cmdline)`: the value of every `--host-resolver-rules=` in a process's `/proc/<pid>/cmdline` bytes, as a list of text (empty when there is none). Chrome rewrites its command line into ONE
/// space-joined entry (measured: the flag is followed by the start URL, `about:blank`), so the value is read as a rule list: comma-separated rules, a `MAP` rule being three words and an `EXCLUDE` rule two.
/// Words left over after the LAST rule are dropped only when it is exactly one that is not a rule keyword (the positional start URL); anything else stays in the value and so makes it unequal. Exact, not a
/// substring: `MAP * ~NOTFOUND, EXCLUDE *` and a second, later flag are both seen as what they are.
#[must_use]
pub fn resolver_rules_in(cmdline: &[u8]) -> Vec<String> {
    let replaced: Vec<u8> = cmdline.iter().map(|b| if *b == 0 { b' ' } else { *b }).collect();
    let text = String::from_utf8_lossy(&replaced).into_owned();
    let flag = "--host-resolver-rules=";
    let mut values = Vec::new();
    let mut from = 0usize;
    while let Some(rel) = text[from..].find(flag) {
        let start = from + rel + flag.len();
        let end = text[start..].find(" --").map(|e| start + e);
        let rest = &text[start..end.unwrap_or(text.len())];
        let segments: Vec<&str> = rest.split(',').collect();
        let mut rules: Vec<String> = Vec::new();
        for (k, seg) in segments.iter().enumerate() {
            let words = super::util::split_ws(seg);
            let key = words.first().map(|w| iris_verdict::pystr::upper(w)).unwrap_or_default();
            let need = match key.as_str() {
                "MAP" => Some(3usize),
                "EXCLUDE" => Some(2),
                _ => None,
            };
            let Some(need) = need else {
                rules.push(words.join(" "));
                continue;
            };
            let mut extra: Vec<&str> = words.iter().skip(need).copied().collect();
            if k == segments.len() - 1 && extra.len() == 1 {
                let up = iris_verdict::pystr::upper(extra[0]);
                if up != "MAP" && up != "EXCLUDE" {
                    extra.clear();
                }
            }
            let mut kept: Vec<&str> = words.iter().take(need).copied().collect();
            kept.extend(extra);
            rules.push(kept.join(" "));
        }
        values.push(rules.join(", "));
        from = start;
    }
    values
}

/// The rule the scratch browser's own command line must carry: [`GIF_RESOLVER_RULE`], or the swapped one under the forced edit (the launch itself never reads this).
#[must_use]
pub fn expected_rule() -> &'static str {
    if iris_ritual::seam::forced_is(FORCED_RESOLVER_RULE) {
        SWAPPED_RULE
    } else {
        GIF_RESOLVER_RULE
    }
}

/// `rule_in_process(pid, starttime)`: true when the process carries exactly one `--host-resolver-rules=` and its value is the blackhole and nothing else; false when it carries another value, none, or two; `None` when its
/// command line could not be read, or when the process answering to `pid` is not the one recorded at spawn.
///
/// The command line is read by `iris-os` (`/proc/<pid>/cmdline` is read nowhere else, `iris-proc`'s `tests/census.rs`), through a held pidfd: `pid` is pinned and its identity read again through the pin, and a process whose start
/// time is not `starttime` (the number was reused, so this is a stranger's command line) answers `None`, never a verdict. A command line that filled the snapshot's bound ([`iris_proc::snapshot::CMDLINE_MAX`], 64 KiB;
/// a browser's is under a kilobyte) may have been cut short, so a rule absent from it proves nothing: `None` as well.
#[must_use]
pub fn rule_in_process(pid: u32, starttime: u64) -> Option<bool> {
    let pinned = iris_proc::pin::pin(pid).ok()?;
    let seen = pinned.snapshot().filter(|s| s.starttime == starttime)?;
    let raw = seen.cmdline.filter(|c| (c.len() as u64) < iris_proc::snapshot::CMDLINE_MAX)?;
    Some(resolver_rules_in(&raw) == [expected_rule().to_string()])
}

// ---------------------------------------------------------------------------
// the pass
// ---------------------------------------------------------------------------

/// What the stage asks of the page: `req` of the frozen `_gif_stage` (without the encoder's text).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GifReq {
    pub frames: i64,
    pub width: i64,
    pub height: i64,
    pub delay_cs: i64,
}

/// `gif_page_config(req, film_seconds)`: what the GIF page is handed (pure): the frame count, the size, the sampling step and delay in the whole centiseconds the GIF will carry, the film's own length and the
/// encoder options. The format is [`GIF_FORMAT`] here and nowhere else.
#[must_use]
pub fn gif_page_config(req: &GifReq, film_seconds: f64) -> Value {
    d(vec![
        ("n", n(req.frames)),
        ("w", n(req.width)),
        ("h", n(req.height)),
        ("step", f(req.delay_cs as f64 / 100.0)),
        ("delay_ms", n(req.delay_cs * 10)),
        ("dur", f(film_seconds)),
        ("format", s(GIF_FORMAT)),
        ("colours", n(GIF_COLOURS)),
    ])
}

/// What the scratch session's network monitor read (`fact["network"]`).
#[derive(Clone, Debug, PartialEq)]
pub struct Network {
    pub resolver_args: Vec<String>,
    pub rule_in_argv: Option<bool>,
    pub requests_seen: i64,
    pub local_requests: i64,
    pub left_the_page: Vec<String>,
    pub events_dropped: i64,
}

impl Network {
    /// The dict of the frozen `network`, in its key order.
    #[must_use]
    pub fn value(&self) -> Value {
        d(vec![
            ("enabled", Value::Bool(true)),
            ("resolver_rule", s(expected_rule())),
            ("resolver_args", Value::List(self.resolver_args.iter().map(|a| s(a)).collect())),
            ("rule_in_argv", self.rule_in_argv.map_or(Value::Null, Value::Bool)),
            ("requests_seen", n(self.requests_seen)),
            ("local_requests", n(self.local_requests)),
            ("left_the_page", Value::List(self.left_the_page.iter().map(|u| s(u)).collect())),
            ("events_dropped", n(self.events_dropped)),
        ])
    }
}

/// What `_gif_pass` returns (before the stage judges it).
#[derive(Debug)]
pub struct PassFact {
    pub bytes: Vec<u8>,
    /// The page's `window.__iris_gif` as it ended.
    pub state: Value,
    pub wall_seconds: f64,
    pub network: Network,
    pub source_video: Value,
    pub pid: u32,
    pub exe_verified: bool,
    pub reaped: bool,
}

fn driven(class: &str) -> PassError {
    PassError::driven(class)
}

fn limit_base() -> f64 {
    iris_ritual::seam::constant("cut", "GIF_TIMEOUT_BASE_S").and_then(|v| iris_verdict::pystr::float_from_str(&v)).unwrap_or(GIF_TIMEOUT_BASE_S)
}

/// `_gif_pass(shell, film, film_seconds, out_size, req, progress)`: run the GIF in a fresh, network-blackholed headless Chrome (a contained `iris-cut-` profile, the pid recorded at spawn and `/proc/<pid>/exe`
/// read back, the profile removed on every path). `film` is the cut's own output, handed to the page as a Blob, so the GIF is a derivative of exactly that file.
///
/// # Errors
/// [`PassError`]; leaves no process and no directory behind.
pub fn gif_pass(world: &World<'_>, film: &[u8], film_seconds: f64, out_size: (i64, i64), req: &GifReq, source: &str, progress: &mut dyn FnMut(f64, f64)) -> Result<PassFact, PassError> {
    let sb = ScratchBrowser::open(world)?;
    // the buffer the monitor reads starts empty at the browser's start (the frozen `Browser` buffers from its first message)
    sb.browser().evidence_arm();
    let (pid, exe_verified) = (sb.pid(), sb.exe_verified());
    // THE RULE ACTUALLY IN THE PROCESS: read back from its own command line, so a launch that dropped the flag is seen here and not assumed from the list this function built
    let rule_in_argv = sb.starttime().and_then(|started| rule_in_process(pid, started));
    let outcome = drive(&sb, film, film_seconds, out_size, req, source, progress, rule_in_argv);
    let reaped = sb.reaped();
    let mut fact = outcome?;
    fact.pid = pid;
    fact.exe_verified = exe_verified;
    fact.reaped = reaped;
    Ok(fact)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn drive(sb: &ScratchBrowser, film: &[u8], film_seconds: f64, out_size: (i64, i64), req: &GifReq, source: &str, progress: &mut dyn FnMut(f64, f64), rule_in_argv: Option<bool>) -> Result<PassFact, PassError> {
    let page_uri = sb.page_uri().to_string();
    let limit = limit_base() + req.frames as f64 * GIF_TIMEOUT_PER_FRAME_S;
    let scratch = sb.open_scratch()?;
    scratch.call("Network.enable", Value::Dict(Vec::new()), 10.0)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if matches!(scratch.eval(PROTOCOL_JS, false, 10.0, false)?, Value::Str(ref p) if p == "file:") {
            break;
        }
        if Instant::now() > deadline {
            return Err(PassError::Failed(CutFailed { state: "unverified:cut-failed".to_string(), reason: "the scratch page did not load as a file page".to_string() }));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    for chunk in film.chunks(SLICE_BYTES) {
        scratch.eval(&pagejs::pct(PUSH_JS, &[pagejs::json_str(&b64_encode(chunk))]), false, 60.0, false)?;
    }
    let raw = scratch.eval(PREPARE_JS, true, 60.0, false)?;
    let video = match &raw {
        Value::Str(text) => iris_state::json::loads_probe(text.as_bytes()).ok(),
        _ => None,
    };
    let Some(video) = video else {
        return Err(PassError::failed_state("unverified:cut-failed", "the scratch page returned no reading of the film"));
    };
    let href = match video.get("href") {
        Some(Value::Str(h)) => h.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) if super::util::is_true(Some(other)) => iris_script::pyrepr::str_of(other),
        Some(_) => String::new(),
    };
    if !href.starts_with("file:") {
        return Err(PassError::failed_state("unverified:cut-failed", "the reading did not come from the scratch page"));
    }
    let seen = (video.get("width").cloned().unwrap_or(Value::Null), video.get("height").cloned().unwrap_or(Value::Null));
    if seen != (Value::Int(out_size.0), Value::Int(out_size.1)) {
        let shown = |v: &Value| iris_script::pyrepr::str_of(v);
        return Err(PassError::failed_state(
            "unverified:cut-output",
            &format!("the browser decoded the cut as {}x{}, not the {}x{} it made", shown(&seen.0), shown(&seen.1), out_size.0, out_size.1),
        ));
    }
    scratch.eval(&pagejs::pct(GIFENC_LOAD_JS, &[source.to_string()]), false, 30.0, false)?;
    let cfg = gif_page_config(req, film_seconds);
    let t0 = Instant::now();
    if scratch.eval(&pagejs::pct(GIF_JS, &[pagejs::dumps(&cfg)]), false, 30.0, false)? != Value::Str("started".to_string()) {
        return Err(PassError::failed_state("unverified:cut-failed", "the GIF pass did not start"));
    }
    let mut last: Option<Value> = Some(Value::Int(-1));
    let state = loop {
        let raw = scratch.eval(STATE_JS, false, 30.0, false)?;
        let state = match &raw {
            Value::Str(text) => iris_state::json::loads_probe(text.as_bytes()).map_err(|_| driven("JSONDecodeError"))?,
            _ => return Err(driven("TypeError")),
        };
        let done = state.get("done").cloned();
        if done != last {
            last = done.clone();
            let seen_done = match &done {
                Some(v) if super::util::is_true(Some(v)) => fv(v).unwrap_or(0.0),
                _ => 0.0,
            };
            progress(seen_done * req.delay_cs as f64 / 100.0, req.frames as f64 * req.delay_cs as f64 / 100.0);
        }
        match state.get("state").and_then(Value::as_str) {
            Some("done") => break state,
            Some("failed") => {
                let error = state.get("error").map_or("None".to_string(), iris_script::pyrepr::str_of);
                return Err(PassError::failed_state("unverified:gif-failed", &format!("the page failed: {}", printable(&error, 200))));
            }
            _ => {}
        }
        if t0.elapsed().as_secs_f64() > limit {
            return Err(PassError::failed_state("unverified:cut-timeout", &format!("the GIF pass did not finish within {} s ({} frames)", super::util::pct_f(limit, 0), req.frames)));
        }
        std::thread::sleep(Duration::from_secs_f64(GIF_POLL_S));
    };
    let wall = t0.elapsed().as_secs_f64();
    let data = pull_output(&scratch, int_or_zero(state.get("size"))?)?;
    let (events, dropped) = sb.browser().evidence();
    let values: Vec<Value> = events.iter().map(event_value).collect();
    let urls = network_urls(&values);
    let local = urls.iter().filter(|u| is_local_url(&Value::Str((*u).clone()), Some(&page_uri))).count();
    let left: Vec<String> = urls.iter().filter(|u| !is_local_url(&Value::Str((*u).clone()), Some(&page_uri))).map(|u| printable(u, 120)).take(8).collect();
    let network = Network {
        resolver_args: vec![format!("--host-resolver-rules={BLACKHOLE_RULE}")],
        rule_in_argv,
        requests_seen: urls.len() as i64,
        local_requests: local as i64,
        left_the_page: left,
        events_dropped: dropped as i64,
    };
    Ok(PassFact { bytes: data, state, wall_seconds: round_to(wall, 3), network, source_video: video, pid: 0, exe_verified: false, reaped: false })
}

// ---------------------------------------------------------------------------
// the stage
// ---------------------------------------------------------------------------

/// What a GIF stage can come to besides a GIF.
#[derive(Debug)]
pub enum StageError {
    Refused(CutRefused),
    Pass(PassError),
}

impl From<PassError> for StageError {
    fn from(e: PassError) -> StageError {
        StageError::Pass(e)
    }
}

impl From<CutRefused> for StageError {
    fn from(e: CutRefused) -> StageError {
        StageError::Refused(e)
    }
}

fn failed(state: &str, reason: &str) -> StageError {
    StageError::Pass(PassError::failed_state(state, reason))
}

/// The facts of a GIF `_finish` writes the sidecar from (`_gif_stage`'s return).
#[derive(Debug)]
pub struct GifFact {
    pub pass: PassFact,
    pub parsed: GifRead,
    pub frames: i64,
    pub width: i64,
    pub height: i64,
    pub width_asked: i64,
    pub delay_cs: i64,
    pub film_seconds: f64,
    pub film_seconds_source: &'static str,
    pub sha256: String,
}

fn forced_frames() -> bool {
    [FORCED_FORMAT_CHECK, FORCED_READ_BACK, FORCED_LEFT_THE_PAGE, FORCED_EVENTS_DROPPED].iter().any(|name| iris_ritual::seam::forced_is(name))
}

/// `_gif_stage(gif, film, out_info, the_plan)`: the GIF of the cut `film` (the recorder's bytes, `out_info` its `mp4.read`), judged: the page held to `rgb444` on every call, no request past the page, the
/// bytes read back as a whole GIF of the asked size, frame count and delay.
///
/// # Errors
/// [`StageError`]: a refusal or a failure the caller names.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn gif_stage(
    world: &World<'_>,
    gif_req: &Value,
    source: &str,
    film: &[u8],
    out_info: &Value,
    output_size: (i64, i64),
    progress: &mut dyn FnMut(f64, f64),
) -> Result<GifFact, StageError> {
    let (seconds, seconds_source) = gif_film_seconds(out_info);
    let (Some(seconds), Some(seconds_source)) = (seconds, seconds_source) else {
        return Err(failed("unverified:cut-output", "the cut's length could not be read, so no GIF was made"));
    };
    let int = |k: &str| at(gif_req, k).and_then(|v| if let Value::Int(i) = v { Some(*i) } else { None }).unwrap_or(0);
    let (delay, fps, asked_width) = (int("delay_cs"), int("fps"), int("width"));
    let mut frames = gif_frame_count(seconds, delay as f64);
    if forced_frames() {
        frames = 3;
    }
    if frames > GIF_FRAMES_MAX {
        return Err(CutRefused::new(
            "refused:gif-frames",
            &format!(
                "the cut is {seconds:.1} s, which is {frames} GIF frames at {fps} fps; a GIF is at most {GIF_FRAMES_MAX} frames (trim the take, or ask for a lower --gif-fps). Nothing was written"
            ),
        )
        .into());
    }
    let (out_w, out_h) = output_size;
    let width = asked_width.min(out_w); // never upscaled, like the crop
    let height = 1.max(super::util::round_int(width as f64 * out_h as f64 / out_w as f64));
    let req = GifReq { frames, width, height, delay_cs: delay };
    let fact = gif_pass(world, film, seconds, (out_w, out_h), &req, source, progress)?;
    let net = &fact.network;
    if net.rule_in_argv != Some(true) {
        return Err(failed(
            "unverified:gif-network",
            &format!(
                "the scratch browser's own command line does not carry the resolver blackhole ({}), so nothing was written",
                if net.rule_in_argv.is_none() { "it could not be read" } else { "the flag is missing" }
            ),
        ));
    }
    if net.events_dropped != 0 || iris_ritual::seam::forced_is(FORCED_EVENTS_DROPPED) {
        // the monitor's buffer filled and dropped NEW events, so a request after that point would be missing from `left_the_page`: an absence of requests that cannot be told from a lost one is not a pass
        return Err(CutRefused::new(
            "refused:gif-monitor-overflow",
            &format!("the network monitor dropped {} event(s) (its buffer filled), so \"no request left the page\" cannot be shown; nothing was written", net.events_dropped),
        )
        .into());
    }
    if !net.left_the_page.is_empty() || iris_ritual::seam::forced_is(FORCED_LEFT_THE_PAGE) {
        let shown: Vec<&str> = net.left_the_page.iter().take(3).map(String::as_str).collect();
        return Err(failed(
            "unverified:gif-network",
            &format!("the scratch page asked for {} address(es) outside itself ({}) despite the resolver blackhole; nothing was written", net.left_the_page.len(), shown.join(", ")),
        ));
    }
    for key in ["fmt_quantize", "fmt_apply"] {
        let got = fact.state.get(key);
        let right = matches!(got, Some(Value::Dict(items)) if items.len() == 1 && items[0].0 == GIF_FORMAT && fv(&items[0].1) == Some(frames as f64));
        if !right || iris_ritual::seam::forced_is(FORCED_FORMAT_CHECK) {
            let shown = pagejs::dumps(got.unwrap_or(&Value::Null));
            return Err(failed(
                "unverified:gif-failed",
                &format!("the page did not call the encoder with {GIF_FORMAT} on every frame ({key}={}); nothing was written", printable(&shown, 120)),
            ));
        }
    }
    let parsed = read_gif(&fact.bytes);
    let wrong = !parsed.ok || (parsed.width, parsed.height) != (Some(width), Some(height)) || parsed.frames != frames || iris_ritual::seam::forced_is(FORCED_READ_BACK) || parsed.delays_cs.iter().any(|x| *x != delay);
    if wrong {
        let shown = match parsed.error.as_deref().filter(|e| !e.is_empty()) {
            Some(e) => e.to_string(),
            None => {
                let mut ds = parsed.delays_cs.clone();
                ds.sort_unstable();
                ds.dedup();
                let size = |x: Option<i64>| x.map_or("None".to_string(), |v| v.to_string());
                format!("{}x{}, {} frames, delays [{}]", size(parsed.width), size(parsed.height), parsed.frames, ds.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "))
            }
        };
        return Err(failed(
            "unverified:gif-output",
            &format!("the encoder's output does not read back as the {width}x{height}, {frames}-frame, {delay} cs GIF that was asked for ({}); nothing was written", printable(&shown, 160)),
        ));
    }
    let sha256 = {
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        ctx.update(&fact.bytes);
        ctx.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    Ok(GifFact { pass: fact, parsed, frames, width, height, width_asked: asked_width, delay_cs: delay, film_seconds: seconds, film_seconds_source: seconds_source, sha256 })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A process whose command line carries `rule` as its resolver flag, held for the test: `sh -c 'read x; :' x --host-resolver-rules=<rule>` blocks in a builtin on a stdin that stays open (no grandchild, so killing it leaves nothing).
    fn holder(rule: &str) -> std::process::Child {
        std::process::Command::new("sh").args(["-c", "read x; :", "x"]).arg(format!("--host-resolver-rules={rule}")).stdin(std::process::Stdio::piped()).spawn().map(exec_done).expect("sh starts")
    }

    /// The child once its program is in place. `spawn` returns when the old image is released, BEFORE the kernel has laid out the new one's arguments, and `/proc/<pid>/cmdline` reads EMPTY in between (measured
    /// 2026-12-12: 2050 of 3000 reads made straight after a spawn). It waits for that one fact, bounded, and asserts nothing about what the line says.
    fn exec_done(child: std::process::Child) -> std::process::Child {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while iris_proc::snapshot::read(child.id()).and_then(|s| s.cmdline).is_none_or(|c| c.is_empty()) {
            assert!(std::time::Instant::now() < until, "the child's program never took its place");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        child
    }

    #[test]
    fn the_rule_is_read_from_the_process_recorded_at_spawn_and_from_no_other() {
        let mut child = holder(BLACKHOLE_RULE);
        let pid = child.id();
        let started = iris_proc::snapshot::read(pid).expect("a running child").starttime;
        assert_eq!(rule_in_process(pid, started), Some(true), "the recorded process carries exactly the blackhole");
        // the number answers to a process with another start time: a stranger's command line is never read as this browser's
        assert_eq!(rule_in_process(pid, started + 1), None);
        assert_eq!(rule_in_process(pid, started.wrapping_sub(1)), None);
        let _ = child.kill();
        let _ = child.wait();
        // gone: nothing to read
        assert_eq!(rule_in_process(pid, started), None);
        // another value is a `false`, never a `None`: it was read
        let mut other = holder("MAP * 127.0.0.1");
        let started = iris_proc::snapshot::read(other.id()).expect("a running child").starttime;
        assert_eq!(rule_in_process(other.id(), started), Some(false));
        let _ = other.kill();
        let _ = other.wait();
    }
}
