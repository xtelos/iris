//! P8-37: popups, tabs and downloads through the Rust port and through the frozen Python over the SAME page, compared key for key and in key order.
//!
//! Each case runs the same ordered steps in a real Chrome twice: here (`RealHooks` over `act`, `tabs::{listing, switch, close}`, the downloads door) and in
//! `tests/tabs_downloads_differential_worker.py` (the frozen `actions.act`, `tabs.*` and `downloads.*`), on one fixed port and one private root so every url and path is the
//! same string. The only thing normalised is a CDP target id (32 hex digits, Chrome's choice). The step keys compared are `state`, `reason`, `opened_pages`,
//! `opened_pages_total` and `download`; a tab verb's result is compared WHOLE. **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::net::TcpListener;
use std::time::Duration;

use common::*;
use iris_cdp::{Browser, Deadline, DialogPolicy, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_ritual::act::acts::{act, ActArgs};
use iris_ritual::act::hooks::RealHooks;
use iris_ritual::act::real::{ActState, RealDrive};
use iris_ritual::downloads_fs::ensure_downloads_dir;
use iris_ritual::observe::{self, RefTable};
use iris_ritual::settle::RealClock;
use iris_ritual::tabs::{self, TabSession};
use iris_state::json;
use iris_state::outpath::Door;
use iris_verdict::Value;

const PAGE: &str = include_str!("data/tabs_downloads_page.html");
const MIB: i64 = 1 << 20;
const SID: &str = "sX";
const STEP_KEYS: [&str; 5] = ["state", "reason", "opened_pages", "opened_pages_total", "download"];

fn within(secs: u64) -> Deadline {
    Deadline::after(Duration::from_secs(secs))
}

fn unhex(h: &str) -> String {
    String::from_utf8((0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect()).unwrap()
}

fn site(port: u16) -> Fixture {
    Fixture::start_on(port, |seen, _| {
        let (kind, h) = seen.path.strip_prefix('/').and_then(|p| p.split_once('/')).unwrap_or(("", ""));
        match kind {
            "n" | "big" | "slow" => {
                let name = unhex(h);
                let body = match kind {
                    "big" => vec![b'x'; usize::try_from(3 * MIB).unwrap()],
                    "slow" => vec![b'z'; 65536],
                    _ => format!("body of {name}").into_bytes(),
                };
                let enc: String = name.bytes().map(|b| format!("%{b:02X}")).collect();
                let mut headers = vec![("Content-Type".into(), "application/octet-stream".into()), ("Content-Disposition".into(), format!("attachment; filename*=UTF-8''{enc}"))];
                if kind == "slow" {
                    // the second half arrives 4 s after the first, so the download is still in progress while the page's timer starts another
                    headers.push(("X-Fixture-Trickle-Ms".into(), "4000".into()));
                }
                Reply { status: 200, headers, body }
            }
            "t" => Reply::html(&format!("<!doctype html><title>Tab {h}</title><p>tab {h}</p>")),
            _ => Reply::html(PAGE),
        }
    })
}

struct Sess {
    state: ActState,
    log: Vec<Value>,
}

impl TabSession for Sess {
    fn sid(&self) -> String {
        SID.to_string()
    }
    fn set_url(&mut self, _url: &str) {}
    fn retire_page(&mut self) {
        self.state.retire_page();
    }
    fn log_step(&mut self, name: &str, tab: &str) {
        self.log.push(Value::List(vec![Value::Str(name.into()), Value::Dict(vec![("tab".into(), Value::Str(tab.into()))])]));
    }
}

struct Run<'a> {
    browser: Browser,
    page: Page,
    sess: Sess,
    refs: RefTable,
    env: &'a std::collections::HashMap<String, String>,
    out: Vec<Value>,
    _profile: ProfileDir,
}

impl<'a> Run<'a> {
    fn new(mode: &str, port: u16, private: &'a Private) -> Run<'a> {
        let profile = ProfileDir::create(&std::env::temp_dir()).expect("profile dir");
        let mut opts = LaunchOptions::new(chrome(), profile.path());
        opts.dialogs = DialogPolicy::Hold;
        opts.window = (1280, 800);
        let browser = Browser::launch(&opts).unwrap_or_else(|e| panic!("launch: {e}"));
        {
            let mut st = browser.emulated();
            st.window = Some((1280, 800));
            st.dpr = Some(1.0);
        }
        let page = browser.attach_page(within(15)).unwrap_or_else(|e| panic!("attach: {e}"));
        assert!(browser.discover_targets(&page.target_id, within(5)), "Chrome took target discovery");
        if mode == "keep" {
            browser.enable_tabs(&page.target_id);
        }
        if mode == "dl" {
            let artifact_dir = private.root.join("artifacts").join(SID);
            std::fs::create_dir_all(&artifact_dir).unwrap();
            std::fs::set_permissions(&artifact_dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
            let dir = ensure_downloads_dir(&Door::new(&private.env), artifact_dir.to_str().unwrap()).expect("downloads dir");
            assert!(browser.allow_downloads(artifact_dir.to_str().unwrap(), &dir, MIB, None, None, within(10)));
        }
        browser.navigate(&page, &format!("http://127.0.0.1:{port}/"), within(20)).expect("navigate");
        browser.evidence_arm();
        let mut run = Run { browser, page, sess: Sess { state: ActState::default(), log: vec![] }, refs: RefTable::default(), env: &private.env, out: vec![], _profile: profile };
        run.observe();
        run
    }

    fn observe(&mut self) {
        self.refs = RefTable::default();
        observe::observe(&self.browser, &self.page, &mut self.refs, observe::DEFAULT_BUDGET, observe::TIMEOUT, 0.0, None, &RealClock::new());
    }

    fn click(&mut self, role: &str, name: &str) {
        let token = self.refs.observed().iter().find(|r| r.role == role && r.name.trim() == name).unwrap_or_else(|| panic!("no {role} {name:?}")).token.clone();
        let mut hooks = RealHooks::new(self.env);
        let res = {
            let mut d = RealDrive::new(&self.browser, &self.page, &mut self.sess.state);
            act(&mut d, &self.refs, &token, &ActArgs::new("click"), None, &mut hooks).expect("a step")
        };
        let kept: Vec<(String, Value)> = STEP_KEYS.iter().filter_map(|k| res.get(k).map(|v| ((*k).to_string(), v.clone()))).collect();
        self.push(&format!("click {name}"), Value::Dict(kept));
    }

    fn push(&mut self, step: &str, result: Value) {
        self.out.push(Value::Dict(vec![("step".into(), Value::Str(step.into())), ("result".into(), result)]));
    }

    fn listing(&mut self, label: &str) {
        let r = tabs::listing(&self.browser, &self.page, SID, &[]);
        self.push(label, r);
    }

    fn switch(&mut self, label: &str, tab: &str) {
        let r = tabs::switch(&self.browser, &mut self.page, &mut self.sess, tab, &[]);
        self.push(label, r);
    }

    fn close(&mut self, label: &str, tab: Option<&str>) {
        let r = tabs::close(&self.browser, &mut self.page, &mut self.sess, tab, &[]);
        self.push(label, r);
    }
}

fn scenario(mode: &str, port: u16, private: &Private) -> Vec<Value> {
    let mut r = Run::new(mode, port, private);
    match mode {
        "plain" => {
            r.click("button", "Open one");
            r.click("button", "Open nine");
            r.click("button", "Blink");
            r.listing("listing");
        }
        "keep" => {
            r.click("button", "Open one");
            r.listing("listing");
            r.switch("switch t2", "t2");
            r.listing("listing after switch");
            r.switch("switch t2 again", "t2");
            r.switch("switch t9", "t9");
            r.close("close current", None);
            r.close("close t1 (last)", Some("t1"));
            r.close("close zz", Some("zz"));
            r.observe();
            r.click("button", "Open nine");
            r.listing("listing full");
        }
        "dl" => {
            r.click("link", "Get report");
            r.click("link", "Get report");
            r.click("link", "Get hostile");
            r.click("link", "Get big");
            // one download is slow and the page starts a second during the step's wait: the step is the first's alone
            r.click("link", "Get slow");
        }
        other => panic!("{other}"),
    }
    let log = Value::List(std::mem::take(&mut r.sess.log));
    r.push("log", log);
    r.out
}

/// Chrome's target ids are its own: compared as a shape.
fn normalise(v: &Value) -> Value {
    match v {
        Value::Str(s) if s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b)) => Value::Str("<target>".into()),
        Value::List(l) => Value::List(l.iter().map(normalise).collect()),
        Value::Dict(d) => Value::Dict(d.iter().map(|(k, v)| (k.clone(), normalise(v))).collect()),
        other => other.clone(),
    }
}

/// THE ONE NAMED DIFFERENCE. A download refused for its size reports `bytes`: how much Chrome had received when the cancel landed. The frozen Python reads the pipe only while a call
/// pumps it, so by then Chrome had fetched the whole 3 MiB body; the Rust reader sees the first progress event at once and cancels at 0. Both say `refused-too-large` and both leave
/// nothing on disk. Compared as `rust <= python` and then masked, so any other difference in the row still fails.
fn mask_refused_bytes(m: &mut Value, t: &mut Value) {
    match (m, t) {
        (Value::List(a), Value::List(b)) => a.iter_mut().zip(b.iter_mut()).for_each(|(x, y)| mask_refused_bytes(x, y)),
        (Value::Dict(a), Value::Dict(b)) => {
            let refused = a.iter().any(|(k, v)| k == "state" && matches!(v, Value::Str(s) if s == "refused-too-large"));
            for ((ka, va), (_, vb)) in a.iter_mut().zip(b.iter_mut()) {
                if refused && ka == "bytes" {
                    let (Value::Int(x), Value::Int(y)) = (&*va, &*vb) else { panic!("bytes of a refused download: {va:?} vs {vb:?}") };
                    assert!(x <= y, "the Rust reader cancelled LATER than the frozen Python ({x} > {y} bytes received)");
                    *va = Value::Int(-1);
                    *vb = Value::Int(-1);
                } else {
                    mask_refused_bytes(va, vb);
                }
            }
        }
        _ => {}
    }
}

fn differential(mode: &str) -> usize {
    let _g = serial();
    let port = TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port();
    let private = Private::new(&format!("tdd-{mode}"));
    let mine = {
        let _site = site(port);
        let out = scenario(mode, port, &private);
        std::thread::sleep(Duration::from_millis(300));
        out
    };
    // what the frozen Python's `actions.act`, `tabs.*` and `downloads.*` answered on the same page from the same empty root (recorded; no Python runs here)
    let root_s = private.root.to_string_lossy().into_owned();
    let theirs = match json::loads(&frozen(&format!("tabs_downloads_differential-{mode}"), &[("$PORT", port.to_string().as_str()), ("$DIR", root_s.as_str())])).unwrap() {
        Value::List(l) => l,
        other => panic!("{other:?}"),
    };
    assert_eq!(mine.len(), theirs.len(), "the same number of steps");
    let mut compared = 0;
    for (m, t) in mine.iter().zip(&theirs) {
        let (mut m, mut t) = (normalise(m), normalise(t));
        mask_refused_bytes(&mut m, &mut t);
        assert_eq!(m.get("step"), t.get("step"));
        assert_eq!(m, t, "step {:?} differs:\nrust:   {m:?}\npython: {t:?}", m.get("step"));
        compared += 1;
    }
    eprintln!("{mode}: {compared} steps equal");
    compared
}

#[test]
fn a_session_that_keeps_no_tabs_reports_and_closes_its_popups_as_the_frozen_python_does() {
    assert_eq!(differential("plain"), 5);
}

#[test]
fn a_keep_tabs_session_lists_switches_and_closes_tabs_as_the_frozen_python_does() {
    assert_eq!(differential("keep"), 12);
}

#[test]
fn a_downloads_session_saves_names_and_refuses_as_the_frozen_python_does() {
    assert_eq!(differential("dl"), 6);
}
