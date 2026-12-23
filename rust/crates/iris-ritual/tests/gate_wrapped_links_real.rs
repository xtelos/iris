//! P8-37: the actionability gate over a LINK WRAPPED ONTO TWO LINES, on a real Chrome (the facts `tests/test_wrapped_links.py::TestTheGateAgreesWithTheSweepOnTheSamePage` holds for the
//! frozen Python: P6-36). A wrapped inline element has one client rect per line it touches and the paragraph sits in the gap between them, so a gate that sampled the BOUNDING box
//! refused ordinary prose. The rule: a control is covered only when NO probed point reaches it, across every line box; and a point the gate NAMES is one of the line boxes, never the gap.
//!
//! Both halves of that Python class are here: the GATE's verdict and the SWEEP's reading (`readings::occlusion_read` then `readings::occluded`, P8-32, the Rust `occlusion.read` and
//! `occlusion.occluded`) over the SAME page, because the class is named for their agreement: a sweep that stops flagging a covered link, or starts flagging a clean one, fails the test
//! that names that page even while the gate is right. **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::time::Duration;

use common::*;
use iris_cdp::{Browser, Deadline, DialogPolicy, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_ritual::act::gate;
use iris_ritual::act::real::{ActState, RealDrive};
use iris_ritual::observe::{self, RefTable};
use iris_ritual::readings;
use iris_ritual::settle::RealClock;
use iris_state::json;
use iris_verdict::Value;

fn within(secs: u64) -> Deadline {
    Deadline::after(Duration::from_secs(secs))
}

const CLEAN: &str = r####"<!doctype html><meta charset=utf-8><style>body{margin:0;font:16px sans-serif}p{width:600px;margin:20px;line-height:26px}</style><p id=prose>The documentation for this module is described in the section on <a id=w href="#x" onclick="window.__clicked=(window.__clicked||0)+1;return false">Abstract Equality</a> thanks and done.</p>"####;
const COVER_ALL: &str = r####"<!doctype html><meta charset=utf-8><style>body{margin:0;font:16px sans-serif}p{width:600px;margin:20px;line-height:26px}</style><div style='position:relative'><p id=prose>The documentation for this module is described in the section on <a id=w href="#x" onclick="window.__clicked=(window.__clicked||0)+1;return false">Abstract Equality</a> thanks and done.</p><div style='position:absolute;inset:0;background:rgba(0,0,0,.4);z-index:5'></div></div>"####;
const COVER_EACH: &str = r####"<!doctype html><meta charset=utf-8><style>body{margin:0;font:16px sans-serif}p{width:600px;margin:20px;line-height:26px}</style><p id=prose>The documentation for this module is described in the section on <a id=w href="#x" onclick="window.__clicked=(window.__clicked||0)+1;return false">Abstract Equality</a> thanks and done.</p><script>
(function(){
  var rs = document.getElementById('w').getClientRects();
  [0, 1].forEach(function(i){
    var r = rs[i], d = document.createElement('div');
    d.className = 'cover';
    d.style.cssText = 'position:absolute;left:' + (r.left + scrollX - 3) + 'px;top:' +
      (r.top + scrollY - 3) + 'px;width:' + (r.width + 6) + 'px;height:' + (r.height + 6) +
      'px;background:rgba(200,0,0,.5);z-index:5';
    document.body.appendChild(d);
  });
})();
</script>"####;
const COVER_FIRST: &str = r####"<!doctype html><meta charset=utf-8><style>body{margin:0;font:16px sans-serif}p{width:600px;margin:20px;line-height:26px}</style><p id=prose>The documentation for this module is described in the section on <a id=w href="#x" onclick="window.__clicked=(window.__clicked||0)+1;return false">Abstract Equality</a> thanks and done.</p><script>
(function(){
  var rs = document.getElementById('w').getClientRects();
  [0].forEach(function(i){
    var r = rs[i], d = document.createElement('div');
    d.className = 'cover';
    d.style.cssText = 'position:absolute;left:' + (r.left + scrollX - 3) + 'px;top:' +
      (r.top + scrollY - 3) + 'px;width:' + (r.width + 6) + 'px;height:' + (r.height + 6) +
      'px;background:rgba(200,0,0,.5);z-index:5';
    document.body.appendChild(d);
  });
})();
</script>"####;
const COVER_LAST: &str = r####"<!doctype html><meta charset=utf-8><style>body{margin:0;font:16px sans-serif}p{width:600px;margin:20px;line-height:26px}</style><p id=prose>The documentation for this module is described in the section on <a id=w href="#x" onclick="window.__clicked=(window.__clicked||0)+1;return false">Abstract Equality</a> thanks and done.</p><script>
(function(){
  var rs = document.getElementById('w').getClientRects();
  [1].forEach(function(i){
    var r = rs[i], d = document.createElement('div');
    d.className = 'cover';
    d.style.cssText = 'position:absolute;left:' + (r.left + scrollX - 3) + 'px;top:' +
      (r.top + scrollY - 3) + 'px;width:' + (r.width + 6) + 'px;height:' + (r.height + 6) +
      'px;background:rgba(200,0,0,.5);z-index:5';
    document.body.appendChild(d);
  });
})();
</script>"####;
const STICKY: &str = r####"<!doctype html><meta charset=utf-8><style>body{margin:0;font:16px sans-serif}p{width:600px;margin:20px;line-height:26px}</style><header style='position:fixed;top:0;left:0;width:100%;height:120px;background:#123c66;z-index:9'>nav</header><div style='height:1500px'></div><p id=prose>The documentation for this module is described in the section on <a id=w href="#x" onclick="window.__clicked=(window.__clicked||0)+1;return false">Abstract Equality</a> thanks and done.</p><div style='height:2000px'></div><script>scrollTo(0, document.getElementById('w').getBoundingClientRect().top + scrollY - 40)</script>"####;
const PINNED: &str = r####"<!doctype html><meta charset=utf-8><style>body{margin:0;font:16px sans-serif}p{width:600px;margin:20px;line-height:26px}</style><header style='position:fixed;top:0;left:0;width:100%;height:120px;background:#123c66;z-index:9'>nav</header><p id=prose>The documentation for this module is described in the section on <a id=w href="#x" onclick="window.__clicked=(window.__clicked||0)+1;return false">Abstract Equality</a> thanks and done.</p><div style='height:2000px'></div>"####;
const BANNER: &str = r####"<!doctype html><meta charset=utf-8><style>body{margin:0;font:16px sans-serif}p{width:600px;margin:20px;line-height:26px}</style><div style='height:300px'></div><p id=prose>The documentation for this module is described in the section on <a id=w href="#x" onclick="window.__clicked=(window.__clicked||0)+1;return false">Abstract Equality</a> thanks and done.</p><footer style='position:fixed;bottom:0;left:0;width:100%;height:400px;background:#222;color:#fff;z-index:9'>cookies</footer><script>scrollTo(0, 100000)</script>"####;

struct Rig {
    browser: Browser,
    page: Page,
    state: ActState,
    _profile: ProfileDir,
}

impl Rig {
    fn new() -> Rig {
        let profile = ProfileDir::create(&std::env::temp_dir()).expect("profile dir");
        let mut opts = LaunchOptions::new(chrome(), profile.path());
        opts.window = (800, 600);
        opts.dialogs = DialogPolicy::Dismiss;
        let browser = Browser::launch(&opts).unwrap_or_else(|e| panic!("launch: {e}"));
        {
            let mut st = browser.emulated();
            st.window = Some((800, 600));
            st.dpr = Some(1.0);
        }
        let page = browser.attach_page(within(15)).unwrap_or_else(|e| panic!("attach: {e}"));
        Rig { browser, page, state: ActState::default(), _profile: profile }
    }

    fn js(&self, expr: &str) -> Value {
        self.browser.page_world_evaluate(&self.page.session, &format!("JSON.stringify({expr})"), within(10)).map_or(Value::Null, |v| match v {
            Value::Str(s) => json::loads_probe(s.as_bytes()).expect("json"),
            other => other,
        })
    }

    /// `load(name)`: the page, after two frames.
    fn load(&self, html: &'static str) {
        let site = Fixture::start(move |_, _| Reply::html(html));
        self.browser.navigate(&self.page, &site.url("/"), within(20)).expect("navigate");
        self.browser.page_world_evaluate(&self.page.session, "new Promise(function(r){requestAnimationFrame(function(){requestAnimationFrame(function(){r(1)})})})", within(10)).ok();
    }

    /// `sweep(name)`: the occlusion sweep (`occlusion.read`) over a freshly loaded `html`. The reading is asked for, never assumed: a sweep that could not run fails the test.
    fn sweep(&self, html: &'static str) -> Value {
        self.load(html);
        readings::occlusion_read(&self.browser, &self.page, 20.0, None).expect("the occlusion sweep ran")
    }

    /// Load `html`, settle two frames, observe, and run the gate on the link. Returns the gate's result.
    fn gate(&mut self, html: &'static str) -> Value {
        self.load(html);
        self.browser.evidence_arm();
        let mut refs = RefTable::default();
        observe::observe(&self.browser, &self.page, &mut refs, observe::DEFAULT_BUDGET, observe::TIMEOUT, 1.0, None, &RealClock::new());
        let token = refs.observed().iter().find(|r| r.name.trim() == "Abstract Equality").unwrap_or_else(|| panic!("the link is in the listing")).token.clone();
        let mut d = RealDrive::new(&self.browser, &self.page, &mut self.state);
        gate::check(&mut d, &refs, &token, 2.0, 5.0, &[])
    }

    fn fragments(&self) -> Vec<(f64, f64, f64, f64)> {
        let v = self.js("[].map.call(document.getElementById('w').getClientRects(),function(r){return [r.left, r.top, r.right, r.bottom]})");
        let Value::List(rows) = v else { panic!("{v:?}") };
        rows.iter()
            .map(|r| {
                let Value::List(c) = r else { panic!("{r:?}") };
                let f = |i: usize| match &c[i] {
                    Value::Float(f) => *f,
                    Value::Int(n) => *n as f64,
                    other => panic!("{other:?}"),
                };
                (f(0), f(1), f(2), f(3))
            })
            .collect()
    }
}

fn point(res: &Value) -> (f64, f64) {
    let Some(Value::List(p)) = res.get("point") else { panic!("no point in {res:?}") };
    let f = |v: &Value| match v {
        Value::Float(f) => *f,
        Value::Int(n) => *n as f64,
        other => panic!("{other:?}"),
    };
    (f(&p[0]), f(&p[1]))
}

fn inside(p: (f64, f64), f: &(f64, f64, f64, f64)) -> bool {
    f.0 <= p.0 && p.0 <= f.2 && f.1 <= p.1 && p.1 <= f.3
}

fn state(res: &Value) -> &str {
    res.get("state").and_then(Value::as_str).unwrap_or("")
}

#[test]
fn a_clean_wrapped_link_is_actionable_at_a_point_inside_a_line_box() {
    let _g = serial();
    let mut rig = Rig::new();
    let read = rig.sweep(CLEAN);
    assert!(!readings::occluded(Some(&read)), "the sweep does not accuse a clean wrapped link: {read:?}");
    let res = rig.gate(CLEAN);
    assert_eq!(state(&res), "actionable", "{res:?}");
    let frags = rig.fragments();
    assert_eq!(frags.len(), 2, "the link wraps onto two lines: {frags:?}");
    assert!(frags.iter().any(|f| inside(point(&res), f)), "{:?} is in no line box of {frags:?}", point(&res));
}

#[test]
fn where_every_line_is_covered_the_gate_refuses_and_names_a_point_inside_a_line_box() {
    let _g = serial();
    let mut rig = Rig::new();
    for (name, html) in [("cover_all", COVER_ALL), ("cover_each", COVER_EACH), ("pinned", PINNED), ("banner", BANNER)] {
        let read = rig.sweep(html);
        assert!(readings::occluded(Some(&read)), "{name}: the sweep finds the cover the gate refuses: {read:?}");
        let res = rig.gate(html);
        assert_eq!(state(&res), "fail:actionability", "{name}: {res:?}");
        assert_ne!(rig.js("String(window.__clicked)"), Value::Str("1".into()), "{name}: nothing was clicked");
        let frags = rig.fragments();
        assert!(frags.iter().any(|f| inside(point(&res), f)), "{name}: {:?} is in no line box of {frags:?}", point(&res));
    }
}

#[test]
fn where_one_line_is_covered_the_gate_picks_the_other_line() {
    let _g = serial();
    let mut rig = Rig::new();
    for (name, html, free) in [("cover_first", COVER_FIRST, 1usize), ("cover_last", COVER_LAST, 0usize)] {
        let read = rig.sweep(html);
        assert!(!readings::occluded(Some(&read)), "{name}: one line covered is not occluded: {read:?}");
        let res = rig.gate(html);
        assert_eq!(state(&res), "actionable", "{name}: {res:?}");
        let frags = rig.fragments();
        assert!(inside(point(&res), &frags[free]), "{name}: {:?} is not in the free line {:?}", point(&res), frags[free]);
    }
}

#[test]
fn residual_a_link_wholly_under_a_sticky_header_is_refused_by_the_gate_wrapped_or_not() {
    // PINNED, NOT FIXED, and not a wrapping defect (the Python's own residual): the gate only scrolls an element that is out of view, so a control wholly under a fixed header where it
    // sits is `fail:actionability` ("resolved to header") until something scrolls it clear.
    let _g = serial();
    let mut rig = Rig::new();
    // the sweep scrolls a covered control into the middle of the viewport and calls it `scroll_clears`: the one name it lists is the link
    let read = rig.sweep(STICKY);
    let cleared: Vec<&str> = match read.get("scroll_clears") {
        Some(Value::List(l)) => l.iter().filter_map(|e| e.get("name").and_then(Value::as_str)).collect(),
        other => panic!("no scroll_clears list: {other:?} in {read:?}"),
    };
    assert_eq!(cleared, vec!["a#w"], "{read:?}");
    let res = rig.gate(STICKY);
    assert_eq!(state(&res), "fail:actionability", "{res:?}");
    assert!(res.get("reason").and_then(Value::as_str).unwrap_or("").contains("header"), "{res:?}");
}
