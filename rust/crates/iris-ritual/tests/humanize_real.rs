//! P8-44, against the real browser: the hand arrives (`humanize`, the glide of `pointer.py`).
//!
//! * **A humanised act glides to its target and still lands.** A page counts the `mousemove` events it sees: a glide is dozens of them, a plain act is one. The step says `humanize: true`
//!   and a MEASURED `glide_seconds`; the first act of a pointer that has never moved has no origin and says so (`glide_seconds: null`), and still lands.
//! * **A cover the glide raises is found before the press** (the measured mega-menu: a nav block that opens a cover over a button elsewhere on `mouseover`). With the hand the gate is
//!   re-taken and the step is `unverified:moved-under-cursor`, nothing clicked; without it the same page clicks the button. Without the control this passes for a button that is
//!   simply unclickable.
//! * **A humanised pixel click glides** (`act_at`), and a refusal after the glide says the page saw the pointer arrive.
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::time::Duration;

use common::*;
use iris_cdp::{Browser, Deadline, DialogPolicy, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_ritual::act::acts::{act, ActArgs, NoHooks};
use iris_ritual::act::at::act_at_with;
use iris_ritual::act::pointer::{Pointer, PointerModel};
use iris_ritual::act::real::{ActState, RealDrive};
use iris_ritual::observe::{self, RefTable};
use iris_ritual::settle::RealClock;
use iris_state::json;
use iris_verdict::Value;

fn within(secs: u64) -> Deadline {
    Deadline::after(Duration::from_secs(secs))
}

struct Rig {
    browser: Browser,
    page: Page,
    state: ActState,
    refs: RefTable,
    _profile: ProfileDir,
}

impl Rig {
    fn new() -> Rig {
        let profile = ProfileDir::create(&std::env::temp_dir()).expect("profile dir");
        let mut opts = LaunchOptions::new(chrome(), profile.path());
        opts.dialogs = DialogPolicy::Dismiss;
        let browser = Browser::launch(&opts).unwrap_or_else(|e| panic!("launch: {e}"));
        {
            let mut st = browser.emulated();
            st.window = Some((i64::from(opts.window.0), i64::from(opts.window.1)));
            st.dpr = Some(1.0);
        }
        let page = browser.attach_page(within(15)).unwrap_or_else(|e| panic!("attach: {e}"));
        Rig { browser, page, state: ActState::default(), refs: RefTable::default(), _profile: profile }
    }

    fn open(&mut self, body: &str) -> Fixture {
        let html = format!("<!doctype html><meta charset=utf-8><title>t</title><style>body{{margin:0;font:16px sans-serif}}</style>{body}");
        let site = Fixture::start(move |_, _| Reply::html(&html));
        self.browser.navigate(&self.page, &site.url("/"), within(20)).expect("navigate");
        self.browser.evidence_arm();
        self.refs = RefTable::default();
        observe::observe(&self.browser, &self.page, &mut self.refs, observe::DEFAULT_BUDGET, observe::TIMEOUT, 0.0, None, &RealClock::new());
        site
    }

    fn token(&self, role: &str, name: &str) -> String {
        self.refs.observed().iter().find(|r| r.role == role && r.name.trim() == name).unwrap_or_else(|| panic!("no {role} {name:?} in the listing")).token.clone()
    }

    fn act(&mut self, role: &str, name: &str, verb: &str, humanize: bool, pointer: &mut Pointer) -> Value {
        let token = self.token(role, name);
        let mut args = ActArgs::new(verb);
        args.humanize = humanize;
        let mut d = RealDrive::new(&self.browser, &self.page, &mut self.state);
        act(&mut d, &self.refs, &token, &args, Some(pointer as &mut dyn PointerModel), &mut NoHooks).expect("a step")
    }

    fn js(&self, expr: &str) -> Value {
        self.browser.page_world_evaluate(&self.page.session, &format!("JSON.stringify({expr})"), within(10)).map_or(Value::Null, |v| match v {
            Value::Str(s) => json::loads_probe(s.as_bytes()).expect("json"),
            other => other,
        })
    }
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_else(|| panic!("{key} is not text in {v:?}"))
}

fn f(v: &Value) -> f64 {
    match v {
        Value::Int(n) => *n as f64,
        Value::Float(x) => *x,
        other => panic!("not a number: {other:?}"),
    }
}

const TWO_BUTTONS: &str = "<button id=near style='position:absolute;left:20px;top:20px'>Near</button>\
<button id=far style='position:absolute;left:620px;top:420px;width:120px;height:40px'>Far</button>\
<script>window.mm=0;window.hits=[];document.addEventListener('mousemove',function(){window.mm++});\
document.getElementById('far').addEventListener('click',function(){window.hits.push('far')});\
document.getElementById('near').addEventListener('click',function(){window.hits.push('near')});</script>";

#[test]
fn a_humanised_click_glides_to_its_target_and_lands_and_the_first_act_has_no_origin() {
    let _g = serial();
    let mut rig = Rig::new();
    let _site = rig.open(TWO_BUTTONS);
    let mut pointer = Pointer::with_seed(5);
    // the pointer has never moved: nowhere to glide FROM, said rather than papered over, and the click still lands
    let first = rig.act("button", "Near", "click", true, &mut pointer);
    assert_eq!(text(&first, "state"), "acted", "{first:?}");
    assert_eq!(first.get("humanize"), Some(&Value::Bool(true)));
    assert_eq!(first.get("glide_seconds"), Some(&Value::Null), "no origin is not a glide: {first:?}");
    assert_eq!(first.get("glide_adjusted"), Some(&Value::List(vec![])));
    assert!(pointer.position.is_some(), "the landing is recorded, so the NEXT act has an origin");
    let before = f(&rig.js("window.mm"));
    // now the hand travels: dozens of real mouseMoved events, then the click
    let second = rig.act("button", "Far", "click", true, &mut pointer);
    assert_eq!(text(&second, "state"), "acted", "{second:?}");
    assert_eq!(second.get("humanize"), Some(&Value::Bool(true)));
    let seconds = f(second.get("glide_seconds").expect("glide_seconds"));
    assert!((0.2..3.5).contains(&seconds), "a measured glide, never the plan: {seconds}");
    let seen = f(&rig.js("window.mm")) - before;
    assert!(seen >= 15.0, "a glide is dozens of mousemove events and the page saw {seen}");
    assert_eq!(rig.js("window.hits"), Value::List(vec![Value::Str("near".into()), Value::Str("far".into())]));
    // the control: the same click with the hand OFF is one move and says humanize was off
    let before = f(&rig.js("window.mm"));
    let plain = rig.act("button", "Near", "click", false, &mut pointer);
    assert_eq!(text(&plain, "state"), "acted", "{plain:?}");
    assert_eq!(plain.get("humanize"), Some(&Value::Bool(false)));
    assert_eq!(plain.get("glide_seconds"), Some(&Value::Null));
    assert!(f(&rig.js("window.mm")) - before < 6.0, "no glide, no stream of events");
}

const MEGA_MENU: &str = "<button id=start style='position:absolute;left:20px;top:20px'>Start</button>\
<div id=nav style='position:absolute;left:0;top:130px;width:100%;height:260px;background:#eee'>menu</div>\
<button id=buy style='position:absolute;left:600px;top:500px;width:120px;height:40px'>Buy now</button>\
<div id=cover style='display:none;position:absolute;left:560px;top:460px;width:220px;height:140px;z-index:9;background:#f33'>cover</div>\
<script>window.buy=0;window.covered=0;document.getElementById('buy').addEventListener('click',function(){window.buy++});\
document.getElementById('cover').addEventListener('click',function(){window.covered++});\
document.getElementById('nav').addEventListener('mouseover',function(){document.getElementById('cover').style.display='block'});</script>";

#[test]
fn a_cover_the_glide_raises_is_found_after_the_hand_arrives_and_nothing_is_pressed() {
    let _g = serial();
    // WITH the hand: the path crosses the nav, the cover opens over the button, the re-taken gate no longer certifies it
    let mut rig = Rig::new();
    let _site = rig.open(MEGA_MENU);
    let mut pointer = Pointer::with_seed(3);
    pointer.moved_to((40.0, 30.0));
    let res = rig.act("button", "Buy now", "click", true, &mut pointer);
    assert_eq!(text(&res, "state"), "unverified:moved-under-cursor", "{res:?}");
    assert_eq!(res.get("humanize"), Some(&Value::Bool(true)));
    assert!(res.get("glide_seconds").is_some_and(|v| f(v) > 0.2), "{res:?}");
    assert!(text(&res, "reason").contains("Nothing was dispatched"), "{res:?}");
    assert_eq!(rig.js("[window.buy, window.covered]"), Value::List(vec![Value::Int(0), Value::Int(0)]), "nothing was pressed, on the button or on the cover");
    drop(rig);
    // THE CONTROL: the same page without the hand clicks the button, so the refusal above is the glide's and not a button that is simply unclickable
    let mut rig = Rig::new();
    let _site = rig.open(MEGA_MENU);
    let mut pointer = Pointer::with_seed(3);
    pointer.moved_to((40.0, 30.0));
    let plain = rig.act("button", "Buy now", "click", false, &mut pointer);
    assert_eq!(text(&plain, "state"), "acted", "{plain:?}");
    assert_eq!(rig.js("window.buy"), Value::Int(1));
}

#[test]
fn a_humanised_pixel_click_glides_and_a_plain_one_does_not() {
    let _g = serial();
    let mut rig = Rig::new();
    let _site = rig.open(TWO_BUTTONS);
    let mut pointer = Pointer::with_seed(9);
    pointer.moved_to((40.0, 30.0));
    let before = f(&rig.js("window.mm"));
    let res = {
        let mut d = RealDrive::new(&rig.browser, &rig.page, &mut rig.state);
        act_at_with(&mut d, &mut rig.refs, &Value::Int(680), &Value::Int(440), "click", 15.0, Some(&mut pointer as &mut dyn PointerModel), None, &mut NoHooks, true, 1.0).expect("a step")
    };
    assert_eq!(text(&res, "state"), "unverified:pixel", "{res:?}");
    assert_eq!(res.get("humanize"), Some(&Value::Bool(true)));
    assert!(res.get("glide_seconds").is_some_and(|v| f(v) > 0.2), "{res:?}");
    assert!(f(&rig.js("window.mm")) - before >= 15.0);
    assert_eq!(rig.js("window.hits"), Value::List(vec![Value::Str("far".into())]));
    // no pointer handed in is no hand, whatever humanize says (`humanize and pointer is not None`)
    let none = {
        let mut d = RealDrive::new(&rig.browser, &rig.page, &mut rig.state);
        act_at_with(&mut d, &mut rig.refs, &Value::Int(680), &Value::Int(440), "click", 15.0, None, None, &mut NoHooks, true, 1.0).expect("a step")
    };
    assert_eq!(none.get("humanize"), Some(&Value::Bool(false)), "{none:?}");
    assert_eq!(none.get("glide_seconds"), Some(&Value::Null));
}
