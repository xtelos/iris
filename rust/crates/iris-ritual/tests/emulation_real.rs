//! P8-33, against the real browser: the emulation door (`iris_ritual::emulation`).
//!
//! * **T-15**: `Emulation.setEmulatedMedia` is acknowledged and changes NOTHING for `hover`, `any-hover`, `pointer` and `any-pointer`, and WORKS for
//!   `prefers-color-scheme` and `prefers-reduced-motion`. Nobody reaches for it for hover (the hover visit moves a real mouse).
//! * **T-20**: under a mobile device THREE VIEWPORTS DISAGREE (the screen is the device's, the layout viewport is 980 CSS px for a page with no viewport meta, and
//!   the picture shows the screen), and a page with no viewport meta lays out at 980. `scale_of` and `css_size` are what a reader divides by.
//! * every device of the table applies, reads back from iris's isolated world and clears; the per-call viewport applies, reads back, is held to its picture's size
//!   and is taken out.
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::time::Duration;

use common::*;
use iris_cdp::{codec, Browser, Deadline, DialogPolicy, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_ritual::emulation::{self, Asked};
use iris_ritual::{closed, visual};
use iris_verdict::Value;

struct Rig {
    // declaration order is drop order: the browser ends before its profile directory is removed
    b: Browser,
    page: Page,
    _profile: ProfileDir,
}

fn rig(window: (u32, u32), dpr: u32) -> Rig {
    let profile = ProfileDir::create(&std::env::temp_dir()).expect("profile dir");
    let mut opts = LaunchOptions::new(chrome(), profile.path());
    opts.window = window;
    opts.dpr = i64::from(dpr);
    opts.dialogs = DialogPolicy::Dismiss;
    opts.trace_sent = true;
    let b = Browser::launch(&opts).unwrap_or_else(|e| panic!("launch: {e}"));
    let page = b.attach_page(Deadline::after(Duration::from_secs(15))).unwrap_or_else(|e| panic!("attach: {e}"));
    {
        let mut st = b.emulated();
        st.window = Some((i64::from(window.0), i64::from(window.1)));
        st.dpr = Some(f64::from(dpr));
    }
    Rig { b, page, _profile: profile }
}

fn go(r: &Rig, url: &str) {
    r.b.navigate(&r.page, url, Deadline::after(Duration::from_secs(20))).unwrap_or_else(|e| panic!("navigate {url}: {e}"));
}

/// One JSON-stringified reading in iris's isolated world.
fn read(r: &Rig, expr: &str) -> Value {
    let raw = closed::probe_top(&r.b, &r.page, &format!("JSON.stringify({expr})"), 10.0).unwrap_or_else(|e| panic!("probe {expr}: {e}"));
    let Value::Str(text) = raw else { panic!("not text: {raw:?}") };
    iris_state::json::loads(text.as_bytes()).expect("json")
}

fn num(v: &Value, key: &str) -> f64 {
    match v.get(key) {
        Some(Value::Int(n)) => *n as f64,
        Some(Value::Float(f)) => *f,
        other => panic!("{key}: {other:?} in {v:?}"),
    }
}

fn media(r: &Rig, q: &str) -> bool {
    matches!(read(r, &format!("matchMedia({q:?}).matches")), Value::Bool(true))
}

const PLAIN: &str = "<!doctype html><meta charset=utf-8><title>plain</title><style>body{margin:0}</style><h1>Plain</h1><p>No viewport meta.</p>";
const META: &str = "<!doctype html><meta charset=utf-8><meta name=viewport content=\"width=device-width, initial-scale=1\"><title>meta</title><style>body{margin:0}</style><h1>Meta</h1>";

#[test]
fn t15_hover_and_pointer_emulation_are_acknowledged_and_do_nothing_while_colour_scheme_and_reduced_motion_work() {
    let _g = serial();
    let r = rig((1280, 800), 1);
    let site = Fixture::start(|_, _| Reply::html(PLAIN));
    go(&r, &site.url("/"));
    // the baseline of a browser launched as iris launches it: no hover, no pointer (the launch's `NO_HOVER_BLINK_SETTINGS`; Chrome for Testing 161 reports hover and a fine pointer without it)
    assert!(media(&r, "(hover: none)") && !media(&r, "(hover: hover)") && !media(&r, "(pointer: coarse)"));
    // the four features are ACKNOWLEDGED (`ok`) and change nothing: the call that "fixes" unverifiable:hover and ships a change that does nothing
    let features = ["hover", "any-hover"].iter().map(|n| ("hover", n)).chain(["pointer", "any-pointer"].iter().map(|n| ("coarse", n))).map(|(v, n)| codec::dict(vec![("name", Value::Str((*n).to_string())), ("value", Value::Str(v.to_string()))])).collect();
    r.b.call(Some(&r.page.session), "Emulation.setEmulatedMedia", codec::dict(vec![("features", Value::List(features))]), Deadline::after(Duration::from_secs(5))).expect("acknowledged");
    for q in ["(hover: hover)", "(any-hover: hover)", "(pointer: coarse)", "(any-pointer: coarse)"] {
        assert!(!media(&r, q), "{q} must still be false: the emulation of this feature does nothing");
    }
    assert!(media(&r, "(hover: none)"), "and `(hover: none)` is still true");
    // the two that work: through the door, read back from the document
    let mut dark = emulation::apply(&r.b, &r.page, Some("dark"), true, None).expect("an ask");
    emulation::read_back(&r.b, &r.page, &mut dark, None);
    assert_eq!(dark.get("read_back"), Some(&Value::Bool(true)), "{dark:?}");
    assert!(media(&r, "(prefers-color-scheme: dark)") && media(&r, "(prefers-reduced-motion: reduce)"));
    let mut light = emulation::apply(&r.b, &r.page, Some("light"), false, None).expect("an ask");
    emulation::read_back(&r.b, &r.page, &mut light, None);
    assert_eq!(light.get("read_back"), Some(&Value::Bool(true)), "{light:?}");
    assert!(media(&r, "(prefers-color-scheme: light)") && !media(&r, "(prefers-color-scheme: dark)"));
    // NOTHING ASKED MAKES NO CALL AT ALL
    let before = r.b.sent().iter().filter(|m| m.contains("Emulation.")).count();
    assert!(emulation::apply(&r.b, &r.page, None, false, None).is_none());
    assert_eq!(r.b.sent().iter().filter(|m| m.contains("Emulation.")).count(), before);
    // a scheme outside the closed set is refused by name
    assert_eq!(emulation::check(Some("Dark")), Err("color_scheme must be one of light, dark, got 'Dark'".to_string()));
}

#[test]
fn t20_under_a_mobile_device_three_viewports_disagree_and_a_page_with_no_viewport_meta_lays_out_at_980() {
    let _g = serial();
    let d = emulation::device("iphone-15").unwrap();
    let r = rig((d.width as u32, d.height as u32), emulation::device_launch_dpr(d));
    let plain = Fixture::start(|_, _| Reply::html(PLAIN));
    let meta = Fixture::start(|_, _| Reply::html(META));
    let mut rec = emulation::apply_device(&r.b, &r.page, d, None);
    emulation::read_back_device(&r.b, &r.page, &mut rec, None);
    assert_eq!(rec.get("read_back"), Some(&Value::Bool(true)), "{rec:?}");
    go(&r, &plain.url("/"));
    let v = read(&r, "{iw: innerWidth, cw: document.documentElement.clientWidth, sw: screen.width, sh: screen.height, dpr: devicePixelRatio, coarse: matchMedia('(pointer: coarse)').matches}");
    assert_eq!(num(&v, "sw"), 393.0, "the screen is the device's: {v:?}");
    assert_eq!(num(&v, "cw"), 980.0, "a page with no viewport meta lays out at 980 CSS px: {v:?}");
    assert_eq!(num(&v, "iw"), 980.0, "{v:?}");
    assert_eq!(v.get("coarse"), Some(&Value::Bool(true)));
    // the three disagree: the screen (393), the layout (980) and the picture (the screen's pixels, scaled to fit), which is `window / page scale` CSS px
    let scale = emulation::page_scale(&r.b, &r.page).expect("the browser's own layout metrics");
    assert!((scale - 393.0 / 980.0).abs() < 0.01, "the page is shown scaled to fit: {scale}");
    let (w, _) = emulation::css_size(&r.b, &r.page).expect("css size");
    assert!((w - 980.0).abs() < 2.0, "the picture shows the 980 px layout: {w}");
    // a page WITH a viewport meta lays out at the device width and is not scaled
    go(&r, &meta.url("/"));
    let m = read(&r, "{iw: innerWidth, cw: document.documentElement.clientWidth}");
    assert_eq!((num(&m, "iw"), num(&m, "cw")), (393.0, 393.0), "{m:?}");
    let scale = emulation::page_scale(&r.b, &r.page).expect("scale");
    assert!((scale - 1.0).abs() < 0.001, "{scale}");
    assert_eq!(emulation::css_size(&r.b, &r.page).map(|(w, h)| (w.round() as i64, h.round() as i64)), Some((393, 852)));
}

#[test]
fn scale_of_is_the_pictures_width_over_the_window_times_the_page_scale_and_never_asks_the_page() {
    let _g = serial();
    let d = emulation::device("iphone-15").unwrap();
    let plain = Fixture::start(|_, _| Reply::html(PLAIN));
    // no device: the PNG's width over the window (a ratio of 1 at dpr 1), and without a PNG the ratio the browser launched with
    let r = rig((1280, 800), 1);
    go(&r, &plain.url("/"));
    let png = visual::screenshot(&r.b, &r.page, 10.0).expect("a capture");
    assert_eq!(emulation::png_size(&png), Some((1280, 800)));
    assert_eq!(emulation::scale_of(&r.b, &r.page, Some(&png)), Some(1.0));
    assert_eq!(emulation::scale_of(&r.b, &r.page, None), Some(1.0));
    drop(r);
    // under a device the picture is 393 x 3 pixels wide and the layout is shown scaled to fit: the CSS pixel is `dpr * page scale` pixels, 1.2 and not 3
    let r = rig((d.width as u32, d.height as u32), emulation::device_launch_dpr(d));
    let mut rec = emulation::apply_device(&r.b, &r.page, d, None);
    emulation::read_back_device(&r.b, &r.page, &mut rec, None);
    assert_eq!(rec.get("read_back"), Some(&Value::Bool(true)), "{rec:?}");
    go(&r, &plain.url("/"));
    let png = visual::screenshot(&r.b, &r.page, 10.0).expect("a capture");
    assert_eq!(emulation::png_width(&png), Some(1179), "393 x 3");
    let scale = emulation::scale_of(&r.b, &r.page, Some(&png)).expect("readable");
    assert!((scale - 3.0 * 393.0 / 980.0).abs() < 0.03, "1.2, not 3: {scale}");
    // a page that redefines `devicePixelRatio` moves nothing: the scale is iris's side of the glass
    r.b.page_world_evaluate(&r.page.session, "Object.defineProperty(window, 'devicePixelRatio', {get: () => 100}); 0", Deadline::after(Duration::from_secs(5))).expect("redefine");
    let again = emulation::scale_of(&r.b, &r.page, Some(&png)).expect("readable");
    assert!((again - scale).abs() < 1e-9, "{again} vs {scale}");
}

#[test]
fn every_device_of_the_table_applies_reads_back_from_the_document_and_clears() {
    let _g = serial();
    let plain = Fixture::start(|_, _| Reply::html(PLAIN));
    for d in &emulation::DEVICES {
        let r = rig((1280, 800), 1);
        let mut rec = emulation::apply_device(&r.b, &r.page, d, None);
        assert_eq!(rec.get("applied"), Some(&Value::Bool(true)), "{}: {rec:?}", d.name);
        emulation::read_back_device(&r.b, &r.page, &mut rec, None);
        assert_eq!(rec.get("read_back"), Some(&Value::Bool(true)), "{}: {rec:?}", d.name);
        let st = r.b.emulated().clone();
        assert_eq!((st.window, st.device.as_deref()), (Some((d.width, d.height)), Some(d.name)), "the browser says what it now looks like");
        go(&r, &plain.url("/"));
        let ua = read(&r, "navigator.userAgent");
        assert_eq!(ua.as_str(), Some(d.ua), "{}", d.name);
        let cleared = emulation::clear_device(&r.b, &r.page, None).expect("a device was applied");
        assert_eq!(cleared.get("cleared"), Some(&Value::Bool(true)), "{cleared:?}");
        let st = r.b.emulated().clone();
        assert_eq!((st.window, st.dpr, st.device), (Some((1280, 800)), Some(1.0), None), "the launch size and ratio are back");
        go(&r, &plain.url("/"));
        assert_ne!(read(&r, "navigator.userAgent").as_str(), Some(d.ua), "{}: the user agent is back to the browser's own", d.name);
    }
}

#[test]
fn a_per_call_viewport_is_read_back_held_to_its_pictures_size_and_taken_out_on_every_way_out() {
    let _g = serial();
    let plain = Fixture::start(|_, _| Reply::html(PLAIN));
    let r = rig((1280, 800), 1);
    go(&r, &plain.url("/"));
    let n = |t: &str| Asked::Number(Value::int_from_decimal(t).unwrap());
    let ask = emulation::check_viewport(Some(&n("500")), Some(&n("600")), None, None).unwrap();
    let (png, rec) = emulation::viewport_override(&r.b, &r.page, &ask, None, None, |vp| {
        let vp = vp.expect("asked");
        assert_eq!(vp.read_back, Some(true), "{:?}", vp.reason);
        assert_eq!(vp.settled, Some(true), "{:?}", vp.settle);
        assert_eq!(r.b.emulated().window, Some((500, 600)), "while the override is in force the browser says so");
        visual::screenshot(&r.b, &r.page, 10.0).expect("a capture")
    });
    let mut rec = rec.expect("record");
    assert_eq!(emulation::png_size(&png), Some((500, 600)), "the picture is width x dpr by height x dpr");
    emulation::check_capture(&mut rec, &png);
    assert_eq!(rec.read_back, Some(true), "{:?}", rec.reason);
    assert_eq!((rec.restored, rec.will_retry), (Some(true), false), "taken out: {:?}", rec.restore_error);
    assert_eq!(r.b.emulated().window, Some((1280, 800)), "the session the next call sees is the session this one found");
    assert!(r.b.emulated().viewport_live.is_none() && r.b.emulated().viewport_stale.is_none());
    assert_eq!(emulation::png_size(&visual::screenshot(&r.b, &r.page, 10.0).unwrap()), Some((1280, 800)));
    // a picture that is not the asked size is not kept
    let mut lie = emulation::launch_record(&r.b, &r.page, (1280, 800), 1, None);
    assert_eq!(lie.read_back, Some(true), "a page born at the window reads back as such: {:?}", lie.reason);
    assert_eq!(lie.reached, "launch");
    emulation::check_capture(&mut lie, &png);
    assert_eq!(lie.read_back, Some(false));
    assert!(lie.reason.as_deref().is_some_and(|r| r.contains("which is a 1280x800 picture, and the capture is 500x600")), "{:?}", lie.reason);
    // on a session opened as a device the override keeps the device's kind (`mobile: true`) and is put back to THAT device, never cleared
    drop(r);
    let d = emulation::device("iphone-15").unwrap();
    let r = rig((d.width as u32, d.height as u32), emulation::device_launch_dpr(d));
    let mut dev = emulation::apply_device(&r.b, &r.page, d, None);
    emulation::read_back_device(&r.b, &r.page, &mut dev, None);
    go(&r, &plain.url("/"));
    let ask = emulation::check_viewport(Some(&n("500")), None, None, None).unwrap();
    let ((), rec) = emulation::viewport_override(&r.b, &r.page, &ask, None, Some(0.0), |vp| {
        let vp = vp.expect("asked");
        assert!(vp.mobile && vp.read_back == Some(true), "{vp:?}");
    });
    let rec = rec.unwrap();
    assert_eq!(rec.restored, Some(true), "{:?}", rec.restore_error);
    let st = r.b.emulated().clone();
    assert_eq!((st.window, st.dpr, st.device.as_deref()), (Some((393, 852)), Some(3.0), Some("iphone-15")), "back to the phone, not to a desktop");
    let back = read(&r, "{sw: screen.width, ua: navigator.userAgent}");
    assert_eq!(num(&back, "sw"), 393.0);
}
