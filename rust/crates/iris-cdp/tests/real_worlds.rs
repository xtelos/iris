//! I-7, T-12 and T-13 against the real `chrome-headless-shell` (P8-19): every measuring probe runs in iris's isolated world.

mod common;

use std::path::Path;

use common::{serial, within, Reply, Rig, Site};
use iris_cdp::codec::{self, Value};
use iris_cdp::generated::page;
use iris_cdp::CdpError;

/// A page that lies about everything a probe measures with, on the page's own wrappers.
const HOSTILE: &str = r#"<body style="margin:0"><div id=box style="width:300px;height:50px">x</div>
<script>
Object.defineProperty(window,'innerWidth',{get:function(){return 7}});
JSON.stringify=function(){return '"lie"'};
Array.prototype.map=function(){return ['lie']};
Element.prototype.getBoundingClientRect=function(){return {width:1,height:1,top:0,left:0,right:1,bottom:1,x:0,y:0}};
</script></body>"#;

fn frame(rig: &Rig) -> String {
    rig.browser.command(Some(rig.s()), &page::GetFrameTree {}, within(5)).expect("frame tree").frame_tree.frame.id
}

fn int(v: Value) -> i64 {
    match v {
        Value::Int(n) => n,
        Value::Float(f) => f as i64,
        other => panic!("{other:?}"),
    }
}

/// T-12: a page can redefine `innerWidth`, `JSON`, `Array.prototype` and `getBoundingClientRect`. In the page's world the lies are
/// read; in the isolated world the browser's own values are.
#[test]
fn t12_a_page_that_redefines_what_a_probe_measures_with_cannot_move_the_isolated_world() {
    let _g = serial();
    let site = Site::start(|_| Reply::html(HOSTILE));
    let rig = Rig::new();
    rig.go(&site.url("/"));
    // the premise, through the page-world door: the page's lies are what the page's world reads
    let page_view = rig.browser.page_world_evaluate(rig.s(), "[innerWidth, JSON.stringify([1]), [1,2].map(function(x){return x}).length, document.getElementById('box').getBoundingClientRect().width].join('|')", within(5)).unwrap();
    assert_eq!(page_view, Value::Str("7|\"lie\"|1|1".into()), "the page really did rewrite its own world");
    // the probe, through the world handle: the browser's values
    let world = rig.browser.world(rig.s(), &frame(&rig), within(5)).expect("an isolated world");
    let from = rig.browser.sent().len();
    let read = |expr: &str| rig.browser.probe(&world, expr, within(5)).unwrap_or_else(|e| panic!("{expr}: {e}"));
    assert!(int(read("innerWidth")) > 300, "innerWidth is the window's, not the page's 7");
    assert_eq!(read("JSON.stringify([1])"), Value::Str("[1]".into()));
    assert_eq!(int(read("[1,2].map(function(x){return x*2}).length")), 2);
    assert_eq!(int(read("document.getElementById('box').getBoundingClientRect().width")), 300);
    // I-7 as a property of what was SENT: every Runtime.evaluate the probe API made names its world
    let evaluates: Vec<String> = rig.browser.sent().split_off(from).into_iter().filter(|m| m.contains("\"Runtime.evaluate\"")).collect();
    assert_eq!(evaluates.len(), 4);
    assert!(evaluates.iter().all(|m| m.contains("\"contextId\":")), "{evaluates:?}");
}

/// A navigation clears the contexts and Chrome re-creates the world by name for the new document: a handle from before it is met by
/// "Cannot find context" and replaced once, and the read is still the browser's.
#[test]
fn t12_a_world_handle_survives_a_navigation() {
    let _g = serial();
    let site = Site::start(|_| Reply::html(HOSTILE));
    let rig = Rig::new();
    rig.go(&site.url("/a"));
    let world = rig.browser.world(rig.s(), &frame(&rig), within(5)).unwrap();
    let before = world.context_id();
    rig.go(&site.url("/b"));
    let got = rig.browser.probe(&world, "JSON.stringify({a:1})", within(5)).expect("a probe on the old handle");
    assert_eq!(got, Value::Str("{\"a\":1}".into()));
    let _ = before;
}

/// I-7 fails closed: a world that cannot be had is `WorldUnavailable`, and NOTHING reaches the page, never a pass. The raw door
/// refuses what would run in the page's world without naming one.
#[test]
fn i7_no_world_means_nothing_is_evaluated_and_the_raw_door_will_not_evaluate_in_the_page() {
    let _g = serial();
    let rig = Rig::new();
    rig.go("about:blank");
    let from = rig.browser.sent().len();
    let err = rig.browser.world(rig.s(), "no-such-frame", within(5)).expect_err("no such frame");
    assert!(matches!(err, CdpError::WorldUnavailable(_)), "{err}");
    assert!(rig.browser.sent().split_off(from).iter().all(|m| !m.contains("\"Runtime.evaluate\"")), "nothing was evaluated anywhere");
    let sent_before_refusals = rig.browser.sent().len();
    for (method, params) in [
        ("Runtime.evaluate", codec::dict(vec![("expression", Value::Str("1".into()))])),
        ("Runtime.callFunctionOn", codec::dict(vec![("functionDeclaration", Value::Str("function(){}".into()))])),
        ("DOM.resolveNode", codec::dict(vec![("nodeId", Value::Int(1))])),
        ("Page.addScriptToEvaluateOnNewDocument", codec::dict(vec![("source", Value::Str("1".into()))])),
        ("Runtime.compileScript", codec::dict(vec![("expression", Value::Str("1".into())), ("sourceURL", Value::Str("x".into())), ("persistScript", Value::Bool(true))])),
        ("Runtime.runScript", codec::dict(vec![("scriptId", Value::Str("1".into()))])),
        ("Runtime.globalLexicalScopeNames", codec::dict(vec![])),
        ("Page.addScriptToEvaluateOnLoad", codec::dict(vec![("scriptSource", Value::Str("1".into()))])),
        ("Page.reload", codec::dict(vec![("scriptToEvaluateOnLoad", Value::Str("1".into()))])),
        ("Debugger.evaluateOnCallFrame", codec::dict(vec![("callFrameId", Value::Str("1".into())), ("expression", Value::Str("1".into()))])),
        ("Debugger.setScriptSource", codec::dict(vec![("scriptId", Value::Str("1".into())), ("scriptSource", Value::Str("1".into()))])),
        ("Debugger.setBreakpointByUrl", codec::dict(vec![("lineNumber", Value::Int(0)), ("condition", Value::Str("1".into()))])),
    ] {
        let err = rig.browser.call(Some(rig.s()), method, params, within(5)).expect_err("refused");
        assert_eq!(err.kind(), "cdp-refused", "{method}: {err}");
    }
    assert_eq!(rig.browser.sent().len(), sent_before_refusals, "a refusal sends nothing at all");
}

/// The probe's own errors are named: a thrown exception is `Threw`, and `undefined` is Null.
#[test]
fn a_probe_that_throws_is_named_and_undefined_is_null() {
    let _g = serial();
    let rig = Rig::new();
    rig.go("about:blank");
    let world = rig.browser.world(rig.s(), &frame(&rig), within(5)).unwrap();
    assert!(matches!(rig.browser.probe(&world, "throw new Error('nope')", within(5)), Err(CdpError::Threw(m)) if m.contains("nope")));
    assert_eq!(rig.browser.probe(&world, "undefined", within(5)).unwrap(), Value::Null);
}

/// The asset text as the frozen Python renders it: `/*@iris:NAME*/` markers replaced by `jsprelude/piece.NAME.js`, recursively.
fn expand(text: &str, assets: &Path) -> String {
    let mut out = text.to_string();
    for _ in 0..8 {
        let Some(start) = out.find("/*@iris:") else { break };
        let end = start + out[start..].find("*/").expect("a marker is closed") + 2;
        let name = out[start + "/*@iris:".len()..end - 2].to_string();
        let piece = std::fs::read_to_string(assets.join(format!("jsprelude/piece.{name}.js"))).unwrap_or_else(|e| panic!("piece {name}: {e}"));
        out.replace_range(start..end, &piece);
    }
    assert!(!out.contains("/*@iris:"), "unexpanded marker");
    out
}

/// T-13: a `<form>` answers its controls by name BEFORE its own methods, in EVERY world, the isolated one included. With a control
/// named `checkValidity` in it, `form.checkValidity` IS that control, so a probe calls the PROTOTYPE's method (the carried
/// `assertions/FORM_VALIDITY.js` asset does), and a validity it cannot ask is `unread`, never valid.
#[test]
fn t13_a_forms_named_control_shadows_its_methods_in_the_isolated_world_too_and_the_probe_still_reads_it_invalid() {
    let _g = serial();
    let site = Site::start(|_| Reply::html("<form id=f><input type=hidden name=checkValidity><input name=n required></form>"));
    let rig = Rig::new();
    rig.go(&site.url("/"));
    let world = rig.browser.world(rig.s(), &frame(&rig), within(5)).unwrap();
    // the premise: in the iris world `form.checkValidity` is the hidden input, not a function
    assert_eq!(rig.browser.probe(&world, "typeof document.getElementById('f').checkValidity", within(5)).unwrap(), Value::Str("object".into()));
    // the carried probe
    let assets = Path::new(env!("CARGO_MANIFEST_DIR")).join("../iris-js/assets");
    let js = expand(&std::fs::read_to_string(assets.join("assertions/FORM_VALIDITY.js")).expect("the asset"), &assets);
    let Value::Str(raw) = rig.browser.probe(&world, &js, within(10)).expect("the form probe") else { panic!("a JSON string") };
    let out = iris_state::json::loads(raw.as_bytes()).expect("json");
    assert_eq!(out.get("forms"), Some(&Value::Int(1)));
    assert_eq!(out.get("valid"), Some(&Value::Int(0)), "an invalid form is never read as valid: {raw}");
    assert_eq!(out.get("unread"), Some(&Value::Int(0)), "{raw}");
    let Some(Value::List(invalid)) = out.get("invalid") else { panic!("{raw}") };
    assert_eq!(invalid.len(), 1, "{raw}");
}
