//! The page scripts of the page checks (P8-29), assembled from the pinned assets of P8-15 (`rust/crates/iris-js/assets/`) the way the frozen
//! Python assembles them: `jsprelude.expand((LITERAL) % (holes))`. The `%` format is applied to the literal BEFORE the prelude pieces are
//! expanded, so a `%` inside a piece is never read as a hole.
//!
//! Every expression this builds is compared with the one the frozen Python sends, byte for byte, by its SHA-256 recorded in
//! `iris-js/assets/SITES.json` (`tests/page_scripts.rs`): a hole filled wrongly, a marker not expanded or an asset edited is red there, never in a
//! page.

use iris_verdict::{pystr, Value};

use crate::scripts::expand;

const OVERFLOW_READ: &str = include_str!("../../iris-js/assets/overflow/READ.js");
const IMAGES_READ: &str = include_str!("../../iris-js/assets/images/READ.js");
const OCCLUSION_SWEEP: &str = include_str!("../../iris-js/assets/occlusion/SWEEP.js");
const OCCLUSION_DESCRIBE: &str = include_str!("../../iris-js/assets/occlusion/DESCRIBE_FN.js");
const CONTRAST_HARVEST: &str = include_str!("../../iris-js/assets/contrast/HARVEST.js");
const CONTRAST_MEASURE: &str = include_str!("../../iris-js/assets/contrast/MEASURE.js");
const CONTRAST_PARSE: &str = include_str!("../../iris-js/assets/contrast/PARSE_COLOURS.js");
const VISUAL_INK: &str = include_str!("../../iris-js/assets/visual/INK.js");
const VISUAL_VIEWPORT: &str = include_str!("../../iris-js/assets/visual/VIEWPORT.js");
const CLIPPING_SOURCE: &str = include_str!("../../iris-js/assets/clipping/source.js");
const HOVER_HEAD: &str = include_str!("../../iris-js/assets/ritual_hover/HOVER_GATED_EXPR.1.js");
const HOVER_INVISIBLE: &str = include_str!("../../iris-js/assets/ritual_hover/HOVER_INVISIBLE_JS.js");
const HOVER_BARE: &str = include_str!("../../iris-js/assets/ritual_hover/HOVER_BARE_JS.js");
const HOVER_PAINT: &str = include_str!("../../iris-js/assets/ritual_hover/HOVER_PAINT_JS.js");
const HOVER_TAIL: &str = include_str!("../../iris-js/assets/ritual_hover/HOVER_GATED_EXPR.2.js");
const OFFSCREEN_READ: &str = include_str!("../../iris-js/assets/offscreen/READ.js");
const FRAMES_OWNER: &str = include_str!("../../iris-js/assets/frames/OWNER_FN.js");
const FRAMES_SCROLL_KEEP: &str = include_str!("../../iris-js/assets/frames/SCROLL_KEEP.js");
const FRAMES_SCROLL_PUT: &str = include_str!("../../iris-js/assets/frames/SCROLL_PUT.js");
const MEASURE_NODE_HEAD: &str = include_str!("../../iris-js/assets/measure/NODE_FN.1.js");
const MEASURE_NODE_TAIL: &str = include_str!("../../iris-js/assets/measure/NODE_FN.2.js");
const MEASURE_VIEWPORT: &str = include_str!("../../iris-js/assets/measure/VIEWPORT.js");
const FILMSTRIP_FILM: &str = include_str!("../../iris-js/assets/filmstrip/FILM.js");
const RECURRENCE_SWEEP: &str = include_str!("../../iris-js/assets/recurrence/SWEEP.js");
const LEARN_LINKS: &str = include_str!("../../iris-js/assets/learn/LINKS.js");
const LEARN_MOUNT: &str = include_str!("../../iris-js/assets/learn/MOUNT.js");
const REGIONS_MEASURE: &str = include_str!("../../iris-js/assets/regions/MEASURE.js");
const OBSERVE_WHERE: &str = include_str!("../../iris-js/assets/observe/where.js");
const IDENTITY_READER: &str = include_str!("../../iris-js/assets/identity/READER.js");
const REACH_SWEEP: &str = include_str!("../../iris-js/assets/reach/SWEEP.js");
const REACH_RECORD_LISTING: &str = include_str!("../../iris-js/assets/reach/RECORD_LISTING.js");
const REACH_READ_TAIL: &str = include_str!("../../iris-js/assets/reach/READ.js");
const REACH_HANDLER_ARM: &str = include_str!("../../iris-js/assets/reach/HANDLER_ARM.js");
const REACH_HANDLER_SEND: &str = include_str!("../../iris-js/assets/reach/HANDLER_SEND.js");
const REACH_HANDLER_DISARM: &str = include_str!("../../iris-js/assets/reach/HANDLER_DISARM.js");
const ACT_MEASURE: &str = include_str!("../../iris-js/assets/actions_gate/MEASURE.js");
const ACT_ON_PAGE: &str = include_str!("../../iris-js/assets/actions_gate/on_page.js");
const ACT_NATIVE: &str = include_str!("../../iris-js/assets/jsprelude/NATIVE.js");
const ACT_READ_STATE: &str = include_str!("../../iris-js/assets/actions_readbacks/READ_STATE.js");
const ACT_READ_RECHECK: &str = include_str!("../../iris-js/assets/actions_readbacks/READ_RECHECK.js");
const ACT_READ_PLAIN: &str = include_str!("../../iris-js/assets/actions_readbacks/READ_PLAIN.js");
const ACT_READ_PAGE_STATE: &str = include_str!("../../iris-js/assets/actions_readbacks/READ_PAGE_STATE.js");
const ACT_READ_PAGE_DISABLED: &str = include_str!("../../iris-js/assets/actions_readbacks/READ_PAGE_DISABLED.js");
const ACT_SCROLL_STATE: &str = include_str!("../../iris-js/assets/actions_readbacks/SCROLL_STATE.js");
const ACT_SELECT_OPTION: &str = include_str!("../../iris-js/assets/actions_readbacks/SELECT_OPTION.js");
const ACT_ARM_CONTEXTMENU: &str = include_str!("../../iris-js/assets/actions_readbacks/ARM_CONTEXTMENU.js");
const ACT_READ_CONTEXTMENU: &str = include_str!("../../iris-js/assets/actions_readbacks/READ_CONTEXTMENU.js");
const ACT_FINGERPRINT: &str = include_str!("../../iris-js/assets/actions_readbacks/FINGERPRINT.js");
const ACT_DRAG_PROBE: &str = include_str!("../../iris-js/assets/actions_verbs/perform_drag.js");
const RECEIPT_ARM: &str = include_str!("../../iris-js/assets/receipt/ARM.js");
const RECEIPT_DISARM: &str = include_str!("../../iris-js/assets/receipt/DISARM.js");
const PIXEL_AT_POINT: &str = include_str!("../../iris-js/assets/pixel/AT_POINT.js");
const REACH_ADDRESS_1: &str = include_str!("../../iris-js/assets/reach/ADDRESS.1.js");
const REACH_ADDRESS_2: &str = include_str!("../../iris-js/assets/reach/ADDRESS.2.js");
const REACH_ADDRESS_3: &str = include_str!("../../iris-js/assets/reach/ADDRESS.3.js");
const REACH_RECORD_ADDRESS: &str = include_str!("../../iris-js/assets/reach/RECORD_ADDRESS.js");
const REACH_WHY_MISSING: &str = include_str!("../../iris-js/assets/reach/WHY_MISSING.js");
const MEASURE_FIND_FN: &str = include_str!("../../iris-js/assets/measure/FIND_FN.js");
const KEYBOARD_ENUM: &str = include_str!("../../iris-js/assets/keyboard/enum_expr.js");
const KEYBOARD_FOCUS: &str = include_str!("../../iris-js/assets/keyboard/FOCUS.js");
const KEYBOARD_START: &str = include_str!("../../iris-js/assets/keyboard/START.js");
const KEYBOARD_END: &str = include_str!("../../iris-js/assets/keyboard/END.js");
const KEYBOARD_GONE: &str = include_str!("../../iris-js/assets/keyboard/GONE.js");
const KEYBOARD_NAMES: &str = include_str!("../../iris-js/assets/keyboard/NAMES.js");

/// `occlusion._CONTROL_SELECTOR`.
pub const CONTROL_SELECTOR: &str = "a[href], button, input:not([type=hidden]), select, textarea, summary, [role=button], [role=link], [role=checkbox], [role=radio], [role=switch], [role=tab], [role=menuitem], [role=combobox], [role=textbox], [contenteditable=true]";

/// `jsprelude.WALK_LIMIT`.
pub const WALK_LIMIT: i64 = 250_000;

/// `json.dumps(text)`: a JSON string, `ensure_ascii`.
#[must_use]
pub fn json_str(s: &str) -> String {
    format!("\"{}\"", pystr::json_inner(s, true))
}

/// `json.dumps(value)` with the default separators (`", "` and `": "`), `ensure_ascii`, keys in the order they hold.
#[must_use]
pub fn dumps(v: &Value) -> String {
    match v {
        Value::Null => "null".to_string(),
        Value::Bool(b) => (if *b { "true" } else { "false" }).to_string(),
        Value::Int(n) => n.to_string(),
        Value::BigInt(d) => d.clone(),
        Value::Float(f) => {
            if f.is_nan() {
                "NaN".to_string()
            } else if f.is_infinite() {
                (if *f > 0.0 { "Infinity" } else { "-Infinity" }).to_string()
            } else {
                pystr::float_repr(*f)
            }
        }
        Value::Str(s) => json_str(s),
        Value::List(items) => format!("[{}]", items.iter().map(dumps).collect::<Vec<_>>().join(", ")),
        Value::Dict(items) => format!("{{{}}}", items.iter().map(|(k, x)| format!("{}: {}", json_str(k), dumps(x))).collect::<Vec<_>>().join(", ")),
    }
}

/// `template % args`, for the two conversions the assets use: `%d`, `%s` and the literal `%%`.
///
/// # Panics
/// A conversion the assets do not use, or more conversions than arguments: both are a defect of an asset, found by the first test.
#[must_use]
pub fn pct(template: &str, args: &[String]) -> String {
    let mut out = String::with_capacity(template.len() + 64);
    let mut next = args.iter();
    let mut chars = template.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('%') => out.push('%'),
            Some('d' | 's') => out.push_str(next.next().unwrap_or_else(|| panic!("an asset names more `%` conversions than it was given"))),
            other => panic!("an asset holds a `%` conversion the page checks do not use: {other:?}"),
        }
    }
    assert!(next.next().is_none(), "an asset was given more arguments than it has conversions");
    out
}

fn n(v: i64) -> String {
    v.to_string()
}

/// `overflow._READ` (`% (SCAN_LIMIT, MAX_NAMED)`).
#[must_use]
pub fn overflow_read() -> String {
    expand(&pct(OVERFLOW_READ, &[n(8000), n(4)]))
}

/// `images._READ` (`% (NAME_LIMIT,)`).
#[must_use]
pub fn images_read() -> String {
    expand(&pct(IMAGES_READ, &[n(60)]))
}

/// `occlusion._SWEEP` (`% (json.dumps(_CONTROL_SELECTOR), SCAN_LIMIT, MAX_NAMED * 4, MAX_NAMED * 4)`).
#[must_use]
pub fn occlusion_sweep() -> String {
    expand(&pct(OCCLUSION_SWEEP, &[json_str(CONTROL_SELECTOR), n(400), n(16), n(16)]))
}

/// `occlusion._DESCRIBE_FN`.
#[must_use]
pub fn occlusion_describe() -> String {
    expand(OCCLUSION_DESCRIBE)
}

/// `contrast._HARVEST` as a plain page runs it (`% (WALK_LIMIT, SCAN_LIMIT)`).
#[must_use]
pub fn contrast_harvest() -> String {
    expand(&pct(CONTRAST_HARVEST, &[n(WALK_LIMIT), n(600)]))
}

/// `contrast._MEASURE`, a function literal run in the scratch document over the capture.
#[must_use]
pub fn contrast_measure() -> &'static str {
    CONTRAST_MEASURE
}

/// `contrast._PARSE_COLOURS`, a function literal run in the scratch document.
#[must_use]
pub fn contrast_parse() -> &'static str {
    CONTRAST_PARSE
}

/// `visual._INK`, a function literal run in the scratch document.
#[must_use]
pub fn ink_function() -> &'static str {
    VISUAL_INK
}

/// `filmstrip._FILM`, a function literal run in the scratch document over the film's frames.
#[must_use]
pub fn film_function() -> &'static str {
    FILMSTRIP_FILM
}

/// `recurrence._SWEEP`, a function literal run in the scratch document over the film's frames.
#[must_use]
pub fn recurrence_sweep_function() -> &'static str {
    RECURRENCE_SWEEP
}

/// `learn._LINKS`: every same-origin link the document offers, as paths (`jsprelude.expand` applied, as the Python applies it at import).
#[must_use]
pub fn learn_links() -> String {
    expand(LEARN_LINKS)
}

/// `learn._MOUNT`, a function literal run in the scratch document over the film's frames: where the last substantial repaint is.
#[must_use]
pub fn learn_mount_function() -> &'static str {
    LEARN_MOUNT
}

/// `visual._VIEWPORT`.
#[must_use]
pub fn viewport_expr() -> &'static str {
    VISUAL_VIEWPORT
}

/// `offscreen._READ` (`% (SCAN_LIMIT, MAX_NAMED, ...)`), with the arguments the caller names.
#[must_use]
pub fn offscreen_read(args: &[i64]) -> String {
    let a: Vec<String> = args.iter().map(|v| v.to_string()).collect();
    expand(&pct(OFFSCREEN_READ, &a))
}

/// `clipping._READ` (`% (json.dumps(_CONTROL_SELECTOR), SCAN_LIMIT, WALK_LIMIT, MAX_EXAMPLES)`).
#[must_use]
pub fn clipping_read() -> String {
    expand(&pct(CLIPPING_SOURCE, &[json_str(CONTROL_SELECTOR), n(2000), n(WALK_LIMIT), n(5)]))
}

/// `ritual_hover._HOVER_GATED_EXPR`: the stylesheets read for rules that reveal content only on `:hover` (a READ: nothing is hovered).
#[must_use]
pub fn hover_gated() -> String {
    expand(&format!("{HOVER_HEAD}{HOVER_INVISIBLE}{HOVER_BARE}{HOVER_PAINT}{HOVER_TAIL}"))
}

/// `frames._OWNER_FN`: in the parent's world, `this` the frame element: is its document reachable, what it was told to load, and whether it or an
/// ancestor is partly transparent.
#[must_use]
pub fn frames_owner() -> String {
    expand(FRAMES_OWNER)
}

/// `frames._SCROLL_KEEP` with its one hole (`SCROLL_SCAN_LIMIT`): every scroller of one document, by element, with the position it sits at.
#[must_use]
pub fn scroll_keep() -> String {
    expand(FRAMES_SCROLL_KEEP).replace("__LIMIT__", "200000")
}

/// `frames._SCROLL_PUT`: put the ledger back, instantly, and read each one back.
#[must_use]
pub fn scroll_put() -> String {
    expand(FRAMES_SCROLL_PUT)
}

/// `regions._MEASURE`: `% {"lines": LINES_SCANNED_MAX, "keep": LINE_RECTS_MAX}` (a Python dict format, so its two holes are named).
fn regions_measure() -> String {
    REGIONS_MEASURE.replace("%(lines)d", "64").replace("%(keep)d", "8")
}

/// `measure._NODE_FN`: everything about one element that is not geometry, in its own frame's isolated world.
#[must_use]
pub fn measure_node() -> String {
    // the `%` format is applied to `regions._MEASURE` alone, BEFORE it is spliced in and the pieces expanded
    expand(&format!("{MEASURE_NODE_HEAD}{}{MEASURE_NODE_TAIL}", regions_measure()))
}

/// `measure._VIEWPORT`: the top frame's viewport, in the isolated world.
#[must_use]
pub fn measure_viewport() -> &'static str {
    MEASURE_VIEWPORT
}

/// `occlusion._SWEEP_FRAME`: the sweep as a frame runs it, with `POINTS` on so it hands back the points at which each clear control was hit.
#[must_use]
pub fn occlusion_sweep_frame() -> String {
    occlusion_sweep().replacen("var POINTS = false;", "var POINTS = true;", 1)
}

const HOVER_PLAN: &str = include_str!("../../iris-js/assets/ritual_hover/HOVER_PLAN_EXPR.js");
const HOVER_AIM: &str = include_str!("../../iris-js/assets/ritual_hover/HOVER_AIM_EXPR.js");
const HOVER_WATCH: &str = include_str!("../../iris-js/assets/ritual_hover/HOVER_WATCH_EXPR.js");
const HOVER_PRELUDE: &str = include_str!("../../iris-js/assets/ritual_hover/HOVER_PRELUDE_JS.js");
const HOVER_FRAMES: &str = include_str!("../../iris-js/assets/ritual_hover/HOVER_FRAMES_EXPR.js");
const HOVER_RESTORE: &str = include_str!("../../iris-js/assets/ritual_hover/HOVER_RESTORE_EXPR.js");
const HOVER_CLEANUP: &str = include_str!("../../iris-js/assets/ritual_hover/HOVER_CLEANUP_EXPR.js");

/// `ritual_hover._HOVER_PLAN_EXPR` with its selectors (`_hover_plan_expr`): what each plain `:hover` selector gates, read before any mouse moves.
#[must_use]
pub fn hover_plan(selectors: &[String]) -> String {
    let template = HOVER_PLAN.replace("__INVISIBLE__", HOVER_INVISIBLE).replace("__BARE__", HOVER_BARE).replace("__PRELUDE__", HOVER_PRELUDE);
    let list = Value::List(selectors.iter().cloned().map(Value::Str).collect());
    expand(&template).replace("__SELECTORS__", &dumps(&list))
}

/// `ritual_hover._hover_aim_expr`: where to put the pointer for one instance of a selector.
#[must_use]
pub fn hover_aim(selector: &str, index: i64) -> String {
    let template = HOVER_AIM.replace("__INVISIBLE__", HOVER_INVISIBLE).replace("__PRELUDE__", HOVER_PRELUDE);
    expand(&template).replace("__SELECTOR__", &json_str(selector)).replace("__INDEX__", &index.to_string())
}

/// `ritual_hover._hover_watch_expr`: a promise that settles when what one instance gates is `want` (`visible` or `hidden`). Expanded since C-10 (the
/// `own` piece rides in `invisible`), as the Python now expands it.
#[must_use]
pub fn hover_watch(selector: &str, index: i64, want: &str) -> String {
    let template = HOVER_WATCH.replace("__INVISIBLE__", HOVER_INVISIBLE).replace("__PRELUDE__", HOVER_PRELUDE);
    expand(&template).replace("__SELECTOR__", &json_str(selector)).replace("__INDEX__", &index.to_string()).replace("__WANT__", &json_str(want))
}

/// `ritual_hover._HOVER_FRAMES_EXPR`: two frames, or 100 ms.
#[must_use]
pub fn hover_frames() -> &'static str {
    HOVER_FRAMES
}

/// `ritual_hover._HOVER_RESTORE_EXPR`: put the scroll the aim moved back.
#[must_use]
pub fn hover_restore() -> &'static str {
    HOVER_RESTORE
}

/// `ritual_hover._HOVER_CLEANUP_EXPR`: delete the visit's registry from the world.
#[must_use]
pub fn hover_cleanup() -> &'static str {
    HOVER_CLEANUP
}

/// `reach._ADDRESSABLE_SELECTOR`.
pub const REACH_ADDRESSABLE_SELECTOR: &str = "a[href],area[href],button,input,select,textarea,summary,details,audio[controls],video[controls],[contenteditable=''],[contenteditable='true']";
/// `reach._OWNS_CLICKS_SELECTOR`.
pub const REACH_OWNS_CLICKS_SELECTOR: &str = "a[href],area[href],button,input,select,textarea,summary,audio[controls],video[controls]";
/// `reach._ADDRESSABLE_ROLES`.
pub const REACH_ADDRESSABLE_ROLES: &str = "button checkbox combobox link listbox menuitem menuitemcheckbox menuitemradio option radio searchbox slider spinbutton switch tab textbox treeitem";
/// `reach.SCAN_LIMIT`.
pub const REACH_SCAN_LIMIT: i64 = 50_000;
/// `reach.MAX_NAMED`.
pub const REACH_MAX_NAMED: i64 = 6;
/// `reach.TEXT_CHARS`.
pub const REACH_TEXT_CHARS: i64 = 40;

/// `observe._where`: the page's url and title in one round trip.
#[must_use]
pub fn observe_where() -> &'static str {
    OBSERVE_WHERE
}

/// `identity._READER`: a function literal, run with `this` bound to the first node of a listing's refs.
#[must_use]
pub fn identity_reader() -> String {
    expand(IDENTITY_READER)
}

/// `reach._SWEEP`: `% (json.dumps(_ADDRESSABLE_SELECTOR), json.dumps(_OWNS_CLICKS_SELECTOR), json.dumps(_ADDRESSABLE_ROLES), SCAN_LIMIT)`, then the pieces expanded.
fn reach_sweep() -> String {
    expand(&pct(REACH_SWEEP, &[json_str(REACH_ADDRESSABLE_SELECTOR), json_str(REACH_OWNS_CLICKS_SELECTOR), json_str(REACH_ADDRESSABLE_ROLES), n(REACH_SCAN_LIMIT)]))
}

/// `reach._READ`: the sweep, with the listing's recorder (`% (TEXT_CHARS, MAX_NAMED)`), no prologue and `return JSON.stringify(out);` for a tail.
#[must_use]
pub fn reach_read() -> String {
    let record = pct(REACH_RECORD_LISTING, &[n(REACH_TEXT_CHARS), n(REACH_MAX_NAMED)]);
    reach_sweep().replace("__RECORD__", &record).replace("__PROLOGUE__", "").replace("__TAIL__", REACH_READ_TAIL)
}

/// `reach.MAX_CANDIDATES`.
pub const REACH_MAX_CANDIDATES: i64 = 6;

/// `reach._ADDRESS` with its three `__WANT_*__` sentinels filled (`_sweep_for`): the sweep, recording every node the want names, and on a miss why it is missing. The
/// selector and the text are `json.dumps`ed, the position is a number or `null`.
#[must_use]
pub fn reach_address(selector: &str, text: &str, nth: Option<i64>) -> String {
    let record = format!("{}{}", pct(REACH_RECORD_LISTING, &[n(REACH_TEXT_CHARS), n(REACH_MAX_NAMED)]), pct(REACH_RECORD_ADDRESS, &[n(REACH_MAX_CANDIDATES)]));
    let tail = format!("{REACH_ADDRESS_2}{}{REACH_ADDRESS_3}", pct(REACH_WHY_MISSING, &[n(REACH_SCAN_LIMIT), n(REACH_TEXT_CHARS)]));
    let sweep = reach_sweep().replace("__RECORD__", &record).replace("__PROLOGUE__", REACH_ADDRESS_1).replace("__TAIL__", &tail);
    sweep
        .replace("__WANT_NAME__", &json_str(selector))
        .replace("__WANT_TEXT__", &json_str(text))
        .replace("__WANT_NTH__", &nth.map_or_else(|| "null".to_string(), n))
}

/// `reach._HANDLER_ARM % json.dumps(kind)`: the isolated world's capture listener.
#[must_use]
pub fn reach_handler_arm(kind: &str) -> String {
    pct(REACH_HANDLER_ARM, &[json_str(kind)])
}

/// `reach._HANDLER_SEND % (json.dumps(kind), SCAN_LIMIT)`: runs in the PAGE's world and expands no prelude piece (C-10).
#[must_use]
pub fn reach_handler_send(kind: &str) -> String {
    pct(REACH_HANDLER_SEND, &[json_str(kind), n(REACH_SCAN_LIMIT)])
}

/// `reach._HANDLER_DISARM % json.dumps(kind)`.
#[must_use]
pub fn reach_handler_disarm(kind: &str) -> String {
    pct(REACH_HANDLER_DISARM, &[json_str(kind)])
}

/// `measure._FIND_FN`: a function run with `this` bound to a root, to find the nodes a selector names.
#[must_use]
pub fn measure_find_fn() -> String {
    expand(MEASURE_FIND_FN)
}

const LOOK_DRAW: &str = include_str!("../../iris-js/assets/look/DRAW.js");
const LOOK_RECTS: &str = include_str!("../../iris-js/assets/look/RECTS.js");
const LOOK_SCALE: &str = include_str!("../../iris-js/assets/look/scale.js");

/// `look._DRAW % {"png": json.dumps(data_url), "boxes": json.dumps(boxes), "step": int(grid), "scale": ratio}`: runs in a scratch target, over the capture.
#[must_use]
pub fn look_draw(png_data_url: &str, boxes: &Value, step: i64, scale: f64) -> String {
    LOOK_DRAW.replace("%(boxes)s", &dumps(boxes)).replace("%(step)d", &step.to_string()).replace("%(scale)f", &format!("{scale:.6}")).replace("%(png)s", &json_str(png_data_url))
}

/// `look._RECTS`: a function run with `this` bound to a node, answering its rect and the layout viewport as a JSON list of six numbers.
#[must_use]
pub fn look_rects() -> &'static str {
    LOOK_RECTS
}

/// `look._scale`'s probe: the layout viewport.
#[must_use]
pub fn look_scale() -> &'static str {
    LOOK_SCALE
}

// ---------------------------------------------------------------------------------------------------------------------
// the act's page scripts (P8-36): `actions_gate`, `actions_readbacks`, `actions_verbs`, `receipt`, `pixel`
// ---------------------------------------------------------------------------------------------------------------------

/// `actions_gate._MEASURE`: the five preconditions in one round trip, `this` the element.
#[must_use]
pub fn act_measure() -> String {
    expand(ACT_MEASURE)
}

/// `actions_gate._on_page` of a function declaration and its arguments: `"(%s).apply(null, %s)" % (fn, json.dumps(args))`.
#[must_use]
pub fn act_on_page(function: &str, args: &Value) -> String {
    pct(ACT_ON_PAGE, &[function.to_string(), dumps(args)])
}

/// `actions_readbacks._READ_STATE` (`% _NATIVE`).
#[must_use]
pub fn act_read_state() -> String {
    expand(&pct(ACT_READ_STATE, &[ACT_NATIVE.to_string()]))
}

/// `actions_readbacks._READ_RECHECK` (`% _NATIVE`).
#[must_use]
pub fn act_read_recheck() -> String {
    expand(&pct(ACT_READ_RECHECK, &[ACT_NATIVE.to_string()]))
}

/// `actions_readbacks._READ_PLAIN`.
#[must_use]
pub fn act_read_plain() -> String {
    expand(ACT_READ_PLAIN)
}

/// `actions_readbacks._READ_PAGE_STATE`.
#[must_use]
pub fn act_read_page_state() -> &'static str {
    ACT_READ_PAGE_STATE
}

/// `actions_readbacks._READ_PAGE_DISABLED`.
#[must_use]
pub fn act_read_page_disabled() -> &'static str {
    ACT_READ_PAGE_DISABLED
}

/// `actions_readbacks._SCROLL_STATE`.
#[must_use]
pub fn act_scroll_state() -> &'static str {
    ACT_SCROLL_STATE
}

/// `actions_readbacks._SELECT_OPTION`.
#[must_use]
pub fn act_select_option() -> &'static str {
    ACT_SELECT_OPTION
}

/// `actions_readbacks._ARM_CONTEXTMENU`.
#[must_use]
pub fn act_arm_contextmenu() -> &'static str {
    ACT_ARM_CONTEXTMENU
}

/// `actions_readbacks._READ_CONTEXTMENU`.
#[must_use]
pub fn act_read_contextmenu() -> &'static str {
    ACT_READ_CONTEXTMENU
}

/// `actions_readbacks._FINGERPRINT`.
#[must_use]
pub fn act_fingerprint() -> String {
    expand(ACT_FINGERPRINT)
}

/// The drag's landing probe (`% (int(x), int(y))`).
#[must_use]
pub fn act_drag_probe(x: i64, y: i64) -> String {
    pct(ACT_DRAG_PROBE, &[n(x), n(y)])
}

/// `receipt._ARM` (`% MAX_EVENTS`).
#[must_use]
pub fn receipt_arm() -> String {
    expand(&pct(RECEIPT_ARM, &[n(16)]))
}

/// `receipt._DISARM`.
#[must_use]
pub fn receipt_disarm() -> &'static str {
    RECEIPT_DISARM
}

/// `pixel._AT_POINT % {"x", "y", "addressable"}` (the frozen Python's `%(name)s` form, three holes).
#[must_use]
pub fn pixel_at_point(x: i64, y: i64) -> String {
    let addressable = json_str(crate::act::pixel::ADDRESSABLE_SELECTOR);
    expand(&PIXEL_AT_POINT.replace("%(addressable)s", &addressable).replace("%(x)s", &n(x)).replace("%(y)s", &n(y)))
}

/// `keyboard._NATIVE`: natively focusable or carrying a tabindex (an `iframe` is a container, not a control).
pub const KEYBOARD_NATIVE: &str = "a[href], area[href], button, input:not([type=\"hidden\" i]), select, textarea, summary, [contenteditable=\"\"], [contenteditable=\"true\"], [tabindex]";
/// `keyboard._ACTION`: the natively actionable ones a negative tabindex takes out of the order.
pub const KEYBOARD_ACTION: &str = "a[href], button, input:not([type=\"hidden\" i]), select, textarea, summary";
/// `keyboard._EDITABLE`.
pub const KEYBOARD_EDITABLE: &str = "[contenteditable=\"\"], [contenteditable=\"true\"]";
/// `keyboard._ANCESTORS`: anything that makes a `cursor: pointer` element NOT pointer-only.
pub const KEYBOARD_ANCESTORS: &str = "a[href], button, input, select, textarea, summary, label, [tabindex], [contenteditable=\"\"], [contenteditable=\"true\"]";
/// `keyboard.ROVING`: roles whose items the arrow keys reach inside their widget.
pub const KEYBOARD_ROVING: [&str; 9] = ["tab", "option", "menuitem", "menuitemcheckbox", "menuitemradio", "treeitem", "gridcell", "row", "radio"];

/// `json.dumps(ids)` for a list of integers: `[3, 4]`.
fn int_list(ids: &[i64]) -> String {
    format!("[{}]", ids.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "))
}

/// `keyboard._enum_expr()`: the enumeration, with its walk and candidate limits filled in at call time (a test lowers them).
#[must_use]
pub fn keyboard_enum(walk_limit: i64, cand_limit: i64, max_examples: i64) -> String {
    let roving = format!("[{}]", KEYBOARD_ROVING.iter().map(|r| json_str(r)).collect::<Vec<_>>().join(", "));
    expand(
        &KEYBOARD_ENUM
            .replace("__WALK__", &walk_limit.to_string())
            .replace("__LIMIT__", &cand_limit.to_string())
            .replace("__MAXEX__", &max_examples.to_string())
            .replace("__NATIVE__", &json_str(KEYBOARD_NATIVE))
            .replace("__ACTION__", &json_str(KEYBOARD_ACTION))
            .replace("__ANC__", &json_str(KEYBOARD_ANCESTORS))
            .replace("__EDIT__", &json_str(KEYBOARD_EDITABLE))
            .replace("__ROVING__", &roving),
    )
}

/// `keyboard._FOCUS`: which element of this document holds focus, as an index into the list the enumeration kept.
#[must_use]
pub fn keyboard_focus() -> String {
    expand(KEYBOARD_FOCUS)
}

/// `keyboard._START.replace("__TOP__", ...)`: take focus away from whatever has it, remembering it, and (in the top document) put the anchor first in the body and focus it.
#[must_use]
pub fn keyboard_start(top: bool) -> String {
    expand(KEYBOARD_START).replace("__TOP__", if top { "true" } else { "false" })
}

/// `keyboard._END`: put the document back (the anchor removed, focus given back and read back, iris's state deleted).
#[must_use]
pub fn keyboard_end() -> String {
    expand(KEYBOARD_END)
}

/// `keyboard._GONE.replace("__IDS__", json.dumps(ids))`: which listed controls are no longer in the document or are disabled now.
#[must_use]
pub fn keyboard_gone(ids: &[i64]) -> String {
    expand(KEYBOARD_GONE).replace("__IDS__", &int_list(ids))
}

/// `keyboard._NAMES.replace("__IDS__", json.dumps(ids))`: the role, tag and name of listed controls, for the examples.
#[must_use]
pub fn keyboard_names(ids: &[i64]) -> String {
    expand(KEYBOARD_NAMES).replace("__IDS__", &int_list(ids))
}

const ASSERT_ELEMENT_TEXT: &str = include_str!("../../iris-js/assets/assertions/ELEMENT_TEXT.js");
const ASSERT_PAGE_STATE: &str = include_str!("../../iris-js/assets/assertions/PAGE_STATE.js");
const ASSERT_FORM_VALIDITY: &str = include_str!("../../iris-js/assets/assertions/FORM_VALIDITY.js");
const ASSERT_PAGE_URL: &str = include_str!("../../iris-js/assets/assertions/PAGE_URL.js");
const WAITS_ENABLED: &str = include_str!("../../iris-js/assets/waits/ENABLED_JS.js");
const WAITS_READ_IDLE: &str = include_str!("../../iris-js/assets/waits/read_idle.js");
const TABS_LOADED: &str = include_str!("../../iris-js/assets/tabs/loaded.js");

/// `assertions._ELEMENT_TEXT`: an element's own painted text for `check text` with a locator, run with `this` bound to the node.
#[must_use]
pub fn assert_element_text() -> String {
    expand(ASSERT_ELEMENT_TEXT)
}

/// `assertions._PAGE_STATE`: the page's url, painted text and element count, for `not_blank`.
#[must_use]
pub fn assert_page_state() -> String {
    expand(ASSERT_PAGE_STATE)
}

/// `assertions._FORM_VALIDITY`: every form on the page and whether the browser considers it valid.
#[must_use]
pub fn assert_form_validity() -> String {
    expand(ASSERT_FORM_VALIDITY)
}

/// `assertions._PAGE_URL`: the page's address.
#[must_use]
pub fn assert_page_url() -> &'static str {
    ASSERT_PAGE_URL
}

/// `waits._ENABLED_JS`: whether an element is disabled, and whether it has a native `disabled` at all.
#[must_use]
pub fn waits_enabled() -> String {
    expand(&pct(WAITS_ENABLED, &[ACT_NATIVE.to_string()]))
}

/// `waits._read_idle`'s read of the document's state.
#[must_use]
pub fn waits_read_idle() -> &'static str {
    WAITS_READ_IDLE
}

/// `tabs._loaded`'s read: the document's state and where it is.
#[must_use]
pub fn tabs_loaded() -> &'static str {
    TABS_LOADED
}
