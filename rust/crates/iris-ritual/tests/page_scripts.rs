//! P8-29: every script the page checks send is the one the frozen Python sends, byte for byte.
//!
//! The oracle is `iris-js/assets/SITES.json` (P8-15): for each sink in `iris/`, the SHA-256 of the exact text the frozen Python handed to
//! Chrome, rendered by the real module. A hole filled wrongly, a prelude marker not expanded or an asset edited changes a hash.

use iris_ritual::graduation::sha256_hex;
use iris_ritual::pagejs;
use iris_state::json;
use iris_verdict::Value;

fn sites() -> Value {
    json::loads(include_bytes!("../../iris-js/assets/SITES.json")).expect("SITES.json parses")
}

fn sent(id: &str, label: &str) -> (String, i64) {
    let d = sites();
    let Some(Value::List(all)) = d.get("sites") else { panic!("sites") };
    let site = all.iter().find(|s| s.get("id").and_then(Value::as_str) == Some(id)).unwrap_or_else(|| panic!("no site {id}"));
    let Some(Value::List(variants)) = site.get("variants") else { panic!() };
    let v = variants.iter().find(|v| v.get("label").and_then(Value::as_str) == Some(label)).unwrap_or_else(|| panic!("no variant {label:?} of {id}"));
    let Some(Value::List(cases)) = v.get("cases") else { panic!() };
    let c = &cases[0];
    let Some(Value::Int(bytes)) = c.get("sent_bytes") else { panic!() };
    (c.get("sent_sha256").and_then(Value::as_str).unwrap().to_string(), *bytes)
}

fn same(id: &str, label: &str, ours: &str) {
    let (sha, bytes) = sent(id, label);
    assert_eq!(ours.len() as i64, bytes, "{id}: the byte count the frozen Python sent");
    assert_eq!(sha256_hex(ours.as_bytes()), sha, "{id}: the SHA-256 of what the frozen Python sent");
}

#[test]
fn the_check_scripts_are_what_the_frozen_python_sends() {
    same("overflow:read#1", "", &pagejs::overflow_read());
    same("images:_read_once#1", "", &pagejs::images_read());
    same("occlusion:read#1", "", &pagejs::occlusion_sweep());
    same("occlusion:_cover_name#1", "", &pagejs::occlusion_describe());
    same("contrast:harvest#1", "picture=0", &pagejs::contrast_harvest());
    same("contrast:_measure_nodes#1", "", pagejs::contrast_parse());
    same("contrast:_measure_nodes#2", "", pagejs::contrast_measure());
    same("visual:viewport_crop#1", "", pagejs::viewport_expr());
    same("clipping:_read_through#1", "", &pagejs::clipping_read());
    same("ritual_hover:hover_gated#1", "", &pagejs::hover_gated());
    same("ritual_capture:dom_content_reading#1", "", &iris_ritual::scripts::dom_content());
}

/// P8-33: under a device the one `/*@picture*/` line of a reader that bounds what it reads by the visible area is swapped for the picture's CSS size, and what is sent is
/// the frozen Python's (the site's `picture=1` variants were rendered at 390 x 844).
#[test]
fn the_picture_bounded_readers_are_what_the_frozen_python_sends_under_a_device() {
    let swap = |js: &str| iris_ritual::emulation::swap_picture_line(js, (390.0, 844.0)).expect("one marker");
    same("contrast:harvest#1", "picture=1", &swap(&pagejs::contrast_harvest()));
    same("offscreen:read#1", "picture=1", &swap(&pagejs::offscreen_read(&[4000, 6, 6, 6])));
    // a reader with no marker, or two, is refused: one that was meant to follow the device cannot silently keep the 980
    assert!(iris_ritual::emulation::swap_picture_line("var a = 1;", (1.0, 1.0)).is_err());
    assert!(iris_ritual::emulation::swap_picture_line("/*@picture*/\n/*@picture*/", (1.0, 1.0)).is_err());
}

/// P8-33: the three reads the emulation door sends (the variant, the device, the viewport) are the frozen Python's, byte for byte.
#[test]
fn the_emulation_reads_are_what_the_frozen_python_sends() {
    same("emulation:read_back#1", "", iris_ritual::emulation::READ);
    same("emulation:read_back_device#1", "", iris_ritual::emulation::DEVICE_READ);
    same("emulation:_read_until#1", "", iris_ritual::emulation::VIEWPORT_READ);
}

/// P8-31: the two functions the film runs over its frames in the scratch document (`filmstrip._FILM`, `recurrence._SWEEP`).
#[test]
fn the_film_scripts_are_what_the_frozen_python_sends() {
    same("filmstrip:_read#1", "", pagejs::film_function());
    same("recurrence:sweep#1", "", pagejs::recurrence_sweep_function());
}

#[test]
fn the_readiness_reads_are_what_the_frozen_python_sends() {
    same("assertions:_element_state#1", "", &iris_ritual::scripts::element_state());
    same("assertions:_evaluate#1", "", &iris_ritual::scripts::visible_text());
}

#[test]
fn the_frame_scripts_are_what_the_frozen_python_sends() {
    same("frames:_describe#1", "", &pagejs::frames_owner());
    same("frames:scroll_save#1", "", &pagejs::scroll_keep());
    same("frames:scroll_restore#1", "", &pagejs::scroll_put());
    same("measure:_measure_node#1", "", &pagejs::measure_node());
    same("measure:_frame_levels#1", "", &pagejs::measure_node());
    same("measure:_view_context#1", "", pagejs::measure_viewport());
    same("occlusion:_add_frames#1", "", &pagejs::occlusion_sweep_frame());
    same("contrast:_add_frames#1", "", &pagejs::contrast_harvest());
    same("overflow:_frame_readings#1", "", &pagejs::overflow_read());
    same("ritual_canvas:canvas_census#1", "", &iris_ritual::scripts::canvas_census());
}

/// P8-35: the scripts `observe`, the off-tree sweep, the fingerprint reader and `measure --selector` send.
#[test]
fn the_perception_scripts_are_what_the_frozen_python_sends() {
    same("observe:_where#1", "", pagejs::observe_where());
    same("identity:_call_reader#1.functionDeclaration", "", &pagejs::identity_reader());
    same("reach:read#1", "", &pagejs::reach_read());
    same("reach:_handlers#1", "", &pagejs::reach_handler_arm("iris-handler-0123456789ab"));
    same("reach:_handlers#2", "", &pagejs::reach_handler_send("iris-handler-0123456789ab"));
    same("reach:_handlers#3", "", &pagejs::reach_handler_disarm("iris-handler-0123456789ab"));
    same("measure:_selector_nodes#1.functionDeclaration", "", &pagejs::measure_find_fn());
    same("look:rects_for#1", "", pagejs::look_rects());
    same("look:_scale#1", "", pagejs::look_scale());
}

/// P8-35: the overlay script, filled for the two cases SITES.json holds (an empty overlay at grid 40, and one box at a grid of 0).
#[test]
fn the_look_overlay_script_is_what_the_frozen_python_sends() {
    let d = sites();
    let Some(Value::List(all)) = d.get("sites") else { panic!("sites") };
    let site = all.iter().find(|s| s.get("id").and_then(Value::as_str) == Some("look:draw#1.arg0")).expect("the draw site");
    let Some(Value::List(variants)) = site.get("variants") else { panic!() };
    let Some(Value::List(cases)) = variants[0].get("cases") else { panic!() };
    let png = [0x89u8, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52];
    let url = iris_ritual::visual::data_url(&png);
    let ours = [
        pagejs::look_draw(&url, &Value::List(vec![]), 40, 1.0),
        pagejs::look_draw(&url, &Value::List(vec![Value::Dict(vec![("x".to_string(), Value::Int(1)), ("y".to_string(), Value::Int(2))])]), 0, 1.0),
    ];
    for (case, mine) in cases.iter().zip(ours.iter()) {
        assert_eq!(sha256_hex(mine.as_bytes()), case.get("sent_sha256").and_then(Value::as_str).unwrap(), "the SHA-256 of what the frozen Python sent");
    }
    assert_eq!(cases.len(), 2);
}

#[test]
fn the_hover_visit_scripts_are_what_the_frozen_python_sends() {
    same("ritual_hover:hover_visit#1", "", &pagejs::hover_plan(&[".a".to_string(), "#b".to_string()]));
    same("ritual_hover:_hover_visit_aim#1", "", &pagejs::hover_aim(".a:hover", 1));
    same("ritual_hover:_hover_visit_aim#3", "", &pagejs::hover_watch(".a:hover", 1, "visible"));
    same("ritual_hover:_hover_park#2", "", &pagejs::hover_watch(".a:hover", 0, "hidden"));
    same("ritual_hover:_hover_park#1", "", pagejs::hover_frames());
    same("ritual_hover:_hover_visit_aim#4", "", pagejs::hover_restore());
    same("ritual_hover:hover_visit#2", "", pagejs::hover_cleanup());
}

#[test]
fn the_percent_format_is_applied_before_the_pieces_and_keeps_the_literal_percent() {
    assert_eq!(pagejs::pct("a %d b %s c %% d", &["1".to_string(), "x".to_string()]), "a 1 b x c % d");
    assert_eq!(pagejs::json_str("a\"b\u{e9}"), "\"a\\\"b\\u00e9\"");
}

/// P8-36: the scripts the act sends (the gate's measurement, every readback, the receipt's arm and disarm, the drag's landing probe, the pixel reading, the fingerprint) and the
/// off-tree addressing sweep, each the frozen Python's, byte for byte.
#[test]
fn the_act_scripts_are_what_the_frozen_python_sends() {
    same("actions_gate:_measure#1.functionDeclaration", "", &pagejs::act_measure());
    same("actions_gate:_on_page#1", "", &pagejs::act_on_page("function(){ return 1; }", &Value::List(vec![Value::Int(1), Value::Str("a".into()), Value::Null])));
    same("actions_readbacks:_read_state#1", "", &pagejs::act_read_state());
    same("actions_readbacks:_read_state#2", "", pagejs::act_read_page_state());
    same("actions_readbacks:_fingerprint#1", "", &pagejs::act_fingerprint());
    same("actions_readbacks:_scroll_state#1", "", pagejs::act_scroll_state());
    same("actions_readbacks:plain_reading#1", "", &pagejs::act_read_plain());
    same("actions_readbacks:recheck_reading#1", "", &pagejs::act_read_recheck());
    same("actions_readbacks:_select_option#1", "", pagejs::act_select_option());
    same("actions_gate:_page_disabled#1", "", pagejs::act_read_page_disabled());
    same("actions_verbs:_perform_contextmenu#1", "", pagejs::act_arm_contextmenu());
    same("actions_verbs:_perform_contextmenu#2", "", pagejs::act_read_contextmenu());
    same("actions_verbs:_perform_drag#1", "", &pagejs::act_drag_probe(5, 6));
    same("receipt:Receipt.__enter__#1", "", &pagejs::receipt_arm());
    same("receipt:Receipt.__exit__#1", "", pagejs::receipt_disarm());
    // the pixel reading, plain and under a device (the picture-bounded line swapped for the phone's CSS size)
    let plain = pagejs::pixel_at_point(10, 20);
    let phone = iris_ritual::emulation::swap_picture_line(&plain, (390.0, 844.0)).expect("one marker");
    same("actions_pixel:_reading_now#1", "if=0,picture=1", &plain);
    same("actions_pixel:_reading_now#1", "if=1,picture=1", &phone);
    same("actions_pixel:_act_at#1", "if=0,picture=1", &plain);
    same("actions_pixel:_act_at#1", "if=1,picture=1", &phone);
    same("look:describe_at#1", "if=0,picture=1", &plain);
    same("look:describe_at#1", "if=1,picture=1", &phone);
    // the off-tree addressing sweep (`reach._sweep_for`), the want of the site's first case
    same("reach:_sweep_for#1", "", &pagejs::reach_address("div.step", "Next", None));
}

/// P8-36: the keyboard walk's six scripts (`keyboard.py`: the enumeration, the focus read, the start, the end, the gone check and the names), each the frozen Python's, byte for byte,
/// the start in both of its forms (the top document with its anchor, and a frame's).
#[test]
fn the_keyboard_scripts_are_what_the_frozen_python_sends() {
    same("keyboard:_enumerate#1", "", &pagejs::keyboard_enum(50_000, 3_000, 5));
    same("keyboard:_enumerate#2", "", &pagejs::keyboard_enum(50_000, 3_000, 5));
    same("keyboard:_ask_focus#1", "", &pagejs::keyboard_focus());
    same("keyboard:_restore#1", "", &pagejs::keyboard_end());
    same("keyboard:_names#1", "", &pagejs::keyboard_names(&[3, 4]));
    same("keyboard:_gone#1", "", &pagejs::keyboard_gone(&[3, 4]));
    same("keyboard:_walk_page#1", "", &pagejs::keyboard_start(true));
    // the second case of the start site is a FRAME's (`doc.fid` set: no anchor)
    let d = sites();
    let Some(Value::List(all)) = d.get("sites") else { panic!("sites") };
    let site = all.iter().find(|s| s.get("id").and_then(Value::as_str) == Some("keyboard:_walk_page#1")).expect("the start site");
    let Some(Value::List(variants)) = site.get("variants") else { panic!() };
    let Some(Value::List(cases)) = variants[0].get("cases") else { panic!() };
    assert_eq!(cases.len(), 2, "the start site has the top document's case and a frame's");
    let frame = pagejs::keyboard_start(false);
    assert_eq!(sha256_hex(frame.as_bytes()), cases[1].get("sent_sha256").and_then(Value::as_str).unwrap(), "the frame's start");
    assert_eq!(Some(frame.len() as i64), match cases[1].get("sent_bytes") { Some(Value::Int(n)) => Some(*n), _ => None });
}

/// P8-37: the scripts of the other nine checks, the enabled read and the two reads of a wait and a tab switch.
#[test]
fn the_check_wait_and_tab_scripts_are_what_the_frozen_python_sends() {
    same("assertions:_evaluate#3", "", &pagejs::assert_element_text());
    same("assertions:_evaluate#5", "", pagejs::assert_page_url());
    same("assertions:_evaluate#6", "", &pagejs::assert_page_state());
    same("assertions:_evaluate#8", "", &pagejs::assert_form_validity());
    same("waits:_read_enabled#1", "", &pagejs::waits_enabled());
    same("waits:_read_idle#1", "", pagejs::waits_read_idle());
    same("tabs:_loaded#1.arg0", "", pagejs::tabs_loaded());
}

/// P8-41: what `prove` sends for each fault (the script injected into every new document, `prove:apply_fault#1.source`) and for each probe (`prove:can_bite#1`, `prove:took_hold#1`) is
/// what the frozen Python sent, by SHA-256 and byte count. `tests/prove_faults.rs` compares the same text with `iris/prove.py` itself.
#[test]
fn the_fault_scripts_and_probes_are_what_the_frozen_python_sends() {
    use iris_ritual::prove;
    let fault = |name: &str| prove::fault(name).unwrap_or_else(|| panic!("no fault {name}"));
    // `apply_fault` sends `fault['script']` as it is: the five faults that carry one, each its own case of the site
    let case_sent = |site: &str, name: &str| -> (String, i64) {
        let d = sites();
        let Some(Value::List(all)) = d.get("sites") else { panic!("sites") };
        let s = all.iter().find(|s| s.get("id").and_then(Value::as_str) == Some(site)).unwrap_or_else(|| panic!("no site {site}"));
        let Some(Value::List(variants)) = s.get("variants") else { panic!() };
        let Some(Value::List(cases)) = variants[0].get("cases") else { panic!() };
        let want = format!("prove:FAULTS['{name}']");
        let c = cases
            .iter()
            .find(|c| c.get("inputs").and_then(|i| i.get("fault")).and_then(|f| f.get("$py")).and_then(Value::as_str) == Some(want.as_str()))
            .unwrap_or_else(|| panic!("no case of {site} for {name}"));
        let Some(Value::Int(bytes)) = c.get("sent_bytes") else { panic!() };
        (c.get("sent_sha256").and_then(Value::as_str).unwrap().to_string(), *bytes)
    };
    let same_case = |site: &str, name: &str, ours: &str| {
        let (sha, bytes) = case_sent(site, name);
        assert_eq!(ours.len() as i64, bytes, "{site} {name}: the byte count the frozen Python sent");
        assert_eq!(sha256_hex(ours.as_bytes()), sha, "{site} {name}: the SHA-256 of what the frozen Python sent");
    };
    for name in ["thrown-error", "dialog-on-load", "emptied-body", "hidden-content", "dead-canvas"] {
        same_case("prove:apply_fault#1.source", name, fault(name).script.unwrap_or_else(|| panic!("{name} has no script")));
    }
    assert!(fault("blocked-scripts").script.is_none(), "the one fault with no script blocks urls instead");
    for name in ["dead-canvas", "blocked-scripts"] {
        same_case("prove:can_bite#1", name, &prove::can_bite_script(fault(name)).unwrap_or_else(|| panic!("{name} has no probe")));
    }
    same_case("prove:took_hold#1", "hidden-content", &prove::took_hold_script(fault("hidden-content")).expect("a probe"));
}
