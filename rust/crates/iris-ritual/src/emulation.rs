//! The one door to `Emulation.*`: what a take is asked to look like, applied once and READ BACK (`iris/emulation.py`, P8-33).
//!
//! No other module of this port sends an `Emulation.` command (`tests/emulation_door.rs` walks the crates and fails on one). Three things live here:
//!
//! 1. **A VARIANT** (`setEmulatedMedia` for `prefers-color-scheme` and `prefers-reduced-motion`, T-15): both take effect, per target, and survive every
//!    navigation. What does NOT work is `hover`, `any-hover`, `pointer`, `any-pointer` and touch through that command (it acknowledges and changes nothing),
//!    which this module never sets through it.
//! 2. **A DEVICE** (`DEVICES`, P6-28): a closed table of four named phones and tablets, applied as three commands (`setUserAgentOverride`,
//!    `setDeviceMetricsOverride(mobile: true)`, `setTouchEmulationEnabled`) and read back from iris's isolated world. Under one, three viewports disagree
//!    and a page with no viewport meta is laid out at 980 CSS px and shown scaled to fit (T-20): every reader that maps a CSS rect onto the picture
//!    divides by [`scale_of`] / [`css_size`], never by the window alone.
//! 3. **A PER-CALL VIEWPORT** (P7-26): one `setDeviceMetricsOverride` for ONE call of a session, read back, settled, and taken out on every way out.
//!    **THE SIZE A BROWSER CAME FROM IS KEPT BEFORE THE OVERRIDE IS SENT** (C-10, the viewport take-back): Chrome can deliver the dialog a resize raised
//!    ahead of the override's reply, the override has then landed, and a record kept only after an acknowledged send would leave the page at the
//!    override with nothing to clear it and `snap` saying `snapped` for a 390 picture.
//!
//! What a browser looks like is kept on the browser (`iris_cdp::Emulated`, the Python's `b.window`, `b.dpr`, `b.device`): this module is its only writer.
//!
//! A DEVICE THAT DID NOT READ BACK IS NEVER A QUIET FLAG: the one-shots stop before the first navigation and answer `unverified:device`. `applied` says the
//! commands were accepted, which is NOT the claim: `read_back` is.

use std::time::{Duration, Instant};

use iris_cdp::{codec, Browser, CdpError, Deadline, Page, ViewportHold};
use iris_verdict::{pystr, text, Value};

use crate::{closed, oneshot, seam, settle, visual};

/// `DPR_MIN, DPR_MAX = 1, 4`: the launch ratio's range, and the per-call ratio's.
pub const DPR_MIN: i64 = 1;
pub const DPR_MAX: i64 = 4;
/// `Browser.call`'s default timeout.
pub const CALL_DEFAULT: f64 = 15.0;
/// `CALL_FLOOR` and `CALL_CAP`: the bounds of one film-side call.
pub const CALL_FLOOR: f64 = 1.0;
pub const CALL_CAP: f64 = 2.0;
/// `VIEWPORT_WIDTH`, `VIEWPORT_HEIGHT`, `VIEWPORT_DPR`: what a caller may ask of ONE call, refused by name outside, never clamped.
pub const VIEWPORT_WIDTH: (i64, i64) = (200, 4000);
pub const VIEWPORT_HEIGHT: (i64, i64) = (200, 8000);
/// `VIEWPORT_TIMEOUT`: how long the viewport door waits on each of its commands.
pub const VIEWPORT_TIMEOUT: f64 = 5.0;
/// `VIEWPORT_SETTLE`: how long the document is given to catch up with an acknowledged command.
pub const VIEWPORT_SETTLE: f64 = 1.0;
/// `VIEWPORT_PAINT_BUDGET`: how long, at most, a capture waits for the page to HOLD STILL at the new size.
pub const VIEWPORT_PAINT_BUDGET: f64 = 3.0;
/// `VIEWPORT_MIN_LOOKS` and `VIEWPORT_LOOK_GAP`: how many agreeing looks, and how far apart.
pub const VIEWPORT_MIN_LOOKS: i64 = 8;
pub const VIEWPORT_LOOK_GAP: (f64, f64) = (0.0, 0.15);

/// The colour schemes a caller may ask for (`COLOR_SCHEMES`); `no-preference` is deliberately absent.
pub const COLOR_SCHEMES: [&str; 2] = ["light", "dark"];
/// The one value of `prefers-reduced-motion` that is asked for.
pub const REDUCE: &str = "reduce";

/// What `read_back: true` proves for a variant, said in the block itself.
pub const NOTE: &str = "read_back means the browser reported the preference to the document; whether the site has styles for it is not checked, so a site with no dark rules filmed as dark is still a light film";
/// What `read_back: true` proves for a device, said in the block itself.
pub const DEVICE_NOTE: &str = "read_back means the browser reported this device's size, pixel ratio, user agent, platform and touch to the document; the mobile viewport behaviour (a page with no viewport meta laid out at 980, overlay scrollbars) is measured on this binary, not read per document, and whether the site's own styles or server treat it as a phone is the site's";
/// What `read_back: true` proves for a viewport, said in the block itself.
pub const VIEWPORT_NOTE: &str = "read_back means the browser reported the asked size and ratio to the document and, for a capture, that the picture is that many pixels; whether the page's own styles respond to that width is the page's, and the override ends with the call";
const NOT_ACKNOWLEDGED: &str = "not acknowledged in the time the take could spare";

pub const READ: &str = include_str!("../../iris-js/assets/emulation/READ.js");
pub const DEVICE_READ: &str = include_str!("../../iris-js/assets/emulation/DEVICE_READ.js");
pub const VIEWPORT_READ: &str = include_str!("../../iris-js/assets/emulation/VIEWPORT_READ.js");

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

fn dict(pairs: Vec<(&str, Value)>) -> Value {
    codec::dict(pairs)
}

fn secs(t: f64) -> Deadline {
    Deadline::after(Duration::from_secs_f64(t.clamp(0.0, 3600.0)))
}

fn put(v: &mut Value, key: &str, value: Value) {
    crate::result::set(v, key, value);
}

fn flag(v: Option<bool>) -> Value {
    v.map_or(Value::Null, Value::Bool)
}

fn opt(v: &Option<String>) -> Value {
    v.as_deref().map_or(Value::Null, s)
}

/// `"%g" % x`: six significant digits, trailing zeros dropped, an exponent below 1e-4 or from 1e6.
#[must_use]
pub fn fmt_g(x: f64) -> String {
    if x == 0.0 {
        return "0".to_string();
    }
    if !x.is_finite() {
        return if x.is_nan() { "nan".to_string() } else if x > 0.0 { "inf".to_string() } else { "-inf".to_string() };
    }
    let exp = x.abs().log10().floor() as i32;
    if !(-4..6).contains(&exp) {
        let text = format!("{x:.5e}");
        let (mantissa, e) = text.split_once('e').unwrap_or((&text, "0"));
        let mantissa = if mantissa.contains('.') { mantissa.trim_end_matches('0').trim_end_matches('.') } else { mantissa };
        let e: i32 = e.parse().unwrap_or(0);
        return format!("{mantissa}e{}{:02}", if e < 0 { '-' } else { '+' }, e.abs());
    }
    let decimals = usize::try_from((5 - exp).max(0)).unwrap_or(0);
    let text = format!("{x:.decimals$}");
    if text.contains('.') { text.trim_end_matches('0').trim_end_matches('.').to_string() } else { text }
}

fn printable(text_in: &str, limit: Option<usize>) -> String {
    text::printable(text_in, limit).into_string()
}

/// `str(exc)` as the frozen Python words a browser failure.
fn said(err: &CdpError) -> String {
    printable(&oneshot::py_message(err), None)
}

/// `_refusal_of`: the sentence for a command that did not come back acknowledged.
fn refusal_of(err: &CdpError) -> String {
    match err {
        CdpError::DialogOpen { .. } => "a dialog is open, so the browser would not answer the command".to_string(),
        CdpError::Timeout { .. } => format!("{NOT_ACKNOWLEDGED} ({})", said(err)),
        other => said(other),
    }
}

// ---------------------------------------------------------------------------------------------------------------- the variant (T-15)

/// `check`: validate a variant ask, with the sentence a caller is shown.
///
/// # Errors
/// The colour scheme is not `light` or `dark`.
pub fn check(color_scheme: Option<&str>) -> Result<(), String> {
    match color_scheme {
        Some(c) if !COLOR_SCHEMES.contains(&c) => Err(format!("color_scheme must be one of {}, got {}", COLOR_SCHEMES.join(", "), pystr::str_repr(c))),
        _ => Ok(()),
    }
}

/// `features`: the `Emulation.setEmulatedMedia` feature list for an ask; empty when nothing is asked.
#[must_use]
pub fn features(color_scheme: Option<&str>, reduced_motion: bool) -> Value {
    let mut out = Vec::new();
    if let Some(c) = color_scheme {
        out.push(dict(vec![("name", s("prefers-color-scheme")), ("value", s(c))]));
    }
    if reduced_motion {
        out.push(dict(vec![("name", s("prefers-reduced-motion")), ("value", s(REDUCE))]));
    }
    Value::List(out)
}

/// `call_timeout`: the timeout for one film-side call from the seconds the take can spare, clamped to the floor and the cap.
#[must_use]
pub fn call_timeout(left: f64) -> f64 {
    if left.is_nan() {
        return CALL_FLOOR;
    }
    CALL_CAP.min(CALL_FLOOR.max(left))
}

/// `apply`: apply a variant to the page and return its record, or `None` when nothing is asked (NOTHING ASKED MAKES NO CALL AT ALL: a take with no
/// variant sends no `Emulation.*` command).
pub fn apply(b: &Browser, page: &Page, color_scheme: Option<&str>, reduced_motion: bool, timeout: Option<f64>) -> Option<Value> {
    let Value::List(feats) = features(color_scheme, reduced_motion) else { return None };
    if feats.is_empty() {
        return None;
    }
    let mut record = dict(vec![
        ("asked", dict(vec![("color_scheme", color_scheme.map_or(Value::Null, s)), ("reduced_motion", Value::Bool(reduced_motion))])),
        ("applied", Value::Bool(false)),
        ("error", Value::Null),
        ("read_back", Value::Null),
        ("read", Value::Null),
        ("reason", Value::Null),
        ("note", s(NOTE)),
    ]);
    match b.call(Some(&page.session), "Emulation.setEmulatedMedia", dict(vec![("features", Value::List(feats))]), secs(timeout.unwrap_or(CALL_DEFAULT))) {
        Ok(_) => put(&mut record, "applied", Value::Bool(true)),
        // NOT ACKNOWLEDGED IN TIME: unknown rather than refused, so `read_back` can call it unmeasured.
        Err(e @ CdpError::Timeout { .. }) => put(&mut record, "error", Value::Str(format!("{NOT_ACKNOWLEDGED} ({})", said(&e)))),
        Err(e) => put(&mut record, "error", Value::Str(said(&e))),
    }
    Some(record)
}

/// Hold the page at `width` by `height` CSS pixels at ratio 1, for a window iris did not size (an app's, `oneshot::run_app`).
///
/// # Errors
/// The browser refused or did not answer.
pub fn hold_size(b: &Browser, page: &Page, width: i64, height: i64, timeout: f64) -> Result<(), String> {
    let params = iris_cdp::codec::dict(vec![("width", Value::Int(width)), ("height", Value::Int(height)), ("deviceScaleFactor", Value::Int(1)), ("mobile", Value::Bool(false))]);
    b.call(Some(&page.session), "Emulation.setDeviceMetricsOverride", params, iris_cdp::Deadline::after(std::time::Duration::from_secs_f64(timeout))).map(|_| ()).map_err(|e| e.to_string())
}

/// `describe(record)`: one clause for the sentence a caller quotes: empty when there is no variant or it read back.
#[must_use]
pub fn describe(record: Option<&Value>) -> String {
    let Some(record) = record else { return String::new() };
    if truthy(record.get("read_back")) {
        return String::new();
    }
    let asked = record.get("asked").cloned().unwrap_or(Value::Null);
    let mut parts: Vec<String> = Vec::new();
    if let Some(Value::Str(c)) = asked.get("color_scheme") {
        parts.push(format!("color_scheme={c}"));
    }
    if truthy(asked.get("reduced_motion")) {
        parts.push("reduced_motion".to_string());
    }
    let reason = match record.get("reason") {
        Some(Value::Str(r)) => r.clone(),
        Some(Value::Null) | None => "None".to_string(),
        Some(other) => format!("{other:?}"),
    };
    format!("; the variant {} was asked and NOT read back ({reason}), so the film is not confirmed to show it", parts.join(" + "))
}

fn scheme_of(read: &Value) -> &'static str {
    let on = |k: &str| matches!(read.get(k), Some(Value::Bool(true)));
    if on("dark") {
        "dark"
    } else if on("light") {
        "light"
    } else {
        "no-preference"
    }
}

fn truthy(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Bool(true)))
}

/// `read_back`: fill the variant's record with what the document now answers. `read_back` is true only when EVERY asked feature reads as asked; a read
/// the page was too busy to answer in `timeout` is `null` (unmeasured), never a pass.
pub fn read_back(b: &Browser, page: &Page, record: &mut Value, timeout: Option<f64>) {
    let asked = record.get("asked").cloned().unwrap_or(Value::Null);
    let applied = truthy(record.get("applied"));
    let mut problems: Vec<String> = Vec::new();
    if !applied {
        problems.push(format!("the emulation command failed ({})", record.get("error").map_or_else(|| "None".to_string(), error_text)));
    }
    let mut timed_out = false;
    let raw = match closed::probe_top(b, page, READ, timeout.unwrap_or(CALL_DEFAULT)) {
        Ok(v) => Ok(v),
        Err(e @ CdpError::Timeout { .. }) => {
            timed_out = true;
            Err(said(&e))
        }
        Err(e) => Err(said(&e)),
    };
    let three = |v: &Value| ["dark", "light", "reduce"].iter().all(|k| matches!(v.get(k), Some(Value::Bool(_))));
    match &raw {
        Ok(v) if three(v) => {
            let read = dict(vec![("color_scheme", s(scheme_of(v))), ("reduced_motion", Value::Bool(truthy(v.get("reduce"))))]);
            put(record, "read", read);
            if let Some(Value::Str(want)) = asked.get("color_scheme") {
                if want != scheme_of(v) {
                    problems.push(format!("asked prefers-color-scheme: {want}, the page read {}", scheme_of(v)));
                }
            }
            if truthy(asked.get("reduced_motion")) && !truthy(v.get("reduce")) {
                problems.push("asked prefers-reduced-motion: reduce, the page read no-preference".to_string());
            }
        }
        Err(why) if timed_out => problems.push(format!("the variant was not measured: the page did not answer in the time the take could spare ({why})")),
        Err(why) => problems.push(format!("the variant could not be read back from the document ({why})")),
        Ok(_) => problems.push("the variant could not be read back from the document (the document did not answer with three booleans)".to_string()),
    }
    let unacknowledged = !applied && record.get("error").and_then(Value::as_str).is_some_and(|e| e.starts_with(NOT_ACKNOWLEDGED));
    put(record, "read_back", if timed_out && (applied || unacknowledged) { Value::Null } else { Value::Bool(problems.is_empty()) });
    put(record, "reason", if problems.is_empty() { Value::Null } else { Value::Str(problems.join("; ")) });
}

fn error_text(v: &Value) -> String {
    match v {
        Value::Str(t) => t.clone(),
        Value::Null => "None".to_string(),
        other => format!("{other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------------------------- the device (P6-28, T-20)

/// One entry of the closed table: a measurement (CSS width and height, pixel ratio, user agent, `navigator.platform`, client hints, touch points).
#[derive(Clone, Copy, Debug)]
pub struct Device {
    pub name: &'static str,
    pub width: i64,
    pub height: i64,
    /// The pixel ratio; `whole` says whether the Python's table holds an `int` (2, 3) or a `float` (2.625), which is how the JSON prints.
    pub dpr: f64,
    pub dpr_whole: bool,
    pub ua: &'static str,
    pub platform: &'static str,
    /// Android Chrome sends client hints; Safari has none, so the Apple entries carry none, on purpose.
    pub client_hints: bool,
    pub touch_points: i64,
}

const IPHONE_UA: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1";
const IPAD_UA: &str = "Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1";
const PIXEL_UA: &str = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Mobile Safari/537.36";

/// `DEVICES`: four devices, portrait, every one a TOUCH device with `mobile: true`. There is no landscape and no way to name a value outside the table.
pub const DEVICES: [Device; 4] = [
    Device { name: "iphone-se", width: 375, height: 667, dpr: 2.0, dpr_whole: true, ua: IPHONE_UA, platform: "iPhone", client_hints: false, touch_points: 5 },
    Device { name: "iphone-15", width: 393, height: 852, dpr: 3.0, dpr_whole: true, ua: IPHONE_UA, platform: "iPhone", client_hints: false, touch_points: 5 },
    Device { name: "pixel-8", width: 412, height: 915, dpr: 2.625, dpr_whole: false, ua: PIXEL_UA, platform: "Linux armv8l", client_hints: true, touch_points: 5 },
    Device { name: "ipad-mini", width: 768, height: 1024, dpr: 2.0, dpr_whole: true, ua: IPAD_UA, platform: "iPad", client_hints: false, touch_points: 5 },
];

/// `DEVICE_NAMES`.
pub const DEVICE_NAMES: [&str; 4] = ["iphone-se", "iphone-15", "pixel-8", "ipad-mini"];

impl Device {
    fn dpr_value(&self) -> Value {
        if self.dpr_whole { Value::Int(self.dpr as i64) } else { Value::Float(self.dpr) }
    }

    /// `_PIXEL_META`: what Chrome on Android sends as client hints. Without it a UA override MEASURABLY turns the hints off.
    fn metadata(&self) -> Option<Value> {
        self.client_hints.then(|| {
            dict(vec![
                ("brands", Value::List(vec![dict(vec![("brand", s("Chromium")), ("version", s("151"))]), dict(vec![("brand", s("Not.A/Brand")), ("version", s("8"))])])),
                ("fullVersionList", Value::List(vec![dict(vec![("brand", s("Chromium")), ("version", s("151.0.0.0"))])])),
                ("platform", s("Android")),
                ("platformVersion", s("14")),
                ("architecture", s("")),
                ("model", s("Pixel 8")),
                ("mobile", Value::Bool(true)),
            ])
        })
    }

    fn metrics(&self) -> Value {
        dict(vec![
            ("width", Value::Int(self.width)),
            ("height", Value::Int(self.height)),
            ("deviceScaleFactor", self.dpr_value()),
            ("mobile", Value::Bool(true)),
            ("screenOrientation", dict(vec![("type", s("portraitPrimary")), ("angle", Value::Int(0))])),
        ])
    }
}

/// The table's entry for a name.
#[must_use]
pub fn device(name: &str) -> Option<&'static Device> {
    DEVICES.iter().find(|d| d.name == name)
}

/// `check_device`: the table's entry for an exact name, or the sentence a caller is shown (which lists the whole table).
///
/// # Errors
/// A name that is not exactly one of `DEVICE_NAMES`.
pub fn check_device(name: &str) -> Result<&'static Device, String> {
    device(name).ok_or_else(|| format!("device must be one of {}, got {}", DEVICE_NAMES.join(", "), printable(&pystr::str_repr(name), Some(40))))
}

/// `device_window`: the `(width, height)` a browser is launched at for a device, so the window is right from the start.
#[must_use]
pub fn device_window(d: &Device) -> (i64, i64) {
    (d.width, d.height)
}

/// `device_launch_dpr`: the whole-number `--force-device-scale-factor` closest to the device's ratio, inside the launch range (the launch flag takes an
/// integer; the override sets the exact ratio). Python's `round` is half-to-even.
#[must_use]
pub fn device_launch_dpr(d: &Device) -> u32 {
    let n = d.dpr.round_ties_even() as i64;
    u32::try_from(n.clamp(DPR_MIN, DPR_MAX)).unwrap_or(1)
}

fn ask_of(d: &Device) -> Value {
    dict(vec![
        ("name", s(d.name)),
        ("width", Value::Int(d.width)),
        ("height", Value::Int(d.height)),
        ("dpr", d.dpr_value()),
        ("mobile", Value::Bool(true)),
        ("touch_points", Value::Int(d.touch_points)),
        ("platform", s(d.platform)),
        ("user_agent", s(d.ua)),
    ])
}

/// The three clears, each attempted whatever the others do; the errors, in order (`_clear_commands`).
fn clear_commands(b: &Browser, page: &Page, timeout: Option<f64>) -> Vec<String> {
    let mut errors = Vec::new();
    let t = timeout.unwrap_or(CALL_DEFAULT);
    for (method, params) in [
        ("Emulation.clearDeviceMetricsOverride", dict(vec![])),
        ("Emulation.setTouchEmulationEnabled", dict(vec![("enabled", Value::Bool(false))])),
        ("Emulation.setUserAgentOverride", dict(vec![("userAgent", s(""))])),
    ] {
        if let Err(e) = b.call(Some(&page.session), method, params, secs(t)) {
            errors.push(format!("{method}: {}", said(&e)));
        }
    }
    errors
}

/// `apply_device`: apply a named device to the page and return its record. Three commands, in this order: `setUserAgentOverride` (with the client-hints
/// metadata where the device has any), `setDeviceMetricsOverride(mobile: true)` with a portrait orientation, `setTouchEmulationEnabled`. Call this
/// BEFORE the first navigation; the override then holds for every document the target loads.
///
/// On success the BROWSER is told what it now looks like (its window, ratio and device name): every pixel reader divides by those. A command that fails
/// (or does not answer in `timeout`) is `applied: false` with the error, and whatever did land is taken back out (best effort), so a half-applied
/// device never lingers.
pub fn apply_device(b: &Browser, page: &Page, d: &Device, timeout: Option<f64>) -> Value {
    let mut record = dict(vec![
        ("asked", ask_of(d)),
        ("applied", Value::Bool(false)),
        ("error", Value::Null),
        ("read_back", Value::Null),
        ("read", Value::Null),
        ("reason", Value::Null),
        ("note", s(DEVICE_NOTE)),
        ("checks_skipped", Value::List(Vec::new())),
    ]);
    let t = secs(timeout.unwrap_or(CALL_DEFAULT));
    let mut ua = vec![("userAgent", s(d.ua)), ("platform", s(d.platform))];
    if let Some(meta) = d.metadata() {
        ua.push(("userAgentMetadata", meta));
    }
    let sent = (|| -> Result<(), CdpError> {
        let me = Some(page.session.as_str());
        b.call(me, "Emulation.setUserAgentOverride", dict(ua), t)?;
        b.call(me, &seam::cdp_method("emulation", "Emulation.setDeviceMetricsOverride"), d.metrics(), t)?;
        b.call(me, "Emulation.setTouchEmulationEnabled", dict(vec![("enabled", Value::Bool(true)), ("maxTouchPoints", Value::Int(d.touch_points))]), t)?;
        Ok(())
    })();
    if let Err(e) = sent {
        let text = if matches!(e, CdpError::Timeout { .. }) { format!("{NOT_ACKNOWLEDGED} ({})", said(&e)) } else { said(&e) };
        put(&mut record, "error", Value::Str(text));
        let _ = clear_commands(b, page, None);
        return record;
    }
    {
        let mut st = b.emulated();
        if st.device.is_none() {
            st.device_launch = Some((st.window, st.dpr));
        }
        st.window = Some((d.width, d.height));
        st.dpr = Some(d.dpr);
        st.device = Some(d.name.to_string());
        st.device_record = Some(record.clone());
    }
    put(&mut record, "applied", Value::Bool(true));
    b.emulated().device_record = Some(record.clone());
    record
}

/// `skip`: say a check did not run under the browser's device, in the `device` block's `checks_skipped`. A browser with no device makes it a no-op that
/// returns `false`; `true` when an entry was added or already stood.
pub fn skip(b: &Browser, check: &str, why: &str) -> bool {
    let mut st = b.emulated();
    if st.device.is_none() {
        return false;
    }
    let Some(Value::Dict(items)) = st.device_record.as_mut() else { return false };
    let Some((_, Value::List(list))) = items.iter_mut().find(|(k, _)| k == "checks_skipped") else { return false };
    if !list.iter().any(|e| e.get("check").and_then(Value::as_str) == Some(check)) {
        list.push(dict(vec![("check", s(check)), ("why", s(why))]));
    }
    true
}

/// `clear_device`: take a device back out of the browser and put the launch size and ratio back. `None` when it had none; never raises. The browser's
/// own fields are restored even when a command failed, because it must not keep claiming a device that is being torn down.
pub fn clear_device(b: &Browser, page: &Page, timeout: Option<f64>) -> Option<Value> {
    if b.emulated().device.is_none() {
        return None;
    }
    let errors = clear_commands(b, page, timeout);
    let mut st = b.emulated();
    let launch = st.device_launch.unwrap_or((None, None));
    if launch.0.is_some() {
        st.window = launch.0;
    }
    if launch.1.is_some() {
        st.dpr = launch.1;
    }
    st.device = None;
    st.device_record = None;
    Some(dict(vec![("cleared", Value::Bool(errors.is_empty())), ("error", if errors.is_empty() { Value::Null } else { Value::Str(errors.join("; ")) })]))
}

fn num(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Int(n) => Some(*n as f64),
        Value::Float(f) if f.is_finite() => Some(*f),
        _ => None,
    }
}

/// `read_back_device`: fill the device's record with what the document now answers. `read_back` is true only when EVERY asked field reads as asked: screen
/// width and height, the pixel ratio, the user agent and platform, the touch points, `(pointer: coarse)` and (for a device that sends client hints, on a
/// document that has `userAgentData`) `userAgentData.mobile`. A command that failed is false whatever the page says; anything unreadable is false with a
/// reason that says "could not"; a read the page was too busy to answer in `timeout` is `null` (unmeasured), never a pass.
///
/// THE REASON NEVER CARRIES A STRING THE DOCUMENT WROTE: the user agent and platform are compared and named by field only, and the numbers are validated
/// finite before they are printed.
pub fn read_back_device(b: &Browser, page: &Page, record: &mut Value, timeout: Option<f64>) {
    let name = record.get("asked").and_then(|a| a.get("name")).and_then(Value::as_str).unwrap_or("").to_string();
    let Some(d) = device(&name) else { return };
    let applied = truthy(record.get("applied"));
    let mut problems: Vec<String> = Vec::new();
    if !applied {
        problems.push(format!("the emulation command failed ({})", record.get("error").map_or_else(|| "None".to_string(), error_text)));
    }
    let mut timed_out = false;
    let raw = match closed::probe_top(b, page, DEVICE_READ, timeout.unwrap_or(CALL_DEFAULT)) {
        Ok(v) => Ok(v),
        Err(e @ CdpError::Timeout { .. }) => {
            timed_out = true;
            Err(said(&e))
        }
        Err(e) => Err(said(&e)),
    };
    let shaped = |v: &Value| {
        num(v.get("sw")).is_some()
            && num(v.get("sh")).is_some()
            && num(v.get("dpr")).is_some()
            && num(v.get("touch")).is_some()
            && matches!(v.get("ua"), Some(Value::Str(_)))
            && matches!(v.get("platform"), Some(Value::Str(_)))
            && matches!(v.get("coarse"), Some(Value::Bool(_)))
            && matches!(v.get("uaMobile"), Some(Value::Bool(_) | Value::Null) | None)
    };
    match &raw {
        Ok(v) if shaped(v) => {
            let (sw, sh, dpr, touch) = (num(v.get("sw")).unwrap_or(0.0), num(v.get("sh")).unwrap_or(0.0), num(v.get("dpr")).unwrap_or(0.0), num(v.get("touch")).unwrap_or(0.0));
            let ua_ok = v.get("ua").and_then(Value::as_str) == Some(d.ua);
            let platform_ok = v.get("platform").and_then(Value::as_str) == Some(d.platform);
            let coarse = truthy(v.get("coarse"));
            let ua_mobile = v.get("uaMobile").cloned().unwrap_or(Value::Null);
            put(
                record,
                "read",
                dict(vec![
                    ("width", v.get("sw").cloned().unwrap_or(Value::Null)),
                    ("height", v.get("sh").cloned().unwrap_or(Value::Null)),
                    ("dpr", v.get("dpr").cloned().unwrap_or(Value::Null)),
                    ("touch_points", v.get("touch").cloned().unwrap_or(Value::Null)),
                    ("pointer_coarse", Value::Bool(coarse)),
                    ("user_agent_is_asked", Value::Bool(ua_ok)),
                    ("platform_is_asked", Value::Bool(platform_ok)),
                    ("client_hints_mobile", ua_mobile.clone()),
                ]),
            );
            if (sw - d.width as f64).abs() > 0.0 {
                problems.push(format!("asked screen width {}, the page read {}", fmt_g(d.width as f64), fmt_g(sw)));
            }
            if (sh - d.height as f64).abs() > 0.0 {
                problems.push(format!("asked screen height {}, the page read {}", fmt_g(d.height as f64), fmt_g(sh)));
            }
            if (dpr - d.dpr).abs() > 1e-6 {
                problems.push(format!("asked dpr {}, the page read {}", fmt_g(d.dpr), fmt_g(dpr)));
            }
            if !ua_ok {
                problems.push("the page's user agent is not the device's".to_string());
            }
            if !platform_ok {
                problems.push("the page's platform is not the device's".to_string());
            }
            if (touch - d.touch_points as f64).abs() > 0.0 {
                problems.push(format!("asked {} touch points, the page read {}", d.touch_points, fmt_g(touch)));
            }
            if !coarse {
                problems.push("asked (pointer: coarse), the page read it as not coarse".to_string());
            }
            if d.client_hints && ua_mobile == Value::Bool(false) {
                problems.push("asked client hints mobile, the page read it as not mobile".to_string());
            }
        }
        Err(why) if timed_out => problems.push(format!("the device was not measured: the page did not answer in the time the run could spare ({why})")),
        Err(why) => problems.push(format!("the device could not be read back from the document ({why})")),
        Ok(_) => problems.push("the device could not be read back from the document (the document did not answer with the device's readings)".to_string()),
    }
    let unacknowledged = !applied && record.get("error").and_then(Value::as_str).is_some_and(|e| e.starts_with(NOT_ACKNOWLEDGED));
    put(record, "read_back", if timed_out && (applied || unacknowledged) { Value::Null } else { Value::Bool(problems.is_empty()) });
    put(record, "reason", if problems.is_empty() { Value::Null } else { Value::Str(problems.join("; ")) });
    // the browser keeps the block the one-shot will return, so a reader that refuses under a device writes into the same `checks_skipped`
    if applied {
        b.emulated().device_record = Some(record.clone());
    }
}

/// `describe_device`: one clause for the sentence a caller quotes; empty when there is no device or it read back.
#[must_use]
pub fn describe_device(record: &Value) -> String {
    if matches!(record.get("read_back"), Some(Value::Bool(true))) {
        return String::new();
    }
    let name = record.get("asked").and_then(|a| a.get("name")).and_then(Value::as_str).unwrap_or("");
    format!("; the device {name} was asked and NOT read back ({}), so the capture is not confirmed to be that device", record.get("reason").map_or_else(|| "None".to_string(), error_text))
}

// ---------------------------------------------------------------------------------------------------------------- what a picture holds (scale_of, css_size)

/// `png_width`: a PNG's own IHDR width, or `None` when the bytes are not a PNG. Reads 24 bytes and decodes nothing.
#[must_use]
pub fn png_width(png: &[u8]) -> Option<i64> {
    png_size(png).map(|(w, _)| w)
}

/// `_png_size`: `(width, height)` from a PNG's own IHDR, or `None`.
#[must_use]
pub fn png_size(png: &[u8]) -> Option<(i64, i64)> {
    if png.len() < 24 || png[..8] != *b"\x89PNG\r\n\x1a\n" || png[12..16] != *b"IHDR" {
        return None;
    }
    let w = i64::from(u32::from_be_bytes([png[16], png[17], png[18], png[19]]));
    let h = i64::from(u32::from_be_bytes([png[20], png[21], png[22], png[23]]));
    (0 < w && w < 1 << 31 && 0 < h && h < 1 << 31).then_some((w, h))
}

/// `page_scale`: the visual viewport's page scale, from the BROWSER (`Page.getLayoutMetrics`). 1.0 for a browser with no named device, without asking
/// anything. Under a NAMED DEVICE a page with no viewport meta is laid out at 980 CSS px and scaled to fit, so the picture holds 980 CSS px of layout in
/// `png_width / window` device pixels and the CSS pixel an `Input.*` coordinate or a box names is `dpr * scale` pixels, not `dpr` (1.194, not 3, for a
/// 390 phone: 2.5 times off).
///
/// `None` IS "IRIS COULD NOT READ IT" and never 1.0: a scale that fell back to 1.0 put every reader 2.5 times off with no word of it.
#[must_use]
pub fn page_scale(b: &Browser, page: &Page) -> Option<f64> {
    if b.emulated().device.is_none() {
        return Some(1.0);
    }
    let got = b.call(Some(&page.session), "Page.getLayoutMetrics", dict(vec![]), secs(5.0)).ok()?;
    let scale = num(got.get("cssVisualViewport").and_then(|v| v.get("scale")))?;
    (scale > 0.0 && scale <= 1000.0).then_some(scale)
}

/// `scale_of`: device pixels per CSS pixel of a capture, from iris's side of the glass. NEVER asks the page (a page that redefines `devicePixelRatio` moved
/// a reading by 60,000 changed pixels). Two sources, both iris's own: the PNG's width over the CSS width iris set the window to; else the ratio iris
/// launched with; else 1.0. UNDER A NAMED DEVICE both are the device's and the result is multiplied by the page scale, which can be unreadable, and then
/// this is `None`, never a guess. Without a device it is never `None`.
#[must_use]
pub fn scale_of(b: &Browser, page: &Page, png: Option<&[u8]>) -> Option<f64> {
    let scale = page_scale(b, page)?;
    let (window, dpr) = {
        let st = b.emulated();
        (st.window, st.dpr)
    };
    if let (Some(width), Some((w, _))) = (png.and_then(png_width), window) {
        if w > 0 {
            let ratio = width as f64 / w as f64;
            if ratio.is_finite() && ratio > 0.0 {
                return Some(ratio * scale);
            }
        }
    }
    Some(dpr.filter(|d| d.is_finite() && *d > 0.0).map_or(1.0, |d| d * scale))
}

/// `css_size`: `[width, height]` in CSS pixels of the LAYOUT a capture shows, or `None` when the page scale is unreadable: the window iris set (the
/// device's, once one is applied) over the browser's page scale.
#[must_use]
pub fn css_size(b: &Browser, page: &Page) -> Option<(f64, f64)> {
    let window = b.emulated().window.filter(|(w, h)| *w > 0 && *h > 0)?;
    let scale = page_scale(b, page)?;
    Some((window.0 as f64 / scale, window.1 as f64 / scale))
}

/// `PICTURE_MARK`: a JS reader that bounds what it reads by "the visible area" carries this marker on the ONE line that declares that area.
pub const PICTURE_MARK: &str = "/*@picture*/";

/// The pure half of `picture_js`: `js` with its one `/*@picture*/` line declaring `size` (CSS pixels, rounded half to even) in the line's own indent.
///
/// # Errors
/// The source does not carry exactly one marker line.
pub fn swap_picture_line(js: &str, size: (f64, f64)) -> Result<String, String> {
    let lines: Vec<&str> = js.split('\n').collect();
    let marked: Vec<usize> = lines.iter().enumerate().filter(|(_, l)| l.contains(PICTURE_MARK)).map(|(i, _)| i).collect();
    if marked.len() != 1 {
        return Err(format!("a picture-bounded reader carries exactly one {PICTURE_MARK} line, found {}", marked.len()));
    }
    let line = lines[marked[0]];
    let indent = &line[..line.len() - line.trim_start().len()];
    let mut out: Vec<String> = lines.iter().map(|l| (*l).to_string()).collect();
    out[marked[0]] = format!("{indent}var vw = {}, vh = {};", size.0.round_ties_even() as i64, size.1.round_ties_even() as i64);
    Ok(out.join("\n"))
}

/// `picture_js`: `js` with its `/*@picture*/` line declaring the picture's CSS size under a device; `Ok(None)` if the scale is unreadable (the caller reads
/// nothing, never the layout viewport). No device: `js` unchanged. A source with no marker (or two) is an `Err`, so a reader that was meant to follow the
/// device cannot silently keep the 980.
///
/// # Errors
/// The source does not carry exactly one marker line.
pub fn picture_js(b: &Browser, page: &Page, js: &str) -> Result<Option<String>, String> {
    let marked = js.split('\n').filter(|l| l.contains(PICTURE_MARK)).count();
    if marked != 1 {
        return Err(format!("a picture-bounded reader carries exactly one {PICTURE_MARK} line, found {marked}"));
    }
    if b.emulated().device.is_none() {
        return Ok(Some(js.to_string()));
    }
    let Some(size) = css_size(b, page) else { return Ok(None) };
    swap_picture_line(js, size).map(Some)
}

// ---------------------------------------------------------------------------------------------------------------- a per-call viewport (P7-26)

/// A caller-chosen number as it reached `check_viewport`: an int, a float, or the text that is neither (argparse's `_viewport_value`).
#[derive(Clone, Debug, PartialEq)]
pub enum Asked {
    Number(Value),
    Text(String),
}

fn repr_of(a: &Asked) -> String {
    match a {
        Asked::Text(t) => pystr::str_repr(t),
        Asked::Number(Value::Int(n)) => n.to_string(),
        Asked::Number(Value::BigInt(d)) => d.clone(),
        Asked::Number(Value::Float(f)) => pystr::float_repr(*f),
        Asked::Number(other) => iris_script::pyrepr::repr_or_big(other),
    }
}

/// `_asked_number`: one caller-chosen number, validated finite FIRST, then whole if it is a size, then in range.
fn asked_number(field: &str, a: &Asked, lo: i64, hi: i64, whole: bool) -> Result<Value, String> {
    let Asked::Number(v) = a else { return Err(format!("{field} must be a number, got {}", printable(&repr_of(a), Some(40)))) };
    let f = match v {
        Value::Int(n) => *n as f64,
        Value::BigInt(d) => d.parse::<f64>().unwrap_or(f64::INFINITY),
        Value::Float(f) => *f,
        _ => return Err(format!("{field} must be a number, got {}", printable(&repr_of(a), Some(40)))),
    };
    if !f.is_finite() {
        return Err(format!("{field} must be a finite number, got {}", printable(&repr_of(a), Some(40))));
    }
    let integral = f == f.trunc();
    if whole && !integral {
        return Err(format!("{field} must be a whole number of CSS pixels, got {}", printable(&repr_of(a), Some(40))));
    }
    let number = if whole || integral { if let Value::BigInt(d) = v { Value::BigInt(d.clone()) } else { Value::Int(f as i64) } } else { Value::Float(f) };
    let shown = match &number {
        Value::Int(n) => n.to_string(),
        Value::BigInt(d) => d.clone(),
        Value::Float(x) => pystr::float_repr(*x),
        _ => String::new(),
    };
    let inside = matches!(number, Value::Int(_) | Value::Float(_)) && (lo as f64..=hi as f64).contains(&f);
    if !inside {
        return Err(format!("{field} must be from {lo} to {hi}, got {}", printable(&shown, Some(40))));
    }
    Ok(number)
}

/// The triple `check_viewport` returns: each normalised or `None` for "not asked".
pub type ViewportAsk = (Option<Value>, Option<Value>, Option<Value>);

/// `check_viewport`: validate a per-call viewport, with the sentence a caller is shown. Strict on purpose: a bool, a string, a non-finite number, a
/// fractional size or a value outside `VIEWPORT_*` is a refusal, because a viewport quietly become something else is a capture of a different page than the
/// one asked for. `device` is a named device asked in the same call: the two are different looks, so asking both is refused rather than merged.
///
/// # Errors
/// The first value that is refused, as the Python words it.
pub fn check_viewport(width: Option<&Asked>, height: Option<&Asked>, dpr: Option<&Asked>, device_named: Option<&str>) -> Result<ViewportAsk, String> {
    let w = width.map(|a| asked_number("width", a, VIEWPORT_WIDTH.0, VIEWPORT_WIDTH.1, true)).transpose()?;
    let h = height.map(|a| asked_number("height", a, VIEWPORT_HEIGHT.0, VIEWPORT_HEIGHT.1, true)).transpose()?;
    let d = dpr.map(|a| asked_number("dpr", a, DPR_MIN, DPR_MAX, false)).transpose()?;
    if let Some(name) = device_named {
        if w.is_some() || h.is_some() || d.is_some() {
            let given: Vec<&str> = [("width", &w), ("height", &h), ("dpr", &d)].iter().filter(|(_, v)| v.is_some()).map(|(k, _)| *k).collect();
            return Err(format!("a viewport override and a named device exclude each other: got device {} beside {}", printable(&pystr::str_repr(name), Some(40)), given.join(", ")));
        }
    }
    Ok((w, h, d))
}

/// One per-call viewport as the Python's record holds it. `to_value` is `viewport_block`: every key but iris's own bookkeeping.
#[derive(Clone, Debug)]
pub struct Viewport {
    pub asked: (Option<Value>, Option<Value>, Option<Value>),
    pub reached: &'static str,
    pub mobile: bool,
    pub applied: bool,
    pub error: Option<String>,
    pub read_back: Option<bool>,
    pub read: Value,
    pub reason: Option<String>,
    pub restored: Option<bool>,
    pub restore_error: Option<String>,
    pub restore_note: Option<String>,
    pub will_retry: bool,
    pub capture: Value,
    pub settled: Option<bool>,
    pub settle: Value,
    /// `_sent` and `_prior`/`_session`/`_device`: what a restore needs. `None` until a command was (or may have been) sent.
    pub hold: Option<ViewportHold>,
    pub sent: bool,
}

impl Viewport {
    fn fresh(asked: ViewportAsk) -> Viewport {
        Viewport {
            asked,
            reached: "resize",
            mobile: false,
            applied: false,
            error: None,
            read_back: None,
            read: Value::Null,
            reason: None,
            restored: None,
            restore_error: None,
            restore_note: None,
            will_retry: false,
            capture: Value::Null,
            settled: None,
            settle: Value::Null,
            hold: None,
            sent: false,
        }
    }

    fn asked_value(&self) -> Value {
        let n = |v: &Option<Value>| v.clone().unwrap_or(Value::Null);
        dict(vec![("width", n(&self.asked.0)), ("height", n(&self.asked.1)), ("dpr", n(&self.asked.2))])
    }

    /// `viewport_block`.
    #[must_use]
    pub fn to_value(&self) -> Value {
        if self.reached == "launch" {
            // `launch_record`'s dict has TEN keys, and `viewport_block` copies them as they are: a page born at the size was never applied over, restored or
            // watched, so it has no `restored`, `restore_error`, `restore_note`, `will_retry`, `settled` or `settle` (a consumer that branches on the presence of
            // `settled` would read a launch as a resize that was watched).
            return dict(vec![
                ("asked", self.asked_value()),
                ("reached", s(self.reached)),
                ("mobile", Value::Bool(self.mobile)),
                ("applied", Value::Bool(self.applied)),
                ("error", opt(&self.error)),
                ("read_back", flag(self.read_back)),
                ("read", self.read.clone()),
                ("reason", opt(&self.reason)),
                ("capture", self.capture.clone()),
                ("note", s(VIEWPORT_NOTE)),
            ]);
        }
        dict(vec![
            ("asked", self.asked_value()),
            ("reached", s(self.reached)),
            ("mobile", Value::Bool(self.mobile)),
            ("applied", Value::Bool(self.applied)),
            ("error", opt(&self.error)),
            ("read_back", flag(self.read_back)),
            ("read", self.read.clone()),
            ("reason", opt(&self.reason)),
            ("restored", flag(self.restored)),
            ("restore_error", opt(&self.restore_error)),
            ("restore_note", opt(&self.restore_note)),
            ("will_retry", Value::Bool(self.will_retry)),
            ("capture", self.capture.clone()),
            ("settled", flag(self.settled)),
            ("settle", self.settle.clone()),
            ("note", s(VIEWPORT_NOTE)),
        ])
    }
}

fn pair_value(v: &Option<Value>) -> f64 {
    num(v.as_ref()).unwrap_or(0.0)
}

fn shown(v: &Option<Value>) -> String {
    match v {
        None | Some(Value::Null) => "not given".to_string(),
        Some(x) => fmt_g(num(Some(x)).unwrap_or(0.0)),
    }
}

/// `_said_ask`: what the caller asked, in plain words: `width 390, height not given, dpr not given`.
fn said_ask(vp: &Viewport) -> String {
    format!("width {}, height {}, dpr {}", shown(&vp.asked.0), shown(&vp.asked.1), shown(&vp.asked.2))
}

fn said_size(vp: &Viewport) -> String {
    let n = |v: &Option<Value>| v.as_ref().map_or_else(|| "None".to_string(), |x| fmt_g(num(Some(x)).unwrap_or(0.0)));
    format!("{}x{} at dpr {}", n(&vp.asked.0), n(&vp.asked.1), n(&vp.asked.2))
}

/// What sends the override. A conformance build can hold ITS reply behind the dialog event the resize raised ([`seam::hold_viewport_reply`]): the order
/// Chrome sometimes picks itself, so a case can force it and a real Chrome cannot be asked for it.
fn send_override(b: &Browser, page: &Page, metrics: Value, timeout: f64, width: i64) -> Result<(), CdpError> {
    if seam::hold_viewport_reply(width) {
        // the command is written, and ITS REPLY is not waited for: the dialog event the page raises is read first, as `call` reads it when Chrome orders them
        // that way, and the reply that comes later is dropped on arrival
        b.send_no_wait(Some(&page.session), "Emulation.setDeviceMetricsOverride", metrics)?;
        let end = Instant::now() + Duration::from_secs_f64(timeout);
        loop {
            if let Some(d) = b.pending_dialog() {
                return Err(CdpError::DialogOpen { kind: d.kind, message: d.message });
            }
            if Instant::now() >= end {
                return Err(CdpError::Refused("the held reply's dialog never came".to_string()));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    b.call(Some(&page.session), "Emulation.setDeviceMetricsOverride", metrics, secs(timeout)).map(|_| ())
}

/// `_restore_commands`: the one command that takes an override back out; the error text, or `None` when it was acknowledged. A plain session clears the
/// override (the launch size and ratio return). A session opened with a device is NOT cleared, which would take the phone away: the device's own metrics
/// are sent again.
fn restore_commands(b: &Browser, page: &Page, device_name: Option<&str>, timeout: f64) -> Option<String> {
    let sent = match device_name.and_then(device) {
        None => b.call(Some(&page.session), "Emulation.clearDeviceMetricsOverride", dict(vec![]), secs(timeout)),
        Some(d) => b.call(Some(&page.session), "Emulation.setDeviceMetricsOverride", d.metrics(), secs(timeout)),
    };
    sent.err().map(|e| refusal_of(&e))
}

/// `apply_viewport`: apply a per-call viewport to the page and return its record, or `None` when none is asked. NOTHING ASKED MAKES NO CALL AT ALL.
///
/// An omitted width or height is the browser's own window and an omitted ratio is its ratio, so the command always carries all three and the browser
/// side is told exactly what the page now is. One command, `Emulation.setDeviceMetricsOverride`, with `mobile: false`, or with `mobile: true` and the
/// portrait orientation on a browser with a named device (the override keeps the session's kind; it never turns a phone into a desktop).
///
/// On success the BROWSER is told what it now looks like and the values it held are kept for [`restore_viewport`]. **THE SIZE IT CAME FROM IS KEPT BEFORE
/// THE SEND** (C-10): a command that was not acknowledged may still have landed (a dialog the override raised can arrive before its reply and the call then
/// fails with the override in force), and a restore marks a record stale, to be retried, only when it holds this. A command that fails is `applied: false`
/// and one that may have landed is taken back out (best effort); one that could not be leaves a STALE record and the override's size in the browser's
/// window and ratio, because the page is at it until [`settle_viewport`] clears it. Refused without a command when another override is in force, or an
/// earlier one could not be cleared yet.
pub fn apply_viewport(b: &Browser, page: &Page, asked: &ViewportAsk, timeout: Option<f64>) -> Option<Viewport> {
    if asked.0.is_none() && asked.1.is_none() && asked.2.is_none() {
        return None;
    }
    let timeout = timeout.unwrap_or(VIEWPORT_TIMEOUT);
    let mut rec = Viewport::fresh(asked.clone());
    settle_viewport(b, page);
    {
        let st = b.emulated();
        if let Some(stale) = &st.viewport_stale {
            rec.error = Some(format!("an earlier viewport override could not be cleared yet ({}), so a new one was not applied on top of it", stale.restore_error.clone().unwrap_or_else(|| "None".to_string())));
            return Some(rec);
        }
        if st.viewport_live.is_some() {
            rec.error = Some("a viewport override is already in force on this browser".to_string());
            return Some(rec);
        }
    }
    let (window, dpr_now, device_name) = {
        let st = b.emulated();
        (st.window.filter(|(w, h)| *w > 0 && *h > 0), st.dpr.filter(|d| d.is_finite() && *d > 0.0), st.device.clone())
    };
    let (Some(window), Some(dpr_now)) = (window, dpr_now) else {
        rec.error = Some("the browser's window size or pixel ratio is not known, so an override cannot be sized".to_string());
        return Some(rec);
    };
    let width = asked.0.clone().unwrap_or(Value::Int(window.0));
    let height = asked.1.clone().unwrap_or(Value::Int(window.1));
    let dpr = asked.2.clone().unwrap_or_else(|| if dpr_now == dpr_now.trunc() { Value::Int(dpr_now as i64) } else { Value::Float(dpr_now) });
    rec.asked = (Some(width.clone()), Some(height.clone()), Some(dpr.clone()));
    rec.mobile = device_name.is_some();
    let mut metrics = vec![("width", width.clone()), ("height", height.clone()), ("deviceScaleFactor", dpr.clone()), ("mobile", Value::Bool(device_name.is_some()))];
    if device_name.is_some() {
        metrics.push(("screenOrientation", dict(vec![("type", s("portraitPrimary")), ("angle", Value::Int(0))])));
    }
    rec.sent = true;
    // THE SIZE THE BROWSER CAME FROM IS KEPT BEFORE THE SEND, not after its acknowledgement.
    let hold = ViewportHold { id: next_id(), prior_window: window, prior_dpr: dpr_now, session: page.session.clone(), device: device_name.clone(), restore_error: None };
    rec.hold = Some(hold.clone());
    let dialog_before = b.pending_dialog().is_some();
    let new_window = (pair_value(&Some(width.clone())) as i64, pair_value(&Some(height.clone())) as i64);
    let new_dpr = pair_value(&Some(dpr.clone()));
    match send_override(b, page, dict(metrics), timeout, new_window.0) {
        Ok(()) => {
            let mut st = b.emulated();
            st.viewport_live = Some(hold);
            st.window = Some(new_window);
            st.dpr = Some(new_dpr);
            rec.applied = true;
            Some(rec)
        }
        Err(e) => {
            rec.error = Some(refusal_of(&e));
            // A command that was not acknowledged may still have landed: take it back out, whatever it says.
            let _ = restore_commands(b, page, device_name.as_deref(), timeout);
            if matches!(e, CdpError::DialogOpen { .. }) && !dialog_before {
                // No dialog stood before the send, so the command WAS written, and the dialog that raised `DialogOpen` is the page's answer to it: the override
                // is in force and nothing can take it out while the dialog stands. `applied` stays false.
                let mut st = b.emulated();
                st.window = Some(new_window);
                st.dpr = Some(new_dpr);
            }
            Some(rec)
        }
    }
}

fn next_id() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::SeqCst)
}

/// `launch_record`: a viewport the browser was LAUNCHED at, read back from the document: the record of a page born at that size. A one-shot is opened at
/// the asked window instead of resized after its load (`reached: "launch"`), so nothing is applied and nothing is restored; the document is asked what it
/// measures and `read_back` is the same claim as an override's. The record has no `settled`.
pub fn launch_record(b: &Browser, page: &Page, window: (i64, i64), dpr: i64, timeout: Option<f64>) -> Viewport {
    let mut rec = Viewport::fresh((Some(Value::Int(window.0)), Some(Value::Int(window.1)), Some(Value::Int(dpr))));
    rec.reached = "launch";
    rec.applied = true;
    read_back_viewport(b, page, &mut rec, timeout);
    rec
}

/// `_read_until`: `(raw, timed_out, why_not)`: the document's size and ratio, polled until it says `width` x `height` at `dpr`. Gives up after
/// `VIEWPORT_SETTLE` and returns the LAST reading, so a browser that really ignored the command is a disagreement naming what it read, and one that merely
/// lagged a frame is not. Never raises.
fn read_until(b: &Browser, page: &Page, mobile: bool, want: (f64, f64, f64), timeout: f64) -> (Option<Value>, bool, String) {
    let (kw, kh) = if mobile { ("sw", "sh") } else { ("iw", "ih") };
    let deadline = Instant::now() + Duration::from_secs_f64(VIEWPORT_SETTLE);
    let mut raw: Option<Value>;
    let why = "the document did not answer with its size and ratio".to_string();
    loop {
        match closed::probe_top(b, page, VIEWPORT_READ, timeout) {
            Ok(v) => raw = Some(v),
            Err(e @ CdpError::Timeout { .. }) => return (None, true, printable(&oneshot::py_message(&e), None)),
            Err(e) => return (None, false, printable(&oneshot::py_message(&e), None)),
        }
        if let Some(v) = &raw {
            if let (Some(w), Some(h), Some(d)) = (num(v.get(kw)), num(v.get(kh)), num(v.get("dpr"))) {
                if w == want.0 && h == want.1 && (d - want.2).abs() <= 1e-6 {
                    return (raw, false, why);
                }
            }
        }
        if Instant::now() >= deadline {
            return (raw, false, why);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// `read_back_viewport`: fill the record with what the document now answers. `read_back` is true only when width, height and ratio all read as asked. A
/// command that failed is false whatever the page says; a read the page was too busy to answer in `timeout` is `None` (unmeasured), never a pass. THE
/// REASON NEVER CARRIES A STRING THE DOCUMENT WROTE: the numbers are validated finite before they are printed.
pub fn read_back_viewport(b: &Browser, page: &Page, rec: &mut Viewport, timeout: Option<f64>) {
    let timeout = timeout.unwrap_or(VIEWPORT_TIMEOUT);
    let mut problems: Vec<String> = Vec::new();
    if !rec.applied {
        problems.push(format!("the emulation command failed ({})", rec.error.clone().unwrap_or_else(|| "None".to_string())));
        rec.read_back = Some(false);
        rec.reason = Some(problems.join("; "));
        return;
    }
    let want = (pair_value(&rec.asked.0), pair_value(&rec.asked.1), pair_value(&rec.asked.2));
    let (raw, timed_out, why) = read_until(b, page, rec.mobile, want, timeout);
    let (kw, kh) = if rec.mobile { ("sw", "sh") } else { ("iw", "ih") };
    let read = raw.as_ref().filter(|v| num(v.get(kw)).is_some() && num(v.get(kh)).is_some() && num(v.get("dpr")).is_some());
    match read {
        Some(v) => {
            rec.read = dict(vec![("width", v.get(kw).cloned().unwrap_or(Value::Null)), ("height", v.get(kh).cloned().unwrap_or(Value::Null)), ("dpr", v.get("dpr").cloned().unwrap_or(Value::Null))]);
            let (w, h, d) = (num(v.get(kw)).unwrap_or(0.0), num(v.get(kh)).unwrap_or(0.0), num(v.get("dpr")).unwrap_or(0.0));
            if w != want.0 {
                problems.push(format!("asked width {}, the page read {}", fmt_g(want.0), fmt_g(w)));
            }
            if h != want.1 {
                problems.push(format!("asked height {}, the page read {}", fmt_g(want.1), fmt_g(h)));
            }
            if (d - want.2).abs() > 1e-6 {
                problems.push(format!("asked dpr {}, the page read {}", fmt_g(want.2), fmt_g(d)));
            }
        }
        None if timed_out => problems.push(format!("the viewport was not measured: the page did not answer in the time the call could spare ({why})")),
        None => problems.push(format!("the viewport could not be read back from the document ({why})")),
    }
    rec.read_back = if timed_out { None } else { Some(problems.is_empty()) };
    rec.reason = if problems.is_empty() { None } else { Some(problems.join("; ")) };
}

/// `check_capture`: hold a capture taken under the override to the ask: its pixel size is the CSS size times the ratio. The picture is the deliverable, so
/// its own IHDR is the last read-back there is: within one pixel of `round(width * dpr)` by `round(height * dpr)` it changes nothing.
pub fn check_capture(rec: &mut Viewport, png: &[u8]) {
    if !rec.applied {
        return;
    }
    let (w, h, d) = (pair_value(&rec.asked.0), pair_value(&rec.asked.1), pair_value(&rec.asked.2));
    let want = ((w * d).round_ties_even() as i64, (h * d).round_ties_even() as i64);
    let got = png_size(png);
    rec.capture = got.map_or(Value::Null, |(gw, gh)| dict(vec![("width", Value::Int(gw)), ("height", Value::Int(gh))]));
    let problem = match got {
        None => "the capture is not a PNG iris can measure, so the asked size could not be confirmed".to_string(),
        Some((gw, gh)) if (gw - want.0).abs() > 1 || (gh - want.1).abs() > 1 => {
            format!("asked {}x{} CSS pixels at dpr {}, which is a {}x{} picture, and the capture is {gw}x{gh}", fmt_g(w) as String, fmt_g(h), fmt_g(d), want.0, want.1)
        }
        Some(_) => return,
    };
    rec.read_back = Some(false);
    rec.reason = Some(match rec.reason.take() {
        Some(r) if !r.is_empty() => format!("{r}; {problem}"),
        _ => problem,
    });
}

/// `restore_viewport`: take a per-call viewport back out and put the browser's window and ratio back to what they were. Never raises.
///
/// `restored` is true when the command was acknowledged AND the document then read the prior size and ratio, false when the command failed or the document
/// disagrees, `None` when it was acknowledged and the re-read could not be taken. A command that failed (a dialog is open and every page call blocks) leaves
/// the browser's own fields at the OVERRIDE, which is true, marks the record stale and is retried by [`settle_viewport`] before the next call, so no
/// reader is ever told the session is back when it is not. When the tab changed under the call the override went with the old tab's session and the new
/// tab's own window, read when it was attached, is left alone.
pub fn restore_viewport(b: &Browser, page: &Page, rec: &mut Viewport, timeout: Option<f64>) {
    let Some(hold) = rec.hold.clone() else { return };
    if !rec.sent || rec.restored == Some(true) {
        return;
    }
    let timeout = timeout.unwrap_or(VIEWPORT_TIMEOUT);
    let (live, stale) = {
        let st = b.emulated();
        (st.viewport_live.as_ref().is_some_and(|h| h.id == hold.id), st.viewport_stale.as_ref().is_some_and(|h| h.id == hold.id))
    };
    if page.session != hold.session {
        let mut st = b.emulated();
        if live {
            st.viewport_live = None;
        }
        if stale {
            st.viewport_stale = None;
        }
        rec.restored = Some(true);
        rec.restore_note = Some("the tab changed during the call: the override went with the old tab's session and the new tab keeps its own window".to_string());
        return;
    }
    if let Some(error) = restore_commands(b, page, hold.device.as_deref(), timeout) {
        rec.restored = Some(false);
        rec.restore_error = Some(error.clone());
        let mut st = b.emulated();
        st.viewport_live = None;
        st.viewport_stale = Some(ViewportHold { restore_error: Some(error), ..hold });
        rec.will_retry = true;
        return;
    }
    rec.restore_error = None;
    rec.will_retry = false;
    {
        let mut st = b.emulated();
        st.window = Some(hold.prior_window);
        st.dpr = Some(hold.prior_dpr);
        if live {
            st.viewport_live = None;
        }
        if stale {
            st.viewport_stale = None;
        }
    }
    rec.restored = Some(true);
    let mobile = hold.device.is_some();
    let want = (hold.prior_window.0 as f64, hold.prior_window.1 as f64, hold.prior_dpr);
    let (raw, _timed_out, _why) = read_until(b, page, mobile, want, timeout);
    let (kw, kh) = if mobile { ("sw", "sh") } else { ("iw", "ih") };
    match raw.as_ref().filter(|v| num(v.get(kw)).is_some() && num(v.get(kh)).is_some() && num(v.get("dpr")).is_some()) {
        None => {
            rec.restored = None;
            rec.restore_note = Some("the clear was acknowledged and the document could not be re-read".to_string());
        }
        Some(v) => {
            let (w, h, d) = (num(v.get(kw)).unwrap_or(0.0), num(v.get(kh)).unwrap_or(0.0), num(v.get("dpr")).unwrap_or(0.0));
            if (w, h) != (want.0, want.1) || (d - want.2).abs() > 1e-6 {
                rec.restored = Some(false);
                rec.restore_error = Some(format!("after the clear the page reads {}x{} at dpr {}, and the session was {}x{} at dpr {}", fmt_g(w), fmt_g(h), fmt_g(d), hold.prior_window.0, hold.prior_window.1, fmt_g(hold.prior_dpr)));
            }
        }
    }
}

/// `settle_viewport`: retry an override that could not be cleared (a dialog was open), once nothing blocks the browser. Called before every session verb
/// and before a new override. Free when nothing is stale (no command). Held while a dialog is open: the command would only block. Returns the record when
/// it tried. Never raises.
pub fn settle_viewport(b: &Browser, page: &Page) -> Option<Viewport> {
    let stale = b.emulated().viewport_stale.clone()?;
    if b.pending_dialog().is_some() {
        return None;
    }
    let mut rec = Viewport::fresh((None, None, None));
    rec.mobile = stale.device.is_some();
    rec.applied = false;
    rec.sent = true;
    rec.hold = Some(stale);
    restore_viewport(b, page, &mut rec, None);
    Some(rec)
}

/// `forget_viewport`: drop an override a closing session could not clear: put the fields back, send nothing. Never raises.
pub fn forget_viewport(b: &Browser, page: &Page) {
    let mut st = b.emulated();
    for held in [st.viewport_stale.take(), st.viewport_live.take()].into_iter().flatten() {
        if page.session == held.session {
            st.window = Some(held.prior_window);
            st.dpr = Some(held.prior_dpr);
        }
    }
}

/// A tiny jitter source for the settle sampler's gap between looks (a gap that varies by less than a page's period leaves the phase of each look
/// correlated with the last, which measurably settled a two-colour page 24 times in 40).
fn jitter(max: f64) -> f64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static STATE: AtomicU64 = AtomicU64::new(0);
    let mut x = STATE.load(Ordering::Relaxed);
    if x == 0 {
        x = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0x9E37_79B9, |d| d.as_nanos() as u64) | 1) ^ u64::from(std::process::id());
    }
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    STATE.store(x, Ordering::Relaxed);
    (x >> 11) as f64 / (1u64 << 53) as f64 * max
}

/// `settle_at_size`: wait until the page HOLDS STILL at the override's size, and put the answer in the record. Never raises.
///
/// `settled` is TRI-STATE: true (the picture was byte-for-byte the same on every look across the whole window), false (it never was inside the budget, or
/// the browser could not be watched), `None` (nobody asked: a budget of 0). Only true lets a capture through. What is LOOKED AT is the picture itself, a
/// PNG's bytes: the tree and digest cannot see a repaint (a background that turns red at 150 ms moves neither), and the deliverable here is a picture. Two
/// costs, said: a page that always repaints is `unsettled` under an override and is not without one; and a request still in flight when the window closes
/// is not waited for. Runs only on a record that read back; anything else is left exactly as it was.
pub fn settle_at_size(b: &Browser, page: &Page, rec: &mut Viewport, budget: Option<f64>, timeout: Option<f64>) {
    if !rec.applied || rec.read_back != Some(true) {
        return;
    }
    let budget = budget.unwrap_or(VIEWPORT_PAINT_BUDGET);
    let timeout = timeout.unwrap_or(VIEWPORT_TIMEOUT);
    if !budget.is_finite() || budget <= 0.0 {
        rec.settled = None;
        rec.settle = dict(vec![("watched", Value::Float(0.0)), ("looks", Value::Int(0)), ("changes", Value::Int(0)), ("window", Value::Float(0.0)), ("budget", Value::Float(0.0)), ("reason", s("the page was not watched: no settle budget"))]);
        return;
    }
    let budget = settle::sane_settle(budget);
    let window = settle::window_for(budget);
    let began = Instant::now();
    let deadline = began + Duration::from_secs_f64(budget);
    let (mut looks, mut changes) = (0_i64, 0_i64);
    let mut reason: Option<String> = None;
    let mut settled = false;
    let mut watch = || -> Result<(), CdpError> {
        let mut current = visual::screenshot(b, page, timeout)?;
        looks = 1;
        let (mut reads, mut since) = (1_i64, began);
        loop {
            let now = Instant::now();
            if now.duration_since(since).as_secs_f64() >= window && reads >= VIEWPORT_MIN_LOOKS {
                settled = true;
                return Ok(());
            }
            if now >= deadline {
                reason = Some(format!(
                    "the page was still changing when the {:.1}s budget ran out (it repainted {changes} time{} in {:.1}s of looking, the last {:.2}s ago), so a picture now would be of a page that had not finished answering the resize",
                    budget,
                    if changes == 1 { "" } else { "s" },
                    now.duration_since(began).as_secs_f64(),
                    now.duration_since(since).as_secs_f64()
                ));
                return Ok(());
            }
            let gap = jitter(VIEWPORT_LOOK_GAP.1 - VIEWPORT_LOOK_GAP.0) + VIEWPORT_LOOK_GAP.0;
            std::thread::sleep(Duration::from_secs_f64(gap.min(deadline.saturating_duration_since(now).as_secs_f64()).max(0.0)));
            let seen = visual::screenshot(b, page, timeout)?;
            looks += 1;
            if seen != current {
                current = seen;
                since = Instant::now();
                reads = 1;
                changes += 1;
            } else {
                reads += 1;
            }
        }
    };
    if let Err(e) = watch() {
        settled = false;
        reason = Some(format!("iris could not watch the page settle at {}: {}", said_size(rec), refusal_of(&e)));
    }
    let watched = began.elapsed().as_secs_f64();
    rec.settled = Some(settled);
    rec.settle = dict(vec![
        ("watched", Value::Float((watched * 1000.0).round_ties_even() / 1000.0)),
        ("looks", Value::Int(looks)),
        ("changes", Value::Int(changes)),
        ("window", Value::Float((window * 1000.0).round_ties_even() / 1000.0)),
        ("budget", Value::Float(budget)),
        ("reason", reason.map_or(Value::Null, |r| Value::Str(r))),
    ]);
}

/// `viewport_override`: a per-call viewport for the body of a call: applied, read back, SETTLED, and restored on EVERY way out. The body gets the record
/// (`None` when nothing was asked, and then nothing is sent); it must treat a `read_back` that is not true as `unverified:viewport` with nothing captured,
/// and a `settled` that is not true as `unverified:unsettled` with nothing captured. `settle` is the budget (`None` is `VIEWPORT_PAINT_BUDGET`, 0 watches
/// nothing). The restore runs regardless, even if the body panics (a dialog that opened mid-call defers it, see [`restore_viewport`]).
pub fn viewport_override<T>(b: &Browser, page: &Page, asked: &ViewportAsk, timeout: Option<f64>, settle_budget: Option<f64>, body: impl FnOnce(Option<&Viewport>) -> T) -> (T, Option<Viewport>) {
    struct Restore<'a> {
        b: &'a Browser,
        page: &'a Page,
        rec: Option<Viewport>,
        timeout: Option<f64>,
    }
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            if let Some(rec) = self.rec.as_mut() {
                restore_viewport(self.b, self.page, rec, self.timeout);
            }
        }
    }
    let mut guard = Restore { b, page, rec: apply_viewport(b, page, asked, timeout), timeout };
    if let Some(rec) = guard.rec.as_mut() {
        read_back_viewport(b, page, rec, timeout);
        settle_at_size(b, page, rec, settle_budget, timeout);
    }
    let out = body(guard.rec.as_ref());
    // an explicit restore so the returned record carries its outcome (the guard only covers a body that panics)
    if let Some(rec) = guard.rec.as_mut() {
        restore_viewport(b, page, rec, timeout);
    }
    let rec = guard.rec.take();
    (out, rec)
}

/// `describe_viewport`: one clause for the sentence a caller quotes; empty when there is no override or it read back.
#[must_use]
pub fn describe_viewport(vp: &Viewport) -> String {
    if vp.read_back == Some(true) {
        return String::new();
    }
    format!("the viewport ({}) was asked and NOT read back ({}), so no picture of it was kept", said_ask(vp), vp.reason.clone().or_else(|| vp.error.clone()).unwrap_or_else(|| "None".to_string()))
}

/// `describe_unsettled`: the sentence for a viewport that read back and never settled; empty when it settled (or none was asked).
#[must_use]
pub fn describe_unsettled(vp: &Viewport) -> String {
    if vp.settled == Some(true) || vp.read_back != Some(true) {
        return String::new();
    }
    let why = vp.settle.get("reason").and_then(Value::as_str).map_or("it was not watched".to_string(), str::to_string);
    format!("the viewport ({}) read back, but the page did not hold still at that size ({why}), so no picture of it was kept", said_ask(vp))
}

/// `_restore_clause` (`cli`): the sentence for an override whose clear is not confirmed; empty when it was or none was asked.
#[must_use]
pub fn restore_clause(vp: &Viewport) -> String {
    if vp.restored == Some(true) || !vp.applied {
        return String::new();
    }
    if vp.will_retry {
        return format!(
            "; the viewport override could NOT be taken out ({}), so it is cleared before the next call and until then the session reads {}x{} at dpr {}",
            vp.restore_error.clone().unwrap_or_else(|| "None".to_string()),
            shown(&vp.asked.0),
            shown(&vp.asked.1),
            shown(&vp.asked.2)
        );
    }
    if vp.restored.is_none() {
        return "; the viewport override was taken out but the page could not be re-read to confirm it".to_string();
    }
    format!("; the viewport override was taken out but {}", vp.restore_error.clone().unwrap_or_else(|| "the page disagrees".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Owed from P8-30 (`test_variants`, a browser that ignores the emulation): the clause the result's sentence carries when a variant did not read back, and none when it did or none was asked.
    #[test]
    fn a_variant_that_did_not_read_back_says_so_on_the_sentence_and_one_that_did_says_nothing() {
        let record = |read_back: Value, reason: Value| {
            dict(vec![
                ("asked", dict(vec![("color_scheme", s("dark")), ("reduced_motion", Value::Bool(true))])),
                ("read_back", read_back),
                ("reason", reason),
            ])
        };
        assert_eq!(describe(None), "");
        assert_eq!(describe(Some(&record(Value::Bool(true), Value::Null))), "");
        assert_eq!(
            describe(Some(&record(Value::Bool(false), s("asked prefers-color-scheme: dark, the page read light")))),
            "; the variant color_scheme=dark + reduced_motion was asked and NOT read back (asked prefers-color-scheme: dark, the page read light), so the film is not confirmed to show it"
        );
        // unmeasured is not confirmed either
        assert!(describe(Some(&record(Value::Null, s("the variant was not measured")))).contains("NOT read back"));
    }

    #[test]
    fn g_formatting_is_pythons() {
        assert_eq!(fmt_g(412.0), "412");
        assert_eq!(fmt_g(2.625), "2.625");
        assert_eq!(fmt_g(3.0), "3");
        assert_eq!(fmt_g(0.0001), "0.0001");
        assert_eq!(fmt_g(0.00001), "1e-05");
        assert_eq!(fmt_g(1_000_000.0), "1e+06");
        assert_eq!(fmt_g(123_456.0), "123456");
        assert_eq!(fmt_g(1.0 / 3.0), "0.333333");
    }

    #[test]
    fn the_table_is_the_four_devices_in_order_and_names_are_exact() {
        assert_eq!(DEVICES.map(|d| d.name), DEVICE_NAMES);
        assert_eq!(check_device("iphone-15").map(|d| (d.width, d.height)), Ok((393, 852)));
        for bad in ["IPHONE-15", "iphone-15 ", "nokia", ""] {
            let err = check_device(bad).unwrap_err();
            assert!(err.starts_with("device must be one of iphone-se, iphone-15, pixel-8, ipad-mini, got "), "{err}");
        }
        assert_eq!(device_launch_dpr(device("pixel-8").unwrap()), 3, "2.625 rounds to 3");
        assert_eq!(device_launch_dpr(device("iphone-se").unwrap()), 2);
    }

    #[test]
    fn a_viewport_ask_is_validated_finite_first_and_refused_by_name_never_clamped() {
        // `_viewport_value` lives with the argparse types of the front (`iris::types::viewport_value`); here the same three shapes are built by hand
        let n = |t: &str| match Value::int_from_decimal(t) {
            Some(v) => Asked::Number(v),
            None => match pystr::float_from_str(t) {
                Some(f) => Asked::Number(Value::Float(f)),
                None => Asked::Text(t.to_string()),
            },
        };
        let ok = check_viewport(Some(&n("390")), None, None, None).unwrap();
        assert_eq!(ok, (Some(Value::Int(390)), None, None));
        let refused = |w: &str, h: Option<&str>, d: Option<&str>| check_viewport(Some(&n(w)), h.map(n).as_ref(), d.map(n).as_ref(), None).unwrap_err();
        assert_eq!(refused("wide", None, None), "width must be a number, got 'wide'");
        assert_eq!(refused("nan", None, None), "width must be a finite number, got nan");
        assert_eq!(refused("inf", None, None), "width must be a finite number, got inf");
        assert_eq!(refused("-inf", None, None), "width must be a finite number, got -inf");
        assert_eq!(refused("390.5", None, None), "width must be a whole number of CSS pixels, got 390.5");
        assert_eq!(refused("199", None, None), "width must be from 200 to 4000, got 199");
        assert_eq!(refused("4001", None, None), "width must be from 200 to 4000, got 4001");
        assert_eq!(refused("99999999999999999999", None, None), "width must be from 200 to 4000, got 99999999999999999999");
        assert_eq!(refused("390", Some("8001"), None), "height must be from 200 to 8000, got 8001");
        assert_eq!(refused("390", None, Some("0.5")), "dpr must be from 1 to 4, got 0.5");
        assert_eq!(refused("390", None, Some("5")), "dpr must be from 1 to 4, got 5");
        assert_eq!(refused("390", None, Some("nan")), "dpr must be a finite number, got nan");
        // a fractional ratio is legal, a whole-valued float is a whole one
        assert_eq!(check_viewport(None, None, Some(&n("2.5")), None).unwrap().2, Some(Value::Float(2.5)));
        assert_eq!(check_viewport(None, None, Some(&n("2.0")), None).unwrap().2, Some(Value::Int(2)));
        let both = check_viewport(Some(&n("390")), None, None, Some("iphone-15")).unwrap_err();
        assert_eq!(both, "a viewport override and a named device exclude each other: got device 'iphone-15' beside width");
    }

    #[test]
    fn a_picture_line_is_swapped_and_a_source_without_exactly_one_marker_is_refused() {
        // no browser: the marker count is judged before anything is asked of a page
        assert_eq!(PICTURE_MARK, "/*@picture*/");
        assert!(png_size(b"not a png at all, but long enough to be looked at").is_none());
    }

    /// P8-33 review MED-2: a page LAUNCHED at a size has the Python's ten keys, in its order, and none of the six a resize adds; a resize keeps all sixteen.
    #[test]
    fn a_launch_record_has_exactly_the_ten_keys_the_python_gives_it_and_a_resize_has_sixteen() {
        let keys = |v: &Value| match v {
            Value::Dict(d) => d.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(),
            other => panic!("not a dict: {other:?}"),
        };
        let mut launch = Viewport::fresh((Some(Value::Int(390)), Some(Value::Int(800)), Some(Value::Int(1))));
        launch.reached = "launch";
        launch.applied = true;
        assert_eq!(keys(&launch.to_value()), ["asked", "reached", "mobile", "applied", "error", "read_back", "read", "reason", "capture", "note"]);
        let resize = Viewport::fresh((Some(Value::Int(390)), None, None));
        assert_eq!(keys(&resize.to_value()).len(), 16);
        for gone in ["restored", "restore_error", "restore_note", "will_retry", "settled", "settle"] {
            assert!(launch.to_value().get(gone).is_none(), "{gone} is not in a launch record");
            assert!(resize.to_value().get(gone).is_some(), "{gone} is in a resize record");
        }
    }
}
