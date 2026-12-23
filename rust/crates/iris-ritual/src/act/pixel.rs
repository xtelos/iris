//! Addressing a point on the screen, when nothing else can name it (`iris/pixel.py`): `iris act click --at 640,320` is the last door in the addressing ladder and the weakest
//! rung. A point is NOT an identity: nothing about (640, 320) survives a scroll, a re-layout, a different viewport or a font change, and no reading iris can take would notice.
//! So the verdict is `unverified:pixel`, STICKY ON THE REF (never on the door: put it at the entry point and an agent holding the minted token re-enters through `--ref` and buys a
//! clean `acted` for the same click), and what iris DOES say is what sat under the point, read and described into the ledger, which is a record and not a check.

use iris_verdict::numeric;
use iris_verdict::{text, Value};

/// `pixel.ADDRESSABLE_SELECTOR`: whether a locator could have named what sits under the point. NOT a bare `[role]`: `role="presentation"` REMOVES a node from the tree.
pub const ADDRESSABLE_SELECTOR: &str = "a[href],button,input,select,textarea,summary,[contenteditable],[role=button],[role=link],[role=checkbox],[role=radio],[role=tab],[role=menuitem],[role=menuitemcheckbox],[role=menuitemradio],[role=option],[role=switch],[role=textbox],[role=combobox],[role=searchbox],[role=slider],[role=spinbutton]";

/// `pixel.escaped(text, limit=80)`: page text, flattened to one line and bounded. Never `None`.
#[must_use]
pub fn escaped(v: Option<&Value>, limit: usize) -> String {
    match v {
        Some(Value::Str(s)) => text::flat(s, Some(limit), false).into_string(),
        _ => String::new(),
    }
}

/// `pixel.point(x, y)`: `(x, y)` as finite ints, or `None`. NON-FINITE FALLS BACK TO NOTHING, never to a bound: a clamp with no `isfinite` check sends `inf` to the far edge of the
/// viewport, which MEANS a corner. `int()` is deliberate: a coordinate is a whole number of CSS pixels of the layout viewport, never a pixel of a picture taken at a `dpr` above 1.
#[must_use]
pub fn point(x: &Value, y: &Value) -> Option<(i64, i64)> {
    let fx = numeric::coerce_finite(x)?.get();
    let fy = numeric::coerce_finite(y)?.get();
    Some((fx.trunc() as i64, fy.trunc() as i64))
}

/// [`point`] as the text `"%d" % int(float(x))` prints: EXACT past 64 bits (`point` saturates at the `i64` bounds, and a refusal that names the point prints what the Python's unbounded
/// integer does, `99999999999999999999` read as the float `1e20` and printed `100000000000000000000`).
#[must_use]
pub fn point_text(x: &Value, y: &Value) -> Option<(String, String)> {
    let text = |v: &Value| {
        let f = numeric::coerce_finite(v)?.get().trunc();
        Some(if f == 0.0 { "0".to_string() } else { format!("{f:.0}") })
    };
    Some((text(x)?, text(y)?))
}

/// `pixel.describe(reading)`: a one-line account of what sat under the point, for the ledger.
#[must_use]
pub fn describe(reading: &Value) -> String {
    if !reading.get("hit").is_some_and(super::truthy) {
        return "nothing".to_string();
    }
    let tag = escaped(reading.get("tag"), 60);
    let mut bits = vec![if tag.is_empty() { "?".to_string() } else { tag }];
    if reading.get("role").is_some_and(super::truthy) {
        bits.push(format!("role={}", escaped(reading.get("role"), 40)));
    }
    if reading.get("name").is_some_and(super::truthy) {
        bits.push(format!("\"{}\"", escaped(reading.get("name"), 40)));
    }
    let said = escaped(reading.get("text"), 60);
    if !said.is_empty() {
        bits.push(format!("text \"{said}\""));
    }
    if reading.get("frame").is_some_and(super::truthy) {
        bits.push("(a FRAME: the click lands inside it and iris did not read what is in there)".to_string());
    }
    bits.join(" ")
}
