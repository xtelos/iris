//! The pixel half of the page checks (`iris/visual.py`'s `Scratch`, `ink` and `viewport_crop`, P8-29): the capture, and the readings Chrome
//! makes over it in a scratch `about:blank` target, never in the page under test.
//!
//! Chrome is the image decoder (`createImageBitmap` over the PNG bytes, `OffscreenCanvas`, `getImageData`), so iris needs no imaging crate and
//! the page's CSP, globals and memory pressure cannot touch the measurement. The scratch document is iris's own and runs no page script: it is
//! evaluated in its MAIN world, exactly as the frozen Python asks (`Runtime.evaluate` with no `contextId`), which is the question the stand-in's
//! transcripts hold. That is a listed use of the page-world door (`iris_cdp::worlds::MAIN_WORLD_SITES`, with its reason); the page under test is
//! never read through it.
//!
//! "I could not look" is `None`/`Err`, never a clean reading: [`ink`] answers `None` when it could not read the pixels, and the judge's
//! `fail:invisible` arm needs a POSITIVE reading of zero ink.

use iris_cdp::{codec, Browser, CdpError, Deadline, Page};
use iris_verdict::{pystr, Value};

use crate::{pagejs, readings};

fn secs(s: f64) -> Deadline {
    Deadline::after(std::time::Duration::from_secs_f64(s.max(0.05)))
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// `base64.b64encode(bytes).decode()`.
#[must_use]
pub fn b64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { B64[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64[n as usize & 63] as char } else { '=' });
    }
    out
}

/// `base64.b64decode(text)`: `None` for text that is not base64.
#[must_use]
pub fn b64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut acc, mut bits) = (0_u32, 0_u32);
    for c in text.bytes().filter(|c| !c.is_ascii_whitespace()) {
        if c == b'=' {
            break;
        }
        let v = B64.iter().position(|x| *x == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// `visual._data_url`.
#[must_use]
pub fn data_url(png: &[u8]) -> String {
    format!("data:image/png;base64,{}", b64_encode(png))
}

/// `Browser.screenshot`: `Page.captureScreenshot` as a PNG.
///
/// # Errors
/// The browser did not answer, or answered something that is not an image.
pub fn screenshot(b: &Browser, page: &Page, timeout: f64) -> Result<Vec<u8>, CdpError> {
    let res = b.call(Some(&page.session), &crate::seam::cdp_method("browser", "Page.captureScreenshot"), codec::dict(vec![("format", Value::Str("png".to_string()))]), secs(timeout))?;
    res.get("data").and_then(Value::as_str).and_then(b64_decode).ok_or_else(|| CdpError::Refused("Page.captureScreenshot answered no image data".to_string()))
}

/// A scratch `about:blank` target (`visual.Scratch`): created, attached, evaluated in, and closed when this drops. Closing never fails the
/// reading that was just taken.
pub struct Scratch<'a> {
    b: &'a Browser,
    target_id: String,
    session: String,
    timeout: f64,
    /// True for a scratch this value CREATED (it closes the target on drop); false for a view of one a longer-lived owner keeps ([`Scratch::view`]).
    closes: bool,
}

impl<'a> Scratch<'a> {
    /// # Errors
    /// The target could not be made, attached or given a world.
    pub fn open(b: &'a Browser, timeout: f64) -> Result<Scratch<'a>, CdpError> {
        let made = b.call(None, &crate::seam::cdp_method("visual", "Target.createTarget"), codec::dict(vec![("url", Value::Str("about:blank".to_string()))]), secs(timeout))?;
        let target_id = made.get("targetId").and_then(Value::as_str).ok_or_else(|| CdpError::Refused("Target.createTarget answered no target".to_string()))?.to_string();
        let opened = (|| -> Result<String, CdpError> {
            let attached = b.call(None, "Target.attachToTarget", codec::dict(vec![("targetId", Value::Str(target_id.clone())), ("flatten", Value::Bool(true))]), secs(timeout))?;
            Ok(attached.get("sessionId").and_then(Value::as_str).ok_or_else(|| CdpError::Refused("Target.attachToTarget answered no session".to_string()))?.to_string())
        })();
        match opened {
            Ok(session) => Ok(Scratch { b, target_id, session, timeout, closes: true }),
            Err(e) => {
                let _ = b.call(None, "Target.closeTarget", codec::dict(vec![("targetId", Value::Str(target_id))]), secs(timeout));
                Err(e)
            }
        }
    }

    /// A scratch another owner keeps (P8-46: a live take's compositor outlives every call, so the camera keeps the target's identity and borrows the browser for the length of one
    /// use). It reads and evaluates like the scratch it views and NEVER closes the target on drop: the owner closes it ([`Scratch::close`]).
    #[must_use]
    pub fn view(b: &'a Browser, target_id: &str, session: &str, timeout: f64) -> Scratch<'a> {
        Scratch { b, target_id: target_id.to_string(), session: session.to_string(), timeout, closes: false }
    }

    /// Give up the right to close: after this the scratch target outlives the value (a longer-lived owner holds `(target_id, session)` and closes it).
    #[must_use]
    pub fn release(mut self) -> (String, String) {
        self.closes = false;
        (std::mem::take(&mut self.target_id), std::mem::take(&mut self.session))
    }

    /// Close the target now (a view's owner does this when the take is over). Never fails the reading that was just taken.
    pub fn close(&self) {
        let _ = self.b.call(None, "Target.closeTarget", codec::dict(vec![("targetId", Value::Str(self.target_id.clone()))]), secs(self.timeout.min(5.0)));
    }

    /// The scratch target's session id: the take's relay and stamps send to it without awaiting (`comp.session_id`).
    #[must_use]
    pub fn session(&self) -> &str {
        &self.session
    }

    /// The browser this scratch target lives in: the relay mints its scratch sender from the scratch itself, so no caller can hand it a page's session.
    #[must_use]
    pub(crate) fn browser(&self) -> &'a Browser {
        self.b
    }

    /// `evaluate` with a bound of its own (`comp.evaluate(js, timeout=10.0)`).
    ///
    /// # Errors
    /// The scratch document threw, or the browser did not answer in `timeout` seconds.
    pub fn evaluate_within(&self, expression: &str, timeout: f64) -> Result<Value, CdpError> {
        self.b.page_world_evaluate(&self.session, expression, secs(timeout.min(self.timeout)))
    }

    /// One evaluate whose exception is an error rather than a silence.
    ///
    /// # Errors
    /// The scratch document threw, or the browser did not answer.
    pub fn evaluate(&self, expression: &str) -> Result<Value, CdpError> {
        self.b.page_world_evaluate(&self.session, expression, secs(self.timeout))
    }

    /// `json_call`: call a JS function literal with JSON arguments and parse its JSON answer.
    ///
    /// # Errors
    /// The document threw, or its answer is not JSON.
    pub fn json_call(&self, function_source: &str, args: &[Value]) -> Result<Value, CdpError> {
        let expression = format!("({function_source})({})", args.iter().map(pagejs::dumps).collect::<Vec<_>>().join(", "));
        match self.evaluate(&expression)? {
            Value::Str(s) => iris_state::json::loads_probe(s.as_bytes()).map_err(|_| CdpError::Refused("the scratch document returned an unreadable result".to_string())),
            _ => Err(CdpError::Refused("the scratch document returned an unreadable result".to_string())),
        }
    }
}

impl Scratch<'_> {
    /// `Scratch.load_frames`: push each frame's PNG bytes in as a data URL, `batch` per message, never the whole film in one: a 150 frame film is
    /// tens of megabytes of base64. Every push is checked (an exception is an error), because a push that threw would leave the array short and a caller
    /// zipping readings against frames positionally would shift every later frame onto the next one's reading with nothing raised.
    ///
    /// # Errors
    /// The scratch document threw, or the browser did not answer.
    pub fn load_frames(&self, frames: &[&[u8]], name: &str, batch: usize) -> Result<(), CdpError> {
        self.evaluate(&format!("window.{name} = [];"))?;
        for group in frames.chunks(batch.max(1)) {
            let urls: Vec<String> = group.iter().map(|f| pagejs::json_str(&data_url(f))).collect();
            self.evaluate(&format!("window.{name}.push({});", urls.join(", ")))?;
        }
        Ok(())
    }

    /// `Scratch.json_call(function_source, args, name=name)`: the function over the loaded frames, `(FN)(window.NAME, ARGS...)`, and its JSON answer.
    ///
    /// # Errors
    /// The document threw, or its answer is not JSON.
    pub fn json_call_over(&self, function_source: &str, name: &str, args: &[Value]) -> Result<Value, CdpError> {
        let rest: Vec<String> = args.iter().map(pagejs::dumps).collect();
        let expression = format!("({function_source})(window.{name}, {})", rest.join(", "));
        match self.evaluate(&expression)? {
            Value::Str(s) => iris_state::json::loads_probe(s.as_bytes()).map_err(|_| CdpError::Refused("the scratch document returned an unreadable result".to_string())),
            _ => Err(CdpError::Refused("the scratch document returned an unreadable result".to_string())),
        }
    }
}

impl Drop for Scratch<'_> {
    fn drop(&mut self) {
        if self.closes {
            let _ = self.b.call(None, "Target.closeTarget", codec::dict(vec![("targetId", Value::Str(self.target_id.clone()))]), secs(self.timeout));
        }
    }
}

/// `visual._INK_TOLERANCE`.
pub const INK_TOLERANCE: i64 = 8;

/// `viewport_crop`: the LAYOUT viewport as a fraction of the screenshot, so the scrollbar's pixels are not counted as the app's ink.
/// `(0, 0)` means "could not measure" and then nothing is cropped (said through `w` against `shot_w`).
///
/// UNDER A NAMED DEVICE IT IS NEVER CROPPED (P6-28): a mobile capture has overlay scrollbars (the scrollbar is 0 px), so there is nothing to cut off, and
/// `clientWidth / innerWidth` there is the layout viewport against the visual one: a page wider than 980 px is shrunk to fit and the ratio read 0.653, cutting
/// 35% off the picture.
pub fn viewport_crop(b: &Browser, page: &Page) -> (Value, Value) {
    if b.emulated().device.is_some() {
        return (Value::Float(1.0), Value::Float(1.0));
    }
    let measured = readings::probe_json(b, page, pagejs::viewport_expr(), 15.0);
    if let Some(Value::List(v)) = measured {
        if let (Some(iw), Some(ih), Some(cw), Some(ch)) = (readings::num(v.first()), readings::num(v.get(1)), readings::num(v.get(2)), readings::num(v.get(3))) {
            if iw != 0.0 && ih != 0.0 {
                let r = |a: f64, b: f64| Value::Float((a / b * 100_000.0).round_ties_even() / 100_000.0);
                return (r(cw, iw), r(ch, ih));
            }
        }
    }
    (Value::Int(0), Value::Int(0))
}

/// `ink`: absolute pixel facts for one capture, or `None` if they could not be read. `None` is "iris could not look at the pixels", never "the
/// pixels were clean".
pub fn ink(b: &Browser, page: &Page, png: &[u8], timeout: f64) -> Option<Value> {
    if png.is_empty() {
        return None;
    }
    let (keep_w, keep_h) = viewport_crop(b, page);
    let scratch = Scratch::open(b, timeout).ok()?;
    let args = [Value::Str(data_url(png)), Value::Int(INK_TOLERANCE), keep_w, keep_h];
    let reading = scratch.json_call(pagejs::ink_function(), &args).ok()?;
    matches!(reading, Value::Dict(_)).then_some(reading)
}

/// How a number prints in a sentence of the Python's (`%.4f`).
#[must_use]
pub fn fixed(f: f64, places: usize) -> String {
    let _ = pystr::len("");
    format!("{f:.places$}")
}
