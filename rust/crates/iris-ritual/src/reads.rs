//! The settle sampler's reads of a real page (P8-28): the accessibility tree, the content digest through the watch's closed roots, the canvas
//! paint, and what the watch frees. [`Reads`](crate::settle::Reads) is the seam; this is the one that talks to a browser.

use iris_cdp::{codec, Browser, Deadline, Page};
use iris_verdict::Value;
use std::time::Duration;

use crate::closed::{self, Watch};
use crate::settle::Reads;
use crate::{ax, consts, scripts};

/// The default `timeout` of `Browser.probe` and `cdpdom.evaluate_with` (`15.0`): what the digest and the paint read are given.
const READ_TIMEOUT: f64 = 15.0;

/// `ritual_canvas.canvas_paint`: the painted-pixel count of each canvas (`json.loads` of the page's own answer), `None` when it could not run.
/// `None` is "not measured" and never "measured clean".
#[must_use]
pub fn canvas_paint(b: &Browser, page: &Page) -> Option<Vec<i64>> {
    let raw = closed::probe_top(b, page, &scripts::canvas_paint(), READ_TIMEOUT).ok()?;
    let Value::Str(json) = raw else { return None };
    let Ok(Value::List(rows)) = iris_state::json::loads_probe(json.as_bytes()) else { return None };
    Some(
        rows.iter()
            .map(|c| match c.get("painted") {
                Some(Value::Int(n)) => *n,
                Some(Value::Float(f)) if *f != 0.0 => 1,
                _ => 0,
            })
            .collect(),
    )
}

/// The real reads.
pub struct PageReads<'a> {
    pub b: &'a Browser,
    pub page: &'a Page,
    watch: Watch,
    digest_expr: String,
}

impl<'a> PageReads<'a> {
    #[must_use]
    pub fn new(b: &'a Browser, page: &'a Page) -> PageReads<'a> {
        PageReads { b, page, watch: Watch::default(), digest_expr: scripts::content_digest() }
    }
}

impl Reads for PageReads<'_> {
    fn ax_enable(&mut self) -> Result<(), String> {
        self.b
            .call(Some(&self.page.session), "Accessibility.enable", codec::dict(vec![]), Deadline::after(Duration::from_secs_f64(consts::AX_TIMEOUT)))
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn ax_snapshot(&mut self) -> Result<ax::Snap, String> {
        ax::snapshot(self.b, self.page, consts::AX_TIMEOUT).map_err(|e| e.to_string())
    }

    /// `ritual_capture.content_digest`: `chars|nodes|els|painted`. A closed root iris knew of and could not read makes the digest a digest of PART of
    /// the page, and a part compared with a part calls the page unchanged over the rest: not a digest.
    fn digest(&mut self) -> Option<String> {
        let (value, readable) = self.watch.evaluate(self.b, self.page, &self.digest_expr, READ_TIMEOUT).ok()?;
        if !readable {
            return None;
        }
        let Value::Str(s) = value else { return None };
        if s.matches('|').count() != 2 {
            return None;
        }
        // a digest missing one of its terms is not comparable with one that has it
        let painted = canvas_paint(self.b, self.page)?;
        Some(format!("{s}|{}", painted.iter().filter(|p| **p != 0).count()))
    }

    fn canvas_paint(&mut self) -> Option<Vec<i64>> {
        canvas_paint(self.b, self.page)
    }

    fn release(&mut self) {
        self.watch.release(self.b, self.page);
    }
}
