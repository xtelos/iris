//! The DOM agent, switched off after use (SPEC T-16, browser-cdp#24).
//!
//! One `DOM.getDocument` turns Chrome's DOM agent ON, and it stays on: every later mutation of the page is reported as a CDP event
//! (`DOM.childNodeInserted`, `childNodeRemoved`, `attributeModified`, `inlineStyleInvalidated`), the ordered log is bounded, and the
//! overflow of a page that re-renders a list every frame reads as blindness (`unverified:network` in the Python, 7,717 events
//! dropped measured). So [`Browser::dom_document`] calls `DOM.disable` once the answer is in, on EVERY path (the document answered,
//! the call failed, the call timed out), and never lets a refused disable replace the answer it was cleaning up after.
//! The rule for any future `DOM.*`, `CSS.*` or `Accessibility.*` call: find out what it enables and switch it off.

use std::time::Duration;

use crate::browser::Browser;
use crate::deadline::Deadline;
use crate::error::CdpError;
use crate::generated::dom;

/// The disable is cleanup: it has its own short cap, because the budget the document call used may be gone.
const DISABLE_WITHIN: Duration = Duration::from_secs(2);

impl Browser {
    /// `DOM.getDocument` (to `depth`) and then `DOM.disable`, always.
    pub fn dom_document(&self, session: &str, depth: i64, deadline: Deadline) -> Result<dom::GetDocumentReturns, CdpError> {
        let got = self.command(Some(session), &dom::GetDocument { depth: Some(depth), pierce: None }, deadline);
        // always, and whatever the answer was: a getDocument that timed out may still have been processed and the agent is on
        let _ = self.command(Some(session), &dom::Disable {}, Deadline::after(DISABLE_WITHIN));
        got
    }
}
