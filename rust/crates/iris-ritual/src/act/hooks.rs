//! [`RealHooks`]: the [`StepHooks`] over a real Chrome (P8-37): the popups a step opened (`iris/popups.py`) and the downloads it started (`iris/downloads.py`), in the order
//! `actions_act.py` calls them: `pmark = popups.begin(b)`, `gmark = downloads.begin(b)`, the dispatch, then `downloads.finish(b, gmark, popups.finish(b, pmark, res))`.
//!
//! The trait carries ONE mark; the downloads mark is held here, between `begin` and `finish`. A browser that turned neither on has no tracker, and both halves then return the
//! step as it was (`opened_pages` stays `null`, the Python's "could not look"), exactly as [`super::acts::NoHooks`] does.

use iris_state::dirs::Env;
use iris_state::outpath::Door;
use iris_verdict::Value;

use super::acts::StepHooks;
use super::Drive;
use crate::{downloads, popups};

/// The hooks of one session's steps. `env` names the artifact root the download door judges against (the session's, never a caller's).
pub struct RealHooks<'e> {
    env: &'e dyn Env,
    gmark: Option<i64>,
}

impl<'e> RealHooks<'e> {
    #[must_use]
    pub fn new(env: &'e dyn Env) -> Self {
        RealHooks { env, gmark: None }
    }
}

impl StepHooks for RealHooks<'_> {
    fn begin(&mut self, d: &mut dyn Drive) -> Option<i64> {
        let secrets = d.typed_secrets();
        let (b, _) = d.real()?;
        let pmark = popups::begin(b, false);
        self.gmark = downloads::begin(b, &Door::new(self.env), &secrets);
        pmark
    }

    fn begin_resume(&mut self, d: &mut dyn Drive) -> Option<i64> {
        let secrets = d.typed_secrets();
        let (b, _) = d.real()?;
        let pmark = popups::begin(b, true);
        self.gmark = downloads::begin(b, &Door::new(self.env), &secrets);
        pmark
    }

    fn finish(&mut self, d: &mut dyn Drive, mark: Option<i64>, res: Value) -> Value {
        let secrets = d.typed_secrets();
        let gmark = self.gmark.take();
        let Some((b, _)) = d.real() else { return res };
        let res = popups::finish(b, mark, res);
        downloads::finish(b, &Door::new(self.env), &secrets, gmark, res)
    }

    fn abort(&mut self, d: &mut dyn Drive) {
        self.gmark = None;
        if let Some((b, _)) = d.real() {
            popups::abort(b);
        }
    }

    fn hold(&mut self, d: &mut dyn Drive, mark: Option<i64>) {
        if let Some((b, _)) = d.real() {
            popups::hold(b, mark);
        }
    }
}
