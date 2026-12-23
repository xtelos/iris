//! The sign-in of a take, behind the shield (`recorder._sign_in`; P8-44 stage 5, SPEC invariant I-5).
//!
//! A profile that signs in (and every `<remote>@<sandbox>` copy of it) is signed in INSIDE the take, because a reel of an app nobody is signed into is a reel of its front door, and BEHIND the
//! shield, because the flow types a real password and a `type="password"` field renders as dots only until an app offers a reveal toggle. The relay stops forwarding for the whole replay, so the
//! guarantee is that those pixels never left the page, not that something was drawn over them ([`crate::relay::Relay::shield`]; the compositor's card is what a viewer sees INSTEAD of a held stale frame).
//!
//! **The shield is raised BEFORE the navigation and lowered in a drop guard**, so a login that throws, times out, panics or is refused cannot leave the relay blind for the rest of the take (a take that
//! filmed nothing after step 1 because a login failed would be the quietest possible way to lose a reel). **It is not part of `direction`**: `--no-direction` switches captions and cards off and
//! never this, because a privacy guarantee a cosmetic flag can switch off is not a guarantee (the relay carries no direction state at all, so there is nothing for the flag to reach).
//!
//! [`signin::perform`] is reused verbatim rather than reimplemented, so the negative control it carries (a flow whose terminal check already passes cannot prove a login) protects a recording exactly
//! as it protects a verdict. A failed login is `refused:login` and the screenplay is NOT dispatched, the rule `after` already follows: a recording made against the signed-in app would aim clicks and
//! keystrokes at whatever the sign-in page happens to have under those roles.

use iris_cdp::{CdpError, Deadline};
use iris_script::credentials;
use iris_script::signin as script_signin;
use iris_verdict::Value;

use crate::act::hooks::RealHooks;
use crate::act::{vs, Drive, Raise, R};
use crate::pydict;
use crate::reads::PageReads;
use crate::recorder::{self, Plan};
use crate::relay::Relay;
use crate::sandbox_pin::Check;
use crate::settle::{self, RealClock};
use crate::signin::{self, Ctx, Login};
use crate::take::{hold_cam, Budget, Camera, MOUNT_SECONDS};

/// `recorder.SHIELD_TEXT`: what the shield says while a credential is being typed. A reel is a thing somebody publishes, so the default names the act rather than the app.
pub const SHIELD_TEXT: &str = "signing in";

/// `Browser.navigate`'s hard budget (`timeout=30.0`).
const NAVIGATE_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

/// `actions.DEFAULT_DEADLINE`: the act precondition's own poll, the shortest a login step polls for.
const DEFAULT_DEADLINE: f64 = 3.0;

/// What a profile's sign-in asks of a take (`TakeConfig.login`, `login_url`, `settle`): the flow's name and the credential KEY (never a value), where the form is, and the profile's measured settle
/// budget for a login page that has not mounted.
pub struct TakeLogin<'a> {
    pub login: &'a Login,
    /// `profiles.url_for(prof, prof.login.route)`; `None` signs in on the page the tab is on.
    pub url: Option<&'a str>,
    pub settle: f64,
    pub ctx: Ctx<'a>,
}

/// What a take of a PROFILED run adds to the plan: its sign-in, and the leaf check of the sandbox it is pinned to (D-14), through which every load of the sandbox's origin goes.
#[derive(Default)]
pub struct Profiled<'a> {
    pub login: Option<TakeLogin<'a>>,
    pub check: Option<&'a Check>,
}

/// What a shield is raised on: the relay of a take, or a recording stand-in in the unit tests (a relay needs a live browser).
trait Raisable {
    fn set_shield(&self, on: bool, text: Option<&str>);
}

impl Raisable for Relay {
    fn set_shield(&self, on: bool, text: Option<&str>) {
        if on {
            self.shield(true, text);
        } else {
            // never a fresh frame here: the sign-in page may still be showing what was typed, and the navigation that follows paints the target
            self.shield_down_unseen();
        }
    }
}

/// The shield, held for the length of one sign-in. Dropping it lowers it, so every way out of the sign-in (a return, a raise, a panic) puts the relay back.
struct Shielded<'a, S: Raisable + ?Sized>(Option<&'a S>);

impl<'a, S: Raisable + ?Sized> Shielded<'a, S> {
    fn raise(relay: Option<&'a S>) -> Shielded<'a, S> {
        if let Some(r) = relay {
            r.set_shield(true, Some(SHIELD_TEXT));
        }
        Shielded(relay)
    }
}

impl<S: Raisable + ?Sized> Drop for Shielded<'_, S> {
    fn drop(&mut self) {
        if let Some(r) = self.0 {
            r.set_shield(false, None);
        }
    }
}

fn failed(reason: String) -> Value {
    pydict! {"state" => vs("failed"), "reason" => Value::Str(reason)}
}

/// `Browser.navigate(url)` as a take makes it: with the leaf check of a pinned run, the plain navigation otherwise. The second answer is the refusal sentence of a pinned run whose document came under a
/// certificate that is not the pin's.
pub fn navigate(d: &dyn Drive, check: Option<&Check>, url: &str) -> (Result<iris_cdp::Navigated, CdpError>, Option<String>) {
    let Some((b, page)) = d.real() else { return (Err(CdpError::Closed("there is no browser to navigate".to_string())), None) };
    match check {
        Some(c) => c.navigate(b, page, url, Deadline::after(NAVIGATE_BUDGET)),
        None => (b.navigate(page, url, Deadline::after(NAVIGATE_BUDGET)), None),
    }
}

/// `recorder._sign_in(b, comp, relay, login, login_url, budget, settle)`: replay the login flow with the camera blind. Never raises (an interrupt excepted, as the Python's `except Exception`
/// excepts a `KeyboardInterrupt`).
///
/// `relay` is the camera's relay, or `None` for a rehearsal, which has no camera: its shield is a no-op, and the sign-in still happens (a rehearsal dispatches exactly as a take does).
///
/// # Errors
/// [`Raise::Interrupt`].
pub fn sign_in(d: &mut dyn Drive, relay: Option<&Relay>, ask: &TakeLogin<'_>, check: Option<&Check>, budget: &Budget) -> R<Value> {
    // THE SIGN-IN HONOURS THE BUDGET WHERE THAT IS CHEAP (P6-18, V-06): charged through the pool, so the most it can borrow is up to the pool's limit, and past that it does not start
    let left = budget.limit() - d.monotonic();
    if left <= 0.0 {
        return Ok(failed("the take's wall-clock bound was reached before iris could sign in, so it never signed in".to_string()));
    }
    let configured = credentials::passwords(ask.ctx.platform, ask.ctx.env);
    let scrubbed = |text: &str| script_signin::scrub_known(text, true, &configured);
    let _shield = Shielded::raise(relay);
    if let Some(login_url) = ask.url.filter(|u| !u.is_empty()) {
        // `b.navigate` PLUS A SETTLE, WHICH IS WHAT `ritual.verify` DOES BEFORE THE SAME CALL: `navigate` polls `readyState`, and `wait_for_capture` is what waits for a client-rendered form to
        // MOUNT (a slow remote app's routes mount in 9.7 to 12.4 seconds), so a fixed hold would report `refused:login` on a healthy app and blame the recording
        let (answer, refused) = navigate(d, check, login_url);
        if let Some(why) = refused {
            return Ok(failed(format!("sandbox profile refused: {}", scrubbed(&why))));
        }
        match answer {
            Ok(_) => {}
            Err(e @ CdpError::NoDocument { .. }) => {
                // NOT "the browser went away": it answered, and what it answered is that the sign-in url is a file or a 204, so there is no form and no flow to replay
                let said = crate::oneshot::navigation_of(login_url, &e).map_or_else(|| e.to_string(), |n| n.reason);
                return Ok(failed(format!("iris could not reach the sign-in page, so it never signed in: {}", scrubbed(&said))));
            }
            Err(e) => return Ok(failed(format!("the browser went away during the sign-in: {}", scrubbed(&crate::oneshot::py_message(&e))))),
        }
        if ask.settle != 0.0 {
            if let Some((b, page)) = d.real() {
                let mut reads = PageReads::new(b, page);
                let _ = settle::wait_for_capture(&mut reads, &RealClock::new(), Some(ask.settle));
            }
        }
    }
    // Passed ONLY when it would shorten the defaults (the shortest is the act precondition's 3 s): `flow.run` treats it as the polling length of every step
    let short = left < DEFAULT_DEADLINE;
    let mut hooks = RealHooks::new(ask.ctx.env);
    match signin::perform(d, &mut hooks, &ask.ctx, ask.login, &ask.login.flow, false, short.then(|| left.max(0.5))) {
        Ok(v) => Ok(v),
        Err(Raise::Interrupt) => Err(Raise::Interrupt),
        Err(e @ (Raise::Browser { .. } | Raise::Dialog { .. })) => Ok(failed(format!("the browser went away during the sign-in: {}", scrubbed(&e.message())))),
        // "Never raises" means ANY exception: a credentials entry that is not a credential, a fault in the flow. The text is scrubbed and the take reports `refused:login`
        Err(e) => Ok(failed(format!("iris could not complete the sign-in ({})", script_signin::describe_exception(e.class(), &e.message(), &configured)))),
    }
}

/// The refusal a take ends with when it could not sign in: `refused:login`, the screenplay NOT dispatched. The reason carries the sign-in's own reason, which holds no credential.
#[must_use]
pub fn login_refused(plan: &Plan, login: Value) -> Value {
    let reason = login.get("reason").map(iris_script::pyrepr::str_of).unwrap_or_default();
    recorder::result(
        "refused:login",
        &format!("iris could not sign in, so the screenplay was not dispatched: {reason}"),
        vec![
            ("screenplay", Value::Str(plan.resolved.clone())),
            ("steps", Value::List(vec![])),
            ("adjusted", Value::List(plan.adjusted.iter().map(|x| Value::Str(x.clone())).collect())),
            ("login", login),
            ("chunked", Value::Bool(plan.chunked)),
        ],
    )
}

/// Did the sign-in sign in (`login_result["state"] == "signed-in"`)?
#[must_use]
pub fn signed_in(login: &Value) -> bool {
    login.get("state").and_then(Value::as_str) == Some("signed-in")
}

/// What `_film_take` does after the sign-in and before the replay: send the navigation to the target, hold the mount, and ask whether a document was made. `None` means the page is there and the
/// replay may start; `Some` is the finished refusal (`refused:no-document`, or `refused:sandbox` when a pinned run's document came under a certificate that is not the pin's), which carries the sign-in's
/// own result as `login`.
///
/// A PLAIN run SENDS the navigation and does not wait for it, so the frames crossing the boundary are filmed rather than swallowed by a blocking read, and keeps the ANSWER (P7-12, finding E8). A
/// PINNED run navigates through the leaf check, which reads the certificate the moment the document commits (the reader thread keeps the film rolling meanwhile), and holds the mount after it.
///
/// # Errors
/// A browser error: the caller words it `the browser went away during the take: <message>`.
pub fn open_target(d: &mut dyn Drive, plan: &Plan, check: Option<&Check>, login: &Value, budget: &Budget, cam: &mut Option<&mut dyn Camera>) -> R<Option<Value>> {
    if plan.target.is_empty() || plan.target == "about:blank" {
        return Ok(None);
    }
    let early = |state: &str, reason: &str| {
        recorder::result(
            state,
            reason,
            vec![
                ("screenplay", Value::Str(plan.resolved.clone())),
                ("steps", Value::List(vec![])),
                ("adjusted", Value::List(plan.adjusted.iter().map(|x| Value::Str(x.clone())).collect())),
                ("login", login.clone()),
                ("chunked", Value::Bool(plan.chunked)),
            ],
        )
    };
    // NO DOCUMENT, NO FILM: the tab never left the page it was on, so replaying the screenplay would aim its clicks at a blank page. Refused before the replay and before any file: the sentence is the
    // navigation's own, so a download, a 204 and a cancelled navigation stay three different facts
    let no_document = |err: &CdpError| {
        let reason = crate::oneshot::navigation_of(&plan.target, err).map_or_else(|| err.to_string(), |n| n.reason);
        early("refused:no-document", &format!("nothing was filmed: {reason}"))
    };
    match check {
        None => {
            let Some((b, page)) = d.real() else { return Err(Raise::browser("there is no browser to navigate")) };
            b.begin_navigation(page, &plan.target).map_err(|e| Raise::browser(crate::oneshot::py_message(&e)))?;
            hold_cam(d, MOUNT_SECONDS, budget.at(), cam)?;
            if let Some(err) = d.real().and_then(|(b, _)| b.navigation_outcome()) {
                return Ok(Some(no_document(&err)));
            }
        }
        Some(c) => {
            let (answer, refused) = navigate(d, Some(c), &plan.target);
            if let Some(why) = refused {
                return Ok(Some(early("refused:sandbox", &format!("nothing was filmed: sandbox profile refused: {why}"))));
            }
            match answer {
                Ok(_) => {}
                Err(e @ CdpError::NoDocument { .. }) => return Ok(Some(no_document(&e))),
                Err(e) => return Err(Raise::browser(crate::oneshot::py_message(&e))),
            }
            hold_cam(d, MOUNT_SECONDS, budget.at(), cam)?;
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Every call the shield made, in order.
    #[derive(Default)]
    struct Log(RefCell<Vec<(bool, Option<String>)>>);

    impl Raisable for Log {
        fn set_shield(&self, on: bool, text: Option<&str>) {
            self.0.borrow_mut().push((on, text.map(str::to_string)));
        }
    }

    #[test]
    fn the_shield_is_raised_with_the_text_and_lowered_when_the_sign_in_returns() {
        let log = Log::default();
        {
            let _s = Shielded::raise(Some(&log));
            assert_eq!(*log.0.borrow(), vec![(true, Some("signing in".to_string()))], "up before anything else runs");
        }
        assert_eq!(*log.0.borrow(), vec![(true, Some("signing in".to_string())), (false, None)]);
    }

    /// The failure that matters most: a panic in the middle of a sign-in must not leave the relay blind for the rest of the take.
    #[test]
    fn the_shield_is_lowered_when_the_sign_in_panics() {
        let log = Log::default();
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _s = Shielded::raise(Some(&log));
            panic!("the flow blew up");
        }));
        assert!(caught.is_err());
        assert_eq!(log.0.borrow().last(), Some(&(false, None)), "the shield stayed up after a panic: {:?}", log.0.borrow());
    }

    #[test]
    fn a_rehearsal_has_no_relay_and_the_shield_is_a_no_op() {
        let s: Shielded<'_, Log> = Shielded::raise(None);
        drop(s);
    }

    #[test]
    fn a_refused_login_is_the_screenplay_not_dispatched_and_names_the_signins_own_reason() {
        let login = pydict! {"state" => vs("failed"), "reason" => vs("the browser went away during the sign-in: gone")};
        assert!(!signed_in(&login));
        assert!(signed_in(&pydict! {"state" => vs("signed-in")}));
        assert!(!signed_in(&Value::Null));
    }
}
