//! SIGN IN BEFORE THE PAGE IS JUDGED (`signin.perform` of `iris/signin.py`; P8-39, SPEC invariant I-5).
//!
//! The browser-free half (the placeholder substitution, the scrubs, the checks that can prove a login) is [`iris_script::signin`]; this is the half that replays a recorded login flow on the
//! browser that is about to be captured, through the same [`crate::flow::run`] every replay uses. IT INVENTS NOTHING: the flow is a recording made with the same verbs a session already uses;
//! what is added is the substitution of a credential resolved by KEY, and the refusals.
//!
//! **THE REFUSAL IS THE POINT.** A login that bounces back to the sign-in page with "invalid password" leaves a page that renders, holds still, has content and throws nothing, so every arm iris
//! owns would call it `pass` while photographing the sign-in card. iris cannot tell a broken login from a wrong password, so it says it could not verify rather than picking the flattering
//! reading. A recording whose last check cannot fail (`console_clean`, `not_blank`, a `url` of the page it is on, a `hidden` that absence satisfies) is refused BEFORE a credential is resolved,
//! and a terminal check that already passes on the sign-in page is refused by the negative control ([`already_true`]).
//!
//! **THE CREDENTIAL.** It is a [`Secret`] (no `Debug`, no `Display`) from [`iris_script::credentials::resolve`] and reaches exactly three places: the substituted copy of the flow, the typing, and
//! the scrubs. Every string the replay reports has every form of it removed as the row is built ([`crate::flow::scrub_rows`]), `redact` is the net under the net, and the browser's own dialog
//! log is rewritten ([`Drive::scrub_dialog_log`]) because a page's `alert("Wrong password: hunter2")` is logged the instant it opens.

use iris_cdp::CdpError;
use iris_script::credentials::{self, Failure, Secret, Wiped};
use iris_script::flow::{self as script_flow, FlowRoots, PathError};
use iris_script::pyrepr;
use iris_script::signin as script_signin;
use iris_state::dirs::{Env, Platform};
use iris_verdict::Value;

use crate::act::acts::StepHooks;
use crate::act::hooks::RealHooks;
use crate::act::real::{ActState, RealDrive};
use crate::act::Raise;
use crate::act::steps::remember_secret;
use crate::act::{truthy, vs, Drive, R};
use crate::check::{check, Ask, NEEDS_EXPECTED};
use crate::flow::{self, RunOpts};
use crate::observe::RefTable;
use crate::pydict;
use crate::sessions::Session;

pub use script_signin::{PASS_TOKEN, UNPROVABLE_CHECKS, USER_TOKEN};

/// What a profile's `login` declares: the NAME of the recorded flow and the credential KEY. Never a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Login {
    pub flow: String,
    pub cred: String,
}

/// What a sign-in reads off the box: where the credentials file lives and where a flow's name resolves.
pub struct Ctx<'a> {
    pub platform: Platform,
    pub env: &'a dyn Env,
    pub roots: &'a FlowRoots,
}

fn refused(reason: String) -> Value {
    pydict! {"state" => vs("refused"), "reason" => Value::Str(reason)}
}

/// `signin._already_true(b, doc)`: which of this flow's checks ALREADY pass, before anyone has signed in. THE NEGATIVE CONTROL: counting that a check step EXISTS is not the same as that
/// check being able to fail. A short deadline deliberately: this asks "is this trivially true right now", not "does it become true". The `else` collapses a control that RAN and was false and one
/// that could not run at all, both "not already true": the conservative direction for both callers, and NOT a diagnosis (`perform` refuses a defective recording before this runs).
fn already_true(d: &mut dyn Drive, doc: &Value) -> Vec<Value> {
    let Some(step) = script_signin::terminal_check(doc) else { return vec![] };
    let name = match step.get("check") {
        Some(Value::Str(s)) => s.clone(),
        other => pyrepr::str_of(other.unwrap_or(&Value::Null)),
    };
    let deadline = Value::Float(0.0);
    let mut ask = Ask::new(&name, &deadline);
    ask.locator = step.get("locator").filter(|v| !matches!(v, Value::Null));
    ask.expected = step.get("expected").filter(|v| !matches!(v, Value::Null));
    let mut scratch = RefTable::default();
    let out = check(d, Some(&mut scratch), &ask);
    if out.get("state").and_then(Value::as_str) == Some("assert-ok") { vec![step.get("check").cloned().unwrap_or(Value::Null)] } else { vec![] }
}

fn join_checks(names: &[Value]) -> String {
    names.iter().map(pyrepr::str_of).collect::<Vec<_>>().join(", ")
}

/// Why a credential could not be had, as a refusal reason. A missing or malformed key is the Python's own sentence; a file iris could not read at all is a traceback out of the frozen
/// `verify`, where this port NAMES it (a deviation recorded in the SESSION-MAP row): the reason is built from the failure's own text, which holds a path and never a value.
fn credential_reason(failure: &Failure) -> String {
    match failure {
        Failure::Missing { .. } | Failure::Malformed { .. } => failure.str_of(),
        Failure::Unreadable { class, message } => format!("iris could not read the credentials file ({class}: {message}), so it cannot sign in and will not sign in anonymously"),
    }
}

/// `signin.perform(b, login, path, established, deadline)`: sign in, or explain why iris could not. Never raises for app reasons.
///
/// Returns `{state: signed-in|refused|failed, reason}`. Only `signed-in` lets a capture proceed; the other two are verdicts in their own right, and neither may be rounded down to a pass.
///
/// `established` says a login already succeeded IN THIS BROWSER: one browser is one session, so replaying the whole flow then would make the negative control fire on a correct recording.
/// An established session is CHECKED rather than re-established, and replayed for real only when the flow's own terminal marker is gone. `deadline` is the ceiling on how long any one step polls.
///
/// # Errors
/// What a door raises that nothing under it catches.
#[allow(clippy::too_many_lines)]
pub fn perform(d: &mut dyn Drive, hooks: &mut dyn StepHooks, ctx: &Ctx<'_>, login: &Login, path: &str, established: bool, deadline: Option<f64>) -> R<Value> {
    // THE ARTIFACT IS CHECKED FIRST, before any credential is resolved: a recording that cannot fail is broken whether or not this box happens to hold a password for it.
    let mut shown = path.to_string();
    let loaded = match script_flow::flow_path(path, ctx.roots) {
        Ok(p) => {
            shown = p.clone();
            script_flow::load(&p)
        }
        Err(PathError::Refused(why)) => Err(why),
    };
    let doc = match loaded {
        Ok(doc) => doc,
        Err(exc) => return Ok(refused(format!("iris could not read the login flow {shown} ({exc})"))),
    };
    let steps: Vec<Value> = match doc.get("steps") {
        Some(Value::List(l)) => l.clone(),
        _ => vec![],
    };
    if steps.iter().any(|s| !matches!(s, Value::Dict(_))) {
        // `flow.load` validates that `steps` is a LIST, not what is in it.
        return Ok(refused(format!("the login flow {shown} has a step that is not an object; iris will not guess at what it meant")));
    }
    let terminal = script_signin::terminal_check(&doc);
    let Some(terminal) = terminal else {
        return Ok(refused(format!(
            "the login flow {shown} has no check step, so a replay of it cannot tell being signed in from being bounced back to the sign-in page: every click would still land and every field would still take its text. Re-record it ending with a check for something only the signed-in app shows. The check must name a node `observe` hands out a ref for, which today means an ACTIONABLE one: a sign-out control works, a heading is not addressable."
        )));
    };
    let terminal_name = terminal.get("check").cloned().unwrap_or(Value::Null);
    if matches!(&terminal_name, Value::Str(n) if UNPROVABLE_CHECKS.contains(&n.as_str())) {
        return Ok(refused(format!(
            "the login flow {shown} ends in a `{}` check, which cannot prove a login. {} describe the browser rather than the app and pass on the sign-in page; `hidden` is satisfied by ABSENCE, so it is false before signing in and true on any error page that does not carry the element either. Re-record it checking that something only the signed-in app shows is VISIBLE.",
            pyrepr::str_of(&terminal_name),
            UNPROVABLE_CHECKS[..4].join(", ")
        )));
    }
    if matches!(&terminal_name, Value::Str(n) if NEEDS_EXPECTED.contains(&n.as_str())) && matches!(terminal.get("expected"), None | Some(Value::Null)) {
        // BEFORE the credential is resolved: a terminal check that cannot RUN is a defective recording, not a failed login, and iris will not spend a credential to find out.
        return Ok(refused(format!(
            "the login flow {shown} ends in a `{}` check with no `expected`, so the one step that decides whether the login worked cannot run at all. That is a defect in the recording, not in the app, and iris will not spend a credential to find out. Re-record the final check with what it should compare against.",
            pyrepr::str_of(&terminal_name)
        )));
    }
    let mut already = already_true(d, &doc);
    if established {
        if !already.is_empty() {
            return Ok(pydict! {"state" => vs("signed-in"), "reason" => Value::Str(format!("the session established earlier in this browser is still live ({})", join_checks(&already)))});
        }
        // The marker is gone, so the session is not live any more: replay the flow for real, the honest response to an expired session and the only one that can still fail.
        already.clear();
    }
    if !already.is_empty() {
        return Ok(refused(format!(
            "the login flow {shown} ends in a check that ALREADY passes on the sign-in page ({}), so replaying it cannot tell signing in from being bounced back: it would come back clean either way. Re-record it checking for something only the signed-in app shows. `console_clean`, `not_blank` and a `url` check against the page you are already on are the three that look like checks and cannot fail here.",
            join_checks(&already)
        )));
    }
    let credential = match credentials::resolve(ctx.platform, ctx.env, &login.cred) {
        Ok(c) => c,
        Err(failure) => return Ok(refused(credential_reason(&failure))),
    };
    let password: &Secret = &credential.password;
    // stop_on_failure: a replay that carries a CREDENTIAL must not push on past a step that did not work. THE BROWSER REMEMBERS THE PASSWORD WHATEVER THE FIELD IS (audit L1): `act` remembers a
    // value only when the PAGE marks the field a credential, and a sign-in into a plain text box is not marked.
    remember_secret(d, &Value::Str(password.expose().to_string()));
    let mut replay = script_signin::substitute(&doc, &credential.user, password);
    let secrets = Wiped::new(vec![password.expose().to_string()]);
    let opts = RunOpts { stop_on_failure: true, secrets: Some(&secrets), deadline, ..RunOpts::default() };
    let mut refs = RefTable::default();
    let ran = flow::run(d, &mut refs, hooks, &replay, &opts);
    // the substituted copy of the flow holds the password in its `value` fields: overwritten whether the replay answered or raised (F5)
    wipe_strings(&mut replay);
    let res = ran?;
    // A DIALOG THE SIGN-IN PAGE RAISED CAN ECHO WHAT WAS TYPED (P7-20): `alert("Wrong password: hunter2")` is an ordinary page's answer to a bad credential. Scrubbed here, where the credential is
    // known, with the same rule `redact` applies to every other string a replay produces (a prefix too: a `maxlength` field shows one).
    d.scrub_dialog_log(&|text| script_signin::redact(text, password));
    let replayed = res.get("state").and_then(Value::as_str) == Some("replayed");
    let acted = res.get("verdict").and_then(Value::as_str) == Some("acted");
    if !replayed || !acted {
        // NAME THE STEP, not just the failure: "step 3 of the login flow could not find the password field" is a recording that needs re-making.
        let rows = match res.get("steps") {
            Some(Value::List(l)) => l.clone(),
            _ => vec![],
        };
        let worst = rows.last().cloned().unwrap_or_else(|| Value::Dict(vec![]));
        let mut place = String::new();
        if let Some(failed) = res.get("failed_step").filter(|v| truthy(v)) {
            let said = [worst.get("reason"), worst.get("state")].into_iter().flatten().find(|v| truthy(v)).cloned().unwrap_or(Value::Null);
            place = format!(" at step {} ({})", pyrepr::str_of(failed), pyrepr::str_of(&said));
        }
        let text = format!(
            "the recorded login did not complete{place} ({}), so iris never reached the page it was asked about; it cannot tell a broken login from a wrong credential, and it will not photograph the sign-in page and call it a pass",
            pyrepr::str_of(res.get("reason").unwrap_or(&Value::Null))
        );
        return Ok(pydict! {"state" => vs("failed"), "reason" => Value::Str(script_signin::redact(&text, password))});
    }
    Ok(pydict! {"state" => vs("signed-in"), "reason" => Value::Null})
}

/// Overwrite every string of `v` (a flow document whose `value` fields held the password), in place.
fn wipe_strings(v: &mut Value) {
    match v {
        Value::Str(s) => credentials::wipe_string(s),
        Value::List(items) => items.iter_mut().for_each(wipe_strings),
        Value::Dict(pairs) => pairs.iter_mut().for_each(|(_, x)| wipe_strings(x)),
        _ => {}
    }
}

/// `signin.secrets_for(b, login)`: every credential value that may be in a result iris builds for a browser that signed in. The password of `login`'s credential, and every value the browser
/// remembers having typed into a credential field or through a sign-in. Never fails: a credential iris cannot resolve contributes nothing, and the remembered values still apply.
#[must_use]
pub fn secrets_for(typed: Vec<String>, platform: Platform, env: &dyn Env, login: Option<&Login>) -> Wiped {
    let mut out: Vec<String> = Vec::new();
    if let Some(l) = login {
        if let Ok(c) = credentials::resolve(platform, env, &l.cred) {
            out.push(c.password.expose().to_string());
        }
    }
    out.extend(typed);
    let mut seen: Vec<String> = Vec::new();
    for mut s in out {
        if !s.is_empty() && !seen.contains(&s) {
            seen.push(s);
        } else {
            // a copy that is not kept is overwritten, not just dropped
            credentials::wipe_string(&mut s);
        }
    }
    Wiped::new(seen)
}

/// What a session's sign-in is asked (`cli._sign_in_session(sess, prof, url, settle)`): the profile's login, where its form is, the route the session was opened on, the settle budget.
pub struct SessionLogin<'a> {
    pub ctx: Ctx<'a>,
    pub login: &'a Login,
    /// `profiles.url_for(prof, login.route)`; `None` signs in on the route itself.
    pub login_url: Option<&'a str>,
    pub url: &'a str,
    /// The profile's measured budget unless the run said otherwise (`--settle 0` is a real request: do not watch).
    pub settle: f64,
}

const NAVIGATE_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

/// `cli._dialog_in_sign_in(dialog, when)`: the sentence for a confirm or prompt that stopped a sign-in. The message is the PAGE's: scrubbed.
fn dialog_in_sign_in(kind: &str, message: &str, when: &str, configured: &[Secret]) -> Value {
    let said = script_signin::scrub_known(message, true, configured);
    pydict! {
        "state" => vs("failed"),
        "reason" => Value::Str(format!("a {kind} dialog ({}) was {when}, and iris never answers a confirm or a prompt on your behalf, so the sign-in could not be completed", pyrepr::str_repr(&said)))
    }
}

/// `{"state": "failed", "reason": "iris could not complete the sign-in (<describe_exception>)"}`: the answer for ANY exception caught around a sign-in (`cli._sign_in_session`'s
/// `except Exception`). The text is described, not formatted: every configured password is scrubbed out of the message, which is then escaped and bounded.
fn failed_with(class: &str, message: &str, configured: &[Secret]) -> Value {
    pydict! {"state" => vs("failed"), "reason" => Value::Str(format!("iris could not complete the sign-in ({})", script_signin::describe_exception(class, message, configured)))}
}

/// A raise the sign-in did not catch by kind, as the Python describes it: `type(exc).__name__` and `str(exc)` (`Raise::class`, `Raise::message`), the SAME two strings
/// `signin.describe_exception(exc)` is given. **Never a Rust `Debug` form of the raise** (security audit F4 of P8-39): `{:?}` writes a character that is not printable as `\u{200b}`, a
/// spelling `withhold::forms` does not derive for a password, so a password with such a character in a raise's payload would have survived the scrub.
fn raise_failure(raise: &Raise, configured: &[Secret]) -> Value {
    failed_with(raise.class(), &raise.message(), configured)
}

/// `cli._sign_in_session`: sign a live session in through the SAME [`perform`] a verify uses, where the form is, then away and back to the route so the target is a fresh document
/// load inside a re-armed console. A dialog the target raises on load AFTER a successful sign-in is carried as `dialog_open` (the session opens HELD on it, as one with no profile
/// does); one that stops the sign-in itself is a `failed` that names the page's question. Any other fault is a described `failed`, never a raise: the caller closes the session on any
/// state that is not `signed-in`, which is what keeps the browser from outliving the call.
///
/// **THE SESSION'S PIN IS TAKEN FROM THE SESSION** (security audit F1 of P8-39, D-14): every load this makes goes through [`Session::navigate`], which reads the leaf check the session was
/// opened with, so a door cannot forget to pass one. The sign-in page is leaf-checked as it commits and BEFORE the credential is typed into it; a document that came under a certificate the
/// pin did not sign is a `failed` that names that, and nothing was typed.
pub fn sign_in_session(sess: &Session, state: &mut ActState, cfg: &SessionLogin<'_>) -> Value {
    let (b, page) = (sess.browser(), sess.page());
    // THE ACT STATE IS NOT TOLD THAT A PINNED SESSION'S NETWORK DOMAIN IS ON (`Check::arm_network`), ON PURPOSE (P8-39 review round 2): the frozen Python's SESSION never runs `netwatch.arm`
    // (`network_armed` stays False), so a `wait until network-idle` in its login borrows the domain and starts from a clean slate, as this one does, and a request the sign-in page started
    // before the wait is not counted. Marking it armed here made the wait count everything since the sign-in began and refused a sign-in page that holds a long request. What the wait
    // switches off, `Check::navigate` switches back on before the leaf check reads the certificate.
    let configured = credentials::passwords(cfg.ctx.platform, cfg.ctx.env);
    let describe = |class: &str, message: &str| failed_with(class, message, &configured);
    if let Some(held) = b.pending_dialog() {
        return dialog_in_sign_in(&held.kind, &held.message, "already open on the page iris opened, before it began to sign in", &configured);
    }
    let when = "open on the page while iris was signing in";
    let navigate = |to: &str| sess.navigate(to, iris_cdp::Deadline::after(NAVIGATE_BUDGET));
    // a document that came under a certificate the pin did not sign: the sentence is the leaf check's and holds no credential (it is made before one is typed, or names only the route's URL)
    let pin_fault = |why: &str| pydict! {"state" => vs("failed"), "reason" => Value::Str(format!("sandbox profile refused: {}", script_signin::scrub_known(why, true, &configured)))};
    let fault = |e: &CdpError| -> Value {
        match e {
            CdpError::DialogOpen { kind, message } => dialog_in_sign_in(kind, message, when, &configured),
            CdpError::NoDocument { .. } => describe("NoDocument", &e.to_string()),
            CdpError::Timeout { .. } | CdpError::NotReady { .. } => describe("CdpTimeout", &e.to_string()),
            other => describe("BrowserError", &other.to_string()),
        }
    };
    if let Some(login_url) = cfg.login_url.filter(|lu| *lu != cfg.url) {
        let (answer, refused) = navigate(login_url);
        if let Some(why) = refused {
            return pin_fault(&why);
        }
        if let Err(e) = answer {
            return fault(&e);
        }
    }
    if cfg.settle != 0.0 {
        let mut reads = crate::reads::PageReads::new(b, page);
        let _ = crate::settle::wait_for_capture(&mut reads, &crate::settle::RealClock::new(), Some(cfg.settle));
    }
    let res = {
        let mut d = RealDrive::new(b, page, state);
        let mut hooks = RealHooks::new(cfg.ctx.env);
        match perform(&mut d, &mut hooks, &cfg.ctx, cfg.login, &cfg.login.flow, false, None) {
            Ok(v) => v,
            Err(Raise::Dialog { dialog, .. }) => {
                let get = |k: &str| dialog.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                return dialog_in_sign_in(&get("type"), &get("message"), when, &configured);
            }
            Err(other) => return raise_failure(&other, &configured),
        }
    };
    if res.get("state").and_then(Value::as_str) == Some("signed-in") {
        // AWAY FIRST, so the return trip is a REAL load (a fragment-only hop is a same-document navigation that never re-fetches the shell), and the event buffers are cumulative at the
        // CDP level until something clears them, so the sign-in page's console errors would otherwise belong to the session for its whole life
        let (answer, refused) = navigate("about:blank");
        if let Some(why) = refused {
            return pin_fault(&why);
        }
        if let Err(e) = answer {
            return fault(&e);
        }
        if let Err(e) = crate::console::arm(b, page) {
            return fault(&e);
        }
        let (answer, refused) = navigate(cfg.url);
        if let Some(why) = refused {
            return pin_fault(&why);
        }
        match answer {
            Ok(_) => {}
            Err(CdpError::DialogOpen { kind, message }) => {
                // THE TARGET RAISED A CONFIRM OR PROMPT ON LOAD, AFTER A SUCCESSFUL SIGN-IN: the session is signed in and opens HELD on the dialog. The message is the TARGET page's,
                // written after the sign-in: scrubbed of the password that was just typed
                let secrets = secrets_for(state.secrets.clone(), cfg.ctx.platform, cfg.ctx.env, Some(cfg.login));
                let held: Vec<&str> = secrets.iter().map(String::as_str).collect();
                let shown = match script_signin::scrub_whole(&Value::Str(message), &held) {
                    Value::Str(m) => m,
                    _ => String::new(),
                };
                let mut out = res;
                out.insert("dialog_open", pydict! {"type" => Value::Str(kind), "message" => Value::Str(shown)});
                return out;
            }
            Err(e) => return fault(&e),
        }
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_substituted_flow_is_overwritten_in_every_string_and_keeps_its_shape() {
        let mut doc = Value::Dict(vec![("steps".to_string(), Value::List(vec![Value::Dict(vec![("value".to_string(), Value::Str("hunter2".to_string())), ("n".to_string(), Value::Int(3))])]))]);
        wipe_strings(&mut doc);
        let Value::Dict(top) = &doc else { panic!("a dict") };
        let Value::List(steps) = &top[0].1 else { panic!("a list") };
        let Value::Dict(step) = &steps[0] else { panic!("a dict") };
        assert!(matches!(&step[0].1, Value::Str(s) if s.len() == 7 && s.bytes().all(|b| b == 0)), "{step:?}");
        assert_eq!(step[1].1, Value::Int(3), "a number is not a string and stays");
    }

    #[test]
    fn the_secrets_a_result_is_scrubbed_of_are_deduplicated_in_order_and_drop_the_empty() {
        let env: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        let held = secrets_for(vec!["b".to_string(), String::new(), "a".to_string(), "b".to_string()], Platform::Linux, &env, None);
        assert_eq!(held.iter().map(String::as_str).collect::<Vec<_>>(), ["b", "a"]);
    }

    fn reason_of(v: &Value) -> String {
        v.get("reason").and_then(Value::as_str).unwrap_or("").to_string()
    }

    /// F4: a raise that carries the password spelt with a character that is not printable. The scrub finds it when the text is the Python's `str(exc)`, and the spelling Rust's `Debug`
    /// gives that character (`\u{200b}`) is a form nothing derives.
    #[test]
    fn a_raise_is_described_as_the_pythons_type_and_str_and_never_as_a_rust_debug_form() {
        let dir = std::env::temp_dir().join(format!("iris-raise-reason-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("home/.config/iris")).unwrap();
        let password = "pw\u{200b}secret\u{1}x";
        std::fs::write(dir.join("home/.config/iris/credentials.json"), r#"{"k": {"user": "u", "password": "pw\u200bsecret\u0001x"}}"#).unwrap();
        let env: std::collections::HashMap<String, String> = [("HOME".to_string(), dir.join("home").to_string_lossy().into_owned())].into_iter().collect();
        let configured = credentials::passwords(Platform::Linux, &env);
        assert_eq!(configured.len(), 1, "the fixture credential is read");
        let said = format!("saw {password} typed");
        let raises = [
            Raise::Refusal { state: "dispatch-refused".to_string(), reason: said.clone(), detail: None },
            Raise::UnknownKey(said.clone()),
            Raise::ReleaseFailed { record: Value::Null, why: said.clone() },
            Raise::Covered { gate: pydict! {"reason" => Value::Str(said.clone())}, at: (1.0, 2.0) },
            Raise::ValueError(said.clone()),
        ];
        for raise in &raises {
            let reason = reason_of(&raise_failure(raise, &configured));
            let want_class = raise.class();
            // the frozen Python's `signin.describe_exception(exc)` for the same five exceptions with the same credential on file (measured 2026-12-08, `HOME` private):
            // `_Refusal: saw [redacted] typed`, `_UnknownKey: ...`, `_ReleaseFailed: ...`, `_Covered: ...`, `ValueError: ...`
            assert_eq!(reason, format!("iris could not complete the sign-in ({want_class}: saw [redacted] typed)"));
            assert!(!reason.contains("pw") && !reason.contains("secret"), "{want_class}: the password is scrubbed whatever its spelling: {reason}");
            assert!(!reason.contains("\\u{"), "{want_class}: no Rust Debug escape: {reason}");
            assert!(!reason.contains("Refusal {") && !reason.contains("detail:"), "{want_class}: the raise's Debug form is never the reason: {reason}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_credential_lookup_names_the_key_and_never_a_value() {
        let missing = Failure::Missing { message: "no credential named 'x'".to_string() };
        assert!(credential_reason(&missing).contains("no credential named"));
        let unreadable = Failure::Unreadable { class: "PermissionError", message: "[Errno 13] Permission denied: '/x/credentials.json'".to_string() };
        let said = credential_reason(&unreadable);
        assert!(said.contains("PermissionError") && said.contains("will not sign in anonymously"), "{said}");
    }
}
