//! An APP iris launches itself (the `app` power of a profile file), and the one-shot over it (a held session over one is `crate::sessions`): the app on the debugging pipe in a throwaway instance
//! ([`crate::instance`]), its own window found by ORIGIN, then the same arm, navigation, watch and judge every verify takes. No preflight (there is no server),
//! no headless browser and no debugging port, and iris never attaches to anything it did not launch.
//!
//! **The origin is iris's to hold.** The app's own guard stops a page's navigation and not DevTools's, so iris attaches only to a window under the profile's
//! `origin`, builds every url it asks for under it, and reads the top document's url (the browser's own frame tree) before and after the capture.

use super::*;
use crate::instance::{Instance, Leftover, Recorder};
use iris_session::localprofiles::{self as profiles, App};

/// The CSS size an app's window is judged at, whatever size it opened.
pub(crate) const APP_WINDOW: (i64, i64) = (1280, 800);
const WINDOW_POLL: Duration = Duration::from_millis(100);
const GUARD_BUDGET: Duration = Duration::from_secs(5);

/// What a run of an app profile needs beside the request.
#[derive(Clone)]
pub struct AppRun {
    pub spec: App,
    /// The profile's `ready_timeout`: how long the window may take to appear, and how long its readiness condition may.
    pub budget: f64,
    pub leftover: Leftover,
}

/// The url of `route` in the app's origin: a route is always a PATH (or fragment) of that origin, whatever it starts with.
#[must_use]
pub fn url_in(origin: &str, route: &str) -> String {
    format!("{origin}{}", route.trim_start_matches('/'))
}

/// Is `url` a document of the app's origin (`scheme://host/`, with its slash, so a longer host never matches)?
#[must_use]
pub fn under(origin: &str, url: &str) -> bool {
    url.starts_with(origin)
}

/// The refusals before anything is launched: the url must be the origin's and the host list sound. `Err` is the finished result.
pub fn prepare_app(req: &Request, run: AppRun, ready: (ready::Spec, Option<f64>)) -> Result<Prepared, Value> {
    let url = req.url.as_str();
    if !under(&run.spec.origin, url) {
        return Err(result::unverified(&Unverified { arm: Some("refused:target"), ..Unverified::new(url, &format!("refused:target: {url} is not under the app's origin {}", run.spec.origin), true) }));
    }
    let hosts_value = req.allow_hosts.as_ref().map_or(Value::Null, |h| Value::List(h.iter().map(|x| s(x)).collect()));
    let call_hosts = match hostlist::check(&hosts_value, req.allow_internal_hosts, Some(hostlist::MAX_ENTRIES)) {
        Ok(h) => h,
        Err(e) => return Err(result::unverified(&Unverified::new(url, &e.0, true))),
    };
    let exe = PathBuf::from(&run.spec.exec);
    Ok(Prepared { exe, window: Some(APP_WINDOW), dpr: 1, device: None, widths: None, blackhole: true, call_hosts, ready: Some(ready), pin: None, app: Some(run) })
}

/// An app launched into its instance, its window found. THE FIELD ORDER IS THE TEARDOWN: the tree is recorded while the app lives, then the app (its process
/// group ends), then the instance (every process that names its folder, or descends from one, is ended and the folder removed).
pub(crate) struct AppUp {
    pub record: iris_proc::interrupt::Cleanup,
    pub recorder: Recorder,
    pub browser: Browser,
    pub instance: Instance,
    /// The target id of the app's own window.
    pub target: String,
}

/// The host rule an app runs under: nothing resolves but the hosts `widened` names.
pub(crate) fn resolver_rule(widened: &[String]) -> String {
    let mut rule = "MAP * ~NOTFOUND".to_string();
    for host in widened.iter().filter(|h| plan::host_pattern(h)) {
        rule.push_str(&format!(", EXCLUDE {host}"));
    }
    rule
}

/// Launch the app of `spec` on the pipe into a throwaway instance and wait for its window. `Err` is (arm, sentence), with nothing left running.
pub(crate) fn launch(world: &World<'_>, spec: &App, rule: &str, dialogs: DialogPolicy, budget: f64, leftover: Leftover) -> Result<AppUp, (Option<&'static str>, String)> {
    let exe = PathBuf::from(&spec.exec);
    let tmp = match dirs::temp_dir(world.env) {
        Ok(t) => PathBuf::from(t),
        Err(e) => return Err((None, format!("no usable temporary directory ({e:?})"))),
    };
    let instance = Instance::create(&tmp, spec, world.env, leftover).map_err(|why| (None, format!("the app was not launched: {why}")))?;
    let args = iris_cdp::launch::app_args(&[format!("{}{rule}", plan::FLAG)], spec.dir.as_deref()).map_err(|e| (None, e.to_string()))?;
    let cwd = spec.dir.as_ref().map_or_else(|| instance.home(), PathBuf::from);
    let browser = Browser::open_pipe_isolated(&exe, args, instance.env(), &cwd, dialogs, instance.confinement()).map_err(|e| (None, format!("failed to start the app {}: {e}", exe.display())))?;
    let record = instance.record_on_interrupt(browser.pid());
    let recorder = instance.recorder(browser.pid());
    let mut up = AppUp { record, recorder, browser, instance, target: String::new() };
    {
        let mut st = up.browser.emulated();
        st.window = Some(APP_WINDOW);
        st.dpr = Some(1.0);
    }
    up.target = wait_for_window(&up.browser, &spec.origin, Duration::from_secs_f64(budget))?;
    Ok(up)
}

/// Wait for a window of the app's origin. `Err` is (arm, sentence).
fn wait_for_window(b: &Browser, origin: &str, budget: Duration) -> Result<String, (Option<&'static str>, String)> {
    let deadline = Deadline::after(budget);
    let mut others: Vec<String> = Vec::new();
    let mut answered = false;
    loop {
        let targets = match b.call(None, "Target.getTargets", iris_cdp::codec::dict(vec![]), deadline) {
            Ok(v) => v,
            Err(CdpError::Closed(_)) => return Err((None, "the app exited before it opened its window".to_string())),
            // the last poll of the budget gets almost no time: what earlier polls saw is still the answer
            Err(CdpError::Timeout { .. }) if answered => Value::Null,
            Err(CdpError::Timeout { .. }) => return Err((None, format!("the app did not answer within {:.0}s, so it opened no window iris could see", budget.as_secs_f64()))),
            Err(e) => return Err((None, format!("the app's windows could not be listed ({e})"))),
        };
        answered = true;
        if let Some(Value::List(rows)) = targets.get("targetInfos") {
            for row in rows.iter().filter(|r| r.get("type").and_then(Value::as_str) == Some("page")) {
                let url = row.get("url").and_then(Value::as_str).unwrap_or("");
                if under(origin, url) {
                    if let Some(id) = row.get("targetId").and_then(Value::as_str) {
                        return Ok(id.to_string());
                    }
                } else if !url.is_empty() && !url.starts_with("about:") && others.len() < 3 {
                    let shown = policy::redact(url, 80);
                    if !others.contains(&shown) {
                        others.push(shown);
                    }
                }
            }
        }
        if deadline.expired() {
            return Err(if others.is_empty() {
                (None, format!("the app opened no window of {origin} within {:.0}s", budget.as_secs_f64()))
            } else {
                (Some("refused:target"), format!("refused:target: the app opened no window of {origin} within {:.0}s, and iris attaches to no other origin (it showed {})", budget.as_secs_f64(), others.join(", ")))
            });
        }
        std::thread::sleep(WINDOW_POLL);
    }
}

/// The top document's url as the BROWSER names it (`Page.getFrameTree`), never as the page does.
pub(crate) fn top_url(b: &Browser, page: &Page) -> Option<String> {
    let tree = b.call(Some(&page.session), "Page.getFrameTree", iris_cdp::codec::dict(vec![]), Deadline::after(ATTACH_BUDGET)).ok()?;
    tree.get("frameTree").and_then(|t| t.get("frame")).and_then(|f| f.get("url")).and_then(Value::as_str).map(str::to_string)
}

/// Put in iris's own world of the app's document: a navigation the PAGE asks for that leaves the origin is cancelled and remembered. Answers the address of
/// the last one cancelled, once. (A navigation the page did not ask for is not cancelable here: the address check beside it catches that.)
const GUARD: &str = include_str!("../../../iris-js/assets/app_origin/ORIGIN_GUARD.js");

fn guard_script(origin: &str) -> String {
    GUARD.replace("/*@iris:origin*/", &format!("{origin:?}"))
}

/// Have every document the window loads from now on start with the guard, in iris's own world, before any script of the page's.
pub(crate) fn guard_new_documents(b: &Browser, page: &Page, origin: &str) -> Result<(), String> {
    let params = iris_cdp::codec::dict(vec![("source", s(&guard_script(origin))), ("worldName", s(iris_cdp::worlds::WORLD_NAME))]);
    b.call(Some(&page.session), "Page.addScriptToEvaluateOnNewDocument", params, Deadline::after(ATTACH_BUDGET))
        .map(|_| ())
        .map_err(|e| format!("iris could not put its navigation guard in the app's new documents: {}", failure_text(&e, ATTACH_BUDGET)))
}

/// Put the guard in the current document (again is a no-op) and read what it cancelled since the last look: the sentence, or `None`. `Err` when the guard
/// cannot be had: a window nothing guards is never driven as if nothing had been cancelled.
pub(crate) fn guard(b: &Browser, page: &Page, origin: &str) -> Result<Option<String>, String> {
    let script = guard_script(origin);
    // a document being replaced under the look answers the next one
    let until = Deadline::after(GUARD_BUDGET);
    loop {
        match crate::closed::probe_top(b, page, &script, GUARD_BUDGET.as_secs_f64()) {
            Ok(asked) => {
                return Ok(asked.as_str().map(|asked| {
                    format!("the window asked to navigate to {}, which is not under the app's origin {origin}; iris cancelled it and the window still shows the app", policy::redact(asked, 120))
                }));
            }
            Err(_) if b.pending_dialog().is_some() => return Ok(None),
            Err(e) if until.expired() => {
                return Err(format!("iris could not put its navigation guard in the window ({}), so a navigation away from {origin} would not be stopped, and it reads and drives nothing there", failure_text(&e, GUARD_BUDGET)));
            }
            Err(_) => std::thread::sleep(WINDOW_POLL),
        }
    }
}

/// `refused:target` when the document iris holds is no longer the app's (or cannot be read): nothing of it is judged or kept.
pub(super) fn left_origin(b: &Browser, page: &Page, origin: &str, url: &str) -> Option<Value> {
    if !b.is_running() {
        return Some(result::unverified(&Unverified { window: Some(APP_WINDOW), ..Unverified::new(url, "the app exited during the run, so nothing of it is judged", true) }));
    }
    let now = top_url(b, page);
    if now.as_deref().is_some_and(|u| under(origin, u)) {
        return None;
    }
    let shown = now.map_or_else(|| "a document iris cannot read".to_string(), |u| policy::redact(&u, 120));
    Some(result::unverified(&Unverified { window: Some(APP_WINDOW), arm: Some("refused:target"), ..Unverified::new(url, &format!("refused:target: the window left the app's origin {origin} and shows {shown}, so nothing of it is judged"), true) }))
}

/// The browser half of a one-shot over an app: launch, find the window, then the ritual.
pub(super) fn run_app(req: &Request, world: &World<'_>, hooks: &Hooks<'_>, prepared: &Prepared, run: &AppRun, act: &mut ActState, scrubbed_by_the_run: &std::cell::Cell<bool>) -> Outcome {
    let url = req.url.as_str();
    let call_hosts = prepared.call_hosts.as_slice();
    let ready = prepared.ready.as_ref();
    let config = dirs::config_dir(world.platform, world.env).unwrap_or_default();
    let table = profiles::read(&iris_os::path::separated(&config, "profiles"));
    let local_hosts: Vec<String> = req.named_profile.as_ref().and_then(|n| table.apps.get(n)).map(|p| p.allow_hosts.clone()).unwrap_or_default();
    let widened = hostlist::merge(&[call_hosts, &local_hosts]);
    let rule = resolver_rule(&widened);
    let refused = |arm: Option<&str>, reason: String| {
        Outcome::Result(result::unverified(&Unverified {
            window: Some(APP_WINDOW),
            resolver_rule: Some(&rule),
            call_allow_hosts: &widened,
            arm,
            ..Unverified::new(url, &result::say_widened(&reason, call_hosts, true, &local_hosts), true)
        }))
    };
    if testclock::arm(world.env).is_some() {
        return refused(None, testclock::refusal("start the app"));
    }
    if !prepared.exe.is_file() {
        return refused(None, format!("the app's binary is not there: {}", prepared.exe.display()));
    }
    let _slot = match acquire_slot(world.env, world.platform) {
        Ok(slot) => slot,
        Err(e) => return refused(None, e.reason),
    };
    let live = match launch(world, &run.spec, &rule, DialogPolicy::Dismiss, run.budget, run.leftover.clone()) {
        Ok(live) => live,
        Err((arm, why)) => return refused(arm, why),
    };
    let b = &live.browser;
    let page = match b.attach_target(&live.target, Deadline::after(ATTACH_BUDGET)) {
        Ok(p) => p,
        Err(e) => return refused(None, format!("the app's window could not be attached: {}", failure_text(&e, ATTACH_BUDGET))),
    };
    let _ = b.call(None, "Browser.setDownloadBehavior", iris_cdp::codec::dict(vec![("behavior", s("deny")), ("eventsEnabled", Value::Bool(true))]), Deadline::after(ATTACH_BUDGET));
    let _ = b.call(None, "Target.setDiscoverTargets", iris_cdp::codec::dict(vec![("discover", Value::Bool(true))]), Deadline::after(ATTACH_BUDGET));
    // the window opened at whatever size the app chose: judged at one size, read back by the capture's own viewport
    if let Err(e) = emulation::hold_size(b, &page, APP_WINDOW.0, APP_WINDOW.1, ATTACH_BUDGET.as_secs_f64()) {
        return refused(None, format!("the app's window could not be set to {}x{}: {e}", APP_WINDOW.0, APP_WINDOW.1));
    }
    let mark = match arm_watch(b, &page, act) {
        Ok(m) => m,
        Err(e) => return refused(None, failure_text(&e, ATTACH_BUDGET)),
    };
    match navigate_pinned(b, &page, url, None).0 {
        Ok(_) => {}
        Err(e) => {
            return match navigation_of(url, &e) {
                Some(nav) => refused(Some("refused:no-document"), format!("{}; the app's window shows what it showed before", nav.reason)),
                None => refused(None, failure_text(&e, NAVIGATE_BUDGET)),
            };
        }
    }
    let pf = Preflight { ok: true, status: None, reason: Some("an app iris launched: there is no server to ask".to_string()), host: None, port: None, via: None, skipped_for_scheme: None };
    let facts = Facts {
        preflight: &pf,
        window: Some(APP_WINDOW),
        blackhole: true,
        widened: &widened,
        call_hosts,
        local_hosts: &local_hosts,
        rule: Some(&rule),
        device: None,
        check: None,
        login: None,
        scrubbed: scrubbed_by_the_run,
        fail_raw: None,
        pin_raw: None,
        app: Some((&run.spec.origin, run.budget)),
    };
    watched(b, &page, req, ready, mark, url, &widened, world, hooks, &facts, act)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_route_is_a_path_of_the_origin_and_only_the_origin_is_under_it() {
        assert_eq!(url_in("app://host/", "/"), "app://host/");
        assert_eq!(url_in("app://host/", "#/board"), "app://host/#/board");
        assert_eq!(url_in("app://host/", "//elsewhere.test/x"), "app://host/elsewhere.test/x");
        assert!(under("app://host/", "app://host/index.html"));
        for other in ["app://host.evil/", "app://hostx/", "https://host/", "app://other/", "about:blank", ""] {
            assert!(!under("app://host/", other), "{other}");
        }
    }
}
