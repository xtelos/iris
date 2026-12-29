//! The one-shot over an APP iris launches itself (the `app` power of a profile file): the app on the debugging pipe in a throwaway instance
//! ([`crate::instance`]), its own window found by ORIGIN, then the same arm, navigation, watch and judge every verify takes. No preflight (there is no server),
//! no headless browser and no debugging port, and iris never attaches to anything it did not launch.
//!
//! **The origin is iris's to hold.** The app's own guard stops a page's navigation and not DevTools's, so iris attaches only to a window under the profile's
//! `origin`, builds every url it asks for under it, and reads the top document's url (the browser's own frame tree) before and after the capture.

use super::*;
use crate::instance::{Instance, Leftover};
use iris_session::localprofiles::{self as profiles, App};

/// The CSS size an app's window is judged at, whatever size it opened.
const APP_WINDOW: (i64, i64) = (1280, 800);
const WINDOW_POLL: Duration = Duration::from_millis(100);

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

/// What an app launch holds, dropped in the order that is the teardown: the app (its process group ends), the slot, then the instance (every process that
/// names its folder is ended and the folder removed).
struct LiveApp {
    _record: iris_proc::interrupt::Cleanup,
    browser: Browser,
    _slot: Option<slots::Slot>,
    instance: Instance,
}

impl Drop for LiveApp {
    fn drop(&mut self) {
        // the parent links say who is the app's only while it lives
        self.instance.record(self.browser.pid());
    }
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
pub(super) fn top_url(b: &Browser, page: &Page) -> Option<String> {
    let tree = b.call(Some(&page.session), "Page.getFrameTree", iris_cdp::codec::dict(vec![]), Deadline::after(ATTACH_BUDGET)).ok()?;
    tree.get("frameTree").and_then(|t| t.get("frame")).and_then(|f| f.get("url")).and_then(Value::as_str).map(str::to_string)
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
    let mut rule = "MAP * ~NOTFOUND".to_string();
    for host in widened.iter().filter(|h| plan::host_pattern(h)) {
        rule.push_str(&format!(", EXCLUDE {host}"));
    }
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
    let slot = match acquire_slot(world.env, world.platform) {
        Ok(slot) => slot,
        Err(e) => return refused(None, e.reason),
    };
    let tmp = match dirs::temp_dir(world.env) {
        Ok(t) => PathBuf::from(t),
        Err(e) => return refused(None, format!("no usable temporary directory ({e:?})")),
    };
    let instance = match Instance::create(&tmp, &run.spec, world.env, run.leftover.clone()) {
        Ok(i) => i,
        Err(why) => return refused(None, format!("the app was not launched: {why}")),
    };
    let args = match iris_cdp::launch::app_args(&[format!("{}{rule}", plan::FLAG)], run.spec.dir.as_deref()) {
        Ok(a) => a,
        Err(e) => return refused(None, e.to_string()),
    };
    let cwd = run.spec.dir.as_ref().map_or_else(|| instance.home(), PathBuf::from);
    let browser = match Browser::open_pipe_isolated(&prepared.exe, args, instance.env(), &cwd, DialogPolicy::Dismiss) {
        Ok(b) => b,
        Err(e) => return refused(None, format!("failed to start the app {}: {e}", prepared.exe.display())),
    };
    let record = instance.record_on_interrupt(browser.pid());
    let live = LiveApp { _record: record, browser, _slot: slot, instance };
    {
        let mut st = live.browser.emulated();
        st.window = Some(APP_WINDOW);
        st.dpr = Some(1.0);
    }
    let b = &live.browser;
    let budget = Duration::from_secs_f64(run.budget);
    let target = match wait_for_window(b, &run.spec.origin, budget) {
        Ok(t) => t,
        Err((arm, why)) => return refused(arm, why),
    };
    let page = match b.attach_target(&target, Deadline::after(ATTACH_BUDGET)) {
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
