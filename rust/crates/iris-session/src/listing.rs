//! `profiles.listing`: one profile as data, the row `iris profiles --json` prints and a dashboard reads (SPEC C-4). A shipped profile, a
//! profile file (`localprofiles`) and a sandbox copy are all read into one [`ProfileView`] and listed by one function, so the three
//! kinds cannot drift in shape: every row has every key, in the Python's order (`profiles.LISTING_KEYS`).
//!
//! `SHIPPED_ROWS` is a COPY of what the frozen Python's `profiles._PROFILES` declares beyond what `shipped.rs` needs for origins: EVERY field a
//! shipped `Profile` carries that is not the constructor's default (the routes, canvas routes, scheme, login, start command, settle budget,
//! `optional_requests`, `allow_hosts` and `states`), and `tests/test_script_port.py` and `tests/shipped_table.rs` fail when any row drifts from
//! `profiles._PROFILES`, so a mistake here or an unfrozen edit there is a red test. Every reader of a shipped profile (`verify`, `prove`, the
//! dev-server start, the host plan, `iris profiles`) reads THIS table, so a field cannot be dropped from one reader and kept by another (P8-41
//! review round 1: `prove --state` read a shipped row that had no `states`). The fields no shipped profile sets (`aliases`, `ready`,
//! `ready_by_route`, `recur`, `scrolls_horizontally`, `contrast`, `a11y`, `stay`) are the defaults here, pinned by the same tests. When the
//! Python tree is retired (P8-56) this table becomes the source.

use iris_verdict::Value;

use crate::localprofiles;
use crate::shipped;

/// `profiles.Login(flow=, cred=, route=)`: the NAME of the recorded flow, the credential KEY (never a value) and the route the sign-in form is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShippedLogin {
    pub flow: &'static str,
    pub cred: &'static str,
    pub route: &'static str,
}

/// `profiles.State(name, route, flow)`: a declared state of a profile, a route plus a recorded flow that opens it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShippedState {
    pub name: &'static str,
    pub route: &'static str,
    pub flow: &'static str,
}

/// One shipped profile, every field the frozen Python's `Profile` carries. None of the five declares aliases, a readiness condition, `recur`, `scrolls_horizontally`, `contrast`, `a11y`
/// or `stay`, so those are the defaults and have no field: `tests/test_script_port.py` fails when one of them stops being the default.
#[derive(Clone, Copy, Debug)]
pub struct ShippedRow {
    pub name: &'static str,
    pub host: &'static str,
    pub port: u32,
    pub scheme: &'static str,
    pub routes: &'static [&'static str],
    pub canvas_routes: &'static [&'static str],
    /// `profile.login`: how a shipped profile signs in (none ships one). A profile FILE can never carry one.
    pub login: Option<ShippedLogin>,
    /// `profile.start`: the shell command that brings the dev server up, `None` when something else owns that server (a systemd unit, `./scripts/dev.sh`) or the profile is remote.
    pub start: Option<&'static str>,
    pub settle: f64,
    pub ready_timeout: f64,
    /// `profile.optional_requests`: exact request paths whose 404 is waived.
    pub optional_requests: &'static [&'static str],
    /// `profile.allow_hosts`: the third-party hosts this app needs under the blackhole (a sign-in provider's handshake).
    pub allow_hosts: &'static [&'static str],
    /// `profile.states`, in declaration order.
    pub states: &'static [ShippedState],
}

/// The shipped profiles, with each one's listing facts: NONE (owner's ruling, 2026-12-18). iris ships no built-in profile; a profile is a file in the user's profiles
/// directory. The table, [`ShippedRow`] and every reader of it stay (a file of a name, else the shipped row of it) so that the readers are unchanged and an empty table
/// is the whole of the change.
pub const SHIPPED_ROWS: &[ShippedRow] = &[];

/// The shipped row of that name (`profiles.shipped(name)`).
#[must_use]
pub fn shipped_row(name: &str) -> Option<&'static ShippedRow> {
    SHIPPED_ROWS.iter().find(|r| r.name == name)
}

/// A profile a SANDBOX COPY may derive from: the facts a copy keeps (its name, the host and scheme the app and its certificate expect, the real origin's port). A
/// shipped row, or a REMOTE profile file that passed the guard (`localprofiles`, powers): a LOCAL profile is a base too as far as this type goes, and the caller
/// refuses it by name, because iris runs and stops a local app by pid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Base {
    pub name: String,
    pub host: String,
    pub port: i64,
    pub scheme: String,
    /// A row of [`SHIPPED_ROWS`] (the sentence that refuses a local base says "shipped" for it alone).
    pub shipped: bool,
}

impl Base {
    #[must_use]
    pub fn of_row(row: &ShippedRow) -> Base {
        Base { name: row.name.to_string(), host: row.host.to_string(), port: i64::from(row.port), scheme: row.scheme.to_string(), shipped: true }
    }

    #[must_use]
    pub fn of_file(p: &localprofiles::Profile) -> Base {
        Base { name: p.name.clone(), host: p.host.clone(), port: p.port, scheme: p.scheme_or_http().to_string(), shipped: false }
    }

    /// `profiles.is_remote(profile)`: served from somewhere iris cannot signal a process on.
    #[must_use]
    pub fn is_remote(&self) -> bool {
        is_remote(&self.host)
    }
}

/// `<config>/profiles` for the `<config>/sandboxes.json` a caller names: the two sit side by side by construction (`paths.config_sandboxes_file`,
/// `paths.config_profiles_dir`), so a function that is handed the sandbox file reads the profile files the same run read.
#[must_use]
pub fn profiles_dir_beside(sandboxes_file: &str) -> String {
    std::path::Path::new(sandboxes_file).parent().map_or_else(|| "profiles".to_string(), |d| d.join("profiles").to_string_lossy().into_owned())
}

/// Every profile a lookup by name resolves, in the order `profiles.get` and `_effective` walk them: the shipped table, a valid profile file standing in for the
/// shipped profile of its name, then the file-only profiles by name.
#[must_use]
pub fn bases_in(table: &localprofiles::Table) -> Vec<Base> {
    let mut out: Vec<Base> = Vec::new();
    for row in SHIPPED_ROWS {
        match table.profiles.get(row.name) {
            Some(p) => out.push(Base::of_file(p)),
            None => out.push(Base::of_row(row)),
        }
    }
    for (name, p) in &table.profiles {
        if shipped_row(name).is_none() {
            out.push(Base::of_file(p));
        }
    }
    out
}

/// The profile named `name` as a sandbox base: a valid, guarded profile file of that name, else the shipped one (`profiles.get`'s order). `None` for a name nothing
/// answers to.
#[must_use]
pub fn base_named(name: &str, sandboxes_file: &str) -> Option<Base> {
    bases_in(&localprofiles::read(&profiles_dir_beside(sandboxes_file))).into_iter().find(|b| b.name == name)
}

/// Every REMOTE profile (shipped, or a guarded file): the ones whose host is a host iris does not run, which a sandbox may copy and whose real origin a URL may name.
#[must_use]
pub fn remote_bases(sandboxes_file: &str) -> Vec<Base> {
    bases_in(&localprofiles::read(&profiles_dir_beside(sandboxes_file))).into_iter().filter(Base::is_remote).collect()
}

/// What kind of declaration a view is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Shipped,
    Local,
    Sandbox,
}

/// A profile as the listing reads it, whichever declaration it came from.
#[derive(Clone, Debug, PartialEq)]
pub struct ProfileView {
    pub name: String,
    pub host: String,
    pub port: i64,
    pub scheme: String,
    pub routes: Vec<String>,
    pub canvas_routes: Vec<String>,
    pub login: bool,
    pub starts_server: bool,
    pub settle: f64,
    pub aliases: Vec<Vec<String>>,
    pub ready: Option<Value>,
    pub ready_by_route: Vec<(String, Value)>,
    pub ready_timeout: f64,
    pub source: Source,
}

impl ProfileView {
    /// The shipped profile of this row.
    #[must_use]
    pub fn shipped(row: &ShippedRow) -> ProfileView {
        ProfileView {
            name: row.name.to_string(),
            host: row.host.to_string(),
            port: i64::from(row.port),
            scheme: row.scheme.to_string(),
            routes: row.routes.iter().map(|r| (*r).to_string()).collect(),
            canvas_routes: row.canvas_routes.iter().map(|r| (*r).to_string()).collect(),
            login: row.login.is_some(),
            starts_server: row.start.is_some(),
            settle: row.settle,
            aliases: Vec::new(),
            ready: None,
            ready_by_route: Vec::new(),
            ready_timeout: row.ready_timeout,
            source: Source::Shipped,
        }
    }

    /// A profile file: `http` on `localhost` unless a format 2 file says otherwise (its `host`, `scheme`, `start` and `login` are its powers), and it signs in or
    /// starts a server only when it carries those.
    #[must_use]
    pub fn local(p: &localprofiles::Profile) -> ProfileView {
        ProfileView {
            name: p.name.clone(),
            host: p.host.clone(),
            port: p.port,
            scheme: p.scheme_or_http().to_string(),
            routes: p.routes.clone(),
            canvas_routes: p.canvas_routes.clone(),
            login: p.login.is_some(),
            starts_server: p.start.is_some(),
            settle: p.settle,
            aliases: p.aliases.clone(),
            ready: p.ready.clone(),
            ready_by_route: p.ready_by_route.clone(),
            ready_timeout: p.ready_timeout,
            source: Source::Local,
        }
    }

    /// `base._for_sandbox(sbx)`: a COPY of a remote profile (shipped, or a guarded profile file: `base` is its view) served from the sandbox's port, named
    /// `<base>@<sandbox>`.
    #[must_use]
    pub fn sandbox(base: &ProfileView, sandbox_name: &str, port: i64) -> ProfileView {
        let mut v = base.clone();
        v.name = format!("{}@{sandbox_name}", base.name);
        v.port = port;
        v.source = Source::Sandbox;
        v
    }
}

/// An app profile as a row: the keys of [`listing`] in their order (nothing is served, so `port` is null and `scheme` and `host` are the origin's), `kind` `app`,
/// and `verbs` naming the two verbs that run it. `None` for a profile without the `app` power.
#[must_use]
pub fn app_listing(p: &localprofiles::Profile) -> Option<Value> {
    let origin = &p.app.as_ref()?.origin;
    let (scheme, host) = origin.trim_end_matches('/').split_once("://")?;
    let Value::Dict(mut row) = listing(&ProfileView::local(p)) else { return None };
    let urls: Vec<Value> = p.routes.iter().map(|r| Value::Str(format!("{origin}{}", r.trim_start_matches('/')))).collect();
    for (key, value) in &mut row {
        match key.as_str() {
            "landing" => *value = urls.first().cloned().unwrap_or(Value::Null),
            "urls" => *value = Value::List(urls.clone()),
            "host" => *value = Value::Str(host.to_string()),
            "port" => *value = Value::Null,
            "scheme" => *value = Value::Str(scheme.to_string()),
            "remote" | "shadows" => *value = Value::Bool(false),
            "kind" => *value = Value::Str("app".to_string()),
            _ => {}
        }
    }
    row.push(("verbs".to_string(), Value::List(vec![Value::Str("verify".to_string()), Value::Str("session open".to_string())])));
    Some(Value::Dict(row))
}

/// `profiles.is_remote`: a host that is not one of the local ones. Absence counts as remote.
#[must_use]
pub fn is_remote(host: &str) -> bool {
    shipped::is_remote_host(host)
}

/// `url_for(profile, route)`: the port is always emitted, and a hash route gets the `/` that separates origin from fragment.
#[must_use]
pub fn url_for(view: &ProfileView, route: &str) -> String {
    let path = if route.starts_with('/') { route.to_string() } else { format!("/{route}") };
    format!("{}://{}:{}{path}", view.scheme, view.host, view.port)
}

fn strings(v: &[String]) -> Value {
    Value::List(v.iter().cloned().map(Value::Str).collect())
}

/// `profiles.listing(profile)`: one profile, as data, with every key of `LISTING_KEYS` on every row.
#[must_use]
pub fn listing(view: &ProfileView) -> Value {
    let kind = match view.source {
        Source::Sandbox => "sandbox",
        Source::Local => "local",
        Source::Shipped => "shipped",
    };
    let shadows = view.source == Source::Local && shipped_row(&view.name).is_some();
    Value::Dict(vec![
        ("name".to_string(), Value::Str(view.name.clone())),
        ("landing".to_string(), view.routes.first().map_or(Value::Null, |r| Value::Str(url_for(view, r)))),
        ("urls".to_string(), Value::List(view.routes.iter().map(|r| Value::Str(url_for(view, r))).collect())),
        ("host".to_string(), Value::Str(view.host.clone())),
        ("port".to_string(), Value::Int(view.port)),
        ("scheme".to_string(), Value::Str(view.scheme.clone())),
        ("routes".to_string(), strings(&view.routes)),
        ("canvas_routes".to_string(), strings(&view.canvas_routes)),
        ("canvas".to_string(), Value::Bool(!view.canvas_routes.is_empty())),
        ("login".to_string(), Value::Bool(view.login)),
        ("starts_server".to_string(), Value::Bool(view.starts_server)),
        ("settle".to_string(), Value::Float(view.settle)),
        ("aliases".to_string(), Value::List(view.aliases.iter().map(|g| strings(g)).collect())),
        ("remote".to_string(), Value::Bool(is_remote(&view.host))),
        ("kind".to_string(), Value::Str(kind.to_string())),
        ("ready".to_string(), view.ready.clone().unwrap_or(Value::Null)),
        ("ready_by_route".to_string(), Value::Dict(view.ready_by_route.clone())),
        ("ready_timeout".to_string(), Value::Float(view.ready_timeout)),
        ("source".to_string(), Value::Str(kind.to_string())),
        ("shadows".to_string(), Value::Bool(shadows)),
    ])
}
