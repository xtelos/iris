//! The argv each tool builds, ported line for line from `mcp_server._xxx` (P8-40).
//!
//! The rule of this file is the one the frozen server's own comments keep stating: a door that drops an argument it does not know about and answers anyway is
//! the false green this repo keeps paying for, so every argument is FORWARDED, a boolean is read with `is True` (a client's text "false" is truthy), a path is
//! forwarded on `is not None` (an unforwarded argument is invisible, because the dispatch validates only `required`), and a value that goes in the `=` form
//! cannot be read as a flag. What the CLI then does with each value is the CLI's rule, behind both doors.

use iris_script::pyrepr;
use iris_verdict::{text, Value};

/// An exception a tool is expected to raise: its type name and the text it carries.
#[derive(Debug, PartialEq, Eq)]
pub struct ToolErr {
    pub exc: &'static str,
    pub detail: String,
}

pub fn value_error(detail: impl Into<String>) -> ToolErr {
    ToolErr { exc: "ValueError", detail: detail.into() }
}

pub type Plan = Result<Vec<String>, ToolErr>;

/// `str(value)`.
pub fn s(v: &Value) -> String {
    pyrepr::str_of(v)
}

/// `args.get(key)` when it is present and not JSON null (`is not None`).
pub fn given<'a>(args: &'a Value, key: &str) -> Option<&'a Value> {
    match args.get(key) {
        None | Some(Value::Null) => None,
        Some(v) => Some(v),
    }
}

/// Python truthiness of a JSON value.
pub fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Int(n) => *n != 0,
        Value::BigInt(_) => true,
        Value::Float(f) => *f != 0.0,
        Value::Str(t) => !t.is_empty(),
        Value::List(l) => !l.is_empty(),
        Value::Dict(d) => !d.is_empty(),
    }
}

/// `args.get(key)` when it is truthy (`if args.get(key):`).
pub fn truthy_arg<'a>(args: &'a Value, key: &str) -> Option<&'a Value> {
    args.get(key).filter(|v| truthy(v))
}

/// `args.get(key) is True`.
pub fn is_true(args: &Value, key: &str) -> bool {
    matches!(args.get(key), Some(Value::Bool(true)))
}

/// `_positional`: `str(value)` as a bare positional argv item, refused if argparse could read it as a flag.
pub fn positional(name: &str, v: &Value) -> Result<String, ToolErr> {
    let out = s(v);
    if out.starts_with('-') {
        return Err(value_error(format!(
            "{name} must not start with '-': it would be read as a flag, not a value (got {})",
            text::printable(&out, Some(40)).as_str()
        )));
    }
    Ok(out)
}

/// `_outside_root_argv`.
pub fn outside_root(args: &Value) -> Vec<String> {
    if is_true(args, "outside_root") { vec!["--outside-root".to_string()] } else { Vec::new() }
}

/// `hostlist.placeholder(value, in_list)`.
fn placeholder(v: &Value, in_list: bool) -> String {
    let kind = pyrepr::type_name(v);
    if in_list { format!("<{kind}>") } else { format!("<not-a-list:{kind}>") }
}

/// `_allow_hosts_argv`: `--allow-host=VALUE` per entry (the `=` form is the injection defence), and the second opt-in only for the literal `true`.
pub fn allow_hosts(args: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(value) = given(args, "allow_hosts") {
        match value {
            Value::List(items) => {
                for v in items {
                    out.push(format!("--allow-host={}", if let Value::Str(t) = v { t.clone() } else { placeholder(v, true) }));
                }
            }
            other => out.push(format!("--allow-host={}", placeholder(other, false))),
        }
    }
    if is_true(args, "allow_internal_hosts") {
        out.push("--allow-internal-hosts".to_string());
    }
    out
}

const READY_KEYS: [&str; 5] = ["role", "name", "nth", "text", "timeout"];

/// `_ready_argv`: the `--ready-*` flags of a shoot's `ready` object, closed and in the `=` form.
pub fn ready(args: &Value) -> Plan {
    let Some(value) = given(args, "ready") else { return Ok(Vec::new()) };
    let Value::Dict(pairs) = value else {
        return Err(value_error("ready must be an object {role, name[, nth]} or {text}, with an optional timeout"));
    };
    let mut unknown: Vec<&str> = pairs.iter().map(|(k, _)| k.as_str()).filter(|k| !READY_KEYS.contains(k)).collect();
    unknown.sort_unstable();
    if !unknown.is_empty() {
        let shown: Vec<String> = unknown.iter().map(|k| text::printable(k, Some(40)).into_string()).collect();
        return Err(value_error(format!("ready has unknown key(s) {}; it takes {}", shown.join(", "), READY_KEYS.join(", "))));
    }
    if pairs.is_empty() {
        return Err(value_error("ready is empty; name a role and name, or a text"));
    }
    let mut out = Vec::new();
    for (key, flag) in [("role", "--ready-role"), ("name", "--ready-name"), ("text", "--ready-text"), ("nth", "--ready-nth"), ("timeout", "--ready-timeout")] {
        if let Some(v) = given(value, key) {
            out.push(format!("{flag}={}", s(v)));
        }
    }
    Ok(out)
}

fn strs(items: &[&str]) -> Vec<String> {
    items.iter().map(ToString::to_string).collect()
}

/// `_owner_argv`: the caller's `owner` tag as ONE `--owner=VALUE` item. The `=` form is the whole injection defence; a non-string is a placeholder no tag can equal.
pub fn owner(args: &Value) -> Vec<String> {
    match given(args, "owner") {
        None => Vec::new(),
        Some(Value::Str(t)) => vec![format!("--owner={t}")],
        Some(other) => vec![format!("--owner=<{}>", pyrepr::type_name(other))],
    }
}

/// `MCP_DEFAULT_TTL`.
pub const MCP_DEFAULT_TTL: &str = "180";

/// `_open`.
pub fn open(args: &Value) -> Plan {
    // --keep-open, and it is load-bearing: this server is the holder, so the session has to survive the call
    let mut argv = strs(&["session", "open", "--keep-open", "--json"]);
    if let Some(v) = truthy_arg(args, "url") {
        argv.extend(["--url".to_string(), s(v)]);
    }
    if let Some(v) = truthy_arg(args, "repo") {
        argv.extend(["--repo".to_string(), s(v), "--route".to_string(), args.get("route").map_or_else(|| "/".to_string(), s)]);
    }
    argv.extend(["--ttl".to_string(), args.get("ttl").map_or_else(|| MCP_DEFAULT_TTL.to_string(), s)]);
    if let Some(v) = args.get("dpr") {
        argv.extend(["--dpr".to_string(), s(v)]);
    }
    if is_true(args, "login") {
        argv.push("--login".to_string());
    }
    if let Some(v) = args.get("settle") {
        argv.extend(["--settle".to_string(), s(v)]);
    }
    for (key, flag) in [("window", "--window"), ("device", "--device")] {
        if let Some(v) = given(args, key) {
            argv.extend([flag.to_string(), s(v)]);
        }
    }
    if is_true(args, "allow_all_hosts") {
        argv.push("--allow-all-hosts".to_string());
    }
    argv.extend(allow_hosts(args));
    argv.extend(owner(args));
    for (key, flag) in [("keep_tabs", "--keep-tabs"), ("allow_downloads", "--allow-downloads")] {
        if is_true(args, key) {
            argv.push(flag.to_string());
        }
    }
    if let Some(v) = given(args, "max_download_mb") {
        argv.push(format!("--max-download-mb={}", s(v)));
    }
    if let Some(root) = given(args, "allow_uploads") {
        // forwarded as given in the `=` form, even when empty or not a string: the root is judged in one place, and a non-string is a placeholder no directory can be named
        argv.push(format!("--allow-uploads={}", if let Value::Str(t) = root { t.clone() } else { format!("<{}>", pyrepr::type_name(root)) }));
    }
    if let Some(v) = given(args, "max_upload_mb") {
        argv.push(format!("--max-upload-mb={}", s(v)));
    }
    Ok(argv)
}

/// `session.validate_sid(sid)` for a raw JSON value: `None` if it is shaped like an id iris mints, else the reason.
pub fn sid_problem(sid: &Value) -> Option<String> {
    match sid {
        Value::Str(t) => iris_ritual::sessions::validate_sid(t),
        other => Some(format!("session id must be a string like s12345 (got a {})", pyrepr::type_name(other))),
    }
}

/// `_close`, after the id has been shape-checked: `session close` by `--everyone`, `--all` or the id, and the owner tag.
pub fn close(args: &Value) -> Plan {
    let mut argv = strs(&["session", "close", "--json"]);
    if is_true(args, "everyone") {
        argv.push("--everyone".to_string());
    } else if is_true(args, "all") {
        argv.push("--all".to_string());
    } else if let Some(v) = truthy_arg(args, "session") {
        argv.push(s(v));
    }
    argv.extend(owner(args));
    Ok(argv)
}

/// `_sessions`' argv.
pub fn sessions(_args: &Value) -> Plan {
    Ok(strs(&["sessions", "--json"]))
}

/// `_doctor`.
pub fn doctor(_args: &Value) -> Plan {
    Ok(strs(&["doctor", "--json"]))
}

/// `_ports`.
pub fn ports(args: &Value) -> Plan {
    Ok(vec!["ports".to_string(), positional("port", args.get("port").unwrap_or(&Value::Null))?, "--json".to_string()])
}

/// `_shoot`.
pub fn shoot(args: &Value) -> Plan {
    let mut argv = vec!["shoot".to_string(), positional("url", args.get("url").unwrap_or(&Value::Null))?, "--json".to_string()];
    argv.extend(ready(args)?);
    if let Some(v) = args.get("dpr") {
        argv.extend(["--dpr".to_string(), s(v)]);
    }
    if let Some(v) = truthy_arg(args, "out") {
        argv.extend(["--out".to_string(), s(v)]);
    }
    // `is not None`, never truthiness: settle 0 is a caller saying "do not watch"
    if let Some(v) = given(args, "settle") {
        argv.extend(["--settle".to_string(), s(v)]);
    }
    if is_true(args, "bounce") {
        argv.push("--bounce".to_string());
    }
    if let Some(v) = given(args, "repeat") {
        argv.extend(["--repeat".to_string(), s(v)]);
    }
    for (key, flag) in [("window", "--window"), ("device", "--device"), ("film", "--film"), ("film_seconds", "--film-seconds")] {
        if let Some(v) = given(args, key) {
            argv.extend([flag.to_string(), s(v)]);
        }
    }
    if is_true(args, "recurrence") {
        argv.push("--recurrence".to_string());
    }
    if let Some(v) = given(args, "widths") {
        argv.extend(["--widths".to_string(), s(v)]);
    }
    for (key, flag) in [("contrast", "--contrast"), ("a11y", "--a11y"), ("keyboard", "--keyboard"), ("stay", "--stay"), ("allow_all_hosts", "--allow-all-hosts")] {
        if is_true(args, key) {
            argv.push(flag.to_string());
        }
    }
    argv.extend(allow_hosts(args));
    argv.extend(outside_root(args));
    Ok(argv)
}

/// `_record` (P8-44 stage 7): `iris record --json PATH` and what the caller asked for. The shapes are the frozen server's, flag by flag: a path is forwarded on `is not None` (an EMPTY `out` is a
/// real request, film and write nothing), the `=` form for everything a value could be mistaken for a flag in, and a boolean read with `is True` where a client's text "false" must not turn a camera
/// off (`rehearse`, `high_profile`, `reduced_motion`) but by truthiness where the frozen server does (`chunked`, `stop_on_fail`, `no_direction`, `no_allow_all_hosts`).
///
/// **`bitrate` is NOT in this argv**, as it is not in the frozen one: the server sets it on the parsed namespace AFTER the parse, as the raw JSON value, so `recorder.record` alone decides (a bool, text,
/// a list and an integer too big for a float all become the recorder's default with a note in `adjusted`). [`bitrate_of`] hands that raw value to the native take
/// ([`crate::record_cli::BitrateAsk`]) and, for a run that goes to the Python as a child, to its argv.
pub fn record(args: &Value) -> Plan {
    let mut argv = vec!["record".to_string(), "--json".to_string(), positional("path", args.get("path").unwrap_or(&Value::Null))?];
    for (key, flag) in [("repo", "--repo="), ("route", "--route="), ("out", "--out="), ("url", "--url=")] {
        if let Some(v) = given(args, key) {
            argv.push(format!("{flag}{}", s(v)));
        }
    }
    for (key, flag) in [("width", "--width"), ("height", "--height"), ("fps", "--fps"), ("seed", "--seed"), ("cursor", "--cursor")] {
        if let Some(v) = given(args, key) {
            argv.extend([flag.to_string(), s(v)]);
        }
    }
    if is_true(args, "high_profile") {
        argv.push("--high-profile".to_string());
    }
    if let Some(v) = given(args, "color_scheme") {
        argv.push(format!("--color-scheme={}", s(v)));
    }
    // a closed boolean (P7-38): text "false" is truthy and `1` is not a bool, so neither is guessed at
    if let Some(v) = given(args, "reduced_motion") {
        if !matches!(v, Value::Bool(_)) {
            return Err(value_error(format!("reduced_motion must be true or false, got {}", pyrepr::repr_or_big(v))));
        }
    }
    if is_true(args, "reduced_motion") {
        argv.push("--reduced-motion".to_string());
    }
    for (key, flag) in [("chunked", "--chunked"), ("stop_on_fail", "--stop-on-fail")] {
        if truthy_arg(args, key).is_some() {
            argv.push(flag.to_string());
        }
    }
    if is_true(args, "rehearse") {
        argv.push("--rehearse".to_string());
    }
    for (key, flag) in [("no_direction", "--no-direction"), ("no_allow_all_hosts", "--no-allow-all-hosts")] {
        if truthy_arg(args, key).is_some() {
            argv.push(flag.to_string());
        }
    }
    argv.extend(allow_hosts(args));
    argv.extend(outside_root(args));
    Ok(argv)
}

/// The raw `bitrate` of an `iris_record` call (`args.get("bitrate") is not None`): the value the frozen server sets on the namespace after the parse.
#[must_use]
pub fn bitrate_of(args: &Value) -> Option<Value> {
    given(args, "bitrate").cloned()
}

/// `_prove`.
pub fn prove(args: &Value) -> Plan {
    let mut argv = strs(&["prove", "--json"]);
    if let Some(v) = truthy_arg(args, "repo") {
        argv.extend(["--repo".to_string(), s(v)]);
        // the route is forwarded ONLY IF ASKED FOR: `--route` defaults to None so `--state` can tell a route the caller gave from one it did not
        if let Some(r) = given(args, "route") {
            argv.extend(["--route".to_string(), s(r)]);
        }
    } else if let Some(v) = truthy_arg(args, "url") {
        argv.extend(["--url".to_string(), s(v)]);
    }
    // the state forward is OUTSIDE the repo branch on purpose: `iris_prove(url=..., state=...)` must reach the CLI's own refusal
    if let Some(v) = given(args, "state") {
        argv.extend(["--state".to_string(), s(v)]);
    }
    if let Some(v) = args.get("dpr") {
        argv.extend(["--dpr".to_string(), s(v)]);
    }
    if let Some(v) = given(args, "settle") {
        argv.extend(["--settle".to_string(), s(v)]);
    }
    if is_true(args, "bounce") {
        argv.push("--bounce".to_string());
    }
    argv.extend(allow_hosts(args));
    Ok(argv)
}

/// `_sweep`.
pub fn sweep(args: &Value) -> Plan {
    let mut argv = vec!["sweep".to_string(), positional("repo", args.get("repo").unwrap_or(&Value::Null))?, "--json".to_string()];
    if let Some(v) = args.get("dpr") {
        argv.extend(["--dpr".to_string(), s(v)]);
    }
    if let Some(v) = given(args, "device") {
        argv.extend(["--device".to_string(), s(v)]);
    }
    // `out` is a DIRECTORY here, unlike iris_verify's file
    if let Some(v) = truthy_arg(args, "out") {
        argv.extend(["--out".to_string(), s(v)]);
    }
    if let Some(v) = given(args, "settle") {
        argv.extend(["--settle".to_string(), s(v)]);
    }
    argv.extend(allow_hosts(args));
    argv.extend(outside_root(args));
    Ok(argv)
}

/// `_verify`.
pub fn verify(args: &Value) -> Plan {
    let route = args.get("route").cloned().unwrap_or_else(|| Value::Str("/".to_string()));
    let mut argv = vec!["verify".to_string(), positional("repo", args.get("repo").unwrap_or(&Value::Null))?, positional("route", &route)?, "--json".to_string()];
    if let Some(v) = given(args, "repeat") {
        argv.extend(["--repeat".to_string(), s(v)]);
    }
    if let Some(v) = args.get("dpr") {
        argv.extend(["--dpr".to_string(), s(v)]);
    }
    if let Some(v) = given(args, "device") {
        argv.extend(["--device".to_string(), s(v)]);
    }
    if let Some(v) = truthy_arg(args, "out") {
        argv.extend(["--out".to_string(), s(v)]);
    }
    if let Some(v) = given(args, "settle") {
        argv.extend(["--settle".to_string(), s(v)]);
    }
    for (key, flag) in [("film", "--film"), ("film_seconds", "--film-seconds")] {
        if let Some(v) = given(args, key) {
            argv.extend([flag.to_string(), s(v)]);
        }
    }
    if is_true(args, "recurrence") {
        argv.push("--recurrence".to_string());
    }
    if let Some(v) = given(args, "widths") {
        argv.extend(["--widths".to_string(), s(v)]);
    }
    for (key, flag) in [("contrast", "--contrast"), ("a11y", "--a11y"), ("keyboard", "--keyboard"), ("stay", "--stay")] {
        if is_true(args, key) {
            argv.push(flag.to_string());
        }
    }
    // a PATH tests `is not None`; the emptiness is decided in one place
    if let Some(v) = given(args, "after") {
        argv.extend(["--after".to_string(), s(v)]);
    }
    argv.extend(allow_hosts(args));
    argv.extend(outside_root(args));
    Ok(argv)
}

/// `_serve`.
pub fn serve(args: &Value) -> Plan {
    Ok(vec!["serve".to_string(), positional("repo", args.get("repo").unwrap_or(&Value::Null))?, "--json".to_string()])
}

/// `_down`.
pub fn down(args: &Value) -> Plan {
    Ok(vec!["down".to_string(), positional("repo", args.get("repo").unwrap_or(&Value::Null))?, "--json".to_string()])
}

/// `_flow_validate`.
pub fn flow_validate(args: &Value) -> Plan {
    Ok(vec!["flow".to_string(), "validate".to_string(), positional("path", args.get("path").unwrap_or(&Value::Null))?, "--json".to_string()])
}

/// `_profiles`.
pub fn profiles(args: &Value) -> Plan {
    let mut argv = strs(&["profiles", "--json"]);
    if let Some(v) = given(args, "repo") {
        argv.push(format!("--repo={}", s(v)));
    }
    Ok(argv)
}

/// The three-target tail `_observe`, `_measure` and `_baseline` share: `--session`, else `--url`, else `--repo` with its `--route` (the first truthy wins).
fn target_of(args: &Value, argv: &mut Vec<String>) {
    if let Some(v) = truthy_arg(args, "session") {
        argv.extend(["--session".to_string(), s(v)]);
    } else if let Some(v) = truthy_arg(args, "url") {
        argv.extend(["--url".to_string(), s(v)]);
    } else if let Some(v) = truthy_arg(args, "repo") {
        argv.extend(["--repo".to_string(), s(v), "--route".to_string(), args.get("route").map_or_else(|| "/".to_string(), s)]);
    }
}

/// `_observe`.
pub fn observe(args: &Value) -> Plan {
    let mut argv = strs(&["observe", "--json"]);
    target_of(args, &mut argv);
    if let Some(v) = args.get("budget") {
        argv.extend(["--budget".to_string(), s(v)]);
    }
    if let Some(v) = args.get("settle") {
        argv.extend(["--settle".to_string(), s(v)]);
    }
    Ok(argv)
}

/// `float(value)` as Python reads a JSON value: a number, a bool, or a text that spells a float; else the exception `float` raises.
fn py_float(v: &Value) -> Result<f64, ToolErr> {
    match v {
        Value::Int(n) => Ok(*n as f64),
        Value::Float(f) => Ok(*f),
        Value::Bool(b) => Ok(f64::from(u8::from(*b))),
        Value::BigInt(d) => match d.parse::<f64>() {
            Ok(f) if f.is_finite() => Ok(f),
            _ => Err(ToolErr { exc: "OverflowError", detail: "int too large to convert to float".to_string() }),
        },
        Value::Str(t) => iris_verdict::pystr::float_from_str(t).ok_or_else(|| value_error(format!("could not convert string to float: {}", iris_verdict::pystr::str_repr(t)))),
        other => Err(ToolErr { exc: "TypeError", detail: format!("float() argument must be a string or a real number, not '{}'", pyrepr::type_name(other)) }),
    }
}

/// `_look`.
pub fn look(args: &Value) -> Plan {
    let mut argv = strs(&["look", "--json"]);
    for name in ["session", "url", "repo", "route", "at", "out"] {
        if let Some(v) = given(args, name) {
            argv.push(format!("--{name}={}", s(v)));
        }
    }
    // NO `int()` HERE: these are schema numbers and `1e400` is `inf`; the CLI's own parser refuses a value it cannot read, which is where the refusal belongs
    for name in ["grid", "budget", "dpr"] {
        if let Some(v) = given(args, name) {
            argv.push(format!("--{name}={}", s(v)));
        }
    }
    if let Some(v) = given(args, "settle") {
        argv.extend(["--settle".to_string(), iris_verdict::pystr::float_repr(py_float(v)?)]);
    }
    argv.extend(outside_root(args));
    Ok(argv)
}

const MEASURE_KEYS: [&str; 13] = ["session", "url", "repo", "route", "refs", "role", "name", "nth", "selectors", "styles", "snapshot", "settle", "dpr"];

/// `_list_argv`: `--flag=ITEM` per entry of a caller's list; a non-list and a non-text entry are a placeholder no value can equal (it starts with a NUL).
fn list_argv(flag: &str, value: Option<&Value>) -> Vec<String> {
    match value {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::List(items)) => items.iter().map(|v| format!("{flag}={}", if let Value::Str(t) = v { t.clone() } else { format!("\0not-text:{}", pyrepr::type_name(v)) })).collect(),
        Some(other) => vec![format!("{flag}=\0not-a-list:{}", pyrepr::type_name(other))],
    }
}

fn unknown_keys(tool: &str, args: &Value, known: &[&str]) -> Result<(), ToolErr> {
    if let Value::Dict(pairs) = args {
        let mut unknown: Vec<&str> = pairs.iter().map(|(k, _)| k.as_str()).filter(|k| !known.contains(k)).collect();
        unknown.sort_unstable();
        if !unknown.is_empty() {
            let shown: Vec<String> = unknown.iter().map(|k| text::printable(k, Some(40)).into_string()).collect();
            return Err(value_error(format!("{tool} takes no argument {}", shown.join(", "))));
        }
    }
    Ok(())
}

/// `_measure`.
pub fn measure(args: &Value) -> Plan {
    unknown_keys("iris_measure", args, &MEASURE_KEYS)?;
    let mut argv = strs(&["measure", "--json"]);
    target_of(args, &mut argv);
    argv.extend(list_argv("--ref", args.get("refs")));
    argv.extend(list_argv("--selector", args.get("selectors")));
    argv.extend(list_argv("--style", args.get("styles")));
    for key in ["role", "name"] {
        if let Some(v) = given(args, key) {
            argv.push(format!("--{key}={}", if let Value::Str(t) = v { t.clone() } else { format!("\0not-text:{}", pyrepr::type_name(v)) }));
        }
    }
    if let Some(v) = given(args, "nth") {
        argv.push(format!("--nth={}", if matches!(v, Value::Bool(_)) { "\0bool".to_string() } else { s(v) }));
    }
    if matches!(args.get("snapshot"), Some(Value::Bool(true))) {
        argv.push("--snapshot".to_string());
    }
    if let Some(v) = given(args, "settle") {
        argv.push(format!("--settle={}", s(v)));
    }
    if let Some(v) = given(args, "dpr") {
        argv.push(format!("--dpr={}", s(v)));
    }
    Ok(argv)
}

fn session_of(args: &Value) -> String {
    s(args.get("session").unwrap_or(&Value::Null))
}

/// `_check`.
pub fn check(args: &Value) -> Plan {
    let mut argv = vec!["check".to_string(), "--json".to_string(), "--session".to_string(), session_of(args), "--check".to_string(), s(args.get("check").unwrap_or(&Value::Null))];
    for key in ["role", "name", "expected"] {
        if let Some(v) = given(args, key) {
            argv.push(format!("--{key}={}", s(v)));
        }
    }
    if let Some(v) = given(args, "name_mode") {
        argv.push(format!("--name-mode={}", s(v)));
    }
    if let Some(v) = given(args, "nth") {
        argv.push(format!("--nth={}", s(v)));
    }
    if let Some(v) = args.get("deadline") {
        argv.extend(["--deadline".to_string(), s(v)]);
    }
    Ok(argv)
}

/// `_wait`: the `=` form for every value, so a text that starts with `--` is the VALUE of its flag and never another flag.
pub fn wait(args: &Value) -> Plan {
    let mut argv = vec!["wait".to_string(), "--json".to_string(), "--session".to_string(), session_of(args), format!("--until={}", s(args.get("until").unwrap_or(&Value::Null)))];
    for key in ["role", "name", "text", "url"] {
        if let Some(v) = given(args, key) {
            argv.push(format!("--{key}={}", s(v)));
        }
    }
    if let Some(v) = given(args, "name_mode") {
        argv.push(format!("--name-mode={}", s(v)));
    }
    for (key, flag) in [("nth", "--nth"), ("idle_ms", "--idle-ms"), ("timeout", "--timeout")] {
        if let Some(v) = given(args, key) {
            argv.push(format!("{flag}={}", s(v)));
        }
    }
    Ok(argv)
}

/// `_pause`.
pub fn pause(args: &Value) -> Plan {
    let mut argv = vec!["pause".to_string(), "--json".to_string(), "--session".to_string(), session_of(args)];
    if let Some(v) = given(args, "seconds") {
        argv.extend(["--seconds".to_string(), s(v)]);
    }
    Ok(argv)
}

/// `_tabs`: CLOSED (a key the tool does not take is refused by name); the session and the tab go in the `=` / positional forms so neither can be read as a flag.
pub fn tabs(args: &Value) -> Plan {
    unknown_keys("iris_tabs", args, &["session", "action", "tab"])?;
    let action = args.get("action").map_or_else(|| "list".to_string(), s);
    let session_arg = format!("--session={}", session_of(args));
    let tab = given(args, "tab");
    if action == "list" {
        if tab.is_some() {
            return Err(value_error("iris_tabs list takes no `tab`"));
        }
        return Ok(vec!["tabs".to_string(), "--json".to_string(), session_arg]);
    }
    if action == "switch" {
        let Some(t) = tab else { return Err(value_error("iris_tabs switch needs a `tab` (an id from the list, like t2)")) };
        return Ok(vec!["tab".to_string(), "switch".to_string(), "--json".to_string(), session_arg, positional("tab", t)?]);
    }
    let mut argv = vec!["tab".to_string(), "close".to_string(), "--json".to_string(), session_arg];
    if let Some(t) = tab {
        argv.push(positional("tab", t)?);
    }
    Ok(argv)
}

/// `emulation.check_viewport` over the RAW JSON values of a call (`_viewport_argv`): `true`, `"390"` and `NaN` are refused by name, which an argv built with `str()` would
/// have turned into a string argparse can read. `Ok(flags)` for a value that passed, `Err(sentence)` for the refusal.
fn viewport_flags(args: &Value, dpr: bool) -> Result<Vec<String>, String> {
    use iris_ritual::emulation::{self, Asked};
    let asked = |key: &str| -> Option<Asked> {
        given(args, key).map(|v| match v {
            Value::Str(t) => Asked::Text(t.clone()),
            other => Asked::Number(other.clone()),
        })
    };
    let (w, h, d) = (asked("width"), asked("height"), if dpr { asked("dpr") } else { None });
    emulation::check_viewport(w.as_ref(), h.as_ref(), d.as_ref(), None)?;
    let keys: &[&str] = if dpr { &["width", "height", "dpr"] } else { &["width", "height"] };
    Ok(keys.iter().filter_map(|k| given(args, k).map(|v| format!("--{k}={}", s(v)))).collect())
}

/// What `_baseline` and `_snap` come to: an argv, or the refusal they return themselves (`refused:viewport` is an answer, not a tool error).
pub type Built = Result<Result<Vec<String>, Value>, ToolErr>;

/// `_baseline`.
pub fn baseline(args: &Value) -> Built {
    let mut argv = vec!["baseline".to_string(), positional("action", args.get("action").unwrap_or(&Value::Null))?, positional("name", args.get("name").unwrap_or(&Value::Null))?, "--json".to_string()];
    target_of(args, &mut argv);
    // an empty path is not a request to write anywhere, so truthiness is right for `out`
    if let Some(v) = truthy_arg(args, "out") {
        argv.push(format!("--out={}", s(v)));
    }
    // the tolerances test `is not None`, never truthiness: 0 is the STRICTEST setting anyone can ask for
    if let Some(v) = given(args, "channel_tolerance") {
        argv.push(format!("--channel-tolerance={}", s(v)));
    }
    if let Some(v) = given(args, "pixel_fraction") {
        argv.push(format!("--pixel-fraction={}", s(v)));
    }
    argv.extend(outside_root(args));
    let refuse = |why: String| Ok(Err(iris_ritual::baseline::result("refused:viewport", &why, vec![])));
    let mut extra = match viewport_flags(args, false) {
        Ok(e) => e,
        Err(why) => return refuse(why),
    };
    if let Some(dpr) = given(args, "dpr") {
        match dpr {
            Value::Int(n) if (iris_ritual::emulation::DPR_MIN..=iris_ritual::emulation::DPR_MAX).contains(n) => extra.push(format!("--dpr={n}")),
            other => {
                return refuse(format!(
                    "dpr must be a whole number from {} to {} here, got {}",
                    iris_ritual::emulation::DPR_MIN,
                    iris_ritual::emulation::DPR_MAX,
                    text::printable(&pyrepr::repr_or_big(other), Some(40)).as_str()
                ));
            }
        }
    }
    argv.extend(extra);
    Ok(Ok(argv))
}

/// `_snap`.
pub fn snap(args: &Value) -> Built {
    let mut argv = vec!["snap".to_string(), "--json".to_string(), "--session".to_string(), args.get("session").map_or_else(String::new, s)];
    if let Some(v) = truthy_arg(args, "out") {
        argv.extend(["--out".to_string(), s(v)]);
    }
    let extra = match viewport_flags(args, true) {
        Ok(e) => e,
        Err(why) => return Ok(Err(crate::snap_cli::snap_res_full("refused:viewport", args.get("session").cloned().unwrap_or(Value::Null), Value::Null, Some(&why), vec![]))),
    };
    argv.extend(extra);
    argv.extend(outside_root(args));
    Ok(Ok(argv))
}

/// The properties a tool's `inputSchema` names, from the table the server answers `tools/list` with (`next(t for t in TOOLS if ...)["inputSchema"]["properties"]`).
fn schema_props(tool: &str) -> Vec<String> {
    iris_mcp::table()
        .get(tool)
        .and_then(|t| t.descriptor.get("inputSchema").and_then(|s| s.get("properties")).cloned())
        .map(|p| match p {
            Value::Dict(pairs) => pairs.into_iter().map(|(k, _)| k).collect(),
            _ => Vec::new(),
        })
        .unwrap_or_default()
}

/// CLOSED: a key the tool does not take is refused by name (a mistyped `rol` ran an act on no target at all).
fn closed(tool: &str, args: &Value) -> Result<(), ToolErr> {
    let props = schema_props(tool);
    let known: Vec<&str> = props.iter().map(String::as_str).collect();
    unknown_keys(tool, args, &known)
}

/// `_act`: the whole call as one argv. Every argument is FORWARDED, in the `=` form where a leading dash could read as a flag.
pub fn act(args: &Value) -> Plan {
    closed("iris_act", args)?;
    let mut argv = vec!["act".to_string(), "--json".to_string(), "--session".to_string(), session_of(args)];
    if args.get("verb").is_none_or(|v| matches!(v, Value::Null)) && args.get("steps").is_none_or(|v| matches!(v, Value::Null)) {
        return Err(value_error("iris_act needs a `verb` (one act) or `steps` (a list of them)"));
    }
    if let Some(v) = given(args, "verb") {
        argv.extend(["--verb".to_string(), s(v)]);
    }
    if let Some(v) = given(args, "steps") {
        // THE WHOLE LIST AS ONE JSON ARGUMENT, validated by `batch.validate` behind the CLI and nowhere else
        argv.push(format!("--steps={}", pyrepr::dumps(v)));
    }
    if let Some(v) = given(args, "ref") {
        argv.extend(["--ref".to_string(), s(v)]);
    }
    for key in ["role", "name"] {
        if let Some(v) = given(args, key) {
            argv.push(format!("--{key}={}", if let Value::Str(t) = v { t.clone() } else { format!("\0not-text:{}", pyrepr::type_name(v)) }));
        }
    }
    if let Some(v) = given(args, "name_mode") {
        argv.push(format!("--name-mode={}", s(v)));
    }
    if let Some(v) = given(args, "nth") {
        argv.push(format!("--nth={}", if matches!(v, Value::Bool(_)) { "\0bool".to_string() } else { s(v) }));
    }
    for (key, flag) in [("offtree", "--offtree"), ("offtree_text", "--offtree-text"), ("offtree_nth", "--offtree-nth"), ("at", "--at")] {
        if let Some(v) = given(args, key) {
            argv.push(format!("{flag}={}", s(v)));
        }
    }
    if args.get("effect").is_some_and(truthy) {
        argv.push("--effect".to_string());
    }
    for (key, flag) in [("text", "--text"), ("value", "--value")] {
        if let Some(v) = given(args, key) {
            argv.push(format!("{flag}={}", s(v)));
        }
    }
    if args.get("fast").is_some_and(truthy) {
        argv.push("--fast".to_string());
    }
    if args.get("humanize").is_some_and(truthy) {
        argv.push("--humanize".to_string());
    }
    if let Some(v) = given(args, "to") {
        argv.push(format!("--to={}", s(v)));
    }
    if let Some(v) = given(args, "cadence") {
        argv.extend(["--cadence".to_string(), s(v)]);
    }
    if let Some(hold) = given(args, "hold") {
        // forwarded as TEXT, and a JSON value that is not a number is marked so the CLI's own sentence names `hold`
        let shown = match hold {
            Value::Int(_) | Value::Float(_) | Value::BigInt(_) => s(hold),
            other => format!("\0not-number:{}", pyrepr::type_name(other)),
        };
        argv.push(format!("--hold={shown}"));
    }
    if let Some(v) = given(args, "speed") {
        argv.extend(["--speed".to_string(), s(v)]);
    }
    if let Some(v) = args.get("deadline") {
        argv.extend(["--deadline".to_string(), s(v)]);
    }
    Ok(argv)
}

/// `_upload`: CLOSED, every value in the `--name=VALUE` form so a path that starts with a dash is a VALUE, and `paths` must be a list of strings (a string would be read one character at a time).
pub fn upload(args: &Value) -> Plan {
    closed("iris_upload", args)?;
    let Some(Value::List(given_paths)) = args.get("paths") else {
        return Err(value_error("iris_upload `paths` must be a list of path strings"));
    };
    let mut paths = Vec::new();
    for p in given_paths {
        match p {
            Value::Str(t) => paths.push(t.clone()),
            _ => return Err(value_error("iris_upload `paths` must be a list of path strings")),
        }
    }
    let mut argv = vec!["upload".to_string(), "--json".to_string(), format!("--session={}", session_of(args)), format!("--ref={}", s(args.get("ref").unwrap_or(&Value::Null)))];
    argv.extend(paths.into_iter().map(|p| format!("--path={p}")));
    Ok(argv)
}

/// `_flow`.
pub fn flow(args: &Value) -> Plan {
    let mut argv = vec![
        "flow".to_string(),
        positional("action", args.get("action").unwrap_or(&Value::Null))?,
        positional("path", args.get("path").unwrap_or(&Value::Null))?,
        "--json".to_string(),
        "--session".to_string(),
        session_of(args),
    ];
    if let Some(v) = given(args, "route") {
        argv.push(format!("--route={}", s(v)));
    }
    argv.extend(outside_root(args));
    Ok(argv)
}

/// `_escaped`: every string in a nested payload, keys included, escaped (`text.printable`): the one door for a listing.
#[must_use]
pub fn escaped(v: &Value) -> Value {
    match v {
        Value::Str(t) => Value::Str(text::printable(t, None).into_string()),
        Value::Dict(pairs) => Value::dict(pairs.iter().map(|(k, x)| (text::printable(k, None).into_string(), escaped(x))).collect()),
        Value::List(items) => Value::List(items.iter().map(escaped).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_script::pyjson;

    fn args(json: &str) -> Value {
        pyjson::loads_text(json.as_bytes()).unwrap()
    }

    #[test]
    fn a_boolean_is_read_with_is_true_and_a_path_with_is_not_none() {
        let a = args(r#"{"url":"http://x/","bounce":"false","outside_root":"false","contrast":true,"settle":0,"out":"","film":""}"#);
        let v = shoot(&a).unwrap();
        assert_eq!(v, ["shoot", "http://x/", "--json", "--settle", "0", "--film", "", "--contrast"], "text \"false\" is not true; settle 0 and an empty film are forwarded; an empty out is not");
    }

    /// `mcp_server._record` with the parse and the run replaced by captures: what argv it builds, and what it sets on the namespace after the parse (`bitrate`, raw).
    /// The script the recording was made with (provenance: it needs the retired frozen tree and is never run).
    #[allow(dead_code)]
    const RECORD_PY: &str = r#"
import json, sys, types
from iris import mcp_server
seen = {}
def ns(argv):
    seen["argv"] = list(argv)
    return types.SimpleNamespace()
def capture(fn, space):
    seen["bitrate"] = getattr(space, "bitrate", "UNSET")
    return {}
mcp_server._ns = ns
mcp_server._capture_json = capture
out = {}
for text in json.loads(sys.argv[1]):
    seen.clear()
    try:
        mcp_server._record(json.loads(text))
        out[text] = {"argv": seen["argv"], "bitrate": seen["bitrate"]}
    except Exception as exc:
        out[text] = {"error": "%s: %s" % (type(exc).__name__, exc)}
sys.stdout.write(json.dumps(out))
"#;

    /// `record` against the frozen `_record`, over the shapes a caller sends: every flag, the forms an `is True` and a truthiness read apart, an empty `out`, the `=` forms, a bitrate of every type.
    #[test]
    fn record_builds_the_argv_the_frozen_server_builds_and_hands_the_bitrate_over_raw() {
        let shapes = [
            r#"{"path":"sp.json"}"#,
            r#"{"path":"sp.json","url":"http://x/","out":"","width":800,"height":"600","fps":24.5,"seed":-3,"cursor":"dot"}"#,
            r#"{"path":"sp.json","repo":"app","route":"/a b","out":"--x","bitrate":6000000,"high_profile":true,"color_scheme":"dark","reduced_motion":true}"#,
            r#"{"path":"sp.json","high_profile":"true","reduced_motion":false,"chunked":"yes","stop_on_fail":1,"rehearse":"false","no_direction":[1],"no_allow_all_hosts":0}"#,
            r#"{"path":"sp.json","rehearse":true,"no_direction":true,"no_allow_all_hosts":true,"stop_on_fail":true,"chunked":true}"#,
            r#"{"path":"sp.json","allow_hosts":["a.test",5,"--b"],"allow_internal_hosts":true,"outside_root":true}"#,
            r#"{"path":"sp.json","allow_hosts":"a.test","outside_root":"true"}"#,
            r#"{"path":"sp.json","reduced_motion":"false"}"#,
            r#"{"path":"sp.json","reduced_motion":0}"#,
            r#"{"path":"--rehearse"}"#,
            r#"{"path":"sp.json","bitrate":"fast"}"#,
            r#"{"path":"sp.json","bitrate":true}"#,
            r#"{"path":"sp.json","bitrate":[1,2]}"#,
            r#"{"path":"sp.json","bitrate":null,"out":null,"color_scheme":null}"#,
            r#"{"path":"sp.json","bitrate":1e3}"#,
        ];
        // what the frozen `_record` built for this list (`RECORD_PY`), RECORDED from the frozen tree at the cutover (`tests/data/frozen/mcp_argv_record.json`): no Python runs here. The recording is of THIS
        // list, so a list that changed fails until it is recorded again.
        let recorded = iris_state::json::loads(include_bytes!("../../tests/data/frozen/mcp_argv_record.json")).expect("the recording parses");
        let out = recorded.get("answers").and_then(|a| a.get("list")).and_then(Value::as_str).expect("the recorded answer").as_bytes().to_vec();
        let want = pyjson::loads_text(&out).expect("JSON");
        for shape in shapes {
            let expected = want.get(shape).unwrap_or_else(|| panic!("no answer for {shape}"));
            let given = args(shape);
            match (record(&given), expected.get("error").and_then(Value::as_str)) {
                (Ok(argv), None) => {
                    let python: Vec<String> = match expected.get("argv") {
                        Some(Value::List(l)) => l.iter().map(|v| v.as_str().unwrap_or_default().to_string()).collect(),
                        other => panic!("{other:?}"),
                    };
                    assert_eq!(argv, python, "the argv of {shape}");
                    assert!(!argv.iter().any(|a| a.starts_with("--bitrate")), "bitrate is never in the argv: {shape}");
                    // the raw value the server sets after the parse, absent when it was not given
                    let raw = match expected.get("bitrate") {
                        Some(Value::Str(s)) if s == "UNSET" => None,
                        other => other.cloned(),
                    };
                    assert_eq!(bitrate_of(&given).filter(|v| *v != Value::Null), raw.filter(|v| *v != Value::Null), "the bitrate of {shape}");
                }
                (Err(e), Some(said)) => assert_eq!(format!("{}: {}", e.exc, e.detail), said, "the error of {shape}"),
                (got, want) => panic!("{shape}: ours {got:?}, the frozen server's {want:?}"),
            }
        }
    }

    /// A JSON string literal of `text` (the shapes above carry quotes and no control characters).
    #[test]
    fn a_leading_dash_is_refused_as_a_positional_and_a_flag_shaped_host_is_a_value() {
        assert_eq!(down(&args(r#"{"repo":"--sessions"}"#)).unwrap_err().detail, "repo must not start with '-': it would be read as a flag, not a value (got --sessions)");
        let v = shoot(&args(r#"{"url":"http://x/","allow_hosts":["--allow-all-hosts",5],"allow_internal_hosts":true}"#)).unwrap();
        assert_eq!(&v[3..], ["--allow-host=--allow-all-hosts", "--allow-host=<int>", "--allow-internal-hosts"]);
        assert_eq!(shoot(&args(r#"{"url":"http://x/","allow_hosts":"a.test"}"#)).unwrap()[3], "--allow-host=<not-a-list:str>");
    }

    #[test]
    fn ready_is_closed() {
        assert!(ready(&args(r#"{"ready":[1]}"#)).unwrap_err().detail.starts_with("ready must be an object"));
        assert_eq!(ready(&args(r#"{"ready":{"rol":"x","zzz":1}}"#)).unwrap_err().detail, "ready has unknown key(s) rol, zzz; it takes role, name, nth, text, timeout");
        assert_eq!(ready(&args(r#"{"ready":{}}"#)).unwrap_err().detail, "ready is empty; name a role and name, or a text");
        assert_eq!(ready(&args(r#"{"ready":{"role":"button","name":"Go","timeout":2.5}}"#)).unwrap(), ["--ready-role=button", "--ready-name=Go", "--ready-timeout=2.5"]);
    }

    #[test]
    fn act_is_closed_needs_a_verb_or_steps_and_forwards_the_steps_as_the_pythons_json() {
        assert_eq!(act(&args(r#"{"session":"s1","verb":"click","rol":"button"}"#)).unwrap_err().detail, "iris_act takes no argument rol");
        assert_eq!(act(&args(r#"{"session":"s1"}"#)).unwrap_err().detail, "iris_act needs a `verb` (one act) or `steps` (a list of them)");
        let v = act(&args(r#"{"session":"s1","steps":[{"verb":"click","name":"\u00e9"}]}"#)).unwrap();
        assert_eq!(v, ["act", "--json", "--session", "s1", "--steps=[{\"verb\": \"click\", \"name\": \"\\u00e9\"}]"]);
    }

    #[test]
    fn act_forwards_a_dashed_value_in_the_equals_form_and_marks_what_is_not_text() {
        let v = act(&args(r#"{"session":"s1","verb":"type","role":"textbox","name":"--x","value":"-1","hold":"soon","nth":true,"humanize":true}"#)).unwrap();
        assert_eq!(&v[4..], ["--verb", "type", "--role=textbox", "--name=--x", "--nth=\0bool", "--value=-1", "--humanize", "--hold=\0not-number:str"]);
        let w = act(&args(r#"{"session":"s1","verb":"click","role":7}"#)).unwrap();
        assert!(w.contains(&"--role=\0not-text:int".to_string()), "{w:?}");
    }

    #[test]
    fn upload_wants_a_list_of_path_strings_and_forwards_each_as_a_value() {
        assert_eq!(upload(&args(r#"{"session":"s1","ref":"e1","paths":"a.txt"}"#)).unwrap_err().detail, "iris_upload `paths` must be a list of path strings");
        assert_eq!(upload(&args(r#"{"session":"s1","ref":"e1","paths":["a",3]}"#)).unwrap_err().detail, "iris_upload `paths` must be a list of path strings");
        assert_eq!(upload(&args(r#"{"session":"s1","ref":"e1","paths":["-a.txt","b"]}"#)).unwrap(), ["upload", "--json", "--session=s1", "--ref=e1", "--path=-a.txt", "--path=b"]);
    }

    #[test]
    fn flow_names_the_action_and_the_path_and_refuses_a_flag_shaped_one() {
        assert_eq!(flow(&args(r#"{"session":"s1","action":"run","path":"a.json","route":"/x"}"#)).unwrap(), ["flow", "run", "a.json", "--json", "--session", "s1", "--route=/x"]);
        assert!(flow(&args(r#"{"session":"s1","action":"run","path":"--out"}"#)).is_err());
    }

    #[test]
    fn a_listing_is_escaped_in_keys_and_values() {
        let v = escaped(&args(r#"{"a\nb":["x\u001by"]}"#));
        assert_eq!(v, args(r#"{"a\\nb":["x\\x1by"]}"#));
    }
}
