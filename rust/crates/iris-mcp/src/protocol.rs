//! The JSON-RPC layer, both protocol eras (`mcp_server.handle`, `_answer`, `_answer_message`).
//!
//! The ERA is the per-request modern `_meta` key `io.modelcontextprotocol/protocolVersion` and nothing else, and it is the VALUE that decides: a `_meta` naming a
//! legacy revision is refused with `-32022` and is never served `ttlMs` or `cacheScope`. Only a MODERN result is decorated (`resultType: "complete"`), so a
//! legacy client gets exactly the bytes it got before the second era shipped; `initialize` is answered WITHOUT the decoration whatever the `_meta` says, because it
//! is the one method the modern revision deleted. Both eras are live (Claude Code sends the key only while its negotiation flag is on, which is intermittent).
//!
//! `handle` is pure: a message in, what is due out. A `tools/call` is not answered here (it needs a task, a gate and a backend): [`Handled::Call`] hands it to the
//! server with the era decided.

use iris_script::pyrepr;
use iris_verdict::{text, Value};

use crate::table::Table;
use crate::wire::{self, error_envelope};

pub const SERVER_NAME: &str = "iris";
/// The version this build answers with. It names the build that answered, so it differs from the frozen Python's `0.3.0.dev0` (C-19, the `iris-version` entry of
/// the allowed-differences file covers `messages[*].result.serverInfo.version`).
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROTOCOL_VERSION: &str = "2025-06-18";
pub const MODERN_PROTOCOLS: [&str; 1] = ["2026-07-28"];
pub const LEGACY_PROTOCOLS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
pub const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
pub const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";
pub const LIST_TTL_MS: i64 = 3_600_000;
pub const LIST_CACHE_SCOPE: &str = "public";

pub const INTERNAL_ERROR: i64 = -32603;
pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;

pub const NOT_UTF8: &str = "invalid request: the input was not valid UTF-8 text, so iris did not run it (it would have run on altered arguments); resend it as UTF-8";

const INSTRUCTIONS: &str = "Verify a visual change by running the app and looking at it. iris_verify takes a known repo and route, iris_shoot any URL. It never reports a false green: unverified is not a pass, and a tool that spawns a browser or writes a PNG claims no readOnlyHint.";

/// A `tools/call` that is due an answer: the id, the params as sent, and the era.
#[derive(Debug, Clone)]
pub struct CallReq {
    pub id: Value,
    pub params: Value,
    pub modern: bool,
}

/// What a message is due.
#[derive(Debug)]
pub enum Handled {
    /// Nothing (a notification, or a message that is not one).
    Nothing,
    /// One reply envelope.
    Reply(Value),
    /// A tool call, for the server to run.
    Call(CallReq),
    /// One reply envelope to a `tools/call` request that never reached a tool (a legacy revision in its `_meta`, `-32022`): answered like [`Handled::Reply`], and it is an
    /// answered tool call, so the server stamps it (C-17: one line per answered `tools/call`, which is also what the harness counts).
    CallRefused(Value),
}

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

fn kv(pairs: Vec<(&str, Value)>) -> Value {
    Value::dict(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

/// `msg.get("id")` as the Python reads it: an absent id and a `null` id are both `None`.
#[must_use]
pub fn id_of(msg: &Value) -> Option<Value> {
    match msg.get("id") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.clone()),
    }
}

/// `_requested_version`: the modern per-request version, or `None` for a legacy request. Everything wrong-typed reads as legacy.
fn requested_version(params: Option<&Value>) -> Option<String> {
    let meta = params?.get("_meta")?;
    match meta {
        Value::Dict(_) => meta.get(META_VERSION).and_then(Value::as_str).map(str::to_string),
        _ => None,
    }
}

/// `_unsupported_version`: UnsupportedProtocolVersionError, code and payload as the spec gives them.
fn unsupported_version(mid: &Value, requested: &str) -> Value {
    kv(vec![
        ("jsonrpc", s("2.0")),
        ("id", mid.clone()),
        (
            "error",
            kv(vec![
                ("code", Value::Int(-32022)),
                ("message", s("Unsupported protocol version")),
                ("data", kv(vec![("supported", Value::List(MODERN_PROTOCOLS.iter().map(|v| s(v)).collect())), ("requested", s(requested))])),
            ]),
        ),
    ])
}

/// `_discover_result`: "I am modern, stay modern".
fn discover_result() -> Value {
    kv(vec![
        ("resultType", s("complete")),
        ("supportedVersions", Value::List(MODERN_PROTOCOLS.iter().map(|v| s(v)).collect())),
        ("capabilities", kv(vec![("tools", Value::Dict(Vec::new()))])),
        ("_meta", kv(vec![(META_SERVER_INFO, kv(vec![("name", s(SERVER_NAME)), ("version", s(SERVER_VERSION))]))])),
        ("instructions", s(INSTRUCTIONS)),
        ("ttlMs", Value::Int(LIST_TTL_MS)),
        ("cacheScope", s(LIST_CACHE_SCOPE)),
    ])
}

/// A result in its envelope, decorated for the era (`handle.reply`): `resultType` is set only when the request was modern, and never over one the result carries.
#[must_use]
pub fn reply(mid: &Value, mut result: Value, modern: bool) -> Value {
    if modern && result.get("resultType").is_none() {
        result.insert("resultType", s("complete"));
    }
    kv(vec![("jsonrpc", s("2.0")), ("id", mid.clone()), ("result", result)])
}

/// `handle(msg)`.
#[must_use]
pub fn handle(msg: &Value, table: &Table) -> Handled {
    if !matches!(msg, Value::Dict(_)) {
        return Handled::Nothing;
    }
    let method = msg.get("method");
    let mid = id_of(msg);

    let version = requested_version(msg.get("params"));
    let modern = version.as_deref().is_some_and(|v| MODERN_PROTOCOLS.contains(&v));
    if let Some(v) = &version {
        if !modern {
            // a notification gets no reply even when it is unserviceable
            return match &mid {
                Some(id) if matches!(method, Some(Value::Str(m)) if m == "tools/call") => Handled::CallRefused(unsupported_version(id, v)),
                Some(id) => Handled::Reply(unsupported_version(id, v)),
                None => Handled::Nothing,
            };
        }
    }
    let name = match method {
        Some(Value::Str(m)) => m.as_str(),
        _ => "",
    };
    let answer = |result: Value| match &mid {
        Some(id) => Handled::Reply(reply(id, result, modern)),
        // the Python builds `{"jsonrpc", "id": None, ...}` here, and `_answer_message` hands it back as the reply: an id-less request to a real method
        // is answered with a null id. Mirrored below, where `mid` is `None`.
        None => Handled::Reply(reply(&Value::Null, result, modern)),
    };
    match name {
        "server/discover" => answer(discover_result()),
        "initialize" => {
            // LEGACY_PROTOCOLS, never MODERN: answered WITHOUT `reply()`, so the result is never decorated even under modern `_meta`
            let asked = msg.get("params").and_then(|p| p.get("protocolVersion")).and_then(Value::as_str);
            let version = match asked {
                Some(v) if LEGACY_PROTOCOLS.contains(&v) => v,
                _ => PROTOCOL_VERSION,
            };
            let result = kv(vec![
                ("protocolVersion", s(version)),
                ("capabilities", kv(vec![("tools", Value::Dict(Vec::new()))])),
                ("serverInfo", kv(vec![("name", s(SERVER_NAME)), ("version", s(SERVER_VERSION))])),
            ]);
            Handled::Reply(kv(vec![("jsonrpc", s("2.0")), ("id", mid.clone().unwrap_or(Value::Null)), ("result", result)]))
        }
        "notifications/initialized" => Handled::Nothing,
        "ping" => answer(Value::Dict(Vec::new())),
        "tools/list" => {
            let mut pairs = vec![("tools", table.list())];
            if modern {
                pairs.push(("ttlMs", Value::Int(LIST_TTL_MS)));
                pairs.push(("cacheScope", s(LIST_CACHE_SCOPE)));
            }
            answer(kv(pairs))
        }
        "tools/call" => match mid {
            // a tools/call with no id is a notification: no response is due, AND the tool must not run for effect either
            None => Handled::Nothing,
            Some(id) => Handled::Call(CallReq { id, params: msg.get("params").cloned().unwrap_or(Value::Null), modern }),
        },
        _ => match mid {
            None => Handled::Nothing,
            Some(id) => {
                let shown = match method {
                    Some(Value::Str(m)) => m.clone(),
                    Some(other) => pyrepr::str_of(other),
                    None => "None".to_string(),
                };
                Handled::Reply(error_envelope(&id, -32601, &format!("method not found: {shown}")))
            }
        },
    }
}

/// `_answer_message`: one parsed message to what it is due. NEVER panics on any input.
#[must_use]
pub fn answer_message(msg: &Value, table: &Table) -> Handled {
    if !matches!(msg, Value::Dict(_)) {
        return Handled::Reply(error_envelope(&Value::Null, INVALID_REQUEST, "invalid request: a message must be a JSON object"));
    }
    let mid = id_of(msg);
    if wire::has_lone_surrogate(msg) {
        // the bytes were not UTF-8 (or the JSON spelled a lone surrogate): refused whole, nothing runs; the id is echoed only when it is itself clean
        return match mid {
            None => Handled::Nothing,
            Some(id) => {
                let echoed = if wire::has_lone_surrogate(&id) { Value::Null } else { id };
                Handled::Reply(error_envelope(&echoed, INVALID_REQUEST, NOT_UTF8))
            }
        };
    }
    let handled = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle(msg, table))) {
        Ok(h) => h,
        Err(_) => {
            return match mid {
                None => Handled::Nothing,
                Some(id) => Handled::Reply(error_envelope(
                    &id,
                    INTERNAL_ERROR,
                    "internal error: handling the request raised panic. iris does not return the exception's detail; the server is still running",
                )),
            };
        }
    };
    if let (Handled::Nothing, Some(id)) = (&handled, &mid) {
        // `handle` answers None for a notification, and `notifications/initialized` whatever id it carries; a message WITH an id is a request: it is answered
        let method = match msg.get("method") {
            Some(Value::Str(m)) => m.clone(),
            _ => String::new(),
        };
        if method != "tools/call" {
            return Handled::Reply(error_envelope(
                id,
                INVALID_REQUEST,
                &format!("invalid request: {} is a notification and takes no id", text::printable(&method, Some(80)).as_str()),
            ));
        }
    }
    handled
}

/// What the reader does with one line: the line is a batch or a message.
pub enum Line {
    /// Nothing is due.
    Nothing,
    /// A single reply, an error envelope or a result.
    Reply(Value),
    /// One message, its reply possibly a tool call.
    One(Handled),
    /// A batch (`protocol 2025-03-26`): each member is answered by its own id; the reply is the list of what was answered.
    Batch(Vec<Handled>),
}

/// `_answer(line)` without the tool calls: parse, and sort what the line is.
#[must_use]
pub fn answer_line(raw: &[u8], table: &Table) -> Line {
    let parsed = match wire::parse_line(raw) {
        Ok(v) => v,
        Err(_) => {
            return Line::Reply(error_envelope(&Value::Null, PARSE_ERROR, "parse error: the line is not JSON iris can read (invalid, or nested too deeply)"));
        }
    };
    match parsed {
        Value::List(members) => {
            if members.is_empty() {
                return Line::Reply(error_envelope(&Value::Null, INVALID_REQUEST, "invalid request: an empty batch has nothing to answer"));
            }
            Line::Batch(members.iter().map(|m| answer_message(m, table)).collect())
        }
        other => Line::One(answer_message(&other, table)),
    }
}

/// `_cancel_target`: the request id a `notifications/cancelled` line names, or `None` for any other line. A line that carries an `id` is a REQUEST, never a cancel.
#[must_use]
pub fn cancel_target(msg: &Value) -> Option<Value> {
    if msg.get("method").and_then(Value::as_str) != Some("notifications/cancelled") || msg.get("id").is_some() {
        return None;
    }
    match msg.get("params")?.get("requestId")? {
        v @ (Value::Int(_) | Value::Str(_)) => Some(v.clone()),
        _ => None,
    }
}
