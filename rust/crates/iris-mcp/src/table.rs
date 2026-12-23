//! The tool table: the 28 descriptors `tools/list` sends, as CONSTANT DATA (SPEC I-10, "the tool table is constant data").
//!
//! `data/tools.json` is written by `conformance/tools/gen_mcp_tools.py` from the frozen Python's own `mcp_server.TOOLS` (after its target-policy sentence and its
//! `ENUMS` and `LIMITS` were applied), so a description is the Python's text byte for byte and a schema is its schema. `tests/table.rs` holds it to the pinned
//! schema hash of `tests/test_mcp_diet.py` and to the five-tool read-only set of `conformance/contract/mcp.json`, in both directions: a tool that changes
//! anything claims nothing (I-10), and `readOnlyHint` is widened by measurement only.
//!
//! It also does what `mcp_server._dispatch` does before a tool runs: the checks that need only the table (the name, the required arguments, the closed
//! vocabularies), with the Python's own sentences.

use std::sync::OnceLock;

use iris_script::pyrepr;
use iris_script::pyjson;
use iris_verdict::{pystr, text, Value};

/// The constant data, as the file holds it.
const TOOLS_JSON: &str = include_str!("../data/tools.json");

/// One tool of the table.
#[derive(Debug)]
pub struct Tool {
    pub name: String,
    /// The descriptor exactly as `tools/list` sends it.
    pub descriptor: Value,
    /// `inputSchema.required`, in order.
    pub required: Vec<String>,
    /// `(property, allowed)` for each property whose schema carries an `enum`.
    pub enums: Vec<(String, Vec<String>)>,
    /// Does the descriptor carry `annotations.readOnlyHint: true`?
    pub read_only: bool,
}

/// The whole table.
#[derive(Debug)]
pub struct Table {
    pub tools: Vec<Tool>,
}

/// The table, parsed once.
#[must_use]
pub fn table() -> &'static Table {
    static T: OnceLock<Table> = OnceLock::new();
    T.get_or_init(|| Table::parse(TOOLS_JSON).expect("data/tools.json is the tool table and parses"))
}

impl Table {
    /// Read a table from the generator's JSON.
    ///
    /// # Errors
    /// A document that is not a list of tool descriptors.
    pub fn parse(json: &str) -> Result<Table, String> {
        let doc = pyjson::loads_text(json.as_bytes()).map_err(|e| format!("{e:?}"))?;
        let Value::List(items) = doc else { return Err("the table is not a list".to_string()) };
        let mut tools = Vec::new();
        for item in items {
            let name = item.get("name").and_then(Value::as_str).ok_or("a tool has no name")?.to_string();
            let schema = item.get("inputSchema").ok_or("a tool has no inputSchema")?;
            let required = match schema.get("required") {
                Some(Value::List(r)) => r.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
                _ => Vec::new(),
            };
            let mut enums = Vec::new();
            if let Some(Value::Dict(props)) = schema.get("properties") {
                for (prop, def) in props {
                    if let Some(Value::List(allowed)) = def.get("enum") {
                        enums.push((prop.clone(), allowed.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()));
                    }
                }
            }
            let read_only = matches!(item.get("annotations").and_then(|a| a.get("readOnlyHint")), Some(Value::Bool(true)));
            tools.push(Tool { name, descriptor: item, required, enums, read_only });
        }
        Ok(Table { tools })
    }

    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Tool> {
        self.tools.iter().find(|t| t.name == name)
    }

    /// `_claims_read_only`: does this tool advertise `readOnlyHint`? The annotation is the claim, so it is the source.
    #[must_use]
    pub fn claims_read_only(&self, name: &str) -> bool {
        self.get(name).is_some_and(|t| t.read_only)
    }

    /// The `tools` member of a `tools/list` result: the descriptors in the Python's order.
    #[must_use]
    pub fn list(&self) -> Value {
        Value::List(self.tools.iter().map(|t| t.descriptor.clone()).collect())
    }

    /// The names of the tools that claim `readOnlyHint`, in table order.
    #[must_use]
    pub fn read_only_names(&self) -> Vec<&str> {
        self.tools.iter().filter(|t| t.read_only).map(|t| t.name.as_str()).collect()
    }

    /// `sorted(TOOL_IMPL)`, joined as the unknown-tool sentence joins it.
    fn known(&self) -> String {
        let mut names: Vec<&str> = self.tools.iter().map(|t| t.name.as_str()).collect();
        names.sort_unstable();
        names.join(", ")
    }
}

/// A call that passed the table's checks: the tool and its arguments (an object).
#[derive(Debug)]
pub struct Checked<'a> {
    pub tool: &'a Tool,
    pub args: Value,
}

/// `mcp_server._dispatch`'s checks before a tool runs. `Err` is the tool error's sentence (the result is `isError`, never a JSON-RPC error).
///
/// # Errors
/// The sentence of the first check that failed.
pub fn check_call<'a>(table: &'a Table, params: &Value) -> Result<Checked<'a>, String> {
    let Value::Dict(_) = params else { return Err("params must be an object".to_string()) };
    let name = params.get("name");
    // `args = params.get("arguments") or {}`: every falsy value is the empty object
    let args = match params.get("arguments") {
        None | Some(Value::Null | Value::Bool(false) | Value::Int(0)) => Value::Dict(Vec::new()),
        Some(Value::Str(s)) if s.is_empty() => Value::Dict(Vec::new()),
        Some(Value::List(l)) if l.is_empty() => Value::Dict(Vec::new()),
        Some(Value::Float(f)) if *f == 0.0 => Value::Dict(Vec::new()),
        Some(d @ Value::Dict(_)) => d.clone(),
        Some(_) => return Err("arguments must be an object".to_string()),
    };
    match name {
        Some(Value::Str(_) | Value::Null) | None => {}
        Some(other) => return Err(format!("name must be a string, got {}", pyrepr::type_name(other))),
    }
    let given = match name {
        Some(Value::Str(s)) => Some(s.as_str()),
        _ => None,
    };
    let Some(tool) = given.and_then(|n| table.get(n)) else {
        let shown = match given {
            Some(s) => pystr::str_repr(s),
            None => "None".to_string(),
        };
        return Err(format!("unknown tool {shown}; known: {}", table.known()));
    };
    for req in &tool.required {
        if args.get(req).is_none() {
            return Err(format!("{} requires argument {}", tool.name, pystr::str_repr(req)));
        }
    }
    if let Value::Dict(pairs) = &args {
        for (prop, value) in pairs {
            let Some((_, allowed)) = tool.enums.iter().find(|(p, _)| p == prop) else { continue };
            let ok = matches!(value, Value::Str(s) if allowed.iter().any(|a| a == s));
            if !ok {
                let shown = text::printable(&pyrepr::str_of(value), Some(40));
                return Err(format!(
                    "{}: {} is not a known {prop} (the vocabulary is closed); choose one of: {}",
                    tool.name,
                    pystr::str_repr(shown.as_str()),
                    allowed.join(", ")
                ));
            }
        }
    }
    Ok(Checked { tool, args })
}
