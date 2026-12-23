//! `iris/hostlist.py`: the per-call host allowlist validator, one for every door that accepts a list (a profile file's
//! `allow_hosts`, and the recorded list a session listing re-validates).
//!
//! Validated POSITIVELY: a bare hostname or `*.` and a suffix of at least two labels, lowercased; everything else refused by name
//! (a scheme, a path, a port, user information, a literal address in any spelling, a wildcard over a shared suffix, a cloud
//! metadata name, a rebinding service, an internal name without the second opt-in).
//!
//! ONE KNOWN GAP, stricter than the Python and in the safe direction: a name with non-ASCII characters is refused ("give the
//! punycode spelling") where the Python maps it to punycode with IDNA 2003 (`str.encode("idna")`, which needs nameprep tables this
//! port does not carry yet). A profile file that holds one is listed as invalid by Rust and loaded by Python. Recorded session
//! lists are already punycode, so a listing is not affected.

use iris_verdict::pystr;
use iris_verdict::text;
use iris_verdict::Value;

pub const STATE: &str = "refused:allow-host";
pub const MAX_ENTRIES: usize = 16;
pub const MAX_LENGTH: usize = 253;

const SHARED_SUFFIXES: &str = "
co.uk org.uk ac.uk gov.uk me.uk ltd.uk plc.uk net.uk sch.uk nhs.uk police.uk
com.au net.au org.au edu.au gov.au asn.au id.au co.nz org.nz net.nz ac.nz govt.nz school.nz
co.jp ne.jp or.jp ac.jp go.jp ad.jp ed.jp gr.jp lg.jp co.kr or.kr ne.kr go.kr ac.kr
co.in net.in org.in ac.in gov.in res.in com.br net.br org.br gov.br edu.br com.cn net.cn org.cn
gov.cn edu.cn com.mx org.mx gob.mx com.ar gob.ar com.tr org.tr net.tr com.sg com.hk org.hk
com.tw org.tw com.my co.za org.za co.id co.il org.il com.ua com.pl com.ru com.sa com.eg com.ng
co.th in.th ac.th com.vn com.ph com.pk com.co com.pe com.ve com.uy com.ec co.ke co.tz co.ug
github.io gitlab.io githubusercontent.com bitbucket.io herokuapp.com herokussl.com appspot.com
blogspot.com wordpress.com weebly.com wixsite.com squarespace.com webflow.io carrd.co
cloudfront.net amazonaws.com s3.amazonaws.com compute.amazonaws.com compute-1.amazonaws.com
elb.amazonaws.com elasticbeanstalk.com awsapprunner.com amplifyapp.com execute-api.amazonaws.com
azurewebsites.net azureedge.net azurefd.net blob.core.windows.net core.windows.net windows.net
cloudapp.net cloudapp.azure.com trafficmanager.net azurestaticapps.net azure-api.net
netlify.app netlify.com vercel.app vercel.dev now.sh pages.dev workers.dev web.app
firebaseapp.com firebaseio.com cloudfunctions.net run.app a.run.app web.val.run fly.dev
onrender.com railway.app up.railway.app glitch.me repl.co replit.app replit.dev stackblitz.io
codesandbox.io csb.app surge.sh render.com deno.dev deno.net netlify.live pythonanywhere.com
ngrok.io ngrok.app ngrok.dev ngrok-free.app ngrok-free.dev ngrok.pizza trycloudflare.com
loca.lt localtunnel.me serveo.net localhost.run lhr.life tunnelto.dev pagekite.me
r2.dev supabase.co supabase.in neon.tech turso.io upstash.io planetscale.com
duckdns.org no-ip.com no-ip.org no-ip.biz ddns.net dyndns.org dyndns.com dyndns.biz hopto.org
zapto.org sytes.net servebeer.com serveftp.com servegame.com myftp.org myvnc.com afraid.org
freedns.afraid.org dynu.net dynu.com changeip.com 000webhostapp.com infinityfreeapp.com
myshopify.com shopifycloud.com bigcartel.com tumblr.com notion.site notion.so
digitaloceanspaces.com ondigitalocean.app scw.cloud linodeobjects.com vultrobjects.com
backblazeb2.com wasabisys.com herokudns.com oraclecloud.com oraclecloudapps.com
cloudflare-ipfs.com ipfs.io dweb.link on.fleek.co fleek.co
";

const REBINDING: &str = "
nip.io sslip.io xip.io xip.name nip.direct localtest.me lvh.me traefik.me local.gd lacolhost.com
vcap.me localho.st lcl.host rbndr.us rebind.it rebind.network 1u.ms localdev.me
";

const INTERNAL_SUFFIXES: &[&str] =
    &["localhost", "local", "internal", "lan", "home.arpa", "localdomain", "corp", "intranet", "home", "private", "svc", "arpa"];

const BLANKET: &str = "that would match every host. The only blanket escape is --allow-all-hosts (allow_all_hosts: true), which is named in the verdict; a per-call list is for hosts the page needs";

/// A refused list: `str(exc)`, which starts with the state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostListError(pub String);

impl std::fmt::Display for HostListError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn shown(raw: &str) -> String {
    text::printable(raw, Some(40)).into_string()
}

fn refuse<T>(raw: &str, why: &str) -> Result<T, HostListError> {
    Err(HostListError(format!("{STATE}: allow-host {} is refused: {why}", shown(raw))))
}

/// `Python type name` of a JSON value, for the refusals that name one.
fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Int(_) | Value::BigInt(_) => "int",
        Value::Float(_) => "float",
        Value::Str(_) => "str",
        Value::List(_) => "list",
        Value::Dict(_) => "dict",
    }
}

fn is_ascii_hex(c: char) -> bool {
    c.is_ascii_digit() || ('a'..='f').contains(&c)
}

/// `_LABEL`: `[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?` over the whole label.
fn is_label(label: &str) -> bool {
    let b = label.as_bytes();
    if b.is_empty() || b.len() > 63 {
        return false;
    }
    let edge = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_';
    let mid = |c: u8| edge(c) || c == b'-';
    edge(b[0]) && edge(b[b.len() - 1]) && b.iter().all(|&c| mid(c))
}

/// `socket.inet_aton`'s answer to "is this in 169.254.0.0/16". `inet_aton` accepts one to four dotted parts, each decimal, octal
/// (`0` prefix) or hex (`0x`), the last filling the remaining bytes.
fn ipv4_link_local(body: &str) -> bool {
    let parts: Vec<&str> = body.split('.').collect();
    if parts.is_empty() || parts.len() > 4 || parts.iter().any(|p| p.is_empty()) {
        return false;
    }
    let mut nums: Vec<u64> = Vec::new();
    for p in &parts {
        let (digits, radix) = if let Some(h) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            (h, 16)
        } else if p.len() > 1 && p.starts_with('0') {
            (&p[1..], 8)
        } else {
            (*p, 10)
        };
        let digits = if digits.is_empty() && radix == 16 { "0" } else { digits };
        match u64::from_str_radix(digits, radix) {
            Ok(n) => nums.push(n),
            Err(_) => return false,
        }
    }
    let last = nums.len() - 1;
    let mut addr: u64 = 0;
    for (i, n) in nums.iter().enumerate() {
        if i < last {
            if *n > 255 {
                return false;
            }
            addr |= n << (8 * (3 - i));
        } else {
            let room = 8 * (4 - last as u32);
            if room < 64 && *n >= (1u64 << room) {
                return false;
            }
            addr |= n;
        }
    }
    (addr >> 16) == 0xA9FE
}

fn literal_why(body: &str) -> &'static str {
    let inner = body.trim_matches(|c| c == '[' || c == ']');
    let low = inner.to_lowercase();
    let mut linked = if low.starts_with("::ffff:") && inner.contains('.') { ipv4_link_local(inner.rsplit(':').next().unwrap_or("")) } else { ipv4_link_local(inner) };
    if !linked && inner.contains(':') && low.starts_with("::ffff:") && !low.contains('.') {
        if let Some((hi, _lo)) = low[7..].split_once(':') {
            linked = u64::from_str_radix(hi, 16).is_ok_and(|n| n == 0xA9FE);
        }
    }
    if linked {
        "an IP literal in the link-local range 169.254.0.0/16 (the cloud metadata address); never allowed"
    } else {
        "an IP literal; give the hostname the page asks for"
    }
}

/// `is_internal`: does a NORMALISED entry name this machine or a private network?
#[must_use]
pub fn is_internal(entry: &str) -> bool {
    let body = entry.strip_prefix("*.").unwrap_or(entry);
    if body.is_empty() {
        return false;
    }
    if !body.contains('.') {
        return true;
    }
    INTERNAL_SUFFIXES.iter().any(|suf| body == *suf || body.ends_with(&format!(".{suf}")))
}

fn under(body: &str, names: &str) -> bool {
    names.split_whitespace().any(|n| body == n || body.ends_with(&format!(".{n}")))
}

fn amazon_label_chars(s: &str, extra: &[char]) -> bool {
    s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || extra.contains(&c))
}

fn shared_pattern(body: &str) -> bool {
    // ^s3[a-z0-9.-]*\.amazonaws\.com\Z
    if let Some(rest) = body.strip_prefix("s3") {
        if let Some(mid) = rest.strip_suffix(".amazonaws.com") {
            if amazon_label_chars(mid, &['.']) {
                return true;
            }
        }
    }
    // ^(?:[a-z0-9-]+\.)?compute(?:-1)?\.amazonaws\.com\Z  and  ^(?:[a-z0-9-]+\.)?elb\.amazonaws\.com\Z
    for core in ["compute.amazonaws.com", "compute-1.amazonaws.com", "elb.amazonaws.com"] {
        if body == core {
            return true;
        }
        if let Some(prefix) = body.strip_suffix(&format!(".{core}")) {
            if !prefix.is_empty() && amazon_label_chars(prefix, &[]) {
                return true;
            }
        }
    }
    // ^[a-z]{2}(?:-[a-z]+)+-[0-9]+\.amazonaws\.com\Z
    if let Some(head) = body.strip_suffix(".amazonaws.com") {
        let parts: Vec<&str> = head.split('-').collect();
        if parts.len() >= 3
            && parts[0].len() == 2
            && parts[0].chars().all(|c| c.is_ascii_lowercase())
            && parts[1..parts.len() - 1].iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_lowercase()))
            && parts.last().is_some_and(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        {
            return true;
        }
        // ^(?:execute-api|lambda-url|apprunner)\.[a-z0-9-]+\.amazonaws\.com\Z
        for svc in ["execute-api", "lambda-url", "apprunner"] {
            if let Some(region) = head.strip_prefix(&format!("{svc}.")) {
                if !region.is_empty() && amazon_label_chars(region, &[]) {
                    return true;
                }
            }
        }
    }
    // ^[a-z]{2,3}\.[a-z]{2}\Z
    if let Some((a, b)) = body.split_once('.') {
        if (2..=3).contains(&a.len()) && a.chars().all(|c| c.is_ascii_lowercase()) && b.len() == 2 && b.chars().all(|c| c.is_ascii_lowercase()) {
            return true;
        }
    }
    false
}

fn is_shared_suffix(body: &str) -> bool {
    SHARED_SUFFIXES.split_whitespace().any(|s| s == body) || shared_pattern(body)
}

/// `^<(not-a-list:)?([A-Za-z_][A-Za-z0-9_]{0,30})>\Z`: (is the list form, the type name).
fn placeholder(raw: &str) -> Option<(bool, &str)> {
    let inner = raw.strip_prefix('<')?.strip_suffix('>')?;
    let (list, name) = match inner.strip_prefix("not-a-list:") {
        Some(n) => (true, n),
        None => (false, inner),
    };
    let b = name.as_bytes();
    let ok = !b.is_empty() && b.len() <= 31 && (b[0].is_ascii_alphabetic() || b[0] == b'_') && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_');
    ok.then_some((list, name))
}

fn one(raw: &Value, allow_internal: bool) -> Result<String, HostListError> {
    let Value::Str(raw) = raw else {
        let shown_type = format!("<{}>", type_name(raw));
        return Err(HostListError(format!("{STATE}: allow-host {shown_type} is refused: an entry must be text")));
    };
    let raw = raw.as_str();
    if let Some((list_form, kind)) = placeholder(raw) {
        if list_form {
            return refuse(raw, &format!("allow_hosts must be a list of hostnames, not {kind} (a string would be read character by character)"));
        }
        return refuse(raw, &format!("an entry must be text, not {kind}"));
    }
    if raw.is_empty() {
        return refuse(raw, "an empty entry");
    }
    if pystr::len(raw) > MAX_LENGTH {
        let head: String = raw.chars().take(40).collect();
        return refuse(&head, &format!("longer than {MAX_LENGTH} characters"));
    }
    if raw.chars().any(pystr::is_space) || text::printable(raw, None).as_str() != raw {
        return refuse(raw, "whitespace, a control character or a NUL");
    }
    if raw == "*" {
        return refuse(raw, BLANKET);
    }
    if raw.contains(',') {
        return refuse(raw, "a comma is the resolver rule's clause separator");
    }
    if raw.contains("://") {
        return refuse(raw, "a scheme; give the bare hostname");
    }
    if raw.contains('@') {
        return refuse(raw, "user information; give the bare hostname");
    }
    if raw.contains('/') || raw.contains('\\') {
        return refuse(raw, "a path; give the bare hostname");
    }
    if raw.starts_with('[') || raw.matches(':').count() > 1 {
        return refuse(raw, literal_why(raw.strip_prefix("*.").unwrap_or(raw)));
    }
    if raw.contains(':') {
        return refuse(raw, "a port; the rule matches hostnames only");
    }
    if raw.contains('?') || raw.contains('#') || raw.contains('%') {
        return refuse(raw, "a query, fragment, escape or match character");
    }
    let wildcard = raw.starts_with("*.");
    let mut body = raw.strip_prefix("*.").unwrap_or(raw).to_string();
    if body.contains('*') {
        return refuse(raw, "a `*` anywhere but one leading `*.` would match every host or none");
    }
    if body.is_empty() || body.starts_with('.') || body.ends_with('.') || body.contains("..") {
        return refuse(raw, "a leading, trailing or empty label");
    }
    if !body.is_ascii() {
        for label in body.split(['.', '\u{3002}', '\u{ff0e}', '\u{ff61}']) {
            if !label.is_ascii() && label.chars().any(|c| matches!(c, '\u{df}' | '\u{3c2}' | '\u{200c}' | '\u{200d}')) {
                return refuse(raw, "a label with a character IDNA 2003 and Chrome map differently (sharp s, final sigma, zero-width joiner or non-joiner); give the punycode (xn--...) spelling");
            }
        }
        return refuse(raw, "a name with non-ASCII characters; this iris reads only the punycode (xn--...) spelling");
    }
    body = body.to_lowercase();
    if body.len() > MAX_LENGTH {
        return refuse(raw, "a name that does not map to a valid ASCII hostname");
    }
    let labels: Vec<&str> = body.split('.').collect();
    let last = labels[labels.len() - 1];
    let all_digits = !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit());
    let hex_number = last.strip_prefix("0x").is_some_and(|h| h.chars().all(is_ascii_hex));
    if all_digits || hex_number {
        return refuse(raw, literal_why(&body));
    }
    for label in &labels {
        if !is_label(label) {
            return refuse(raw, "not a hostname (letters, digits, hyphen and underscore, 1 to 63 characters a label)");
        }
    }
    if wildcard && labels.len() < 2 {
        return refuse(raw, &format!("a wildcard over a bare top-level domain; {BLANKET}"));
    }
    if labels.iter().any(|l| *l == "metadata" || *l == "instance-data") {
        return refuse(raw, "a cloud instance-metadata name; never allowed, with or without --allow-internal-hosts (the metadata service hands out credentials)");
    }
    if under(&body, REBINDING) {
        return refuse(raw, "a DNS-rebinding or wildcard-to-IP service: the name encodes the address, so the page would choose where it connects; never allowed");
    }
    if wildcard && is_shared_suffix(&body) {
        return refuse(raw, &format!("a wildcard over a shared or public suffix ({body}): it would allow every tenant; list the exact hosts, or use --allow-all-hosts"));
    }
    if is_internal(&body) && !allow_internal {
        return refuse(raw, "an internal name: the page could reach services on this machine or network under it. If that is what you want, add --allow-internal-hosts (allow_internal_hosts: true)");
    }
    Ok(if wildcard { format!("*.{body}") } else { body })
}

/// `check`: the normalised list for a JSON value (`Null` is `()`), or the refusal. `limit` is the entry ceiling (`None`: none).
pub fn check(value: &Value, allow_internal: bool, limit: Option<usize>) -> Result<Vec<String>, HostListError> {
    match value {
        Value::Null => Ok(Vec::new()),
        Value::List(items) => {
            if let Some(max) = limit {
                if items.len() > max {
                    return Err(HostListError(format!("{STATE}: {} allow-host entries, at most {max} are allowed", items.len())));
                }
            }
            let mut out: Vec<String> = Vec::new();
            for raw in items {
                let entry = one(raw, allow_internal)?;
                if !out.contains(&entry) {
                    out.push(entry);
                }
            }
            Ok(out)
        }
        other => Err(HostListError(format!(
            "{STATE}: allow_hosts must be a list of hostnames, not {} (a string would be read character by character)",
            type_name(other)
        ))),
    }
}

/// `isolation`: `off`, `widened-to-internal`, `widened` or `default`.
#[must_use]
pub fn isolation(call_hosts: &[String], blackhole: bool) -> &'static str {
    if !blackhole {
        return "off";
    }
    if call_hosts.is_empty() {
        return "default";
    }
    if call_hosts.iter().any(|h| is_internal(h)) { "widened-to-internal" } else { "widened" }
}

/// `merge`: the union of already-validated lists, order kept and duplicates dropped.
#[must_use]
pub fn merge(lists: &[&[String]]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for hosts in lists {
        for host in *hosts {
            if !out.contains(host) {
                out.push(host.clone());
            }
        }
    }
    out
}

/// `say`: a list as a sentence names it (the entries are validated, so they are plain ASCII).
#[must_use]
pub fn say(hosts: &[String]) -> String {
    hosts.join(", ")
}

/// `sources`: `{host: "file" | "call" | "shipped"}` in list order.
#[must_use]
pub fn sources(hosts: &[String], file_hosts: &[String], call_hosts: Option<&[String]>) -> Vec<(String, &'static str)> {
    hosts
        .iter()
        .map(|h| {
            let who = if file_hosts.contains(h) {
                "file"
            } else if call_hosts.is_none_or(|c| c.contains(h)) {
                "call"
            } else {
                "shipped"
            };
            (h.clone(), who)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(items: &[&str]) -> Value {
        Value::List(items.iter().map(|s| Value::Str((*s).to_string())).collect())
    }

    #[test]
    fn a_plain_host_and_a_wildcard_over_a_tenants_name_are_normalised() {
        assert_eq!(check(&list(&["CDN.Example.com", "*.fonts.example.org", "cdn.example.com"]), false, Some(16)).unwrap(), vec!["cdn.example.com", "*.fonts.example.org"]);
        assert_eq!(check(&Value::Null, false, Some(16)).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn the_refusals_name_what_they_refuse() {
        let why = |raw: &str| check(&list(&[raw]), false, Some(16)).unwrap_err().0;
        assert!(why("*").contains("would match every host"));
        assert!(why("https://x.com").contains("a scheme"));
        assert!(why("x.com:8443").contains("a port"));
        assert!(why("169.254.169.254").contains("link-local"));
        assert!(why("2130706433").contains("an IP literal"));
        assert!(why("*.github.io").contains("shared or public suffix"));
        assert!(why("metadata.google.internal").contains("metadata"));
        assert!(why("169-254-169-254.nip.io").contains("rebinding"));
        assert!(why("localhost").contains("internal name"));
        assert!(why("*.com").contains("bare top-level domain"));
        assert!(why("*.co.uk").contains("shared or public suffix"));
        assert!(why("straße.de").contains("IDNA 2003"));
        assert!(why("-a.com").contains("not a hostname"));
        assert!(why("").contains("an empty entry"));
        assert!(why("a b.com").contains("whitespace"));
        assert!(why("<int>").contains("an entry must be text, not int"));
        assert!(why("<not-a-list:str>").contains("allow_hosts must be a list"));
        assert!(check(&Value::Str("x.com".into()), false, Some(16)).unwrap_err().0.contains("not str"));
        assert!(check(&list(&vec!["a.com"; 17]), false, Some(16)).unwrap_err().0.contains("17 allow-host entries"));
        assert_eq!(check(&list(&["localhost"]), true, Some(16)).unwrap(), vec!["localhost"]);
    }

    #[test]
    fn isolation_and_sources_follow_the_lists() {
        assert_eq!(isolation(&[], true), "default");
        assert_eq!(isolation(&["a.com".into()], true), "widened");
        assert_eq!(isolation(&["x.local".into()], true), "widened-to-internal");
        assert_eq!(isolation(&["a.com".into()], false), "off");
        let s = sources(&["a.com".into(), "b.com".into()], &["a.com".into()], None);
        assert_eq!(s, vec![("a.com".to_string(), "file"), ("b.com".to_string(), "call")]);
    }
}
