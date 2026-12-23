//! `iris-cdp-gen write` rewrites `crates/iris-cdp/src/generated.rs`; `iris-cdp-gen check` exits 1 when it would change.
//! Run from anywhere: the paths are fixed relative to this crate's manifest, never to the working directory.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn cdp_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../iris-cdp")
}

fn main() -> ExitCode {
    let mode = std::env::args().nth(1).unwrap_or_default();
    if mode != "write" && mode != "check" {
        eprintln!("usage: iris-cdp-gen write|check");
        return ExitCode::from(2);
    }
    let dir = cdp_dir();
    let read = |rel: &str| std::fs::read(dir.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
    let (browser, js) = (read("protocol/browser_protocol.json"), read("protocol/js_protocol.json"));
    let pin = String::from_utf8(read("protocol/PIN.json")).expect("PIN.json is UTF-8");
    let provenance = match iris_cdp_gen::check_pin(&pin, &[("browser_protocol.json", &browser), ("js_protocol.json", &js)]) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("the protocol files do not match PIN.json: {e}");
            return ExitCode::from(1);
        }
    };
    let used = String::from_utf8(read("protocol/used.txt")).expect("used.txt is UTF-8");
    let (b, j) = (String::from_utf8(browser).expect("UTF-8"), String::from_utf8(js).expect("UTF-8"));
    let text = match iris_cdp_gen::generate(&iris_cdp_gen::Inputs { protocol: [&b, &j], used: &used, provenance: &provenance }) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("generation failed: {e}");
            return ExitCode::from(1);
        }
    };
    let target = dir.join("src/generated.rs");
    if mode == "write" {
        std::fs::write(&target, &text).expect("write generated.rs");
        println!("wrote {} ({} bytes)", target.display(), text.len());
        return ExitCode::SUCCESS;
    }
    if std::fs::read_to_string(&target).ok().as_deref() == Some(text.as_str()) {
        println!("generated.rs is fresh");
        ExitCode::SUCCESS
    } else {
        eprintln!("generated.rs is stale: run `cargo run -p iris-cdp-gen -- write`");
        ExitCode::from(1)
    }
}
