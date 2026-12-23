//! `PIN.json` is the record of how each compiled-in hash was obtained, and `pin.rs` is what the binary carries: they must say
//! the same thing, and the measured Linux x64 build must still match the tree it was cross-checked against.

use iris_browser::pin::{Status, BUILDS, CHROME_VERSION};
use iris_verdict::Value;

fn pin_file() -> Value {
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/PIN.json")).unwrap();
    iris_state::json::loads(&bytes).unwrap()
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    match v.get(key) {
        Some(Value::List(items)) => items,
        other => panic!("{key} is not a list: {other:?}"),
    }
}

#[test]
fn the_file_and_the_compiled_table_agree_on_every_platform() {
    let file = pin_file();
    assert_eq!(file.get("version").and_then(Value::as_str), Some(CHROME_VERSION));
    let rows = list(&file, "platforms");
    assert_eq!(rows.len(), BUILDS.len(), "every pinned platform is recorded, and every recorded one is pinned");
    for b in BUILDS {
        let row = rows.iter().find(|r| r.get("platform").and_then(Value::as_str) == Some(b.platform)).unwrap_or_else(|| panic!("{} is not in PIN.json", b.platform));
        let s = |k: &str| row.get(k).and_then(Value::as_str).unwrap_or_else(|| panic!("{} has no {k}", b.platform));
        assert_eq!(s("url"), b.url, "{}", b.platform);
        assert_eq!(s("archive_sha256"), b.sha256, "{}", b.platform);
        assert_eq!(s("top_dir"), b.top_dir, "{}", b.platform);
        assert_eq!(s("binary"), b.binary, "{}", b.platform);
        assert_eq!(row.get("archive_bytes"), Some(&Value::Int(b.bytes as i64)), "{}", b.platform);
        let status = match b.status {
            Status::Verified => "verified",
            Status::Observed => "observed",
        };
        assert_eq!(s("status"), status, "{}", b.platform);
        match (b.binary_sha256, row.get("binary_sha256")) {
            (Some(h), Some(Value::Str(f))) => assert_eq!(h, f, "{}", b.platform),
            (None, Some(Value::Null)) => {}
            other => panic!("{}: binary_sha256 differs: {other:?}", b.platform),
        }
        if b.status == Status::Verified {
            assert!(s("cross_check").contains("byte-identical"), "a verified platform records its cross-check");
        } else {
            assert!(s("cross_check").starts_with("none"), "an observed platform says it was not cross-checked");
        }
    }
}

#[test]
fn the_pin_is_the_version_of_the_protocol_pin_and_of_every_url() {
    let protocol = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../iris-cdp/protocol/PIN.json")).unwrap();
    let protocol = iris_state::json::loads(&protocol).unwrap();
    assert_eq!(protocol.get("chrome").and_then(Value::as_str), Some(CHROME_VERSION), "the browser iris downloads is the build the CDP types were generated for");
    for b in BUILDS {
        assert!(b.url.contains(CHROME_VERSION));
    }
}

#[test]
fn the_unsupported_platforms_are_recorded_with_a_reason() {
    let file = pin_file();
    let names: Vec<&str> = list(&file, "unsupported").iter().filter_map(|r| r.get("platform").and_then(Value::as_str)).collect();
    assert_eq!(names, vec!["linux-arm64", "win-arm64"]);
}

/// The measurement of 2026-11-22, repeatable by hand: with `IRIS_REAL_ARCHIVE` naming the downloaded Linux archive, its SHA-256 is
/// the pin's, and extracting it with the installer's own extractor gives a tree whose binary is the pinned one. Ignored in the
/// gate (the archive is 120 MB and tests never touch the network); `cargo test -p iris-browser --test pin_file -- --ignored`.
#[test]
#[ignore = "needs the 120 MB archive: IRIS_REAL_ARCHIVE=/path/to/chrome-headless-shell-linux64.zip"]
fn the_real_linux_archive_hashes_to_the_pin_and_extracts_to_the_pinned_binary() {
    use iris_browser::extract::{self, Limits};
    use iris_browser::zip::Archive;
    let path = std::env::var("IRIS_REAL_ARCHIVE").expect("set IRIS_REAL_ARCHIVE");
    let bytes = std::fs::read(&path).unwrap();
    let digest: String = ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref().iter().map(|b| format!("{b:02x}")).collect();
    let build = BUILDS.iter().find(|b| b.platform == "linux64").unwrap();
    assert_eq!(digest, build.sha256);
    assert_eq!(bytes.len() as u64, build.bytes);
    let dest = std::env::temp_dir().join(format!("iris-real-archive-{}", std::process::id()));
    std::fs::create_dir_all(&dest).unwrap();
    let mut archive = Archive::open(std::io::Cursor::new(bytes)).unwrap();
    let report = extract::extract(&mut archive, &dest, build.top_dir, &Limits::default()).unwrap();
    let binary = extract::check_binary(&dest, build.binary).unwrap();
    let bin_digest: String = ring::digest::digest(&ring::digest::SHA256, &std::fs::read(&binary).unwrap()).as_ref().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(Some(bin_digest.as_str()), build.binary_sha256);
    eprintln!("real archive: {} files, {} bytes extracted to {}", report.files, report.bytes, dest.display());
    let _ = std::fs::remove_dir_all(&dest);
}
