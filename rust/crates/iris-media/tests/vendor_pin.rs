//! P8-47 stage 2 (D-18): the vendored GIF encoder is read at run time from the install tree and RE-HASHED before every `--gif` run, against a Rust literal pin and the manifest's entry (`rust/crates/iris-js/assets/MANIFEST.json`).
//!
//! * the Rust literal is the manifest's entry and the frozen module's own pin (`cut.GIFENC_SHA256`, `GIFENC_BYTES`, `GIFENC_LICENSE`, `GIFENC_MANIFEST_PATH`);
//! * the real file passes, and each way of tampering is `refused:vendor-mismatch` with the frozen module's own sentence (every case's answer is compared with what the frozen `cut.load_gifenc` answered, recorded in
//!   `data/vendor-pin-frozen.json`: no Python runs here): a symlink, a size change, a one-byte flip, a directory, a missing file, a manifest that disagrees (the hash, the size, the licence, the path, two entries), a manifest that
//!   cannot be read (not JSON, no `files`, not UTF-8, a number for `files`), and (through a pin the test chooses) text that hashes to its pin and is not UTF-8;
//! * a file replaced between two runs is refused on the second (the hash is read again every run, never cached).

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

use iris_media::cut::vendor::{load_gifenc, load_pinned, Pin, GIFENC, GIFENC_REL};
use iris_script::pyjson;
use iris_verdict::Value;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..").canonicalize().expect("the repository root")
}

fn real_vendor() -> PathBuf {
    repo().join("rust/crates/iris-js/assets")
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let dir = std::env::temp_dir().join(format!("iris-vendor-pin-{tag}-{}-{nanos:08x}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    /// A copy of the real `iris/vendor` (the encoder and the manifest, the only two files the loader reads).
    fn copy_of_vendor(&self, name: &str) -> PathBuf {
        let v = self.0.join(name);
        std::fs::create_dir_all(v.join("gifenc")).unwrap();
        std::fs::copy(real_vendor().join("gifenc/gifenc.js"), v.join("gifenc/gifenc.js")).unwrap();
        std::fs::copy(real_vendor().join("MANIFEST.json"), v.join("MANIFEST.json")).unwrap();
        v
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn json_of(path: &Path) -> Value {
    pyjson::loads_text(&std::fs::read(path).unwrap()).expect("JSON")
}

#[test]
fn the_rust_pin_is_the_manifests_entry_and_the_frozen_modules_own() {
    let manifest = json_of(&real_vendor().join("MANIFEST.json"));
    let Some(Value::List(files)) = manifest.get("files") else { panic!("no files in the manifest") };
    let mine: Vec<&Value> = files.iter().filter(|e| e.get("path").and_then(Value::as_str) == Some(GIFENC.manifest_path)).collect();
    assert_eq!(mine.len(), 1, "exactly one manifest entry for the encoder");
    let e = mine[0];
    assert_eq!(e.get("sha256").and_then(Value::as_str), Some(GIFENC.sha256));
    assert_eq!(e.get("bytes"), Some(&Value::Int(GIFENC.bytes as i64)));
    assert_eq!(e.get("license").and_then(Value::as_str), Some(GIFENC.license));
    assert_eq!(e.get("version").and_then(Value::as_str), Some(iris_media::cut::vendor::GIFENC_VERSION));
    assert_eq!(e.get("name").and_then(Value::as_str), Some(iris_media::cut::vendor::GIFENC_NAME));
    // the frozen module's literals, as `iris/cut.py` held them when the tree was retired (the identity of these with the live source is `rust/crates/iris/tests/frozen_copies.rs`'s while the tree stands)
    let literal = |name: &str| -> &'static str {
        match name {
            "GIFENC_SHA256" => "ab1ff6a05a05ddb85f642ae4c3f96d9e69e56fcfc472982172b088344e0fdb59",
            "GIFENC_BYTES" => "22617",
            "GIFENC_LICENSE" => "MIT AND MPL-2.0",
            "GIFENC_MANIFEST_PATH" => "gifenc/gifenc.js",
            "GIFENC_REL" => "iris/vendor/gifenc/gifenc.js",
            "GIFENC_VERSION" => "1.0.3",
            other => panic!("no recorded literal {other}"),
        }
    };
    assert_eq!(literal("GIFENC_SHA256"), GIFENC.sha256);
    assert_eq!(literal("GIFENC_BYTES"), GIFENC.bytes.to_string());
    assert_eq!(literal("GIFENC_LICENSE"), GIFENC.license);
    assert_eq!(literal("GIFENC_MANIFEST_PATH"), GIFENC.manifest_path);
    assert_eq!(literal("GIFENC_REL"), GIFENC_REL);
    assert_eq!(literal("GIFENC_VERSION"), iris_media::cut::vendor::GIFENC_VERSION);
    // and the file itself is the pin
    let bytes = std::fs::read(real_vendor().join("gifenc/gifenc.js")).unwrap();
    assert_eq!(bytes.len() as u64, GIFENC.bytes);
}

#[test]
fn the_real_file_passes_and_hands_the_page_the_text_that_was_hashed() {
    let got = load_gifenc(&real_vendor()).expect("the real tree's encoder is the pinned file");
    assert_eq!(got.sha256, GIFENC.sha256);
    assert_eq!(got.bytes as u64, GIFENC.bytes);
    assert_eq!(got.source.as_bytes(), std::fs::read(real_vendor().join("gifenc/gifenc.js")).unwrap().as_slice(), "the text is decoded from the bytes that were hashed");
}

/// What the frozen `cut.load_gifenc(vendor_dir)` answered for the copy named `tag`: `{"ok": sha256, "bytes": n}` or `{"state", "reason"}`, recorded from the frozen tree (`data/vendor-pin-frozen.json`).
fn frozen_answer(tag: &str) -> Value {
    let all = pyjson::loads_text(include_bytes!("data/vendor-pin-frozen.json")).expect("the recorded answers parse");
    all.get(tag).unwrap_or_else(|| panic!("no recorded answer of the frozen module for the copy {tag:?}: record it (a missing answer is a failure, never a skip)")).clone()
}

/// `$DIRSIZE`: a directory's own size is the file system's choice (4096 on ext4, 40 on tmpfs, something else on btrfs and APFS), and the `directory` copy's answer names it ("it is 4096 bytes"). The
/// recording holds the placeholder, and the Rust answer gets the same one for the size THIS run's directory has and for no other number.
fn with_the_directorys_size_masked(reason: &str, dir_size: u64) -> String {
    reason.replace(&format!("it is {dir_size} bytes, the pin is"), "it is $DIRSIZE bytes, the pin is")
}

fn rust_answer(vendor: &Path) -> Value {
    match load_gifenc(vendor) {
        Ok(l) => Value::dict(vec![("ok".to_string(), Value::Str(l.sha256)), ("bytes".to_string(), Value::Int(l.bytes as i64))]),
        Err(r) => Value::dict(vec![("state".to_string(), Value::Str(r.state)), ("reason".to_string(), Value::Str(r.reason))]),
    }
}

/// The two answers are equal, and when the tree is tampered with, the answer is the refusal named `reason_has`.
fn check(vendor: &Path, reason_has: Option<&str>) {
    let tag = vendor.file_name().unwrap().to_string_lossy().into_owned();
    let (mut rust, frozen) = (rust_answer(vendor), frozen_answer(&tag));
    if tag == "directory" {
        let dir_size = std::fs::metadata(vendor.join("gifenc/gifenc.js")).unwrap().len();
        if let Some(Value::Str(reason)) = rust.get("reason").cloned() {
            rust.insert("reason", Value::Str(with_the_directorys_size_masked(&reason, dir_size)));
        }
    }
    assert_eq!(rust, frozen, "the Rust and the frozen module disagree about {}", vendor.display());
    match reason_has {
        Some(part) => {
            assert_eq!(rust.get("state").and_then(Value::as_str), Some("refused:vendor-mismatch"), "{rust:?}");
            let reason = rust.get("reason").and_then(Value::as_str).unwrap();
            assert!(reason.contains(part), "{reason} should mention {part}");
            assert!(reason.starts_with("the vendored GIF encoder is not the pinned file (") && reason.ends_with("); nothing was run. Restore iris/vendor/gifenc/ from the repository"), "{reason}");
        }
        None => assert!(rust.get("ok").is_some(), "{rust:?}"),
    }
}

fn edit_manifest(vendor: &Path, f: impl FnOnce(&mut Value)) {
    let path = vendor.join("MANIFEST.json");
    let mut doc = json_of(&path);
    f(&mut doc);
    std::fs::write(&path, iris_script::pyrepr::dumps(&doc)).unwrap();
}

fn entry_mut(doc: &mut Value) -> &mut Value {
    let Value::Dict(items) = doc else { panic!("manifest") };
    let Some((_, Value::List(files))) = items.iter_mut().find(|(k, _)| k == "files") else { panic!("files") };
    files.iter_mut().find(|e| e.get("path").and_then(Value::as_str) == Some("gifenc/gifenc.js")).expect("the entry")
}

#[test]
fn every_way_of_tampering_with_the_tree_is_a_vendor_mismatch_in_the_frozen_modules_words() {
    let s = Scratch::new("tamper");
    // the untouched copy passes in both
    check(&s.copy_of_vendor("clean"), None);

    // a symbolic link in the encoder's place, to the very same bytes: `O_NOFOLLOW` refuses it
    let v = s.copy_of_vendor("symlink");
    std::fs::remove_file(v.join("gifenc/gifenc.js")).unwrap();
    symlink(real_vendor().join("gifenc/gifenc.js"), v.join("gifenc/gifenc.js")).unwrap();
    check(&v, Some("it could not be opened: OSError"));

    // one byte more, one byte fewer, and a file of 26 bytes (the conformance case)
    let v = s.copy_of_vendor("longer");
    let mut b = std::fs::read(v.join("gifenc/gifenc.js")).unwrap();
    b.push(b'\n');
    std::fs::write(v.join("gifenc/gifenc.js"), &b).unwrap();
    check(&v, Some("it is 22618 bytes, the pin is 22617"));
    let v = s.copy_of_vendor("shorter");
    b.truncate(22616);
    std::fs::write(v.join("gifenc/gifenc.js"), &b).unwrap();
    check(&v, Some("it is 22616 bytes, the pin is 22617"));
    let v = s.copy_of_vendor("replaced");
    std::fs::write(v.join("gifenc/gifenc.js"), "// not the pinned encoder\n").unwrap();
    check(&v, Some("it is 26 bytes, the pin is 22617"));

    // a one-byte flip keeps the size and changes the hash
    let v = s.copy_of_vendor("flipped");
    let mut b = std::fs::read(v.join("gifenc/gifenc.js")).unwrap();
    b[100] ^= 0x01;
    std::fs::write(v.join("gifenc/gifenc.js"), &b).unwrap();
    check(&v, Some("its sha256 is "));

    // a directory and a missing file
    let v = s.copy_of_vendor("directory");
    std::fs::remove_file(v.join("gifenc/gifenc.js")).unwrap();
    std::fs::create_dir(v.join("gifenc/gifenc.js")).unwrap();
    check(&v, Some("bytes, the pin is 22617"));
    let v = s.copy_of_vendor("missing");
    std::fs::remove_file(v.join("gifenc/gifenc.js")).unwrap();
    check(&v, Some("it could not be opened: FileNotFoundError"));

    // a manifest whose entry disagrees: the hash, the size, the licence, the path, a second entry, and no entry
    for (tag, edit, part) in [
        ("man-sha", Box::new(|d: &mut Value| entry_mut(d).insert("sha256", Value::Str("0".repeat(64)))) as Box<dyn FnOnce(&mut Value)>, "its manifest entry does not carry the pin"),
        ("man-bytes", Box::new(|d: &mut Value| entry_mut(d).insert("bytes", Value::Int(22618))), "its manifest entry does not carry the pin"),
        ("man-bytes-text", Box::new(|d: &mut Value| entry_mut(d).insert("bytes", Value::Str("22617".to_string()))), "its manifest entry does not carry the pin"),
        ("man-bytes-bool", Box::new(|d: &mut Value| entry_mut(d).insert("bytes", Value::Bool(true))), "its manifest entry does not carry the pin"),
        ("man-license", Box::new(|d: &mut Value| entry_mut(d).insert("license", Value::Str("MIT".to_string()))), "its manifest entry does not carry the pin"),
        ("man-path", Box::new(|d: &mut Value| entry_mut(d).insert("path", Value::Str("gifenc/other.js".to_string()))), "its manifest entry does not carry the pin"),
        (
            "man-two-entries",
            Box::new(|d: &mut Value| {
                let e = entry_mut(d).clone();
                let Value::Dict(items) = d else { unreachable!() };
                let Some((_, Value::List(files))) = items.iter_mut().find(|(k, _)| k == "files") else { unreachable!() };
                files.push(e);
            }),
            "its manifest entry does not carry the pin",
        ),
        ("man-files-empty", Box::new(|d: &mut Value| d.insert("files", Value::List(vec![]))), "its manifest entry does not carry the pin"),
        ("man-files-object", Box::new(|d: &mut Value| d.insert("files", Value::Dict(vec![]))), "its manifest entry does not carry the pin"),
        ("man-files-text", Box::new(|d: &mut Value| d.insert("files", Value::Str("gifenc/gifenc.js".to_string()))), "its manifest entry does not carry the pin"),
        ("man-files-number", Box::new(|d: &mut Value| d.insert("files", Value::Int(3))), "its manifest could not be read"),
        ("man-files-null", Box::new(|d: &mut Value| d.insert("files", Value::Null)), "its manifest could not be read"),
        ("man-no-files", Box::new(|d: &mut Value| { d.remove("files"); }), "its manifest could not be read"),
    ] {
        let v = s.copy_of_vendor(tag);
        edit_manifest(&v, edit);
        check(&v, Some(part));
    }
    // the entry's bytes as the float the same number is: Python's `22617.0 == 22617`, so it passes in both
    let v = s.copy_of_vendor("man-bytes-float");
    edit_manifest(&v, |d| entry_mut(d).insert("bytes", Value::Float(22617.0)));
    check(&v, None);

    // a manifest that is not JSON, not UTF-8, empty, a list, a BOM, or missing
    for (tag, body) in [("man-garbage", b"not json".to_vec()), ("man-latin1", b"{\"files\": \"\xe9\"}".to_vec()), ("man-empty", Vec::new()), ("man-list", b"[]".to_vec()), ("man-bom", b"\xef\xbb\xbf{\"files\": []}".to_vec())] {
        let v = s.copy_of_vendor(tag);
        std::fs::write(v.join("MANIFEST.json"), body).unwrap();
        check(&v, Some("its manifest could not be read"));
    }
    let v = s.copy_of_vendor("man-missing");
    std::fs::remove_file(v.join("MANIFEST.json")).unwrap();
    check(&v, Some("its manifest could not be read"));
}

#[test]
fn text_that_hashes_to_its_pin_and_is_not_utf8_is_refused_and_a_pin_the_file_does_not_meet_is_a_mismatch() {
    let s = Scratch::new("utf8");
    let v = s.0.join("v");
    std::fs::create_dir_all(v.join("gifenc")).unwrap();
    let body: Vec<u8> = vec![0xff, 0xfe, b'a', 0xc0, b'\n'];
    std::fs::write(v.join("gifenc/gifenc.js"), &body).unwrap();
    // a pin the test chooses for these bytes (the real pin can never hash to bytes that are not UTF-8)
    let sha: String = {
        let out = Command::new("sha256sum").arg(v.join("gifenc/gifenc.js")).output().unwrap();
        String::from_utf8_lossy(&out.stdout).split_whitespace().next().unwrap().to_string()
    };
    let pin = Pin { sha256: Box::leak(sha.clone().into_boxed_str()), bytes: body.len() as u64, license: "MIT AND MPL-2.0", manifest_path: "gifenc/gifenc.js" };
    let manifest = format!("{{\"files\": [{{\"path\": \"gifenc/gifenc.js\", \"sha256\": \"{sha}\", \"bytes\": {}, \"license\": \"MIT AND MPL-2.0\"}}]}}", body.len());
    std::fs::write(v.join("MANIFEST.json"), manifest).unwrap();
    let refused = load_pinned(&v, &pin).expect_err("not UTF-8");
    assert_eq!(refused.state, "refused:vendor-mismatch");
    assert!(refused.reason.contains("(it is not UTF-8 text)"), "{}", refused.reason);
    // the same bytes, UTF-8 this time, pass the same checks
    std::fs::write(v.join("gifenc/gifenc.js"), b"var a;\n").unwrap();
    let sha: String = {
        let out = Command::new("sha256sum").arg(v.join("gifenc/gifenc.js")).output().unwrap();
        String::from_utf8_lossy(&out.stdout).split_whitespace().next().unwrap().to_string()
    };
    let pin = Pin { sha256: Box::leak(sha.clone().into_boxed_str()), bytes: 7, license: "MIT AND MPL-2.0", manifest_path: "gifenc/gifenc.js" };
    let manifest = format!("{{\"files\": [{{\"path\": \"gifenc/gifenc.js\", \"sha256\": \"{sha}\", \"bytes\": 7, \"license\": \"MIT AND MPL-2.0\"}}]}}");
    std::fs::write(v.join("MANIFEST.json"), manifest).unwrap();
    assert_eq!(load_pinned(&v, &pin).expect("a UTF-8 file that meets its pin").source, "var a;\n");
}

#[test]
fn a_file_replaced_between_two_runs_is_refused_on_the_second() {
    let s = Scratch::new("twice");
    let v = s.copy_of_vendor("v");
    assert!(load_gifenc(&v).is_ok(), "the first run passes");
    let mut b = std::fs::read(v.join("gifenc/gifenc.js")).unwrap();
    b[5] ^= 0x20;
    std::fs::write(v.join("gifenc/gifenc.js"), &b).unwrap();
    let again = load_gifenc(&v).expect_err("the second run reads the file again");
    assert_eq!(again.state, "refused:vendor-mismatch");
    assert!(again.reason.contains("its sha256 is "), "{}", again.reason);
    // restored, it passes again: nothing is remembered between runs
    b[5] ^= 0x20;
    std::fs::write(v.join("gifenc/gifenc.js"), &b).unwrap();
    assert!(load_gifenc(&v).is_ok(), "a restored tree passes: no verdict is cached");
    // the manifest is read again too: edited to say another hash, the next run refuses
    edit_manifest(&v, |d| entry_mut(d).insert("sha256", Value::Str("f".repeat(64))));
    assert!(load_gifenc(&v).expect_err("the manifest is read every run").reason.contains("its manifest entry does not carry the pin"));
}

// ---- cutover: the encoder and the manifest the binary carries, judged by the same rules as a tree

#[test]
fn the_encoder_a_binary_carries_passes_and_is_the_asset_directorys_file() {
    let got = iris_media::cut::vendor::load_embedded().expect("the compiled-in encoder is the pinned file");
    assert_eq!((got.sha256.as_str(), got.bytes as u64), (GIFENC.sha256, GIFENC.bytes));
    // the compiled-in encoder and the file in the assets directory are one file
    assert_eq!(got.source.as_bytes(), std::fs::read(real_vendor().join("gifenc/gifenc.js")).unwrap().as_slice());
    // and it answers as the tree's read does: the two doors share one judgement
    let by_tree = load_gifenc(&real_vendor()).unwrap();
    assert_eq!((got.source, got.sha256, got.bytes), (by_tree.source, by_tree.sha256, by_tree.bytes));
}

#[test]
fn a_build_whose_compiled_in_bytes_or_manifest_left_the_pin_refuses_as_a_tampered_file_does() {
    use iris_media::cut::vendor::load_embedded_bytes;
    let enc = std::fs::read(real_vendor().join("gifenc/gifenc.js")).unwrap();
    let man = std::fs::read(real_vendor().join("MANIFEST.json")).unwrap();
    assert!(load_embedded_bytes(&enc, &man, &GIFENC).is_ok());
    // one byte flipped: the size holds, the hash does not
    let mut flipped = enc.clone();
    flipped[5] ^= 0x20;
    let r = load_embedded_bytes(&flipped, &man, &GIFENC).expect_err("a flipped byte");
    assert_eq!(r.state, "refused:vendor-mismatch");
    assert!(r.reason.contains("its sha256 is "), "{}", r.reason);
    // a truncated encoder
    let r = load_embedded_bytes(&enc[..enc.len() - 1], &man, &GIFENC).expect_err("a short file");
    assert!(r.reason.contains(&format!("it is {} bytes, the pin is {}", enc.len() - 1, GIFENC.bytes)), "{}", r.reason);
    // a manifest that says another hash, one that is not JSON, one with no files
    let edited = String::from_utf8(man.clone()).unwrap().replace(GIFENC.sha256, &"f".repeat(64));
    assert!(load_embedded_bytes(&enc, edited.as_bytes(), &GIFENC).expect_err("a manifest that disagrees").reason.contains("its manifest entry does not carry the pin"));
    assert!(load_embedded_bytes(&enc, b"not json", &GIFENC).expect_err("an unreadable manifest").reason.contains("its manifest could not be read"));
    assert!(load_embedded_bytes(&enc, b"{}", &GIFENC).expect_err("no files").reason.contains("its manifest could not be read"));
}

#[test]
fn the_directorys_size_is_masked_and_no_other_number_of_the_answer_is() {
    let real = "the vendored GIF encoder is not the pinned file (it is 4096 bytes, the pin is 22617); nothing was run. Restore iris/vendor/gifenc/ from the repository";
    let masked = "the vendored GIF encoder is not the pinned file (it is $DIRSIZE bytes, the pin is 22617); nothing was run. Restore iris/vendor/gifenc/ from the repository";
    // whatever this file system calls an empty directory, the answer is the recorded text
    assert_eq!(with_the_directorys_size_masked(real, 4096), masked);
    assert_eq!(with_the_directorys_size_masked(&real.replace("4096", "40"), 40), masked);
    // CONTROLS: a size that is not the directory's is left alone, so the comparison still fails on it, and so does a changed pin
    assert_ne!(with_the_directorys_size_masked(&real.replace("4096", "26"), 4096), masked, "a 26-byte file is not masked as a directory");
    assert_ne!(with_the_directorys_size_masked(&real.replace("22617", "22618"), 4096), masked, "the pin is not masked");
    assert_ne!(with_the_directorys_size_masked(&real.replace("it is 4096", "it is 4097"), 4096), masked);
    // and the recorded `directory` answer is the masked one
    let rec = frozen_answer("directory");
    assert_eq!(rec.get("reason").and_then(Value::as_str), Some(masked));
}
