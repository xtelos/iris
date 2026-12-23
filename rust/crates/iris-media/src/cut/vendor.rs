//! The vendored GIF encoder (`iris/vendor/gifenc/gifenc.js`, gifenc 1.0.3, MIT AND MPL-2.0), re-hashed before EVERY `--gif` run (SPEC D-18, `cut.load_gifenc`).
//!
//! THE ONLY MODULE THAT NAMES THE ENCODER'S FILE OR ITS PIN (`tests/vendor_scope.rs` is the Rust counterpart of `tests/test_vendor_scope.py`: it scans every source file of the workspace for
//! the pin and the path, and neither `iris-mcp` nor the front's `mcp/` may depend on this crate at all). A GIF is never evidence and the encoder is third-party code that runs in a scratch
//! browser, so a tampered file must never reach one: the bytes are read ONCE through a no-follow descriptor, hashed, and compared with the literal below AND with the manifest's entry; the text
//! handed to the page is decoded from those same bytes, never from a second read of a path that could have changed. A file in the install tree that someone edited, replaced with a link,
//! truncated, or whose manifest entry was changed to match, never reaches a browser; nothing a caller names can select another file.
//!
//! **Cutover: the shipped binary carries the encoder and its manifest** ([`load_embedded`], `include_bytes!` of the tracked files, one copy). D-18 chose a run-time read from the trusted
//! install tree over an embedded copy, because an embedded copy makes the per-run re-hash check bytes that cannot change; the owner then retired the Python tree, and a binary copied outside a
//! checkout found no tree and refused every `--gif` run (`refused:vendor-mismatch`). The re-hash stays, and it still runs through the SAME judgement as a file read from a tree
//! ([`load_bytes`]: the size, the SHA-256 against the literal [`GIFENC`] and the manifest's entry against the same pin, in the same order), so a build whose compiled-in bytes or manifest were
//! edited away from the literal pin refuses exactly as a tampered file does (`tests/vendor_pin.rs`); what it can no longer see is a run-time edit, which an executable's own bytes do not offer.
//! [`load_pinned`] (a directory) stays for the conformance build, which points a case at a tree it edited, and for the tests.

use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use iris_verdict::Value;

use super::CutRefused;
use crate::pyos;

/// The pin of the vendored file: what [`load_pinned`] compares the bytes and the manifest's entry with.
#[derive(Clone, Copy, Debug)]
pub struct Pin {
    pub sha256: &'static str,
    pub bytes: u64,
    pub license: &'static str,
    /// The entry's `path` in `iris/vendor/MANIFEST.json`.
    pub manifest_path: &'static str,
}

/// `GIFENC_SHA256`, `GIFENC_BYTES`, `GIFENC_LICENSE`, `GIFENC_MANIFEST_PATH` of the frozen `cut.py`.
pub const GIFENC: Pin = Pin { sha256: "ab1ff6a05a05ddb85f642ae4c3f96d9e69e56fcfc472982172b088344e0fdb59", bytes: 22617, license: "MIT AND MPL-2.0", manifest_path: "gifenc/gifenc.js" };
/// `GIFENC_NAME`, `GIFENC_VERSION` and `GIFENC_REL`: what the sidecar says about the file.
pub const GIFENC_NAME: &str = "gifenc";
pub const GIFENC_VERSION: &str = "1.0.3";
pub const GIFENC_REL: &str = "iris/vendor/gifenc/gifenc.js";

/// The sixth entry of `cut.GIF_LIMITS`: it names the encoder's directory, so it is kept here with the encoder's other names.
pub const GIF_LIMIT_NOTICE: &str = "the quantiser descends from an MPL-2.0 file: MIT AND MPL-2.0 (see iris/vendor/gifenc/NOTICE)";

/// What a passing load returns (`(source text, sha256, bytes)`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loaded {
    pub source: String,
    pub sha256: String,
    pub bytes: usize,
}

impl Loaded {
    /// The encoder's name, as the sidecar says it (`encoder`, `post[].encoder`).
    #[must_use]
    pub fn name(&self) -> &'static str {
        GIFENC_NAME
    }

    /// The encoder's version (`post[].version`).
    #[must_use]
    pub fn version(&self) -> &'static str {
        GIFENC_VERSION
    }

    /// `sidecar_doc["gif_encoder"]`: the file that ran, its pin as it was re-hashed now, and where it lives.
    #[must_use]
    pub fn block(&self) -> Value {
        let s = |x: &str| Value::Str(x.to_string());
        Value::dict(vec![
            ("name".to_string(), s(GIFENC_NAME)),
            ("version".to_string(), s(GIFENC_VERSION)),
            ("sha256".to_string(), s(&self.sha256)),
            ("bytes".to_string(), Value::Int(self.bytes as i64)),
            ("path".to_string(), s(GIFENC_REL)),
            ("license".to_string(), s(GIFENC.license)),
            ("scratch_only".to_string(), Value::Bool(true)),
            ("rehashed_at_run_time".to_string(), Value::Bool(true)),
            (
                "note".to_string(),
                s("vendored, unedited, evaluated in a network-blackholed scratch target; iris wrote no encoding logic (no delta, no transparency, no dithering)"),
            ),
        ])
    }

    /// `cut.GIF_LIMITS` as a list.
    #[must_use]
    pub fn limits(&self) -> Vec<Value> {
        let mut out: Vec<Value> = super::notes::GIF_LIMITS_BEFORE.iter().map(|t| Value::Str((*t).to_string())).collect();
        out.push(Value::Str(GIF_LIMIT_NOTICE.to_string()));
        out.extend(super::notes::GIF_LIMITS_AFTER.iter().map(|t| Value::Str((*t).to_string())));
        out
    }
}

fn refuse(why: &str) -> CutRefused {
    CutRefused::new(
        "refused:vendor-mismatch",
        &format!("the vendored GIF encoder is not the pinned file ({why}); nothing was run. Restore iris/vendor/gifenc/ from the repository"),
    )
}

/// Python's `==` between a manifest number and the pin's integer: `22617` and `22617.0` are equal, a bool and a string are not.
fn equals_int(v: Option<&Value>, want: u64) -> bool {
    match v {
        Some(Value::Int(i)) => u64::try_from(*i).is_ok_and(|x| x == want),
        Some(Value::Float(f)) => *f == want as f64,
        _ => false,
    }
}

/// `load_gifenc(vendor_dir)` against [`GIFENC`]: `vendor_dir` is the install tree's `iris/vendor`. Refuses `refused:vendor-mismatch` when the file, its size, the manifest or the two disagree.
pub fn load_gifenc(vendor_dir: &Path) -> Result<Loaded, CutRefused> {
    load_pinned(vendor_dir, &GIFENC)
}

/// [`load_gifenc`] for any pin (a test judges a file whose pin it chose, which is how "the bytes hash to the pin and are not UTF-8" is reachable at all).
pub fn load_pinned(vendor_dir: &Path, pin: &Pin) -> Result<Loaded, CutRefused> {
    let path = vendor_dir.join(pin.manifest_path);
    let manifest = vendor_dir.join("MANIFEST.json");
    let opened = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&path);
    let mut file = match opened {
        Ok(f) => f,
        Err(e) => return Err(refuse(&format!("it could not be opened: {}", pyos::class_of_error(&e)))),
    };
    let st = file.metadata().map_err(|e| refuse(&format!("it could not be opened: {}", pyos::class_of_error(&e))))?;
    if !st.file_type().is_file() || st.len() != pin.bytes {
        return Err(refuse(&format!("it is {} bytes, the pin is {}", st.len(), pin.bytes)));
    }
    let mut data: Vec<u8> = Vec::new();
    let mut block = vec![0u8; 1 << 16];
    while data.len() as u64 <= pin.bytes {
        let got = match file.read(&mut block) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            // `os.read` raising here is an uncaught OSError in the frozen module (it is not inside the `try` that names the manifest), which `cut.run` reports as `cut-failed`; a file that
            // opened and cannot be read is never the pinned one either way, so it is refused by name
            Err(e) => return Err(refuse(&format!("it could not be read: {}", pyos::class_of_error(&e)))),
        };
        if got == 0 {
            break;
        }
        data.extend_from_slice(&block[..got]);
    }
    drop(file);
    load_bytes(data, pin, || std::fs::read(&manifest).ok())
}

/// The encoder compiled into this binary (`rust/crates/iris-js/assets/gifenc/gifenc.js`) and the manifest that pins it (`rust/crates/iris-js/assets/MANIFEST.json`, the Rust tree's one pinned-JavaScript
/// manifest, whose `gifenc/gifenc.js` entry is the frozen tree's `iris/vendor/MANIFEST.json` entry moved over byte for byte: `bin/vendor-check` judges both files there, and
/// `rust/crates/iris/tests/frozen_copies.rs` holds them identical to the frozen tree's while it stands).
const EMBEDDED_ENCODER: &[u8] = include_bytes!("../../../iris-js/assets/gifenc/gifenc.js");
const EMBEDDED_MANIFEST: &[u8] = include_bytes!("../../../iris-js/assets/MANIFEST.json");

/// The re-hash of the encoder this binary carries, against [`GIFENC`]: [`load_pinned`]'s judgement over compiled-in bytes. `refused:vendor-mismatch` when the bytes or the manifest's entry are not the pin.
pub fn load_embedded() -> Result<Loaded, CutRefused> {
    load_embedded_bytes(EMBEDDED_ENCODER, EMBEDDED_MANIFEST, &GIFENC)
}

/// [`load_embedded`] over bytes the caller names (a test judges a build whose compiled-in bytes or manifest were edited, which no binary can be made to be at run time).
pub fn load_embedded_bytes(encoder: &[u8], manifest: &[u8], pin: &Pin) -> Result<Loaded, CutRefused> {
    if encoder.len() as u64 != pin.bytes {
        return Err(refuse(&format!("it is {} bytes, the pin is {}", encoder.len(), pin.bytes)));
    }
    load_bytes(encoder.to_vec(), pin, || Some(manifest.to_vec()))
}

/// The judgement both doors share: the hash of `data` against the pin, then the manifest's entry against the same pin. `manifest` is called once, after the hash, as the frozen order has it.
fn load_bytes(data: Vec<u8>, pin: &Pin, manifest: impl FnOnce() -> Option<Vec<u8>>) -> Result<Loaded, CutRefused> {
    let sha = {
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        ctx.update(&data);
        ctx.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    if data.len() as u64 != pin.bytes || sha != pin.sha256 {
        return Err(refuse(&format!("its sha256 is {sha}, the pin is {}", pin.sha256)));
    }
    let entries = manifest().and_then(|body| read_manifest(&body)).ok_or_else(|| refuse("its manifest could not be read"))?;
    let mine: Vec<&Value> = entries.iter().filter(|e| matches!(e, Value::Dict(_)) && e.get("path").and_then(Value::as_str) == Some(pin.manifest_path)).collect();
    let carries = mine.len() == 1
        && mine[0].get("sha256").and_then(Value::as_str) == Some(pin.sha256)
        && equals_int(mine[0].get("bytes"), pin.bytes)
        && mine[0].get("license").and_then(Value::as_str) == Some(pin.license);
    if !carries {
        return Err(refuse("its manifest entry does not carry the pin"));
    }
    let Ok(source) = String::from_utf8(data) else { return Err(refuse("it is not UTF-8 text")) };
    Ok(Loaded { source, sha256: sha, bytes: pin.bytes as usize })
}

/// `json.load(open(manifest, encoding="utf-8"))["files"]` as the list the loop iterates: `None` is any of the exceptions the frozen `try` catches (an unreadable or invalid document, no
/// `files` key, a `files` that cannot be iterated); a `files` that is an object or a string iterates its keys or characters, none of which is an entry, so it is an empty list.
fn read_manifest(body: &[u8]) -> Option<Vec<Value>> {
    let doc = iris_script::pyjson::loads_text(body).ok()?;
    match doc.get("files") {
        Some(Value::List(l)) => Some(l.clone()),
        Some(Value::Dict(_) | Value::Str(_)) => Some(Vec::new()),
        _ => None,
    }
}
