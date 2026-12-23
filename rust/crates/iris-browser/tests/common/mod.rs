//! Shared test support: a ZIP writer that can write the archives an attacker would (the real reader is `iris_browser::zip`, and
//! it is never used to build one), a scratch directory, and an in-memory fetcher. Nothing here touches the network.
#![allow(dead_code)]

use std::cell::Cell;
use std::io::Write;
use std::path::{Path, PathBuf};

use iris_browser::fetch::{Fetch, FetchError};
use iris_browser::pin::{Build, Status};

pub struct Item {
    pub name: String,
    pub data: Vec<u8>,
    pub deflate: bool,
    /// The full Unix `st_mode` (type bits included), or `None` for a DOS-host entry.
    pub mode: Option<u32>,
    /// A size to put in the headers instead of the real one (a lying header).
    pub declared_size: Option<u32>,
}

impl Item {
    pub fn file(name: &str, data: &[u8]) -> Item {
        Item { name: name.to_string(), data: data.to_vec(), deflate: true, mode: Some(0o100_644), declared_size: None }
    }

    pub fn exec(name: &str, data: &[u8]) -> Item {
        Item { mode: Some(0o100_755), ..Item::file(name, data) }
    }

    pub fn dir(name: &str) -> Item {
        Item { name: name.to_string(), data: Vec::new(), deflate: false, mode: Some(0o040_755), declared_size: None }
    }

    pub fn with_mode(mut self, mode: u32) -> Item {
        self.mode = Some(mode);
        self
    }

    pub fn stored(mut self) -> Item {
        self.deflate = false;
        self
    }

    pub fn lying(mut self, declared: u32) -> Item {
        self.declared_size = Some(declared);
        self
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
    }
    !c
}

pub fn zip(items: &[Item]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    for it in items {
        let crc = crc32(&it.data);
        let (method, payload): (u16, Vec<u8>) =
            if it.deflate { (8, miniz_oxide::deflate::compress_to_vec(&it.data, 6)) } else { (0, it.data.clone()) };
        let usize_ = it.declared_size.unwrap_or(it.data.len() as u32);
        let offset = out.len() as u32;
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0x21, 0]);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&usize_.to_le_bytes());
        out.extend_from_slice(&(it.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(it.name.as_bytes());
        out.extend_from_slice(&payload);
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        let (host, external) = match it.mode {
            Some(m) => (3u16, m << 16),
            None => (0u16, if it.name.ends_with('/') { 0x10 } else { 0 }),
        };
        central.extend_from_slice(&((host << 8) | 20).to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&[0, 0, 0x21, 0]);
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        central.extend_from_slice(&usize_.to_le_bytes());
        central.extend_from_slice(&(it.name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&external.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(it.name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&(items.len() as u16).to_le_bytes());
    out.extend_from_slice(&(items.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// The archive a healthy install is made of: a directory, an executable browser, a data file, a nested file.
pub fn good_items() -> Vec<Item> {
    vec![
        Item::dir("top/"),
        Item::exec("top/chrome-headless-shell", b"#!/bin/sh\necho 'Google Chrome for Testing 0.0.0.0'\n"),
        Item::file("top/ABOUT", b"about\n"),
        Item::file("top/locales/en-US.pak", &vec![7u8; 100_000]),
        Item::file("top/locales/fr.pak", b""),
    ]
}

pub fn hex_sha256(data: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, data).as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// A pin for `archive`: whatever the archive hashes to, so the hash check passes and the extraction is what is under test.
pub fn pin_for(archive: &[u8]) -> Build {
    Build {
        platform: "linux64",
        status: Status::Verified,
        url: "https://test.invalid/chrome-headless-shell-linux64.zip",
        sha256: Box::leak(hex_sha256(archive).into_boxed_str()),
        bytes: archive.len() as u64,
        top_dir: "top",
        binary: "chrome-headless-shell",
        binary_sha256: None,
    }
}

/// A scratch directory under the system temp dir, removed on drop.
pub struct Scratch {
    pub path: PathBuf,
}

impl Scratch {
    pub fn new(tag: &str) -> Scratch {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let path = std::env::temp_dir().join(format!("iris-browser-test-{tag}-{}-{nanos:08x}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Scratch { path }
    }

    pub fn root(&self) -> PathBuf {
        self.path.join("browser")
    }

    pub fn entries(&self, of: &Path) -> Vec<String> {
        match std::fs::read_dir(of) {
            Ok(rd) => {
                let mut v: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
                v.sort();
                v
            }
            Err(_) => Vec::new(),
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Every path under `dir` (files and directories), relative, for "nothing was installed" assertions.
pub fn tree(dir: &Path) -> Vec<String> {
    fn walk(base: &Path, at: &Path, out: &mut Vec<String>) {
        if let Ok(rd) = std::fs::read_dir(at) {
            for e in rd.flatten() {
                let p = e.path();
                out.push(p.strip_prefix(base).unwrap().to_string_lossy().into_owned());
                if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    walk(base, &p, out);
                }
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

/// Serves `body` for any url and counts how often it was asked.
pub struct MemFetch {
    pub body: Vec<u8>,
    pub calls: Cell<u32>,
}

impl MemFetch {
    pub fn new(body: Vec<u8>) -> MemFetch {
        MemFetch { body, calls: Cell::new(0) }
    }
}

impl Fetch for MemFetch {
    fn get(&self, _url: &str, expected_len: u64, sink: &mut dyn Write) -> Result<u64, FetchError> {
        self.calls.set(self.calls.get() + 1);
        if self.body.len() as u64 != expected_len {
            return Err(FetchError::Length { got: self.body.len() as u64, want: expected_len });
        }
        sink.write_all(&self.body).map_err(FetchError::Sink)?;
        Ok(self.body.len() as u64)
    }
}
