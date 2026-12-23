//! A ZIP reader that reads only what the pinned archives use and refuses everything else.
//!
//! This is the container half of the installer's extraction. It reads the central directory (never scans local headers), requires
//! the local header to agree with it, and refuses what an archive reader is attacked through: multi-disk and ZIP64 archives,
//! encryption, any method but STORE and DEFLATE, an entry whose data overlaps another's or runs into the central directory, a name
//! that is not UTF-8, and an entry whose inflated length is not the declared one. DEFLATE is decoded into a caller's sink with a
//! hard cap counted on bytes actually produced, so a declared size is never what a limit rests on.
//!
//! What a name or a type MEANS for the disk (traversal, links, devices) is `extract.rs`'s; this module only reports them.

use std::io::{self, Read, Seek, SeekFrom};

use miniz_oxide::inflate::stream::{inflate, InflateState};
use miniz_oxide::{DataFormat, MZError, MZFlush, MZStatus};

/// The most entries a central directory may hold.
pub const MAX_ENTRIES: usize = 10_000;
/// The longest entry name read.
pub const MAX_NAME: usize = 1024;

const EOCD_SIG: u32 = 0x0605_4b50;
const CENTRAL_SIG: u32 = 0x0201_4b50;
const LOCAL_SIG: u32 = 0x0403_4b50;

/// Why an archive was not read.
#[derive(Debug)]
pub enum ZipError {
    /// The bytes are not a well-formed archive (or are one an attack shaped).
    Malformed(String),
    /// A valid-looking archive that uses a feature this reader does not take: refused, never skipped.
    Unsupported(String),
    /// A read failed.
    Io(io::Error),
}

impl From<io::Error> for ZipError {
    fn from(e: io::Error) -> ZipError {
        ZipError::Io(e)
    }
}

impl std::fmt::Display for ZipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ZipError::Malformed(m) => write!(f, "malformed archive: {m}"),
            ZipError::Unsupported(m) => write!(f, "unsupported archive feature: {m}"),
            ZipError::Io(e) => write!(f, "could not read the archive: {e}"),
        }
    }
}

fn malformed(m: impl Into<String>) -> ZipError {
    ZipError::Malformed(m.into())
}

/// One central-directory record.
#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    pub method: u16,
    pub flags: u16,
    pub crc: u32,
    pub compressed: u64,
    pub size: u64,
    pub local_offset: u64,
    /// The "version made by" host byte (3 is Unix, 0 is MS-DOS/Windows).
    pub host: u8,
    /// The external attributes: the Unix mode in the high 16 bits when `host` is 3, DOS attributes in the low byte otherwise.
    pub external: u32,
    data_start: u64,
}

impl Entry {
    /// The Unix `st_mode` the archive recorded, when it came from a Unix host.
    #[must_use]
    pub fn unix_mode(&self) -> Option<u32> {
        (self.host == 3).then_some(self.external >> 16)
    }

    #[must_use]
    pub fn is_dir_name(&self) -> bool {
        self.name.ends_with('/')
    }
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// An opened archive: its entries, validated against each other.
pub struct Archive<R: Read + Seek> {
    reader: R,
    entries: Vec<Entry>,
}

impl<R: Read + Seek> Archive<R> {
    /// Read and validate the central directory.
    pub fn open(mut reader: R) -> Result<Archive<R>, ZipError> {
        let len = reader.seek(SeekFrom::End(0))?;
        if len < 22 {
            return Err(malformed("shorter than an end-of-central-directory record"));
        }
        let tail_len = len.min(22 + 65_535);
        reader.seek(SeekFrom::Start(len - tail_len))?;
        let mut tail = vec![0u8; tail_len as usize];
        reader.read_exact(&mut tail)?;
        let mut eocd = None;
        for at in (0..=tail.len() - 22).rev() {
            if u32_at(&tail, at) == EOCD_SIG {
                let comment = u16_at(&tail, at + 20) as usize;
                // the comment must reach exactly the end of the file: an EOCD signature inside a comment is not one
                if at + 22 + comment == tail.len() {
                    eocd = Some(at);
                    break;
                }
            }
        }
        let at = eocd.ok_or_else(|| malformed("no end-of-central-directory record"))?;
        let eocd_pos = len - tail_len + at as u64;
        let (disk, cd_disk) = (u16_at(&tail, at + 4), u16_at(&tail, at + 6));
        let (n_disk, n_total) = (u16_at(&tail, at + 8), u16_at(&tail, at + 10));
        let (cd_size, cd_off) = (u32_at(&tail, at + 12), u32_at(&tail, at + 16));
        if disk != 0 || cd_disk != 0 || n_disk != n_total {
            return Err(ZipError::Unsupported("a multi-disk archive".into()));
        }
        if n_total == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_off == 0xFFFF_FFFF {
            return Err(ZipError::Unsupported("ZIP64".into()));
        }
        if usize::from(n_total) > MAX_ENTRIES {
            return Err(malformed(format!("{n_total} entries, more than the {MAX_ENTRIES} read")));
        }
        let (cd_size, cd_off) = (u64::from(cd_size), u64::from(cd_off));
        if cd_off.checked_add(cd_size).is_none_or(|end| end > eocd_pos) {
            return Err(malformed("the central directory runs past the end-of-central-directory record"));
        }
        reader.seek(SeekFrom::Start(cd_off))?;
        let mut cd = vec![0u8; cd_size as usize];
        reader.read_exact(&mut cd)?;
        let mut entries = Vec::with_capacity(usize::from(n_total));
        let mut pos = 0usize;
        for _ in 0..n_total {
            if cd.len() < pos + 46 || u32_at(&cd, pos) != CENTRAL_SIG {
                return Err(malformed("a central-directory record is missing or truncated"));
            }
            let (made_by, flags, method) = (u16_at(&cd, pos + 4), u16_at(&cd, pos + 8), u16_at(&cd, pos + 10));
            let crc = u32_at(&cd, pos + 16);
            let (csize, usize_) = (u32_at(&cd, pos + 20), u32_at(&cd, pos + 24));
            let (nlen, xlen, clen) = (
                usize::from(u16_at(&cd, pos + 28)),
                usize::from(u16_at(&cd, pos + 30)),
                usize::from(u16_at(&cd, pos + 32)),
            );
            let disk_start = u16_at(&cd, pos + 34);
            let external = u32_at(&cd, pos + 38);
            let local = u32_at(&cd, pos + 42);
            if cd.len() < pos + 46 + nlen + xlen + clen {
                return Err(malformed("a central-directory record runs past the directory"));
            }
            if disk_start != 0 {
                return Err(ZipError::Unsupported("an entry on another disk".into()));
            }
            if csize == 0xFFFF_FFFF || usize_ == 0xFFFF_FFFF || local == 0xFFFF_FFFF {
                return Err(ZipError::Unsupported("ZIP64".into()));
            }
            if flags & 0x1 != 0 || flags & 0x40 != 0 {
                return Err(ZipError::Unsupported("an encrypted entry".into()));
            }
            if flags & 0x2000 != 0 {
                return Err(ZipError::Unsupported("a masked local header".into()));
            }
            if method != 0 && method != 8 {
                return Err(ZipError::Unsupported(format!("compression method {method}")));
            }
            if nlen == 0 || nlen > MAX_NAME {
                return Err(malformed("an entry name that is empty or longer than 1024 bytes"));
            }
            let name = std::str::from_utf8(&cd[pos + 46..pos + 46 + nlen])
                .map_err(|_| malformed("an entry name that is not UTF-8"))?
                .to_string();
            entries.push(Entry {
                name,
                method,
                flags,
                crc,
                compressed: u64::from(csize),
                size: u64::from(usize_),
                local_offset: u64::from(local),
                host: (made_by >> 8) as u8,
                external,
                data_start: 0,
            });
            pos += 46 + nlen + xlen + clen;
        }
        if pos != cd.len() {
            return Err(malformed("bytes after the last central-directory record"));
        }
        let mut archive = Archive { reader, entries };
        archive.bind_local_headers(cd_off)?;
        Ok(archive)
    }

    /// Check every local header against its central record and the data of no two entries against each other.
    fn bind_local_headers(&mut self, cd_off: u64) -> Result<(), ZipError> {
        let mut spans: Vec<(u64, u64)> = Vec::with_capacity(self.entries.len());
        for i in 0..self.entries.len() {
            let (local_offset, name_len, compressed, flags, method, size, name) = {
                let e = &self.entries[i];
                (e.local_offset, e.name.len(), e.compressed, e.flags, e.method, e.size, e.name.clone())
            };
            if method == 0 && compressed != size {
                return Err(malformed(format!("a stored entry whose two sizes differ: {}", escape(&name))));
            }
            self.reader.seek(SeekFrom::Start(local_offset))?;
            let mut head = [0u8; 30];
            self.reader.read_exact(&mut head).map_err(|_| malformed("a local header is truncated"))?;
            if u32_at(&head, 0) != LOCAL_SIG {
                return Err(malformed(format!("no local header where the directory says: {}", escape(&name))));
            }
            let (lflags, lmethod) = (u16_at(&head, 6), u16_at(&head, 8));
            let (lnlen, lxlen) = (usize::from(u16_at(&head, 26)), usize::from(u16_at(&head, 28)));
            if lmethod != method || (lflags & 0x1) != 0 || (lflags & 0x8) != (flags & 0x8) {
                return Err(malformed(format!("the local header disagrees with the directory: {}", escape(&name))));
            }
            if lnlen != name_len {
                return Err(malformed(format!("the local header names another entry: {}", escape(&name))));
            }
            let mut lname = vec![0u8; lnlen];
            self.reader.read_exact(&mut lname).map_err(|_| malformed("a local header is truncated"))?;
            if lname != name.as_bytes() {
                return Err(malformed(format!("the local header names another entry: {}", escape(&name))));
            }
            let start = local_offset + 30 + lnlen as u64 + lxlen as u64;
            let end = start.checked_add(compressed).ok_or_else(|| malformed("an entry's data overflows"))?;
            if end > cd_off {
                return Err(malformed(format!("an entry's data runs into the central directory: {}", escape(&name))));
            }
            self.entries[i].data_start = start;
            spans.push((local_offset, end));
        }
        spans.sort_unstable();
        for w in spans.windows(2) {
            if w[1].0 < w[0].1 {
                return Err(malformed("two entries share bytes (overlapping data is how a small archive is made to expand)"));
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Inflate (or copy) entry `index` into `sink`, never producing more than its declared size and never accepting fewer, and
    /// check its CRC-32. `sink` may fail; its error is returned as `Io`.
    pub fn read_entry(&mut self, index: usize, sink: &mut dyn FnMut(&[u8]) -> io::Result<()>) -> Result<(), ZipError> {
        let e = self.entries.get(index).cloned().ok_or_else(|| malformed("no such entry"))?;
        self.reader.seek(SeekFrom::Start(e.data_start))?;
        let mut crc = Crc32::new();
        let mut produced: u64 = 0;
        let mut chunk = |bytes: &[u8], produced: &mut u64| -> Result<(), ZipError> {
            *produced += bytes.len() as u64;
            if *produced > e.size {
                return Err(malformed(format!("{} inflates past its declared size of {} bytes", escape(&e.name), e.size)));
            }
            crc.update(bytes);
            sink(bytes)?;
            Ok(())
        };
        if e.method == 0 {
            let mut left = e.compressed;
            let mut buf = vec![0u8; 64 * 1024];
            while left > 0 {
                let n = buf.len().min(left as usize);
                self.reader.read_exact(&mut buf[..n]).map_err(|_| malformed("a stored entry is truncated"))?;
                chunk(&buf[..n], &mut produced)?;
                left -= n as u64;
            }
        } else {
            let mut state = InflateState::new_boxed(DataFormat::Raw);
            let mut input = vec![0u8; 64 * 1024];
            let mut out = vec![0u8; 256 * 1024];
            let (mut in_len, mut in_pos) = (0usize, 0usize);
            let mut left = e.compressed;
            loop {
                if in_pos == in_len && left > 0 {
                    let n = input.len().min(left as usize);
                    self.reader.read_exact(&mut input[..n]).map_err(|_| malformed("a compressed entry is truncated"))?;
                    left -= n as u64;
                    in_len = n;
                    in_pos = 0;
                }
                let flush = if left == 0 { MZFlush::Finish } else { MZFlush::None };
                let r = inflate(&mut state, &input[in_pos..in_len], &mut out, flush);
                in_pos += r.bytes_consumed;
                if r.bytes_written > 0 {
                    chunk(&out[..r.bytes_written], &mut produced)?;
                }
                match r.status {
                    Ok(MZStatus::StreamEnd) => break,
                    Ok(_) => {}
                    Err(MZError::Buf) => {
                        // no progress: out of input (truncated data), or the output buffer was full and is drained next turn
                        if r.bytes_consumed == 0 && r.bytes_written == 0 && in_pos == in_len && left == 0 {
                            return Err(malformed(format!("{} ends before its deflate stream does", escape(&e.name))));
                        }
                    }
                    Err(other) => {
                        return Err(malformed(format!("{} is not a valid deflate stream ({other:?})", escape(&e.name))));
                    }
                }
            }
            if in_pos != in_len || left != 0 {
                return Err(malformed(format!("{} has bytes after its deflate stream ends", escape(&e.name))));
            }
        }
        if produced != e.size {
            return Err(malformed(format!("{} inflates to {} bytes, not the {} it declares", escape(&e.name), produced, e.size)));
        }
        if crc.finish() != e.crc {
            return Err(malformed(format!("{} fails its CRC-32", escape(&e.name))));
        }
        Ok(())
    }
}

/// An entry name made safe to print: printable ASCII as it is, everything else as `\u{..}`, cut at 80 characters.
#[must_use]
pub fn escape(name: &str) -> String {
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        if i >= 80 {
            out.push_str("...");
            break;
        }
        if c.is_ascii_graphic() || c == ' ' {
            out.push(c);
        } else {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        }
    }
    out
}

/// CRC-32 (IEEE 802.3), the checksum a ZIP entry carries.
pub struct Crc32 {
    state: u32,
}

const fn table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

static TABLE: [u32; 256] = table();

impl Crc32 {
    #[must_use]
    pub fn new() -> Crc32 {
        Crc32 { state: 0xFFFF_FFFF }
    }

    pub fn update(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.state = TABLE[((self.state ^ u32::from(b)) & 0xFF) as usize] ^ (self.state >> 8);
        }
    }

    #[must_use]
    pub fn finish(&self) -> u32 {
        !self.state
    }
}

impl Default for Crc32 {
    fn default() -> Crc32 {
        Crc32::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_the_published_check_value() {
        let mut c = Crc32::new();
        c.update(b"123456789");
        assert_eq!(c.finish(), 0xCBF4_3926);
    }

    #[test]
    fn a_name_is_escaped_for_printing() {
        assert_eq!(escape("a/b.txt"), "a/b.txt");
        assert_eq!(escape("a\nb\u{202e}"), "a\\u{a}b\\u{202e}");
        assert!(escape(&"x".repeat(200)).ends_with("..."));
    }
}
