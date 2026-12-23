//! `iris/audio_in.py` (P7-44, ported at P8-47 stage 2): the caller-supplied audio file `iris cut --audio` muxes, judged BEFORE a browser exists.
//!
//! NO BROWSER, NO FFMPEG, NO DECODER. This module reads one file, once, and says what it is or refuses it by name; nothing here decodes a sample (the decode is Chrome's `decodeAudioData`, the
//! mux Chrome's `MediaRecorder`: iris authors no decoder, encoder or muxer, I-9). What it owns is the DOOR: what may be handed to a browser at all. Every scanner derives an UPPER BOUND on what
//! the decode will hold from the file's own frame structure and [`judge`] refuses a bound past [`MAX_DECODED_BYTES`] with `refused:audio-too-long`; each scan is bounded too (pages, segments, frames,
//! flac candidates), so a hostile file cannot make iris spin before it reaches a browser.
//!
//! THE REASONS ARE THE PYTHON'S, byte for byte (a refusal's text reaches the caller through the cut's result), and so is what the Python RAISES where it does not refuse: a vorbis stream whose
//! identification header says 0 Hz makes `_facts` divide by zero, which `cut.run` turns into `unverified:cut-failed (ZeroDivisionError)`. [`AudioError::Raised`] carries that class so the cut says the
//! same. `tests/audio_in_differential.rs` replays a corpus the frozen module made (the `tests/test_audio_in.py` fixtures, truncations, one-byte corruptions and hostile headers) and compares every
//! fact and every refusal exactly.

use std::io::Read as _;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

use iris_ritual::mp4;
use iris_verdict::{text, Value};

use crate::pyos;

pub const MAX_AUDIO_BYTES: u64 = 64 * 1024 * 1024;
/// float32 PCM at the context's rate, every channel: what `decodeAudioData` will hold in the page.
pub const MAX_DECODED_BYTES: i128 = 256 * 1024 * 1024;
pub const CONTEXT_RATE: i64 = 48000;
pub const MAX_CHANNELS: i64 = 8;
pub const RATE_MIN: i64 = 8000;
pub const RATE_MAX: i64 = 192_000;
pub const MAX_PAGES: i64 = 600_000;
pub const MAX_SEGMENTS: i64 = 2_000_000;
pub const MAX_FRAMES: i64 = 4_000_000;
/// bytes allowed after the last whole frame of an mp3 or ADTS stream (a trailing ID3v1 / APE tag)
pub const TAIL_SLACK: i64 = 64 * 1024;
pub const FORMATS: [&str; 6] = ["wav", "mp3", "ogg", "flac", "m4a", "aac"];
/// AAC decodes to at most this many samples per access unit (2048 for SBR, 1024 for LC).
pub const AAC_MAX_SAMPLES_PER_FRAME: i64 = 2048;
pub const MAX_FLAC_CANDIDATES: i64 = 1_000_000;
pub const TAIL_SECONDS_PER_BYTE_MP3: f64 = 0.001;
pub const TAIL_SECONDS_PER_BYTE_ADTS: f64 = 0.0175;
pub const ADTS_TAIL_MAX: i64 = 4096;

/// `AudioRefused`: a named refusal. `state` is `refused:audio`, `refused:audio-format` or `refused:audio-too-long`; `detail` holds structured facts kept OUT of the sentence (an error's class, a size).
#[derive(Clone, Debug, PartialEq)]
pub struct AudioRefused {
    pub state: String,
    pub reason: String,
    pub detail: Value,
}

/// What [`judge`] can end in besides facts: a refusal, or an exception the frozen module would RAISE (its class name), which the cut reports as `unverified:cut-failed`.
#[derive(Clone, Debug, PartialEq)]
pub enum AudioError {
    Refused(AudioRefused),
    Raised(String),
}

impl From<AudioRefused> for AudioError {
    fn from(r: AudioRefused) -> AudioError {
        AudioError::Refused(r)
    }
}

fn refused(state: &str, reason: String, detail: Value) -> AudioRefused {
    AudioRefused { state: state.to_string(), reason, detail }
}

fn plain(reason: String) -> AudioRefused {
    refused("refused:audio", reason, Value::Dict(vec![]))
}

fn with_error(reason: String, class: &str) -> AudioRefused {
    refused("refused:audio", reason, Value::dict(vec![("error".to_string(), Value::Str(class.to_string()))]))
}

fn fmt(why: String) -> AudioRefused {
    refused("refused:audio-format", why, Value::Dict(vec![]))
}

fn printable(s: &str, limit: usize) -> String {
    text::printable(s, Some(limit)).into_string()
}

/// `os.path.basename`.
fn basename(path: &str) -> &str {
    &path[path.rfind('/').map_or(0, |i| i + 1)..]
}

// ---------------------------------------------------------------------------
// 1. The door: one regular file, read once, hashed as it is read
// ---------------------------------------------------------------------------

/// `read_file(raw)`: `(absolute path, bytes, sha256)`, or `refused:audio`. The whole file is held in memory (at most [`MAX_AUDIO_BYTES`]): the caller pushes it to the page in slices, and
/// what is hashed is exactly what is pushed.
pub fn read_file(raw: &str) -> Result<(String, Vec<u8>, String), AudioError> {
    if raw.is_empty() {
        return Err(plain("the audio is not a path".to_string()).into());
    }
    if raw.chars().any(|c| (c as u32) < 0x20) || raw.contains('\x7f') {
        return Err(plain("the audio's name holds a control character (a NUL or a newline cannot be a file name iris will read)".to_string()).into());
    }
    if raw.starts_with('-') {
        let shown = printable(raw, 120);
        return Err(plain(format!("the audio {} starts with '-'; name it ./{shown}", iris_script::pyrepr::str_repr(&shown))).into());
    }
    let absolute = pyos::abspath(raw).map_err(|class| AudioError::Raised(class.to_string()))?;
    // THE BASENAME ONLY (P7-44 review): a refusal that echoes the absolute path, the error's class or a size tells a caller who did not name it nothing it needs. The class and size stay in `detail`.
    let leaf = basename(&absolute);
    let shown = printable(if leaf.is_empty() { &absolute } else { leaf }, 120);
    let lst = match std::fs::symlink_metadata(&absolute) {
        Ok(m) => m,
        Err(e) => return Err(with_error(format!("the audio {shown} could not be read"), pyos::class_of_error(&e)).into()),
    };
    let kind = lst.file_type();
    if kind.is_symlink() {
        return Err(plain(format!("the audio {shown} is a symbolic link; name the file it points at")).into());
    }
    if !kind.is_file() {
        return Err(plain(format!("the audio {shown} is not a regular file (a FIFO, a device or a directory is never read)")).into());
    }
    if lst.len() == 0 {
        return Err(plain(format!("the audio {shown} is empty")).into());
    }
    if lst.len() > MAX_AUDIO_BYTES {
        return Err(refused(
            "refused:audio",
            format!("the audio {shown} is larger than the {MAX_AUDIO_BYTES} bytes iris reads"),
            Value::dict(vec![("bytes".to_string(), Value::Int(i64::try_from(lst.len()).unwrap_or(i64::MAX)))]),
        )
        .into());
    }
    let opened = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&absolute);
    let mut file = match opened {
        Ok(f) => f,
        Err(e) => return Err(with_error(format!("the audio {shown} could not be opened"), pyos::class_of_error(&e)).into()),
    };
    let st = match file.metadata() {
        Ok(m) => m,
        Err(e) => return Err(with_error(format!("the audio {shown} could not be read"), pyos::class_of_error(&e)).into()),
    };
    if !st.file_type().is_file() || (st.dev(), st.ino()) != (lst.dev(), lst.ino()) {
        return Err(plain(format!("the audio {shown} changed while it was being checked, so iris did not read it")).into());
    }
    // `os.set_blocking(fd, True)`
    // SAFETY: `fd` is the descriptor `file` owns for the length of both calls.
    let blocking = unsafe {
        let fd = file.as_raw_fd();
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 { -1 } else { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) }
    };
    if blocking < 0 {
        let e = std::io::Error::last_os_error();
        return Err(with_error(format!("the audio {shown} could not be read"), pyos::class_of_error(&e)).into());
    }
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut data: Vec<u8> = Vec::with_capacity(usize::try_from(lst.len()).unwrap_or(0));
    let mut block = vec![0u8; 1 << 20];
    loop {
        let got = match file.read(&mut block) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(with_error(format!("the audio {shown} could not be read"), pyos::class_of_error(&e)).into()),
        };
        if got == 0 {
            break;
        }
        if (data.len() + got) as u64 > MAX_AUDIO_BYTES {
            return Err(plain(format!("the audio {shown} grew past the {MAX_AUDIO_BYTES} bytes iris reads while it was read")).into());
        }
        ctx.update(&block[..got]);
        data.extend_from_slice(&block[..got]);
    }
    let digest: String = ctx.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect();
    Ok((absolute, data, digest))
}

// ---------------------------------------------------------------------------
// 2. Scanners: format, rate, channels and an UPPER BOUND on decoded samples
// ---------------------------------------------------------------------------

/// One scanner's answer (`_facts`).
#[derive(Clone, Debug, PartialEq)]
pub struct Scan {
    pub format: &'static str,
    pub codec: &'static str,
    pub sample_rate: i64,
    pub channels: i64,
    pub frames_bound: i64,
    pub frames_claimed: i64,
    pub duration_s: f64,
    pub duration_bound_s: f64,
}

/// `round(x, 4)`: correctly rounded, ties to even on the exact value (Python's `float.__round__`).
fn round4(x: f64) -> f64 {
    if !x.is_finite() {
        return x;
    }
    format!("{x:.4}").parse().unwrap_or(x)
}

/// `_facts(fmt, codec, rate, channels, bound_frames, claimed_frames)`: `bound_frames` is what the decode cannot exceed (per channel); `claimed_frames` is the header's own figure where it carries one.
fn facts(format: &'static str, codec: &'static str, rate: i64, channels: i64, bound_frames: i64, claimed_frames: Option<i64>) -> Result<Scan, AudioError> {
    let claimed = claimed_frames.unwrap_or(bound_frames);
    if rate == 0 {
        // `min(claimed, bound) / float(0)`
        return Err(AudioError::Raised("ZeroDivisionError".to_string()));
    }
    Ok(Scan {
        format,
        codec,
        sample_rate: rate,
        channels,
        frames_bound: bound_frames,
        frames_claimed: claimed,
        duration_s: round4(claimed.min(bound_frames) as f64 / rate as f64),
        duration_bound_s: round4(bound_frames as f64 / rate as f64),
    })
}

fn u16le(b: &[u8], at: usize) -> i64 {
    i64::from(u16::from_le_bytes([b[at], b[at + 1]]))
}

fn u32le(b: &[u8], at: usize) -> i64 {
    i64::from(u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]))
}

fn scan_wav(b: &[u8]) -> Result<Scan, AudioError> {
    if b.len() < 12 || &b[8..12] != b"WAVE" {
        return Err(fmt("a RIFF file that is not WAVE".to_string()).into());
    }
    let (mut pos, mut fmt_chunk, mut size_data, mut start): (usize, Option<(i64, i64, i64, i64, i64)>, Option<i64>, usize) = (12, None, None, 0);
    for _ in 0..64 {
        if pos + 8 > b.len() {
            break;
        }
        let cid = &b[pos..pos + 4];
        let size = u32le(b, pos + 4);
        let body = pos + 8;
        if cid == b"fmt " && fmt_chunk.is_none() {
            // THE FIRST `fmt ` chunk is the one this Chrome decodes with, so a later one is ignored and never trusted over it
            if size < 16 || body + 16 > b.len() {
                return Err(fmt("a wav whose fmt chunk is short".to_string()).into());
            }
            let (mut tag, ch, rate, align, bits) = (u16le(b, body), u16le(b, body + 2), u32le(b, body + 4), u16le(b, body + 12), u16le(b, body + 14));
            if tag == 0xFFFE && size >= 26 && body + 26 <= b.len() {
                tag = u16le(b, body + 24);
            }
            fmt_chunk = Some((tag, ch, rate, align, bits));
        } else if cid == b"data" {
            size_data = Some(size);
            start = body;
            break;
        }
        pos = body + size as usize + (size as usize & 1);
    }
    let Some((tag, ch, rate, align, bits)) = fmt_chunk else {
        return Err(fmt("a wav with no fmt chunk before its data".to_string()).into());
    };
    let Some(size_data) = size_data else {
        return Err(fmt("a wav with no data chunk".to_string()).into());
    };
    if tag != 1 && tag != 3 {
        return Err(fmt(format!("a wav that is not integer or float PCM (format tag {tag})")).into());
    }
    if ![8, 16, 24, 32].contains(&bits) || align != ch * bits / 8 || ch < 1 {
        return Err(fmt("a wav whose sample layout does not add up".to_string()).into());
    }
    if start as i64 + size_data > b.len() as i64 {
        return Err(fmt(format!("a truncated wav: its data chunk claims {size_data} bytes and the file holds {}", b.len() - start)).into());
    }
    let codec: &'static str = match (tag, bits) {
        (3, _) => "pcm_f32",
        (_, 8) => "pcm_s8",
        (_, 16) => "pcm_s16",
        (_, 24) => "pcm_s24",
        _ => "pcm_s32",
    };
    facts("wav", codec, rate, ch, size_data / align, None)
}

fn mp3_rates(version: u8) -> [i64; 3] {
    match version {
        3 => [44100, 48000, 32000],
        2 => [22050, 24000, 16000],
        _ => [11025, 12000, 8000],
    }
}

const MP3_KBPS_V1: [i64; 16] = [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0];
const MP3_KBPS_V2: [i64; 16] = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0];

/// `int(x)` of a finite float (truncation toward zero), as an `i64`.
fn trunc(x: f64) -> i64 {
    x as i64
}

fn scan_mp3(b: &[u8]) -> Result<Scan, AudioError> {
    let mut pos: usize = 0;
    if b.starts_with(b"ID3") {
        if b.len() < 10 {
            return Err(fmt("a truncated ID3 tag".to_string()).into());
        }
        let size = (usize::from(b[6] & 0x7F) << 21) | (usize::from(b[7] & 0x7F) << 14) | (usize::from(b[8] & 0x7F) << 7) | usize::from(b[9] & 0x7F);
        pos = 10 + size + if b[5] & 0x10 != 0 { 10 } else { 0 };
    }
    let mut first: Option<usize> = None;
    let limit = b.len().min(pos + 8192);
    while pos < limit {
        if b[pos] == 0xFF && pos + 1 < b.len() && (b[pos + 1] & 0xE0) == 0xE0 {
            first = Some(pos);
            break;
        }
        pos += 1;
    }
    let Some(first) = first else {
        return Err(fmt("no mp3 frame sync in the first 8 KiB after the tags".to_string()).into());
    };
    pos = first;
    let (mut frames, mut samples, mut rate0, mut ch): (i64, i64, Option<i64>, i64) = (0, 0, None, 1);
    let end = b.len();
    while pos + 4 <= end {
        let (h0, h1, h2, h3) = (b[pos], b[pos + 1], b[pos + 2], b[pos + 3]);
        if h0 != 0xFF || (h1 & 0xE0) != 0xE0 {
            break;
        }
        let version = (h1 >> 3) & 3;
        let layer = (h1 >> 1) & 3;
        let (bri, sri) = (usize::from(h2 >> 4), usize::from((h2 >> 2) & 3));
        if version == 1 || layer != 1 || bri == 0 || bri == 15 || sri == 3 {
            break;
        }
        let v1 = version == 3;
        let kbps = if v1 { MP3_KBPS_V1[bri] } else { MP3_KBPS_V2[bri] };
        let rate = mp3_rates(version)[sri];
        let pad = i64::from((h2 >> 1) & 1);
        let length = (if v1 { 144_000 } else { 72_000 }) * kbps / rate + pad;
        if length < 4 {
            break;
        }
        frames += 1;
        if frames > MAX_FRAMES {
            return Err(fmt(format!("an mp3 of more than {MAX_FRAMES} frames")).into());
        }
        samples += (if v1 { 1152 } else { 576 }) * 1_000_000 / rate;
        if rate0.is_none() {
            rate0 = Some(rate);
        }
        ch = ch.max(if (h3 >> 6) == 3 { 1 } else { 2 });
        pos += length as usize;
    }
    if frames < 2 {
        return Err(fmt("an mp3 with fewer than two whole frames".to_string()).into());
    }
    let tail = end.saturating_sub(pos) as i64;
    let tagged = b.get(pos..pos + 3) == Some(&b"TAG"[..]);
    // a stream may end in a partial frame or a tag; anything much longer is frames the walk lost sync on
    if tail > TAIL_SLACK && tail > (b.len() / 100) as i64 && !tagged {
        return Err(fmt(format!("the mp3's frames stop at byte {pos} of {end} (sync lost; the rest is not read)")).into());
    }
    let rate0 = rate0.unwrap_or(0);
    // `samples` was summed as sample-count * 1e6 / rate per frame: microseconds, so the frame count the decode holds at `rate0` is microseconds * rate0 / 1e6
    let mut bound = trunc((samples * rate0) as f64 / 1_000_000.0) + 1;
    // bytes the walk did not reach could still be frames a decoder resyncs onto: bounded, not ignored
    bound += trunc(tail as f64 * TAIL_SECONDS_PER_BYTE_MP3 * rate0 as f64);
    facts("mp3", "mp3", rate0, ch, bound, None)
}

const ADTS_RATES: [i64; 16] = [96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350, 0, 0, 0];

/// `mp4.ASC_CHANNELS`: the AudioSpecificConfig channel-configuration numbers this reader maps to a channel count (0 means "in a program config element", which is NOT read).
#[must_use]
pub fn asc_channels(cfg: i64) -> Option<i64> {
    match cfg {
        1..=6 => Some(cfg),
        7 | 12 | 14 => Some(8),
        11 => Some(7),
        _ => None,
    }
}

fn scan_adts(b: &[u8]) -> Result<Scan, AudioError> {
    let (mut pos, mut frames, mut blocks, mut rate0, mut ch, end): (usize, i64, i64, Option<i64>, i64, usize) = (0, 0, 0, None, 1, b.len());
    while pos + 7 <= end {
        if b[pos] != 0xFF || (b[pos + 1] & 0xF0) != 0xF0 || (b[pos + 1] & 0x06) != 0 {
            break;
        }
        let sri = usize::from((b[pos + 2] >> 2) & 15);
        let rate = ADTS_RATES[sri];
        if rate == 0 {
            break;
        }
        let length = (usize::from(b[pos + 3] & 3) << 11) | (usize::from(b[pos + 4]) << 3) | usize::from(b[pos + 5] >> 5);
        if length < 7 {
            break;
        }
        let cfg = (i64::from(b[pos + 2] & 1) << 2) | i64::from(b[pos + 3] >> 6);
        let Some(n) = asc_channels(cfg) else {
            return Err(fmt(format!(
                "an aac stream whose channel configuration is {cfg} (0 puts the layout in a program config element iris does not read, and this Chrome decodes none of it)"
            ))
            .into());
        };
        ch = ch.max(n);
        frames += 1;
        if frames > MAX_FRAMES {
            return Err(fmt(format!("an aac stream of more than {MAX_FRAMES} frames")).into());
        }
        blocks += i64::from(b[pos + 6] & 3) + 1;
        if rate0.is_none() {
            rate0 = Some(rate);
        }
        pos += length;
    }
    if frames < 2 {
        return Err(fmt("an aac stream with fewer than two whole ADTS frames".to_string()).into());
    }
    let rest = end as i64 - pos as i64;
    if rest > ADTS_TAIL_MAX {
        return Err(fmt(format!("the aac frames stop at byte {pos} of {end} (sync lost; the rest is not read)")).into());
    }
    let rate0 = rate0.unwrap_or(0);
    let bound = blocks * AAC_MAX_SAMPLES_PER_FRAME + trunc(rest as f64 * TAIL_SECONDS_PER_BYTE_ADTS * rate0 as f64);
    facts("aac", "aac", rate0, ch, bound, Some(blocks * 1024))
}

fn flac_blocksize(code: u8) -> Option<i64> {
    match code {
        1 => Some(192),
        2 => Some(576),
        3 => Some(1152),
        4 => Some(2304),
        5 => Some(4608),
        8 => Some(256),
        9 => Some(512),
        10 => Some(1024),
        11 => Some(2048),
        12 => Some(4096),
        13 => Some(8192),
        14 => Some(16384),
        15 => Some(32768),
        _ => None,
    }
}

fn flac_rate(code: u8) -> Option<i64> {
    match code {
        1 => Some(88200),
        2 => Some(176_400),
        3 => Some(192_000),
        4 => Some(8000),
        5 => Some(16000),
        6 => Some(22050),
        7 => Some(24000),
        8 => Some(32000),
        9 => Some(44100),
        10 => Some(48000),
        11 => Some(96000),
        _ => None,
    }
}

/// The CRC-8 table of the FLAC frame header (polynomial 0x07).
fn crc8_table() -> [u8; 256] {
    let mut table = [0u8; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut c = i as u8;
        for _ in 0..8 {
            c = if c & 0x80 != 0 { (c << 1) ^ 0x07 } else { c << 1 };
        }
        *slot = c;
    }
    table
}

/// `_flac_frame(b, p, end)`: `(blocksize, explicit rate or None, channels)` of the FRAME HEADER at `p` when it is a valid one (reserved bits clear, number well formed, CRC-8 right), else `None`.
fn flac_frame(b: &[u8], p: usize, end: usize, crc: &[u8; 256]) -> Option<(i64, Option<i64>, i64)> {
    if p + 6 > end {
        return None;
    }
    let (bsc, rc) = (b[p + 2] >> 4, b[p + 2] & 15);
    let (ca, ss, reserved) = (b[p + 3] >> 4, (b[p + 3] >> 1) & 7, b[p + 3] & 1);
    if bsc == 0 || rc == 15 || ca > 10 || ss == 3 || reserved != 0 {
        return None;
    }
    let mut q = p + 4;
    let lead = b[q];
    if (0x80..0xC0).contains(&lead) {
        return None;
    }
    let extra: i64 = if lead < 0x80 {
        0
    } else if lead >= 0xFE {
        if lead == 0xFE { 6 } else { -1 }
    } else {
        let (mut extra, mut mask) = (0i64, 0x80u8);
        while lead & mask != 0 {
            extra += 1;
            mask >>= 1;
        }
        extra - 1
    };
    if !(0..=6).contains(&extra) || q + 1 + extra as usize > end {
        return None;
    }
    if (0..extra as usize).any(|i| (b[q + 1 + i] & 0xC0) != 0x80) {
        return None;
    }
    q += 1 + extra as usize;
    let size: Option<i64> = if bsc == 6 {
        if q + 1 > end {
            return None;
        }
        let s = i64::from(b[q]) + 1;
        q += 1;
        Some(s)
    } else if bsc == 7 {
        if q + 2 > end {
            return None;
        }
        let s = (i64::from(b[q]) << 8 | i64::from(b[q + 1])) + 1;
        q += 2;
        Some(s)
    } else {
        flac_blocksize(bsc)
    };
    let mut rate = flac_rate(rc);
    if rc == 12 {
        rate = if q < end { Some(i64::from(b[q]) * 1000) } else { None };
        q += 1;
    } else if rc == 13 || rc == 14 {
        if q + 2 > end {
            return None;
        }
        rate = Some((i64::from(b[q]) << 8 | i64::from(b[q + 1])) * if rc == 13 { 1 } else { 10 });
        q += 2;
    }
    let size = size?;
    if q >= end {
        return None;
    }
    let mut c = 0u8;
    for byte in &b[p..q] {
        c = crc[usize::from(c ^ byte)];
    }
    if c != b[q] {
        return None;
    }
    Some((size, rate.filter(|r| *r != 0), if ca < 8 { i64::from(ca) + 1 } else { 2 }))
}

/// A flac is bounded by WALKING ITS FRAME HEADERS, never by STREAMINFO's total (Chrome decodes every frame the stream holds whatever the total says). Each frame carries its own block size and a CRC-8
/// over its header, so the sum of the block sizes of the valid headers is what a decoder can emit; a coincidence of sync bytes inside the audio only makes the bound larger.
fn scan_flac(b: &[u8]) -> Result<Scan, AudioError> {
    if b.len() < 42 || &b[..4] != b"fLaC" || (b[4] & 0x7F) != 0 {
        return Err(fmt("a flac file whose first metadata block is not STREAMINFO".to_string()).into());
    }
    let mut bits: u64 = 0;
    for byte in &b[18..26] {
        bits = (bits << 8) | u64::from(*byte);
    }
    let rate = ((bits >> 44) & 0xFFFFF) as i64;
    let mut ch = ((bits >> 41) & 7) as i64 + 1;
    let total = (bits & 0xF_FFFF_FFFF) as i64;
    if rate == 0 {
        return Err(fmt("a flac whose STREAMINFO carries no sample rate, so its decoded size cannot be bounded".to_string()).into());
    }
    let mut pos: usize = 4;
    let mut closed = false;
    for _ in 0..4096 {
        // the metadata blocks, ending at the one flagged last
        if pos + 4 > b.len() {
            return Err(fmt("a flac whose metadata runs past the end of the file".to_string()).into());
        }
        let (last, kind) = (b[pos] >> 7, b[pos] & 0x7F);
        if kind == 127 {
            return Err(fmt("a flac with an invalid metadata block type".to_string()).into());
        }
        pos += 4 + (usize::from(b[pos + 1]) << 16 | usize::from(b[pos + 2]) << 8 | usize::from(b[pos + 3]));
        if last != 0 {
            closed = true;
            break;
        }
    }
    if !closed {
        return Err(fmt("a flac with more than 4096 metadata blocks".to_string()).into());
    }
    let crc = crc8_table();
    let (mut seconds, mut frames, mut candidates) = (0.0_f64, 0i64, 0i64);
    let end = b.len();
    // `re.finditer(b"\xff[\xf8\xf9]", b, pos)`: leftmost, non-overlapping
    let mut i = pos;
    while i + 1 < end {
        if b[i] == 0xFF && (b[i + 1] == 0xF8 || b[i + 1] == 0xF9) {
            let at = i;
            i += 2;
            candidates += 1;
            if candidates > MAX_FLAC_CANDIDATES {
                return Err(fmt(format!("a flac with more than {MAX_FLAC_CANDIDATES} possible frame headers (the rest is not read)")).into());
            }
            let Some((size, explicit, frame_ch)) = flac_frame(b, at, end, &crc) else { continue };
            let divisor = match explicit {
                Some(e) => e.min(rate),
                None => rate,
            };
            seconds += size as f64 / divisor as f64;
            ch = ch.max(frame_ch);
            frames += 1;
        } else {
            i += 1;
        }
    }
    if frames == 0 {
        return Err(fmt("a flac with no valid frame header after its metadata".to_string()).into());
    }
    let bound = trunc(seconds * rate as f64) + 1;
    facts("flac", "flac", rate, ch, bound, if total != 0 { Some(total) } else { None })
}

/// `_opus_toc_samples(toc, nxt)`: 48 kHz samples one Opus packet decodes to, from its TOC byte (RFC 6716 section 3.1) and the byte after it (the frame count of code 3).
fn opus_toc_samples(toc: u8, nxt: Option<u8>) -> i64 {
    let config = usize::from(toc >> 3);
    let size: i64 = if config < 12 {
        [480, 960, 1920, 2880][config & 3]
    } else if config < 16 {
        [480, 960][config & 1]
    } else {
        [120, 240, 480, 960][config & 3]
    };
    let n = match toc & 3 {
        0 => 1,
        1 | 2 => 2,
        _ => nxt.map_or(1, |x| i64::from(x & 0x3F)),
    };
    size * n
}

fn scan_ogg(b: &[u8]) -> Result<Scan, AudioError> {
    let (mut pos, end, mut pages, mut segments): (usize, usize, i64, i64) = (0, b.len(), 0, 0);
    let mut serial: Option<i64> = None;
    let (mut codec, mut rate, mut ch, mut bs1): (Option<&'static str>, Option<i64>, i64, i64) = (None, None, 1, 0);
    let mut packet_index: i64 = 0;
    let mut open_packet = false;
    let (mut audio_packets, mut samples, mut last_granule): (i64, i64, i64) = (0, 0, -1);
    while pos + 27 <= end {
        if &b[pos..pos + 4] != b"OggS" {
            return Err(fmt(format!("the ogg stream lost its page sync at byte {pos}")).into());
        }
        pages += 1;
        if pages > MAX_PAGES {
            return Err(fmt(format!("an ogg of more than {MAX_PAGES} pages")).into());
        }
        let htype = b[pos + 5];
        let granule = i64::from_le_bytes(b[pos + 6..pos + 14].try_into().expect("eight bytes"));
        let ser = u32le(b, pos + 14);
        let nseg = usize::from(b[pos + 26]);
        if pos + 27 + nseg > end {
            return Err(fmt("a truncated ogg page header".to_string()).into());
        }
        let table = &b[pos + 27..pos + 27 + nseg];
        let body = pos + 27 + nseg;
        let size: usize = table.iter().map(|x| usize::from(*x)).sum();
        match serial {
            None => serial = Some(ser),
            Some(s) if s != ser => return Err(fmt("an ogg with more than one logical stream (chained or multiplexed)".to_string()).into()),
            Some(_) => {}
        }
        if body + size > end {
            return Err(fmt(format!("a truncated ogg page: it claims {size} body bytes and the file holds {}", end - body)).into());
        }
        segments += nseg as i64;
        if segments > MAX_SEGMENTS {
            return Err(fmt(format!("an ogg of more than {MAX_SEGMENTS} segments")).into());
        }
        if codec.is_none() {
            let head = &b[body..end.min(body + 30)];
            if head.len() >= 19 && &head[..8] == b"OpusHead" {
                codec = Some("opus");
                rate = Some(48000);
                ch = i64::from(head[9]);
            } else if head.len() >= 30 && &head[..7] == b"\x01vorbis" {
                codec = Some("vorbis");
                ch = i64::from(head[11]);
                rate = Some(u32le(head, 12));
                bs1 = 1i64 << (head[28] >> 4);
            } else {
                return Err(fmt("an ogg stream that is neither opus nor vorbis".to_string()).into());
            }
        }
        if granule >= 0 {
            last_granule = granule;
        }
        // packets: a lace value below 255 ends one; a packet starts at the segment after one
        let cont = htype & 1 != 0;
        let mut offset = body;
        let mut starting = !(cont && open_packet);
        for lace in table {
            let lace = usize::from(*lace);
            if starting {
                let header_packets = if codec == Some("opus") { 2 } else { 3 };
                if packet_index >= header_packets {
                    audio_packets += 1;
                    if codec == Some("opus") {
                        let toc = if lace > 0 && offset < end { b[offset] } else { 0 };
                        let nxt = if lace > 1 && offset + 1 < end { Some(b[offset + 1]) } else { None };
                        samples += opus_toc_samples(toc, nxt);
                    }
                }
                starting = false;
            }
            offset += lace;
            if lace < 255 {
                packet_index += 1;
                starting = true;
            }
        }
        if nseg > 0 {
            open_packet = table[nseg - 1] == 255;
        }
        pos = body + size;
    }
    if pos != end {
        return Err(fmt(format!("the ogg stream ends in {} stray byte(s)", end - pos)).into());
    }
    if codec.is_none() || audio_packets == 0 {
        return Err(fmt("an ogg stream with no audio packet".to_string()).into());
    }
    let Some(rate) = rate.filter(|_| ch >= 1) else {
        return Err(fmt("an ogg stream whose header carries no rate or channel count".to_string()).into());
    };
    if codec == Some("opus") {
        // a packet decodes at 48 kHz regardless of `input rate`, and so does the context's resample
        return facts("ogg", "opus", 48000, ch, samples, Some(if last_granule >= 0 { last_granule.max(0) } else { samples }));
    }
    let bound = audio_packets * (bs1 / 2);
    facts("ogg", "vorbis", rate, ch, bound, Some(if last_granule >= 0 { last_granule } else { bound }))
}

fn int_of(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Int(i)) => Some(*i),
        _ => None,
    }
}

/// `t.get(a) or t.get(b)`: Python's `or` on two optional integers (zero and absent are both falsy).
fn or_int(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match a {
        Some(x) if x != 0 => Some(x),
        _ => b,
    }
}

/// An m4a is bounded by its sample table AND by the codec's own configuration: the decoder reads the AudioSpecificConfig in `esds`, not the sample entry's rate and channel fields. An access unit
/// decodes to 1024 samples at the CONFIG's core rate (2048 at the output rate when SBR doubles it), so the longer of that and the entry's own reading is the bound.
fn scan_m4a(b: &[u8]) -> Result<Scan, AudioError> {
    let info = mp4::read_bytes(b, "<bytes>").to_value();
    if info.get("ok") != Some(&Value::Bool(true)) {
        let err = match info.get("error") {
            Some(Value::Null) | None => "None".to_string(),
            Some(v) => iris_script::pyrepr::str_of(v),
        };
        return Err(fmt(format!("an mp4 whose box tree does not parse ({})", printable(&err, 120))).into());
    }
    let tracks: Vec<&Value> = match info.get("tracks") {
        Some(Value::List(l)) => l.iter().collect(),
        _ => Vec::new(),
    };
    let kind_is = |t: &Value, k: &str| t.get("kind").and_then(Value::as_str) == Some(k);
    if tracks.iter().any(|t| kind_is(t, "video")) {
        return Err(fmt("an mp4 that carries a video track (iris takes an audio-only m4a, not a film)".to_string()).into());
    }
    let audio: Vec<&&Value> = tracks.iter().filter(|t| kind_is(t, "audio")).collect();
    if audio.len() != 1 {
        return Err(fmt(format!("an mp4 with {} audio tracks (exactly one is read)", audio.len())).into());
    }
    let t: &Value = audio[0];
    if t.get("sample_entry").and_then(Value::as_str) != Some("mp4a") {
        let shown = match t.get("sample_entry") {
            Some(Value::Null) | None => "None".to_string(),
            Some(v) => iris_script::pyrepr::str_of(v),
        };
        return Err(fmt(format!("an mp4 whose audio is {}, not AAC (mp4a)", iris_script::pyrepr::str_repr(&printable(&shown, 12)))).into());
    }
    let rate = or_int(int_of(t.get("audio_rate")), int_of(t.get("media_timescale"))).filter(|r| *r != 0);
    let entry_ch = or_int(int_of(t.get("audio_channels")), Some(1)).unwrap_or(1);
    let frames = or_int(or_int(int_of(t.get("samples")), int_of(t.get("sample_count"))), Some(0)).unwrap_or(0);
    let (Some(rate), true) = (rate, frames != 0) else {
        return Err(fmt("an m4a with no sample table the decoded length could be bounded from".to_string()).into());
    };
    let (asc_rate, asc_cfg) = (int_of(t.get("asc_rate")), int_of(t.get("asc_channel_config")));
    let Some(asc_rate) = asc_rate.filter(|r| *r != 0) else {
        return Err(fmt("an m4a whose AAC configuration (esds) cannot be read, so the length and layout the decoder will produce cannot be bounded".to_string()).into());
    };
    let Some(asc_ch) = asc_cfg.and_then(asc_channels) else {
        let shown = asc_cfg.map_or("None".to_string(), |c| c.to_string());
        return Err(fmt(format!("an m4a whose channel configuration is {} (0 puts the layout in a program config element iris does not read)", printable(&shown, 8))).into());
    };
    // `max(2048 / float(rate), 1024.0 / asc_rate)`: the second only when it is larger
    let (by_entry, by_config) = (AAC_MAX_SAMPLES_PER_FRAME as f64 / rate as f64, 1024.0 / asc_rate as f64);
    let per_unit_s = if by_config > by_entry { by_config } else { by_entry };
    let claimed = match (int_of(t.get("media_duration_units")).filter(|u| *u != 0), int_of(t.get("media_timescale")).filter(|s| *s != 0)) {
        (Some(units), Some(scale)) => Some(trunc(units as f64 * rate as f64 / scale as f64)),
        _ => None,
    };
    facts("m4a", "aac", rate, entry_ch.max(asc_ch), trunc(frames as f64 * per_unit_s * rate as f64) + 1, claimed)
}

/// `sniff(head)`: `wav`, `ogg`, `flac`, `mp3`, `m4a`, `aac` or `None`, from a file's first bytes. Never from a name.
#[must_use]
pub fn sniff(head: &[u8]) -> Option<&'static str> {
    let at = |from: usize, to: usize| head.get(from..to.min(head.len())).unwrap_or(&[]);
    if at(0, 4) == b"RIFF" && at(8, 12) == b"WAVE" {
        return Some("wav");
    }
    if at(0, 4) == b"OggS" {
        return Some("ogg");
    }
    if at(0, 4) == b"fLaC" {
        return Some("flac");
    }
    if at(4, 8) == b"ftyp" {
        return Some("m4a");
    }
    if at(0, 3) == b"ID3" {
        return Some("mp3");
    }
    if head.len() >= 2 && head[0] == 0xFF && (head[1] & 0xE0) == 0xE0 {
        // ADTS has layer bits 00; an mp3 frame has layer 01 (III)
        return Some(if (head[1] & 0x06) == 0 { "aac" } else { "mp3" });
    }
    None
}

/// What [`judge`] returns: the scanner's facts, the file's name, hash and size, the decoded-size bound, and the bytes (for the push; never serialised).
#[derive(Clone, Debug, PartialEq)]
pub struct Judged {
    pub scan: Scan,
    pub name: String,
    pub sha256: String,
    pub bytes: i64,
    pub decoded_bytes_bound: i128,
    pub data: Vec<u8>,
}

impl Judged {
    /// `public(facts)`: the facts a sidecar carries, in the frozen dict's key order, everything but the bytes.
    #[must_use]
    pub fn public(&self) -> Value {
        let s = &self.scan;
        Value::dict(vec![
            ("format".to_string(), Value::Str(s.format.to_string())),
            ("codec".to_string(), Value::Str(s.codec.to_string())),
            ("sample_rate".to_string(), Value::Int(s.sample_rate)),
            ("channels".to_string(), Value::Int(s.channels)),
            ("frames_bound".to_string(), Value::Int(s.frames_bound)),
            ("frames_claimed".to_string(), Value::Int(s.frames_claimed)),
            ("duration_s".to_string(), Value::Float(s.duration_s)),
            ("duration_bound_s".to_string(), Value::Float(s.duration_bound_s)),
            ("name".to_string(), Value::Str(self.name.clone())),
            ("sha256".to_string(), Value::Str(self.sha256.clone())),
            ("bytes".to_string(), Value::Int(self.bytes)),
            ("decoded_bytes_bound".to_string(), i64::try_from(self.decoded_bytes_bound).map_or_else(|_| Value::BigInt(self.decoded_bytes_bound.to_string()), Value::Int)),
        ])
    }
}

/// `judge(raw)`: read, hash and scan one supplied audio file. No browser is involved and nothing is decoded.
pub fn judge(raw: &str) -> Result<Judged, AudioError> {
    let (absolute, data, digest) = read_file(raw)?;
    judge_bytes(&absolute, data, digest)
}

/// The half of [`judge`] after the file was read: `absolute` names the file in a refusal, `data` and `digest` are what [`read_file`] returned.
pub fn judge_bytes(absolute: &str, data: Vec<u8>, digest: String) -> Result<Judged, AudioError> {
    let Some(kind) = sniff(&data[..data.len().min(16)]) else {
        return Err(fmt(format!(
            "the audio {} is not one of {} by its own first bytes (the name is never trusted)",
            printable(basename(absolute), 120),
            FORMATS.join(", ")
        ))
        .into());
    };
    let scan = match kind {
        "wav" => scan_wav(&data)?,
        "mp3" => scan_mp3(&data)?,
        "ogg" => scan_ogg(&data)?,
        "flac" => scan_flac(&data)?,
        "m4a" => scan_m4a(&data)?,
        _ => scan_adts(&data)?,
    };
    let (rate, ch) = (scan.sample_rate, scan.channels);
    if !(RATE_MIN..=RATE_MAX).contains(&rate) {
        return Err(fmt(format!("a sample rate of {rate} Hz (iris takes {RATE_MIN} to {RATE_MAX})")).into());
    }
    if !(1..=MAX_CHANNELS).contains(&ch) {
        return Err(fmt(format!("{ch} channels (iris takes 1 to {MAX_CHANNELS})")).into());
    }
    // decoded at the context's rate: the bound in frames of the file's rate, resampled
    let decoded = i128::from(trunc(scan.duration_bound_s * CONTEXT_RATE as f64)) * i128::from(ch) * 4;
    if decoded > MAX_DECODED_BYTES {
        return Err(refused(
            "refused:audio-too-long",
            format!(
                "the audio would decode to at most {:.1} s, {ch} channel(s) at {CONTEXT_RATE} Hz: {decoded} bytes of float PCM, past the {MAX_DECODED_BYTES} iris holds (the file is only {} bytes: a compressed file is no bound on what it decodes to)",
                scan.duration_bound_s,
                data.len()
            ),
            Value::Dict(vec![]),
        )
        .into());
    }
    let name = printable(basename(absolute), 120);
    let bytes = data.len() as i64;
    Ok(Judged { scan, name, sha256: digest, bytes, decoded_bytes_bound: decoded, data })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wav(rate: u32, ch: u16, bits: u16, data_bytes: u32, present: usize) -> Vec<u8> {
        let align = ch * bits / 8;
        let mut b = Vec::new();
        b.extend_from_slice(b"RIFF");
        b.extend_from_slice(&(36 + data_bytes).to_le_bytes());
        b.extend_from_slice(b"WAVEfmt ");
        b.extend_from_slice(&16u32.to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&ch.to_le_bytes());
        b.extend_from_slice(&rate.to_le_bytes());
        b.extend_from_slice(&(rate * u32::from(align)).to_le_bytes());
        b.extend_from_slice(&align.to_le_bytes());
        b.extend_from_slice(&bits.to_le_bytes());
        b.extend_from_slice(b"data");
        b.extend_from_slice(&data_bytes.to_le_bytes());
        b.extend(std::iter::repeat(0u8).take(present));
        b
    }

    fn judged(data: Vec<u8>) -> Result<Judged, AudioError> {
        judge_bytes("/x/a.wav", data, "0".repeat(64))
    }

    #[test]
    fn a_whole_wav_is_judged_by_its_data_chunk() {
        let j = judged(wav(48000, 1, 16, 96000, 96000)).unwrap();
        assert_eq!((j.scan.format, j.scan.sample_rate, j.scan.channels, j.scan.frames_bound), ("wav", 48000, 1, 48000));
        assert_eq!(j.scan.duration_s, 1.0);
        assert_eq!(j.decoded_bytes_bound, 48000 * 4);
    }

    #[test]
    fn a_wav_that_claims_more_than_the_file_holds_is_refused_by_name() {
        let Err(AudioError::Refused(r)) = judged(wav(48000, 1, 16, 96000, 10)) else { panic!("refused") };
        assert_eq!((r.state.as_str(), r.reason.as_str()), ("refused:audio-format", "a truncated wav: its data chunk claims 96000 bytes and the file holds 10"));
    }

    #[test]
    fn a_compressed_file_is_no_bound_on_what_it_decodes_to() {
        // 187.5 s of 8 kHz eight-channel audio claims 288,000,000 bytes of float PCM at the context's rate: past the 256 MiB the page holds
        let Err(AudioError::Refused(r)) = judged(wav(8000, 8, 8, 12_000_000, 12_000_000)) else { panic!("refused") };
        assert_eq!(r.state, "refused:audio-too-long");
        assert!(r.reason.starts_with("the audio would decode to at most 187.5 s, 8 channel(s) at 48000 Hz: 288000000 bytes of float PCM, past the 268435456 iris holds"), "{}", r.reason);
    }

    #[test]
    fn a_name_is_never_trusted_for_the_format() {
        let Err(AudioError::Refused(r)) = judged(b"this is a text file with an audio name".to_vec()) else { panic!("refused") };
        assert_eq!(r.reason, "the audio a.wav is not one of wav, mp3, ogg, flac, m4a, aac by its own first bytes (the name is never trusted)");
    }

    #[test]
    fn a_vorbis_header_that_says_zero_hertz_is_a_zero_division_not_a_refusal() {
        // the frozen `_facts` divides by `float(rate)`: the Python raises, `cut.run` says `unverified:cut-failed (ZeroDivisionError)`
        assert!(matches!(facts("ogg", "vorbis", 0, 1, 10, None), Err(AudioError::Raised(c)) if c == "ZeroDivisionError"));
    }

    #[test]
    fn the_channel_map_is_the_mp4_readers() {
        let got: Vec<Option<i64>> = (0..=14).map(asc_channels).collect();
        assert_eq!(got, vec![None, Some(1), Some(2), Some(3), Some(4), Some(5), Some(6), Some(8), None, None, None, Some(7), Some(8), None, Some(8)]);
    }
}
