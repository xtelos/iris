//! `iris/mp4.py` (P8-44 stage 4): the pure-Rust ISO base media (MP4) box reader a take judges the film Chrome wrote with.
//!
//! IT READS AND NEVER WRITES (the line `REEL-MAP.md` draws, and I-9 here: iris authors no encoder or muxer in any language). The box tree is the file's own account
//! of itself, the only check iris can make without asking the encoder whether it liked its own output. [`read`] never fails: a file that cannot be walked is a
//! result with `ok` false and `error` named, exactly as `mp4.read` answers it, and the strings of a fault are the Python's byte for byte (the take's `container`
//! block and its `unverified:container` reason carry them: `truncated: box 'an m' runs to 1852797984, past the end at 10`).
//!
//! One deliberate port detail: the Python's `struct.error` text is reproduced (`malformed: error: unpack_from requires a buffer of at least N bytes ...`), because it
//! reaches a reason string when a box header is whole and its body is not.

use std::collections::HashMap;
use std::io::Read as _;
use std::os::unix::fs::MetadataExt;

use iris_verdict::Value;

/// `mp4.MAX_DEPTH`: the deepest nesting [`walk`] follows. A conformance build may be handed another (`IRIS_CONFORMANCE_CONSTANT=mp4.MAX_DEPTH=1`, the seam of
/// `st-cli-record-the-box-tree-nests-deeper-than-allowed`).
pub const MAX_DEPTH: usize = 64;
/// `mp4.MAX_TRUN_SAMPLES`.
pub const MAX_TRUN_SAMPLES: u64 = 1 << 22;
/// `mp4.MAX_READ_BYTES`.
pub const MAX_READ_BYTES: u64 = 256 * 1024 * 1024;

const CONTAINERS: [&str; 12] = ["moov", "trak", "mdia", "minf", "stbl", "mvex", "moof", "traf", "mfra", "edts", "dinf", "udta"];
const SAMPLE_ENTRY_HEADER: usize = 8;
const VISUAL_SAMPLE_ENTRY_BODY: usize = 70;
const AUDIO_SAMPLE_ENTRIES: [&str; 22] = [
    "mp4a", "Opus", "ac-3", "ec-3", "alac", "fLaC", "samr", "sawb", "sowt", "twos", "ulaw", "alaw", "lpcm", "ipcm", "fpcm", "in24", "in32", "fl32", "fl64", "mp3 ", ".mp3", "enca",
];
const ASC_RATES: [u64; 13] = [96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350];

fn is_audio_entry(t: &str) -> bool {
    AUDIO_SAMPLE_ENTRIES.contains(&t)
}

fn max_depth() -> usize {
    crate::seam::constant("mp4", "MAX_DEPTH").and_then(|v| v.trim().parse::<usize>().ok()).unwrap_or(MAX_DEPTH)
}

/// What stopped a walk: a box that does not hold together (`truncated:`) or a field that was not where its header said (`malformed:`).
#[derive(Debug)]
enum Fault {
    Truncated(String),
    Malformed(String),
}

type W<T> = Result<T, Fault>;

fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| c as char).collect()
}

fn short(data: &[u8], off: usize, need: usize) -> Fault {
    Fault::Malformed(format!("error: unpack_from requires a buffer of at least {} bytes for unpacking {} bytes at offset {} (actual buffer size is {})", off + need, need, off, data.len()))
}

fn u32_at(d: &[u8], off: usize) -> W<u64> {
    let s = d.get(off..off + 4).ok_or_else(|| short(d, off, 4))?;
    Ok(u64::from(u32::from_be_bytes([s[0], s[1], s[2], s[3]])))
}

fn u64_at(d: &[u8], off: usize) -> W<u64> {
    let s = d.get(off..off + 8).ok_or_else(|| short(d, off, 8))?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Ok(u64::from_be_bytes(a))
}

fn u16_at(d: &[u8], off: usize) -> W<u64> {
    let s = d.get(off..off + 2).ok_or_else(|| short(d, off, 2))?;
    Ok(u64::from(u16::from_be_bytes([s[0], s[1]])))
}

fn byte_at(d: &[u8], off: usize) -> W<u8> {
    d.get(off).copied().ok_or_else(|| Fault::Malformed("IndexError: index out of range".to_string()))
}

/// `data[a:b]` with Python's clamping.
fn slice(d: &[u8], a: usize, b: usize) -> &[u8] {
    let a = a.min(d.len());
    let b = b.min(d.len()).max(a);
    &d[a..b]
}

/// One step of `mp4._boxes`: the box at `off` inside `[off, end)`, as `(type, body_start, stop)`, or `None` when fewer than a header's bytes remain.
fn next_box(data: &[u8], off: usize, end: usize) -> W<Option<(String, usize, usize)>> {
    if off + 8 > end {
        return Ok(None);
    }
    let mut size = u32_at(data, off)?;
    let typ = latin1(slice(data, off + 4, off + 8));
    let mut head = 8u64;
    if size == 1 {
        if off + 16 > end {
            return Err(Fault::Truncated("64 bit size header past end of file".to_string()));
        }
        size = u64_at(data, off + 8)?;
        head = 16;
    } else if size == 0 {
        size = (end - off) as u64;
    }
    if size < head {
        return Err(Fault::Truncated(format!("box '{typ}' declares size {size}, smaller than its header")));
    }
    let stop = (off as u64).saturating_add(size);
    if stop > end as u64 {
        return Err(Fault::Truncated(format!("box '{typ}' runs to {stop}, past the end at {end}")));
    }
    Ok(Some((typ, off + head as usize, stop as usize)))
}

fn full(data: &[u8], off: usize) -> W<(u8, u64, usize)> {
    let v = byte_at(data, off)?;
    let f = slice(data, off + 1, off + 4);
    let mut flags = 0u64;
    for &b in f {
        flags = (flags << 8) | u64::from(b);
    }
    Ok((v, flags, off + 4))
}

#[derive(Clone, Default, Debug)]
struct Track {
    handler: Option<String>,
    kind: Option<String>,
    width: Option<f64>,
    height: Option<f64>,
    sample_entry: Option<String>,
    avc_profile: Option<u8>,
    avc_level: Option<u8>,
    media_timescale: Option<u64>,
    media_duration_units: Option<u64>,
    track_id: Option<u64>,
    sample_count: Option<u64>,
    /// `stz2`'s count (the compact sample-size box, which the frozen reader does not know): read for [`Film::declared_tracks`] only and never shown by [`Film::to_value`].
    compact_count: Option<u64>,
    audio_channels: Option<u64>,
    audio_rate: Option<u64>,
    asc: Option<(u64, u64, u64)>,
    per: Option<PerTrack>,
    first_decode_s: Option<f64>,
}

#[derive(Clone, Debug)]
struct PerTrack {
    samples: u64,
    duration_units: Option<u64>,
    duration_s: Option<f64>,
    fps: Option<Option<f64>>,
}

#[derive(Default)]
struct Row {
    samples: u64,
    durations: Vec<u64>,
    sizes: Vec<u64>,
}

/// `mp4.read`'s dict, typed. [`Film::to_value`] gives the Python's key order.
#[derive(Clone, Debug, Default)]
pub struct Film {
    pub path: String,
    pub ok: bool,
    pub error: Option<String>,
    pub size_bytes: Option<u64>,
    pub brand: Option<String>,
    pub compatible: Vec<String>,
    pub boxes_top: Vec<String>,
    pub movie_timescale: Option<u64>,
    pub movie_duration_units: Option<u64>,
    pub movie_duration_s: Option<f64>,
    pub media_timescale: Option<u64>,
    pub media_duration_units: Option<u64>,
    pub track_width: Option<f64>,
    pub track_height: Option<f64>,
    pub sample_entry: Option<String>,
    pub avc_profile: Option<u8>,
    pub avc_level: Option<u8>,
    pub track_count: usize,
    tracks: Vec<Track>,
    pub fragments: u64,
    pub fragment_sequences: Vec<u64>,
    pub has_mfra: bool,
    pub sequences_contiguous: Option<bool>,
    pub sample_bytes: u64,
    pub sample_bytes_match_mdat: Option<bool>,
    pub complete: Option<bool>,
    pub incomplete_reason: Option<String>,
    pub mdat_count: u64,
    pub mdat_bytes: u64,
    pub samples: u64,
    pub sample_durations: Vec<u64>,
    pub sample_sizes: Vec<u64>,
    pub samples_all_tracks: Option<u64>,
    pub trex_default_sample_duration: Option<u64>,
    pub duration_from_samples_s: Option<f64>,
    pub fps_from_samples: Option<f64>,
    pub constant_frame_duration: Option<bool>,
    pub distinct_sample_durations: Vec<u64>,
    pub bytes_per_second: Option<f64>,
}

fn blank(path: &str) -> Film {
    Film { path: path.to_string(), ..Film::default() }
}

fn int(n: u64) -> Value {
    i64::try_from(n).map_or_else(|_| Value::BigInt(n.to_string()), Value::Int)
}

fn oint(n: Option<u64>) -> Value {
    n.map_or(Value::Null, int)
}

fn ofloat(f: Option<f64>) -> Value {
    f.map_or(Value::Null, Value::Float)
}

fn ostr(s: &Option<String>) -> Value {
    s.as_ref().map_or(Value::Null, |x| Value::Str(x.clone()))
}

fn obool(b: Option<bool>) -> Value {
    b.map_or(Value::Null, Value::Bool)
}

fn strs(v: &[String]) -> Value {
    Value::List(v.iter().map(|x| Value::Str(x.clone())).collect())
}

fn ints(v: &[u64]) -> Value {
    Value::List(v.iter().map(|&x| int(x)).collect())
}

impl Track {
    fn to_value(&self) -> Value {
        let mut d = Value::dict(vec![]);
        d.insert("handler", ostr(&self.handler));
        d.insert("kind", ostr(&self.kind));
        d.insert("width", ofloat(self.width));
        d.insert("height", ofloat(self.height));
        d.insert("sample_entry", ostr(&self.sample_entry));
        d.insert("avc_profile", self.avc_profile.map_or(Value::Null, |x| Value::Int(i64::from(x))));
        d.insert("avc_level", self.avc_level.map_or(Value::Null, |x| Value::Int(i64::from(x))));
        d.insert("media_timescale", oint(self.media_timescale));
        d.insert("media_duration_units", oint(self.media_duration_units));
        d.insert("track_id", oint(self.track_id));
        if let Some(n) = self.sample_count {
            d.insert("sample_count", int(n));
        }
        if let Some(n) = self.audio_channels {
            d.insert("audio_channels", int(n));
        }
        if let Some(n) = self.audio_rate {
            d.insert("audio_rate", int(n));
        }
        if let Some((a, r, c)) = self.asc {
            d.insert("asc_object_type", int(a));
            d.insert("asc_rate", int(r));
            d.insert("asc_channel_config", int(c));
        }
        if let Some(p) = &self.per {
            d.insert("samples", int(p.samples));
            d.insert("duration_units", oint(p.duration_units));
            if let Some(s) = p.duration_s {
                d.insert("duration_s", Value::Float(s));
            }
            if let Some(f) = p.fps {
                d.insert("fps_from_samples", ofloat(f));
            }
        }
        if let Some(f) = self.first_decode_s {
            d.insert("first_decode_s", Value::Float(f));
        }
        d
    }
}

impl Film {
    /// Each track's kind (`video`, `audio` or `other`, as `tracks[].kind`) with the number of samples the file DECLARES for it: the sample table's own count (`stsz` or `stz2`) plus every
    /// sample of every fragment that names the track (`trun`). Not a read of the media data, and not part of [`Film::to_value`]: a stream copy keeps this number, which is why a
    /// remux is checked against it (P8-48 review round 2, MED-2).
    #[must_use]
    pub fn declared_tracks(&self) -> Vec<(String, u64)> {
        self.tracks
            .iter()
            .map(|t| {
                let table = t.sample_count.unwrap_or(0).saturating_add(t.compact_count.unwrap_or(0));
                (t.kind.clone().unwrap_or_default(), table.saturating_add(t.per.as_ref().map_or(0, |p| p.samples)))
            })
            .collect()
    }

    /// The dict `mp4.read` returns, in its key order.
    #[must_use]
    pub fn to_value(&self) -> Value {
        Value::dict(vec![
            ("path".into(), Value::Str(self.path.clone())),
            ("ok".into(), Value::Bool(self.ok)),
            ("error".into(), ostr(&self.error)),
            ("size_bytes".into(), oint(self.size_bytes)),
            ("brand".into(), ostr(&self.brand)),
            ("compatible".into(), strs(&self.compatible)),
            ("boxes_top".into(), strs(&self.boxes_top)),
            ("movie_timescale".into(), oint(self.movie_timescale)),
            ("movie_duration_units".into(), oint(self.movie_duration_units)),
            ("movie_duration_s".into(), ofloat(self.movie_duration_s)),
            ("media_timescale".into(), oint(self.media_timescale)),
            ("media_duration_units".into(), oint(self.media_duration_units)),
            ("track_width".into(), ofloat(self.track_width)),
            ("track_height".into(), ofloat(self.track_height)),
            ("sample_entry".into(), ostr(&self.sample_entry)),
            ("avc_profile".into(), self.avc_profile.map_or(Value::Null, |x| Value::Int(i64::from(x)))),
            ("avc_level".into(), self.avc_level.map_or(Value::Null, |x| Value::Int(i64::from(x)))),
            ("track_count".into(), Value::Int(self.track_count as i64)),
            ("tracks".into(), Value::List(self.tracks.iter().map(Track::to_value).collect())),
            ("fragments".into(), int(self.fragments)),
            ("fragment_sequences".into(), ints(&self.fragment_sequences)),
            ("has_mfra".into(), Value::Bool(self.has_mfra)),
            ("sequences_contiguous".into(), obool(self.sequences_contiguous)),
            ("sample_bytes".into(), int(self.sample_bytes)),
            ("sample_bytes_match_mdat".into(), obool(self.sample_bytes_match_mdat)),
            ("complete".into(), obool(self.complete)),
            ("incomplete_reason".into(), ostr(&self.incomplete_reason)),
            ("mdat_count".into(), int(self.mdat_count)),
            ("mdat_bytes".into(), int(self.mdat_bytes)),
            ("samples".into(), int(self.samples)),
            ("sample_durations".into(), ints(&self.sample_durations)),
            ("sample_sizes".into(), ints(&self.sample_sizes)),
            ("samples_all_tracks".into(), oint(self.samples_all_tracks)),
            ("trex_default_sample_duration".into(), oint(self.trex_default_sample_duration)),
            ("duration_from_samples_s".into(), ofloat(self.duration_from_samples_s)),
            ("fps_from_samples".into(), ofloat(self.fps_from_samples)),
            ("constant_frame_duration".into(), obool(self.constant_frame_duration)),
            ("distinct_sample_durations".into(), ints(&self.distinct_sample_durations)),
            ("bytes_per_second".into(), ofloat(self.bytes_per_second)),
        ])
    }
}

/// `mp4.read_bytes`: the same for bytes already in memory.
#[must_use]
pub fn read_bytes(data: &[u8], name: &str) -> Film {
    let mut out = blank(name);
    out.size_bytes = Some(data.len() as u64);
    if data.is_empty() {
        out.error = Some("file is empty".to_string());
        return out;
    }
    parse(out, data)
}

/// `mp4.read(path)`: parse `path`. Never fails on a malformed file; `ok` is false and `error` names the problem.
#[must_use]
pub fn read(path: &str) -> Film {
    read_bounded(path, MAX_READ_BYTES)
}

/// `mp4.read(path, max_bytes)`.
#[must_use]
pub fn read_bounded(path: &str, max_bytes: u64) -> Film {
    let mut out = blank(path);
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) => {
            out.error = Some(format!("could not read {path}: {}", os_text(&e, path)));
            return out;
        }
    };
    if !meta.is_file() {
        out.error = Some(format!("{path} is not a regular file, so there is no container to read"));
        return out;
    }
    let size = meta.size();
    if size > max_bytes {
        out.size_bytes = Some(size);
        out.error = Some(format!("{path} is {size} bytes, past the {max_bytes} this reader will pull into memory; it was not parsed"));
        return out;
    }
    let mut data = Vec::new();
    match std::fs::File::open(path).and_then(|mut f| f.read_to_end(&mut data)) {
        Ok(_) => {}
        Err(e) => {
            out.error = Some(format!("could not read {path}: {}", os_text(&e, path)));
            return out;
        }
    }
    out.size_bytes = Some(data.len() as u64);
    if data.is_empty() {
        out.error = Some("file is empty".to_string());
        return out;
    }
    parse(out, &data)
}

/// Python's `OSError` text: `[Errno 2] No such file or directory: 'path'`.
fn os_text(e: &std::io::Error, path: &str) -> String {
    match e.raw_os_error() {
        Some(n) => format!("[Errno {n}] {}: {}", errno_message(n, e), iris_script::pyrepr::str_repr(path)),
        None => e.to_string(),
    }
}

fn errno_message(n: i32, e: &std::io::Error) -> String {
    let s = e.to_string();
    // std appends " (os error N)"
    s.strip_suffix(&format!(" (os error {n})")).unwrap_or(&s).to_string()
}

struct Cur {
    trak: Option<usize>,
    implicit: Option<usize>,
    traf: Option<u64>,
    tfdt: HashMap<Option<u64>, u64>,
    by_track: HashMap<u64, Row>,
    by_track_order: Vec<u64>,
}

fn parse(mut out: Film, data: &[u8]) -> Film {
    let mut cur = Cur { trak: None, implicit: None, traf: None, tfdt: HashMap::new(), by_track: HashMap::new(), by_track_order: vec![] };
    let limit = max_depth();
    match walk(data, 0, data.len(), 0, limit, &mut out, &mut cur) {
        Ok(()) => {}
        Err(Fault::Truncated(m)) => out.error = Some(format!("truncated: {m}")),
        Err(Fault::Malformed(m)) => out.error = Some(format!("malformed: {m}")),
    }
    take_primary_track(&mut out);
    per_track(&mut out, &cur);
    summarise(&mut out);
    completeness(&mut out);
    primary_samples(&mut out, &cur);
    out.ok = out.error.is_none();
    out
}

fn track_of(out: &mut Film, cur: &mut Cur) -> usize {
    if let Some(i) = cur.trak {
        return i;
    }
    if let Some(i) = cur.implicit {
        return i;
    }
    out.tracks.push(Track::default());
    let i = out.tracks.len() - 1;
    cur.implicit = Some(i);
    i
}

#[allow(clippy::too_many_lines)]
fn walk(data: &[u8], start: usize, end: usize, depth: usize, limit: usize, out: &mut Film, cur: &mut Cur) -> W<()> {
    if depth > limit {
        return Err(Fault::Truncated(format!("box nesting deeper than {limit}, refusing to recurse")));
    }
    let mut off = start;
    while let Some((typ, bs, be)) = next_box(data, off, end)? {
        if depth == 0 {
            out.boxes_top.push(typ.clone());
        }
        match typ.as_str() {
            "ftyp" => {
                out.brand = Some(latin1(slice(data, bs, bs + 4)));
                let mut comp = Vec::new();
                let mut i = bs + 8;
                while i < be {
                    comp.push(latin1(slice(data, i, i + 4)));
                    i += 4;
                }
                out.compatible = comp;
            }
            "mvhd" => {
                let (v, _, o) = full(data, bs)?;
                if v == 1 {
                    out.movie_timescale = Some(u32_at(data, o + 16)?);
                    out.movie_duration_units = Some(u64_at(data, o + 20)?);
                } else {
                    out.movie_timescale = Some(u32_at(data, o + 8)?);
                    out.movie_duration_units = Some(u32_at(data, o + 12)?);
                }
                if let (Some(ts), Some(du)) = (out.movie_timescale, out.movie_duration_units) {
                    if ts != 0 {
                        out.movie_duration_s = Some(du as f64 / ts as f64);
                    }
                }
            }
            "tkhd" => {
                let (v, _, o) = full(data, bs)?;
                let base = o + if v == 1 { 32 } else { 20 };
                let w = u32_at(data, base + 52)?;
                let h = u32_at(data, base + 56)?;
                let id = u32_at(data, o + if v == 1 { 16 } else { 8 })?;
                let i = track_of(out, cur);
                let t = &mut out.tracks[i];
                t.width = Some(w as f64 / 65536.0);
                t.height = Some(h as f64 / 65536.0);
                t.track_id = Some(id);
            }
            "mdhd" => {
                let (v, _, o) = full(data, bs)?;
                let i = track_of(out, cur);
                let (ts, du) = if v == 1 { (u32_at(data, o + 16)?, u64_at(data, o + 20)?) } else { (u32_at(data, o + 8)?, u32_at(data, o + 12)?) };
                out.tracks[i].media_timescale = Some(ts);
                out.tracks[i].media_duration_units = Some(du);
            }
            "hdlr" => {
                let (_, _, o) = full(data, bs)?;
                if o + 8 <= be {
                    let i = track_of(out, cur);
                    out.tracks[i].handler = Some(latin1(slice(data, o + 4, o + 8)));
                }
            }
            "stsd" => {
                let (_, _, o) = full(data, bs)?;
                let count = u32_at(data, o)?;
                if count != 0 {
                    let i = track_of(out, cur);
                    if let Some((etyp, ebs, ebe)) = next_box(data, o + 4, be)? {
                        out.tracks[i].sample_entry = Some(etyp.clone());
                        if is_audio_entry(&etyp) && ebs + SAMPLE_ENTRY_HEADER + 20 <= ebe {
                            let ch = u16_at(data, ebs + SAMPLE_ENTRY_HEADER + 8)?;
                            let rate = u16_at(data, ebs + SAMPLE_ENTRY_HEADER + 16)?;
                            out.tracks[i].audio_channels = Some(ch);
                            out.tracks[i].audio_rate = Some(rate);
                            if etyp == "mp4a" {
                                out.tracks[i].asc = audio_specific_config(data, ebs + SAMPLE_ENTRY_HEADER + 20, ebe);
                            }
                        }
                        let inner = ebs + SAMPLE_ENTRY_HEADER + VISUAL_SAMPLE_ENTRY_BODY;
                        if !is_audio_entry(&etyp) && inner < ebe {
                            let mut co = inner;
                            while let Some((ctyp, cbs, cbe)) = next_box(data, co, ebe)? {
                                if ctyp == "avcC" && cbs + 4 <= cbe {
                                    out.tracks[i].avc_profile = Some(byte_at(data, cbs + 1)?);
                                    out.tracks[i].avc_level = Some(byte_at(data, cbs + 3)?);
                                }
                                co = cbe;
                            }
                        }
                    }
                }
            }
            "stz2" => {
                // never a fault and never a new track: the frozen reader ignores this box, so what it reports must not change; only `declared_tracks` reads the count
                if let (Some(i), Ok((_, _, o))) = (cur.trak, full(data, bs)) {
                    if let Ok(n) = u32_at(data, o + 4) {
                        out.tracks[i].compact_count = Some(n);
                    }
                }
            }
            "trex" => {
                let (_, _, o) = full(data, bs)?;
                out.trex_default_sample_duration = Some(u32_at(data, o + 8)?);
            }
            "mfhd" => {
                let (_, _, o) = full(data, bs)?;
                out.fragment_sequences.push(u32_at(data, o)?);
            }
            "tfhd" => {
                let (_, _, o) = full(data, bs)?;
                cur.traf = Some(u32_at(data, o)?);
            }
            "tfdt" => {
                let (v, _, o) = full(data, bs)?;
                let units = if v == 1 { u64_at(data, o)? } else { u32_at(data, o)? };
                cur.tfdt.entry(cur.traf).or_insert(units);
            }
            "stsz" => {
                let (_, _, o) = full(data, bs)?;
                let n = u32_at(data, o + 4)?;
                let i = track_of(out, cur);
                out.tracks[i].sample_count = Some(n);
            }
            "trun" => {
                let (n0, d0, z0) = (out.samples, out.sample_durations.len(), out.sample_sizes.len());
                let r = parse_trun(data, bs, be, out);
                // the Python attributes whatever was parsed before a fault was raised? No: `_parse_trun` raises out of `walk`, so the row is not touched on a fault.
                r?;
                if let Some(tid) = cur.traf {
                    if !cur.by_track.contains_key(&tid) {
                        cur.by_track_order.push(tid);
                    }
                    let row = cur.by_track.entry(tid).or_default();
                    row.samples += out.samples - n0;
                    row.durations.extend_from_slice(&out.sample_durations[d0..]);
                    row.sizes.extend_from_slice(&out.sample_sizes[z0..]);
                }
            }
            "mdat" => {
                out.mdat_count += 1;
                out.mdat_bytes += (be - bs) as u64;
            }
            _ => {}
        }
        if typ == "traf" {
            cur.traf = None;
        }
        if typ == "moof" {
            out.fragments += 1;
        }
        if typ == "mfra" {
            out.has_mfra = true;
        }
        if CONTAINERS.contains(&typ.as_str()) {
            if typ == "trak" {
                out.tracks.push(Track::default());
                let fresh = out.tracks.len() - 1;
                let before = cur.trak.replace(fresh);
                let r = walk(data, bs, be, depth + 1, limit, out, cur);
                cur.trak = before;
                r?;
            } else {
                walk(data, bs, be, depth + 1, limit, out, cur)?;
            }
        }
        off = be;
    }
    Ok(())
}

fn parse_trun(data: &[u8], bs: usize, be: usize, out: &mut Film) -> W<()> {
    let (_, flags, mut o) = full(data, bs)?;
    let mut count = u32_at(data, o)?;
    o += 4;
    let per = 4 * [0x0001_00u64, 0x0002_00, 0x0004_00, 0x0008_00].iter().filter(|&&m| flags & m != 0).count() as u64;
    let room = if per != 0 { (be.saturating_sub(o) as u64) / per } else { MAX_TRUN_SAMPLES };
    let limit = room.min(MAX_TRUN_SAMPLES);
    if count > limit {
        if out.error.is_none() {
            out.error = Some(format!("malformed: trun declares {count} samples, box holds room for {room} and this reader parses at most {MAX_TRUN_SAMPLES}"));
        }
        count = limit;
    }
    if per == 0 {
        out.samples += count;
        return Ok(());
    }
    if flags & 0x000001 != 0 {
        o += 4;
    }
    if flags & 0x000004 != 0 {
        o += 4;
    }
    let (has_dur, has_size, has_flags, has_cto) = (flags & 0x0001_00 != 0, flags & 0x0002_00 != 0, flags & 0x0004_00 != 0, flags & 0x0008_00 != 0);
    for _ in 0..count {
        if has_dur {
            if o + 4 > be {
                return Ok(());
            }
            out.sample_durations.push(u32_at(data, o)?);
            o += 4;
        }
        if has_size {
            if o + 4 > be {
                return Ok(());
            }
            out.sample_sizes.push(u32_at(data, o)?);
            o += 4;
        }
        if has_flags {
            o += 4;
        }
        if has_cto {
            o += 4;
        }
        out.samples += 1;
    }
    Ok(())
}

fn descriptor(data: &[u8], mut pos: usize, end: usize) -> Option<(u8, usize, usize)> {
    if pos >= end {
        return None;
    }
    let tag = *data.get(pos)?;
    pos += 1;
    let mut size = 0usize;
    for _ in 0..4 {
        if pos >= end {
            return None;
        }
        let byte = *data.get(pos)?;
        pos += 1;
        size = (size << 7) | usize::from(byte & 0x7F);
        if byte & 0x80 == 0 {
            break;
        }
    }
    Some((tag, pos, end.min(pos + size)))
}

fn audio_specific_config(data: &[u8], start: usize, end: usize) -> Option<(u64, u64, u64)> {
    let mut off = start;
    loop {
        let Ok(Some((ctyp, cbs, cbe))) = next_box(data, off, end) else {
            return None;
        };
        off = cbe;
        if ctyp != "esds" {
            continue;
        }
        let mut pos = cbs + 4;
        let es = descriptor(data, pos, cbe)?;
        if es.0 != 3 {
            return None;
        }
        pos = es.1 + 3;
        let flags = *data.get(es.1 + 2)?;
        if flags & 0x80 != 0 {
            pos += 2;
        }
        if flags & 0x40 != 0 {
            pos += 1 + usize::from(*data.get(pos)?);
        }
        if flags & 0x20 != 0 {
            pos += 2;
        }
        let dec = descriptor(data, pos, es.2)?;
        if dec.0 != 4 {
            return None;
        }
        let spec = descriptor(data, dec.1 + 13, dec.2)?;
        if spec.0 != 5 || spec.2 - spec.1 < 2 {
            return None;
        }
        return parse_asc(slice(data, spec.1, spec.2.min(spec.1 + 16)));
    }
}

fn parse_asc(raw: &[u8]) -> Option<(u64, u64, u64)> {
    let total = raw.len() * 8;
    let mut at = 0usize;
    let mut take = |n: usize| -> Option<u64> {
        if at + n > total {
            return None;
        }
        let mut v = 0u64;
        for i in 0..n {
            let bit = at + i;
            v = (v << 1) | u64::from((raw[bit / 8] >> (7 - bit % 8)) & 1);
        }
        at += n;
        Some(v)
    };
    let mut aot = take(5)?;
    if aot == 31 {
        aot = 32 + take(6)?;
    }
    let index = take(4)?;
    let rate = if index == 15 { Some(take(24)?) } else { ASC_RATES.get(index as usize).copied() };
    let config = take(4)?;
    match rate {
        Some(r) if r != 0 => Some((aot, r, config)),
        _ => None,
    }
}

fn kind_of(t: &Track) -> &'static str {
    match t.handler.as_deref() {
        Some("vide") => "video",
        Some("soun") => "audio",
        Some(_) => "other",
        None => {
            if t.sample_entry.as_deref().is_some_and(is_audio_entry) {
                "audio"
            } else {
                "video"
            }
        }
    }
}

fn take_primary_track(out: &mut Film) {
    for t in &mut out.tracks {
        t.kind = Some(kind_of(t).to_string());
    }
    out.track_count = out.tracks.len();
    if out.tracks.is_empty() {
        return;
    }
    let video = out.tracks.iter().position(|t| t.kind.as_deref() == Some("video"));
    let primary = video.unwrap_or(0);
    let p = out.tracks[primary].clone();
    out.sample_entry = p.sample_entry.clone();
    out.media_timescale = p.media_timescale;
    out.media_duration_units = p.media_duration_units;
    if let Some(v) = video {
        let v = &out.tracks[v];
        out.track_width = v.width;
        out.track_height = v.height;
        out.avc_profile = v.avc_profile;
        out.avc_level = v.avc_level;
    }
}

fn per_track(out: &mut Film, cur: &Cur) {
    for t in &mut out.tracks {
        let tid = t.track_id;
        let ts = t.media_timescale;
        if let Some(row) = tid.and_then(|id| cur.by_track.get(&id)) {
            let dsum: u64 = row.durations.iter().sum();
            let duration_units = if row.durations.is_empty() { None } else { Some(dsum) };
            let duration_s = match (duration_units, ts) {
                (Some(u), Some(ts)) if u != 0 && ts != 0 => Some(u as f64 / ts as f64),
                _ => None,
            };
            let fps = if row.durations.is_empty() {
                None
            } else {
                Some(match duration_s {
                    Some(s) if s != 0.0 => Some(row.durations.len() as f64 / s),
                    _ => None,
                })
            };
            t.per = Some(PerTrack { samples: row.samples, duration_units, duration_s, fps });
        }
        if let (Some(&u), Some(ts)) = (cur.tfdt.get(&tid), ts) {
            if ts != 0 {
                t.first_decode_s = Some(u as f64 / ts as f64);
            }
        }
    }
}

fn primary_samples(out: &mut Film, cur: &Cur) {
    if out.tracks.len() < 2 || cur.by_track.is_empty() {
        return;
    }
    let primary = out.tracks.iter().position(|t| t.kind.as_deref() == Some("video")).unwrap_or(0);
    let tid = out.tracks[primary].track_id;
    out.samples_all_tracks = Some(out.samples);
    let Some(row) = tid.and_then(|id| cur.by_track.get(&id)) else {
        return;
    };
    out.samples = row.samples;
    out.sample_durations.clone_from(&row.durations);
    out.sample_sizes.clone_from(&row.sizes);
    out.duration_from_samples_s = None;
    out.fps_from_samples = None;
    out.constant_frame_duration = None;
    out.distinct_sample_durations = vec![];
    out.bytes_per_second = None;
    summarise(out);
}

fn summarise(out: &mut Film) {
    let ts = out.media_timescale;
    if out.sample_durations.is_empty() {
        if let (Some(def), true, Some(ts)) = (out.trex_default_sample_duration.filter(|&d| d != 0), out.samples != 0, ts.filter(|&t| t != 0)) {
            let total = def * out.samples;
            out.duration_from_samples_s = Some(total as f64 / ts as f64);
            out.fps_from_samples = Some(ts as f64 / def as f64);
            out.constant_frame_duration = Some(true);
            out.distinct_sample_durations = vec![def];
        }
    } else {
        let mut distinct: Vec<u64> = out.sample_durations.clone();
        distinct.sort_unstable();
        distinct.dedup();
        out.constant_frame_duration = Some(distinct.len() == 1);
        out.distinct_sample_durations = distinct.iter().copied().take(8).collect();
        if let Some(ts) = ts.filter(|&t| t != 0) {
            let total: u64 = out.sample_durations.iter().sum();
            out.duration_from_samples_s = Some(total as f64 / ts as f64);
            if total != 0 {
                out.fps_from_samples = Some(out.sample_durations.len() as f64 / (total as f64 / ts as f64));
            }
        }
    }
    let dur = out.duration_from_samples_s.filter(|&d| d != 0.0).or(out.movie_duration_s);
    if let (Some(d), Some(sz)) = (dur.filter(|&d| d != 0.0), out.size_bytes.filter(|&s| s != 0)) {
        out.bytes_per_second = Some(sz as f64 / d);
    }
}

fn completeness(out: &mut Film) {
    let seqs = out.fragment_sequences.clone();
    if !seqs.is_empty() {
        out.sequences_contiguous = Some(seqs.iter().enumerate().all(|(i, &s)| s == i as u64 + 1));
    }
    if !out.sample_sizes.is_empty() && out.mdat_bytes != 0 {
        out.sample_bytes = out.sample_sizes.iter().sum();
        out.sample_bytes_match_mdat = Some(out.sample_bytes == out.mdat_bytes);
    }
    if let Some(e) = out.error.clone() {
        out.complete = Some(false);
        out.incomplete_reason = Some(e);
        return;
    }
    if seqs.is_empty() && out.samples == 0 {
        return;
    }
    let mut reasons: Vec<String> = Vec::new();
    if out.fragments != 0 && out.sample_entry.is_none() {
        reasons.push("fragments are present but there is no moov/stsd, so the init segment is missing and nothing can decode this alone".to_string());
    }
    if out.sequences_contiguous == Some(false) {
        let head: Vec<String> = seqs.iter().take(12).map(ToString::to_string).collect();
        reasons.push(format!("fragment sequence numbers are not 1..N with no gap: [{}]", head.join(", ")));
    }
    if out.sample_bytes_match_mdat == Some(false) {
        reasons.push(format!("sample sizes sum to {} but mdat holds {} bytes", out.sample_bytes, out.mdat_bytes));
    }
    out.complete = Some(reasons.is_empty());
    out.incomplete_reason = if reasons.is_empty() { None } else { Some(reasons.join("; ")) };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bx(typ: &str, body: &[u8]) -> Vec<u8> {
        let mut v = ((body.len() + 8) as u32).to_be_bytes().to_vec();
        v.extend_from_slice(typ.as_bytes());
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn a_ten_byte_file_is_truncated_with_the_pythons_words() {
        let f = read_bytes(b"not an mp4", "x");
        assert_eq!(f.error.as_deref(), Some("truncated: box 'an m' runs to 1852797984, past the end at 10"));
        assert!(!f.ok);
        assert_eq!(f.complete, Some(false));
    }

    #[test]
    fn an_empty_file_says_so() {
        let f = read_bytes(b"", "x");
        assert_eq!(f.error.as_deref(), Some("file is empty"));
    }

    #[test]
    fn a_box_smaller_than_its_header_is_named() {
        let mut d = vec![0, 0, 0, 4];
        d.extend_from_slice(b"free");
        let f = read_bytes(&d, "x");
        assert_eq!(f.error.as_deref(), Some("truncated: box 'free' declares size 4, smaller than its header"));
    }

    #[test]
    fn ftyp_names_brand_and_compatible_and_mfhd_sequences_run_from_one() {
        let mut ftyp = b"isom".to_vec();
        ftyp.extend_from_slice(&[0, 0, 2, 0]);
        ftyp.extend_from_slice(b"isomiso2");
        let mut d = bx("ftyp", &ftyp);
        let mfhd = bx("mfhd", &[0, 0, 0, 0, 0, 0, 0, 1]);
        d.extend(bx("moof", &mfhd));
        d.extend(bx("mdat", b""));
        let f = read_bytes(&d, "x");
        assert_eq!(f.brand.as_deref(), Some("isom"));
        assert_eq!(f.compatible, vec!["isom".to_string(), "iso2".to_string()]);
        assert_eq!(f.fragment_sequences, vec![1]);
        assert_eq!(f.sequences_contiguous, Some(true));
        assert_eq!(f.boxes_top, vec!["ftyp", "moof", "mdat"]);
    }

    #[test]
    fn a_first_fragment_above_one_is_not_contiguous() {
        let mfhd = bx("mfhd", &[0, 0, 0, 0, 0, 0, 0, 2]);
        let mut d = bx("moof", &mfhd);
        d.extend(bx("mdat", b""));
        let f = read_bytes(&d, "x");
        assert_eq!(f.sequences_contiguous, Some(false));
        assert_eq!(f.complete, Some(false));
        let r = f.incomplete_reason.unwrap();
        assert!(r.contains("fragment sequence numbers are not 1..N with no gap: [2]"), "{r}");
        assert!(r.starts_with("fragments are present but there is no moov/stsd"), "{r}");
    }

    #[test]
    fn a_trun_with_durations_and_sizes_gives_a_constant_rate() {
        // moov/mvhd(v0): timescale 1000; trak/mdia/mdhd(v0) timescale 15360 (so a 1/15 s sample is 1024), tfhd+trun in a moof
        let mut mvhd = vec![0u8; 4];
        mvhd.extend_from_slice(&[0; 8]);
        mvhd.extend_from_slice(&1000u32.to_be_bytes());
        mvhd.extend_from_slice(&0u32.to_be_bytes());
        let moov = bx("moov", &bx("mvhd", &mvhd));
        let mut tfhd = vec![0, 0, 0, 0];
        tfhd.extend_from_slice(&1u32.to_be_bytes());
        let mut trun = vec![0, 0, 3, 1];
        trun.extend_from_slice(&2u32.to_be_bytes());
        trun.extend_from_slice(&0u32.to_be_bytes());
        for (dur, size) in [(1024u32, 3u32), (1024, 5)] {
            trun.extend_from_slice(&dur.to_be_bytes());
            trun.extend_from_slice(&size.to_be_bytes());
        }
        let mut traf = bx("tfhd", &tfhd);
        traf.extend(bx("trun", &trun));
        let mut d = moov;
        d.extend(bx("moof", &bx("traf", &traf)));
        d.extend(bx("mdat", &[0u8; 8]));
        let f = read_bytes(&d, "x");
        assert_eq!(f.error, None);
        assert_eq!(f.samples, 2);
        assert_eq!(f.sample_durations, vec![1024, 1024]);
        assert_eq!(f.constant_frame_duration, Some(true));
        assert_eq!(f.sample_bytes, 8);
        assert_eq!(f.sample_bytes_match_mdat, Some(true));
        assert_eq!(f.movie_duration_s, Some(0.0));
        assert_eq!(f.fragments, 1);
    }

    #[test]
    fn a_non_regular_path_is_refused_by_name() {
        let f = read("/dev/null");
        assert!(f.error.as_deref().unwrap().ends_with("is not a regular file, so there is no container to read"));
    }

    #[test]
    fn a_missing_path_reads_as_the_oserror_the_python_prints() {
        let f = read("/nonexistent/iris-film.mp4");
        assert_eq!(f.error.as_deref(), Some("could not read /nonexistent/iris-film.mp4: [Errno 2] No such file or directory: '/nonexistent/iris-film.mp4'"));
    }
}
