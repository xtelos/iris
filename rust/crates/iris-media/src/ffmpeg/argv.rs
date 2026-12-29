//! The argument vectors (`TEMPLATES`, `_checked_path`, `build_argv`, `argv_shape`, `_sniff` of the frozen `iris/ffmpeg.py`).
//!
//! ARGV IS A LIST OF STRINGS BUILT FROM A CONSTANT TEMPLATE, never a shell line, and the only substitutions are four: the executable, a private input, a private output and a demuxer from a CLOSED
//! enum ([`Demuxer`]). The caller's own path never reaches argv: stage 2 reads it ONCE through an `O_NOFOLLOW` descriptor while hashing and copying it into a private directory, and the names that
//! reach here are the ones iris chose there. A name that is not an absolute path, that starts with `-` or that holds a control character is refused anyway ([`ArgvError`]), because this is the
//! function no caller string should be able to get through. `-protocol_whitelist file` is on both ends and every url is `file:`-prefixed; the input demuxer is FORCED (`-f`), never probed, from the
//! container's own first bytes ([`sniff`]), so a text file cannot be taken for a playlist or a concat script. `-nostdin`, `-n` (never `-y`), `-map_metadata -1`.
//!
//! There is deliberately NO `-fs` size limit (ffmpeg STOPS there and exits 0 with a valid-looking truncated file, the worse failure; the hard bound is `RLIMIT_FSIZE`, whose overrun is an error and an
//! output iris refuses), and no `RLIMIT_AS` (a static ffmpeg reserves address space it never touches, so the limit that would bite is a guess); the memory bound is `RLIMIT_DATA` (D-20a: private writable memory, measured, `Bounds::data_bytes`). `-threads 1` and `-filter_threads 1` keep one worker
//! per stage: the audio uses are tiny and `remux` is a copy.

use iris_verdict::pystr;

use super::Use;

/// The demuxers a sniffed container maps to, the only values the `{demuxer}` placeholder ever takes (`DEMUXERS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Demuxer {
    Mp4,
    Wav,
    Ogg,
    Matroska,
    Flac,
    Mp3,
    Aac,
}

impl Demuxer {
    /// `DEMUXERS`, in the Python's order.
    pub const ALL: [Demuxer; 7] = [Demuxer::Mp4, Demuxer::Wav, Demuxer::Ogg, Demuxer::Matroska, Demuxer::Flac, Demuxer::Mp3, Demuxer::Aac];

    /// The name `-f` is given, and `-demuxers` lists.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Demuxer::Mp4 => "mp4",
            Demuxer::Wav => "wav",
            Demuxer::Ogg => "ogg",
            Demuxer::Matroska => "matroska",
            Demuxer::Flac => "flac",
            Demuxer::Mp3 => "mp3",
            Demuxer::Aac => "aac",
        }
    }

    #[must_use]
    pub fn parse(name: &str) -> Option<Demuxer> {
        Demuxer::ALL.into_iter().find(|d| d.name() == name)
    }
}

/// One element of a template: a literal, or the place a substitution goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tok {
    Lit(&'static str),
    Exe,
    Demuxer,
    /// `file:{input}`
    FileInput,
    /// `file:{output}`
    FileOutput,
}

use Tok::{Demuxer as D, Exe, FileInput, FileOutput, Lit};

/// `_HEAD`.
const HEAD: &[Tok] = &[
    Exe,
    Lit("-nostdin"),
    Lit("-hide_banner"),
    Lit("-loglevel"),
    Lit("error"),
    Lit("-nostats"),
    Lit("-n"),
    Lit("-filter_threads"),
    Lit("1"),
    Lit("-threads"),
    Lit("1"),
    Lit("-protocol_whitelist"),
    Lit("file"),
    Lit("-f"),
    D,
    Lit("-i"),
    FileInput,
];

/// `_TAIL`.
const TAIL: &[Tok] = &[
    Lit("-map_metadata"),
    Lit("-1"),
    Lit("-map_chapters"),
    Lit("-1"),
    Lit("-fflags"),
    Lit("+bitexact"),
    Lit("-threads"),
    Lit("1"),
    Lit("-protocol_whitelist"),
    Lit("file"),
    Lit("-f"),
    Lit("mp4"),
    FileOutput,
];

/// `_AUDIO`.
const AUDIO: &[Tok] = &[Lit("-vn"), Lit("-sn"), Lit("-dn"), Lit("-map"), Lit("0:a:0")];

const REMUX_MIDDLE: &[Tok] = &[Lit("-map"), Lit("0:v?"), Lit("-map"), Lit("0:a?"), Lit("-c"), Lit("copy")];
const AAC_MIDDLE: &[Tok] = &[Lit("-c:a"), Lit("aac"), Lit("-b:a"), Lit("128k")];
const LOUDNORM_MIDDLE: &[Tok] = &[Lit("-af"), Lit("loudnorm=I=-16:TP=-1.5:LRA=11"), Lit("-c:a"), Lit("aac"), Lit("-b:a"), Lit("128k")];

/// `TEMPLATES[use]`: THE FIXED TEMPLATE, as the three runs it is made of.
fn template(use_: Use) -> [&'static [Tok]; 4] {
    match use_ {
        Use::Remux => [HEAD, &[], REMUX_MIDDLE, TAIL],
        Use::Aac => [HEAD, AUDIO, AAC_MIDDLE, TAIL],
        Use::Loudnorm => [HEAD, AUDIO, LOUDNORM_MIDDLE, TAIL],
    }
}

/// Why an argv was refused: the frozen module's `ValueError` message, word for word.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArgvError(pub String);

impl std::fmt::Display for ArgvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ArgvError {}

/// `_checked_path`: an absolute path (never one that starts with `-`) with no control character.
fn checked_path(value: &str, what: &str) -> Result<(), ArgvError> {
    if !iris_os::path::is_absolute(value) || value.starts_with('-') {
        return Err(ArgvError(format!("{what} must be an absolute path (never one that starts with '-')")));
    }
    if value.chars().any(|c| (c as u32) < 0x20) || value.contains('\x7f') {
        return Err(ArgvError(format!("{what} holds a control character")));
    }
    Ok(())
}

fn expand(use_: Use, exe: &str, input: &str, output: &str, demuxer: &str) -> Vec<String> {
    template(use_)
        .iter()
        .flat_map(|run| run.iter())
        .map(|tok| match tok {
            Tok::Lit(s) => (*s).to_string(),
            Tok::Exe => exe.to_string(),
            Tok::Demuxer => demuxer.to_string(),
            Tok::FileInput => format!("file:{input}"),
            Tok::FileOutput => format!("file:{output}"),
        })
        .collect()
}

/// `build_argv`: the argv for `use_`, a list of strings from the fixed template, never a shell line. `source` and `dst` are the PRIVATE names iris chose; `demuxer` is a member of the closed enum.
///
/// An `exe`, `source` or `dst` that is not an absolute path without control characters is an [`ArgvError`], whatever the caller meant.
pub fn build_argv(use_: Use, exe: &str, source: &str, dst: &str, demuxer: Demuxer) -> Result<Vec<String>, ArgvError> {
    checked_path(exe, "the executable")?;
    checked_path(source, "the input")?;
    checked_path(dst, "the output")?;
    Ok(expand(use_, exe, source, dst, demuxer.name()))
}

/// `build_argv` with the use and the demuxer given as NAMES, which is how the frozen function takes them: the door a differential drives, and the reason a Rust caller cannot name a use or a
/// demuxer outside the closed lists is the enums of [`build_argv`], not this function's refusal. The messages are the Python's.
pub fn build_argv_by_name(use_: &str, exe: &str, source: &str, dst: &str, demuxer: &str) -> Result<Vec<String>, ArgvError> {
    let Some(u) = Use::parse(use_) else {
        let list = Use::ALL.map(Use::name).join(", ");
        return Err(ArgvError(format!("{} is not one of the closed use list {list}", pystr::str_repr(use_))));
    };
    let Some(d) = Demuxer::parse(demuxer) else {
        return Err(ArgvError(format!("{} is not a demuxer this adapter forces", pystr::str_repr(demuxer))));
    };
    build_argv(u, exe, source, dst, d)
}

/// `argv_shape`: the template as it is named in a sidecar: no caller string, the placeholders spelled out (`ffmpeg`, `<input>`, `<output>`).
#[must_use]
pub fn argv_shape(use_: Use, demuxer: Demuxer) -> Vec<String> {
    expand(use_, "ffmpeg", "<input>", "<output>", demuxer.name())
}

/// `argv_shape` as the frozen function takes its arguments: a use NAME (refused when it is not on the list) and any demuxer text, which it never checks (it names, it does not run). The messages are the
/// Python's. A demuxer outside [`Demuxer`] cannot be asked of [`argv_shape`], which is the point of the enum; the sidecar only ever carries the sniffed one.
pub fn argv_shape_by_name(use_: &str, demuxer: &str) -> Result<Vec<String>, ArgvError> {
    let Some(u) = Use::parse(use_) else {
        return Err(ArgvError(format!("{} is not one of the closed use list", pystr::str_repr(use_))));
    };
    Ok(expand(u, "ffmpeg", "<input>", "<output>", demuxer))
}

/// `_sniff`: the demuxer a file's own first bytes name, for this use, or `None`. Never a probe: a file iris cannot name by its magic is refused, never handed to ffmpeg's format guesser.
#[must_use]
pub fn sniff(head: &[u8], use_: Use) -> Option<Demuxer> {
    let at = |from: usize, to: usize| head.get(from..to.min(head.len())).unwrap_or(&[]);
    if at(4, 8) == b"ftyp" {
        return Some(Demuxer::Mp4);
    }
    if use_ == Use::Remux {
        return None;
    }
    if at(0, 4) == b"RIFF" && at(8, 12) == b"WAVE" {
        return Some(Demuxer::Wav);
    }
    if at(0, 4) == b"OggS" {
        return Some(Demuxer::Ogg);
    }
    if at(0, 4) == b"\x1a\x45\xdf\xa3" {
        return Some(Demuxer::Matroska);
    }
    if at(0, 4) == b"fLaC" {
        return Some(Demuxer::Flac);
    }
    if at(0, 3) == b"ID3" {
        return Some(Demuxer::Mp3);
    }
    if head.len() >= 2 && head[0] == 0xFF && (head[1] & 0xE0) == 0xE0 {
        return Some(if (head[1] & 0x06) == 0 { Demuxer::Aac } else { Demuxer::Mp3 });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_templates_are_the_frozen_ones_token_for_token() {
        let remux = build_argv(Use::Remux, "/x/ffmpeg", "/w/source.bin", "/w/result.mp4", Demuxer::Mp4).unwrap();
        assert_eq!(
            remux.join(" "),
            "/x/ffmpeg -nostdin -hide_banner -loglevel error -nostats -n -filter_threads 1 -threads 1 -protocol_whitelist file -f mp4 -i file:/w/source.bin -map 0:v? -map 0:a? -c copy \
             -map_metadata -1 -map_chapters -1 -fflags +bitexact -threads 1 -protocol_whitelist file -f mp4 file:/w/result.mp4"
        );
        let loud = build_argv(Use::Loudnorm, "/x/ffmpeg", "/w/s", "/w/r", Demuxer::Wav).unwrap();
        assert!(loud.join(" ").contains("-vn -sn -dn -map 0:a:0 -af loudnorm=I=-16:TP=-1.5:LRA=11 -c:a aac -b:a 128k -map_metadata"), "{loud:?}");
        let aac = build_argv(Use::Aac, "/x/ffmpeg", "/w/s", "/w/r", Demuxer::Flac).unwrap();
        assert!(aac.join(" ").contains("-vn -sn -dn -map 0:a:0 -c:a aac -b:a 128k -map_metadata"), "{aac:?}");
        assert!(!remux.iter().chain(&loud).chain(&aac).any(|t| t == "-y" || t == "-fs"), "never -y, never -fs");
    }

    #[test]
    fn a_name_that_could_be_an_option_or_a_url_never_gets_in() {
        for bad in ["-i", "relative/name", "", "file:/x", "/a\nb", "/a\x7fb", "/a\0b", "/a\x1fb"] {
            for slot in 0..3 {
                let mut names = ["/x/ffmpeg", "/w/s", "/w/r"];
                names[slot] = bad;
                assert!(build_argv(Use::Remux, names[0], names[1], names[2], Demuxer::Mp4).is_err(), "{bad:?} in slot {slot}");
            }
        }
        // a name with a colon or a brace is fine: it is the template's `file:` prefix that makes it a path and not a url
        let argv = build_argv(Use::Remux, "/x/ffmpeg", "/w/a:b{c}", "/w/r", Demuxer::Mp4).unwrap();
        assert!(argv.contains(&"file:/w/a:b{c}".to_string()));
    }

    #[test]
    fn the_sniff_reads_only_magic() {
        assert_eq!(sniff(b"\0\0\0\x18ftypisom", Use::Remux), Some(Demuxer::Mp4));
        assert_eq!(sniff(b"RIFF\0\0\0\0WAVEfmt ", Use::Remux), None, "a remux takes an mp4 and nothing else");
        assert_eq!(sniff(b"RIFF\0\0\0\0WAVEfmt ", Use::Aac), Some(Demuxer::Wav));
        assert_eq!(sniff(b"#EXTM3U\n", Use::Aac), None, "a playlist is not sniffed into a demuxer");
        assert_eq!(sniff(b"ffconcat version 1.0", Use::Loudnorm), None);
        assert_eq!(sniff(&[0xFF, 0xF1], Use::Aac), Some(Demuxer::Aac));
        assert_eq!(sniff(&[0xFF, 0xFB], Use::Aac), Some(Demuxer::Mp3));
        assert_eq!(sniff(&[0xFF], Use::Aac), None);
        assert_eq!(sniff(b"", Use::Aac), None);
    }
}
