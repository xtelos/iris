//! `recorder._Spool` (P8-44 stage 4b): a `--chunked` take's part file, appended to WHILE THE TAKE RUNS (P6-19, V-02).
//!
//! `--chunked` claims a crash leaves a playable prefix, and that is only true if the chunks MediaRecorder hands out (the init segment, then one fragment each: complete boxes, so a prefix of whole
//! chunks plays) are pulled and appended to the part file as the take runs, rather than all at `stop()`. [`Spool::service`] pulls each chunk as it appears, appends it to the part file, flushes it (the
//! kernel has it: what survives a killed process; no `fsync`, so a power cut can still lose the tail) and releases it in the compositor. Nothing here is a verdict or a claim: a process that dies
//! mid-take leaves `.<out>.<random>.part` beside `--out` and no sidecar, no result and no file at `--out`.
//!
//! **Chrome encodes, iris pulls (I-9).** The chunks are the compositor's `MediaRecorder` output; this module reads them out as base64 and writes the bytes to the part file, and writes no container
//! byte of its own.
//!
//! **Serviced from the hold slices and at every step boundary** ([`crate::take::hold_cam`], [`crate::take::Camera::service`]), never from the relay's reader thread: a pull is a call with a reply,
//! and the reader must never wait on one. The part file is opened on the FIRST chunk that has bytes (a take that films nothing leaves nothing), through the same door the write-out uses
//! ([`crate::write_take::open_part`]), so an append is as contained as the open. The write-out then carries on from [`Spool::next`] ([`Spool::hand_over`]).

use std::io::Write as _;

use iris_state::outpath::{self, Door};
use ring::digest;

use crate::visual::{b64_decode, Scratch};
use crate::write_take::{open_part, partial_destination, unlink, Part};

const PULL_NEXT: &str = include_str!("../../iris-js/assets/recorder/PULL_NEXT.js");
const RELEASE: &str = "window.__iris.chunks[%d] = null; 'ok'";

/// `recorder.CHUNK_MS`: the `timeslice` a `--chunked` take asks MediaRecorder for (not honoured as asked: the unit is the fragment, which is measured and recorded rather than worked around).
pub const CHUNK_MS: i64 = 500;
/// `recorder.SPOOL_EVERY_SECONDS`: how often a `--chunked` take looks for chunks to append, on the clock the take's hold slices already tick on.
pub const SPOOL_EVERY_SECONDS: f64 = 0.5;
/// `recorder.SPOOL_PER_SERVICE`: the most chunks one servicing appends, so a backlog is worked off across slices rather than inside one.
pub const SPOOL_PER_SERVICE: usize = 8;
/// `recorder.SPOOL_PULL_SECONDS`: one mid-take pull's own bound. A pull that cannot finish costs the take nothing: the chunk stays in the compositor and the write-out picks it up.
pub const SPOOL_PULL_SECONDS: f64 = 5.0;
/// `recorder.SPOOL_STRIKES`: after this many failed servicings in a row the take stops trying mid-take and leaves the rest to the write-out (which names a pull it cannot make).
pub const SPOOL_STRIKES: u32 = 3;

/// A `--chunked` take's part file and the account of what was appended to it.
pub struct Spool {
    out_path: String,
    outside_root: bool,
    part: Option<Part>,
    /// The index of the next chunk to pull; everything below it is on disk, empty, or released.
    pub next: usize,
    pub parts: i64,
    pub empty: i64,
    pub written: i64,
    /// The `write_error` text when the part file could not be opened or written mid-take.
    pub error: Option<String>,
    /// Why [`Spool::keep_prefix`] could not keep the prefix (the door refused `<out>.partial`), or `None`.
    pub refusal: Option<String>,
    finished: bool,
    /// THE FILM'S SHA-256, streamed: each chunk is hashed as it is written to the part file (P7-34), so the hash of the bytes iris wrote costs no second read of the film.
    pub sha: digest::Context,
    strikes: u32,
    last: Option<f64>,
    temp_path: Option<String>,
}

impl Spool {
    /// `_Spool(out_path, outside_root)`.
    #[must_use]
    pub fn new(out_path: &str, outside_root: bool) -> Spool {
        Spool {
            out_path: out_path.to_string(),
            outside_root,
            part: None,
            next: 0,
            parts: 0,
            empty: 0,
            written: 0,
            error: None,
            refusal: None,
            finished: false,
            sha: digest::Context::new(&digest::SHA256),
            strikes: 0,
            last: None,
            temp_path: None,
        }
    }

    /// One failed pull (`recorder._Spool._strikes += 1`).
    pub(crate) fn strike(&mut self) {
        self.strikes += 1;
    }

    /// `getattr(sp, "_strikes", 0)`: the CONSECUTIVE failed pulls so far (a good pull or a caught-up one clears them).
    #[must_use]
    pub fn strikes(&self) -> u32 {
        self.strikes
    }

    /// `live_film.Camera._spool_lost`: the spool gave up, `SPOOL_STRIKES` real pulls in a row failed. It pulls no more mid-take; the rest stays in the compositor for the write-out.
    #[must_use]
    pub fn lost(&self) -> bool {
        self.strikes >= SPOOL_STRIKES
    }

    /// `engaged`: a part file is open.
    #[must_use]
    pub fn engaged(&self) -> bool {
        self.part.is_some()
    }

    /// `service(deadline)`: append what the compositor has made since the last look. Never fails, never waits long. `now` is the take's own clock (`time.monotonic()`), `deadline` the instant the
    /// servicing may not outlast.
    pub fn service(&mut self, door: &Door, comp: &Scratch<'_>, now: &mut dyn FnMut() -> f64, deadline: f64) {
        if self.error.is_some() || self.strikes >= SPOOL_STRIKES {
            return;
        }
        let at = now();
        if self.last.is_some_and(|last| at - last < SPOOL_EVERY_SECONDS) {
            return;
        }
        self.last = Some(at);
        for _ in 0..SPOOL_PER_SERVICE {
            let left = deadline - now();
            if left <= 0.0 {
                return;
            }
            let got = match comp.evaluate_within(&PULL_NEXT.replace("%d", &self.next.to_string()), SPOOL_PULL_SECONDS.min(left)) {
                Ok(v) => v,
                Err(_) => {
                    self.strike();
                    return;
                }
            };
            let data = match got.get("d") {
                Some(iris_verdict::Value::Str(d)) if matches!(got, iris_verdict::Value::Dict(_)) => Some(d.clone()),
                _ => None,
            };
            let Some(data) = data else {
                // Caught up (e 0) or a read error (e 1): the chunk stays where it is for the write-out. Caught up is a SUCCESSFUL service and clears the strikes (three failures must be in a row)
                let caught_up = matches!(got, iris_verdict::Value::Dict(_)) && !got.get("e").is_some_and(crate::act::truthy);
                if caught_up {
                    self.strikes = 0;
                } else {
                    self.strike();
                }
                return;
            };
            let Some(blob) = b64_decode(&data) else {
                self.strike();
                return;
            };
            self.strikes = 0;
            if !self.append(door, &blob) {
                return;
            }
            let _ = comp.evaluate_within(&RELEASE.replace("%d", &self.next.to_string()), SPOOL_PULL_SECONDS.min((deadline - now()).max(0.2)));
            self.next += 1;
        }
    }

    fn append(&mut self, door: &Door, blob: &[u8]) -> bool {
        if blob.is_empty() {
            self.empty += 1;
            return true;
        }
        if self.part.is_none() {
            match open_part(door, &self.out_path, self.outside_root) {
                Ok(p) => {
                    self.temp_path = Some(p.temp_path.clone());
                    self.part = Some(p);
                }
                Err(why) => {
                    self.error = Some(why);
                    return false;
                }
            }
        }
        let wrote = match self.part.as_mut() {
            Some(p) => p.file.write_all(blob).and_then(|()| p.file.flush()),
            None => return false,
        };
        if let Err(e) = wrote {
            self.error = Some(format!("{}: {}", self.out_path, outpath::os_error_text(&e, None)));
            self.discard();
            return false;
        }
        self.sha.update(blob);
        self.parts += 1;
        self.written += blob.len() as i64;
        true
    }

    /// `hand_over()`: the open part file, for the write-out to carry on appending to.
    pub(crate) fn hand_over(&mut self) -> Option<Part> {
        self.part.take()
    }

    /// `keep_prefix()`: the take ended abnormally: keep what was appended as `<out>.partial` (never at `<out>`). The path kept, or `None` when there is nothing to keep or it was refused.
    pub fn keep_prefix(&mut self, door: &Door) -> Option<String> {
        let part = self.part.take()?;
        let (temp, final_path) = (part.temp_path.clone(), part.final_path.clone());
        drop(part);
        self.finished = true;
        match partial_destination(door, &final_path, self.outside_root) {
            Err(why) => {
                self.refusal = Some(why);
                unlink(&temp);
                None
            }
            Ok(dest) => match std::fs::rename(&temp, &dest) {
                Ok(()) => Some(dest),
                Err(e) => {
                    self.refusal = Some(outpath::os_error_text_pair(&e, &temp, &dest));
                    unlink(&temp);
                    None
                }
            },
        }
    }

    /// `discard()`: close and remove the part file unless the write-out finished with it. Never fails.
    pub fn discard(&mut self) {
        self.part = None;
        if let Some(temp) = &self.temp_path {
            if !self.finished {
                unlink(temp);
                self.finished = true;
            }
        }
    }

    /// The write-out has finished with the part file: handed over and then renamed into place or removed, or (a recorder that would not stop) kept as a partial or removed. Only a handle the spool
    /// still holds is not finished, and the take's wrapper removes it.
    pub fn finish(&mut self) {
        if self.part.is_none() {
            self.finished = true;
        }
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        // a panic unwinding out of the take: the part file is removed, as the Python's `finally: spool.discard()` removes it
        self.discard();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The count the camera reports is the spool's own: two failed pulls are two strikes and not a loss, the third is the loss, and the sentence a lost spool owes is on it alone.
    #[test]
    fn the_strikes_are_counted_and_the_third_in_a_row_loses_the_spool() {
        let mut sp = Spool::new("/nowhere/film.mp4", true);
        assert_eq!((sp.strikes(), sp.lost()), (0, false));
        assert_eq!(crate::live_film::spool_note(&sp), "");
        sp.strike();
        sp.strike();
        assert_eq!((sp.strikes(), sp.lost()), (2, false), "two in a row is a spool that did not give up");
        assert_eq!(crate::live_film::spool_note(&sp), "");
        sp.strike();
        assert_eq!((sp.strikes(), sp.lost()), (3, true));
        assert_eq!(
            crate::live_film::spool_note(&sp),
            "; the spool was lost after chunk 0 (3 pulls in a row failed), so everything after it stayed in the compositor until the end: a kill in that stretch would have left only the prefix"
        );
    }
}
