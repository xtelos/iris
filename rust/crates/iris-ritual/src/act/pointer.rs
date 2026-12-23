//! The pointer's model (`iris/pointer.py`, `humanize` OFF): where iris believes the browser's real pointer is, so a recording's glide starts from a place the cursor really was.
//! Recorded on EVERY path, not only the humanized one: a plain click moves the cursor exactly as a glided one does, and if only the glide recorded it, the NEXT humanized act
//! would start from wherever the pointer was two acts ago. It lives on a session and dies with it.
//!
//! The glide is `glide.rs` (P8-44): [`Pointer::path_to`] asks it for the path from the recorded position, seeded by the pointer's own seed and move count (`_derived_seed`), and answers `None`
//! ("there is no path") while the position is unknown, which every caller renders as the single plain event. A pointer built with [`Pointer::new`] has seed 0 and glides like the
//! Python's `Pointer()`; a take builds one with the screenplay's seed.

use std::sync::Arc;

use super::glide::{self, Path, Seed};
use super::{Pt, R};
use iris_verdict::Value;

/// `Pointer.watch` (P8-44 stage 4): the film's cursor. Told where the pointer is after every `moved_to` and every `passing` (so a glide's events too), and installed by nothing but a
/// take that films (a verification path has no watcher, as it has no humanize). It is a camera: it draws and writes no ledger, and it cannot raise. Two pointers are equal whatever
/// their watchers are (a watcher is not part of where a pointer is).
#[derive(Clone, Default)]
pub struct Watch(Option<Arc<dyn Fn(Pt) + Send + Sync>>);

impl std::fmt::Debug for Watch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() { "Watch(installed)" } else { "Watch(none)" })
    }
}

impl PartialEq for Watch {
    fn eq(&self, _: &Watch) -> bool {
        true
    }
}

/// `pointer.Pointer`, as far as a verb reads it.
pub trait PointerModel {
    /// `Pointer.moved_to(point)`: record where an event landed.
    fn moved_to(&mut self, point: Pt);
    /// `Pointer.path_to(target, speed=, target_size=)`: the glide from the current position, or `None` for "there is no path" (a position nobody has set).
    ///
    /// # Errors
    /// `Raise::ValueError` from the glide (a non-finite point).
    fn path_to(&mut self, target: Pt, speed: f64, target_size: f64) -> R<Option<Path>>;
    /// `Pointer.passing(point)`: the pointer is here NOW, mid-move; writes no ledger.
    fn passing(&mut self, point: Pt);
}

/// A session's pointer: where it is, how many moves it has made, and the seed its paths come from.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Pointer {
    /// `None` until something has moved: a real state, not a default of (0, 0).
    pub position: Option<Pt>,
    moves: i64,
    passing_at: Option<Pt>,
    seed: i64,
    watch: Watch,
    /// A live take's click ripple: told only where the pointer LANDS (a `moved_to`), never where it passes (P8-46).
    landing: Watch,
}

impl Pointer {
    #[must_use]
    pub fn new() -> Pointer {
        Pointer::default()
    }

    /// `Pointer(seed=)`: the seed of every path this pointer will glide (a take's screenplay seed).
    #[must_use]
    pub fn with_seed(seed: i64) -> Pointer {
        Pointer { seed, ..Pointer::default() }
    }

    /// `Pointer._derived_seed()`: `seed * 1000003 + moves`, so two moves of one take do not trace the same curve while the whole take still reproduces from one number.
    #[must_use]
    pub fn derived_seed(&self) -> i128 {
        i128::from(self.seed) * 1_000_003 + i128::from(self.moves)
    }

    /// `Pointer.drawn_at()`: where a film should draw the cursor.
    #[must_use]
    pub fn drawn_at(&self) -> Option<Pt> {
        self.passing_at.or(self.position)
    }

    /// `pointer.watch = f` (or `None`): install or remove the film's cursor.
    pub fn set_watch(&mut self, watch: Option<Arc<dyn Fn(Pt) + Send + Sync>>) {
        self.watch = Watch(watch);
    }

    /// Install or remove the landing watcher (`Pointer.passing_at is None` at a watcher's call: the pointer has arrived).
    pub fn set_landing_watch(&mut self, watch: Option<Arc<dyn Fn(Pt) + Send + Sync>>) {
        self.landing = Watch(watch);
    }

    /// `Pointer._tell(point)`: the watcher is told, if there is one.
    fn tell(&self, point: Pt) {
        if let Some(w) = &self.watch.0 {
            w(point);
        }
    }

    /// How many moves were recorded (the Python's `_moves`, which seeds a glide).
    #[must_use]
    pub fn moves(&self) -> i64 {
        self.moves
    }
}

impl PointerModel for Pointer {
    fn moved_to(&mut self, point: Pt) {
        self.position = Some(point);
        self.moves += 1;
        self.passing_at = None;
        self.tell(point);
        if let Some(w) = &self.landing.0 {
            w(point);
        }
    }

    fn path_to(&mut self, target: Pt, speed: f64, target_size: f64) -> R<Option<Path>> {
        let Some(from) = self.position else { return Ok(None) };
        let seed = Seed::Int(self.derived_seed());
        glide::glide(from, target, &seed, &Value::Float(speed), &Value::Float(target_size)).map(Some)
    }

    fn passing(&mut self, point: Pt) {
        self.passing_at = Some(point);
        self.tell(point);
    }
}
