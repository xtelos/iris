//! `iris-cdp`: Chrome DevTools Protocol over `--remote-debugging-pipe`, on Linux (P8-19).
//!
//! * [`pipe`], [`launch`]: the pipe pair placed on the child's descriptors 3 and 4 (the frozen Python's four fd traps, closed), and
//!   the launch line that can never carry a debugging port (SPEC C-8, I-2);
//! * [`actor`], [`log`]: ONE reader task per browser stamping a sequence number on every message into an ordered log (C-7), and what
//!   it does itself on the event path (the screencast ack, the dialog answer, the navigation lifecycle, the isolated worlds);
//! * [`browser`]: the handle that owns a Chrome: the raw `call` door, typed commands, attach, navigate, dialogs, the log;
//! * [`deadline`], [`error`]: a deadline on every await, and a NAMED error for everything a call can come to (no fallback);
//! * [`worlds`]: isolated worlds and the page-world door whose call sites are pinned (I-7, T-12, T-13);
//! * [`screencast`], [`dom`]: the stream that acks every frame and never reads zero frames as stillness (T-06 to T-08), and the DOM
//!   agent that is switched off after use (T-16);
//! * [`generated`]: the commands, events and types iris speaks, generated from the pinned protocol by `iris-cdp-gen` (C-8);
//! * [`popups`], [`downloads`]: the popup and download trackers, pure state machines the reader folds `Target.*` and `Browser.download*` events into (P8-37); the tab
//!   registry, the background-tab dialog watcher and `switch_target` are `impl Browser` in `tabs.rs` and the reader's half in `watch.rs` (they use `iris-session`'s policy);
//! * [`codec`]: `Value` in and out.
//!
//! Linux only for now. macOS inherits the same descriptors (P8-05's row); Windows takes two inherited HANDLES instead (P8-24).

#[cfg(not(target_os = "linux"))]
compile_error!("iris-cdp is Linux only until the macOS and Windows pipe placements are ported; see lib.rs");

pub mod browser;
pub mod codec;
pub mod actor;
pub mod deadline;
pub mod dom;
pub mod downloads;
pub mod error;
pub mod generated;
pub mod launch;
pub mod log;
pub mod pipe;
pub mod popups;
pub mod screencast;
pub mod seam;
pub mod stall;
mod tabs;
mod watch;
pub mod worlds;

pub use browser::{Browser, Emulated, Navigated, OwnNavigation, Page, ScratchSender, RestartHandle, StopHandle, VersionInfo, ViewportHold};
pub use codec::{DecodeError, Value};
pub use actor::{DialogPolicy, DialogRecord, PendingDialog};
pub use deadline::{cancel_scope, cancelled, Deadline};
pub use error::CdpError;
pub use launch::{LaunchError, LaunchOptions};
pub use log::{Cursor, Entry, EventData, Read, Stamped};
pub use screencast::{decoded_len, Capture, CaptureLimits, FilmAsk, FilmCapture, Frame, FramesLost, NoFrames, OnStarted, StartOutcome};
pub use worlds::World;

/// What the take's relay is to the reader (P8-44 stage 4, `Browser.stream_to`): handed every `Page.screencastFrame` the reader sees, on the reader's own thread, AFTER the frame
/// was acked (flow control comes first, always) and with no lock held. An implementation MUST NOT block, write to the pipe, or call back into the browser: the reader is what drains
/// Chrome's output, and a reader that waits on a write while Chrome waits on a read is the deadlock this crate's writer is built around. It takes the frame's data and queues it.
pub trait FrameSink: Send + Sync {
    /// One frame: when the reader saw it, its base64 JPEG (empty for a frame with no data), and Chrome's own `metadata.timestamp` when it gave one.
    fn frame(&self, at: std::time::Instant, data: &str, chrome_stamp: Option<f64>);

    /// The same frame with what the reader also knows of it (P8-46): the page session it came from and the CSS size Chrome's own metadata gives it. The default drops both and calls
    /// [`FrameSink::frame`], so a sink that wants neither is unchanged; a live take's tap overrides this one (a late frame of a tab the take followed away from is dropped by its session, and
    /// the viewport gate reads the size).
    fn frame_meta(&self, at: std::time::Instant, data: &str, chrome_stamp: Option<f64>, _meta: &FrameMeta<'_>) {
        self.frame(at, data, chrome_stamp);
    }
}

/// What the reader knows of a screencast frame besides its pixels (see [`FrameSink::frame_meta`]).
#[derive(Clone, Copy, Debug, Default)]
pub struct FrameMeta<'a> {
    /// The page session the frame arrived on.
    pub session: Option<&'a str>,
    /// `metadata.deviceWidth` and `deviceHeight` (CSS pixels), when Chrome gave both.
    pub device: Option<(f64, f64)>,
}

/// A live take's observer of top-frame commits (P8-46, `Browser.set_nav_watch`): told, ON THE READER'S THREAD and in the order the log has them (so before the frames that follow the
/// commit), each top frame's `Page.frameNavigated` with the loader id and the session. It must not block, write to the pipe or call back into the browser.
pub trait NavWatch: Send + Sync {
    fn nav(&self, loader_id: &str, session: Option<&str>);
}

/// A live take's observer of a tab switch (P8-46, `Browser.set_switch_watch`): told ON THE SWITCHING CALL'S THREAD at the moment the page changed and BEFORE the old session is detached, so
/// it may read the old page (`Page.getNavigationHistory`) and it can raise a shield before the first frame of the page being entered. It may call the browser.
pub trait SwitchWatch: Send + Sync {
    fn switched(&self, b: &Browser, old_session: &str, new_session: &str, target_id: &str);
}

/// A live take's observer of what a verb's gate and focus readings found (P8-46, `Browser.set_gate_watch`). `note` is told plain data the verb copied out of a reading it took anyway;
/// `wants` says whether the verb should take an extra reading (`plain` before the first key, `recheck` after every key). Neither can change what the verb does.
pub trait GateWatch: Send + Sync {
    fn note(&self, info: &Value);
    fn wants(&self, kind: &str) -> bool;
}

/// A generated command: its method name, its params and the type its reply decodes to.
pub trait Command {
    const METHOD: &'static str;
    type Returns;
    fn params(&self) -> Value;
    fn decode(v: &Value) -> Result<Self::Returns, DecodeError>;
}

/// A generated event type: its method name.
pub trait EventType {
    const METHOD: &'static str;
}
