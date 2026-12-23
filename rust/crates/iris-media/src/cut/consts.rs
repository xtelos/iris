//! The constants of `iris/cut.py` the planner reads, by their Python names. A test (`tests/cut_plan_differential.rs`) compares each one with the frozen module's own, so a
//! number cannot drift from the Python it was copied from.

pub const ASPECTS: [(&str, (i64, i64)); 3] = [("16:9", (16, 9)), ("9:16", (9, 16)), ("1:1", (1, 1))];

pub const SUCCESS_STATES: [&str; 3] = ["acted", "assert-ok", "paused"];

pub const MIME: &str = "video/mp4;codecs=avc1.42E01E";
pub const CAPTURE_FPS: i64 = 30;
pub const PLAN_HZ: i64 = 20;
pub const EASE_TAU_S: f64 = 0.4;
pub const MAX_SPEED_CROPS_PER_S: f64 = 2.0;
pub const MAX_FILM_SECONDS: f64 = 900.0;
pub const ZOOM_SECONDS_MAX: f64 = 10.0;
pub const MAX_TRIMS: usize = 256;
pub const HIDE_GUARD_S: f64 = 0.1;
pub const KEPT_MIN_S: f64 = 0.05;
pub const SEEK_MIN_S: f64 = 0.3;
pub const MAX_STEPS: usize = 2000;
pub const IDLE_KEEP_AFTER_S: f64 = 0.5;
pub const IDLE_KEEP_BEFORE_S: f64 = 0.25;
pub const IDLE_MIN_TRIM_S: f64 = 0.3;
pub const MAX_CURSOR_SAMPLES: usize = 4000;

/// `tempfile.mkdtemp(prefix="iris-cut-audio-")`: the private directory `--audio-normalize` works in (`cut._prepare_audio`).
pub const AUDIO_WORK_PREFIX: &str = "iris-cut-audio-";
pub const AUDIO_MIME: &str = "video/mp4;codecs=avc1.42E01E,opus";
pub const AUDIO_LEAD_S: f64 = 0.0735;
pub const AUDIO_OFFSET_MS_MAX: f64 = 2000.0;
pub const CALIBRATION_SPREAD_MAX_S: f64 = 0.02;
pub const CALIBRATION_LEAD_RANGE_S: (f64, f64) = (-0.1, 0.3);
pub const AUDIO_TRUNCATION_TOLERANCE_S: f64 = 0.05;

pub const GIF_FPS_ALLOWED: [i64; 6] = [5, 8, 10, 20, 25, 50];
pub const GIF_FPS_DEFAULT: i64 = 10;
pub const GIF_WIDTH_MIN: i64 = 240;
pub const GIF_WIDTH_MAX: i64 = 800;
pub const GIF_WIDTH_DEFAULT: i64 = 480;
pub const GIF_FRAMES_MAX: i64 = 600;

pub const PLANNER: &str = "p7-42.1";
pub const HIDE_PLANNER: &str = "p7-40.1";
pub const RAMP_PLANNER: &str = "p7-46.1";

pub const RAMP_MIN_S: f64 = 0.25;
pub const MAX_RAMPS: usize = 128;
pub const RAMP_BADGE_FILL: &str = "rgb(214,0,98)";
pub const RAMP_BADGE_INK: &str = "#ffffff";
pub const RAMP_BADGE_EDGE: &str = "rgba(0,0,0,0.75)";
pub const RAMP_BADGE_FONT_FRAC: f64 = 0.05;
pub const RAMP_BADGE_FONT_MIN: i64 = 14;
pub const RAMP_BADGE_FONT_MAX: i64 = 48;
pub const RAMP_BADGE_MARGIN: f64 = 0.03;
pub const RAMP_BADGE_ORDER: [&str; 4] = ["top-right", "top-left", "bottom-right", "bottom-left"];

/// `timeline_schema.RAMP_KINDS`, `RAMP_SPEED_MIN_EXCLUSIVE`, `RAMP_SPEED_MAX`, `CLICKS_MAX`, `CAPTION_PLACES`.
pub const RAMP_KINDS: [&str; 1] = ["pause"];
pub const RAMP_SPEED_MIN_EXCLUSIVE: f64 = 1.0;
pub const RAMP_SPEED_MAX: f64 = 4.0;
pub const CLICKS_MAX: usize = 200;
pub const CAPTION_PLACES: [&str; 3] = ["top", "bottom", "auto"];
pub const CURSOR_STYLES: [&str; 3] = ["ring", "arrow", "dot"];

/// `direction.MAX_FACTOR`, `DEFAULT_FACTOR`, `DEFAULT_ZOOM_SECONDS`, `NO_FIT_PHRASE`.
pub const DIRECTION_MAX_FACTOR: f64 = 8.0;
pub const DIRECTION_DEFAULT_FACTOR: f64 = 2.0;
pub const DIRECTION_DEFAULT_ZOOM_SECONDS: f64 = 0.6;
pub const NO_FIT_PHRASE: &str = "does not fit inside the";

pub const FIT_KINDS: [&str; 2] = ["card", "shield"];

pub const DRAW_PLANNER: &str = "p7-42b.1";
pub const CAPTION_FONT_FRAC: f64 = 0.032;
pub const CAPTION_FONT_MIN: i64 = 12;
pub const CAPTION_FONT_MAX: i64 = 44;
pub const CAPTION_MARGIN: f64 = 0.04;
pub const CAPTION_BAND_MAX: f64 = 0.4;
pub const CAPTION_MAX_LINES: i64 = 3;
pub const CAPTION_CHARS_MAX: usize = 240;
pub const CAPTION_ADVANCE_EM: f64 = 0.56;
pub const CAPTION_TIE_PX: f64 = 0.5;
pub const LIVE_BAND_FRAC: f64 = 0.13;
pub const CAPTION_FILL: &str = "rgb(10,40,110)";
pub const CAPTION_INK: &str = "#ffffff";
pub const CURSOR_COLOUR: &str = "#ffd400";
pub const CURSOR_EDGE: &str = "rgba(0,0,0,0.75)";
pub const MAX_CAPTIONS: usize = 200;
pub const MAX_RIPPLES: usize = 128;
pub const MAX_NOT_DRAWN: usize = 64;
pub const RIPPLE_SECONDS: f64 = 0.45;
pub const TARGET_SAMPLES_MAX: usize = 400;
pub const CURSOR_GLIDE_GAP_S: f64 = 0.25;

pub const IDENTITY_VIEW: [f64; 4] = [0.0, 0.0, 1.0, 1.0];
pub const VIEW_EASE_MAX_S: f64 = 30.0;
pub const EASE_SAMPLE_S: f64 = 0.05;
pub const BREAKPOINTS_MAX: usize = 2 * TARGET_SAMPLES_MAX;
pub const OVERLAP_EPS: f64 = 1e-6;
pub const PRESS_SLACK_PX: f64 = 2.0;
pub const SCROLL_EPS_PX: f64 = 0.5;

pub const ZOOM_FIT_PLANNER: &str = "p7-43.1";
pub const FIT_FLOOR_ZOOM: f64 = 1.25;
pub const FIT_PADDING: f64 = 1.1;
pub const FIT_SIDE_MAX: f64 = 1.0 / FIT_FLOOR_ZOOM;
pub const FIT_EPS: f64 = 1e-9;
pub const FIT_EASE_MIN_S: f64 = 0.15;
pub const FIT_EASE_MAX_S: f64 = 1.5;
pub const MAX_ZOOM_FIT: usize = 200;
pub const INSET_BOX_MAX: f64 = 0.4;
pub const INSET_MARGIN: f64 = 0.03;
pub const INSET_PAD: f64 = 0.25;
pub const INSET_PAD_MIN_CSS: f64 = 64.0;
pub const INSET_MAG_MIN: f64 = 1.5;
pub const INSET_MAG_MAX: f64 = 3.0;
pub const INSET_MAG_FLOOR: f64 = INSET_MAG_MIN;
pub const INSET_SHRINK: [f64; 6] = [1.0, 0.9, 0.8, 0.7, 0.6, 0.5];
pub const INSET_MIN_BOX_PX: f64 = 48.0;
pub const INSET_BORDER: &str = "#ffffff";
pub const INSET_EDGE: &str = "rgba(0,0,0,0.75)";
pub const CORNERS: [&str; 4] = ["bottom-right", "bottom-left", "top-right", "top-left"];
pub const FIT_PLACE_NOTE: &str = "a magnifier inset is a scaled copy of the acted element's region drawn in a free corner of the output, bordered, magnified by the asked factor clamped to 1.5..3, at most 0.4 of the output on a side, never over its source, a placed caption, the take's own caption band or a card or the sign-in shield";


pub const REAL_TIME_BOUND: &str = "film length plus about 70 to 110 ms on 8 to 13 s films (measured: a 3.92 s film took 3.99 s); the pass plays the take once at 1x";
