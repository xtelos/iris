//! P8-48 stage 4: `front::judge` with `--audio-normalize`, on stand-in programs, against the frozen `iris cut` for the one answer the SHIPPED binary cannot be asked for: the use that runs past its bound.
//!
//! `iris/ffmpeg.py` reads `USE_TIMEOUT` (300 s) at call time and no flag shortens it, so `rust/crates/iris/tests/cut_normalize_native.rs` (the shipped front against `bin/iris`) cannot make a normalise time
//! out. Here the Rust takes the bound as a parameter (`Bounds`, the same one a conformance build fills from `IRIS_CONFORMANCE_CONSTANT=ffmpeg.USE_TIMEOUT`) and the frozen module is run with
//! `ffmpeg.USE_TIMEOUT` lowered to the same figure inside the SAME process that runs its own `iris.cli.main`, so what is compared is the whole of `iris cut --audio X --audio-normalize --json`: the
//! state, the reason (which names the bound), the nothing-written, and the directories left in the temporary directory (none).
//!
//! No Python tree above the test binary is a plain return, as in `cut_native.rs`.
#![cfg(unix)]

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use iris_media::cut::front::{answer, judge, Ask, Stop};
use iris_media::ffmpeg::detect::locate_in;
use iris_media::ffmpeg::Bounds;
use iris_script::{pyjson, pyrepr};
use iris_state::outpath::Door;
use iris_verdict::Value;

fn base64(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => break,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

/// The probe half of a capable stand-in; the body after it is the use.
const STUB: &str = r#"#!/bin/sh
case "$*" in
*-version*) echo "ffmpeg version 9.9.9-stub Copyright (c) the stub authors"; exit 0;;
*-demuxers*) printf 'File formats:\n D. = Demuxing supported\n ---\n D  mov,mp4,m4a,3gp,3g2,mj2 Description of mov\n D  wav                Description of wav\n'; exit 0;;
*-muxers*) printf 'File formats:\n .E = Muxing supported\n ---\n  E mp4                Description of mp4\n'; exit 0;;
*-decoders*) printf 'Decoders:\n V..... = Video\n ---\n A....D aac                Description of aac\n A....D pcm_s16le          Description of pcm_s16le\n'; exit 0;;
*-encoders*) printf 'Encoders:\n V..... = Video\n ---\n A....D aac                Description of aac\n'; exit 0;;
*-filters*) printf 'Filters:\n  T.. = Timeline support\n  A = Audio input/output\n ... loudnorm           A->A       Description of loudnorm\n'; exit 0;;
esac
echo $$ > '{root}/leader'
sleep 600 &
echo $! > '{root}/grandchild'
wait
"#;

struct Root {
    path: PathBuf,
}

impl Root {
    fn new() -> Root {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let path = std::env::temp_dir().join(format!("iris-cut-norm-front-{}-{nanos:08x}", std::process::id()));
        for d in ["tmp", "art", "home", "w"] {
            std::fs::create_dir_all(path.join(d)).unwrap();
            std::fs::set_permissions(path.join(d), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Root { path: std::fs::canonicalize(&path).unwrap() }
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn settle(path: &Path) {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        match Command::new(path).arg("-version").output() {
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && Instant::now() < end => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => panic!("the stand-in does not start: {e}"),
            Ok(_) => return,
        }
    }
}

fn listing(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    names
}

fn running(pid: u32) -> bool {
    iris_proc::snapshot::read(pid).is_some_and(|s| s.is_running())
}

#[test]
fn a_normalise_past_its_bound_is_the_pythons_timeout_and_leaves_nothing() {
    let root = Root::new();
    let fixture = pyjson::loads_text(include_bytes!("../../iris/tests/data/cut-take-fixture.json")).expect("the take fixture parses");
    std::fs::write(root.p("w/take.mp4"), base64(fixture.get("take_base64").and_then(Value::as_str).unwrap())).unwrap();
    std::fs::write(root.p("w/take.mp4.json"), pyrepr::dumps(fixture.get("sidecar").unwrap())).unwrap();
    let audio = pyjson::loads_text(include_bytes!("../../iris/tests/data/cut-normalize-audio.json")).expect("the audio fixture parses");
    std::fs::write(root.p("w/ok.wav"), base64(audio.get("wav_base64").and_then(Value::as_str).unwrap())).unwrap();
    let stub = root.p("ffmpeg");
    std::fs::write(&stub, STUB.replace("{root}", &root.path.to_string_lossy())).unwrap();
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    settle(&stub);
    let bound = 1.5;
    let out = root.p("art/n.mp4").to_string_lossy().into_owned();
    let (take, wav) = (root.p("w/take.mp4").to_string_lossy().into_owned(), root.p("w/ok.wav").to_string_lossy().into_owned());
    let pid_of = |name: &str| std::fs::read_to_string(root.p(name)).ok().and_then(|t| t.trim().parse::<u32>().ok());

    // THE FROZEN MODULE: `iris.cli.main` with `ffmpeg.USE_TIMEOUT` lowered to the bound in the same process, over the same files and stand-in, said this (RECORDED from the frozen tree at the cutover,
    // `tests/data/frozen/cut_normalize_front.json`; no Python runs here). The recording also saw it leave no private directory and take the stand-in's whole group, which is the Rust half's own assertion below.
    let said = pyjson::loads_text(include_bytes!("data/frozen/cut_normalize_front.json")).expect("the recorded answer parses");
    assert_eq!(said.get("state").and_then(Value::as_str), Some("unverified:ffmpeg-timeout"), "{said:?}");
    let _ = std::fs::remove_file(root.p("leader"));
    let _ = std::fs::remove_file(root.p("grandchild"));

    // THE RUST: `front::judge` over the same files, the same environment, the same bound and the same stand-in
    let env = HashMap::from([
        ("TMPDIR".to_string(), root.p("tmp").to_string_lossy().into_owned()),
        ("IRIS_ARTIFACT_ROOT".to_string(), root.p("art").to_string_lossy().into_owned()),
        ("HOME".to_string(), root.p("home").to_string_lossy().into_owned()),
    ]);
    let door = Door::new(&env);
    let ask = Ask {
        take: take.clone(),
        out: out.clone(),
        aspect: "16:9".to_string(),
        timeline: None,
        outside_root: false,
        cursor_style: None,
        zoom_fit: false,
        audio: Some(wav.clone()),
        audio_offset_ms: None,
        audio_normalize: true,
        gif: false,
        gif_fps: None,
        gif_width: None,
        ramps: true,
        ramp_badge: true,
        trim_idle: false,
    };
    let bounds = Bounds { use_timeout_s: bound, ..Bounds::default() };
    let located = locate_in(Some(stub.as_os_str()), None);
    let started = Instant::now();
    let stopped = judge(&ask, &env, &door, None, &bounds, Some(&located));
    assert!(started.elapsed() < Duration::from_secs(30), "the run ended at the bound, not when the stand-in finished: {:?}", started.elapsed());
    let Err(stop @ Stop::Refused(_)) = stopped else { panic!("the normalise past its bound must be a refusal, not a request ready for the browser: {stopped:?}") };
    let mine = answer(&stop);
    for key in ["state", "reason", "out", "sidecar", "evidence"] {
        assert_eq!(mine.get(key), said.get(key), "`{key}` differs: Rust {mine:?}, Python {said:?}");
    }
    assert_eq!(mine.get("state").and_then(Value::as_str), Some("unverified:ffmpeg-timeout"));
    assert!(mine.get("reason").and_then(Value::as_str).unwrap().contains("did not finish within 1.5s and its process group was taken"), "{mine:?}");
    assert_eq!(listing(&root.p("tmp")), Vec::<String>::new(), "no private directory is left in the temporary directory");
    assert_eq!(listing(&root.p("art")), Vec::<String>::new(), "nothing is written to the output directory");
    // the group was taken with the leader: neither the stand-in nor its `sleep` is running
    let (leader, grandchild) = (pid_of("leader").expect("the stand-in was started by the Rust"), pid_of("grandchild").expect("and started its sleeper"));
    // the kernel finishes a SIGKILLed process a moment after the signal is sent, so on a busy box a read made the instant `judge` returns can still see it running (one red in a free-group run beside 1700
    // other tests): wait up to 5 s for both to be gone, and assert exactly what was asserted before
    let gone_by = Instant::now() + Duration::from_secs(5);
    while (running(leader) || running(grandchild)) && Instant::now() < gone_by {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!running(leader) && !running(grandchild), "the Rust took the group: leader {leader}, grandchild {grandchild}");
}
