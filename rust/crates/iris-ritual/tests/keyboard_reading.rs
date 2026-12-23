//! P8-36: THE KEYBOARD READING FEEDS NO ARM (`tests/test_keyboard.py` in the frozen tree: `cli` is the only importer). Here the only module of `iris-ritual` that names `keyboard`
//! is `oneshot` (it takes the walk after the verdict and the film are decided), so the judge, the arm order and every reading read nothing of it, and a verdict is the same with the
//! walk on or off.

use std::path::Path;

/// Every source file of the crate that is not the walk itself.
fn others() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut out = Vec::new();
    let mut stack = vec![dir];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).expect("src is readable").flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|e| e == "rs") && p.file_name().is_some_and(|n| n != "keyboard.rs") {
                out.push((p.display().to_string(), std::fs::read_to_string(&p).expect("readable")));
            }
        }
    }
    out
}

fn names_the_walk(src: &str) -> bool {
    src.lines().filter(|l| !l.trim_start().starts_with("//")).any(|l| l.contains("keyboard::") || l.contains("crate::keyboard") || l.contains("{keyboard") || l.contains(", keyboard"))
}

#[test]
fn only_the_one_shot_driver_names_the_walk() {
    let named: Vec<String> = others().into_iter().filter(|(_, s)| names_the_walk(s)).map(|(p, _)| p.rsplit('/').next().unwrap_or("").to_string()).collect();
    assert_eq!(named, vec!["oneshot.rs".to_string()], "the judge, the arms and every reading are blind to the keyboard walk");
}

#[test]
fn the_judge_and_the_arm_order_do_not_mention_the_keyboard_at_all() {
    for (path, src) in others() {
        let name = path.rsplit('/').next().unwrap_or("");
        if matches!(name, "verify.rs" | "judge.rs" | "plan.rs" | "graduation.rs" | "arms.rs") {
            assert!(!src.to_lowercase().contains("keyboard"), "{name} reads the keyboard walk");
        }
    }
}
