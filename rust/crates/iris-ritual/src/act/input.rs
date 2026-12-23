//! The raw input (`iris/actions_input.py`): the key table and the modifier bits, `parse_key`, and the dispatchers every verb that presses reaches `Input.*` through.

use iris_verdict::Value;

use super::{vf, vs, Drive, Pt, R};
use crate::pydict;

/// `actions.KEYS`: key, code and windowsVirtualKeyCode (and `text` where the key produces one) for every named key, in the Python's order.
#[must_use]
pub fn named_key(name: &str) -> Option<Value> {
    let plain = |key: &str, code: &str, vk: i64| pydict! {"key" => vs(key), "code" => vs(code), "windowsVirtualKeyCode" => Value::Int(vk)};
    let texted = |key: &str, code: &str, vk: i64, text: &str| pydict! {"key" => vs(key), "code" => vs(code), "windowsVirtualKeyCode" => Value::Int(vk), "text" => vs(text)};
    Some(match name {
        "Enter" => texted("Enter", "Enter", 13, "\r"),
        "Tab" => plain("Tab", "Tab", 9),
        "Escape" => plain("Escape", "Escape", 27),
        "Backspace" => plain("Backspace", "Backspace", 8),
        "Delete" => plain("Delete", "Delete", 46),
        "ArrowUp" => plain("ArrowUp", "ArrowUp", 38),
        "ArrowDown" => plain("ArrowDown", "ArrowDown", 40),
        "ArrowLeft" => plain("ArrowLeft", "ArrowLeft", 37),
        "ArrowRight" => plain("ArrowRight", "ArrowRight", 39),
        "Home" => plain("Home", "Home", 36),
        "End" => plain("End", "End", 35),
        "PageUp" => plain("PageUp", "PageUp", 33),
        "PageDown" => plain("PageDown", "PageDown", 34),
        "Space" => texted(" ", "Space", 32, " "),
        _ => return None,
    })
}

/// The names in `KEYS`, sorted the way `sorted(KEYS)` sorts them.
#[must_use]
pub fn key_names() -> Vec<&'static str> {
    let mut names = vec!["Enter", "Tab", "Escape", "Backspace", "Delete", "ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight", "Home", "End", "PageUp", "PageDown", "Space"];
    names.sort_unstable();
    names
}

/// `actions.MODIFIERS`.
#[must_use]
pub fn modifier(name: &str) -> Option<i64> {
    match name {
        "Alt" => Some(1),
        "Control" => Some(2),
        "Meta" => Some(4),
        "Shift" => Some(8),
        _ => None,
    }
}

/// `actions.KEYBOARD[char]`: `(code, windowsVirtualKeyCode, shifted)` for printable ASCII on the US layout. THIS TABLE EXISTS BECAUSE `ord(char)` IS NOT A VIRTUAL KEY
/// CODE (measured: `.` sent VK 46, DELETE).
#[must_use]
pub fn us_layout(c: char) -> Option<(String, i64, bool)> {
    if c == ' ' {
        return Some(("Space".to_string(), 32, false));
    }
    if c.is_ascii_lowercase() {
        return Some((format!("Key{}", c.to_ascii_uppercase()), 65 + i64::from(c as u8 - b'a'), false));
    }
    if c.is_ascii_uppercase() {
        return Some((format!("Key{c}"), 65 + i64::from(c as u8 - b'A'), true));
    }
    if c.is_ascii_digit() {
        return Some((format!("Digit{c}"), 48 + i64::from(c as u8 - b'0'), false));
    }
    if let Some(at) = ")!@#$%^&*(".find(c) {
        return Some((format!("Digit{at}"), 48 + at as i64, true));
    }
    const PAIRS: [(char, char, &str, i64); 11] = [
        (';', ':', "Semicolon", 186),
        ('=', '+', "Equal", 187),
        (',', '<', "Comma", 188),
        ('-', '_', "Minus", 189),
        ('.', '>', "Period", 190),
        ('/', '?', "Slash", 191),
        ('`', '~', "Backquote", 192),
        ('[', '{', "BracketLeft", 219),
        ('\\', '|', "Backslash", 220),
        (']', '}', "BracketRight", 221),
        ('\'', '"', "Quote", 222),
    ];
    for (plain, shifted, code, vk) in PAIRS {
        if c == plain {
            return Some((code.to_string(), vk, false));
        }
        if c == shifted {
            return Some((code.to_string(), vk, true));
        }
    }
    None
}

/// `actions.parse_key`: `"Control+Shift+Enter"` to `(key descriptor, modifier bitmask)`, or `None` for a key iris has no descriptor for (a guessed virtual key code
/// fails SILENTLY, so none is guessed).
#[must_use]
pub fn parse_key(spec: &Value) -> Option<(Value, i64)> {
    let Value::Str(spec) = spec else { return None };
    if spec.is_empty() {
        return None;
    }
    let parts: Vec<&str> = spec.split('+').collect();
    let name = parts[parts.len() - 1];
    let mods = &parts[..parts.len() - 1];
    let single: Vec<char> = name.chars().collect();
    let (descriptor, shifted) = if single.len() == 1 && named_key(name).is_none() {
        let (code, vk, shifted) = us_layout(single[0])?;
        (pydict! {"key" => vs(name), "code" => Value::Str(code), "windowsVirtualKeyCode" => Value::Int(vk), "text" => vs(name)}, shifted)
    } else if let Some(d) = named_key(name) {
        (d, false)
    } else {
        return None;
    };
    let mut mask = if shifted { 8 } else { 0 };
    for m in mods {
        mask |= modifier(m)?;
    }
    Some((descriptor, mask))
}

/// `actions._key_event`: the `Input.dispatchKeyEvent` params of one key event, `keyDown` (with its text) or `keyUp` (without). ONE BUILDER for the press, the held key's
/// repeats and its release, so the key that comes up is byte for byte the key that went down.
#[must_use]
pub fn key_event(descriptor: &Value, mask: i64, kind: &str, repeat: bool) -> Value {
    let get = |k: &str| descriptor.get(k).cloned().unwrap_or(Value::Null);
    let vk = get("windowsVirtualKeyCode");
    let mut down = pydict! {
        "type" => vs("keyDown"), "modifiers" => Value::Int(mask), "key" => get("key"), "code" => get("code"),
        "windowsVirtualKeyCode" => vk.clone(), "nativeVirtualKeyCode" => vk
    };
    if let Some(text) = descriptor.get("text") {
        down.insert("text", text.clone());
        down.insert("unmodifiedText", text.clone());
    }
    if repeat {
        down.insert("autoRepeat", Value::Bool(true));
    }
    if kind == "keyDown" {
        return down;
    }
    let mut up = down;
    up.insert("type", vs(kind));
    up.remove("text");
    up.remove("unmodifiedText");
    up.remove("autoRepeat");
    up
}

/// `actions._dispatch_key`: one key, as a real keyDown/keyUp pair. `Input.insertText` is NOT used here: it sets an input's value and fires ZERO keydown events (measured).
pub fn dispatch_key(d: &mut dyn Drive, descriptor: &Value, mask: i64, timeout: f64) -> R<()> {
    d.call("Input.dispatchKeyEvent", Some(key_event(descriptor, mask, "keyDown", false)), Some(timeout), &[])?;
    d.call("Input.dispatchKeyEvent", Some(key_event(descriptor, mask, "keyUp", false)), Some(timeout), &[])?;
    Ok(())
}

/// `actions._mouse`: one `Input.dispatchMouseEvent`; `kw` are the extra call keywords (`session_id=`).
pub fn mouse(d: &mut dyn Drive, kind: &str, point: Pt, timeout: f64, clicks: i64, button: &str, kw: &[(&str, Value)]) -> R<()> {
    let mut event = pydict! {"type" => vs(kind), "x" => vf(point.0), "y" => vf(point.1), "modifiers" => Value::Int(0)};
    if kind == "mousePressed" || kind == "mouseReleased" {
        event.insert("button", vs(button));
        event.insert("clickCount", Value::Int(clicks));
    }
    d.call(&crate::seam::cdp_method("actions_input", "Input.dispatchMouseEvent"), Some(event), Some(timeout), kw)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dot_is_period_not_delete() {
        let (d, mask) = parse_key(&vs(".")).expect("a layout key");
        assert_eq!(d.get("code"), Some(&vs("Period")));
        assert_eq!(d.get("windowsVirtualKeyCode"), Some(&Value::Int(190)));
        assert_eq!(mask, 0);
    }

    #[test]
    fn a_capital_carries_shift_and_a_named_key_none_of_it() {
        let (_, mask) = parse_key(&vs("A")).expect("A");
        assert_eq!(mask, 8);
        let (d, mask) = parse_key(&vs("Control+Enter")).expect("Control+Enter");
        assert_eq!(mask, 2);
        assert_eq!(d.get("text"), Some(&vs("\r")));
        assert!(parse_key(&vs("Hyper+a")).is_none() && parse_key(&vs("zz")).is_none() && parse_key(&vs("")).is_none() && parse_key(&Value::Null).is_none());
    }

    #[test]
    fn the_release_is_the_press_without_its_text() {
        let (d, mask) = parse_key(&vs("Enter")).expect("Enter");
        let down = key_event(&d, mask, "keyDown", true);
        let up = key_event(&d, mask, "keyUp", true);
        assert!(down.get("text").is_some() && down.get("autoRepeat").is_some());
        assert!(up.get("text").is_none() && up.get("unmodifiedText").is_none() && up.get("autoRepeat").is_none());
        assert_eq!(up.get("type"), Some(&vs("keyUp")));
        assert_eq!(up.get("code"), down.get("code"));
    }
}
