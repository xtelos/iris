//! P8-39: the flow engine (`flow.save`, `flow.run`, `signin.perform`, `after.perform`) through the Rust port and through the frozen Python over the SAME page, compared key for key and in key order.
//!
//! Each scenario starts from a fresh load of one page, a fresh ref table and no remembered credential, then runs its ops in order in a real Chrome twice: here (`iris_ritual::flow`, `signin`,
//! `after` over `RealDrive` and `RealHooks`) and in `tests/flow_differential_worker.py` (the frozen `flow.py`, `signin.py` and `after.py`). A scenario runs on one of two browsers, one that
//! HOLDS its dialogs (a session's, where a `dialog` step is honoured) and one that DISMISSES them (the one-shot verdict path `--after` and a sign-in run on). The credentials are a file in a
//! private XDG home (`credentials.json`), read by both implementations from the same path.
//!
//! **What is masked, and why:** `elapsed`, `polls` and `waited` (the clock), `at` (wall time), the seconds a wait's or a navigation's sentence prints, `recorded_at` and `iris_version` of a saved
//! document (wall time, and the build that answered: SPEC C-19), the lines of a saved FILE that carry them, and the `at` of a dialog log entry. Nothing else.
//!
//! **THE CANARY.** Every credential the page can echo is printed nowhere in any answer: not in a reason, a step row, a dialog log, a `near` name or a saved file, in any form the scrub lists.
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::time::Duration;

use common::*;
use iris_cdp::{Browser, Deadline, DialogPolicy, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_ritual::act::hooks::RealHooks;
use iris_ritual::act::real::{ActState, RealDrive};
use iris_ritual::act::Drive;
use iris_ritual::flow::{self, Head, RunOpts};
use iris_ritual::observe::RefTable;
use iris_ritual::signin::{self, Login};
use iris_script::flow::FlowRoots;
use iris_state::dirs::Platform;
use iris_state::json;
use iris_state::outpath::Door;
use iris_verdict::Value;

const PAGE: &str = r##"<!doctype html><meta charset=utf-8><title>Flow</title>
<div id=log></div>
<input type=text aria-label=Username><input type=password aria-label=Password>
<button onclick="login()">Sign in</button>
<button onclick="L('S')">Save</button>
<button onclick="L(confirm('Proceed?')?'Y':'N')">Ask</button>
<button onclick="L('P:'+prompt('Name?','dflt'))">Prompt</button>
<button onclick="alert('heads up');L('A')">Alert</button>
<button onclick="L('T1')">Twin</button><button onclick="L('T2')">Twin</button>
<input type=text aria-label=Notes>
<div id=out></div>
<script>
function L(c){document.getElementById('log').textContent+=c}
function login(){
  var u=document.querySelector('[aria-label=Username]').value, p=document.querySelector('[aria-label=Password]').value;
  var out=document.getElementById('out');
  if(p==='canary-pw-9Zq!x'){ out.innerHTML='<button>Sign out</button> hello '+u; }
  else {
    console.error('login failed for '+p);
    history.replaceState(null,'','#'+encodeURIComponent(p));
    alert('Wrong password: '+p);
    out.textContent='denied for '+u+' with '+p;
    var r=document.createElement('button'); r.textContent='Retry with '+p; out.appendChild(r);
  }
}
</script>"##;

const CREDENTIALS: &str = r#"{"canary": {"user": "ann", "password": "canary-pw-9Zq!x"}, "wrong": {"user": "ann", "password": "wrong-pw-1234"},
 "tricky": {"user": "ann", "password": "a\"b\\c&d<e>-tricky"}, "broken": {"user": "ann"}}"#;

const TYPE_USER: &str = r#"{"kind": "act", "verb": "type", "locator": @L:textbox:Username@, "value": "{{user}}", "fast": true}"#;
const TYPE_PASS: &str = r#"{"kind": "act", "verb": "type", "locator": @L:textbox:Password@, "value": "{{pass}}", "fast": true}"#;
const CLICK_SIGN_IN: &str = r#"{"kind": "act", "verb": "click", "locator": @L:button:Sign in@, "value": null, "fast": false}"#;
const SIGNED_IN: &str = r#"{"kind": "check", "check": "visible", "locator": @L:button:Sign out@, "expected": null}"#;

const SCENARIOS: &str = r#"[
 {"id": "a flow of acts and checks replays acted", "ops": [
   {"op": "run", "doc": {"format": 3, "header": null, "steps": [
     {"kind": "act", "verb": "type", "locator": @L:textbox:Notes@, "value": "hello", "fast": true},
     {"kind": "act", "verb": "click", "locator": @L:button:Save@, "value": null, "fast": false},
     {"kind": "check", "check": "text", "locator": null, "expected": "S"},
     {"kind": "pause", "seconds": 0.01},
     {"kind": "wait", "until": "present", "text": "S", "timeout": 2},
     {"kind": "check", "check": "visible", "locator": @L:button:Save@, "expected": null},
     {"kind": "act", "verb": "click", "locator": @L:button:Twin:1@, "value": null, "fast": false}]}},
   {"op": "dialogs"}]},
 {"id": "a failing step does not stop the replay and the verdict sticks", "ops": [
   {"op": "run", "opts": {"deadline": 0.3}, "doc": {"format": 3, "steps": [
     {"kind": "act", "verb": "click", "locator": @L:button:Nope@, "value": null},
     {"kind": "act", "verb": "click", "locator": @L:button:Save@, "value": null},
     {"kind": "act", "verb": "click", "locator": @L:button:Twin@, "value": null},
     {"kind": "frobnicate"},
     {"verb": "click"},
     {"kind": "check", "check": "text", "expected": "ZZ-not-there"},
     {"kind": "act", "verb": "click", "locator": @L:button:Twin:7@, "value": null}]}},
   {"op": "run", "opts": {"deadline": 0.3, "addressable": true}, "doc": {"format": 3, "steps": [
     {"kind": "act", "verb": "click", "locator": @L:button:Nope@, "value": null}]}}]},
 {"id": "stop_on_failure ends the replay at the first step that is not what it should be", "ops": [
   {"op": "run", "opts": {"deadline": 0.3, "stop_on_failure": true}, "doc": {"format": 3, "steps": [
     {"kind": "act", "verb": "click", "locator": @L:button:Save@, "value": null},
     {"kind": "act", "verb": "click", "locator": @L:button:Nope@, "value": null},
     {"kind": "act", "verb": "click", "locator": @L:button:Cancel@, "value": null}]}},
   {"op": "run", "opts": {"stop_on_failure": true}, "doc": {"format": 3, "steps": [{"kind": "frobnicate"}, {"kind": "pause", "seconds": 0.01}]}},
   {"op": "run", "opts": {"deadline": 0.3, "stop_on_failure": true}, "doc": {"format": 3, "steps": [
     {"kind": "check", "check": "text", "expected": "ZZ-not-there"}, {"kind": "pause", "seconds": 0.01}]}},
   {"op": "run", "opts": {"stop_on_failure": true}, "doc": {"format": 3, "steps": [
     {"kind": "wait", "until": "present", "text": "never-here", "timeout": 0.3}, {"kind": "pause", "seconds": 0.01}]}},
   {"op": "run", "opts": {"stop_on_failure": true}, "doc": {"format": 3, "steps": [
     {"kind": "navigate", "url": "javascript:1"}, {"kind": "pause", "seconds": 0.01}]}},
   {"op": "run", "opts": {"stop_on_failure": true}, "doc": {"format": 3, "steps": [
     {"kind": "dialog", "answer": "accept"}, {"kind": "pause", "seconds": 0.01}]}}]},
 {"id": "a flow that still carries a placeholder is refused before anything is dispatched", "ops": [
   {"op": "run", "doc": {"format": 3, "steps": [
     {"kind": "act", "verb": "type", "locator": @L:textbox:Notes@, "value": "{{user}}"},
     {"kind": "check", "check": "text", "expected": "hi {{pass}}"},
     {"kind": "check", "check": "url", "expected": "{{user}}"},
     {"kind": "wait", "until": "present", "text": "{{pass}}"},
     {"kind": "navigate", "url": "http://x/{{user}}"},
     {"kind": "act", "verb": "click", "locator": @L:button:Save@, "value": null},
     {"kind": "act", "verb": "click", "locator": @L:button:Save@, "value": "{{user}}"}]}},
   {"op": "run", "doc": {"format": 3, "steps": [{"kind": "check", "check": "text", "expected": "Dear {{customer_name}}"}, {"kind": "pause", "seconds": 0.01}]}}]},
 {"id": "a document older than what its steps need is refused by version", "ops": [
   {"op": "run", "doc": {"format": 3, "steps": [{"kind": "act", "verb": "press", "locator": @L:textbox:Notes@, "value": "Shift", "hold": 0.2}]}},
   {"op": "run", "doc": {"format": 4, "steps": [{"kind": "act", "verb": "press", "locator": @L:textbox:Notes@, "value": "Shift", "hold": 0.2}]}},
   {"op": "run", "doc": {"format": 3, "steps": [{"kind": "act", "verb": "click", "locator": @M:button:Sav:prefix@, "value": null}]}},
   {"op": "run", "doc": {"format": 5, "steps": [{"kind": "act", "verb": "press", "locator": @L:textbox:Notes@, "value": "Shift", "hold": 0.2}, {"kind": "act", "verb": "click", "locator": @M:button:Sav:prefix@, "value": null}]}},
   {"op": "run", "doc": {"format": 4, "steps": [{"kind": "act", "verb": "click", "locator": {"role": ["button", "link"], "name": "Save", "nth": null}, "value": null}]}}]},
 {"id": "a dialog step answers the dialog the step before it raised", "ops": [
   {"op": "run", "doc": {"format": 3, "steps": [
     {"kind": "act", "verb": "click", "locator": @L:button:Ask@, "value": null},
     {"kind": "dialog", "answer": "accept"},
     {"kind": "act", "verb": "click", "locator": @L:button:Ask@, "value": null},
     {"kind": "dialog", "answer": "dismiss"},
     {"kind": "act", "verb": "click", "locator": @L:button:Prompt@, "value": null},
     {"kind": "dialog", "answer": "accept", "text": "typed by the flow"},
     {"kind": "dialog", "answer": "accept"},
     {"kind": "dialog", "answer": "maybe"},
     {"kind": "dialog"},
     {"kind": "dialog", "answer": 5},
     {"kind": "check", "check": "text", "expected": "YNP:typed by the flow"}]}}]},
 {"id": "a dialog nothing answers is dismissed and the step that raised it says so", "ops": [
   {"op": "run", "doc": {"format": 3, "steps": [
     {"kind": "act", "verb": "click", "locator": @L:button:Ask@, "value": null},
     {"kind": "act", "verb": "click", "locator": @L:button:Save@, "value": null}]}},
   {"op": "run", "opts": {"stop_on_failure": true}, "doc": {"format": 3, "steps": [
     {"kind": "act", "verb": "click", "locator": @L:button:Ask@, "value": null},
     {"kind": "act", "verb": "click", "locator": @L:button:Save@, "value": null}]}},
   {"op": "run", "doc": {"format": 3, "steps": [
     {"kind": "act", "verb": "click", "locator": @L:button:Alert@, "value": null},
     {"kind": "act", "verb": "click", "locator": @L:button:Save@, "value": null}]}},
   {"op": "run", "doc": {"format": 3, "steps": [
     {"kind": "act", "verb": "click", "locator": @L:button:Ask@, "value": null}]}},
   {"op": "dialogs"}]},
 {"id": "a pause is clamped, defaulted and says nothing was asked of the page", "ops": [
   {"op": "run", "doc": {"format": 3, "steps": [{"kind": "pause", "seconds": 0.01}, {"kind": "pause", "seconds": -5}, {"kind": "pause", "seconds": true}]}},
   {"op": "run", "doc": {"format": 3, "steps": [{"kind": "pause", "seconds": 0.01}, {"kind": "wait", "until": "present", "text": "S", "timeout": 0.3}]}},
   {"op": "run", "doc": {"format": 3, "steps": []}},
   {"op": "run", "doc": {"format": 3}},
   {"op": "run", "doc": {"format": 3, "steps": [{"kind": "pause", "seconds": 0.01}, {"kind": "act", "verb": "click", "locator": @L:button:Save@, "value": null}]}}]},
 {"id": "an environment that disagrees with the recording is named by field", "ops": [
   {"op": "run", "opts": {"current_header": {"iris_version": "9", "browser_build": "2", "profile": null, "route": "/b", "viewport": [390, 800], "dpr": 2, "network_policy": "target", "swiftshader": true, "device": null}},
    "doc": {"format": 3, "header": {"iris_version": "9", "browser_build": "1", "profile": "p", "route": "/a", "viewport": [1280, 800], "dpr": 2, "network_policy": "target", "swiftshader": null, "device": "pixel-8"},
            "steps": [{"kind": "act", "verb": "click", "locator": @L:button:Save@, "value": null}]}},
   {"op": "run", "opts": {"current_header": {"browser_build": "2"}}, "doc": {"format": 3, "header": {"browser_build": "2"}, "steps": [{"kind": "pause", "seconds": 0.01}]}},
   {"op": "run", "opts": {"current_header": {"browser_build": "2", "device": null}}, "doc": {"format": 3, "header": {"browser_build": "2"}, "steps": [{"kind": "pause", "seconds": 0.01}]}}]},
 {"id": "a wait and a navigate run on their own deadline and a screenshot is taken per act", "ops": [
   {"op": "run", "opts": {"artifact_dir": "@DIR@/shots"}, "doc": {"format": 3, "steps": [
     {"kind": "wait", "until": "present", "text": "Save", "timeout": 2},
     {"kind": "wait", "until": "nonsense"},
     {"kind": "act", "verb": "click", "locator": @L:button:Save@, "value": null},
     {"kind": "navigate", "url": "@URL@second"},
     {"kind": "check", "check": "text", "expected": "second page"},
     {"kind": "navigate", "url": "ftp://nope/"}]}}]},
 {"id": "a replay that types a credential withholds its detail and scrubs every string it reports", "ops": [
   {"op": "run", "opts": {"secrets": ["wrong-pw-1234"], "deadline": 0.4}, "doc": {"format": 3, "steps": [
     {"kind": "act", "verb": "type", "locator": @L:textbox:Username@, "value": "ann", "fast": true},
     {"kind": "act", "verb": "type", "locator": @L:textbox:Password@, "value": "wrong-pw-1234", "fast": true},
     {"kind": "act", "verb": "click", "locator": @L:button:Sign in@, "value": null},
     {"kind": "check", "check": "text", "expected": "never matched with wrong-pw-1234"},
     {"kind": "act", "verb": "click", "locator": @L:button:Retry:1@, "value": null},
     {"kind": "act", "verb": "click", "locator": @M:button:Retry:prefix@, "value": null},
     {"kind": "wait", "until": "present", "text": "gone-wrong-pw-1234", "timeout": 0.3}]}},
   {"op": "typed"}, {"op": "dialogs", "scrub": true}]},
 {"id": "a replay with no secrets of its own scrubs by what the browser remembers was typed into a credential field", "ops": [
   {"op": "run", "opts": {"deadline": 0.4}, "doc": {"format": 3, "steps": [
     {"kind": "act", "verb": "type", "locator": @L:textbox:Password@, "value": "hunter2-canary-xx", "fast": true},
     {"kind": "act", "verb": "click", "locator": @L:button:Sign in@, "value": null},
     {"kind": "check", "check": "text", "expected": "denied for  with hunter2-canary-xx extra"},
     {"kind": "act", "verb": "click", "locator": @L:button:Nope:0@, "value": null},
     {"kind": "navigate", "url": "@URL@#hunter2-canary-xx"},
     {"kind": "wait", "until": "present", "text": "hunter2-canary-xx", "timeout": 0.3}]}},
   {"op": "typed"}, {"op": "dialogs", "scrub": true}]},
 {"id": "a sign-in signs in, and the credential is in no reason", "dialogs": "dismiss", "ops": [
   {"op": "signin", "name": "login-ok", "cred": "canary", "deadline": 1.0, "doc": {"format": 3, "steps": [@TYPE_USER@, @TYPE_PASS@, @CLICK_SIGN_IN@, @SIGNED_IN@]}},
   {"op": "typed"},
   {"op": "signin", "name": "login-ok", "cred": "canary", "deadline": 1.0, "established": true, "doc": {"format": 3, "steps": [@TYPE_USER@, @TYPE_PASS@, @CLICK_SIGN_IN@, @SIGNED_IN@]}},
   {"op": "dialogs"}]},
 {"id": "an established session whose marker is gone is replayed for real", "dialogs": "dismiss", "ops": [
   {"op": "signin", "name": "login-ok", "cred": "canary", "deadline": 1.0, "established": true, "doc": {"format": 3, "steps": [@TYPE_USER@, @TYPE_PASS@, @CLICK_SIGN_IN@, @SIGNED_IN@]}}]},
 {"id": "a wrong password is a failed sign-in and the page's echo of it is scrubbed from every string", "dialogs": "dismiss", "ops": [
   {"op": "signin", "name": "login-bad", "cred": "wrong", "deadline": 0.5, "doc": {"format": 3, "steps": [@TYPE_USER@, @TYPE_PASS@, @CLICK_SIGN_IN@, @SIGNED_IN@]}},
   {"op": "dialogs"}, {"op": "typed"}]},
 {"id": "a password with characters every encoder escapes is scrubbed from the dialog log and the reason", "dialogs": "dismiss", "ops": [
   {"op": "signin", "name": "login-tricky", "cred": "tricky", "deadline": 0.5, "doc": {"format": 3, "steps": [@TYPE_USER@, @TYPE_PASS@, @CLICK_SIGN_IN@, @SIGNED_IN@]}},
   {"op": "dialogs"}]},
 {"id": "the same sign-in on a browser that holds its dialogs", "dialogs": "hold", "ops": [
   {"op": "signin", "name": "login-bad-hold", "cred": "wrong", "deadline": 0.5, "doc": {"format": 3, "steps": [@TYPE_USER@, @TYPE_PASS@, @CLICK_SIGN_IN@, @SIGNED_IN@]}},
   {"op": "dialogs"}]},
 {"id": "a replay stops at the step that did not work and never types the password after it", "dialogs": "dismiss", "ops": [
   {"op": "signin", "name": "login-late", "cred": "canary", "deadline": 0.3, "doc": {"format": 3, "steps": [
     {"kind": "act", "verb": "type", "locator": @L:textbox:Nope@, "value": "{{user}}", "fast": true}, @TYPE_PASS@, @CLICK_SIGN_IN@, @SIGNED_IN@]}},
   {"op": "typed"}]},
 {"id": "the username is substituted into an expectation and the password never is", "dialogs": "dismiss", "ops": [
   {"op": "signin", "name": "login-user-marker", "cred": "canary", "deadline": 1.0, "doc": {"format": 3, "steps": [@TYPE_USER@, @TYPE_PASS@, @CLICK_SIGN_IN@,
     {"kind": "check", "check": "text", "locator": null, "expected": "hello {{user}}"}]}},
   {"op": "signin", "name": "login-pass-marker", "cred": "canary", "deadline": 1.0, "doc": {"format": 3, "steps": [@TYPE_USER@, @TYPE_PASS@, @CLICK_SIGN_IN@,
     {"kind": "check", "check": "text", "locator": null, "expected": "hello {{pass}}"}]}}]},
 {"id": "a login flow that cannot prove a login is refused before a credential is resolved", "dialogs": "dismiss", "ops": [
   {"op": "signin", "name": "login-nocheck", "cred": "nobody", "doc": {"format": 3, "steps": [@TYPE_USER@, @TYPE_PASS@, @CLICK_SIGN_IN@]}},
   {"op": "signin", "name": "login-blank", "cred": "nobody", "doc": {"format": 3, "steps": [@TYPE_USER@, {"kind": "check", "check": "not_blank"}]}},
   {"op": "signin", "name": "login-url", "cred": "nobody", "doc": {"format": 3, "steps": [{"kind": "check", "check": "url", "expected": "/"}]}},
   {"op": "signin", "name": "login-hidden", "cred": "nobody", "doc": {"format": 3, "steps": [{"kind": "check", "check": "hidden", "locator": @L:button:Nope@}]}},
   {"op": "signin", "name": "login-net", "cred": "nobody", "doc": {"format": 3, "steps": [{"kind": "check", "check": "network_ok"}]}},
   {"op": "signin", "name": "login-console", "cred": "nobody", "doc": {"format": 3, "steps": [{"kind": "check", "check": "console_clean"}]}},
   {"op": "signin", "name": "login-noexpected", "cred": "nobody", "doc": {"format": 3, "steps": [{"kind": "check", "check": "text"}]}},
   {"op": "signin", "name": "login-already", "cred": "nobody", "doc": {"format": 3, "steps": [@TYPE_USER@, {"kind": "check", "check": "visible", "locator": @L:button:Save@}]}}]},
 {"id": "a login flow the file cannot give is refused by name", "dialogs": "dismiss", "ops": [
   {"op": "signin", "path": "@DIR@/flows/no-such-flow.json", "cred": "canary"},
   {"op": "signin", "name": "login-strings", "cred": "canary", "doc": {"format": 3, "steps": ["not an object", 5]}},
   {"op": "signin", "name": "login-format", "cred": "canary", "doc": {"format": 99, "steps": []}},
   {"op": "signin", "name": "login-nosteps", "cred": "canary", "doc": {"format": 3}},
   {"op": "signin", "name": "login-device", "cred": "canary", "doc": {"format": 3, "header": {"device": "toaster"}, "steps": []}}]},
 {"id": "a credential that is missing or malformed is a refusal and never an anonymous sign-in", "dialogs": "dismiss", "ops": [
   {"op": "signin", "name": "login-ok", "cred": "nobody", "doc": {"format": 3, "steps": [@TYPE_USER@, @TYPE_PASS@, @CLICK_SIGN_IN@, @SIGNED_IN@]}},
   {"op": "signin", "name": "login-ok", "cred": "broken", "doc": {"format": 3, "steps": [@TYPE_USER@, @TYPE_PASS@, @CLICK_SIGN_IN@, @SIGNED_IN@]}},
   {"op": "typed"}]},
 {"id": "a placeholder in an expectation the sign-in never fills is a failed replay that dispatched nothing", "dialogs": "dismiss", "ops": [
   {"op": "signin", "name": "login-unfilled", "cred": "canary", "deadline": 0.5, "doc": {"format": 3, "steps": [@TYPE_USER@, @TYPE_PASS@, @CLICK_SIGN_IN@,
     {"kind": "act", "verb": "type", "locator": @L:textbox:Notes@, "value": "x", "url": "{{pass}}"}, @SIGNED_IN@]}},
   {"op": "typed"}]},
 {"id": "after opens a state and says what it replayed", "dialogs": "dismiss", "ops": [
   {"op": "after", "name": "after-ok", "target_url": "@URL@", "doc": {"format": 3, "steps": [
     {"kind": "act", "verb": "click", "locator": @L:button:Save@, "value": null},
     {"kind": "check", "check": "text", "expected": "S"},
     {"kind": "check", "check": "network_ok"}]}},
   {"op": "after", "name": "after-nav", "doc": {"format": 3, "steps": [{"kind": "navigate", "url": "@URL@second"}, {"kind": "check", "check": "text", "expected": "second page"}]}},
   {"op": "after", "name": "after-drift", "current_header": {"browser_build": "9", "dpr": 3, "route": "/z", "viewport": [1, 2], "iris_version": "x"}, "doc": {"format": 3,
      "header": {"browser_build": "1", "dpr": 2, "route": "/a", "viewport": [3, 4], "iris_version": "y"}, "steps": [{"kind": "act", "verb": "click", "locator": @L:button:Save@, "value": null}]}}]},
 {"id": "after refuses a flow that cannot open a state and names what it holds", "dialogs": "dismiss", "ops": [
   {"op": "after", "name": "after-checks", "doc": {"format": 3, "steps": [{"kind": "check", "check": "not_blank"}, {"kind": "check", "check": "url", "expected": "/"}]}},
   {"op": "after", "name": "after-pause", "doc": {"format": 3, "steps": [{"kind": "pause", "seconds": 0.01}, {"kind": "pause", "seconds": 0.01}]}},
   {"op": "after", "name": "after-mixed", "doc": {"format": 3, "steps": [{"kind": "check", "check": "not_blank"}, {"kind": "wait", "until": "present", "text": "S"}, {"kind": "dialog", "answer": "accept"}, {"kind": "frob\nnicate"}]}},
   {"op": "after", "name": "after-empty", "doc": {"format": 3, "steps": []}},
   {"op": "after", "name": "after-strings", "doc": {"format": 3, "steps": ["x"]}},
   {"op": "after", "name": "after-placeholder", "doc": {"format": 3, "steps": [{"kind": "act", "verb": "type", "locator": @L:textbox:Notes@, "value": "{{user}}"}]}},
   {"op": "after", "path": "@DIR@/flows/no-such-after.json"}]},
 {"id": "after is failed, never opened, when a step did not work or a dialog cannot be answered", "dialogs": "dismiss", "ops": [
   {"op": "after", "name": "after-miss", "doc": {"format": 3, "steps": [{"kind": "act", "verb": "click", "locator": @L:button:Nope@, "value": null}, {"kind": "act", "verb": "click", "locator": @L:button:Save@, "value": null}]}},
   {"op": "after", "name": "after-late", "doc": {"format": 3, "steps": [{"kind": "act", "verb": "click", "locator": @L:button:Save@, "value": null}, {"kind": "check", "check": "text", "expected": "ZZ-never"}]}},
   {"op": "after", "name": "after-dialog", "doc": {"format": 3, "steps": [{"kind": "act", "verb": "click", "locator": @L:button:Ask@, "value": null}, {"kind": "dialog", "answer": "accept"}]}},
   {"op": "after", "name": "after-unanswered", "doc": {"format": 3, "steps": [{"kind": "act", "verb": "click", "locator": @L:button:Ask@, "value": null}, {"kind": "act", "verb": "click", "locator": @L:button:Save@, "value": null}]}},
   {"op": "after", "name": "after-wait", "doc": {"format": 3, "steps": [{"kind": "act", "verb": "click", "locator": @L:button:Save@, "value": null}, {"kind": "wait", "until": "present", "text": "never-here", "timeout": 0.3}]}},
   {"op": "after", "name": "after-nav-refused", "doc": {"format": 3, "steps": [{"kind": "navigate", "url": "ftp://nope/"}]}},
   {"op": "dialogs"}]},
 {"id": "a session's log becomes a flow: every kind of step, refusal and skip", "ops": [
   {"op": "save", "path": "@DIR@/out/log-a.json", "outside_root": true,
    "head": {"browser_build": "chrome-1", "profile": "p", "route": "/r", "viewport": [1280, 800], "dpr": 1, "swiftshader": false, "device": "iphone-se"},
    "log": [
     {"n": 1, "action": "click", "at": 1.5, "locator": @L:button:Save@, "value": null, "fast": false, "cadence": 0.2, "to": "e4", "hold": 0.5},
     {"n": 2, "action": "type", "at": 2.5, "locator": @L:textbox:Notes@, "value": "hello", "fast": true},
     {"n": 3, "action": "type", "sensitive": true, "locator": @L:textbox:Password@, "value": "never-written-canary"},
     {"n": 4, "action": "pause", "seconds": 2, "at": 3.5},
     {"n": 5, "action": "pause", "value": 1.5},
     {"n": 6, "action": "dialog", "value": "accept", "text": "typed", "at": 4.5},
     {"n": 7, "action": "dialog", "value": "dismiss"},
     {"n": 8, "action": "upload", "value": "/etc/hostname"},
     {"n": 9, "action": "wait", "until": "present", "text": "S", "timeout": 2, "idle_ms": null, "at": 5.5},
     {"n": 10, "action": "wait", "until": "network-idle", "idle_ms": 300},
     {"n": 11, "action": "baseline"},
     {"n": 12, "action": "observe"},
     {"n": 13, "check": "text", "expected": "S", "locator": null, "at": 6.5},
     {"n": 14, "check": "visible", "locator": @L:button:Save@},
     {"n": 15, "action": "click", "locator": null, "pixel": {"x": 3, "y": 4}},
     {"n": 16, "action": "click", "locator": null, "offtree": "div.hot"},
     {"n": 17, "action": "click", "locator": null},
     {"n": 18, "action": "click", "locator": @L:button:Retry@, "locator_withheld": true},
     {"n": 19, "action": "frobnicate", "locator": @L:button:Save@},
     {"n": 20, "action": "hover", "locator": @M:button:Sav:prefix@, "at": null},
     {"n": 21, "verb": "scroll", "locator": @L:button:Save@, "cadence": 0, "to": null, "hold": null, "at": "soon"}]},
   {"op": "save", "path": "@DIR@/out/log-b.json", "outside_root": true, "log": []}]},
 {"id": "a tab switch ends the flow and what ran after it is named", "ops": [
   {"op": "save", "path": "@DIR@/out/log-tabs.json", "outside_root": true, "log": [
     {"n": 1, "action": "click", "locator": @L:button:Save@, "at": 1.0},
     {"n": 2, "action": "tab-switch"},
     {"n": 3, "action": "click", "locator": @L:button:Save@},
     {"n": 4, "check": "text", "expected": "S"},
     {"n": 5, "action": "pause", "seconds": 1},
     {"n": 6, "action": "observe"},
     {"n": 7, "action": "tab-close"},
     {"n": 8, "action": "upload"},
     {"n": 9, "verb": "dialog", "value": "accept"},
     {"n": 10, "kind": "wait"}]},
   {"op": "save", "path": "@DIR@/out/log-hold.json", "outside_root": true, "log": [{"n": 1, "action": "press", "locator": @L:textbox:Notes@, "value": "Shift", "hold": 0.4}]},
   {"op": "save", "path": "@DIR@/out/log-loose.json", "outside_root": true, "log": [{"n": 1, "action": "click", "locator": @M:button:Sav:contains@}]},
   {"op": "save", "path": "@DIR@/out/log-role-list.json", "outside_root": true, "log": [{"n": 1, "action": "click", "locator": {"role": ["button", "link"], "name": "Save", "nth": null}}]}]},
 {"id": "the out-path door decides where a flow may be written", "ops": [
   {"op": "save", "path": "@DIR@/home/.config/iris/flows/saved-in-flows.json", "log": [{"n": 1, "action": "click", "locator": @L:button:Save@}]},
   {"op": "save", "path": "@DIR@/not-allowed/outside.json", "log": [{"n": 1, "action": "click", "locator": @L:button:Save@}]},
   {"op": "save", "path": "@DIR@/out/notaflow.json", "outside_root": true, "log": [{"n": 1, "action": "click", "locator": @L:button:Save@}]},
   {"op": "save", "path": "@DIR@/out/link.json", "outside_root": true, "log": [{"n": 1, "action": "click", "locator": @L:button:Save@}]},
   {"op": "save", "path": "bare-name-flow", "log": [{"n": 1, "action": "click", "locator": @L:button:Save@}]},
   {"op": "save", "path": "@DIR@/out/a-directory", "outside_root": true, "log": []},
   {"op": "save", "path": "@DIR@/out/uni-é-name.json", "outside_root": true, "log": [{"n": 1, "action": "type", "locator": @L:textbox:Notes@, "value": "café 😀"}]}]}
]"#;

fn within(secs: u64) -> Deadline {
    Deadline::after(Duration::from_secs(secs))
}

fn site() -> Fixture {
    Fixture::start(|seen, _| match seen.path.as_str() {
        "/second" => Reply::html("<!doctype html><title>second</title><p>second page</p>"),
        _ => Reply::html(PAGE),
    })
}

fn armed(policy: DialogPolicy) -> (Browser, Page, ProfileDir) {
    let profile = ProfileDir::create(&std::env::temp_dir()).expect("profile dir");
    let mut opts = LaunchOptions::new(chrome(), profile.path());
    opts.dialogs = policy;
    let browser = Browser::launch(&opts).unwrap_or_else(|e| panic!("launch: {e}"));
    {
        let mut st = browser.emulated();
        st.window = Some((i64::from(opts.window.0), i64::from(opts.window.1)));
        st.dpr = Some(1.0);
    }
    let page = browser.attach_page(within(15)).unwrap_or_else(|e| panic!("attach: {e}"));
    assert!(browser.discover_targets(&page.target_id, within(5)), "Chrome took target discovery");
    browser.call(Some(&page.session), "Network.enable", iris_cdp::codec::dict(vec![]), within(15)).expect("Network.enable");
    iris_ritual::console::arm(&browser, &page).expect("console");
    browser.evidence_arm();
    (browser, page, profile)
}

fn as_list(v: Value) -> Vec<Value> {
    match v {
        Value::List(l) => l,
        other => panic!("{other:?}"),
    }
}

/// `@L:role:name[:nth]@` and `@M:role:name:mode@`: the locator dicts the documents are made of.
fn expand(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = match (rest.find("@L:"), rest.find("@M:")) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    } {
        out.push_str(&rest[..at]);
        let tail = &rest[at + 3..];
        let end = tail.find('@').expect("an unterminated shorthand");
        let parts: Vec<&str> = tail[..end].split(':').collect();
        let loose = rest[at..].starts_with("@M:");
        let (role, name) = (parts[0], parts[1]);
        let nth = if loose { "null".to_string() } else { parts.get(2).map_or("null".to_string(), |n| (*n).to_string()) };
        let mode = if loose { format!(", \"name_mode\": \"{}\"", parts[2]) } else { String::new() };
        out.push_str(&format!("{{\"role\": \"{role}\", \"name\": \"{name}\", \"nth\": {nth}{mode}}}"));
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    out
}

fn scenarios_text(dir: &str, url: &str) -> String {
    let mut text = SCENARIOS.to_string();
    for (name, body) in [("@TYPE_USER@", TYPE_USER), ("@TYPE_PASS@", TYPE_PASS), ("@CLICK_SIGN_IN@", CLICK_SIGN_IN), ("@SIGNED_IN@", SIGNED_IN)] {
        text = text.replace(name, body);
    }
    expand(&text).replace("@DIR@", dir).replace("@URL@", url)
}

struct Session<'a> {
    browser: &'a Browser,
    page: &'a Page,
    state: ActState,
    refs: RefTable,
    env: &'a std::collections::HashMap<String, String>,
    url: String,
    dir: String,
    mark: i64,
}

impl Session<'_> {
    fn write_flow(&self, name: &str, doc: &Value) -> String {
        let path = format!("{}/flows/{name}.json", self.dir);
        std::fs::write(&path, iris_script::pyrepr::dumps_indent2(doc)).expect("write the flow");
        path
    }

    fn op(&mut self, op: &Value) -> Value {
        let kind = op.get("op").and_then(Value::as_str).unwrap();
        let roots = FlowRoots { config: format!("{}/home/.config/iris/flows", self.dir), checkout: None };
        match kind {
            "run" => {
                let doc = op.get("doc").unwrap();
                let o = op.get("opts").cloned().unwrap_or(Value::Dict(vec![]));
                let secrets: Option<Vec<String>> = match o.get("secrets") {
                    Some(Value::List(l)) => Some(l.iter().filter_map(|s| s.as_str().map(str::to_string)).collect()),
                    _ => None,
                };
                let opts = RunOpts {
                    artifact_dir: o.get("artifact_dir").and_then(Value::as_str),
                    current_header: o.get("current_header"),
                    deadline: match o.get("deadline") {
                        Some(Value::Float(f)) => Some(*f),
                        Some(Value::Int(n)) => Some(*n as f64),
                        _ => None,
                    },
                    target_url: o.get("target_url").and_then(Value::as_str),
                    stop_on_failure: matches!(o.get("stop_on_failure"), Some(Value::Bool(true))),
                    secrets: secrets.as_deref(),
                    addressable: matches!(o.get("addressable"), Some(Value::Bool(true))),
                };
                let mut hooks = RealHooks::new(self.env);
                let mut d = RealDrive::new(self.browser, self.page, &mut self.state);
                flow::run(&mut d, &mut self.refs, &mut hooks, doc, &opts).expect("a result")
            }
            "signin" => {
                let path = match op.get("doc") {
                    Some(doc) => self.write_flow(op.get("name").and_then(Value::as_str).unwrap(), doc),
                    None => op.get("path").and_then(Value::as_str).unwrap().to_string(),
                };
                let login = Login { flow: op.get("name").and_then(Value::as_str).unwrap_or("").to_string(), cred: op.get("cred").and_then(Value::as_str).unwrap().to_string() };
                let ctx = signin::Ctx { platform: Platform::Linux, env: self.env, roots: &roots };
                let deadline = match op.get("deadline") {
                    Some(Value::Float(f)) => Some(*f),
                    Some(Value::Int(n)) => Some(*n as f64),
                    _ => None,
                };
                let mut hooks = RealHooks::new(self.env);
                let mut d = RealDrive::new(self.browser, self.page, &mut self.state);
                signin::perform(&mut d, &mut hooks, &ctx, &login, &path, matches!(op.get("established"), Some(Value::Bool(true))), deadline).expect("a result")
            }
            "after" => {
                let path = match op.get("doc") {
                    Some(doc) => self.write_flow(op.get("name").and_then(Value::as_str).unwrap(), doc),
                    None => op.get("path").and_then(Value::as_str).unwrap().to_string(),
                };
                let mut hooks = RealHooks::new(self.env);
                let mut d = RealDrive::new(self.browser, self.page, &mut self.state);
                iris_ritual::after::perform(&mut d, &mut hooks, &roots, &path, Some(&mut self.refs), op.get("target_url").and_then(Value::as_str), op.get("current_header")).expect("a result")
            }
            "save" => {
                let log = as_list(op.get("log").cloned().unwrap());
                let h = op.get("head").cloned().unwrap_or(Value::Dict(vec![]));
                let mut head = Head::default();
                for (key, slot) in [("browser_build", &mut head.browser_build), ("profile", &mut head.profile), ("route", &mut head.route), ("viewport", &mut head.viewport), ("dpr", &mut head.dpr), ("swiftshader", &mut head.swiftshader), ("device", &mut head.device)] {
                    if let Some(v) = h.get(key) {
                        *slot = v.clone();
                    }
                }
                let path = op.get("path").and_then(Value::as_str).unwrap();
                let flows = vec![format!("{}/home/.config/iris/flows", self.dir), format!("{}/flows", repo_root())];
                let door = Door::new(self.env);
                let outside = matches!(op.get("outside_root"), Some(Value::Bool(true)));
                let now = 1_700_000_000.25;
                // a bare name resolves in the Python through the same door, with its own working directory: the test runs both from the repo root
                match flow::save(&door, &log, path, outside, &flows, &head, now) {
                    Ok(doc) => {
                        let text = std::fs::read_to_string(path).ok().map_or(Value::Null, Value::Str);
                        Value::Dict(vec![("doc".into(), doc), ("file".into(), text)])
                    }
                    Err(e) => Value::Dict(vec![("error".into(), Value::Str(e.0)), ("file".into(), Value::Null)]),
                }
            }
            "dialogs" => {
                let d = RealDrive::new(self.browser, self.page, &mut self.state);
                let log = Value::List(d.dialogs_since(self.mark));
                if matches!(op.get("scrub"), Some(Value::Bool(true))) { flow::scrub_dialogs(&d, &log) } else { log }
            }
            "typed" => {
                let d = RealDrive::new(self.browser, self.page, &mut self.state);
                Value::List(d.typed_secrets().iter().map(|s| Value::Int(s.chars().count() as i64)).collect())
            }
            other => panic!("{other}"),
        }
    }
}

fn repo_root() -> String {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..").canonicalize().unwrap().to_string_lossy().into_owned()
}

/// The clock, wall time and the build: the only things two runs of one step differ in.
fn mask(v: &Value, masked: &mut std::collections::BTreeMap<String, usize>) -> Value {
    match v {
        Value::List(l) => Value::List(l.iter().map(|x| mask(x, masked)).collect()),
        Value::Dict(d) => {
            let verb = d.iter().find(|(k, _)| k == "kind" || k == "verb").and_then(|(_, v)| v.as_str());
            let clocked = matches!(verb, Some("wait" | "navigate"));
            Value::Dict(
                d.iter()
                    .map(|(k, v)| {
                        let m = match k.as_str() {
                            "at" | "elapsed" | "polls" | "waited" | "recorded_at" | "iris_version" => {
                                *masked.entry(k.clone()).or_default() += 1;
                                Value::Null
                            }
                            "reason" if clocked => Value::Str(clean(v.as_str().unwrap_or(""))),
                            // a wait's own sentence, quoted inside a sign-in's or an after's reason, prints how long it waited
                            "reason" if v.as_str().is_some_and(|r| r.contains("(waited ")) => Value::Str(clean(v.as_str().unwrap_or(""))),
                            "file" => Value::Str(mask_file(v.as_str().unwrap_or(""))),
                            _ => mask(v, masked),
                        };
                        (k.clone(), m)
                    })
                    .collect(),
            )
        }
        other => other.clone(),
    }
}

fn mask_file(text: &str) -> String {
    text.lines().map(|l| if l.contains("\"recorded_at\"") || l.contains("\"iris_version\"") { "<masked>" } else { l }).collect::<Vec<_>>().join("\n")
}

/// The seconds a wait's or a navigation's sentence prints.
fn clean(reason: &str) -> String {
    let mut out = reason.to_string();
    if let Some(a) = out.find("(waited ") {
        if let Some(b) = out[a..].find(')') {
            out.replace_range(a..a + b + 1, "(waited <T>)");
        }
    }
    if let Some(a) = out.find(" after ") {
        if let Some(b) = out[a..].find("): ") {
            out.replace_range(a..a + b + 1, " after <T>");
        }
    }
    if let Some(at) = out.find(" in ") {
        let tail = &out[at + 4..];
        let digits = tail.bytes().take_while(|b| b.is_ascii_digit() || *b == b'.').count();
        if digits > 0 && tail[digits..].starts_with('s') {
            out.replace_range(at + 4..at + 4 + digits, "<T>");
        }
    }
    out
}

fn first_diff(a: &Value, b: &Value, path: &str) -> Option<String> {
    let short = |v: &Value| {
        let t = dump(v);
        if t.len() > 400 { format!("{}...", &t[..400]) } else { t }
    };
    match (a, b) {
        (Value::Dict(x), Value::Dict(y)) => {
            for (i, (k, v)) in x.iter().enumerate() {
                match y.get(i) {
                    Some((k2, v2)) if k2 == k => {
                        if let Some(d) = first_diff(v, v2, &format!("{path}.{k}")) {
                            return Some(d);
                        }
                    }
                    other => return Some(format!("{path}: key {i} is {k:?} here and {:?} there", other.map(|(k, _)| k))),
                }
            }
            (y.len() != x.len()).then(|| format!("{path}: {} keys here, {} there", x.len(), y.len()))
        }
        (Value::List(x), Value::List(y)) => {
            for (i, (v, v2)) in x.iter().zip(y).enumerate() {
                if let Some(d) = first_diff(v, v2, &format!("{path}[{i}]")) {
                    return Some(d);
                }
            }
            (y.len() != x.len()).then(|| format!("{path}: {} items here, {} there", x.len(), y.len()))
        }
        _ => (a != b).then(|| format!("{path}: rust {} / python {}", short(a), short(b))),
    }
}

fn dump(v: &Value) -> String {
    iris_script::pyrepr::dumps_indent2(v)
}

/// Every state, arm and refusal word an answer carries, for the coverage assertion.
fn words(v: &Value, into: &mut Vec<String>) {
    match v {
        Value::Dict(d) => {
            for (k, x) in d {
                if k == "state" || k == "verdict" || k == "arm" {
                    if let Some(s) = x.as_str() {
                        into.push(s.to_string());
                    }
                }
                words(x, into);
            }
        }
        Value::List(l) => l.iter().for_each(|x| words(x, into)),
        _ => {}
    }
}

/// Every form of every credential the page can echo, in every form the scrub lists: none may be in any answer.
const CANARIES: [&str; 8] = ["canary-pw-9Zq!x", "wrong-pw-1234", "hunter2-canary-xx", "never-written-canary", "a\"b\\c&d<e>-tricky", "a\\\"b\\\\c&d<e>-tricky", "a%22b%5Cc%26d%3Ce%3E-tricky", "a&quot;b\\c&amp;d&lt;e&gt;-tricky"];

/// How many tests the scenarios are spread over (nextest runs each as its own process, so the cost of the real browsers is shared by the box's CPUs).
///
/// **The scenarios that run on the DISMISSING browser are one shard, in their order.** The recorded answer of "after opens a state and says what it replayed" counts `11 in-scope request(s)`: every
/// scenario navigates the browser it runs on, and the browser keeps the requests it saw since it was armed, so that answer is a fact about the TEN scenarios that ran on the dismissing browser before it and its own
/// navigation (a first attempt that dealt it to a shard with a browser of its own read `2`). A shard that holds the dismissing scenarios therefore holds all thirteen, in the order the recording ran them. The scenarios on the
/// HOLDING browser carry no such count (every one of them passed on a browser of its own history) and are dealt round-robin over `HOLD_SHARDS` more shards. Every scenario is in exactly one shard by
/// construction, and `the_scenarios_the_shards_run_reach_every_state_the_done_when_names` holds what the shards cannot see between them.
const HOLD_SHARDS: usize = 3;
const SHARDS: usize = 1 + HOLD_SHARDS;

fn dismisses(scenario: &Value) -> bool {
    scenario.get("dialogs").and_then(Value::as_str) == Some("dismiss")
}

/// The shard of each scenario: 0 for every one that runs on the dismissing browser, `1 + (n % HOLD_SHARDS)` for the nth of the others.
fn shards_of(scenarios: &[Value]) -> Vec<usize> {
    let mut holding = 0;
    scenarios
        .iter()
        .map(|s| {
            if dismisses(s) {
                0
            } else {
                holding += 1;
                1 + (holding - 1) % HOLD_SHARDS
            }
        })
        .collect()
}

/// What the answers of a set of ops reach, counted the same way for what this run answered and for what the frozen Python answered (recorded): every state, arm and verdict word (in order) and the
/// number of `[redacted]` the scrub wrote into the rendered answers.
fn reached(answers: &[Value]) -> (Vec<String>, usize) {
    let (mut states, mut redactions) = (Vec::<String>::new(), 0);
    for a in answers {
        words(a, &mut states);
        redactions += dump(a).matches("[redacted]").count();
    }
    (states, redactions)
}

/// The private world both implementations read, the scenarios (in this run's spellings) and the frozen Python's recorded answers over them.
struct World {
    site: Fixture,
    url: String,
    dir: std::path::PathBuf,
    dir_s: String,
    env: std::collections::HashMap<String, String>,
    scenarios: Vec<Value>,
    theirs: Vec<Value>,
}

fn world() -> World {
    let site = site();
    let url = site.url("/");
    let dir = std::env::temp_dir().join(format!("iris-flow-diff-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for d in ["flows", "out", "shots", "home/.config/iris/flows", "home/.local/state", "tmp", "not-allowed"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    let dir_s = dir.to_string_lossy().into_owned();
    // THE PRIVATE WORLD both implementations read: the credentials file, the flows directory and the state, never the real ones
    std::fs::write(dir.join("home/.config/iris/credentials.json"), CREDENTIALS).unwrap();
    std::fs::write(dir.join("out/notaflow.json"), "this is not a flow, and a save must not replace it\n").unwrap();
    let outside = dir.join("not-allowed/target.txt");
    std::fs::write(&outside, "an outside file a link points at\n").unwrap();
    std::os::unix::fs::symlink(&outside, dir.join("out/link.json")).unwrap();
    std::fs::create_dir_all(dir.join("out/a-directory")).unwrap();
    let env: std::collections::HashMap<String, String> = [
        ("HOME", dir.join("home")),
        ("TMPDIR", dir.join("tmp")),
        ("XDG_CONFIG_HOME", dir.join("home/.config")),
        ("XDG_STATE_HOME", dir.join("home/.local/state")),
        ("IRIS_SESSIONS", dir.join("sessions.json")),
        ("IRIS_STATE", dir.join("servers.json")),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string_lossy().into_owned()))
    .collect();

    let text = scenarios_text(&dir_s, &url);
    let scenarios = as_list(json::loads(text.as_bytes()).unwrap_or_else(|e| panic!("scenarios: {e:?}")));
    // what the frozen Python's `flow.py`, `signin.py` and `after.py` answered over the same page, private world and scenarios (recorded; no Python runs here). The recording is a file the frozen
    // Python wrote: `json.dump` writes a lone surrogate (an echoed name) as `\ud800`, which the strict reader refuses
    let theirs = as_list(json::loads_standin(&frozen("flow_differential", &[("$URL", url.as_str()), ("$PORT", port_of(&url).as_str()), ("$DIR", dir_s.as_str())])).unwrap());
    assert_eq!(theirs.len(), scenarios.len());
    World { site, url, dir, dir_s, env, scenarios, theirs }
}

/// A dialog step of a saved flow that carries `text`: the one thing this build leaves out of a file the frozen Python writes.
fn dialog_text(v: &Value) -> bool {
    v.get("kind").and_then(Value::as_str) == Some("dialog") && v.get("answer").is_some()
}

fn holds_dialog_text(v: &Value) -> bool {
    match v {
        Value::List(l) => l.iter().any(holds_dialog_text),
        Value::Dict(d) => (dialog_text(v) && v.get("text").is_some()) || d.iter().any(|(_, x)| holds_dialog_text(x)),
        _ => false,
    }
}

/// THE ONE INTENDED DIFFERENCE, applied to the frozen Python's answer (`conformance/ALLOWED-DIFFERENCES.md`, `a-prompt-answer-is-never-saved`): its saved flow copied a `dialog` row's text into
/// the step; this one never writes it. A saved file that holds no such step is compared as the BYTES the Python wrote.
fn intended(v: &Value) -> Value {
    match v {
        Value::List(l) => Value::List(l.iter().map(intended).collect()),
        Value::Dict(d) => Value::Dict(
            d.iter()
                .filter(|(k, _)| !(dialog_text(v) && k == "text"))
                .map(|(k, x)| {
                    let file = x.as_str().filter(|_| k == "file").and_then(|body| json::loads(body.as_bytes()).ok()).filter(holds_dialog_text);
                    (k.clone(), file.map_or_else(|| intended(x), |doc| Value::Str(iris_script::pyrepr::dumps_indent2(&intended(&doc)))))
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// One shard: its scenarios, in order, each from a fresh load of the page, in a real Chrome that holds its dialogs or one that dismisses them, compared op by op with the frozen Python's recorded answers.
fn run_shard(shard: usize) {
    let _serial = serial();
    let w = world();
    let (url, dir_s, env) = (&w.url, &w.dir_s, &w.env);
    let (hold, hold_page, _p1) = armed(DialogPolicy::Hold);
    let (dismiss, dismiss_page, _p2) = armed(DialogPolicy::Dismiss);
    let mut masked: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let mut ops_equal = 0;
    let (mut our_answers, mut their_answers) = (Vec::<Value>::new(), Vec::<Value>::new());
    let mut every_answer = String::new();
    let mut scenarios_run = 0;
    let shard_of = shards_of(&w.scenarios);
    for (at, (scenario, theirs)) in w.scenarios.iter().zip(&w.theirs).enumerate() {
        if shard_of[at] != shard {
            continue;
        }
        scenarios_run += 1;
        let id = scenario.get("id").and_then(Value::as_str).unwrap();
        assert_eq!(theirs.get("id").and_then(Value::as_str), Some(id));
        let (browser, page) = if dismisses(scenario) { (&dismiss, &dismiss_page) } else { (&hold, &hold_page) };
        if browser.pending_dialog().is_some() {
            browser.answer_dialog_with(false, None, within(5)).expect("a leftover dialog");
        }
        browser.navigate(page, url, within(20)).expect("navigate");
        let mark = i64::try_from(browser.dialog_log().1).unwrap_or(0);
        let mut s = Session { browser, page, state: ActState::default(), refs: RefTable::default(), env, url: url.clone(), dir: dir_s.clone(), mark };
        let _ = &s.url;
        let their_ops = as_list(theirs.get("ops").cloned().unwrap());
        let ops = as_list(scenario.get("ops").cloned().unwrap());
        assert_eq!(ops.len(), their_ops.len(), "{id}");
        for (i, (op, theirs)) in ops.iter().zip(&their_ops).enumerate() {
            let ours = s.op(op);
            let (mine, yours) = (mask(&ours, &mut masked), mask(&intended(theirs), &mut std::collections::BTreeMap::new()));
            if let Some(d) = first_diff(&mine, &yours, "") {
                let why = |v: &Value| v.get("reason").and_then(Value::as_str).unwrap_or("").chars().take(500).collect::<String>();
                panic!("scenario {id:?}, op {i} ({}): {d}\nrust reason:   {}\npython reason: {}", op.get("op").and_then(Value::as_str).unwrap_or(""), why(&ours), why(theirs));
            }
            ops_equal += 1;
            let shown = dump(&ours);
            for canary in CANARIES {
                if let Some(at) = shown.find(canary) {
                    let from = shown[..at].char_indices().rev().nth(160).map_or(0, |(i, _)| i);
                    eprintln!("CANARY {canary:?} in scenario {id:?} op {i}: ...{}...", &shown[from..(at + canary.len() + 80).min(shown.len())]);
                }
            }
            every_answer.push_str(&shown);
            our_answers.push(ours);
            their_answers.push(theirs.clone());
        }
    }
    assert!(scenarios_run > 0, "shard {shard} of {SHARDS} holds no scenario");
    for canary in CANARIES {
        assert!(!every_answer.contains(canary), "a credential reached an answer: {canary:?}");
    }
    // what this shard's answers reach (states, arms, the redactions the scrub made) is what the frozen Python's reached over the same scenarios: the done-when's coverage and its floor on redactions are
    // held over the WHOLE recording by `the_scenarios_the_shards_run_reach_every_state_the_done_when_names`, and this equality makes that count the count of what THIS code answered
    assert_eq!(reached(&our_answers), reached(&their_answers), "shard {shard}: the states and redactions this run's answers reach are not the frozen Python's");
    let mut counts: Vec<String> = masked.iter().map(|(k, n)| format!("{k} x{n}")).collect();
    counts.sort();
    eprintln!("flow differential, shard {shard} of {SHARDS}: {ops_equal} ops in {scenarios_run} scenarios equal to the frozen Python; masked: {}", counts.join(", "));
    std::fs::remove_dir_all(&w.dir).ok();
    drop(w.site);
}

macro_rules! shard_tests {
    ($($name:ident = $k:expr),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                run_shard($k);
            }
        )*
    };
}

shard_tests! {
    shard_0_of_4_every_flow_runs_signs_in_and_saves_as_the_frozen_python_runs_it_and_the_credential_reaches_nothing = 0,
    shard_1_of_4_every_flow_runs_signs_in_and_saves_as_the_frozen_python_runs_it_and_the_credential_reaches_nothing = 1,
    shard_2_of_4_every_flow_runs_signs_in_and_saves_as_the_frozen_python_runs_it_and_the_credential_reaches_nothing = 2,
    shard_3_of_4_every_flow_runs_signs_in_and_saves_as_the_frozen_python_runs_it_and_the_credential_reaches_nothing = 3,
}

/// What the shards cannot see between them, held over the frozen Python's whole recording (which each shard's last assertion makes the answers of this code too): that the scenarios between them reach
/// every state the done-when names, that the scrub is exercised enough to prove anything, and that no scenario is in no shard. It runs no browser.
#[test]
fn the_scenarios_the_shards_run_reach_every_state_the_done_when_names() {
    // `world()` makes, and `remove_dir_all` below deletes, the one `iris-flow-diff-<pid>` directory every test of a plain `cargo test` shares, so it
    // takes the lock the shards take (nextest runs each test in its own process and would not collide).
    let _serial = serial();
    let w = world();
    let every: Vec<Value> = w.theirs.iter().flat_map(|s| as_list(s.get("ops").cloned().unwrap())).collect();
    let (states, redactions) = reached(&every);
    assert!(redactions >= 10, "the scrub was exercised too little to prove anything: {redactions} redactions");
    for want in ["acted", "assert-ok", "paused", "replayed", "fail:locator", "unverified:ambiguous", "unverified:unknown-step", "unverified:dialog", "unverified:no-dialog", "refused:unsubstituted", "unverified:flow"] {
        assert!(states.iter().any(|s| s == want), "no answer reached {want}: {states:?}");
    }
    for want in ["signed-in", "failed", "refused", "opened"] {
        assert!(states.iter().any(|s| s == want), "no sign-in or after answer reached {want}");
    }
    let shard_of = shards_of(&w.scenarios);
    for k in 0..SHARDS {
        assert!(shard_of.iter().any(|s| *s == k), "shard {k} holds no scenario");
    }
    assert!(shard_of.iter().all(|s| *s < SHARDS), "a scenario is in no shard");
    let dismissing: Vec<usize> = (0..w.scenarios.len()).filter(|at| dismisses(&w.scenarios[*at])).collect();
    assert_eq!(dismissing.len(), 13, "the thirteen scenarios of the dismissing browser, whose request count the recording carries");
    assert!(dismissing.iter().all(|at| shard_of[*at] == 0), "the dismissing browser's scenarios are one shard");
    std::fs::remove_dir_all(&w.dir).ok();
}
