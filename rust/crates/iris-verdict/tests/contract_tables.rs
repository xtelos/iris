//! Table tests read from `conformance/contract/arms.json` and `states.json` AT TEST TIME (P8-06's re-measurement of the frozen
//! Python): every known arm, `ARM_ORDER` in order, every plain and success state, every verdict word. A word in the
//! contract that the Rust enum lacks fails here, and so does a word the enum has that the contract does not (the
//! contract is the whole vocabulary, in both directions).

mod common;

use std::collections::BTreeSet;

use common::{contract, Json};
use iris_verdict::{arms, Arm, Registry, State, Verdict, ARM_ORDER};

fn word_list(j: &Json) -> Vec<String> {
    j.arr().iter().map(|w| w.str().to_string()).collect()
}

/// Every word the contract names as a state, with the registry it says the word is in.
fn contract_words() -> Vec<(String, String)> {
    let states = contract("states.json");
    let mut out = Vec::new();
    for row in states.get("classed_states").unwrap().arr() {
        out.push((row.get("state").unwrap().str().to_string(), row.get("registry").unwrap().str().to_string()));
    }
    for row in states.get("plain_non_pass_words").unwrap().arr() {
        out.push((row.get("word").unwrap().str().to_string(), row.get("registry").unwrap().str().to_string()));
    }
    for row in states.get("success_words").unwrap().arr() {
        out.push((row.get("word").unwrap().str().to_string(), row.get("registry").unwrap().str().to_string()));
    }
    out
}

#[test]
fn arm_order_is_the_contracts_in_order() {
    let arms_json = contract("arms.json");
    let want = word_list(arms_json.get("arm_order").unwrap());
    let got: Vec<&str> = ARM_ORDER.iter().map(|s| s.word()).collect();
    assert_eq!(got, want, "ARM_ORDER is contract: a judged verdict is the FIRST arm here that fires");
    assert_eq!(want.len(), arms_json.get("meta").unwrap().get("counts").unwrap().get("arm_order").unwrap().as_usize());
    assert_eq!(want.last().map(String::as_str), Some("pass"));
    for (i, state) in ARM_ORDER.iter().enumerate() {
        assert_eq!(state.order_index(), Some(i), "{} is at {i} in the order", state.word());
    }
}

#[test]
fn every_contract_state_is_in_the_enum_and_the_enum_has_nothing_else() {
    let words = contract_words();
    let mut seen = BTreeSet::new();
    for (word, registry) in &words {
        let state = State::parse(word).unwrap_or_else(|| panic!("the contract has {word:?} and State has no such variant"));
        assert_eq!(state.word(), word, "round trip");
        let ok = match registry.as_str() {
            "OK_STATES" => state.registry() == Registry::Success,
            "PLAIN_ARMS" => matches!(state.registry(), Registry::Plain | Registry::PlainAndJudge),
            "JUDGE_ARMS" => matches!(state.registry(), Registry::Judge | Registry::PlainAndJudge),
            "STATE_ARMS" => state.registry() == Registry::Step,
            other => panic!("the contract names a registry {other:?} this test does not know"),
        };
        assert!(ok, "{word}: the contract puts it in {registry}, the enum in {:?}", state.registry());
        seen.insert(word.clone());
    }
    let enum_words: BTreeSet<String> = State::ALL.iter().map(|s| s.word().to_string()).collect();
    assert_eq!(seen, enum_words, "State::ALL and the contract name different words");
    assert_eq!(State::ALL.len(), enum_words.len(), "State::ALL repeats a state");
    let states = contract("states.json");
    let counts = states.get("meta").unwrap().get("counts").unwrap();
    let expected = counts.get("classed_states").unwrap().as_usize() + counts.get("plain_non_pass_words").unwrap().as_usize() + counts.get("success_words").unwrap().as_usize();
    assert_eq!(State::ALL.len(), expected, "190 classed + 45 plain + 57 success words");
}

#[test]
fn every_known_arm_is_an_arm_and_every_success_word_is_nothing_fired() {
    let states = contract("states.json");
    let success: BTreeSet<String> = states.get("success_words").unwrap().arr().iter().map(|r| r.get("word").unwrap().str().to_string()).collect();
    for state in State::ALL {
        let arm = Arm::of_word(state.word());
        if success.contains(state.word()) {
            assert_eq!(arm, Arm::NothingFired, "{} is a success word: nothing fired", state.word());
            assert_eq!(arm.wire(), None);
        } else {
            assert_eq!(arm, Arm::Named(state), "{} is an arm and is its own label", state.word());
            assert_eq!(arm.wire(), Some(state.word()));
        }
    }
    // `known_arms` of the contract is the registry union: 235 words
    let known = states.get("meta").unwrap().get("counts").unwrap().get("known_arms").unwrap().as_usize();
    assert_eq!(State::ALL.iter().filter(|s| s.registry() != Registry::Success).count(), known);
}

#[test]
fn an_unknown_word_is_unknown_never_nothing() {
    let states = contract("states.json");
    assert_eq!(states.get("unknown_arm").unwrap().str(), arms::UNKNOWN);
    for word in ["", "mystery", "unverified", "Pass", "pass ", "fail:", "refused:", "unverified:made-up", "UNKNOWN", "unknown", "NOT-proven"] {
        let arm = Arm::of_word(word);
        assert_eq!(arm, Arm::Unknown, "{word:?}");
        assert_eq!(arm.wire(), Some("unknown"), "an unknown word serialises as the string, never null");
        assert_eq!(arm.to_value(), iris_verdict::Value::Str("unknown".into()));
    }
    // the bare verdict word alone does not say which arm
    assert_eq!(Arm::of_word("unverified"), Arm::Unknown);
}

#[test]
fn verdict_words_are_the_contracts_and_only_pass_is_a_pass() {
    let arms_json = contract("arms.json");
    let want = word_list(arms_json.get("verdict_words").unwrap());
    let got: Vec<&str> = Verdict::ALL.iter().map(|v| v.word()).collect();
    assert_eq!(got, want);
    assert_eq!(want.len(), arms_json.get("meta").unwrap().get("counts").unwrap().get("verdict_words").unwrap().as_usize());
    for verdict in Verdict::ALL {
        assert_eq!(Verdict::parse(verdict.word()), Some(verdict));
        assert_eq!(verdict.is_pass(), verdict.word() == "pass", "{}", verdict.word());
        match verdict.state() {
            Some(state) => assert_eq!(state.word(), verdict.word()),
            None => assert_eq!(verdict, Verdict::Unverified, "only the bare `unverified` has no state"),
        }
    }
    assert_eq!(Verdict::parse("unverified:elsewhere"), None, "an arm is not a verdict word");
    assert_eq!(Verdict::parse("true"), None);
    // `unverified` is never a pass, and neither is any arm of it
    assert!(!Verdict::Unverified.is_pass());
}

#[test]
fn the_contracts_arm_order_index_matches_the_enum() {
    let states = contract("states.json");
    for row in states.get("classed_states").unwrap().arr() {
        let state = State::parse(row.get("state").unwrap().str()).unwrap();
        match row.get("arm_order_index") {
            Some(Json::Num(n)) => assert_eq!(state.order_index(), Some(n.parse().unwrap()), "{}", state.word()),
            _ => assert_eq!(state.order_index(), None, "{}", state.word()),
        }
    }
}

#[test]
fn the_verdict_words_and_arm_order_arms_are_judge_or_pass() {
    let arms_json = contract("arms.json");
    let not_in_order = word_list(arms_json.get("judge_arms_not_in_arm_order").unwrap());
    let reserved: Vec<&str> = State::ALL.iter().filter(|s| s.registry() == Registry::Judge && s.order_index().is_none()).map(|s| s.word()).collect();
    assert_eq!(reserved, not_in_order.iter().map(String::as_str).collect::<Vec<_>>());
    for state in ARM_ORDER {
        assert!(matches!(state.registry(), Registry::Judge | Registry::PlainAndJudge | Registry::Success), "{}", state.word());
    }
}
