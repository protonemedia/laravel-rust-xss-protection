//! Benign input must come back unchanged, byte for byte: the middleware nulls any field that
//! changes. `fixtures/benign.json` records what voku/anti-xss returns for each input.

use serde_json::Value;
use xss_protection::{AntiXss, TemplateTags};

/// The cleaned output and whether XSS was found, for comparing with PHP's `xss_clean` and
/// `isXssFound`.
struct Cleaned {
    output: String,
    xss_found: bool,
}

trait Inspect {
    fn inspect(&self, input: &str) -> Cleaned;
}

impl Inspect for AntiXss {
    fn inspect(&self, input: &str) -> Cleaned {
        Cleaned {
            output: self.clean(input),
            xss_found: self.is_xss(input),
        }
    }
}

fn cases() -> Vec<(String, String, bool)> {
    let cases: Vec<Value> = serde_json::from_str(include_str!("fixtures/benign.json")).expect("valid JSON");
    cases
        .into_iter()
        .map(|case| {
            (
                case["input"].as_str().unwrap().to_owned(),
                case["php_output"].as_str().unwrap().to_owned(),
                case["xss_found"].as_bool().unwrap(),
            )
        })
        .collect()
}

#[test]
fn benign_text_comes_back_unchanged() {
    let anti_xss = AntiXss::new();
    let mut checked = 0;

    for (input, _, flagged_by_php) in cases() {
        if flagged_by_php {
            continue;
        }
        let cleaned = anti_xss.inspect(&input);
        assert!(!cleaned.xss_found, "{input:?} was flagged");
        assert_eq!(cleaned.output, input);
        checked += 1;
    }

    assert!(checked > 250, "only {checked} benign inputs were checked");
}

#[test]
fn the_port_flags_exactly_what_php_flags() {
    let anti_xss = AntiXss::new();

    for (input, php_output, flagged_by_php) in cases() {
        let cleaned = anti_xss.inspect(&input);
        assert_eq!(
            (cleaned.output.as_str(), cleaned.xss_found),
            (php_output.as_str(), flagged_by_php),
            "{input:?}"
        );
    }
}

/// voku's AntiXSS treats a `<` followed by a letter or by some punctuation as the start of a tag,
/// so this text is flagged and changed, in PHP and in the port. The middleware would null these
/// fields: exclude fields that hold such text, such as code, with `except`.
#[test]
fn vokus_false_positives_are_kept_for_fidelity() {
    let anti_xss = AntiXss::new();

    for (input, output) in [
        ("a<b", "a&lt;b"),
        ("a < b & c", "a &lt; b & c"),
        ("1 < 2 > 0", "1 &lt; 2 &gt; 0"),
        ("Option<&str>", "Option&lt;&str&gt;"),
        ("<?php", "&lt;?php"),
        ("<!-- not a comment", "&lt;!-- not a comment"),
    ] {
        let cleaned = anti_xss.inspect(input);
        assert!(cleaned.xss_found, "{input:?}");
        assert_eq!(cleaned.output, output);
    }
}

#[test]
fn benign_text_survives_the_clean_function() {
    for (input, _, flagged_by_php) in cases() {
        if flagged_by_php || input.contains("{{") {
            continue;
        }
        assert_eq!(xss_protection::clean(&input), input, "{input:?}");
    }
}

#[test]
fn benign_text_survives_template_tag_cleaning() {
    let tags = TemplateTags::default();

    for (input, _, _) in cases() {
        if input.contains("{{") {
            continue;
        }
        assert_eq!(tags.clean(&input), input);
    }
}
