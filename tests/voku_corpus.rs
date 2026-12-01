//! voku/anti-xss's own test corpus, recorded from its PHPUnit suite running on PHP. Each case holds the input, the configuration the test used, voku's
//! expected output, and what PHP returns. The Rust cleaner must return what PHP returns.

use serde_json::{Value, json};
use xss_protection::AntiXss;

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

#[derive(Debug)]
struct Case {
    test: String,
    input: String,
    php_output: String,
    voku_expected: String,
    xss_found: bool,
    anti_xss: AntiXss,
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| items.iter().filter_map(Value::as_str).map(str::to_owned).collect())
        .unwrap_or_default()
}

fn cases() -> Vec<Case> {
    let fixture = include_str!("fixtures/voku_corpus.json");
    let cases: Vec<Value> = serde_json::from_str(fixture).expect("the corpus is valid JSON");

    // Compiling a cleaner takes a while, so cases with the same configuration share one.
    let mut cleaners: Vec<(Value, AntiXss)> = Vec::new();
    cases
        .into_iter()
        .map(|case| {
            let text = |key: &str| case[key].as_str().unwrap_or_default().to_owned();
            let config = json!([
                case["replacement"],
                case["add_evil_attributes"],
                case["remove_evil_attributes"],
                case["add_evil_html_tags"],
                case["remove_evil_html_tags"],
                case["strip_4byte_chars"],
            ]);
            if let Some((_, anti_xss)) = cleaners.iter().find(|(cached, _)| *cached == config) {
                return Case {
                    test: text("test"),
                    input: text("input"),
                    php_output: text("php_output"),
                    voku_expected: text("voku_expected"),
                    xss_found: case["xss_found"].as_bool().unwrap_or_default(),
                    anti_xss: anti_xss.clone(),
                };
            }
            let anti_xss = AntiXss::new()
                .replacement(text("replacement"))
                .evil_attributes(strings(&case["add_evil_attributes"]))
                .without_evil_attributes(strings(&case["remove_evil_attributes"]))
                .evil_tags(strings(&case["add_evil_html_tags"]))
                .without_evil_tags(strings(&case["remove_evil_html_tags"]));
            let anti_xss = if case["strip_4byte_chars"].as_bool().unwrap_or_default() {
                anti_xss.strip_4byte_chars()
            } else {
                anti_xss
            };
            cleaners.push((config, anti_xss.clone()));

            Case {
                test: text("test"),
                input: text("input"),
                php_output: text("php_output"),
                voku_expected: text("voku_expected"),
                xss_found: case["xss_found"].as_bool().unwrap_or_default(),
                anti_xss,
            }
        })
        .collect()
}

fn preview(value: &str) -> String {
    let preview: String = value.chars().take(300).collect();
    if preview.len() < value.len() {
        format!("{preview:?}… ({} bytes)", value.len())
    } else {
        format!("{preview:?}")
    }
}

#[test]
fn the_port_matches_php_on_vokus_corpus() {
    let cases = cases();
    assert!(cases.len() > 800, "the corpus has {} cases", cases.len());

    let mut failures = Vec::new();
    for case in &cases {
        let cleaned = case.anti_xss.inspect(&case.input);
        let matches_php = cleaned.output == case.php_output && cleaned.xss_found == case.xss_found;
        // Where PHP 8.5's PCRE fails voku's own expectation (on its largest fixtures), the port
        // must return what voku expects.
        let matches_voku = case.php_output != case.voku_expected && cleaned.output == case.voku_expected;
        if !matches_php && !matches_voku {
            failures.push(format!(
                "{}\n   input: {}\n     php: {} (xss found: {})\n    rust: {} (xss found: {})",
                case.test,
                preview(&case.input),
                preview(&case.php_output),
                case.xss_found,
                preview(&cleaned.output),
                cleaned.xss_found,
            ));
        }
    }

    assert!(
        failures.is_empty(),
        "{} of {} corpus cases differ from PHP:\n\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n\n")
    );
}

#[test]
fn php_agrees_with_vokus_expectations_except_where_php_changed() {
    // On PHP 8.5, voku's own suite fails these cases; the port follows PHP's actual output.
    let differing: Vec<_> = cases()
        .into_iter()
        .filter(|case| case.php_output != case.voku_expected)
        .map(|case| case.test)
        .collect();

    assert!(differing.len() <= 3, "{differing:?}");
}
