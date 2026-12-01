//! Development probe: runs the voku corpus case by case with timings.
//! `cargo run --release --example corpus_probe -- [index]`
use std::time::Instant;

fn main() {
    let cases: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../tests/fixtures/voku_corpus.json")).expect("valid JSON");
    let only: Option<usize> = std::env::args().nth(1).and_then(|arg| arg.parse().ok());
    let mut failures = 0;
    let mut cache: std::collections::HashMap<String, xss_protection::AntiXss> = std::collections::HashMap::new();
    for (index, case) in cases.iter().enumerate() {
        if only.is_some_and(|only| only != index) {
            continue;
        }
        let list = |key: &str| -> Vec<String> {
            case[key]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_owned())
                .collect()
        };
        let key = format!(
            "{}{}{}{}{}{}",
            case["replacement"],
            case["add_evil_attributes"],
            case["remove_evil_attributes"],
            case["add_evil_html_tags"],
            case["remove_evil_html_tags"],
            case["strip_4byte_chars"]
        );
        let anti_xss = cache
            .entry(key)
            .or_insert_with(|| {
                let anti_xss = xss_protection::AntiXss::new()
                    .replacement(case["replacement"].as_str().unwrap())
                    .evil_attributes(list("add_evil_attributes"))
                    .without_evil_attributes(list("remove_evil_attributes"))
                    .evil_tags(list("add_evil_html_tags"))
                    .without_evil_tags(list("remove_evil_html_tags"));
                if case["strip_4byte_chars"].as_bool().unwrap() {
                    anti_xss.strip_4byte_chars()
                } else {
                    anti_xss
                }
            })
            .clone();
        let input = case["input"].as_str().unwrap();
        eprint!("{index} {} ({} bytes)... ", case["test"].as_str().unwrap(), input.len());
        let started = Instant::now();
        let cleaned = (anti_xss.clean(input), anti_xss.is_xss(input));
        let ok = (cleaned.0 == case["php_output"].as_str().unwrap()
            && cleaned.1 == case["xss_found"].as_bool().unwrap())
            || (case["php_output"] != case["voku_expected"] && cleaned.0 == case["voku_expected"].as_str().unwrap());
        eprintln!("{:?} {}", started.elapsed(), if ok { "ok" } else { "DIFF" });
        if !ok {
            failures += 1;
            if only.is_some() {
                println!(
                    "input: {input:?}\nphp:   {:?} {}\nrust:  {:?} {}",
                    case["php_output"].as_str().unwrap(),
                    case["xss_found"],
                    cleaned.0,
                    cleaned.1
                );
            }
        }
    }
    eprintln!("{failures} failures");
}
