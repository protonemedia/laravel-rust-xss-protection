//! The cleaner's options and limits. The voku corpus covers its behaviour on attacks.

use std::time::{Duration, Instant};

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

#[test]
fn clean_input_comes_back_byte_for_byte() {
    // Decoding would change these, but without XSS the input is returned as it was.
    for input in ["%41%42", "&lt;b&gt;", "caf\u{e9}", "+ADw-", "a\u{200b}b", "\u{feff}BOM"] {
        let cleaned = AntiXss::new().inspect(input);
        assert!(!cleaned.xss_found, "{input:?}");
        assert_eq!(cleaned.output, input);
    }
}

#[test]
fn encoded_attacks_are_decoded_and_removed() {
    let anti_xss = AntiXss::new();

    for input in [
        "%3Cscript%3Ealert(1)%3C/script%3E",
        "<a href=\"&#106;avascript:alert(1)\">x</a>",
        "<a href=\"j a v a s c r i p t:alert(1)\">x</a>",
        "+ADw-script+AD4-alert(1)+ADw-/script+AD4-",
        "<img src=x onerror=alert(1)>",
        "<div style=\"background:url(javascript:alert(1))\">x</div>",
        "<iframe src=\"https://evil.example\"></iframe>",
        "<svg onload=alert(1)>",
    ] {
        let cleaned = anti_xss.inspect(input);
        assert!(cleaned.xss_found, "{input:?}");
        assert!(
            !cleaned.output.to_lowercase().contains("<script"),
            "{input:?} -> {:?}",
            cleaned.output
        );
        assert!(
            !cleaned.output.contains("alert(1)"),
            "{input:?} -> {:?}",
            cleaned.output
        );
    }
}

/// The rules voku/anti-xss added up to 4.1.50, with what PHP returns.
#[test]
fn the_cleaner_follows_vokus_newer_rules() {
    let anti_xss = AntiXss::new();

    for (input, expected, xss_found) in [
        // Every `on...` attribute, also events that aren't on voku's list.
        (r#"<div ongesturestart="alert(1)">x</div>"#, "<div >x</div>", true),
        // A script with an XML namespace prefix runs on XHTML pages.
        ("<x:script>alert(1)</x:script>", "", true),
        // Browsers decoding ISO-2022-JP drop the escape sequence, which makes this `<script>`.
        ("<scr\x1B(Bipt>", "<scr(Bipt>", true),
        // Browsers drop tabs in URLs, so this is `data:`.
        (
            "<a href=\"da\tta:text/html;base64,PHNjcmlwdD4=\">x</a>",
            r#"<a href="PHNjcmlwdD4=">x</a>"#,
            true,
        ),
        ("javascript&colon;alert(1)", "(1)", true),
        ("JavaScript: The Good Parts", "JavaScript: The Good Parts", false),
        (
            r#"<div data-onclick="example" class="onboarding">x</div>"#,
            r#"<div data-onclick="example" class="onboarding">x</div>"#,
            false,
        ),
        ("<o:Title>Report</o:Title>", "<o:Title>Report</o:Title>", false),
        ("a < b\nsecond line", "a < b\nsecond line", false),
    ] {
        let cleaned = anti_xss.inspect(input);
        assert_eq!(
            (cleaned.output.as_str(), cleaned.xss_found),
            (expected, xss_found),
            "{input:?}"
        );
    }
}

#[test]
fn the_builder_takes_vokus_options() {
    let anti_xss = AntiXss::new()
        .evil_attributes(["href"])
        .evil_tags(["marquee"])
        .replacement("[removed]");

    assert_eq!(anti_xss.inspect("<a href=\"/\">x</a>").output, "<a [removed]>x</a>");
    assert_eq!(
        anti_xss.inspect("<marquee>hi</marquee>").output,
        "&lt;marquee&gt;hi&lt;/marquee&gt;"
    );
    assert_eq!(anti_xss.inspect("a<script>b</script>").output, "a[removed]");

    let without_style = AntiXss::new().without_evil_attributes(["style"]);
    let styled = "<b style=\"color: red\">x</b>";
    assert_eq!(without_style.inspect(styled).output, styled);
    assert!(AntiXss::new().is_xss(styled));

    let without_iframes = AntiXss::new().without_evil_tags(["iframe"]);
    let iframe = "<iframe src=\"https://www.youtube.com/embed/x\"></iframe>";
    assert_eq!(without_iframes.inspect(iframe).output, iframe);
}

#[test]
fn four_byte_characters_can_be_stripped() {
    let anti_xss = AntiXss::new().strip_4byte_chars();

    // Like voku, stripping only shows when XSS was found: clean input comes back as it was.
    assert_eq!(anti_xss.inspect("hi 👋").output, "hi 👋");
    assert_eq!(anti_xss.inspect("hi 👋<script>x</script>").output, "hi ");
}

#[test]
fn many_evil_attributes_in_one_tag_stay_fast() {
    // voku removes one attribute per tag per pass; past a bound the port removes the rest at once.
    let input = "<b style=x onclick=y ".repeat(5_000);
    let started = Instant::now();

    let cleaned = AntiXss::new().inspect(&input);

    assert!(cleaned.xss_found);
    assert!(!cleaned.output.contains("style="));
    assert!(!cleaned.output.contains("onclick="));
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "took {:?}",
        started.elapsed()
    );
}
