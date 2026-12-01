//! The XSS cleaner, which follows the cleaning rules of
//! [voku/anti-xss](https://github.com/voku/anti-xss) 4.1.42.
//!
//! The cleaner doesn't parse HTML. It decodes the string the ways a browser might (URL encoding,
//! HTML entities, UTF-7, exploded words such as `j a v a s c r i p t`), then removes or
//! neutralizes the constructs that run code: `<script>` tags, `javascript:` links, event handler
//! attributes, `style` attributes, dangerous tags such as `<iframe>`, and calls such as
//! `alert(..)`. It repeats until the string stops changing.
//!
//! When it finds nothing, it returns the input byte for byte, so benign text such as
//! `Tom & Jerry` or `5 > 3` is never re-encoded. When it does find something, it returns the
//! cleaned, decoded string.

mod data;
mod lists;
mod php;

use std::borrow::Cow;
use std::sync::{Arc, LazyLock, Mutex, OnceLock, PoisonError};

use regex::{Captures, Regex};

use self::data::ANTI_XSS_ENTITIES;
use self::lists::{
    EVENTS, EVIL_ATTRIBUTES, EVIL_HTML_TAGS, EXPLODED_WORDS, NAUGHTY_JAVASCRIPT, NEVER_ALLOWED_CALL_STRINGS,
    NEVER_ALLOWED_JS_CALLBACK_REGEX,
};
use self::php::{
    base64_decode_strict, base64_encode_unpadded, contains_ci, count_char, is_url_character, rawurldecode, regex,
    remove_bom, remove_diamond_question_marks, str_ireplace, str_ireplace_all, str_ireplace_bytes, str_replace_bytes,
    stripos, trim,
};

pub(crate) use self::php::remove_invisible_characters as remove_control_characters;

const PLACEHOLDER_LT: &str = "voku::anti-xss::lt";
const PLACEHOLDER_GT: &str = "voku::anti-xss::gt";

/// What one cleaning found: the middleware needs both the output and whether XSS was found.
pub(crate) struct Cleaned {
    pub(crate) output: String,
    pub(crate) xss_found: bool,
}

/// Removes cross-site scripting from strings.
///
/// The cleaner removes or neutralizes what could run code, such as `<script>` tags,
/// `javascript:` links, and event handler attributes, after decoding the string the ways a browser
/// might. A string without XSS comes back exactly as it was, so text such as `Tom & Jerry` or
/// `5 > 3` isn't re-encoded:
///
/// ```
/// use xss_protection::AntiXss;
///
/// let anti_xss = AntiXss::new();
///
/// assert_eq!(anti_xss.clean("Hello <script>alert('hi')</script>world"), "Hello world");
/// assert_eq!(anti_xss.clean("Tom & Jerry say 5 > 3"), "Tom & Jerry say 5 > 3");
/// assert!(anti_xss.is_xss("<img src=x onerror=alert(1)>"));
/// ```
///
/// The builder methods add to the cleaner's own lists, or choose what replaces the removed parts:
///
/// ```
/// use xss_protection::AntiXss;
///
/// let anti_xss = AntiXss::new()
///     .evil_attributes(["href"])
///     .evil_tags(["marquee"])
///     .replacement("*redacted*");
///
/// assert_eq!(anti_xss.clean("<a href=\"/\">x</a>"), "<a *redacted*>x</a>");
/// ```
///
/// The cleaner treats a `<` followed by a letter, and some other characters, as the start of a
/// tag. Text such as `a<b`, `Option<&str>` or `<?php` therefore counts as XSS.
///
/// The first clean or detection compiles the patterns or reuses cached patterns for the same settings.
#[derive(Clone, Default)]
#[must_use]
pub struct AntiXss {
    settings: Settings,
    engine: OnceLock<Arc<Engine>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Settings {
    added_attributes: Vec<String>,
    removed_attributes: Vec<String>,
    added_tags: Vec<String>,
    removed_tags: Vec<String>,
    replacement: String,
    strip_4byte_chars: bool,
}

impl std::fmt::Debug for AntiXss {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("AntiXss").field(&self.settings).finish()
    }
}

impl PartialEq for AntiXss {
    fn eq(&self, other: &Self) -> bool {
        self.settings == other.settings
    }
}

impl Eq for AntiXss {}

impl AntiXss {
    /// A cleaner with its own lists of evil attributes and tags, which removes what it finds
    /// without a replacement.
    pub fn new() -> Self {
        Self::default()
    }

    /// Also remove these attributes from tags, such as `href`.
    pub fn evil_attributes<I, S>(self, attributes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.with(|settings| settings.added_attributes.extend(attributes.into_iter().map(Into::into)))
    }

    /// Leave these attributes of the cleaner's own list alone, such as `style` for rich text
    /// that keeps its colors.
    pub fn without_evil_attributes<I, S>(self, attributes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.with(|settings| {
            settings
                .removed_attributes
                .extend(attributes.into_iter().map(Into::into))
        })
    }

    /// Also neutralize these tags, such as `marquee`, by encoding their brackets.
    pub fn evil_tags<I, S>(self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.with(|settings| settings.added_tags.extend(tags.into_iter().map(Into::into)))
    }

    /// Leave these tags of the cleaner's own list alone, such as `iframe` for embedded videos.
    pub fn without_evil_tags<I, S>(self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.with(|settings| settings.removed_tags.extend(tags.into_iter().map(Into::into)))
    }

    /// Put this string where the cleaner removes something. It's inserted as it is.
    pub fn replacement(self, replacement: impl Into<String>) -> Self {
        let replacement = replacement.into();
        self.with(|settings| settings.replacement = replacement)
    }

    /// Also remove every character outside the Basic Multilingual Plane, such as emoji, from
    /// strings that hold XSS. Your database may need this when it stores `utf8` rather than
    /// `utf8mb4`.
    pub fn strip_4byte_chars(self) -> Self {
        self.with(|settings| settings.strip_4byte_chars = true)
    }

    fn with(mut self, change: impl FnOnce(&mut Settings)) -> Self {
        change(&mut self.settings);
        self.engine = OnceLock::new();
        self
    }

    /// The cleaned string. Without XSS, it's the input, unchanged.
    #[must_use]
    pub fn clean(&self, input: &str) -> String {
        self.inspect(input).output
    }

    /// Whether the string holds XSS that [`clean`](Self::clean) would remove.
    #[must_use]
    pub fn is_xss(&self, input: &str) -> bool {
        self.inspect(input).xss_found
    }

    pub(crate) fn inspect(&self, input: &str) -> Cleaned {
        let engine = self.engine.get_or_init(|| Engine::compiled(&self.settings));
        let mut run = Run::new(engine);
        let output = run.xss_clean(input);
        Cleaned {
            output,
            xss_found: run.xss_found == Some(true),
        }
    }
}

/// The compiled configuration. Patterns that don't depend on the configuration are statics.
struct Engine {
    replacement: String,
    strip_4byte_chars: bool,
    never_allowed_str: Vec<(&'static str, String)>,
    style_is_evil: bool,
    /// Where an evil attribute's name may start: `(?:ATTRIBUTES)`.
    evil_attribute_name: Regex,
    /// An evil attribute with a quoted value, at the start of the haystack.
    evil_attribute_quoted: Regex,
    /// An evil attribute with an unquoted value, at the start of the haystack.
    evil_attribute_unquoted: Regex,
    /// voku's fallback when PHP gives up: `(?:ATTRIBUTES)(?:\s*=\s*)(?:'(?:.*?)'|"(?:.*?)")`.
    evil_attribute_quoted_fallback: Regex,
    /// voku's fallback when PHP gives up: `(?<!\p{L})(?:ATTRIBUTES)\s*=\s*(?:[^\s>]*)`. The
    /// lookbehind is checked in code.
    evil_attribute_unquoted_fallback: Regex,
    /// `<(?<start>/*\s*)(?<tagName>TAGS)(?<end>[^><]*)(?<rest>[><]*)`
    evil_html_tag: Option<Regex>,
}

impl Engine {
    /// The engine for these settings, reused while its entry is in the process cache.
    fn compiled(settings: &Settings) -> Arc<Engine> {
        static ENGINES: Mutex<Vec<(Settings, Arc<Engine>)>> = Mutex::new(Vec::new());

        let mut engines = ENGINES.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, engine)) = engines.iter().find(|(cached, _)| cached == settings) {
            return Arc::clone(engine);
        }
        let engine = Arc::new(Engine::new(settings.clone()));
        if engines.len() >= 16 {
            engines.remove(0);
        }
        engines.push((settings.clone(), Arc::clone(&engine)));
        engine
    }

    fn new(settings: Settings) -> Self {
        let Settings {
            added_attributes,
            removed_attributes,
            added_tags,
            removed_tags,
            replacement,
            strip_4byte_chars,
        } = settings;

        // Added entries go first, as voku's `array_merge($strings, $this->list)` puts them. They're
        // escaped, so a name can't change the patterns.
        let evil_attributes: Vec<String> = added_attributes
            .iter()
            .map(|attribute| regex::escape(attribute))
            .chain(EVIL_ATTRIBUTES.iter().map(|&attribute| attribute.to_owned()))
            .filter(|attribute| {
                !removed_attributes
                    .iter()
                    .any(|removed| regex::escape(removed) == *attribute)
            })
            .collect();
        let evil_html_tags: Vec<String> = added_tags
            .iter()
            .map(|tag| regex::escape(tag))
            .chain(EVIL_HTML_TAGS.iter().map(|&tag| tag.to_owned()))
            .filter(|tag| !removed_tags.iter().any(|removed| regex::escape(removed) == *tag))
            .collect();

        // `implode('|', $attributes) . '|' . implode('\w*|', $events)`: the last event has no `\w*`.
        let attributes = format!("{}|{}", evil_attributes.join("|"), EVENTS.join(r"\w*|"));

        // Where a name starts doesn't depend on the events' `\w*` suffix, and plain names let the
        // search use a literal prefilter.
        let names = evil_attributes
            .iter()
            .cloned()
            .chain(EVENTS.iter().map(|&event| event.to_owned()))
            .collect::<Vec<_>>()
            .join("|");
        let evil_attribute_name = regex(&format!(r"(?i)(?:{names})"));
        let evil_attribute_quoted = regex(&format!(r#"(?is)^(?:{attributes})\s*=\s*(?:'.*?'|".*?")"#));
        let evil_attribute_unquoted = regex(&format!(r"(?is)^(?:{attributes})\s*=\s*[^\s>]*"));
        let evil_attribute_quoted_fallback =
            regex(&format!(r#"(?is)(?:{attributes})(?:\s*=\s*)(?:'(?:.*?)'|"(?:.*?)")"#));
        let evil_attribute_unquoted_fallback = regex(&format!(r"(?is)(?:{attributes})\s*=\s*(?:[^\s>]*)"));
        let evil_html_tag = (!evil_html_tags.is_empty()).then(|| {
            regex(&format!(
                r"(?is)<(?<start>/*\s*)(?<tagName>{})(?<end>[^><]*)(?<rest>[><]*)",
                evil_html_tags.join("|")
            ))
        });

        let never_allowed_str = vec![
            ("document.cookie", replacement.clone()),
            ("(document).cookie", replacement.clone()),
            ("document.write", replacement.clone()),
            ("(document).write", replacement.clone()),
            (".parentNode", replacement.clone()),
            (".innerHTML", replacement.clone()),
            (".appendChild", replacement.clone()),
            ("-moz-binding", replacement.clone()),
            ("<?", "&lt;?".to_owned()),
            ("?>", "?&gt;".to_owned()),
            ("<![CDATA[", "&lt;![CDATA[".to_owned()),
            ("<!ENTITY", "&lt;!ENTITY".to_owned()),
            ("<!DOCTYPE", "&lt;!DOCTYPE".to_owned()),
            ("<!ATTLIST", "&lt;!ATTLIST".to_owned()),
        ];

        Self {
            style_is_evil: evil_attributes.iter().any(|attribute| attribute == "style"),
            evil_attribute_name,
            replacement,
            strip_4byte_chars,
            never_allowed_str,
            evil_attribute_quoted,
            evil_attribute_unquoted,
            evil_attribute_quoted_fallback,
            evil_attribute_unquoted_fallback,
            evil_html_tag,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Patterns that don't depend on the configuration. PCRE's `$` (the end, or before a final
// newline) becomes `\n?\z`, which matches at the same places; where it consumes that newline, the
// newline lands in a group that is written back, so the output is the same.
// ---------------------------------------------------------------------------------------------

/// `_compact_exploded_javascript`: one pattern per word, letters separated by the spacing pattern.
static EXPLODED: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    EXPLODED_WORDS
        .iter()
        .map(|word| {
            let chunked = word
                .chars()
                .map(|character| regex::escape(&character.to_string()))
                .collect::<Vec<_>>()
                .join(SPACING);
            regex(&format!(
                r"(?is)(?<before>[^\p{{L}}]|^)(?<word>{chunked})(?<after>[^\p{{L}}@.!?' ]|\z)"
            ))
        })
        .collect()
});

const SPACING: &str = r#"(?:\s|"|'|\+|&#x0[9A-F];|%0[9a-f])*?"#;

/// One item of `$_spacing_regex`. Replacing the lazy pattern globally in PCRE removes each item.
static SPACING_ITEM: LazyLock<Regex> = LazyLock::new(|| regex(r#"(?is)(?:\s|"|'|\+|&#x0[9A-F];|%0[9a-f])"#));

static DECODE_HTML_TAG: LazyLock<Regex> = LazyLock::new(|| regex(r#"(?s)<\p{L}+?(?:[^>"']|".*?"|'.*?')*?>"#));

/// `/[?|&]?[\p{L}\d_\-\[\]]+\s*=\s*(["'])(?<attr>[^\1]*?)\1/u`, with the backreference spelled out.
static DECODE_ATTRIBUTE: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"[?|&]?[\p{L}\d_\-\[\]]+\s*=\s*(?:"(?<double>[^\x01]*?)"|'(?<single>[^\x01]*?)')"#));

static FILTER_ATTRIBUTE: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"\s*[\p{L}\d_\-\[\]]+\s*=\s*(?:"[^\x01]*?"|'[^\x01]*?')"#));

static ENTITY: LazyLock<regex::bytes::Regex> =
    LazyLock::new(|| regex::bytes::Regex::new(r"&[A-Za-z]{2,}").expect("valid pattern"));

static UTF7: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)\+([\p{L}\d]+)-"));

static NEVER_ALLOWED_CALLS: LazyLock<Regex> = LazyLock::new(|| {
    regex(&format!(
        r#"(?is)([^\p{{L}}]|^)(?:{})\s*:(?:.*?([/\\;()'">]|\n?\z))"#,
        NEVER_ALLOWED_CALL_STRINGS.join("|")
    ))
});

static COMMENT: LazyLock<Regex> = LazyLock::new(|| regex(r"(?is)<!--(.*?)-->"));
static COMMENT_OPEN: LazyLock<Regex> = LazyLock::new(|| regex(r"(?is)<!--"));

/// `$_never_allowed_regex`'s entries whose replacement is the replacement string, combined as
/// voku combines them. The data URI's trailing `[^\1]*?\1?` always matches nothing, so it's left
/// out, and the `src` backreference is spelled out.
static NEVER_ALLOWED_COMBINED: LazyLock<fancy_regex::Regex> = LazyLock::new(|| {
    // fancy-regex counts backtracking across the whole search, so a long input reaches its
    // default limit without any pathological pattern. PHP's PCRE JIT has no such limit.
    fancy_regex::RegexBuilder::new(concat!(
        r"(?is)(\(?:?document\)?|\(?:?window\)?(?:\.document)?)\.(?:location|on\w*)",
        r#"|(["'])?data\s*:\s*(?!image\s*/\s*(?!svg.*?))[^\x01]*?base64[^\x01]*?,"#,
        r"|expression\s*(?:\(|&#40;)",
        r#"|src=(?:'.*\.js'|\|.*\.js\||".*\.js")"#,
    ))
    .backtrack_limit(usize::MAX)
    .build()
    .expect("valid pattern")
});

static LINK: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)<a[^\p{L}@>]+([^>]*?)(?:>|\n?\z)"));
static IMAGE: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)<img[^\p{L}@]+([^>]*?)(?:\s?/?>|\n?\z)"));
static AUDIO: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)<audio[^\p{L}@]+([^>]*?)(?:\s?/?>|\n?\z)"));
static VIDEO: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)<video[^\p{L}@]+([^>]*?)(?:\s?/?>|\n?\z)"));
static SOURCE: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)<source[^\p{L}@]+([^>]*)(?:\s?/?>|\n?\z)"));
static BASE64_IMAGE: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"(?is)(["'])?data\s*:\s*(?:image\s*/.*?)[^\x01]*?base64[^\x01]*?,"#));
static SCRIPT_TAG: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(?i)(?:%3C|¼|<)\s*script[^\p{L}@]+(?:[^>]*)(?:\s?/?(?:%3E|¾|>)|\n?\z)"));
/// `(?:%3C|¼|<)[^\p{L}@]*/*[^\p{L}@]*(?:script[^\p{L}@]+).*(?:%3E|¾|>)?` with the ungreedy flag:
/// the lazy tail matches nothing.
static SCRIPT_FRAGMENT: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(?is)(?:%3C|¼|<)[^\p{L}@]*?/*?[^\p{L}@]*?script[^\p{L}@]"));

static HREF: LazyLock<LinkPatterns> = LazyLock::new(|| LinkPatterns::new("href"));
static SRC: LazyLock<LinkPatterns> = LazyLock::new(|| LinkPatterns::new("src"));

struct LinkPatterns {
    search: &'static str,
    /// `#$search=(?<wrapper>['|"])(?<link>.*)(?:\g{wrapper})#isU`
    quoted: Regex,
    /// `#$search=.*(?:CALLS:|JS_CALLBACKS)#ius`
    javascript: Regex,
}

impl LinkPatterns {
    fn new(search: &'static str) -> Self {
        let calls = NEVER_ALLOWED_CALL_STRINGS
            .iter()
            .map(|call| format!("{}:", regex::escape(call)))
            .chain(
                NEVER_ALLOWED_JS_CALLBACK_REGEX
                    .iter()
                    .map(|&pattern| pattern.to_owned()),
            )
            .collect::<Vec<_>>()
            .join("|");
        Self {
            search,
            quoted: regex(&format!(
                r#"(?is){search}=(?:'(?<single>.*?)'|\|(?<pipe>.*?)\||"(?<double>.*?)")"#
            )),
            javascript: regex(&format!(r"(?is){search}=.*(?:{calls})")),
        }
    }
}

static STYLE_ATTRIBUTE_FALLBACK: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"(?i)style\s*=\s*"(?:[^"]*?)"|style\s*=\s*'(?:[^']*?)'"#));
static STYLE_ATTRIBUTE: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"(?i)(<[^>]*[^>\p{L}])(style\s*=\s*"(?:[^"]*?)"|style\s*=\s*'(?:[^']*?)')"#));

/// `(?<!\p{L})(FUNCTIONS)(\s*)\((.*)\)` with the ungreedy flag. The lookbehind is checked in code.
static NAUGHTY_CALL: LazyLock<Regex> =
    LazyLock::new(|| regex(&format!(r"(?is)({})(\s*?)\((.*?)\)", NAUGHTY_JAVASCRIPT.join("|"))));

/// `<(?!!--|!\[)((?<start>/*\s*)((?<tagName>[\p{L}:]+)(?=[^\p{L}]|$|)|.+)[^\s"'\p{L}>/=]*[^>]*)(?<closeTag>>)?`.
/// The lookahead after the tag name always matches, and the one after `<` is checked in code.
static OPEN_TAG: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"(?is)<((?<start>/*\s*)((?<tagName>[\p{L}:]+)|.+)[^\s"'\p{L}>/=]*[^>]*)(?<closeTag>>)?"#));

/// `_close_html_callback`'s pattern for text such as `< $2.20` or `< 1 year`.
static NOT_A_TAG: LazyLock<Regex> = LazyLock::new(|| {
    const CURRENCY: &str = " .,\\d=%€$₢₣£₤₶ℳ₥₦₧₨රුரூ௹रू₹૱₩₪₸₫֏₭₺₼₮₯₰₷₱﷼₲₾₳₴₽₵₡¢¥円৳元៛₠¤฿؋";
    regex(&format!(r"^[{CURRENCY}]*\n?\z|^[{CURRENCY}]+\p{{L}}*\s*\n?\z"))
});

static LETTER: LazyLock<Regex> = LazyLock::new(|| regex(r"^\p{L}$"));

/// `_do_never_allowed_afterwards`'s events, grouped by their first three characters.
static EVENT_GROUPS: LazyLock<Vec<EventGroup>> = LazyLock::new(|| {
    let mut groups: Vec<(&str, Vec<&str>)> = Vec::new();
    for event in EVENTS {
        let prefix = &event[..3];
        match groups.iter_mut().find(|(existing, _)| *existing == prefix) {
            Some((_, events)) => events.push(event),
            None => groups.push((prefix, vec![event])),
        }
    }
    groups
        .into_iter()
        .map(|(prefix, events)| EventGroup {
            prefix,
            pattern: regex(&format!(
                r"(?is)(?<before>[^\p{{L}}@.!?>]|^)(?:{})(?<after>\(.*?\)|.*?>|(?:\s|\[.*?\])*?=(?:\s|\[.*?\])*?|(?:\s|\[.*?\])*?&equals;(?:\s|\[.*?\])*?|[^\p{{L}}]*?=[^\p{{L}}]*?|[^\p{{L}}]*?&equals;[^\p{{L}}]*?|\n?\z|\s*?>*?\n?\z)",
                events.join("|")
            )),
            events,
        })
        .collect()
});

struct EventGroup {
    prefix: &'static str,
    events: Vec<&'static str>,
    pattern: Regex,
}

/// One `xss_clean` call. `xss_found` is voku's `$_xss_found`: `None` until a pass decides.
struct Run<'e> {
    engine: &'e Engine,
    xss_found: Option<bool>,
}

impl<'e> Run<'e> {
    const fn new(engine: &'e Engine) -> Self {
        Self {
            engine,
            xss_found: None,
        }
    }

    fn found(&mut self) {
        self.xss_found = Some(true);
    }

    fn already_found(&self) -> bool {
        self.xss_found == Some(true)
    }

    /// `xss_clean`: run `_do` until the string stops changing. Without XSS, the input comes back
    /// unchanged, even if decoding changed it.
    fn xss_clean(&mut self, input: &str) -> String {
        self.xss_found = None;

        let mut current = input.to_owned();
        loop {
            let next = self.clean_once(&current);
            if next == current {
                break;
            }
            current = next;
        }

        if self.already_found() {
            current
        } else {
            input.to_owned()
        }
    }

    /// A nested `xss_clean` on a clone, as voku runs on attributes and links: only whether it
    /// found XSS, and its output.
    fn nested(&self, input: &str) -> (bool, String) {
        let mut run = Run::new(self.engine);
        let output = run.xss_clean(input);
        (run.already_found(), output)
    }

    /// `_do`.
    fn clean_once(&mut self, input: &str) -> String {
        if input.is_empty() || is_php_number(input) {
            if !self.already_found() {
                self.xss_found = Some(false);
            }
            return input.to_owned();
        }

        let value = remove_bom(input);
        let value = remove_diamond_question_marks(value);
        let value = php::remove_invisible_characters(&value, true, false);
        let value = self.repack_utf7(&value);
        let Some(value) = self.decode_string(&value) else {
            // PHP hands bytes that aren't valid UTF-8 to `/u` patterns, which fail, and the
            // string becomes empty.
            self.found();
            return String::new();
        };
        let value = if self.engine.strip_4byte_chars {
            value
                .chars()
                .filter(|&character| u32::from(character) < 0x10000)
                .collect()
        } else {
            value
        };

        let backup = value.clone();
        let mut value = value;
        loop {
            let before = value.clone();
            value = self.compact_exploded_javascript(&value);
            value = self.remove_disallowed_javascript(&value);
            value = self.do_never_allowed(&value);
            value = self.remove_evil_attributes(&value);
            value = self.sanitize_naughty_javascript(&value);
            value = self.sanitize_naughty_html(&value);
            value = self.do_never_allowed_afterwards(&value);
            if value == before {
                break;
            }
        }

        if !self.already_found() {
            self.xss_found = Some(backup != value);
        }

        value
    }

    /// `_repack_utf7`: decode UTF-7's `+...-` runs that encode ASCII.
    fn repack_utf7(&self, value: &str) -> String {
        if !value.contains('-') {
            return value.to_owned();
        }
        UTF7.replace_all(value, |captures: &Captures<'_>| {
            repack_utf7_run(&captures[0], &captures[1])
        })
        .into_owned()
    }

    /// `_decode_string`: decode the entities inside tags, or the whole string when it holds no tags.
    /// Returns `None` when decoding produced bytes that aren't valid UTF-8.
    fn decode_string(&mut self, value: &str) -> Option<String> {
        let decoded = if value.contains('<') && DECODE_HTML_TAG.is_match(value) {
            let mut out = Vec::with_capacity(value.len());
            let mut last = 0;
            for tag in DECODE_HTML_TAG.find_iter(value) {
                out.extend_from_slice(&value.as_bytes()[last..tag.start()]);
                out.extend(self.decode_entity(tag.as_str()));
                last = tag.end();
            }
            out.extend_from_slice(&value.as_bytes()[last..]);
            out
        } else {
            rawurldecode(value.as_bytes())
        };

        String::from_utf8(decoded).ok()
    }

    /// `_decode_entity`: in a tag, clean the quoted attribute values that hold XSS, or decode the
    /// whole tag when it has none.
    fn decode_entity(&mut self, tag: &str) -> Vec<u8> {
        let mut out = tag.as_bytes().to_vec();

        if tag.contains('=') {
            let mut remaining = tag.to_owned();
            let mut attributes = Vec::new();
            while let Some(captures) = DECODE_ATTRIBUTE.captures(&remaining) {
                let whole = captures[0].to_owned();
                let value = captures
                    .name("double")
                    .or_else(|| captures.name("single"))
                    .map_or("", |value| value.as_str());
                attributes.push(value.to_owned());
                remaining = remaining.replace(&whole, "");

                if count_char(&remaining, '"') <= 1 && count_char(&remaining, '\'') <= 1 {
                    break;
                }
            }

            if remaining != tag {
                for attribute in attributes {
                    let (found, cleaned) = self.nested(&attribute);
                    if found {
                        self.found();
                        let cleaned = cleaned.replace("&lt;", PLACEHOLDER_LT).replace("&gt;", PLACEHOLDER_GT);
                        let cleaned = unprotect(&rawurldecode(cleaned.as_bytes()));
                        out = str_ireplace_bytes(&out, attribute.as_bytes(), &cleaned);
                    }
                }
                return out;
            }
        }

        let protected = str_replace_bytes(
            &str_replace_bytes(&out, b"&lt;", PLACEHOLDER_LT.as_bytes()),
            b"&gt;",
            PLACEHOLDER_GT.as_bytes(),
        );
        unprotect(&entity_decode(&rawurldecode(&protected)))
    }

    /// `_compact_exploded_javascript`: `j a v a s c r i p t` becomes `javascript`.
    fn compact_exploded_javascript(&self, value: &str) -> String {
        let mut value = value.to_owned();
        for pattern in EXPLODED.iter() {
            if let Cow::Owned(replaced) = pattern.replace_all(&value, |captures: &Captures<'_>| {
                format!(
                    "{}{}{}",
                    &captures["before"],
                    SPACING_ITEM.replace_all(&captures["word"], ""),
                    &captures["after"]
                )
            }) {
                value = replaced;
            }
        }
        value
    }

    /// `_remove_disallowed_javascript`: clean links, images and media, and remove script tags.
    fn remove_disallowed_javascript(&mut self, value: &str) -> String {
        let mut value = value.to_owned();
        loop {
            let original = value.clone();

            if contains_ci(&value, "<a") {
                value = self.replace_tags(&LINK, &value, &HREF, false);
            }
            if contains_ci(&value, "<img") {
                value = self.replace_tags(&IMAGE, &value, &SRC, true);
            }
            if contains_ci(&value, "<audio") {
                value = self.replace_tags(&AUDIO, &value, &SRC, false);
            }
            if contains_ci(&value, "<video") {
                value = self.replace_tags(&VIDEO, &value, &SRC, false);
            }
            if contains_ci(&value, "<source") {
                value = self.replace_tags(&SOURCE, &value, &SRC, false);
            }
            if contains_ci(&value, "script") {
                value = replace_literal(&SCRIPT_TAG, &value, &self.engine.replacement);
            }
            if contains_ci(&value, "script") {
                value = replace_literal(&SCRIPT_FRAGMENT, &value, &self.engine.replacement);
            }

            if value == original {
                return value;
            }
        }
    }

    fn replace_tags(&mut self, pattern: &Regex, value: &str, link: &LinkPatterns, allow_base64_images: bool) -> String {
        replace_with(pattern, value, |captures| {
            let whole = &captures[0];
            let attributes = &captures[1];
            if allow_base64_images && attributes.contains("base64") && BASE64_IMAGE.is_match(attributes) {
                return whole.to_owned();
            }
            self.js_removal(whole, attributes, link)
        })
    }

    /// `_js_removal_callback`: keep a tag's well-formed attributes, and replace a link attribute
    /// that runs JavaScript.
    fn js_removal(&mut self, whole: &str, attributes: &str, link: &LinkPatterns) -> String {
        let search = link.search;
        let mut replacer = filter_attributes(attributes);

        if contains_ci(attributes, &format!("{search}=")) {
            let mut found_something_bad = false;
            let replaced = format!("{search}=\"{}\"", self.engine.replacement);

            if let Some(inner) = link.quoted.captures(attributes) {
                let whole_link = &inner[0];
                let target = inner
                    .name("single")
                    .or_else(|| inner.name("pipe"))
                    .or_else(|| inner.name("double"))
                    .map_or("", |target| target.as_str())
                    .replace(' ', "%20");

                let without_schemes = whole_link.replace("http://", "").replace("https://", "");
                let is_plain_url = !whole_link.contains("script")
                    && !without_schemes.contains(':')
                    && target.bytes().all(is_url_character);

                if !is_plain_url && self.nested(whole_link).0 {
                    found_something_bad = true;
                    self.found();
                    replacer = replace_literal(&link.quoted, &replacer, &replaced);
                }
            }

            if !found_something_bad && link.javascript.is_match(attributes) {
                replacer = replace_literal(&link.javascript, &replacer, &replaced);
            }
        }

        if whole.ends_with(" />") && attributes.ends_with(" /") && !replacer.ends_with(" /") {
            replacer.push_str(" /");
        } else if whole.ends_with("/>") && attributes.ends_with('/') && !replacer.ends_with('/') {
            replacer.push('/');
        }

        str_ireplace(whole, attributes, &replacer)
    }

    /// `_do_never_allowed`: remove strings and patterns that are never allowed.
    fn do_never_allowed(&self, value: &str) -> String {
        let replacement = &self.engine.replacement;
        let value = str_ireplace_all(
            value,
            self.engine
                .never_allowed_str
                .iter()
                .map(|(search, replace)| (*search, replace.as_str())),
        );

        let value = if NEVER_ALLOWED_CALL_STRINGS.iter().any(|call| contains_ci(&value, call)) {
            replace_with(&NEVER_ALLOWED_CALLS, &value, |captures| {
                format!(
                    "{}{replacement}{}",
                    &captures[1],
                    captures.get(2).map_or("", |after| after.as_str())
                )
            })
        } else {
            value
        };

        let value = replace_with(&COMMENT, &value, |captures| format!("&lt;!--{}--&gt;", &captures[1]));
        let value = COMMENT_OPEN.replace_all(&value, "&lt;!--").into_owned();

        // PHP's `preg_replace` returns `null` when the pattern fails, such as at the backtracking
        // limit, and the string becomes empty.
        NEVER_ALLOWED_COMBINED
            .try_replacen(&value, 0, fancy_regex::NoExpand(replacement))
            .map_or_else(|_| String::new(), Cow::into_owned)
    }

    /// `_remove_evil_attributes`: remove `style`, event handlers and the other evil attributes.
    fn remove_evil_attributes(&self, value: &str) -> String {
        let replacement = &self.engine.replacement;
        let mut value = value.to_owned();

        // Each pass of these loops removes one attribute per tag (the greedy patterns pick the
        // last), so a tag with thousands of evil attributes makes voku quadratic. PHP's regex
        // engine gives up on such input and voku falls back to simpler patterns that remove every
        // match at once; past `PASSES`, the cleaner falls back to those patterns too.
        const PASSES: usize = 32;

        if self.engine.style_is_evil && contains_ci(&value, "style") {
            for pass in 0.. {
                let (replaced, count) = if pass < PASSES {
                    replace_counting(&STYLE_ATTRIBUTE, &value, |captures| {
                        format!("{}{replacement}", &captures[1])
                    })
                } else {
                    replace_counting(&STYLE_ATTRIBUTE_FALLBACK, &value, |_| replacement.clone())
                };
                value = replaced;
                if count == 0 {
                    break;
                }
            }
        }

        for pass in 0.. {
            let (replaced, count) = if pass < PASSES {
                let quoted = self.remove_last_quoted_evil_attribute(&value);
                let found_quoted = usize::from(quoted.is_some());
                if let Some(quoted) = quoted {
                    value = quoted;
                }
                let (replaced, unquoted) = self.remove_unquoted_evil_attributes(&value);
                (replaced, found_quoted + unquoted)
            } else {
                let (replaced, quoted) = replace_counting(&self.engine.evil_attribute_quoted_fallback, &value, |_| {
                    replacement.clone()
                });
                let (replaced, unquoted) = replace_with_filter(
                    &self.engine.evil_attribute_unquoted_fallback,
                    &replaced,
                    |start| !replaced[..start].chars().next_back().is_some_and(is_letter),
                    |_| replacement.clone(),
                );
                (replaced, quoted + unquoted)
            };
            value = replaced;
            if count == 0 {
                break;
            }
        }
        value
    }

    /// voku's `(.*)((?:<[^>]+)(?<!\p{L}))(?:ATTRIBUTES)(?:\s*=\s*)(?:'(?:.*?)'|"(?:.*?)")(.*)` →
    /// `$1$2REPLACEMENT$3`. The greedy `(.*)` makes this one replacement of the last evil
    /// attribute that sits in a tag. Matching that pattern directly costs a pass over the whole
    /// string per attribute, so the attribute is found from its candidates instead.
    fn remove_last_quoted_evil_attribute(&self, value: &str) -> Option<String> {
        let candidates = attribute_candidates(&self.engine.evil_attribute_name, value, 0);
        let brackets = Brackets::of(value);
        candidates.into_iter().rev().find_map(|start| {
            if !brackets.in_tag(value, start, 0) {
                return None;
            }
            let attribute = self.engine.evil_attribute_quoted.find(&value[start..])?;
            Some(format!(
                "{}{}{}",
                &value[..start],
                self.engine.replacement,
                &value[start + attribute.end()..]
            ))
        })
    }

    /// voku's `(.*?)(<[^>]+)(?<!\p{L})(?:ATTRIBUTES)\s*=\s*(?:[^\s>]*)` → `$1$2REPLACEMENT`,
    /// replacing globally: each match ends at the last evil attribute in the first tag that has
    /// one.
    fn remove_unquoted_evil_attributes(&self, value: &str) -> (String, usize) {
        let pattern = &self.engine.evil_attribute_unquoted;
        let candidates = attribute_candidates(&self.engine.evil_attribute_name, value, 0);
        let brackets = Brackets::of(value);
        let valid =
            |start: usize, from: usize| brackets.in_tag(value, start, from) && pattern.is_match(&value[start..]);

        let mut out = String::new();
        let mut position = 0;
        let mut count = 0;
        let mut index = 0;
        while index < candidates.len() {
            let start = candidates[index];
            if start < position || !valid(start, position) {
                index += 1;
                continue;
            }
            // The tag runs to the next `>`; the greedy `[^>]*` picks its last evil attribute.
            let tag_end = value[start..].find('>').map_or(value.len(), |end| start + end);
            let mut last = start;
            let mut next = index + 1;
            while next < candidates.len() && candidates[next] < tag_end {
                if valid(candidates[next], position) {
                    last = candidates[next];
                }
                next += 1;
            }
            let end = last + pattern.find(&value[last..]).map_or(0, |attribute| attribute.end());
            out.push_str(&value[position..last]);
            out.push_str(&self.engine.replacement);
            position = end;
            count += 1;
            index = next;
        }

        if count == 0 {
            return (value.to_owned(), 0);
        }
        out.push_str(&value[position..]);
        (out, count)
    }

    /// `_sanitize_naughty_javascript`: `eval('code')` becomes `eval&#40;'code'&#41;`.
    fn sanitize_naughty_javascript(&self, value: &str) -> String {
        if !value.contains('(') || !NAUGHTY_JAVASCRIPT.iter().any(|name| value.contains(name)) {
            return value.to_owned();
        }

        replace_with_filter(
            &NAUGHTY_CALL,
            value,
            |start| !value[..start].chars().next_back().is_some_and(is_letter),
            |captures| format!("{}{}&#40;{}&#41;", &captures[1], &captures[2], &captures[3]),
        )
        .0
    }

    /// `_sanitize_naughty_html`: encode the brackets of evil tags, and of `<` that doesn't start
    /// a tag.
    fn sanitize_naughty_html(&self, value: &str) -> String {
        let mut value = value.to_owned();
        let mut last = String::new();

        loop {
            let original = value.clone();

            if !value.contains('<') && !value.contains('>') {
                return value;
            }

            if let Some(pattern) = &self.engine.evil_html_tag {
                value = replace_with(pattern, &value, naughty_html_tag);
            }

            if !value.contains('<') {
                return value;
            }

            if self.already_found() && trim(&value) == "<" {
                return String::new();
            }

            value = replace_with_filter(
                &OPEN_TAG,
                &value,
                |start| {
                    let rest = &value[start + 1..];
                    !rest.starts_with("!--") && !rest.starts_with("![")
                },
                close_html,
            )
            .0;

            if value == last {
                return value;
            }
            last.clone_from(&value);

            if value == original {
                return value;
            }
        }
    }

    /// `_do_never_allowed_afterwards`: remove event handlers outside tags too.
    fn do_never_allowed_afterwards(&self, value: &str) -> String {
        let replacement = &self.engine.replacement;
        let mut value = value.to_owned();

        if contains_ci(&value, "on") {
            for group in EVENT_GROUPS.iter() {
                if !contains_ci(&value, group.prefix) || !group.events.iter().any(|event| contains_ci(&value, event)) {
                    continue;
                }
                // voku repeats until nothing matches. The limit only guards against a replacement
                // string that contains an event name.
                for _ in 0..10_000 {
                    let (replaced, count) = replace_counting(&group.pattern, &value, |captures| {
                        format!("{}{replacement}{}", &captures["before"], &captures["after"])
                    });
                    value = replaced;
                    if count == 0 {
                        break;
                    }
                }
            }
        }

        str_ireplace_all(
            &value,
            [
                ("&lt;script&gt;", replacement.as_str()),
                ("&lt;/script&gt;", replacement.as_str()),
            ],
        )
    }
}

/// Every position from `from` where an evil attribute's name starts, overlapping ones included.
fn attribute_candidates(names: &Regex, value: &str, from: usize) -> Vec<usize> {
    let mut candidates = Vec::new();
    let mut search = from;
    while let Some(found) = names.find_at(value, search) {
        candidates.push(found.start());
        search = found.start() + value[found.start()..].chars().next().map_or(1, char::len_utf8);
        if search > value.len() {
            break;
        }
    }
    candidates
}

/// The positions of a string's `<` and `>`, to tell whether a position is inside a tag without
/// scanning back for each candidate.
struct Brackets {
    opens: Vec<usize>,
    closes: Vec<usize>,
}

impl Brackets {
    fn of(value: &str) -> Self {
        let mut opens = Vec::new();
        let mut closes = Vec::new();
        for (index, byte) in value.bytes().enumerate() {
            match byte {
                b'<' => opens.push(index),
                b'>' => closes.push(index),
                _ => {}
            }
        }
        Self { opens, closes }
    }

    /// Whether an attribute starting at `start` follows `<[^>]+` whose last character isn't a
    /// letter (voku's `(<[^>]+)(?<!\p{L})`), with the `<` at or after `from`.
    fn in_tag(&self, value: &str, start: usize, from: usize) -> bool {
        let Some(before) = value[..start].chars().next_back() else {
            return false;
        };
        if before == '>' || is_letter(before) {
            return false;
        }
        // The `<` must come before the character before the attribute, after the last `>`.
        let end = start - before.len_utf8();
        let last_open = self
            .opens
            .partition_point(|&open| open < end)
            .checked_sub(1)
            .map(|index| self.opens[index]);
        let last_close = self
            .closes
            .partition_point(|&close| close < end)
            .checked_sub(1)
            .map(|index| self.closes[index]);
        last_open.is_some_and(|open| open >= from && last_close.is_none_or(|close| close < open))
    }
}

/// Whether PHP's `(string) (int) $str === $str` or `(string) (float) $str === $str` holds, which
/// makes `_do` return early. It never changes the result, since numbers hold no XSS.
fn is_php_number(value: &str) -> bool {
    value.parse::<i64>().is_ok_and(|number| number.to_string() == value)
        || (value.len() < 16
            && value
                .parse::<f64>()
                .is_ok_and(|number| number.is_finite() && number.to_string() == value))
}

fn is_letter(character: char) -> bool {
    let mut buffer = [0; 4];
    LETTER.is_match(character.encode_utf8(&mut buffer))
}

fn unprotect(value: &[u8]) -> Vec<u8> {
    str_replace_bytes(
        &str_replace_bytes(value, PLACEHOLDER_LT.as_bytes(), b"&lt;"),
        PLACEHOLDER_GT.as_bytes(),
        b"&gt;",
    )
}

/// One `+...-` run for `_repack_utf7_callback`.
fn repack_utf7_run(whole: &str, encoded: &str) -> String {
    let Some(decoded) = base64_decode_strict(encoded) else {
        return whole.to_owned();
    };
    if base64_encode_unpadded(&decoded) != encoded.trim_end_matches('=') {
        return whole.to_owned();
    }
    // The decoded bytes go through `/u` patterns, which fail on invalid UTF-8.
    let Ok(decoded) = String::from_utf8(decoded) else {
        return String::new();
    };

    // `^((?:\x00.)*?)((?:[^\x00].)+)`: re-encode the first run of pairs that aren't `\0X`...
    let characters: Vec<char> = decoded.chars().collect();
    let mut prefix = 0;
    let repacked: Vec<char> = loop {
        let mut end = prefix;
        while end + 1 < characters.len() && characters[end] != '\0' {
            end += 2;
        }
        if end > prefix {
            let encoded: String = characters[prefix..end].iter().collect();
            let mut out: Vec<char> = characters[..prefix].to_vec();
            out.push('+');
            out.extend(base64_encode_unpadded(encoded.as_bytes()).chars());
            out.push('-');
            out.extend(&characters[end..]);
            break out;
        }
        if prefix + 1 < characters.len() && characters[prefix] == '\0' {
            prefix += 2;
        } else {
            break characters;
        }
    };

    // ...then `\x00(.)` becomes the character.
    let mut out = String::with_capacity(repacked.len());
    let mut index = 0;
    while index < repacked.len() {
        if repacked[index] == '\0' && index + 1 < repacked.len() {
            out.push(repacked[index + 1]);
            index += 2;
        } else {
            out.push(repacked[index]);
            index += 1;
        }
    }
    out
}

/// `_entity_decode`: decode the named entities that AntiXSS's own table knows, ignoring case when
/// replacing, as `str_ireplace` does.
fn entity_decode(value: &[u8]) -> Vec<u8> {
    if !value.contains(&b'&') {
        return value.to_vec();
    }

    let mut replacements: Vec<(Vec<u8>, &str)> = Vec::new();
    for entity in ENTITY.find_iter(value) {
        let mut key = entity.as_bytes().to_vec();
        key.push(b';');
        if replacements.iter().any(|(existing, _)| *existing == key) {
            continue;
        }
        if let Ok(index) = ANTI_XSS_ENTITIES.binary_search_by(|(name, _)| name.as_bytes().cmp(&key)) {
            replacements.push((key, ANTI_XSS_ENTITIES[index].1));
        }
    }

    replacements
        .into_iter()
        .fold(value.to_vec(), |value, (search, replace)| {
            str_ireplace_bytes(&value, &search, replace.as_bytes())
        })
}

/// `_filter_attributes`: keep only the `name="value"` attributes.
fn filter_attributes(attributes: &str) -> String {
    if attributes.is_empty() {
        return String::new();
    }
    if !attributes.contains('=') {
        return attributes.to_owned();
    }

    let mut remaining = attributes.to_owned();
    let mut kept = String::new();
    while let Some(attribute) = FILTER_ATTRIBUTE.find(&remaining) {
        let attribute = attribute.as_str().to_owned();
        kept.push_str(&attribute);
        remaining = remaining.replace(&attribute, "");

        if count_char(&remaining, '"') <= 1 && count_char(&remaining, '\'') <= 1 {
            break;
        }
    }
    kept
}

/// `_sanitize_naughty_html_callback`.
fn naughty_html_tag(captures: &Captures<'_>) -> String {
    let whole = &captures[0];
    let start = &captures["start"];
    let tag = &captures["tagName"];
    let end = &captures["end"];
    let rest = &captures["rest"];

    let is_plain_text = !whole.contains(['=', ' ', ':', '/', '\\'])
        && stripos(whole, &format!("<{tag}>")) != Some(0)
        && stripos(whole, &format!("</{tag}>")) != Some(0)
        && stripos(whole, &format!("<{tag}<")) != Some(0);
    // `/<\/?TAG\p{L}+>/`: a longer tag name, such as `<scripts>`.
    let is_longer_name =
        (start.is_empty() || start == "/") && !end.is_empty() && end.chars().all(is_letter) && rest.starts_with('>');

    if is_plain_text || is_longer_name {
        return whole.to_owned();
    }

    format!("&lt;{start}{tag}{end}{}", rest.replace('>', "&gt;"))
}

/// `_close_html_callback`.
fn close_html(captures: &Captures<'_>) -> String {
    let inner = &captures[1];
    let escaped = inner.replace('>', "&gt;").replace('<', "&lt;");

    if captures
        .name("closeTag")
        .is_some_and(|close| !close.as_str().is_empty())
    {
        return format!("<{escaped}>");
    }
    if NOT_A_TAG.is_match(inner) {
        return format!("<{escaped}");
    }
    format!("&lt;{escaped}")
}

fn replace_literal(pattern: &Regex, value: &str, replacement: &str) -> String {
    pattern.replace_all(value, regex::NoExpand(replacement)).into_owned()
}

fn replace_with(pattern: &Regex, value: &str, replace: impl FnMut(&Captures<'_>) -> String) -> String {
    replace_counting(pattern, value, replace).0
}

/// `preg_replace` that also returns the number of replacements.
fn replace_counting(pattern: &Regex, value: &str, mut replace: impl FnMut(&Captures<'_>) -> String) -> (String, usize) {
    let mut count = 0;
    let mut out = String::new();
    let mut last = 0;
    for captures in pattern.captures_iter(value) {
        let whole = captures.get(0).expect("group 0 always matches");
        out.push_str(&value[last..whole.start()]);
        out.push_str(&replace(&captures));
        last = whole.end();
        count += 1;
    }
    if count == 0 {
        return (value.to_owned(), 0);
    }
    out.push_str(&value[last..]);
    (out, count)
}

/// `preg_replace_callback` for a pattern that starts with a zero-width check the regex crate
/// can't express, such as a lookbehind: `accept` rejects a match by its start, and the search
/// continues one character later, as PCRE's would.
fn replace_with_filter(
    pattern: &Regex,
    value: &str,
    accept: impl Fn(usize) -> bool,
    mut replace: impl FnMut(&Captures<'_>) -> String,
) -> (String, usize) {
    let mut out = String::new();
    let mut last = 0;
    let mut search = 0;
    let mut replaced = 0;
    while search <= value.len() {
        let Some(captures) = pattern.captures_at(value, search) else {
            break;
        };
        let whole = captures.get(0).expect("group 0 always matches");
        if !accept(whole.start()) {
            search = whole.start() + value[whole.start()..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        replaced += 1;
        out.push_str(&value[last..whole.start()]);
        out.push_str(&replace(&captures));
        last = whole.end();
        search = if whole.is_empty() {
            whole.end() + value[whole.end()..].chars().next().map_or(1, char::len_utf8)
        } else {
            whole.end()
        };
    }
    if replaced == 0 {
        return (value.to_owned(), 0);
    }
    out.push_str(&value[last..]);
    (out, replaced)
}
