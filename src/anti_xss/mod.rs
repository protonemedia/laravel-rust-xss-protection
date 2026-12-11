//! The XSS cleaner, which follows the cleaning rules of
//! [voku/anti-xss](https://github.com/voku/anti-xss) 4.1.50.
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

use std::sync::{Arc, LazyLock, Mutex, OnceLock, PoisonError};

use regex::{Captures, Regex};

use self::data::ANTI_XSS_ENTITIES;
use self::lists::{
    EVENTS, EVIL_ATTRIBUTES, EVIL_HTML_TAGS, EXPLODED_WORDS, NAUGHTY_JAVASCRIPT, NAUGHTY_JAVASCRIPT_STRICT,
    NEVER_ALLOWED_CALL_STRINGS, NEVER_ALLOWED_JS_CALLBACK_REGEX,
};
use self::php::{
    base64_decode_strict, base64_encode_unpadded, contains_ci, count_char, find_html_tags, has_prefix_ci,
    html_special_chars, is_pcre_whitespace, is_valid_url, pcre_classes, php_html_entity_decode, rawurldecode, regex,
    remove_bom, remove_diamond_question_marks, remove_invisible_and_encoded_controls, str_ireplace, str_ireplace_all,
    str_ireplace_bytes, str_replace_bytes, strcspn, stripos, strspn, terminate_numeric_references, trim,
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
        let mut run = Run::new(engine, 0);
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
    /// Where an evil attribute's or an event's name may start: `(?:ATTRIBUTES|EVENTS)`.
    evil_attribute_name: Regex,
    /// `$_evil_attributes_regex`, in its order.
    evil_attribute_names: Vec<String>,
    /// Whether every evil attribute is a plain name, so that a string without any of them can skip
    /// `_remove_evil_attributes`.
    plain_evil_attributes: bool,
    /// `<(?<start>/*\s*)(?<prefix>...)(?<tagName>TAGS)(?<end>[^><]*)`. Its possessive `rest` is
    /// matched in code, by `replace_evil_html_tags`.
    evil_html_tag: Option<Regex>,
    /// `$_evil_html_tags` as they were given, for the prefixed tags' `in_array` check.
    evil_tags: Vec<String>,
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

        // Added entries go first, as voku's `array_merge($strings, $this->list)` puts them.
        let evil_attribute_names: Vec<String> = added_attributes
            .iter()
            .cloned()
            .chain(EVIL_ATTRIBUTES.iter().map(|&attribute| attribute.to_owned()))
            .filter(|attribute| !removed_attributes.contains(attribute))
            .collect();
        let evil_tags: Vec<String> = added_tags
            .iter()
            .cloned()
            .chain(EVIL_HTML_TAGS.iter().map(|&tag| tag.to_owned()))
            .filter(|tag| !removed_tags.contains(tag))
            .collect();

        // Where a name starts, overlapping starts included. The names are escaped, so a name can't
        // change the patterns, and plain names let the search use a literal prefilter.
        let names = evil_attribute_names
            .iter()
            .map(|attribute| regex::escape(attribute))
            .chain(EVENTS.iter().map(|&event| event.to_owned()))
            .collect::<Vec<_>>()
            .join("|");
        let evil_attribute_name = regex(&format!(r"(?i)(?:{names})"));

        // Longest names first, so that a short added name such as `s` doesn't take `<style>` as `s`
        // and `tyle`. PHP's `usort` is stable, as `sort_by` is.
        let mut sorted_tags: Vec<String> = evil_tags.iter().map(|tag| regex::escape(tag)).collect();
        sorted_tags.sort_by_key(|tag| std::cmp::Reverse(tag.len()));
        let evil_html_tag = (!sorted_tags.is_empty()).then(|| {
            regex(&format!(
                r"(?is)<(?<start>/*\s*)(?<prefix>(?:[\p{{L}}_][\p{{L}}\p{{N}}_.-]*:)?)(?<tagName>{})(?<end>[^><]*)",
                sorted_tags.join("|")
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
            style_is_evil: evil_attribute_names.iter().any(|attribute| attribute == "style"),
            plain_evil_attributes: evil_attribute_names
                .iter()
                .all(|attribute| PLAIN_ATTRIBUTE_NAME.is_match(attribute)),
            evil_attribute_name,
            evil_attribute_names,
            replacement,
            strip_4byte_chars,
            never_allowed_str,
            evil_html_tag,
            evil_tags,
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

/// `/[?|&]?[\p{L}\d_\-\[\]]+\s*=\s*(["'])(?<attr>[^\1]*?)\1/u`, with the backreference spelled out.
static DECODE_ATTRIBUTE: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"[?|&]?[\p{L}\d_\-\[\]]+\s*=\s*(?:"(?<double>[^\x01]*?)"|'(?<single>[^\x01]*?)')"#));

/// Also keeps a value in escaped quotes, as JSON holds it: `\"...\"`.
static FILTER_ATTRIBUTE: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"\s*[\p{L}\d_\-\[\]]+\s*=\s*(?:"[^\x01]*?"|'[^\x01]*?'|\\"[^"]*?\\")"#));

static ENTITY: LazyLock<regex::bytes::Regex> =
    LazyLock::new(|| regex::bytes::Regex::new(r"&[A-Za-z]{2,}").expect("valid pattern"));

static UTF7: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)\+([\p{L}\d]+)-"));

/// The start of `_do_never_allowed`'s call pattern, up to the colon, also an encoded one. The
/// rest is matched in code, by `replace_never_allowed_calls`.
static NEVER_ALLOWED_CALL: LazyLock<Regex> = LazyLock::new(|| {
    regex(&format!(
        r"(?is)([^\p{{L}}]|^)(?:{})\s*(:|&colon;|&#0*58;?|&#x0*3a;?)",
        NEVER_ALLOWED_CALL_STRINGS.join("|")
    ))
});

static COMMENT: LazyLock<Regex> = LazyLock::new(|| regex(r"(?is)<!--(.*?)-->"));
static COMMENT_OPEN: LazyLock<Regex> = LazyLock::new(|| regex(r"(?is)<!--"));

/// `$_never_allowed_regex`'s entries whose replacement is the replacement string, combined as
/// voku combines them. The data URI's trailing `[^\1]*?\1?` always matches nothing, so it's left
/// out, the possessive quantifiers are atomic groups, and the `src` backreference is spelled out.
/// Browsers drop tabs and newlines in URLs, so `da\tta:` is `data:`.
static NEVER_ALLOWED_COMBINED: LazyLock<fancy_regex::Regex> = LazyLock::new(|| {
    // fancy-regex counts backtracking across the whole search, so a long input reaches its
    // default limit without any pathological pattern. PHP's PCRE JIT has no such limit.
    fancy_regex::RegexBuilder::new(&pcre_classes(concat!(
        r"(?is)(\(?:?document\)?|\(?:?window\)?(?:\.document)?)\.(?:location|on\w*)",
        r#"|(["'])?d[\t\n\r]*a[\t\n\r]*t[\t\n\r]*a\s*:\s*(?!image(?>\s*)/(?>\s*)(?!s(?>[\t\n\r]*)v(?>[\t\n\r]*)g))[^\x01]*?base64[^\x01]*?,"#,
        r"|expres(?:\\|\s)*sion\s*(?:\(|&#40;)",
        r#"|src=(?:'.*\.js'|\|.*\.js\||".*\.js")"#,
    )))
    .backtrack_limit(usize::MAX)
    .build()
    .expect("valid pattern")
});

static LINK: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)<a[^\p{L}@>]+([^>]*?)(?:>|\n?\z)"));
static IMAGE: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)<img[^\p{L}@>]+([^>]*?)(?:\s?/?>|\n?\z)"));
static AUDIO: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)<audio[^\p{L}@>]+([^>]*?)(?:\s?/?>|\n?\z)"));
static VIDEO: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)<video[^\p{L}@>]+([^>]*?)(?:\s?/?>|\n?\z)"));
static SOURCE: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)<source[^\p{L}@>]+([^>]*)(?:\s?/?>|\n?\z)"));
/// The start of a data URI with an image type, for `_is_base64_image`.
static BASE64_IMAGE_TYPE: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)data\s*:\s*image\s*/"));
/// The script patterns also take an XML namespace prefix, such as `<x:script>`, which is a script
/// on XHTML pages.
static SCRIPT_TAG: LazyLock<Regex> = LazyLock::new(|| {
    regex(r"(?i)(?:%3C|¼|<)\s*(?:[\p{L}_][\p{L}\p{N}_.-]*:)?script[^\p{L}@]+(?:[^>]*)(?:\s?/?(?:%3E|¾|>)|\n?\z)")
});
/// `(?:%3C|¼|<)[^\p{L}@]*/*[^\p{L}@]*(?:[\p{L}_][\p{L}\p{N}_.-]*+:)?(?:script[^\p{L}@]+).*(?:%3E|¾|>)?`
/// with the ungreedy flag: the lazy tail matches nothing.
static SCRIPT_FRAGMENT: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(?is)(?:%3C|¼|<)[^\p{L}@]*?/*?[^\p{L}@]*?(?:[\p{L}_][\p{L}\p{N}_.-]*:)??script[^\p{L}@]"));

static HREF: LazyLock<LinkPatterns> = LazyLock::new(|| LinkPatterns::new("href"));
static SRC: LazyLock<LinkPatterns> = LazyLock::new(|| LinkPatterns::new("src"));

struct LinkPatterns {
    search: &'static str,
    /// `#$search([ \t]*)=([ \t]*)(['"])(.*)(?:\3)#isU`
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
                r#"(?is){search}([ \t]*)=([ \t]*)(?:'(?<single>.*?)'|"(?<double>.*?)")"#
            )),
            javascript: regex(&format!(r"(?is){search}=.*(?:{calls})")),
        }
    }
}

static STYLE_ATTRIBUTE_FALLBACK: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"(?i)style\s*=\s*"(?:[^"]*?)"|style\s*=\s*'(?:[^']*?)'"#));
static STYLE_ATTRIBUTE: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"(?i)(<[^>]*[^>\p{L}])(style\s*=\s*"(?:[^"]*?)"|style\s*=\s*'(?:[^']*?)')"#));

/// The values of an evil attribute, after its name.
static EVIL_ATTRIBUTE_QUOTED_VALUE: LazyLock<Regex> = LazyLock::new(|| regex(r#"(?s)^\s*=\s*(?:'.*?'|".*?")"#));
static EVIL_ATTRIBUTE_UNQUOTED_VALUE: LazyLock<Regex> = LazyLock::new(|| regex(r"^\s*=\s*[^\s>]*"));

static PLAIN_ATTRIBUTE_NAME: LazyLock<Regex> = LazyLock::new(|| regex(r"^[\p{L}\p{Nd}:_-]+$"));

/// `(?<!\p{L})(FUNCTIONS)(\s*)\((.*)\)` with the ungreedy flag, and the strict pattern the same
/// without the whitespace. The lookbehind is checked in code.
static NAUGHTY_CALL: LazyLock<Regex> =
    LazyLock::new(|| regex(&format!(r"(?is)({})(\s*?)\((.*?)\)", NAUGHTY_JAVASCRIPT.join("|"))));
static NAUGHTY_CALL_STRICT: LazyLock<Regex> =
    LazyLock::new(|| regex(&format!(r"(?is)({})()\((.*?)\)", NAUGHTY_JAVASCRIPT_STRICT.join("|"))));

/// These patterns are ASCII case-insensitive, as PHP's `#i` without `u` is.
///
/// `_remove_event_handler_attributes`'s check for a possible event handler: `on` and ASCII letters
/// after whitespace, `/` or a quote, then `=`.
static EVENT_HANDLER_QUICK_CHECK: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"[\t\n\x0C\r /"'][oO][nN][a-zA-Z]+[\t\n\x0C\r ]*="#));
/// `_remove_event_handler_attributes_fail_closed`'s pattern. Its lookbehind,
/// `(?<=[\t\n\f\r /"'])`, is checked in code.
static EVENT_HANDLER_FALLBACK: LazyLock<Regex> = LazyLock::new(|| {
    regex(r#"([oO][nN][a-zA-Z]+)[\t\n\x0C\r ]*=[\t\n\x0C\r ]*(?:"[^"]*"?|'[^']*'?|[^\t\n\x0C\r >]*)"#)
});

/// `_do_never_allowed_afterwards`'s pattern for the encoded spellings of `<script>` and
/// `</script>` that a browser decodes, in a `srcdoc` attribute for example. Its lookahead,
/// `ENCODED_TAG_END`, is checked in code.
static ENCODED_SCRIPT_TAG: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"(?:&[lL][tT];?|&#0*60;?|&#[xX]0*3[cC];?)(?:/|&[sS][oO][lL];|&#0*47;?|&#[xX]0*2[fF];?)?[sS][cC][rR][iI][pP][tT]",
    )
});
static ENCODED_TAG_END: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"^(?:[\t\n\x0B\x0C\r />]|&(?:[gG][tT]|[sS][oO][lL];|[tT][aA][bB];|[nN][eE][wW][lL][iI][nN][eE];|#0*(?:62|47|9|10|12|13|32)|#[xX]0*(?:3[eE]|2[fF]|9|[aA]|[cC]|[dD]|20)))",
    )
});

/// `<(?!!--|!\[)((?<start>/*\s*)((?<tagName>[\p{L}:]+)(?=[^\p{L}]|$|)|.+)[^\s"'\p{L}>/=]*[^>]*)(?<closeTag>>)?`.
/// The lookahead after the tag name always matches, and the one after `<` is checked in code.
static OPEN_TAG: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"(?is)<((?<start>/*\s*)((?<tagName>[\p{L}:]+)|.+)[^\s"'\p{L}>/=]*[^>]*)(?<closeTag>>)?"#));

/// `_close_html_callback`'s pattern for text such as `< $2.20`, `< 1 year` or `< 35kg Gross`.
static NOT_A_TAG: LazyLock<Regex> = LazyLock::new(|| {
    const CURRENCY: &str = " .,\\d=%€$₢₣£₤₶ℳ₥₦₧₨රුரூ௹रू₹૱₩₪₸₫֏₭₺₼₮₯₰₷₱﷼₲₾₳₴₽₵₡¢¥円৳元៛₠¤฿؋";
    regex(&format!(r"^[{CURRENCY}]*\n?\z|^[{CURRENCY}]+[\p{{L}}\d\s]*\n?\z"))
});

static LETTER: LazyLock<Regex> = LazyLock::new(|| regex(r"^\p{L}$"));
static NUMBER: LazyLock<Regex> = LazyLock::new(|| regex(r"^\p{N}$"));
static WORD_CHARACTER: LazyLock<Regex> = LazyLock::new(|| regex(r"^[\p{L}\p{M}\p{Nd}\p{Pc}]$"));

/// `_do_never_allowed_afterwards`'s events, grouped by their first three characters, longest names
/// first, so that `onLoadEnd` isn't matched as `onLoad` and `End`.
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
        .map(|(prefix, mut events)| {
            events.sort_by_key(|event| std::cmp::Reverse(event.len()));
            EventGroup {
                prefix,
                pattern: regex(&format!(
                    r"(?is)(?<before>[^\p{{L}}@.!?>-]|^)(?<name>{})",
                    events.join("|")
                )),
                events,
            }
        })
        .collect()
});

struct EventGroup {
    prefix: &'static str,
    events: Vec<&'static str>,
    pattern: Regex,
}

/// `MAX_NESTED_CLEAN_DEPTH`: how deep attribute values are cleaned by nested cleaners. Deeper
/// values count as XSS.
const MAX_NESTED_DEPTH: usize = 2;

/// One `xss_clean` call. `xss_found` is voku's `$_xss_found`: `None` until a pass decides.
struct Run<'e> {
    engine: &'e Engine,
    xss_found: Option<bool>,
    /// The nesting depth of this clean, 0 for the outer one.
    depth: usize,
}

impl<'e> Run<'e> {
    const fn new(engine: &'e Engine, depth: usize) -> Self {
        Self {
            engine,
            xss_found: None,
            depth,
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

        // On pages decoded as ISO-2022-JP, browsers drop the escape sequences `ESC (` and `ESC $`,
        // so `<scr\x1B(Bipt>` becomes `<script>`. The input can't come back unchanged then.
        if input.contains("\x1B(") || input.contains("\x1B$") {
            self.found();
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
        let mut run = Run::new(self.engine, self.depth + 1);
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
        let value = terminate_numeric_references(&value);
        let value = remove_invisible_and_encoded_controls(&value);
        let value = self.repack_utf7(&value);
        let value = match String::from_utf8(self.decode_string(&value)) {
            Ok(value) => value,
            // Decoding produced bytes that aren't valid UTF-8, which PHP's `/u` patterns can't
            // take, and the first of them fails closed.
            Err(error) => self.fail_closed_neutralize(error.as_bytes()),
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
            value = self.remove_event_handler_attributes(&value);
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

    /// `_failClosedNeutralize`, voku's last resort when PHP's patterns fail: decode the entities,
    /// remove colons, plus signs and control characters, and encode the rest as HTML. It reports
    /// XSS.
    fn fail_closed_neutralize(&mut self, value: &[u8]) -> String {
        self.found();

        let mut decoded = php_html_entity_decode(value);
        decoded.retain(|&byte| {
            !(byte == b':' || byte == b'+' || byte == 0x7F || byte < 0x20 && !matches!(byte, b'\t' | b'\n' | b'\r'))
        });
        html_special_chars(&String::from_utf8_lossy(&decoded))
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
    /// The result may hold bytes that aren't valid UTF-8.
    fn decode_string(&mut self, value: &str) -> Vec<u8> {
        if value.contains('<') {
            let tags = find_html_tags(value);
            if !tags.is_empty() {
                let mut out = Vec::with_capacity(value.len());
                let mut offset = 0;
                for (start, end) in tags {
                    out.extend_from_slice(&value.as_bytes()[offset..start]);
                    out.extend(self.decode_entity(&value[start..end]));
                    offset = end;
                }
                out.extend_from_slice(&value.as_bytes()[offset..]);
                return out;
            }
        }
        rawurldecode(value.as_bytes())
    }

    /// `_decode_entity`: in a tag, clean the quoted attribute values that hold XSS, or decode the
    /// whole tag when it has none.
    fn decode_entity(&mut self, tag: &str) -> Vec<u8> {
        let mut out = tag.as_bytes().to_vec();

        if tag.contains('=') && self.depth < MAX_NESTED_DEPTH {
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
                for attribute in attributes.iter().filter(|attribute| !attribute.is_empty()) {
                    let (found, cleaned) = self.nested(attribute);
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

    /// `_compact_exploded_javascript`: `j a v a s c r i p t` becomes `javascript`. A word never
    /// starts on the last character of an encoded spacing such as `%0d`: voku's `(?<!%0)` is
    /// checked in code.
    fn compact_exploded_javascript(&self, value: &str) -> String {
        let mut value = value.to_owned();
        for pattern in EXPLODED.iter() {
            let (replaced, count) = replace_with_filter(
                pattern,
                &value,
                |captures| {
                    let word = captures.name("word").map_or(0, |word| word.start());
                    word < 2 || &value.as_bytes()[word - 2..word] != b"%0"
                },
                |captures| {
                    format!(
                        "{}{}{}",
                        &captures["before"],
                        SPACING_ITEM.replace_all(&captures["word"], ""),
                        &captures["after"]
                    )
                },
            );
            if count > 0 {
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
            if allow_base64_images && is_base64_image(attributes) {
                return whole.to_owned();
            }
            self.js_removal(whole, attributes, link)
        })
    }

    /// `_js_removal_callback`: keep a tag's well-formed attributes, and replace a link attribute
    /// that runs JavaScript.
    fn js_removal(&mut self, whole: &str, attributes: &str, link: &LinkPatterns) -> String {
        let engine = self.engine;
        let search = link.search;
        let mut replacer = filter_attributes(attributes);

        if has_link_attribute(attributes, search) {
            let mut found_something_bad = false;
            let mut is_url = false;

            if let Some(inner) = link.quoted.captures(attributes) {
                let target = inner
                    .name("single")
                    .or_else(|| inner.name("double"))
                    .map_or("", |target| target.as_str());
                is_url = is_url_for_callback_bypass(target);

                if !is_url && (self.depth >= MAX_NESTED_DEPTH || self.nested(&inner[0]).0) {
                    found_something_bad = true;
                    self.found();
                    replacer = replace_with(&link.quoted, &replacer, |captures| {
                        format!("{search}{}={}\"{}\"", &captures[1], &captures[2], engine.replacement)
                    });
                }
            }

            if !found_something_bad && !is_url && link.javascript.is_match(attributes) {
                replacer = replace_literal(
                    &link.javascript,
                    &replacer,
                    &format!("{search}=\"{}\"", engine.replacement),
                );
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
    fn do_never_allowed(&mut self, value: &str) -> String {
        let engine = self.engine;
        let replacement = &engine.replacement;
        let mut value = value.to_owned();
        loop {
            let replaced = str_ireplace_all(
                &value,
                engine
                    .never_allowed_str
                    .iter()
                    .map(|(search, replace)| (*search, replace.as_str())),
            );
            if replaced == value {
                break;
            }
            value = replaced;
        }

        if NEVER_ALLOWED_CALL_STRINGS.iter().any(|call| contains_ci(&value, call)) {
            value = replace_never_allowed_calls(&value, replacement);
        }

        let value = replace_with(&COMMENT, &value, |captures| format!("&lt;!--{}--&gt;", &captures[1]));
        let value = COMMENT_OPEN.replace_all(&value, "&lt;!--").into_owned();

        // voku fails closed when PHP's `preg_replace` fails, such as at the backtracking limit.
        match NEVER_ALLOWED_COMBINED.try_replacen(&value, 0, fancy_regex::NoExpand(replacement)) {
            Ok(replaced) => replaced.into_owned(),
            Err(_) => self.fail_closed_neutralize(value.as_bytes()),
        }
    }

    /// `_remove_event_handler_attributes`: remove every attribute named `on` and ASCII letters with
    /// a value, also events that aren't on voku's list. It follows the HTML tokenizer from every
    /// `<` and ASCII letter, as a browser would from wherever a tag may start.
    fn remove_event_handler_attributes(&self, value: &str) -> String {
        if !value.contains('<') || !EVENT_HANDLER_QUICK_CHECK.is_match(value) {
            return value.to_owned();
        }

        const WHITESPACE: &[u8] = b" \t\n\x0C\r";
        const NAME_END: &[u8] = b" \t\n\x0C\r/>=";
        const VALUE_END: &[u8] = b" \t\n\x0C\r>";
        const TAG_NAME_END: &[u8] = b" \t\n\x0C\r/>";
        const BEFORE_NAME: &[u8] = b" \t\n\x0C\r/";

        let bytes = value.as_bytes();
        let length = bytes.len();
        let mut budget = 8 * length as isize + 4096;
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        let mut visited: Vec<bool> = Vec::new();

        let mut tag_name_end = 0;
        let mut position = 0;
        while let Some(lt) = value[position..].find('<') {
            position += lt + 1;
            if position >= length {
                break;
            }
            if !bytes[position].is_ascii_alphabetic() || position < tag_name_end {
                continue;
            }

            let mut i = position + strcspn(bytes, TAG_NAME_END, position);
            tag_name_end = i;
            budget -= (i - position) as isize;

            while i < length {
                if budget < 0 || ranges.len() > 10_000 {
                    return self.remove_event_handler_attributes_fail_closed(value);
                }

                let skipped = strspn(bytes, BEFORE_NAME, i);
                i += skipped;
                budget -= skipped as isize + 1;
                if i >= length || bytes[i] == b'>' {
                    break;
                }

                if visited.is_empty() {
                    visited = vec![false; length];
                } else if visited[i] {
                    break;
                }
                visited[i] = true;

                let name_start = i;
                i += 1 + strcspn(bytes, NAME_END, i + 1);
                let name_length = i - name_start;

                i += strspn(bytes, WHITESPACE, i);
                budget -= (i - name_start) as isize;
                if i >= length || bytes[i] != b'=' {
                    continue;
                }

                let equals_sign = i;
                i += 1;
                i += strspn(bytes, WHITESPACE, i);
                let value_end = if i >= length {
                    length
                } else if bytes[i] == b'"' || bytes[i] == b'\'' {
                    bytes[i + 1..]
                        .iter()
                        .position(|&byte| byte == bytes[i])
                        .map_or(length, |closing| i + 1 + closing + 1)
                } else if bytes[i] == b'>' {
                    i
                } else {
                    i + strcspn(bytes, VALUE_END, i)
                };
                budget -= (value_end - equals_sign) as isize;
                i = value_end;

                if name_length > 2
                    && bytes[name_start..name_start + 2].eq_ignore_ascii_case(b"on")
                    && bytes[name_start + 2..name_start + name_length]
                        .iter()
                        .all(u8::is_ascii_alphabetic)
                {
                    ranges.push((name_start, value_end));
                }
            }
        }

        if ranges.is_empty() {
            return value.to_owned();
        }

        ranges.sort_by_key(|&(start, _)| start);
        let mut out = String::with_capacity(value.len());
        let mut offset = 0;
        for (start, end) in ranges {
            if end <= offset {
                continue;
            }
            if start >= offset {
                out.push_str(&value[offset..start]);
                out.push_str(&self.engine.replacement);
            }
            offset = end;
        }
        out.push_str(&value[offset..]);
        out
    }

    /// `_remove_event_handler_attributes_fail_closed`, for input past the tokenizer's budget:
    /// remove every `on...=` after whitespace, `/` or a quote.
    fn remove_event_handler_attributes_fail_closed(&self, value: &str) -> String {
        replace_with_filter(
            &EVENT_HANDLER_FALLBACK,
            value,
            |captures| {
                let start = captures.get(0).map_or(0, |whole| whole.start());
                start > 0 && b"\t\n\x0C\r /\"'".contains(&value.as_bytes()[start - 1])
            },
            |_| self.engine.replacement.clone(),
        )
        .0
    }

    /// `_remove_evil_attributes`: remove `style`, event handlers and the other evil attributes.
    fn remove_evil_attributes(&self, value: &str) -> String {
        if !value.contains('<') || !value.contains('=') || !self.may_hold_evil_attribute(value) {
            return value.to_owned();
        }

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
            let count = if pass < PASSES {
                let quoted = self.remove_last_quoted_evil_attribute(&value);
                let found_quoted = usize::from(quoted.is_some());
                if let Some(quoted) = quoted {
                    value = quoted;
                }
                let (replaced, unquoted) = self.remove_unquoted_evil_attributes(&value);
                value = replaced;
                found_quoted + unquoted
            } else {
                let (replaced, quoted) = self.remove_evil_attributes_everywhere(&value, true);
                let (replaced, unquoted) = self.remove_evil_attributes_everywhere(&replaced, false);
                value = replaced;
                quoted + unquoted
            };
            if count == 0 {
                break;
            }
        }
        value
    }

    /// voku's quick check: an evil attribute's name, or `on`, appears in the string. It only
    /// applies when every evil attribute is a plain name.
    fn may_hold_evil_attribute(&self, value: &str) -> bool {
        !self.engine.plain_evil_attributes
            || contains_ci(value, "on")
            || self
                .engine
                .evil_attribute_names
                .iter()
                .any(|name| contains_ci(value, name))
    }

    /// Matches `(?:ATTRIBUTES|(?<![\w-])(?:EVENTS)(?:[\w-]|:(?!on))*+)` at `start`, then `\s*=\s*`
    /// and a quoted or an unquoted value, and returns where the match ends.
    fn evil_attribute_end(&self, value: &str, start: usize, quoted: bool) -> Option<usize> {
        let tail: &Regex = if quoted {
            &EVIL_ATTRIBUTE_QUOTED_VALUE
        } else {
            &EVIL_ATTRIBUTE_UNQUOTED_VALUE
        };

        // The names are tried in order, so a longer name can follow a shorter one that doesn't
        // lead to a value.
        for name in &self.engine.evil_attribute_names {
            if has_prefix_ci(&value[start..], name) {
                let name_end = start + name.len();
                if let Some(end) = tail.find(&value[name_end..]) {
                    return Some(name_end + end.end());
                }
            }
        }

        let name_end = event_attribute_end(value, start)?;
        tail.find(&value[name_end..]).map(|end| name_end + end.end())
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
            let end = self.evil_attribute_end(value, start, true)?;
            Some(format!(
                "{}{}{}",
                &value[..start],
                self.engine.replacement,
                &value[end..]
            ))
        })
    }

    /// voku's `(.*?)(<[^>]+)(?<!\p{L})(?:ATTRIBUTES)\s*=\s*(?:[^\s>]*)` → `$1$2REPLACEMENT`,
    /// replacing globally: each match ends at the last evil attribute in the first tag that has
    /// one.
    fn remove_unquoted_evil_attributes(&self, value: &str) -> (String, usize) {
        let candidates = attribute_candidates(&self.engine.evil_attribute_name, value, 0);
        let brackets = Brackets::of(value);
        let valid = |start: usize, from: usize| {
            brackets.in_tag(value, start, from) && self.evil_attribute_end(value, start, false).is_some()
        };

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
            let end = self.evil_attribute_end(value, last, false).unwrap_or(last);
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

    /// voku's fallback when PHP gives up: remove every quoted, or every unquoted, evil attribute,
    /// also outside tags. An unquoted one mustn't follow a letter or `=`.
    fn remove_evil_attributes_everywhere(&self, value: &str, quoted: bool) -> (String, usize) {
        let mut out = String::new();
        let mut position = 0;
        let mut count = 0;
        for start in attribute_candidates(&self.engine.evil_attribute_name, value, 0) {
            if start < position {
                continue;
            }
            if !quoted
                && value[..start]
                    .chars()
                    .next_back()
                    .is_some_and(|before| is_letter(before) || before == '=')
            {
                continue;
            }
            let Some(end) = self.evil_attribute_end(value, start, quoted) else {
                continue;
            };
            out.push_str(&value[position..start]);
            out.push_str(&self.engine.replacement);
            position = end;
            count += 1;
        }
        if count == 0 {
            return (value.to_owned(), 0);
        }
        out.push_str(&value[position..]);
        (out, count)
    }

    /// `_sanitize_naughty_javascript`: `eval('code')` becomes `eval&#40;'code'&#41;`. Names that
    /// are also English words, such as `system`, only count right before the parenthesis.
    fn sanitize_naughty_javascript(&self, value: &str) -> String {
        let mut value = value.to_owned();
        if !value.contains('(') {
            return value;
        }

        for (names, pattern) in [
            (NAUGHTY_JAVASCRIPT, &*NAUGHTY_CALL),
            (NAUGHTY_JAVASCRIPT_STRICT, &*NAUGHTY_CALL_STRICT),
        ] {
            if !names.iter().any(|name| value.contains(name)) {
                continue;
            }
            let (replaced, count) = replace_with_filter(
                pattern,
                &value,
                |captures| {
                    let start = captures.get(0).map_or(0, |whole| whole.start());
                    !value[..start].chars().next_back().is_some_and(is_letter)
                },
                |captures| format!("{}{}&#40;{}&#41;", &captures[1], &captures[2], &captures[3]),
            );
            if count > 0 {
                value = replaced;
            }
        }
        value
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
                value = self.replace_evil_html_tags(pattern, &value);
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
                |captures| {
                    let start = captures.get(0).map_or(0, |whole| whole.start());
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

    /// Runs `_sanitize_naughty_html_callback` on every evil tag. The match ends with the possessive
    /// `(?<rest>>*+(?:<(?![\p{L}/!?])>*+)*+)`: the `>` and the `<` that don't start a tag.
    fn replace_evil_html_tags(&self, pattern: &Regex, value: &str) -> String {
        let bytes = value.as_bytes();
        let mut out = String::new();
        let mut last = 0;
        let mut search = 0;
        while search <= value.len() {
            let Some(captures) = pattern.captures_at(value, search) else {
                break;
            };
            let whole = captures.get(0).expect("group 0 always matches");
            let mut rest_end = whole.end();
            while rest_end < bytes.len() {
                if bytes[rest_end] == b'>' {
                    rest_end += 1;
                    continue;
                }
                if bytes[rest_end] == b'<'
                    && !value[rest_end + 1..]
                        .chars()
                        .next()
                        .is_some_and(|next| is_letter(next) || matches!(next, '/' | '!' | '?'))
                {
                    rest_end += 1;
                    continue;
                }
                break;
            }
            out.push_str(&value[last..whole.start()]);
            out.push_str(&self.naughty_html_tag(
                &captures,
                &value[whole.end()..rest_end],
                &value[whole.start()..rest_end],
            ));
            last = rest_end;
            search = rest_end;
        }
        if last == 0 {
            return value.to_owned();
        }
        out.push_str(&value[last..]);
        out
    }

    /// `_sanitize_naughty_html_callback`.
    fn naughty_html_tag(&self, captures: &Captures<'_>, rest: &str, whole: &str) -> String {
        let start = &captures["start"];
        let prefix = &captures["prefix"];
        let tag = &captures["tagName"];
        let end = &captures["end"];

        // `<x:script>` is a script on XHTML pages, but XML names are case-sensitive and end at a
        // character that can't be in a name, so `<o:Title>` or `<x:Header>` aren't evil tags.
        if !prefix.is_empty()
            && (!self.engine.evil_tags.iter().any(|evil| evil == tag)
                || end
                    .chars()
                    .next()
                    .is_some_and(|next| is_letter(next) || is_number(next) || matches!(next, '_' | '.' | ':' | '-')))
        {
            return whole.to_owned();
        }

        let is_plain_text = !whole.contains(['=', ' ', '\t', '\n', '\x0B', '\x0C', '\r', ':', '/', '\\'])
            && stripos(whole, &format!("<{tag}>")) != Some(0)
            && stripos(whole, &format!("</{tag}>")) != Some(0)
            && stripos(whole, &format!("<{tag}<")) != Some(0);
        // `/<\/?TAG\p{L}+>/`: a longer tag name, such as `<scripts>`.
        let is_longer_name = (start.is_empty() || start == "/")
            && prefix.is_empty()
            && !end.is_empty()
            && end.chars().all(is_letter)
            && rest.starts_with('>');

        if is_plain_text || is_longer_name {
            return whole.to_owned();
        }

        format!("&lt;{start}{prefix}{tag}{end}{}", rest.replace('>', "&gt;"))
    }

    /// `_do_never_allowed_afterwards`: remove event handlers outside tags too, and every spelling
    /// of an encoded `<script>` tag.
    fn do_never_allowed_afterwards(&self, value: &str) -> String {
        let replacement = &self.engine.replacement;
        let mut value = value.to_owned();

        if contains_ci(&value, "on") {
            for group in EVENT_GROUPS.iter() {
                if !contains_ci(&value, group.prefix) || !group.events.iter().any(|event| contains_ci(&value, event)) {
                    continue;
                }
                // voku repeats until nothing changes. The limit only guards against a replacement
                // string that contains an event name.
                for _ in 0..100 {
                    let replaced = self.remove_event_names(&value, &group.pattern);
                    if replaced == value {
                        break;
                    }
                    value = replaced;
                }
            }
        }

        let value = str_ireplace_all(
            &value,
            [
                ("&lt;script&gt;", replacement.as_str()),
                ("&lt;/script&gt;", replacement.as_str()),
            ],
        );

        if !value.contains('&') || !contains_ci(&value, "script") {
            return value;
        }
        replace_with_filter(
            &ENCODED_SCRIPT_TAG,
            &value,
            |captures| {
                let end = captures.get(0).map_or(0, |whole| whole.end());
                ENCODED_TAG_END.is_match(&value[end..])
            },
            |_| replacement.clone(),
        )
        .0
    }

    /// `_remove_never_allowed_on_events_afterwards`: remove each event name that is followed by
    /// something that makes it an event handler: `(...)`, `=`, a later `>` or the end. The names
    /// are checked from the end, each against the text after it as it reads once the later names
    /// are removed.
    fn remove_event_names(&self, value: &str, pattern: &Regex) -> String {
        let value = value.replace(['\x01', '\x02'], "");

        let names: Vec<(usize, usize)> = pattern
            .captures_iter(&value)
            .filter_map(|captures| captures.name("name").map(|name| (name.start(), name.end())))
            .collect();
        if names.is_empty() {
            return value;
        }
        let last_gt = value.rfind('>');
        let last_parenthesis = value.rfind(')');

        let mut remove = vec![false; names.len()];
        let mut tail = EventsTail::empty();
        let mut gap_end = value.len();
        for (index, &(name_start, name_end)) in names.iter().enumerate().rev() {
            let gap = &value[name_end..gap_end];
            let tail_after_name = EventsTail::compose(gap, &tail);

            let is_event = last_gt.is_some_and(|gt| gt >= name_end)
                || gap.starts_with('(') && last_parenthesis.is_some_and(|parenthesis| parenthesis >= name_end)
                || tail_after_name.a
                || tail_after_name.b
                || tail_after_name.c;

            tail = if is_event {
                remove[index] = true;
                EventsTail::compose(&self.engine.replacement, &tail_after_name)
            } else {
                EventsTail::compose(&value[name_start..name_end], &tail_after_name)
            };
            gap_end = name_start;
        }

        let mut out = String::with_capacity(value.len());
        let mut offset = 0;
        for (&(name_start, name_end), remove) in names.iter().zip(remove) {
            out.push_str(&value[offset..name_start]);
            out.push_str(if remove {
                &self.engine.replacement
            } else {
                &value[name_start..name_end]
            });
            offset = name_end;
        }
        out.push_str(&value[offset..]);
        out
    }
}

/// A summary of the text after an event name, as voku's `_events_tail_summary` keeps it.
#[derive(Clone)]
struct EventsTail {
    /// It starts with `[^\p{L}]*?(?:=|&equals;)`.
    a: bool,
    /// It starts with `(?:\s|\[[^\]]*\])*(?:=|&equals;)`.
    b: bool,
    /// Like `b`, but starting inside `[...]`.
    inside: bool,
    /// It holds only whitespace.
    c: bool,
    /// Its first characters, to find `&equals;` across the border.
    pre: String,
}

impl EventsTail {
    const fn empty() -> Self {
        Self {
            a: false,
            b: false,
            inside: false,
            c: true,
            pre: String::new(),
        }
    }

    /// The summary of `prefix` followed by the text that `tail` summarizes.
    fn compose(prefix: &str, tail: &Self) -> Self {
        if prefix.is_empty() {
            return tail.clone();
        }

        let text = format!("{prefix}{}", tail.pre);

        // a: skip what isn't a letter, `=` or `&`, and `&` that doesn't start `&equals;`.
        let mut position = 0;
        for (index, character) in text.char_indices() {
            position = index;
            let skip = if character == '&' {
                !has_prefix_ci(&text[index..], "&equals;")
            } else {
                character != '=' && !is_letter(character)
            };
            if !skip {
                break;
            }
            position = index + character.len_utf8();
        }
        let a = if position < prefix.len() {
            matches!(text.as_bytes()[position], b'=' | b'&')
        } else {
            tail.a
        };

        let pre = text
            .char_indices()
            .nth(16)
            .map_or(text.as_str(), |(index, _)| &text[..index])
            .to_owned();

        Self {
            a,
            b: scan_events_tail_b(prefix, false, tail),
            inside: scan_events_tail_b(prefix, true, tail),
            c: tail.c && prefix.chars().all(is_pcre_whitespace),
            pre,
        }
    }
}

/// `_events_tail_scan_b`.
fn scan_events_tail_b(prefix: &str, mut inside: bool, tail: &EventsTail) -> bool {
    let text = format!("{prefix}{}", tail.pre);
    let bytes = text.as_bytes();
    for index in 0..prefix.len() {
        let byte = bytes[index];
        if inside {
            if byte == b']' {
                inside = false;
            }
            continue;
        }
        match byte {
            b'[' => inside = true,
            b'=' => return true,
            b'&' => return has_prefix_ci(&text[index..], "&equals;"),
            b' ' | b'\t' | b'\n' | b'\r' | b'\x0C' | b'\x0B' => {}
            _ => return false,
        }
    }
    if inside { tail.inside } else { tail.b }
}

/// Matches `(?<![\w-])(?:EVENTS)(?:[\w-]|:(?!on))*+` at `start`, and returns where it ends.
fn event_attribute_end(value: &str, start: usize) -> Option<usize> {
    if value[..start]
        .chars()
        .next_back()
        .is_some_and(|before| is_word_character(before) || before == '-')
    {
        return None;
    }
    if !EVENTS.iter().any(|event| has_prefix_ci(&value[start..], event)) {
        return None;
    }

    let mut end = start;
    for character in value[start..].chars() {
        if !is_word_character(character)
            && character != '-'
            && (character != ':' || has_prefix_ci(&value[end + 1..], "on"))
        {
            break;
        }
        end += character.len_utf8();
    }
    Some(end)
}

/// `_is_base64_image`: the first `data:image/` is followed by `base64` and then a comma.
fn is_base64_image(attributes: &str) -> bool {
    if !attributes.contains("base64") {
        return false;
    }
    let Some(found) = BASE64_IMAGE_TYPE.find(attributes) else {
        return false;
    };
    let rest = &attributes[found.end()..];
    rest.find("base64")
        .is_some_and(|base64| rest[base64 + "base64".len()..].contains(','))
}

/// `preg_match('#(?:^|[ \t])SEARCH[ \t]*=#iu')`: the attribute starts the attributes or follows a
/// space or tab.
fn has_link_attribute(attributes: &str, search: &str) -> bool {
    let bytes = attributes.as_bytes();
    (0..bytes.len()).any(|index| {
        (index == 0 || bytes[index - 1] == b' ' || bytes[index - 1] == b'\t')
            && has_prefix_ci(&attributes[index..], search)
            && attributes[index + search.len()..]
                .trim_start_matches([' ', '\t'])
                .starts_with('=')
    })
}

/// `_isValidUrlForCallbackBypass`: a link that is a valid URL, or a path or query without a
/// scheme or `script`, isn't checked further.
fn is_url_for_callback_bypass(value: &str) -> bool {
    let value = value.replace(' ', "%20");
    if is_valid_url(&value) {
        return true;
    }
    if contains_ci(&value, "script") || value.contains(':') {
        return false;
    }
    value.contains(['/', '?', '#'])
}

/// voku's
/// `([^\p{L}]|^)(?:CALLS)\s*(?::|&colon;|&#0*+58;?|&#x0*+3a;?)(?!\s[\p{L}\p{N}\s]*$)(?:.*?([/\\;()'">]|$))`
/// → `$1REPLACEMENT$2`. The lookahead keeps prose such as `JavaScript: The Good Parts`. When it
/// rejects an optional `;` after a numeric reference, PCRE tries again without the `;`.
fn replace_never_allowed_calls(value: &str, replacement: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = String::new();
    let mut last = 0;
    let mut search = 0;
    while search <= value.len() {
        let Some(captures) = NEVER_ALLOWED_CALL.captures_at(value, search) else {
            break;
        };
        let whole = captures.get(0).expect("group 0 always matches");
        let colon = captures.get(2).expect("the colon always matches");

        let mut ends = vec![colon.end()];
        if bytes[colon.end() - 1] == b';' && bytes[colon.start() + 1] == b'#' {
            ends.push(colon.end() - 1);
        }
        let Some(end) = ends.into_iter().find(|&end| !is_prose_after_colon(&value[end..])) else {
            search = whole.start() + value[whole.start()..].chars().next().map_or(1, char::len_utf8);
            continue;
        };

        // The lazy `.*?` stops at the first terminator, or at `$`.
        let mut terminator = "";
        let mut match_end = value.len();
        for index in end..=value.len() {
            if index < value.len() && b"/\\;()'\">".contains(&bytes[index]) {
                terminator = &value[index..=index];
                match_end = index + 1;
                break;
            }
            if index == value.len() || index == value.len() - 1 && bytes[index] == b'\n' {
                match_end = index;
                break;
            }
        }

        out.push_str(&value[last..whole.start()]);
        out.push_str(&captures[1]);
        out.push_str(replacement);
        out.push_str(terminator);
        last = match_end;
        search = if match_end == whole.start() {
            match_end + value[match_end..].chars().next().map_or(1, char::len_utf8)
        } else {
            match_end
        };
    }
    if last == 0 {
        return value.to_owned();
    }
    out.push_str(&value[last..]);
    out
}

/// The lookahead `\s[\p{L}\p{N}\s]*$`: one whitespace, then only letters, numbers and whitespace.
fn is_prose_after_colon(rest: &str) -> bool {
    let mut characters = rest.chars();
    characters.next().is_some_and(is_pcre_whitespace)
        && characters.all(|character| is_letter(character) || is_number(character) || is_pcre_whitespace(character))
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

/// Whether `\p{N}` matches the character.
fn is_number(character: char) -> bool {
    let mut buffer = [0; 4];
    NUMBER.is_match(character.encode_utf8(&mut buffer))
}

/// Whether `\w` matches the character in PCRE with the `u` flag.
fn is_word_character(character: char) -> bool {
    let mut buffer = [0; 4];
    WORD_CHARACTER.is_match(character.encode_utf8(&mut buffer))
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

/// `preg_replace_callback` for a pattern with a zero-width check the regex crate can't express,
/// such as a lookbehind: `accept` rejects a match, and the search continues one character after
/// its start, as PCRE's would.
fn replace_with_filter(
    pattern: &Regex,
    value: &str,
    accept: impl Fn(&Captures<'_>) -> bool,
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
        if !accept(&captures) {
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
