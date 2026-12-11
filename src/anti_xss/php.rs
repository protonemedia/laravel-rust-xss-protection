//! The PHP built-ins and `voku/portable-utf8` / `voku/portable-ascii` helpers that AntiXSS relies
//! on, with PHP's exact semantics.
//!
//! PHP strings are byte strings, and some of AntiXSS's decoding steps (`rawurldecode`, `\uXXXX`
//! escapes) can produce bytes that aren't valid UTF-8. Those helpers work on bytes, and the engine
//! checks validity where PHP would hand the bytes to a `/u` regex.

use std::sync::LazyLock;

use regex::Regex;

use super::data::{HTML5_ENTITIES, UTF8_FIX, WIN1252_TO_UTF8};

/// PHP's `stripos`: an ASCII case-insensitive search.
pub(crate) fn stripos(haystack: &str, needle: &str) -> Option<usize> {
    find_ci(haystack.as_bytes(), needle.as_bytes(), 0)
}

/// Whether `haystack` contains `needle`, ignoring ASCII case.
pub(crate) fn contains_ci(haystack: &str, needle: &str) -> bool {
    stripos(haystack, needle).is_some()
}

fn find_ci(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() {
        return Some(from.min(haystack.len()));
    }
    if haystack.len() < needle.len() {
        return None;
    }
    (from..=haystack.len() - needle.len())
        .find(|&start| haystack[start..start + needle.len()].eq_ignore_ascii_case(needle))
}

fn find_cs(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if haystack.len() < needle.len() {
        return None;
    }
    (from..=haystack.len() - needle.len()).find(|&start| &haystack[start..start + needle.len()] == needle)
}

/// PHP's `str_ireplace` with one search string, on bytes: replace every occurrence, ignoring
/// ASCII case, from left to right. An empty search leaves the subject as it is.
pub(crate) fn str_ireplace_bytes(subject: &[u8], search: &[u8], replace: &[u8]) -> Vec<u8> {
    replace_bytes(subject, search, replace, find_ci)
}

/// PHP's `str_replace` with one search string, on bytes.
pub(crate) fn str_replace_bytes(subject: &[u8], search: &[u8], replace: &[u8]) -> Vec<u8> {
    replace_bytes(subject, search, replace, find_cs)
}

fn replace_bytes(
    subject: &[u8],
    search: &[u8],
    replace: &[u8],
    find: fn(&[u8], &[u8], usize) -> Option<usize>,
) -> Vec<u8> {
    if search.is_empty() {
        return subject.to_vec();
    }
    let mut out = Vec::with_capacity(subject.len());
    let mut position = 0;
    while let Some(found) = find(subject, search, position) {
        out.extend_from_slice(&subject[position..found]);
        out.extend_from_slice(replace);
        position = found + search.len();
    }
    out.extend_from_slice(&subject[position..]);
    out
}

/// PHP's `str_ireplace` with one search string.
pub(crate) fn str_ireplace(subject: &str, search: &str, replace: &str) -> String {
    // Replacing whole ASCII-insensitive matches of a valid UTF-8 needle keeps the text valid.
    bytes_to_string(str_ireplace_bytes(
        subject.as_bytes(),
        search.as_bytes(),
        replace.as_bytes(),
    ))
}

/// PHP's `str_ireplace` with arrays: each pair runs over the result of the previous one.
pub(crate) fn str_ireplace_all<'a>(subject: &str, pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    pairs
        .into_iter()
        .fold(subject.to_owned(), |subject, (search, replace)| {
            str_ireplace(&subject, search, replace)
        })
}

fn bytes_to_string(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
}

/// PHP's `trim` with its default characters.
pub(crate) fn trim(value: &str) -> &str {
    value.trim_matches([' ', '\t', '\n', '\r', '\0', '\x0B'])
}

/// PHP's `substr_count` for a single character.
pub(crate) fn count_char(value: &str, needle: char) -> usize {
    value.matches(needle).count()
}

/// `UTF8::remove_bom`: strip each known byte-order mark from the start, in voku's order.
pub(crate) fn remove_bom(value: &str) -> &str {
    // The UTF-16/32 marks contain bytes that can't occur in valid UTF-8, so only these can match.
    const BOMS: [&str; 5] = ["\u{feff}", "ï»¿", "  þÿ", "ÿþ  ", "þÿ"];
    let mut value = value;
    for bom in BOMS {
        if let Some(rest) = value.strip_prefix(bom) {
            value = rest;
        }
    }
    // voku's list also has "ÿþ" after "þÿ".
    value.strip_prefix("ÿþ").unwrap_or(value)
}

/// `UTF8::replace_diamond_question_mark($str, '')`: the input is valid UTF-8 already, so only the
/// replacement character itself is removed.
pub(crate) fn remove_diamond_question_marks(value: &str) -> String {
    value.replace('\u{fffd}', "")
}

static URL_ENCODED_CONTROL_LOW: LazyLock<Regex> = LazyLock::new(|| regex(r"%0[0-8bcefBCEF]"));
static URL_ENCODED_CONTROL_HIGH: LazyLock<Regex> = LazyLock::new(|| regex(r"%1[0-9a-fA-F]"));
static BASIC_CONTROL: LazyLock<Regex> = LazyLock::new(|| regex(r"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]+"));
static OTHER_THAN_WHITESPACE: LazyLock<Regex> = LazyLock::new(|| regex(r"[^\P{C}\s]"));

/// Compiles a built-in pattern, with `\s` matching what it matches in PCRE with the `u` flag.
pub(crate) fn regex(pattern: &str) -> Regex {
    regex::RegexBuilder::new(&pcre_classes(pattern))
        .size_limit(256 * (1 << 20))
        .dfa_size_limit(64 * (1 << 20))
        .build()
        .unwrap_or_else(|error| panic!("invalid built-in pattern `{pattern}`: {error}"))
}

/// `ASCII::remove_invisible_characters($str, $url_encoded, '', $keep_basic_control_characters)`.
///
/// Removes control characters, and with `url_encoded` their `%XX` forms too, until none are left.
/// With `keep_basic_control_characters` off, it first normalizes whitespace and then removes every
/// character in Unicode's "Other" category that isn't whitespace.
pub(crate) fn remove_invisible_characters(
    value: &str,
    url_encoded: bool,
    keep_basic_control_characters: bool,
) -> String {
    let mut value = if keep_basic_control_characters {
        value.to_owned()
    } else {
        normalize_whitespace(value)
    };

    let mut patterns: Vec<&Regex> = Vec::with_capacity(3);
    if url_encoded {
        patterns.push(&URL_ENCODED_CONTROL_LOW);
        patterns.push(&URL_ENCODED_CONTROL_HIGH);
    }
    patterns.push(if keep_basic_control_characters {
        &BASIC_CONTROL
    } else {
        &OTHER_THAN_WHITESPACE
    });

    loop {
        let mut replaced = false;
        for pattern in &patterns {
            if pattern.is_match(&value) {
                value = pattern.replace_all(&value, "").into_owned();
                replaced = true;
            }
        }
        if !replaced {
            return value;
        }
    }
}

/// `ASCII::normalize_whitespace($str, false, false, true)`.
fn normalize_whitespace(value: &str) -> String {
    const CONTROL: [(&str, &str); 5] = [
        ("\r\x0c", "\n"),
        ("\u{2028}", "\n"),
        ("\u{2029}", "\n"),
        ("\x0c", "\n"),
        ("\x0b", "\t"),
    ];
    const BIDI: [char; 9] = [
        '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
    ];
    const WHITESPACE: [char; 20] = [
        '\u{a0}', '\u{1680}', '\u{2000}', '\u{2001}', '\u{2002}', '\u{2003}', '\u{2004}', '\u{2005}', '\u{2006}',
        '\u{2007}', '\u{2008}', '\u{2009}', '\u{200a}', '\u{2028}', '\u{2029}', '\u{200b}', '\u{202f}', '\u{205f}',
        '\u{3000}', '\u{ffa0}',
    ];

    let mut value = value.to_owned();
    for (search, replace) in CONTROL {
        if value.contains(search) {
            value = value.replace(search, replace);
        }
    }
    value.retain(|character| !BIDI.contains(&character));
    value
        .chars()
        .map(|character| {
            if WHITESPACE.contains(&character) {
                ' '
            } else {
                character
            }
        })
        .collect()
}

/// `UTF8::rawurldecode($str)`: decode `%uXXXX`, then repeat `to_utf8`, `UTF8::html_entity_decode`
/// and PHP's `rawurldecode` until nothing changes, then fix common double-encoded characters.
///
/// The result may hold bytes that aren't valid UTF-8, as it may in PHP.
pub(crate) fn rawurldecode(value: &[u8]) -> Vec<u8> {
    if value.is_empty() {
        return Vec::new();
    }

    let mut value = decode_percent_u(value);
    loop {
        let decoded = php_rawurldecode(&utf8_html_entity_decode(&to_utf8(&value)));
        if decoded == value {
            break;
        }
        value = decoded;
    }

    fix_simple_utf8(&value)
}

/// `%uXXXX` becomes `&#xXXXX;`, for the entity decoder to pick up.
fn decode_percent_u(value: &[u8]) -> Vec<u8> {
    if find_cs(value, b"%u", 0).is_none() {
        return value.to_vec();
    }
    static PERCENT_U: LazyLock<regex::bytes::Regex> =
        LazyLock::new(|| regex::bytes::Regex::new(r"%u([0-9a-fA-F]{3,4})").expect("valid pattern"));
    PERCENT_U.replace_all(value, &b"&#x${1};"[..]).into_owned()
}

/// PHP's `rawurldecode`: `%XX` becomes the byte, and `+` stays a plus.
fn php_rawurldecode(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len());
    let mut index = 0;
    while index < value.len() {
        if value[index] == b'%'
            && index + 2 < value.len()
            && let (Some(high), Some(low)) = (hex(value[index + 1]), hex(value[index + 2]))
        {
            out.push(high << 4 | low);
            index += 3;
        } else {
            out.push(value[index]);
            index += 1;
        }
    }
    out
}

const fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// `UTF8::to_utf8_string`: keep what looks like UTF-8, convert other bytes from Windows-1252, then
/// decode `\uXXXX` escapes and surrogate pairs.
fn to_utf8(value: &[u8]) -> Vec<u8> {
    let mut buffer = Vec::with_capacity(value.len());
    let byte = |index: usize| value.get(index).copied().unwrap_or(0);
    let continuation = |byte: u8| (0x80..=0xBF).contains(&byte);

    let mut index = 0;
    while index < value.len() {
        let first = value[index];
        let length = match first {
            0xC0..=0xDF if continuation(byte(index + 1)) => 2,
            0xE0..=0xEF if continuation(byte(index + 1)) && continuation(byte(index + 2)) => 3,
            0xF0..=0xF7
                if continuation(byte(index + 1)) && continuation(byte(index + 2)) && continuation(byte(index + 3)) =>
            {
                4
            }
            0xC0..=0xFF => 0,
            _ if first & 0xC0 == 0x80 => 0,
            _ => 1,
        };
        if length == 0 {
            convert_windows_1252(first, &mut buffer);
            index += 1;
        } else {
            buffer.extend_from_slice(&value[index..index + length]);
            index += length;
        }
    }

    if find_cs(&buffer, b"\\u", 0).is_none() {
        return buffer;
    }

    static ESCAPES: LazyLock<regex::bytes::Regex> = LazyLock::new(|| {
        regex::bytes::Regex::new(
            r"\\u([dD][89abAB][0-9a-fA-F]{2})\\u([dD][cdefCDEF][0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})",
        )
        .expect("valid pattern")
    });
    ESCAPES
        .replace_all(&buffer, |captures: &regex::bytes::Captures<'_>| {
            let code_point = if let Some(single) = captures.get(3) {
                parse_hex(single.as_bytes())
            } else {
                let high = parse_hex(&captures[1]);
                let low = parse_hex(&captures[2]);
                (high << 10) + low + 0x10000 - (0xD800 << 10) - 0xDC00
            };
            escaped_code_point(code_point)
        })
        .into_owned()
}

fn parse_hex(digits: &[u8]) -> u32 {
    digits
        .iter()
        .fold(0, |value, &digit| value * 16 + u32::from(hex(digit).unwrap_or(0)))
}

/// What voku's `\uXXXX` decoding produces for a code point, quirks included.
fn escaped_code_point(code_point: u32) -> Vec<u8> {
    if code_point < 0x80 {
        // `UTF8::chr(0)` is null, which casts to an empty string.
        return if code_point == 0 {
            Vec::new()
        } else {
            vec![code_point as u8]
        };
    }
    if code_point < 0xA0 {
        // voku passes the UTF-8 bytes through `chr()`, which encodes each one as a character of
        // its own, except 0x80, which `chr()` returns as the raw byte.
        let mut bytes = chr(0xC0 | code_point >> 6);
        bytes.extend(chr(0x80 | (code_point & 0x3F)));
        return bytes;
    }
    // `UTF8::decimal_to_chr` goes through `html_entity_decode("&#$code;")`.
    let entity = format!("&#{code_point};");
    php_html_entity_decode(entity.as_bytes())
}

/// `UTF8::chr()` for 1 ..= 0xFF.
fn chr(code_point: u32) -> Vec<u8> {
    if code_point <= 0x80 {
        return vec![code_point as u8];
    }
    char::from_u32(code_point).map_or_else(Vec::new, |character| character.to_string().into_bytes())
}

fn convert_windows_1252(byte: u8, buffer: &mut Vec<u8>) {
    if let Some((_, utf8)) = WIN1252_TO_UTF8.iter().find(|(code, _)| *code == byte) {
        buffer.extend_from_slice(utf8.as_bytes());
    } else {
        buffer.push((byte >> 6) | 0xC0);
        buffer.push((byte & 0x3F) | 0x80);
    }
}

/// `UTF8::fix_simple_utf8`.
fn fix_simple_utf8(value: &[u8]) -> Vec<u8> {
    UTF8_FIX.iter().fold(value.to_vec(), |value, (search, replace)| {
        if find_cs(&value, search.as_bytes(), 0).is_some() {
            str_replace_bytes(&value, search.as_bytes(), replace.as_bytes())
        } else {
            value
        }
    })
}

/// `UTF8::html_entity_decode($str, ENT_QUOTES | ENT_HTML5)`: add the missing `;` to numeric
/// entities, then decode with PHP's `html_entity_decode`, until nothing changes.
pub(crate) fn utf8_html_entity_decode(value: &[u8]) -> Vec<u8> {
    if value.len() < 4 || !value.contains(&b'&') {
        return value.to_vec();
    }

    let mut value = value.to_vec();
    loop {
        let previous = value.clone();
        if value.contains(&b'&') {
            if find_cs(&value, b"&#", 0).is_some() {
                value = terminate_numeric_entities(&value);
            }
            value = php_html_entity_decode(&value);
        }
        if value == previous {
            return value;
        }
    }
}

/// `preg_replace('/(&#(?:x0*[0-9a-fA-F]{2,6}(?![0-9a-fA-F;])|(?:0*\d{2,6}(?![0-9;]))))/S', '$1;')`.
fn terminate_numeric_entities(value: &[u8]) -> Vec<u8> {
    static NUMERIC: LazyLock<fancy_regex::Regex> = LazyLock::new(|| {
        fancy_regex::Regex::new(r"(&#(?:x0*[0-9a-fA-F]{2,6}(?![0-9a-fA-F;])|(?:0*[0-9]{2,6}(?![0-9;]))))")
            .expect("valid pattern")
    });

    // fancy-regex works on `str`; map each byte to a char so invalid UTF-8 survives the trip.
    let latin: String = value.iter().map(|&byte| char::from(byte)).collect();
    let Ok(replaced) = NUMERIC.try_replacen(&latin, 0, "$1;") else {
        return value.to_vec();
    };
    replaced.chars().map(|character| character as u8).collect()
}

/// PHP's `html_entity_decode($str, ENT_QUOTES | ENT_HTML5, 'UTF-8')`, following `php-src`'s
/// `traverse_for_entities`.
pub(crate) fn php_html_entity_decode(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len());
    let mut position = 0;
    let end = value.len();

    while position < end {
        if value[position] != b'&' || position + 3 >= end {
            out.push(value[position]);
            position += 1;
            continue;
        }

        let (decoded, next) = if value[position + 1] == b'#' {
            numeric_entity(value, position + 2)
        } else {
            named_entity(value, position + 1)
        };

        match decoded {
            Some(decoded) => {
                out.extend_from_slice(&decoded);
                position = next + 1;
            }
            None => {
                out.extend_from_slice(&value[position..next]);
                position = next;
            }
        }
    }

    out
}

fn numeric_entity(value: &[u8], start: usize) -> (Option<Vec<u8>>, usize) {
    let byte = |index: usize| value.get(index).copied().unwrap_or(0);
    let mut cursor = start;
    let hexadecimal = matches!(byte(cursor), b'x' | b'X');
    if hexadecimal {
        cursor += 1;
    }
    let digit = |byte: u8| {
        if hexadecimal {
            byte.is_ascii_hexdigit()
        } else {
            byte.is_ascii_digit()
        }
    };
    if !digit(byte(cursor)) {
        return (None, cursor);
    }

    let mut code: u64 = 0;
    while digit(byte(cursor)) {
        let value = u64::from(hex(byte(cursor)).unwrap_or(0));
        code = code
            .saturating_mul(if hexadecimal { 16 } else { 10 })
            .saturating_add(value);
        cursor += 1;
    }

    if byte(cursor) != b';' || code > 0x10FFFF {
        return (None, cursor);
    }
    let code = code as u32;
    if !html5_allows(code) || code == 0x0D {
        return (None, cursor);
    }

    let character = char::from_u32(code).expect("allowed code points are scalar values");
    (Some(character.to_string().into_bytes()), cursor)
}

const fn html5_allows(code: u32) -> bool {
    (code >= 0x20 && code <= 0x7E)
        || (code >= 0x09 && code <= 0x0D && code != 0x0B)
        || (code >= 0xA0 && code <= 0xD7FF)
        || (code >= 0xE000 && code <= 0x10FFFF && (code & 0xFFFF) < 0xFFFE && (code < 0xFDD0 || code > 0xFDEF))
}

fn named_entity(value: &[u8], start: usize) -> (Option<Vec<u8>>, usize) {
    let mut cursor = start;
    while cursor < value.len() && value[cursor].is_ascii_alphanumeric() {
        cursor += 1;
    }
    if cursor == start || value.get(cursor) != Some(&b';') {
        return (None, cursor);
    }

    let name = &value[start..cursor];
    let decoded = HTML5_ENTITIES
        .binary_search_by(|(entity, _)| entity.as_bytes().cmp(name))
        .ok()
        .map(|index| HTML5_ENTITIES[index].1.as_bytes().to_vec());

    (decoded, cursor)
}

/// PHP's strict `base64_decode` for the `[\p{L}\d]+` runs that UTF-7 decoding passes it: only
/// ASCII letters and digits, and never a lone character in the last group.
pub(crate) fn base64_decode_strict(value: &str) -> Option<Vec<u8>> {
    let sextet = |byte: u8| -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some(u32::from(byte - b'A')),
            b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };

    let bytes = value.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }

    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut accumulator: u32 = 0;
    let mut bits = 0;
    for &byte in bytes {
        accumulator = (accumulator << 6) | sextet(byte)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((accumulator >> bits) as u8);
            accumulator &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// PHP's `base64_encode`, without the `=` padding.
pub(crate) fn base64_encode_unpadded(value: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(value.len().div_ceil(3) * 4);
    for chunk in value.chunks(3) {
        let group = chunk.iter().enumerate().fold(0u32, |group, (index, &byte)| {
            group | u32::from(byte) << (16 - 8 * index)
        });
        for index in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(group >> (18 - 6 * index) & 0x3F) as usize]));
        }
    }
    out
}

/// Rewrites `\s` so it matches what it matches in PCRE with the `u` flag: Unicode's White_Space
/// characters, and U+180E, which PCRE keeps from older Unicode versions.
pub(crate) fn pcre_classes(pattern: &str) -> String {
    let bytes = pattern.as_bytes();
    let mut out = String::with_capacity(pattern.len() + 16);
    let mut in_class = false;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'\\' && index + 1 < bytes.len() {
            let escaped = pattern[index + 1..].chars().next().expect("a character follows");
            if escaped == 's' {
                out.push_str(if in_class { r"\s\x{180E}" } else { r"[\s\x{180E}]" });
            } else {
                out.push('\\');
                out.push(escaped);
            }
            index += 1 + escaped.len_utf8();
            continue;
        }
        if byte == b'[' && !in_class {
            in_class = true;
            out.push('[');
            index += 1;
            // A `]` right after `[` or `[^` is a literal.
            if bytes.get(index) == Some(&b'^') {
                out.push('^');
                index += 1;
            }
            if bytes.get(index) == Some(&b']') {
                out.push(']');
                index += 1;
            }
            continue;
        }
        if byte == b']' && in_class {
            in_class = false;
        }
        let character = pattern[index..].chars().next().expect("index is a character boundary");
        out.push(character);
        index += character.len_utf8();
    }
    out
}

/// Whether `\s` matches the character in PCRE with the `u` flag.
pub(crate) const fn is_pcre_whitespace(character: char) -> bool {
    matches!(
        character,
        '\t' | '\n' | '\x0B' | '\x0C' | '\r' | ' ' | '\u{85}' | '\u{A0}' | '\u{1680}' | '\u{180E}' | '\u{2000}'
            ..='\u{200A}' | '\u{2028}' | '\u{2029}' | '\u{202F}' | '\u{205F}' | '\u{3000}'
    )
}

/// Whether `value` starts with `prefix`, ignoring ASCII case.
pub(crate) fn has_prefix_ci(value: &str, prefix: &str) -> bool {
    value.len() >= prefix.len() && value.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// PHP's `strspn($value, $accept, $from)`: the length of the run of bytes in `accept`.
pub(crate) fn strspn(value: &[u8], accept: &[u8], from: usize) -> usize {
    value
        .get(from..)
        .map_or(0, |rest| rest.iter().take_while(|byte| accept.contains(byte)).count())
}

/// PHP's `strcspn($value, $reject, $from)`: the length of the run of bytes not in `reject`.
pub(crate) fn strcspn(value: &[u8], reject: &[u8], from: usize) -> usize {
    value
        .get(from..)
        .map_or(0, |rest| rest.iter().take_while(|byte| !reject.contains(byte)).count())
}

/// PHP's `htmlspecialchars($str, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML401)`.
pub(crate) fn html_special_chars(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#039;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(character),
        }
    }
    out
}

/// `preg_replace('/&#(?:[xX][0-9a-fA-F]++|[0-9]++)(?!;)/', '$0;')`: a numeric character reference
/// without its `;` gets one, so that removing the characters after it can't extend it.
pub(crate) fn terminate_numeric_references(value: &str) -> String {
    if !value.contains("&#") {
        return value.to_owned();
    }

    let bytes = value.as_bytes();
    let mut out = String::with_capacity(value.len() + 8);
    let mut last = 0;
    let mut index = 0;
    while index + 2 < bytes.len() {
        if bytes[index] != b'&' || bytes[index + 1] != b'#' {
            index += 1;
            continue;
        }
        let hexadecimal = matches!(bytes[index + 2], b'x' | b'X');
        let start = index + 2 + usize::from(hexadecimal);
        let mut end = start;
        while end < bytes.len()
            && if hexadecimal {
                bytes[end].is_ascii_hexdigit()
            } else {
                bytes[end].is_ascii_digit()
            }
        {
            end += 1;
        }
        if end == start || bytes.get(end) == Some(&b';') {
            index += 1;
            continue;
        }
        out.push_str(&value[last..end]);
        out.push(';');
        last = end;
        index = end;
    }
    if last == 0 {
        return value.to_owned();
    }
    out.push_str(&value[last..]);
    out
}

/// voku's `_remove_invisible_characters`: remove the invisible characters, then the URL-encoded
/// control characters other than `%09`, `%0A` and `%0D`, also the ones that only form once an inner
/// one is gone. `%0C`, a form feed, becomes a space.
pub(crate) fn remove_invisible_and_encoded_controls(value: &str) -> String {
    let mut value = value.to_owned();
    loop {
        let before = value.clone();
        value = remove_invisible_characters(&value, false, false);
        if !value.contains("%0") && !value.contains("%1") {
            return value;
        }

        let mut stack: Vec<u8> = Vec::with_capacity(value.len());
        for &byte in value.as_bytes() {
            stack.push(byte);
            let length = stack.len();
            if length < 3 || stack[length - 3] != b'%' {
                continue;
            }
            let (first, second) = (stack[length - 2], stack[length - 1]);
            if first == b'0' && b"012345678bcefBCEF".contains(&second) || first == b'1' && second.is_ascii_hexdigit() {
                stack.truncate(length - 3);
                if first == b'0' && matches!(second, b'c' | b'C') {
                    stack.push(b' ');
                }
            }
        }
        // Only ASCII bytes are removed, so the text stays valid UTF-8.
        value = String::from_utf8(stack).unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned());
        if value == before {
            return value;
        }
    }
}

static STARTS_WITH_LETTER: LazyLock<Regex> = LazyLock::new(|| regex(r"^\p{L}"));

/// voku's `_find_html_tags`: the tags, a `<` and a letter up to the first `>` outside quotes,
/// where a quote may close at any later quote of its kind. It follows every way to read the quotes
/// at once, and remembers the states it was in at each byte, so it runs in linear time.
pub(crate) fn find_html_tags(value: &str) -> Vec<(usize, usize)> {
    const RELEVANT: &[u8] = b">\"'";

    let bytes = value.as_bytes();
    let Some(last_gt) = value.rfind('>') else {
        return Vec::new();
    };

    let mut tags = Vec::new();
    let mut visited: Vec<u8> = Vec::new();
    let mut cache: Option<(usize, usize)> = None;
    let mut position = 0;
    while let Some(lt) = value[position..].find('<') {
        let start = position + lt;
        if start >= last_gt {
            break;
        }
        position = start + 1;
        if !STARTS_WITH_LETTER.is_match(&value[position..]) {
            continue;
        }

        let cursor = position + value[position..].chars().next().map_or(1, char::len_utf8);
        let mut next = match cache {
            Some((from, to)) if cursor >= from && cursor <= to => to,
            _ => {
                let to = cursor + strcspn(bytes, RELEVANT, cursor);
                cache = Some((cursor, to));
                to
            }
        };

        let (mut reachable, mut open_double, mut open_single) = (true, false, false);
        let mut end = None;
        while next < bytes.len() {
            if reachable && open_double && open_single {
                // Every quote now keeps the next character reachable, so the tag ends at the next `>`.
                end = value[next..].find('>').map(|gt| next + gt + 1);
                break;
            }

            let state = (u8::from(reachable) << 2) | (u8::from(open_double) << 1) | u8::from(open_single);
            let bit = 1u8 << state;
            if visited.is_empty() {
                visited = vec![0; bytes.len()];
            } else if visited[next] & bit != 0 {
                break;
            }
            visited[next] |= bit;

            match bytes[next] {
                b'>' => {
                    if reachable {
                        end = Some(next + 1);
                        break;
                    }
                }
                b'"' => (reachable, open_double) = (open_double, open_double || reachable),
                _ => (reachable, open_single) = (open_single, open_single || reachable),
            }
            next += 1 + strcspn(bytes, RELEVANT, next + 1);
        }

        let Some(end) = end else {
            continue;
        };
        tags.push((start, end));
        position = end;
    }
    tags
}

/// PHP's `filter_var($url, FILTER_VALIDATE_URL) !== false`, following php-src's
/// `php_url_parse_ex2` and `php_filter_validate_url`.
pub(crate) fn is_valid_url(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || !bytes.iter().all(|&byte| byte > b' ' && byte < 0x7F) {
        return false;
    }

    let Some(url) = parse_url(bytes) else {
        return false;
    };
    let Some(scheme) = url.scheme else {
        return false;
    };
    if scheme.eq_ignore_ascii_case(b"http") || scheme.eq_ignore_ascii_case(b"https") {
        let Some(host) = url.host else {
            return false;
        };
        if host.len() > 2 && host[0] == b'[' && host[host.len() - 1] == b']' {
            let inner = std::str::from_utf8(&host[1..host.len() - 1]).unwrap_or_default();
            if inner.parse::<std::net::Ipv6Addr>().is_err() {
                return false;
            }
        } else if !is_valid_hostname(host) {
            return false;
        }
    }
    if url.host.is_none() && !matches!(scheme, b"mailto" | b"news" | b"file") {
        return false;
    }

    url.user.is_none_or(is_valid_userinfo) && url.pass.is_none_or(is_valid_userinfo)
}

#[derive(Default)]
struct ParsedUrl<'a> {
    scheme: Option<&'a [u8]>,
    host: Option<&'a [u8]>,
    user: Option<&'a [u8]>,
    pass: Option<&'a [u8]>,
}

/// The part of `php_url_parse_ex2` that finds the scheme, the user, the password and the host.
/// `None` where `parse_url` returns `false`.
fn parse_url(value: &[u8]) -> Option<ParsedUrl<'_>> {
    let length = value.len();
    let starts_with_slashes = length > 1 && value[0] == b'/' && value[1] == b'/';

    // Whether the host follows, where it starts, and whether a port was found.
    let parse_port = |e: usize| -> Option<(bool, usize, bool)> {
        let p = e + 1;
        let mut pp = p;
        while pp < length && pp - p < 6 && value[pp].is_ascii_digit() {
            pp += 1;
        }
        if pp - p > 0 && pp - p < 6 && (pp == length || value[pp] == b'/') {
            let port: u32 = std::str::from_utf8(&value[p..pp]).ok()?.parse().ok()?;
            if port > 65535 {
                return None;
            }
            return Some((true, if starts_with_slashes { 2 } else { 0 }, true));
        }
        if p == pp && pp == length {
            return None;
        }
        if starts_with_slashes {
            return Some((true, 2, false));
        }
        Some((false, 0, false))
    };

    let mut url = ParsedUrl::default();
    let mut start = 0;
    let mut has_port = false;
    let mut host_follows = false;
    match value.iter().position(|&byte| byte == b':') {
        Some(0) => (host_follows, start, has_port) = parse_port(0)?,
        Some(e) => {
            let valid_scheme = value[..e]
                .iter()
                .all(|&byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'.' | b'-'));
            if !valid_scheme {
                let question = value.iter().position(|&byte| byte == b'?');
                if e + 1 < length && question.is_some_and(|question| e < question) {
                    (host_follows, start, has_port) = parse_port(e)?;
                } else if starts_with_slashes {
                    (host_follows, start) = (true, 2);
                }
            } else if e + 1 == length {
                url.scheme = Some(&value[..e]);
                return Some(url);
            } else if value[e + 1] != b'/' {
                let mut p = e + 1;
                while p < length && value[p].is_ascii_digit() {
                    p += 1;
                }
                if (p == length || value[p] == b'/') && p - e < 7 {
                    (host_follows, start, has_port) = parse_port(e)?;
                } else {
                    url.scheme = Some(&value[..e]);
                    return Some(url);
                }
            } else {
                url.scheme = Some(&value[..e]);
                if e + 2 < length && value[e + 2] == b'/' {
                    start = e + 3;
                    if value[..e].eq_ignore_ascii_case(b"file") && e + 3 < length && value[e + 3] == b'/' {
                        return Some(url);
                    }
                    host_follows = true;
                }
            }
        }
        None => {
            if starts_with_slashes {
                (host_follows, start) = (true, 2);
            }
        }
    }

    if !host_follows {
        return Some(url);
    }

    let end = start + strcspn(value, b"/?#", start);
    if let Some(at) = value[start..end].iter().rposition(|&byte| byte == b'@') {
        let userinfo = &value[start..start + at];
        match userinfo.iter().position(|&byte| byte == b':') {
            Some(colon) => {
                url.user = Some(&userinfo[..colon]);
                url.pass = Some(&userinfo[colon + 1..]);
            }
            None => url.user = Some(userinfo),
        }
        start += at + 1;
    }

    let mut host_end = end;
    let bracketed = start < length && value[start] == b'[' && end > 0 && value[end - 1] == b']';
    if !bracketed && let Some(colon) = value[start..end].iter().rposition(|&byte| byte == b':') {
        host_end = start + colon;
        if !has_port {
            let digits = &value[host_end + 1..end];
            if digits.len() > 5 {
                return None;
            }
            if !digits.is_empty() {
                let port: u32 = std::str::from_utf8(digits).ok()?.parse().ok()?;
                if port > 65535 {
                    return None;
                }
            }
        }
    }
    if host_end <= start {
        return None;
    }
    url.host = Some(&value[start..host_end]);
    Some(url)
}

/// php-src's `_php_filter_validate_domain` with `FILTER_FLAG_HOSTNAME`.
fn is_valid_hostname(host: &[u8]) -> bool {
    let host = host.strip_suffix(b".").unwrap_or(host);
    if host.is_empty() || host.len() > 253 || !host[0].is_ascii_alphanumeric() {
        return false;
    }
    let mut label = 1;
    for (index, &byte) in host.iter().enumerate() {
        let last = index == host.len() - 1;
        if byte == b'.' {
            if last
                || host[index + 1] == b'.'
                || !host[index - 1].is_ascii_alphanumeric()
                || !host[index + 1].is_ascii_alphanumeric()
            {
                return false;
            }
            label = 1;
            continue;
        }
        if label > 63 || !byte.is_ascii_alphanumeric() && (byte != b'-' || last) {
            return false;
        }
        label += 1;
    }
    true
}

/// php-src's `is_userinfo_valid`.
fn is_valid_userinfo(value: &[u8]) -> bool {
    let mut index = 0;
    while index < value.len() {
        let byte = value[index];
        if byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:".contains(&byte) {
            index += 1;
        } else if byte == b'%'
            && index + 2 < value.len()
            && value[index + 1].is_ascii_hexdigit()
            && value[index + 2].is_ascii_hexdigit()
        {
            index += 3;
        } else {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_entity_decode_follows_php() {
        let decode = |value: &str| String::from_utf8(php_html_entity_decode(value.as_bytes())).unwrap();

        assert_eq!(decode("&lt;a&gt; &amp;amp; &#106;&#x41; &apos;"), "<a> &amp; jA '");
        assert_eq!(
            decode("&lt &#0; &#13; &#x110000; &unknown; &#65"),
            "&lt &#0; &#13; &#x110000; &unknown; &#65"
        );
        assert_eq!(decode("&&amp;"), "&&");
    }

    #[test]
    fn rawurldecode_decodes_until_stable() {
        let decode = |value: &str| String::from_utf8(rawurldecode(value.as_bytes())).unwrap();

        assert_eq!(decode("%253Cscript%253E"), "<script>");
        assert_eq!(decode("&#x6A;ava%u0073cript"), "javascript");
        assert_eq!(decode("a+b%20c"), "a+b c");
        assert_eq!(decode("\\u003cscript"), "<script");
        assert_eq!(decode("%FF"), "ÿ");
    }

    #[test]
    fn base64_round_trips() {
        assert_eq!(base64_decode_strict("AGEAbAB"), Some(b"\0a\0l\0".to_vec()));
        assert_eq!(base64_encode_unpadded(b"\0a\0l\0"), "AGEAbAA");
        assert_eq!(base64_decode_strict("abcde"), None);
    }

    #[test]
    fn control_characters_are_the_only_invisible_characters_removed() {
        for text in [
            "Tom & Jerry",
            "日本語",
            "👨‍👩‍👧‍👦",
            "tab\there",
            "line\nbreak",
            "zero\u{200b}width",
            "100%",
            "50%2F50",
        ] {
            assert_eq!(remove_invisible_characters(text, true, true), text);
        }
        // URL-encoded control characters go too, so `%1F` in text is removed.
        assert_eq!(remove_invisible_characters("a\u{7}b%00c%1Fd", true, true), "abcd");
    }
}
