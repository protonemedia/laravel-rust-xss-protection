//! Strip configured template tags from input.

use std::fmt;

use regex::Regex;

/// Strips template tags, such as `{{ name }}` or `{% if admin %}`, from strings.
///
/// The default tags are MiniJinja's `{{ }}`, `{% %}`, and `{# #}`. [`TemplateTags::blade`] holds
/// Blade's echoes, for data that a Laravel PHP application renders too.
///
/// Every match of every pair is removed, again until none are left, so removing one tag can't
/// leave another one behind, as `{{# x #}# y #}` would:
///
/// ```
/// use xss_protection::TemplateTags;
///
/// let tags = TemplateTags::default();
///
/// assert_eq!(tags.clean("Hi {{ user.name }}, {% if admin %}welcome{% endif %}"), "Hi , welcome");
/// assert_eq!(tags.clean("{# note #}Hello"), "Hello");
/// assert_eq!(tags.clean("a { b } c"), "a { b } c");
/// ```
#[derive(Clone)]
pub struct TemplateTags {
    pairs: Vec<(String, String)>,
    patterns: Vec<Regex>,
}

impl TemplateTags {
    /// Strip these opening and closing tag pairs. Longer tags are matched first, so `{{{ x }}}`
    /// is removed whole rather than as `{{ x }}` plus braces.
    #[must_use]
    pub fn new<I, O, C>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (O, C)>,
        O: Into<String>,
        C: Into<String>,
    {
        let mut pairs: Vec<(String, String)> = pairs
            .into_iter()
            .map(|(open, close)| (open.into(), close.into()))
            .filter(|(open, close)| !open.is_empty() && !close.is_empty())
            .collect();
        // PHP sorts its patterns by length, longest first, keeping the order of equal lengths.
        pairs.sort_by_key(|(open, close)| std::cmp::Reverse(open.len() + close.len()));

        // `/(@)?OPEN\s*(.+?)\s*CLOSE(\r?\n)?/s`, as Blade compiles echoes.
        let patterns = pairs
            .iter()
            .map(|(open, close)| {
                Regex::new(&format!(
                    r"(?s)(@)?{}\s*(.+?)\s*{}(\r?\n)?",
                    regex::escape(open),
                    regex::escape(close)
                ))
                .expect("escaped tags make a valid pattern")
            })
            .collect();

        Self { pairs, patterns }
    }

    /// MiniJinja's tags: `{{ }}`, `{% %}` and `{# #}`.
    #[must_use]
    pub fn jinja() -> Self {
        Self::new(JINJA)
    }

    /// Blade's echoes: `{!! !!}`, `{{ }}` and `{{{ }}}`.
    #[must_use]
    pub fn blade() -> Self {
        Self::new(BLADE)
    }

    /// The tag pairs, longest first.
    #[must_use]
    pub fn pairs(&self) -> &[(String, String)] {
        &self.pairs
    }

    /// Remove every template tag from the string.
    #[must_use]
    pub fn clean(&self, value: &str) -> String {
        let mut value = value.to_owned();
        loop {
            let mut changed = false;
            for pattern in &self.patterns {
                if pattern.is_match(&value) {
                    value = pattern.replace_all(&value, "").into_owned();
                    changed = true;
                }
            }
            if !changed {
                return value;
            }
        }
    }
}

const JINJA: [(&str, &str); 3] = [("{{", "}}"), ("{%", "%}"), ("{#", "#}")];
const BLADE: [(&str, &str); 3] = [("{!!", "!!}"), ("{{", "}}"), ("{{{", "}}}")];

impl Default for TemplateTags {
    /// MiniJinja's tags, as [`TemplateTags::jinja`] holds them.
    fn default() -> Self {
        Self::jinja()
    }
}

impl fmt::Debug for TemplateTags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("TemplateTags").field(&self.pairs).finish()
    }
}

impl PartialEq for TemplateTags {
    fn eq(&self, other: &Self) -> bool {
        self.pairs == other.pairs
    }
}

impl Eq for TemplateTags {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_each_kind_of_tag() {
        let tags = TemplateTags::default();

        assert_eq!(tags.clean("{{ $test }}"), "");
        assert_eq!(tags.clean("d{{ $test }}"), "d");
        assert_eq!(tags.clean("{%- for x in y -%}{{ x }}{% endfor %}"), "");
        assert_eq!(tags.clean("{# comment #}text"), "text");
        assert_eq!(tags.clean("@{{ escaped }}\nnext"), "next");
    }

    #[test]
    fn the_defaults_are_minijinjas_tags() {
        assert_eq!(TemplateTags::default(), TemplateTags::jinja());
        // Blade's raw echo isn't MiniJinja syntax, so it stays.
        assert_eq!(TemplateTags::default().clean("{!! $test !!}"), "{!! $test !!}");
    }

    #[test]
    fn blade_tags_strip_blades_echoes() {
        let tags = TemplateTags::blade();

        assert_eq!(tags.clean("{!! $test !!}"), "");
        assert_eq!(tags.clean("{{{ $test }}}"), "");
        assert_eq!(tags.clean("e{!! $test !!}"), "e");
    }

    #[test]
    fn strips_every_match_and_nested_tags() {
        let tags = TemplateTags::jinja();

        assert_eq!(tags.clean("a {{ b }} c {{ d }} e"), "a  c  e");
        // Removing `{# x #}` reassembles `{# y #}`, which goes too.
        assert_eq!(tags.clean("{{# x #}# y #}"), "");
        // A lazy match ends at the first `}}`, so the outer closing tag stays, harmlessly.
        assert_eq!(tags.clean("{{ {{ x }} }}"), " }}");
    }

    #[test]
    fn leaves_other_braces_alone() {
        let tags = TemplateTags::default();

        for text in [
            "{}",
            "{{}}",
            "{ x }",
            "fn main() { println!(\"{}\", 1); }",
            "{\"json\": true}",
            "50% off",
            "#tag",
        ] {
            assert_eq!(tags.clean(text), text);
        }
    }

    #[test]
    fn longer_tags_are_matched_first() {
        let tags = TemplateTags::blade();

        assert_eq!(tags.pairs()[0].0.len(), 3);
        assert_eq!(tags.pairs().last().unwrap(), &("{{".to_owned(), "}}".to_owned()));
    }
}
