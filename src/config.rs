//! The `XssProtection` configuration section.

use laravel::config::Section;

use crate::{AntiXss, TemplateTags};

/// How [`XssCleanInput`](crate::XssCleanInput) treats input, and the settings of its cleaner.
///
/// [`XssProtectionServiceProvider`](crate::XssProtectionServiceProvider) reads the section from
/// the environment. After registering the provider, pass this function to the builder's `with_config`.
///
/// ```
/// use laravel::config::{Config, Env};
/// use xss_protection::XssProtection;
///
/// fn configure(config: &mut Config, _: &Env) {
///     let xss = config.section_mut::<XssProtection>();
///
///     xss.completely_replace_malicious_input = false;
///     xss.evil_attributes = vec!["href".into()];
/// }
/// ```
///
/// Each middleware registration may override the first five fields with the builder method of
/// the same name, such as [`terminate_request_on_malicious_input`](crate::XssCleanInput::terminate_request_on_malicious_input).
#[derive(Debug, Clone, PartialEq, Eq, Section)]
pub struct XssProtection {
    /// Whether to allow uploads. The upload check rejects a detected, unskipped file with a `403`.
    #[env("XSS_PROTECTION_ALLOW_FILE_UPLOADS", default = true)]
    pub allow_file_uploads: bool,

    /// Whether template tags such as `{{ name }}` may stay in the input.
    #[env("XSS_PROTECTION_ALLOW_TEMPLATE_TAGS", default = false)]
    pub allow_template_tags: bool,

    /// Whether a changed field becomes `null`. With this off, it holds the cleaned string.
    #[env("XSS_PROTECTION_COMPLETELY_REPLACE_MALICIOUS_INPUT", default = true)]
    pub completely_replace_malicious_input: bool,

    /// Whether a request that holds XSS fails with `403 Forbidden`.
    #[env("XSS_PROTECTION_TERMINATE_REQUEST_ON_MALICIOUS_INPUT", default = false)]
    pub terminate_request_on_malicious_input: bool,

    /// Whether to dispatch [`MaliciousInputFound`](crate::MaliciousInputFound) when a request
    /// holds XSS.
    #[env("XSS_PROTECTION_DISPATCH_EVENT_ON_MALICIOUS_INPUT", default = false)]
    pub dispatch_event_on_malicious_input: bool,

    /// Attributes the cleaner removes besides its own list, such as `href`.
    #[env("XSS_PROTECTION_EVIL_ATTRIBUTES", separator = ",")]
    pub evil_attributes: Vec<String>,

    /// Tags the cleaner neutralizes besides its own list, such as `video`.
    #[env("XSS_PROTECTION_EVIL_TAGS", separator = ",")]
    pub evil_tags: Vec<String>,

    /// What the cleaner puts where it removes something. The default is an empty string.
    #[env("XSS_PROTECTION_REPLACEMENT", default = "")]
    pub replacement: String,

    /// The template tags to strip from input.
    #[section(default = TemplateTags::default())]
    pub template_tags: TemplateTags,
}

impl XssProtection {
    /// The cleaner with this section's evil attributes, evil tags, and replacement.
    pub fn anti_xss(&self) -> AntiXss {
        AntiXss::new()
            .evil_attributes(self.evil_attributes.iter().cloned())
            .evil_tags(self.evil_tags.iter().cloned())
            .replacement(self.replacement.clone())
    }
}
