//! XSS Protection for Laravel Rust removes cross-site scripting from request input.
//!
//! - [`XssCleanInput`] is the middleware. Attach it to the routes that handle forms, or to every
//!   request.
//! - [`XssProtection`] is its config section, which [`XssProtectionServiceProvider`] reads from
//!   the environment.
//! - [`AntiXss`] is the cleaner, which follows the rules of
//!   [voku/anti-xss](https://github.com/voku/anti-xss). [`clean`] cleans any string as the
//!   middleware cleans a field.
//! - [`TemplateTags`] strips configured template tags such as `{{ name }}`.
//! - [`MaliciousInputFound`] is the event the middleware may dispatch.
//!
//! MiniJinja HTML views and ordinary text interpolation in Vue and React escape values by
//! default. Input cleaning can also protect data passed to `Html::raw`, `v-html` or
//! `dangerouslySetInnerHTML`, or reused in emails and exports.
// Integration tests and build.rs share the [lints] table, so the documentation lint lives here.
#![warn(missing_docs)]

mod anti_xss;
mod config;
mod event;
mod middleware;
mod provider;
mod template_tags;

pub use crate::anti_xss::AntiXss;
pub use crate::config::XssProtection;
pub use crate::event::MaliciousInputFound;
pub use crate::middleware::XssCleanInput;
pub use crate::provider::XssProtectionServiceProvider;
pub use crate::template_tags::TemplateTags;

/// Cleans a string as [`XssCleanInput`] cleans a field, such as a field of an import or a queued
/// job.
///
/// The string loses its XSS, its invisible control characters, and its template tags, unless
/// the configuration allows them. Inside a running application, the [`XssProtection`] section
/// supplies the cleaner's settings and the template tags. Outside one, or without the section,
/// the defaults apply. Benign text comes back unchanged, so a changed string held something the
/// middleware would have cleaned.
///
/// ```
/// assert_eq!(xss_protection::clean("Hello <script>alert('hi')</script>world"), "Hello world");
/// assert_eq!(xss_protection::clean("Hi {{ name }}!"), "Hi !");
/// assert_eq!(xss_protection::clean("Tom & Jerry"), "Tom & Jerry");
/// ```
#[must_use]
pub fn clean(input: &str) -> String {
    let config = laravel::context::Context::current().map(|_| laravel::config());

    match config.as_ref().and_then(|config| config.get::<XssProtection>()) {
        Some(section) => {
            let template_tags = (!section.allow_template_tags).then_some(&section.template_tags);
            middleware::clean_string(&section.anti_xss(), template_tags, input)
        }
        None => middleware::clean_string(&AntiXss::new(), Some(&TemplateTags::default()), input),
    }
}
