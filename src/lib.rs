//! XSS Protection for Laravel Rust removes cross-site scripting from request input.
//!
//! - [`XssCleanInput`] is the middleware. Attach it to the routes that handle forms, or to every
//!   request.
//! - [`XssProtection`] is its config section, which [`XssProtectionServiceProvider`] reads from
//!   the environment.
//! - [`AntiXss`] is the cleaner, which follows the rules of
//!   [voku/anti-xss](https://github.com/voku/anti-xss). [`clean`] runs it on any string.
//! - [`TemplateTags`] strips configured template tags such as `{{ name }}`.
//! - [`MaliciousInputFound`] is the event the middleware may dispatch.
//!
//! MiniJinja HTML views and ordinary text interpolation in Vue and React escape values by
//! default. Input cleaning can also protect data passed to `Html::raw`, `v-html` or
//! `dangerouslySetInnerHTML`, or reused in emails and exports.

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

/// Removes cross-site scripting from a string, such as a field of an import or a queued job.
///
/// Inside a running application, the cleaner uses the evil attributes, evil tags, and replacement
/// of the [`XssProtection`] section. Outside one, or without the section, it uses
/// [`AntiXss::new`]. With the defaults, benign text comes back unchanged.
///
/// ```
/// assert_eq!(xss_protection::clean("Hello <script>alert('hi')</script>world"), "Hello world");
/// assert_eq!(xss_protection::clean("Tom & Jerry"), "Tom & Jerry");
/// ```
#[must_use]
pub fn clean(input: &str) -> String {
    let anti_xss = laravel::context::Context::current()
        .and_then(|_| laravel::config().get::<XssProtection>().map(XssProtection::anti_xss))
        .unwrap_or_default();

    anti_xss.clean(input)
}
