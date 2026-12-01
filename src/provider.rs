//! The service provider.

use laravel::config::{Config, Env};
use laravel::foundation::ServiceProvider;

/// Registers the [`XssProtection`](crate::XssProtection) config section, read from the
/// `XSS_PROTECTION_*` environment variables.
///
/// The provider doesn't register the middleware. Add [`XssCleanInput`](crate::XssCleanInput) to
/// the routes or the global middleware that need it.
///
/// Add `with_providers` to the existing builder in `src/app.rs`.
///
/// ```
/// use laravel::Application;
/// use laravel::foundation::ApplicationBuilder;
///
/// pub fn configure() -> ApplicationBuilder {
///     Application::configure().with_providers(|providers| {
///         providers.add(xss_protection::XssProtectionServiceProvider);
///     })
/// }
/// ```
#[derive(Debug, Clone, Copy, Default)]
pub struct XssProtectionServiceProvider;

impl ServiceProvider for XssProtectionServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }
}
