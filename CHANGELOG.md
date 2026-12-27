# Changelog

All notable changes to `laravel-xss-protection` will be documented in this file.

## Unreleased

## 0.4.0-beta.1 - 2026-12-27

- Require Laravel Rust 0.7. Applications on Laravel Rust 0.5 should stay on 0.3.0-beta.1, and applications on Laravel Rust 0.6 should upgrade to 0.7.

## 0.3.0-beta.1 - 2026-12-22

- Require Laravel Rust 0.5. Applications on Laravel Rust 0.3 should stay on 0.2.0-beta.2.
- Log a warning the first time a registration of `XssCleanInput` runs on a request that an earlier registration already cleaned, such as a route's own registration after a global or group one. The docs show how to give a route its own settings with `without_middleware::<XssCleanInput>()`.

## 0.2.0-beta.2 - 2026-12-11

- Follow the cleaning rules of voku/anti-xss 4.1.50, which Laravel PHP requires since 1.13.0. The cleaner removes every `on...` event handler attribute, also events that aren't on voku's list, treats namespaced tags such as `<x:script>` as scripts, reports ISO-2022-JP escape sequences, and leaves text such as `a < b` before a line break and `JavaScript: The Good Parts` alone.

## 0.2.0-beta.1 - 2026-12-11

- Require Laravel Rust 0.3. Applications on Laravel Rust 0.1 should stay on 0.1.0-beta.5.

## 0.1.0-beta.5 - 2026-12-02

- Name `protonemedia/laravel-xss-protection` in the crate description. The middleware behaves as in 0.1.0-beta.4.

## 0.1.0-beta.4 - 2026-12-02

- Reject a request with disallowed uploads with the message "File uploads are not allowed." instead of "Malicious input found.". A request that is terminated because it holds XSS keeps "Malicious input found.".

## 0.1.0-beta.3 - 2026-12-02

- Strip only MiniJinja's `{{ }}`, `{% %}`, and `{# #}` with the default `TemplateTags`, as Laravel Rust doesn't render Blade. Blade's `{!! !!}` now stays in input. Use `TemplateTags::blade()` to strip Blade's echoes.

## 0.1.0-beta.2 - 2026-12-02

- Redact the top-level `password`, `password_confirmation`, and `current_password` values in the `Debug` output of `MaliciousInputFound`. The event's fields still hold them.

## 0.1.0-beta.1 - 2026-12-01

The first beta of XSS Protection for Laravel Rust. Releases before 1.0 may include breaking changes to its API.

* Clean query, form, JSON, and multipart input with the `XssCleanInput` middleware, on a route or on every request, using the cleaning rules of voku/anti-xss.
* Skip requests with `skip_when`, and skip keys with the `except` constructor or `skip_key_when`. The top-level password fields are always left alone.
* Replace malicious input with `null` or with the cleaned string, terminate the request with a `403`, or dispatch the queueable `MaliciousInputFound` event.
* Disallow file uploads.
* Strip MiniJinja and Blade template tags from input, or configure your own pairs with `TemplateTags`.
* Configure everything in the `XssProtection` section or with `XSS_PROTECTION_*` environment variables, and override the options for one registration.
* Clean any string as the middleware cleans a field with `xss_protection::clean`, or build a cleaner with settings of its own with `AntiXss`.
