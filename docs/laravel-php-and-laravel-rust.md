---
title: Laravel PHP and Laravel Rust
description: Compare setup, syntax, behavior, defaults, and features of Laravel XSS Protection in Laravel PHP and Laravel Rust.
---

# Laravel PHP and Laravel Rust

Laravel XSS Protection supports Laravel PHP and Laravel Rust, and both clean input with the rules of voku/anti-xss. The table shows where setup, syntax, and behavior differ.

| Area | Laravel PHP | Laravel Rust |
| --- | --- | --- |
| [Release status](/requirements#beta) | Stable, at version 1.x. | Beta, at version 0.2.0-beta.1. The API may change in any 0.x release. |
| [Installation](/installation) | `composer require protonemedia/laravel-xss-protection`. Laravel discovers the service provider. | `cargo add laravel-xss-protection@0.2.0-beta.1`, and register `XssProtectionServiceProvider` in `src/app.rs`. |
| [Configuration](/installation#configuration) | The `config/xss-protection.php` file, with the package's defaults until you publish and edit it. | The `XssProtection` section, changed in `with_config` or with `XSS_PROTECTION_*` environment variables. Builder methods on the middleware override it for one registration. |
| [Registering](/usage/middleware) | `->middleware(XssCleanInput::class)` on a route, or the global middleware. | `.middleware(XssCleanInput::new())` on a route, or `middleware.append` in `with_middleware`. `replace` and `remove` change a registration later. |
| [Skipping requests and keys](/usage/skipping) | The static `skipWhen` and `skipKeyWhen` callbacks apply to every instance. A subclass lists keys in `$exceptKeys`. | The `skip_when` and `skip_key_when` callbacks apply to their registration. The `except` constructor lists keys. |
| [Password fields](/usage/skipping#password-fields) | Cleaned like any other field, unless skipped. | The top-level `password`, `password_confirmation`, and `current_password` fields are always left alone. |
| [The cleaner](/usage/cleaning-strings) | voku's `AntiXSS` class. | The `clean` function, which cleans a string as the middleware cleans a field, and the `AntiXss` type. |
| [File uploads](/configuration/file-uploads) | With uploads disallowed, a file in the input the middleware cleans becomes `null`. Uploads in Laravel's file bag reach the controller. | With uploads disallowed, a file in the multipart body gets the request rejected with `403 Forbidden` and the message "File uploads are not allowed.". The check reads at most 16 MiB of the body. |
| [Template echoes](/configuration/template-echoes) | Strips Blade's <code v-pre>{{ }}</code>, <code v-pre>{!! !!}</code>, and <code v-pre>{{{ }}}</code>: the first match of the first pair that matches, and every copy of it. The option is `allow_blade_echoes`. | Strips MiniJinja's <code v-pre>{{ }}</code>, <code v-pre>{% %}</code>, and <code v-pre>{# #}</code>: every match, until none are left. `TemplateTags::blade()` strips Blade's pairs instead. The option is `allow_template_tags`. |
| [Replacing input](/configuration/replacing-malicious-input) | `null`, or the cleaned string. | `null`, or the cleaned string. |
| [Terminating](/configuration/terminating-the-request) | Throws an `HttpException` with status 403 and the message "Malicious input found.". | Fails with a `403` error and the message "Malicious input found.". |
| [Events](/configuration/events) | `MaliciousInputFound` holds the sanitized keys, a clone of the request before cleaning, and the request after cleaning. | `MaliciousInputFound` holds the sanitized keys, the input before and after cleaning without files, and the method, path, and IP address. It's queueable. |
| [Anti-XSS options](/configuration/anti-xss-options) | `evil.attributes`, `evil.tags`, and `replacement`. A flat `evil` list holds attributes. Names are used in patterns as they are. | `evil_attributes`, `evil_tags`, and `replacement`. Names are escaped, and the replacement is inserted as it is. |
| [Reading the body](/usage/middleware#reading-the-body) | Cleans the query string and the form or JSON input before passing the request on. | Cleans the input as it's read. Reads the body early only to terminate, dispatch the event, run `skip_key_when`, or look for uploads. |
| Very large input | The regular expression engine may give up on very large input. voku/anti-xss then falls back to simpler patterns, or encodes the input as plain text and reports it as XSS. | The regular expression engine doesn't give up. Removing evil attributes switches to voku/anti-xss's fallback patterns after 32 passes. |
| [Testing](/testing) | `composer test` runs the package's Pest tests. | `cargo test` runs the package's tests. |

Each page also notes these differences next to the example they affect.
