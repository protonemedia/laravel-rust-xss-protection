---
title: Requirements
description: The PHP and Laravel versions, and the Rust and Laravel Rust versions, that Laravel XSS Protection supports.
---

# Requirements

| | Laravel PHP | Laravel Rust |
| --- | --- | --- |
| Language | PHP 8.3 through 8.x | Rust 1.99 and higher, edition 2024 |
| Framework | Laravel 12.40 or later in 12.x, or 13.x | Laravel Rust 0.1 |
| Package | `protonemedia/laravel-xss-protection` | `laravel-xss-protection` |
| Cleaning rules | [voku/anti-xss](https://github.com/voku/anti-xss) `~4.1.42` | [voku/anti-xss](https://github.com/voku/anti-xss) 4.1.42, built into the crate |

## Release Status {#beta}

Laravel XSS Protection's two backends are at different stages, because the frameworks they run on are.

On Laravel PHP, the package is stable. It's at version 1.x and follows semantic versioning, so a minor or patch release won't break your application.

On Laravel Rust, the crate is in beta, at version 0.1.0-beta.3, like Laravel Rust itself, which is at version 0.1. Until the crate reaches 1.0, any 0.x release may change its API, its configuration, or how it cleans input. You should pin an exact version in your application's `Cargo.toml`, read the release notes, and run your tests before you upgrade:

```toml
[dependencies]
laravel-xss-protection = "=0.1.0-beta.3"
```

## Dependencies {#php-8-4-compatibility}

<a id="php-84-compatibility"></a>

On Laravel PHP, the package depends on voku/anti-xss and includes a vendored version of [voku/portable-utf8](https://github.com/voku/portable-utf8) in its `vendor-lib` directory. The bundled copy includes fixes for PHP 8.4 deprecation warnings about implicitly nullable parameters.

On Laravel Rust, the crate holds the cleaning rules and the UTF-8 helpers they use, and it has no PHP dependencies.
