# XSS Protection for Laravel Rust

> [!WARNING]
> XSS Protection for Laravel Rust is in beta, like Laravel Rust itself. Its API and behavior may change in any 0.x release, so pin an exact version and test your application before you upgrade.

XSS Protection for Laravel Rust is middleware that protects your application against cross-site scripting (XSS). It sanitizes request input with the cleaning rules of voku/anti-xss, and it strips template tags such as `{{ name }}` from input as well.

The package supports Laravel PHP, Laravel Rust, and Laravel Go. This repository holds the Laravel Rust crate, `laravel-xss-protection`. The Laravel PHP package is [`protonemedia/laravel-xss-protection`](https://github.com/protonemedia/laravel-xss-protection), which also holds the docs, and the Laravel Go module is [`protonemedia/laravel-go-xss-protection`](https://github.com/protonemedia/laravel-go-xss-protection).

You may find the documentation at [https://protone.media/open-source-docs/laravel-xss-protection](https://protone.media/open-source-docs/laravel-xss-protection).

## Installation

```bash
cargo add laravel-xss-protection@0.2.0-beta.2
```

The package requires Rust 1.99 or higher and Laravel Rust 0.3. Its library is named `xss_protection`. Register the `XssProtectionServiceProvider` and add the `XssCleanInput` middleware as the [installation guide](https://protone.media/open-source-docs/laravel-xss-protection/installation) describes.

## Sponsor Us

[<img src="https://inertiaui.com/visit-card.jpg" />](https://inertiaui.com/inertia-table?utm_source=github&utm_campaign=laravel-xss-protection)

❤️ We proudly support the community by developing Laravel packages and giving them away for free. Please consider [sponsoring the maintenance and development](https://github.com/sponsors/pascalbaljet) when this package saves you time or you rely on it professionally, and check out our premium package: [Inertia Table](https://inertiaui.com/inertia-table?utm_source=github&utm_campaign=laravel-xss-protection). Keeping track of issues and pull requests takes time, but we're happy to help!

## Changelog

Please see [CHANGELOG](CHANGELOG.md) for more information on what has changed recently.

## Testing

```bash
cargo test
```

## Security

Please email code@protone.media about any security-related issues instead of using the issue tracker. Please do not email any questions, open an issue if you have a question.

## Credits

- [Pascal Baljet](https://github.com/pascalbaljet)
- [All Contributors](../../contributors)

## License

The MIT License (MIT). Please see the [License File](LICENSE.md) for more information. The cleaning rules come from voku/anti-xss (MIT), which is based on CodeIgniter's (MIT).
