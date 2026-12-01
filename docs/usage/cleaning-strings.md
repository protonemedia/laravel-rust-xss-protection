---
title: Cleaning Strings Directly
description: Run the XSS cleaner on a string without the middleware, such as for imports or queued jobs, in Laravel PHP and Laravel Rust.
---

# Cleaning Strings Directly

## Cleaning a String {#cleaning-a-string}

The middleware cleans request input. To clean a string from somewhere else, such as an import or a queued job, you may run the cleaner yourself. On Laravel PHP, the cleaner is voku's `AntiXSS` class. On Laravel Rust, it's the crate's `AntiXss` type:

::: code-group

```php [Laravel PHP]
use voku\helper\AntiXSS;

$antiXss = new AntiXSS;

$output = $antiXss->xss_clean("Hello <script>alert('hi')</script>world");

$antiXss->isXssFound(); // true
$output;                // "Hello world"
```

```rust [Laravel Rust]
use xss_protection::AntiXss;

let anti_xss = AntiXss::new();
let output = anti_xss.clean("Hello <script>alert('hi')</script>world");

assert!(anti_xss.is_xss("Hello <script>alert('hi')</script>world"));
assert_eq!(output, "Hello world");
```

:::

Both instances start with the cleaner's defaults, and a string without XSS comes back byte for byte. On Laravel PHP, `isXssFound` reports on the last string the instance cleaned. On Laravel Rust, `is_xss` checks the string you give it.

On Laravel Rust, you may also call the `xss_protection::clean` function. Inside a running application, it uses the evil attributes, evil tags, and replacement of the [configuration](/configuration/anti-xss-options). Outside one, or without the configuration section, it uses the defaults.

## Configuring the Cleaner {#configuring-the-cleaner}

The cleaner takes the same settings as the [anti-XSS options](/configuration/anti-xss-options). On Laravel PHP, call voku's `addEvilAttributes`, `addEvilHtmlTags`, and `setReplacement` methods. On Laravel Rust, call the `evil_attributes`, `evil_tags`, and `replacement` methods:

::: code-group

```php [Laravel PHP]
use voku\helper\AntiXSS;

$antiXss = (new AntiXSS)
    ->addEvilAttributes(['href'])
    ->addEvilHtmlTags(['video'])
    ->setReplacement('*redacted*');

$antiXss->xss_clean('<a href="/">x</a>'); // '<a *redacted*>x</a>'
```

```rust [Laravel Rust]
use xss_protection::AntiXss;

let anti_xss = AntiXss::new()
    .evil_attributes(["href"])
    .evil_tags(["video"])
    .replacement("*redacted*");

assert_eq!(anti_xss.clean("<a href=\"/\">x</a>"), "<a *redacted*>x</a>");
```

:::

You may also leave entries of the cleaner's own lists alone, such as `style` for rich text that keeps its colors. On Laravel PHP, call voku's `removeEvilAttributes` and `removeEvilHtmlTags` methods. On Laravel Rust, call the `without_evil_attributes` and `without_evil_tags` methods.

For a database that stores `utf8` rather than `utf8mb4`, the cleaner may also remove emoji and other characters outside the Basic Multilingual Plane from strings that hold XSS. On Laravel PHP, call voku's `setStripe4byteChars` method with `true`. On Laravel Rust, call the `strip_4byte_chars` method.

## Stripping Template Echoes {#stripping-template-echoes}

The cleaner doesn't strip [template echoes](/configuration/template-echoes). On Laravel Rust, you may strip them with the `TemplateTags` type, which the middleware uses too:

```rust
use xss_protection::TemplateTags;

let tags = TemplateTags::default();

assert_eq!(tags.clean("Hi {{ user.name }}!"), "Hi !");
```

The `clean` method returns the stripped string. The middleware then turns a changed field into `null`, unless complete replacement is off. On Laravel PHP, the middleware strips echoes with the package's `ProtoneMedia\LaravelXssProtection\Cleaners\BladeEchoes` class.
