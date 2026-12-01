---
title: Cleaning Strings Directly
description: Run the XSS cleaner on a string without the middleware, such as for imports or queued jobs, in Laravel PHP and Laravel Rust.
---

# Cleaning Strings Directly

## Cleaning a String {#cleaning-a-string}

The middleware cleans request input. To clean a string from somewhere else, such as an import or a queued job, you may clean it yourself. On Laravel PHP, run voku's `AntiXSS` class. On Laravel Rust, call the `xss_protection::clean` function:

::: code-group

```php [Laravel PHP]
use voku\helper\AntiXSS;

$antiXss = new AntiXSS;

$output = $antiXss->xss_clean("Hello <script>alert('hi')</script>world");

$antiXss->isXssFound(); // true
$output;                // "Hello world"
```

```rust [Laravel Rust]
let input = "Hello <script>alert('hi')</script>world";
let output = xss_protection::clean(input);

assert_ne!(output, input);
assert_eq!(output, "Hello world");
```

:::

A string without XSS comes back byte for byte. On Laravel PHP, `isXssFound` reports whether the last string the instance cleaned held XSS. On Laravel Rust, a string that `clean` changed held something the middleware would have cleaned.

On Laravel Rust, the `clean` function cleans a string as the middleware cleans a field. It also removes invisible control characters, and it strips [template echoes](/configuration/template-echoes) unless your configuration allows them. Inside a running application, it uses your [configuration](/configuration/anti-xss-options). Outside one, it uses the defaults.

## Configuring the Cleaner {#configuring-the-cleaner}

You may also build a cleaner with settings of its own. It takes the same settings as the [anti-XSS options](/configuration/anti-xss-options). On Laravel PHP, call voku's `addEvilAttributes`, `addEvilHtmlTags`, and `setReplacement` methods. On Laravel Rust, create an `AntiXss` instance and call its `evil_attributes`, `evil_tags`, and `replacement` methods:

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

On Laravel Rust, the `AntiXss` type runs only the cleaner, so it leaves template echoes and control characters alone. Its `is_xss` method checks whether a string holds XSS.

You may also leave entries of the cleaner's own lists alone, such as `style` for rich text that keeps its colors. On Laravel PHP, call voku's `removeEvilAttributes` and `removeEvilHtmlTags` methods. On Laravel Rust, call the `without_evil_attributes` and `without_evil_tags` methods.

For a database that stores `utf8` rather than `utf8mb4`, the cleaner may also remove emoji and other characters outside the Basic Multilingual Plane from strings that hold XSS. On Laravel PHP, call voku's `setStripe4byteChars` method with `true`. On Laravel Rust, call the `strip_4byte_chars` method.

## Stripping Template Echoes {#stripping-template-echoes}

On Laravel Rust, the `clean` function already strips [template echoes](/configuration/template-echoes). To strip only the echoes, you may use the `TemplateTags` type, which the middleware uses too:

```rust
use xss_protection::TemplateTags;

let tags = TemplateTags::default();

assert_eq!(tags.clean("Hi {{ user.name }}!"), "Hi !");
```

The `clean` method returns the stripped string. The middleware then turns a changed field into `null`, unless complete replacement is off. On Laravel PHP, the middleware strips echoes with the package's `ProtoneMedia\LaravelXssProtection\Cleaners\BladeEchoes` class.
