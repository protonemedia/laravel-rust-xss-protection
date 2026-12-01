---
title: Template Echoes
description: Strip Blade echo statements and MiniJinja template tags from request input, or allow them, in Laravel PHP and Laravel Rust.
---

# Template Echoes

## Allowing Template Echoes {#allowing-template-echoes}

By default, the middleware strips [Blade echo statements](https://laravel.com/docs/blade#displaying-data) like <code v-pre>{{ $name }}</code>, <code v-pre>{{{ $name }}}</code>, and <code v-pre>{!! $name !!}</code> from input. You may allow echo statements by setting the `middleware.allow_blade_echoes` configuration key on Laravel PHP, or the `allow_template_tags` option on Laravel Rust, to `true`:

::: code-group

```php [Laravel PHP]
// config/xss-protection.php

return [
    // ...

    'middleware' => [
        'allow_file_uploads' => true,

        'allow_blade_echoes' => true,

        'completely_replace_malicious_input' => true,

        'terminate_request_on_malicious_input' => false,

        'dispatch_event_on_malicious_input' => false,
    ],

    // ...
];
```

```rust [Laravel Rust]
// src/app.rs
use laravel::Application;
use xss_protection::XssProtection;

Application::configure().with_config(|config, _| {
    config.section_mut::<XssProtection>().allow_template_tags = true;
})
```

:::

On Laravel Rust, you may also set the `XSS_PROTECTION_ALLOW_TEMPLATE_TAGS` environment variable to `true`, or allow template tags for a single registration with `XssCleanInput::new().allow_template_tags(true)`.

## Which Tags Are Stripped

Each framework strips the tags of its own template engine by default. Laravel PHP renders Blade, so the package strips Blade's <code v-pre>{{ }}</code>, <code v-pre>{!! !!}</code>, and <code v-pre>{{{ }}}</code>. Laravel Rust renders MiniJinja, so the package strips MiniJinja's <code v-pre>{{ }}</code>, <code v-pre>{% %}</code>, and <code v-pre>{# #}</code>, plus Blade's <code v-pre>{!! !!}</code> and <code v-pre>{{{ }}}</code> for data that a Blade application renders too.

You may change the tag pairs. On Laravel Rust, `TemplateTags::blade()` holds Blade's pairs, `TemplateTags::jinja()` holds MiniJinja's, and `TemplateTags::new` takes pairs of your own. With these settings, both frameworks strip Blade's three pairs:

::: code-group

```php [Laravel PHP]
// config/xss-protection.php

return [
    'blade_echo_tags' => [
        ['{!!', '!!}'],
        ['{{', '}}'],
        ['{{{', '}}}'],
    ],

    // ...
];
```

```rust [Laravel Rust]
// src/app.rs
use laravel::Application;
use xss_protection::{TemplateTags, XssProtection};

Application::configure().with_config(|config, _| {
    config.section_mut::<XssProtection>().template_tags = TemplateTags::blade();
})
```

:::

Longer tags are matched first, so <code v-pre>{{{ $name }}}</code> is removed whole. A newline right after a tag is removed with it, and so is the `@` of Blade's escaped <code v-pre>@{{ $name }}</code>.

### How Many Matches Are Stripped {#how-many-matches-are-stripped}

The frameworks differ in how many tags they strip from one string. The middleware turns a changed field into `null`, so these results show what a handler receives with [complete replacement](/configuration/replacing-malicious-input) turned off.

On Laravel PHP, the middleware removes the first match of the first tag pair that matches, along with every copy of that exact text. The string <code v-pre>{{ $a }} and {{ $b }}</code> becomes <code v-pre>" and {{ $b }}"</code>. On Laravel Rust, the middleware removes every tag of every pair, until none are left. The same string becomes `" and "`.
