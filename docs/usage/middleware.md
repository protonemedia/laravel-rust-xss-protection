---
title: Middleware
description: Add the XssCleanInput middleware to the routes that handle forms, or register it for every request, in Laravel PHP or Laravel Rust.
---

# Middleware

## Registering the Middleware

The `XssCleanInput` middleware cleans the input of every request it runs on. You may attach it to a single route, or register it for every request your application receives.

### Route Middleware

You may use the `XssCleanInput` middleware in the route that handles the form submission:

::: code-group

```php [Laravel PHP]
use App\Http\Controllers\CreateAccountController;
use Illuminate\Support\Facades\Route;
use ProtoneMedia\LaravelXssProtection\Middleware\XssCleanInput;

Route::post('/account', CreateAccountController::class)->middleware(XssCleanInput::class);
```

```rust [Laravel Rust]
// src/routes/web.rs
use laravel::routing::Router;
use xss_protection::XssCleanInput;

use crate::http::accounts;

pub fn routes(route: &mut Router) {
    route.post("/account", accounts::store).middleware(XssCleanInput::new());
}
```

:::

The PHP route assumes an invokable `CreateAccountController`. The Rust route assumes a `store` handler in `src/http/accounts.rs`, with `pub mod accounts;` in `src/http/mod.rs`. Laravel Rust attaches middleware by value, so `XssCleanInput::new()` is also where you [skip keys](/usage/skipping) or override an [option](/installation#options-for-one-registration) for this route.

### Global Middleware

An application with many forms may register the middleware for every request instead. On Laravel PHP, append it in `bootstrap/app.php`. On Laravel Rust, append it in `src/app.rs`:

::: code-group

```php [Laravel PHP]
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Middleware;
use ProtoneMedia\LaravelXssProtection\Middleware\XssCleanInput;

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function (Middleware $middleware) {
        $middleware->append(XssCleanInput::class);
    })
    ->create();
```

```rust [Laravel Rust]
// src/app.rs
use laravel::Application;
use xss_protection::XssCleanInput;

Application::configure().with_middleware(|middleware, _| {
    middleware.append(XssCleanInput::new());
})
```

:::

An application with an `app/Http/Kernel.php` file appends the middleware class to its `$middleware` array instead.

On Laravel Rust, you may also add the middleware to the `web` or `api` group with `middleware.web(|web| { web.append(XssCleanInput::new()); })`. Your `with_middleware` callback runs after every package's, so you may replace an existing global or group registration with one that's configured differently:

```rust
// src/app.rs
use laravel::Application;
use xss_protection::XssCleanInput;

Application::configure().with_middleware(|middleware, _| {
    middleware.replace(XssCleanInput::except(["bio"]));
})
```

To take the registration out instead, call `middleware.remove::<XssCleanInput>()` in the same callback.

## What the Middleware Cleans

The middleware cleans every string in the input, including strings in arrays and nested objects. Booleans, numbers, and `null` are left alone. On Laravel Rust, the input must be an object, such as a form or a JSON object, so a JSON body that's a list or a single value isn't cleaned.

A string that holds XSS becomes `null`. The middleware also strips [template echoes](/configuration/template-echoes) and removes control characters, such as NUL or its encoded form `%00`. Any of these changes makes the whole field `null`. To keep the cleaned string instead, turn off [complete replacement](/configuration/replacing-malicious-input).

On Laravel PHP, the password fields are cleaned like any other field. On Laravel Rust, the top-level `password`, `password_confirmation`, and `current_password` fields are left alone. A nested field such as `account.password` is cleaned on both. The [skipping](/usage/skipping) page shows how to leave other fields alone.

::: warning Text that looks like a tag
The cleaner treats a `<` followed by a letter, and some other characters, as the start of a tag. Text such as `a<b`, `Option<&str>`, `a < b & c`, or `<?php` counts as XSS on both frameworks, and becomes `null`. Plain text such as `a < b`, `5 > 3`, and `Tom & Jerry` is left alone. You may [skip](/usage/skipping) fields that hold code or similar text.
:::

### Reading the Body

On Laravel PHP, the middleware cleans the query string and the form or JSON input before it passes the request on.

On Laravel Rust, the middleware cleans the input as it's read, as the framework's `TrimStrings` middleware does. Input that's already loaded is cleaned right away, and the query string and body are cleaned once they're read. The middleware reads the body before your handler only to [terminate the request](/configuration/terminating-the-request), [dispatch the event](/configuration/events), run a [`skip_key_when`](/usage/skipping#skipping-keys) callback, or [look for uploads](/configuration/file-uploads) that aren't allowed. A global middleware that reads the body does so under the global body limits, before a route's own `LimitUploads` or `LimitBody` middleware applies.
