//! The PHP package's `tests/MiddlewareTest.php`, ported to real requests through the middleware,
//! plus the behaviour that is new in the port.

use std::sync::{Arc, Mutex};

use laravel::event;
use laravel::foundation::ApplicationBuilder;
use laravel::http::client::Attachment;
use laravel::http::{Json, Request, UploadedFile};
use laravel::routing::Router;
use laravel::testing::prelude::*;
use laravel::validation::Valid;
use serde_json::{Map, Value, json};
use xss_protection::{MaliciousInputFound, TemplateTags, XssCleanInput, XssProtection, XssProtectionServiceProvider};

const MALICIOUS: &str = "test<script>script</script>";

/// Echo the input the handler sees, and the `search` and `page` query parameters.
async fn echo(request: Request) -> laravel::Result<Json<Value>> {
    let input: Map<String, Value> = request.parse()?;
    let query: Search = request.query().await?;
    Ok(Json(json!({ "input": input, "query": query })))
}

#[laravel::query]
#[derive(serde::Serialize)]
struct Search {
    search: Option<String>,
    page: Option<String>,
}

#[laravel::input]
#[validate(anyone)]
struct Upload {
    name: Option<String>,
    key: Option<UploadedFile>,
}

#[laravel::input]
#[validate(anyone)]
struct Review {
    #[validate(required)]
    body: String,
}

/// Report the review the handler received after validation.
async fn review(Valid(review): Valid<Review>) -> Json<Value> {
    Json(json!({ "body": review.body }))
}

/// Report the upload and the name the handler received.
async fn upload(Valid(upload): Valid<Upload>) -> Json<Value> {
    Json(json!({ "name": upload.name, "uploaded": upload.key.is_some() }))
}

fn installed(middleware: XssCleanInput) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(XssProtectionServiceProvider);
        })
        .with_routing(move |routing, _| {
            routing.routes(move |route: &mut Router| {
                route.post("/echo", echo).middleware(middleware.clone());
                route.post("/review", review).middleware(middleware.clone());
                route.post("/upload", upload).middleware(middleware);
            });
        })
}

fn app() -> Application {
    installed(XssCleanInput::new()).create()
}

fn configured(configure: impl Fn(&mut XssProtection) + Send + Sync + 'static) -> Application {
    installed(XssCleanInput::new())
        .with_config(move |config, _| configure(config.section_mut::<XssProtection>()))
        .create()
}

#[laravel::test(app = app)]
async fn a_replaced_required_field_fails_validation_as_missing(app: Application) {
    app.post("/review")
        .json(json!({ "body": MALICIOUS }))
        .await
        .assert_invalid_messages(&[("body", "required")]);

    let partly = configured(|xss| xss.completely_replace_malicious_input = false);
    partly
        .post("/review")
        .json(json!({ "body": MALICIOUS }))
        .await
        .assert_ok()
        .assert_json_path("body", "test");
}

// it('can partly replace the malicious input')
#[laravel::test]
async fn it_can_partly_replace_the_malicious_input() {
    let app = configured(|xss| xss.completely_replace_malicious_input = false);

    app.post("/echo")
        .json(json!({ "key": MALICIOUS }))
        .await
        .assert_ok()
        .assert_json_path("input.key", "test");
}

fn app_dispatching_events() -> Application {
    configured(|xss| xss.dispatch_event_on_malicious_input = true)
}

// it('can dispatch an event with the transformed keys and request')
#[laravel::test(app = app_dispatching_events)]
async fn it_can_dispatch_an_event_with_the_transformed_keys_and_request(app: Application) {
    let events = event::fake();

    app.post("/echo")
        .json(json!({ "key": MALICIOUS, "safe": "hello" }))
        .await
        .assert_ok()
        .assert_json_path("input.key", Value::Null);

    events.assert_dispatched_times::<MaliciousInputFound>(1);
    events.assert_dispatched_where::<MaliciousInputFound>(|event| {
        event.sanitized_keys == ["key"]
            && event.original_input["key"] == MALICIOUS
            && event.sanitized_input["key"] == Value::Null
            && event.sanitized_input["safe"] == "hello"
            && event.method == "POST"
            && event.path == "/echo"
    });
}

// it('can add a callback to skip a request')
#[laravel::test]
async fn it_can_add_a_callback_to_skip_a_request() {
    let app = installed(XssCleanInput::new().skip_when(|_| true)).create();

    app.post("/echo")
        .json(json!({ "key": MALICIOUS }))
        .await
        .assert_json_path("input.key", MALICIOUS);
}

// it('doesnt interfere with booleans, numbers and null values')
#[allow(clippy::approx_constant, reason = "the PHP test's value")]
#[laravel::test(app = app)]
async fn it_doesnt_interfere_with_booleans_numbers_and_null_values(app: Application) {
    app.post("/echo")
        .json(json!({ "yes": true, "no": false, "one": 1, "pi": 3.14, "null": null }))
        .await
        .assert_exact_json(json!({
            "input": { "yes": true, "no": false, "one": 1, "pi": 3.14, "null": null },
            "query": { "search": null, "page": null },
        }));
}

// it('can completely replace the malicious input')
#[laravel::test(app = app)]
async fn it_can_completely_replace_the_malicious_input(app: Application) {
    app.post("/echo")
        .json(json!({ "key": MALICIOUS }))
        .await
        .assert_json_path("input.key", Value::Null);
}

// it('can terminate the request on malicious input')
#[laravel::test]
async fn it_can_terminate_the_request_on_malicious_input() {
    let app = configured(|xss| xss.terminate_request_on_malicious_input = true);

    app.post("/echo")
        .json(json!({ "key": MALICIOUS }))
        .await
        .assert_forbidden()
        .assert_see("Malicious input found.");

    app.post("/echo").json(json!({ "key": "hello" })).await.assert_ok();
}

// it('can disallow file uploads'): on Laravel PHP, the file becomes `null`. A Laravel Rust request
// can't drop a file, so the request is rejected, and the handler never sees the file.
fn app_without_uploads() -> Application {
    configured(|xss| {
        xss.allow_file_uploads = false;
        xss.dispatch_event_on_malicious_input = true;
    })
}

#[laravel::test(app = app_without_uploads)]
async fn it_can_disallow_file_uploads(app: Application) {
    let events = event::fake();

    app.post("/echo")
        .attach("key", Attachment::fake_image("avatar.png", 10, 10))
        .form([("name", "Taylor")])
        .await
        .assert_forbidden()
        .assert_see("File uploads are not allowed.");

    events.assert_dispatched_where::<MaliciousInputFound>(|event| event.sanitized_keys == ["key"]);

    app.post("/echo")
        .attach("photos[]", Attachment::fake_image("one.png", 10, 10))
        .attach("photos[]", Attachment::fake_image("two.png", 10, 10))
        .await
        .assert_forbidden();

    events.assert_dispatched_where::<MaliciousInputFound>(|event| event.sanitized_keys == ["photos.0", "photos.1"]);

    // A form without files still goes through.
    app.post("/echo")
        .form([("name", "Taylor")])
        .await
        .assert_ok()
        .assert_json_path("input.name", "Taylor");

    // So does a file input the user left empty, which browsers send without a name or content.
    app.post("/echo")
        .attach("key", Attachment::from_data(Vec::new(), ""))
        .form([("name", "Taylor")])
        .await
        .assert_ok()
        .assert_json_path("input.name", "Taylor");
}

#[laravel::test]
async fn a_rejected_request_names_xss_before_uploads() {
    let app = configured(|xss| {
        xss.allow_file_uploads = false;
        xss.terminate_request_on_malicious_input = true;
    });

    app.post("/echo")
        .attach("key", Attachment::fake_image("avatar.png", 10, 10))
        .form([("name", "test<script>x</script>")])
        .await
        .assert_forbidden()
        .assert_see("Malicious input found.");

    app.post("/echo")
        .attach("key", Attachment::fake_image("avatar.png", 10, 10))
        .form([("name", "Taylor")])
        .await
        .assert_forbidden()
        .assert_see("File uploads are not allowed.");
}

// it('can allow file uploads')
#[laravel::test]
async fn it_can_allow_file_uploads() {
    let app = configured(|xss| xss.allow_file_uploads = true);

    app.post("/upload")
        .attach("key", Attachment::fake_image("avatar.png", 10, 10))
        .form([("name", "test<script>x</script>")])
        .await
        .assert_ok()
        .assert_json_path("uploaded", true)
        .assert_json_path("name", Value::Null);
}

// it('can skip a key'): the `$exceptKeys` subclass becomes the `except` constructor.
#[laravel::test]
async fn it_can_skip_a_key() {
    let app = installed(XssCleanInput::except(["allow", "nested.allowed"])).create();

    app.post("/echo")
        .json(json!({
            "key": MALICIOUS,
            "allow": MALICIOUS,
            "nested": { "key": MALICIOUS, "allowed": MALICIOUS },
        }))
        .await
        .assert_json_path("input.key", Value::Null)
        .assert_json_path("input.nested.key", Value::Null)
        .assert_json_path("input.allow", MALICIOUS)
        .assert_json_path("input.nested.allowed", MALICIOUS);
}

// it('can trim blade echoes')
#[laravel::test]
async fn it_can_trim_blade_echoes() {
    let app = configured(|xss| {
        xss.template_tags = TemplateTags::blade();
        xss.completely_replace_malicious_input = false;
    });

    app.post("/echo")
        .json(json!({
            "key": "test",
            "a": "{{ $test }}",
            "b": "{!! $test !!}",
            "c": "{{{ $test }}}",
            "d": "d{{ $test }}",
            "e": "e{!! $test !!}",
            "f": "f{{{ $test }}}",
        }))
        .await
        .assert_json(json!({
            "input": { "key": "test", "a": "", "b": "", "c": "", "d": "d", "e": "e", "f": "f" },
        }));
}

// it('can skip a key by a callback')
#[laravel::test]
async fn it_can_skip_a_key_by_a_callback() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&seen);
    let middleware = XssCleanInput::new().skip_key_when(move |key, value, request| {
        recorded
            .lock()
            .unwrap()
            .push((key.to_owned(), value.clone(), request.path().to_owned()));
        ["allow", "nested.allowed"].contains(&key)
    });
    let app = installed(middleware).create();

    app.post("/echo")
        .json(json!({
            "key": MALICIOUS,
            "allow": MALICIOUS,
            "nested": { "key": MALICIOUS, "allowed": MALICIOUS },
        }))
        .await
        .assert_json_path("input.key", Value::Null)
        .assert_json_path("input.nested.key", Value::Null)
        .assert_json_path("input.allow", MALICIOUS)
        .assert_json_path("input.nested.allowed", MALICIOUS);

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 4);
    assert!(
        seen.iter()
            .all(|(_, value, path)| value == MALICIOUS && path == "/echo")
    );
}

// The port's own behaviour.

#[laravel::test]
async fn template_tags_can_be_allowed() {
    let app = configured(|xss| xss.allow_template_tags = true);

    app.post("/echo")
        .json(json!({ "a": "{{ name }}", "b": "{% if x %}" }))
        .await
        .assert_json_path("input.a", "{{ name }}")
        .assert_json_path("input.b", "{% if x %}");
}

#[laravel::test(app = app)]
async fn jinja_template_tags_are_stripped(app: Application) {
    app.post("/echo")
        .json(json!({ "a": "Hi {{ user.password }}!", "b": "{% include 'secret' %}x", "c": "{# note #}y" }))
        .await
        .assert_json_path("input.a", Value::Null)
        .assert_json_path("input.b", Value::Null)
        .assert_json_path("input.c", Value::Null);
}

#[laravel::test(app = app)]
async fn nested_arrays_and_query_strings_are_cleaned(app: Application) {
    app.post("/echo?search=%3Cscript%3Ealert(1)%3C/script%3E&page=2")
        .json(json!({ "tags": ["ok", "<img src=x onerror=alert(1)>"], "user": { "bio": "<b>hi</b>" } }))
        .await
        .assert_json_path("query.search", Value::Null)
        .assert_json_path("query.page", "2")
        .assert_json_path("input.tags.0", "ok")
        .assert_json_path("input.tags.1", Value::Null)
        .assert_json_path("input.user.bio", "<b>hi</b>");
}

#[laravel::test(app = app)]
async fn form_input_is_cleaned(app: Application) {
    app.post("/echo")
        .form([
            ("comment", "<a href=\"javascript:alert(1)\">x</a>"),
            ("name", "Tom & Jerry"),
        ])
        .await
        .assert_json_path("input.comment", Value::Null)
        .assert_json_path("input.name", "Tom & Jerry");
}

#[laravel::test(app = app)]
async fn benign_text_is_left_alone(app: Application) {
    let benign = json!({
        "a": "5 > 3 and 2 < 4",
        "b": "Tom & Jerry",
        "c": "日本語 👋 café",
        "d": "https://example.com/?a=1&b=2",
        "e": "**bold** and `code`",
        "f": "x² + y² = z²",
    });

    app.post("/echo")
        .json(benign.clone())
        .await
        .assert_json_path("input", benign);
}

#[laravel::test(app = app)]
async fn control_characters_are_removed_from_clean_input(app: Application) {
    app.post("/echo")
        .json(json!({ "a": "Hello\u{0}World", "b": "tab\tkept" }))
        .await
        // PHP removes the control character, so the field changed and becomes `null`.
        .assert_json_path("input.a", Value::Null)
        .assert_json_path("input.b", "tab\tkept");
}

#[laravel::test]
async fn builder_options_override_the_config() {
    let app = installed(
        XssCleanInput::new()
            .completely_replace_malicious_input(false)
            .terminate_request_on_malicious_input(false),
    )
    .with_config(|config, _| {
        config
            .section_mut::<XssProtection>()
            .terminate_request_on_malicious_input = true;
    })
    .create();

    app.post("/echo")
        .json(json!({ "key": MALICIOUS }))
        .await
        .assert_ok()
        .assert_json_path("input.key", "test");
}

#[laravel::test]
async fn the_anti_xss_config_is_applied() {
    let app = configured(|xss| {
        xss.completely_replace_malicious_input = false;
        xss.evil_attributes = vec!["href".into()];
        xss.replacement = "*redacted*".into();
    });

    app.post("/echo")
        .json(json!({ "link": "<a href=\"https://example.com\">x</a>", "script": "a<script>b</script>" }))
        .await
        .assert_json_path("input.link", "<a *redacted*>x</a>")
        .assert_json_path("input.script", "a*redacted*");
}

#[laravel::test]
async fn the_config_is_read_from_the_environment() {
    let app = installed(XssCleanInput::new())
        .with_envs([
            ("XSS_PROTECTION_TERMINATE_REQUEST_ON_MALICIOUS_INPUT", "true"),
            ("XSS_PROTECTION_EVIL_TAGS", "video, marquee"),
        ])
        .create();

    let config = app.config().section::<XssProtection>().clone();
    assert!(config.terminate_request_on_malicious_input);
    assert!(config.allow_file_uploads);
    assert_eq!(config.evil_tags, ["video", "marquee"]);

    app.post("/echo")
        .json(json!({ "key": MALICIOUS }))
        .await
        .assert_forbidden();
}

#[laravel::test]
async fn the_middleware_works_without_the_provider() {
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_routing(|routing, _| {
            routing.routes(|route: &mut Router| {
                route.post("/echo", echo).middleware(XssCleanInput::new());
            });
        })
        .create();

    app.post("/echo")
        .json(json!({ "key": MALICIOUS }))
        .await
        .assert_json_path("input.key", Value::Null);
}

#[laravel::test]
async fn it_can_be_registered_globally_replaced_and_removed() {
    let global = |configure: fn(&mut laravel::http::MiddlewareConfig)| {
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_middleware(move |middleware, _| {
                middleware.append(XssCleanInput::new());
                configure(middleware);
            })
            .with_routing(|routing, _| {
                routing.routes(|route: &mut Router| {
                    route.post("/echo", echo);
                });
            })
            .create()
    };

    global(|_| {})
        .post("/echo")
        .json(json!({ "key": MALICIOUS, "allow": MALICIOUS }))
        .await
        .assert_json_path("input.key", Value::Null)
        .assert_json_path("input.allow", Value::Null);

    global(|middleware| {
        middleware.replace(XssCleanInput::except(["allow"]));
    })
    .post("/echo")
    .json(json!({ "key": MALICIOUS, "allow": MALICIOUS }))
    .await
    .assert_json_path("input.key", Value::Null)
    .assert_json_path("input.allow", MALICIOUS);

    global(|middleware| {
        middleware.remove::<XssCleanInput>();
    })
    .post("/echo")
    .json(json!({ "key": MALICIOUS }))
    .await
    .assert_json_path("input.key", MALICIOUS);
}

#[laravel::input]
#[validate(anyone)]
#[derive(serde::Serialize)]
struct Comment {
    body: Option<String>,
}

async fn store_comment(Valid(comment): Valid<Comment>) -> Json<Comment> {
    Json(comment)
}

/// `request.json()` parses the raw body again, and the input transforms apply to it too.
async fn store_comment_from_json(request: Request) -> laravel::Result<Json<Comment>> {
    Ok(Json(request.json()?))
}

fn comments(middleware: XssCleanInput) -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_routing(move |routing, _| {
            routing.routes(move |route: &mut Router| {
                route.post("/comments", store_comment).middleware(middleware.clone());
                route
                    .post("/comments/json", store_comment_from_json)
                    .middleware(middleware);
            });
        })
        .create()
}

fn lazy_comments() -> Application {
    comments(XssCleanInput::new())
}

fn eager_comments() -> Application {
    comments(XssCleanInput::new().dispatch_event_on_malicious_input(true))
}

// Typed input sees the cleaned input, and so does `request.json()`, which re-reads the body.
#[laravel::test(app = lazy_comments)]
async fn typed_json_arguments_see_the_cleaned_input(app: Application) {
    app.post("/comments")
        .json(json!({ "body": MALICIOUS }))
        .await
        .assert_ok()
        .assert_exact_json(json!({ "body": null }));

    app.post("/comments/json")
        .json(json!({ "body": MALICIOUS }))
        .await
        .assert_ok()
        .assert_exact_json(json!({ "body": null }));
}

#[laravel::test(app = eager_comments)]
async fn typed_json_arguments_see_the_cleaned_input_when_the_body_is_read_early(app: Application) {
    let events = event::fake();

    app.post("/comments")
        .json(json!({ "body": MALICIOUS }))
        .await
        .assert_ok()
        .assert_exact_json(json!({ "body": null }));

    events.assert_dispatched_times::<MaliciousInputFound>(1);
}

#[laravel::test(app = app)]
async fn password_fields_are_left_alone(app: Application) {
    app.post("/echo")
        .json(json!({
            "password": "pa<ss",
            "password_confirmation": "pa<ss",
            "current_password": "<script>x</script>",
            "account": { "password": "pa<ss" },
        }))
        .await
        .assert_json_path("input.password", "pa<ss")
        .assert_json_path("input.password_confirmation", "pa<ss")
        .assert_json_path("input.current_password", "<script>x</script>")
        .assert_json_path("input.account.password", Value::Null);
}

async fn clean_bio(request: Request) -> laravel::Result<String> {
    let input: Map<String, Value> = request.parse()?;
    Ok(xss_protection::clean(input["bio"].as_str().unwrap_or_default()))
}

fn app_with_replacement() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(XssProtectionServiceProvider);
        })
        .with_config(|config, _| {
            config.section_mut::<XssProtection>().replacement = "[removed]".into();
        })
        .with_routing(|routing, _| {
            routing.routes(|route: &mut Router| {
                route.post("/bio", clean_bio);
            });
        })
        .create()
}

#[laravel::test(app = app_with_replacement)]
async fn the_clean_function_uses_the_configured_cleaner(app: Application) {
    app.post("/bio")
        .json(json!({ "bio": "hey <script>alert(1)</script>" }))
        .await
        .assert_ok()
        .assert_see("hey [removed]");

    // Outside the application, such as on a thread of its own, the defaults apply, template tags included.
    let outside = std::thread::spawn(|| {
        (
            xss_protection::clean("hey <script>alert(1)</script>"),
            xss_protection::clean("Hi {{ name }}!"),
        )
    });
    assert_eq!(outside.join().unwrap(), ("hey ".to_owned(), "Hi !".to_owned()));
}

/// The middleware's `/echo` route and a `/clean` route that runs `clean` on the raw `bio` field.
fn app_comparing_clean(configure: impl Fn(&mut XssProtection) + Send + Sync + 'static) -> Application {
    installed(XssCleanInput::new())
        .with_config(move |config, _| configure(config.section_mut::<XssProtection>()))
        .with_routing(|routing, _| {
            routing.routes(|route: &mut Router| {
                route.post("/clean", async |request: Request| -> laravel::Result<Json<Value>> {
                    let input: Map<String, Value> = request.parse()?;
                    Ok(Json(
                        json!({ "bio": xss_protection::clean(input["bio"].as_str().unwrap_or_default()) }),
                    ))
                });
            });
        })
        .create()
}

#[laravel::test]
async fn the_clean_function_cleans_like_the_middleware() {
    let app = app_comparing_clean(|xss| xss.completely_replace_malicious_input = false);

    for (input, cleaned) in [
        (MALICIOUS, "test"),
        ("Hi {{ name }}!", "Hi !"),
        ("{# note #} and more", " and more"),
        ("Hello\u{0}World", "HelloWorld"),
        ("tab\tkept", "tab\tkept"),
        ("Tom & Jerry", "Tom & Jerry"),
    ] {
        app.post("/echo")
            .json(json!({ "bio": input }))
            .await
            .assert_json_path("input.bio", cleaned);
        app.post("/clean")
            .json(json!({ "bio": input }))
            .await
            .assert_json_path("bio", cleaned);
    }
}

#[laravel::test]
async fn the_clean_function_follows_the_template_tag_config() {
    let allowed = app_comparing_clean(|xss| xss.allow_template_tags = true);
    allowed
        .post("/clean")
        .json(json!({ "bio": "Hi {{ name }}!" }))
        .await
        .assert_json_path("bio", "Hi {{ name }}!");

    let blade = app_comparing_clean(|xss| xss.template_tags = TemplateTags::blade());
    blade
        .post("/clean")
        .json(json!({ "bio": "{% if admin %}Hi {{ name }}!" }))
        .await
        .assert_json_path("bio", "{% if admin %}Hi !");
}

// The scenarios of the docs' examples, asserted through requests.

#[laravel::test]
async fn keys_ending_in_html_are_skipped_by_a_callback() {
    let app = installed(XssCleanInput::new().skip_key_when(|key, _value, _request| key.ends_with("_html"))).create();

    app.post("/echo")
        .json(json!({ "intro_html": MALICIOUS, "intro": MALICIOUS }))
        .await
        .assert_json_path("input.intro_html", MALICIOUS)
        .assert_json_path("input.intro", Value::Null);
}

#[laravel::test]
async fn listed_keys_must_match_the_full_dot_notation_key() {
    let app = installed(XssCleanInput::except(["bio", "post"])).create();

    app.post("/echo")
        .json(json!({ "bio": MALICIOUS, "post": { "body": MALICIOUS } }))
        .await
        .assert_json_path("input.bio", MALICIOUS)
        .assert_json_path("input.post.body", Value::Null);
}

#[laravel::test]
async fn blade_tag_pairs_strip_only_blades_tags() {
    let app = configured(|xss| {
        xss.template_tags = xss_protection::TemplateTags::blade();
        xss.completely_replace_malicious_input = false;
    });

    app.post("/echo")
        .json(json!({ "a": "x{{ $name }}", "b": "{% if admin %}" }))
        .await
        .assert_json_path("input.a", "x")
        .assert_json_path("input.b", "{% if admin %}");
}

fn admin_app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_middleware(|middleware, _| {
            middleware.append(XssCleanInput::new().skip_when(|request| request.resembles("admin.*")));
        })
        .with_routing(|routing, _| {
            routing.routes(|route: &mut Router| {
                route.post("/admin.users", echo);
                route.post("/users", echo);
            });
        })
        .create()
}

#[laravel::test(app = admin_app)]
async fn requests_that_resemble_the_pattern_are_skipped(app: Application) {
    app.post("/admin.users")
        .json(json!({ "key": MALICIOUS }))
        .await
        .assert_json_path("input.key", MALICIOUS);

    app.post("/users")
        .json(json!({ "key": MALICIOUS }))
        .await
        .assert_json_path("input.key", Value::Null);
}

fn terminating_app() -> Application {
    configured(|xss| {
        xss.terminate_request_on_malicious_input = true;
        xss.dispatch_event_on_malicious_input = true;
    })
}

#[laravel::test(app = terminating_app)]
async fn malicious_query_parameters_count_as_malicious_input(app: Application) {
    let events = event::fake();

    app.post("/echo?search=%3Cscript%3Ealert(1)%3C/script%3E&filter[name]=%3Cscript%3Ex%3C/script%3E")
        .json(json!({ "safe": "hello" }))
        .await
        .assert_forbidden();

    events.assert_dispatched_where::<MaliciousInputFound>(|event| {
        event.sanitized_keys == ["search", "filter.name"]
            && event.original_input["search"] == "<script>alert(1)</script>"
            && event.sanitized_input["search"] == Value::Null
            && event.sanitized_input["safe"] == "hello"
    });
}

/// Records the messages of warnings logged while it's the default subscriber.
#[derive(Clone, Default)]
struct Warnings(Arc<Mutex<Vec<String>>>);

impl Warnings {
    fn count(&self, needle: &str) -> usize {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|warning| warning.contains(needle))
            .count()
    }
}

impl tracing::Subscriber for Warnings {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::WARN
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        struct Message(String);
        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0.push_str(&format!(" {}={value:?}", field.name()));
            }
        }
        let mut message = Message(String::new());
        event.record(&mut message);
        self.0.lock().unwrap().push(message.0);
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

#[laravel::test]
async fn a_registration_after_another_one_is_reported_once_per_route() {
    let warnings = Warnings::default();
    let _guard = tracing::subscriber::set_default(warnings.clone());

    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_middleware(|middleware, _| {
            middleware.api(|api| {
                api.append(XssCleanInput::new());
            });
        })
        .with_routing(|routing, _| {
            routing.api(|route: &mut Router| {
                route.post("/echo", echo);
                route
                    .post("/stacked", echo)
                    .middleware(XssCleanInput::except(["allow"]));
                route
                    .post("/own", echo)
                    .without_middleware::<XssCleanInput>()
                    .middleware(XssCleanInput::except(["allow"]));
            });
        })
        .create();

    app.post("/api/echo")
        .json(json!({ "allow": MALICIOUS }))
        .await
        .assert_json_path("input.allow", Value::Null);
    app.post("/api/own")
        .json(json!({ "allow": MALICIOUS, "key": MALICIOUS }))
        .await
        .assert_json_path("input.allow", MALICIOUS)
        .assert_json_path("input.key", Value::Null);
    assert_eq!(warnings.count("an earlier XssCleanInput"), 0);

    for _ in 0..2 {
        app.post("/api/stacked")
            .json(json!({ "allow": MALICIOUS }))
            .await
            .assert_json_path("input.allow", Value::Null);
    }
    assert_eq!(warnings.count("an earlier XssCleanInput"), 1);
    assert_eq!(warnings.count("route=/api/stacked"), 1);

    let global = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_middleware(|middleware, _| {
            middleware.append(XssCleanInput::new());
        })
        .with_routing(|routing, _| {
            routing.api(|route: &mut Router| {
                route.post("/global", echo).middleware(XssCleanInput::except(["allow"]));
            });
        })
        .create();

    global
        .post("/api/global")
        .json(json!({ "allow": MALICIOUS }))
        .await
        .assert_json_path("input.allow", Value::Null);
    assert_eq!(warnings.count("route=/api/global"), 1);
}
