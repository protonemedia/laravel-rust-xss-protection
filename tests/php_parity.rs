//! Replays the requests in `fixtures/php_middleware.json` through the middleware and compares the
//! status, the input the handler receives, and the sanitized keys with what the Laravel PHP
//! middleware did. `scripts/record-php-middleware.php` records the fixture.
//!
//! The Rust side uses Blade's template tags, as the PHP side does. Cases in `KNOWN_DIFFERENCES`
//! must differ, so a difference that goes away is noticed too.

use std::sync::{Arc, Mutex, PoisonError};

use laravel::event::Event;
use laravel::http::{Json, Request};
use laravel::routing::Router;
use laravel::testing::prelude::*;
use serde_json::{Map, Value, json};
use xss_protection::{MaliciousInputFound, TemplateTags, XssCleanInput, XssProtection, XssProtectionServiceProvider};

/// Cases where the frameworks differ by design, with the docs page that says so.
const KNOWN_DIFFERENCES: [(&str, &str); 1] = [(
    "password fields",
    "Laravel Rust leaves the top-level password fields alone (https://protone.media/open-source-docs/laravel-xss-protection/usage/skipping)",
)];

/// The query parameters the fixture sends.
#[laravel::query]
#[derive(serde::Serialize)]
struct Query {
    search: Option<String>,
    page: Option<String>,
}

/// The query string merged with the body, with the body winning, as PHP's `$request->all()`.
/// A query parameter the middleware cleaned reads as `None`, so the keys come from the raw query.
async fn echo(request: Request) -> laravel::Result<Json<Value>> {
    let query = serde_json::to_value(request.query::<Query>().await?)?;
    let sent = form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes());
    let mut input: Map<String, Value> = sent.map(|(key, _)| (key.to_string(), query[&*key].clone())).collect();
    input.extend(request.parse::<Map<String, Value>>()?);
    Ok(Json(json!({ "input": input })))
}

fn app(request: &Value, sanitized_keys: Arc<Mutex<Vec<String>>>) -> Application {
    let options = request["options"].clone();
    let mut middleware = XssCleanInput::new();
    if request["skip_html_keys"] == true {
        middleware = middleware.skip_key_when(|key, _value, _request| key.ends_with("_html"));
    }

    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(XssProtectionServiceProvider);
        })
        .with_config(move |config, _| {
            let xss = config.section_mut::<XssProtection>();
            xss.template_tags = TemplateTags::blade();
            xss.dispatch_event_on_malicious_input = true;
            if let Some(allow) = options["allow_blade_echoes"].as_bool() {
                xss.allow_template_tags = allow;
            }
            if let Some(replace) = options["completely_replace_malicious_input"].as_bool() {
                xss.completely_replace_malicious_input = replace;
            }
            if let Some(terminate) = options["terminate_request_on_malicious_input"].as_bool() {
                xss.terminate_request_on_malicious_input = terminate;
            }
            if let Some(replacement) = options["replacement"].as_str() {
                xss.replacement = replacement.to_owned();
            }
        })
        .with_events(move |events, _| {
            events.listen(move |event: Event<MaliciousInputFound>| {
                let sanitized_keys = Arc::clone(&sanitized_keys);
                async move {
                    *sanitized_keys.lock().unwrap_or_else(PoisonError::into_inner) = event.sanitized_keys.clone();
                }
            });
        })
        .with_routing(move |routing, _| {
            routing.routes(move |route: &mut Router| {
                route.post("/echo", echo).middleware(middleware);
            });
        })
        .create()
}

fn uri(query: &Value) -> String {
    let Some(query) = query.as_object() else {
        return "/echo".to_owned();
    };
    let mut serializer = form_urlencoded::Serializer::new(String::new());
    for (key, value) in query {
        serializer.append_pair(key, value.as_str().unwrap_or_default());
    }
    format!("/echo?{}", serializer.finish())
}

/// Form fields as PHP's `http_build_query` sends them, with `user[bio]` for nested keys.
fn form_fields(body: &Map<String, Value>) -> Vec<(String, String)> {
    fn add(fields: &mut Vec<(String, String)>, name: String, value: &Value) {
        match value {
            Value::Object(object) => {
                for (key, value) in object {
                    add(fields, format!("{name}[{key}]"), value);
                }
            }
            Value::String(string) => fields.push((name, string.clone())),
            other => fields.push((name, other.to_string())),
        }
    }

    let mut fields = Vec::new();
    for (key, value) in body {
        add(&mut fields, key.clone(), value);
    }
    fields
}

#[tokio::test]
async fn the_middleware_matches_laravel_php() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/php_middleware.json")).expect("the fixture is valid JSON");
    let mut mismatches = Vec::new();

    for case in &cases {
        let name = case["name"].as_str().unwrap_or_default();
        let request = &case["request"];
        let sanitized_keys = Arc::new(Mutex::new(Vec::new()));
        let app = app(request, Arc::clone(&sanitized_keys));

        let body = request["body"].as_object().cloned().unwrap_or_default();
        let pending = app.post(uri(&request["query"]));
        let response = if request["form"] == true {
            pending.form(form_fields(&body)).await
        } else {
            pending.json(Value::Object(body)).await
        };

        let status = response.status().as_u16();
        let input = if status == 200 {
            response.json()["input"].clone()
        } else {
            Value::Null
        };
        let keys = sanitized_keys.lock().unwrap_or_else(PoisonError::into_inner).clone();

        let matches =
            u64::from(status) == case["status"] && input == case["input"] && json!(keys) == case["sanitized_keys"];
        let known = KNOWN_DIFFERENCES.iter().any(|(known, _)| *known == name);

        if matches == known {
            mismatches.push(format!(
                "{name}: {}\n  PHP:  {} {} {}\n  Rust: {status} {input} {keys:?}",
                if known {
                    "now matches PHP, remove it from KNOWN_DIFFERENCES"
                } else {
                    "differs from PHP"
                },
                case["status"],
                case["input"],
                case["sanitized_keys"],
            ));
        }
    }

    assert!(
        mismatches.is_empty(),
        "{} of {} cases:\n{}",
        mismatches.len(),
        cases.len(),
        mismatches.join("\n")
    );
}
