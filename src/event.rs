//! The event dispatched when a request holds XSS.

use std::fmt;
use std::net::IpAddr;

use laravel::event::Event;
use laravel::queue::Queueable;
use serde_json::{Map, Value};

use crate::middleware::PASSWORD_FIELDS;

/// Dispatched by [`XssCleanInput`](crate::XssCleanInput) when a request holds malicious input
/// and `dispatch_event_on_malicious_input` is on.
///
/// The event carries the input before and after cleaning, and where the request came from. It's
/// queueable, so a listener may run on the queue with `#[listener(queued)]`:
///
/// ```
/// use laravel::event::{Event, listener};
/// use xss_protection::MaliciousInputFound;
///
/// #[listener(queued)]
/// async fn report_attack(event: Event<MaliciousInputFound>) {
///     eprintln!("Malicious input in {:?} from {} on {}", event.sanitized_keys, event.ip, event.path);
/// }
/// ```
///
/// Its `Debug` output prints the top-level `password`, `password_confirmation`, and
/// `current_password` values as `[redacted]`. The fields themselves hold the values unchanged.
#[derive(Clone, Event, Queueable)]
pub struct MaliciousInputFound {
    /// The dot-notation paths of the fields that were sanitized, such as `comment` or
    /// `address.line_1`, including uploaded files when uploads aren't allowed.
    pub sanitized_keys: Vec<String>,
    /// Non-file input before this middleware cleans it, with body fields taking precedence over query fields.
    pub original_input: Map<String, Value>,
    /// Non-file input after this middleware cleans it, with the same body precedence.
    pub sanitized_input: Map<String, Value>,
    /// The request method, such as `POST`.
    pub method: String,
    /// The request path, such as `/comments`.
    pub path: String,
    /// The client's IP address.
    pub ip: IpAddr,
}

impl fmt::Debug for MaliciousInputFound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MaliciousInputFound")
            .field("sanitized_keys", &self.sanitized_keys)
            .field("original_input", &RedactedInput(&self.original_input))
            .field("sanitized_input", &RedactedInput(&self.sanitized_input))
            .field("method", &self.method)
            .field("path", &self.path)
            .field("ip", &self.ip)
            .finish()
    }
}

/// Input whose password fields print as `[redacted]`.
struct RedactedInput<'a>(&'a Map<String, Value>);

impl fmt::Debug for RedactedInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted = format_args!("[redacted]");
        f.debug_map()
            .entries(self.0.iter().map(|(key, value)| {
                let value: &dyn fmt::Debug = if PASSWORD_FIELDS.contains(&key.as_str()) {
                    &redacted
                } else {
                    value
                };
                (key, value)
            }))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn debug_output_redacts_password_fields() {
        let input = json!({ "password": "hunter2", "current_password": "hunter1", "bio": "<b>hi</b>" });
        let event = MaliciousInputFound {
            sanitized_keys: vec!["bio".into()],
            original_input: input.as_object().cloned().unwrap_or_default(),
            sanitized_input: input.as_object().cloned().unwrap_or_default(),
            method: "POST".into(),
            path: "/account".into(),
            ip: IpAddr::from([127, 0, 0, 1]),
        };

        let output = format!("{event:?}");

        assert!(!output.contains("hunter"), "{output}");
        assert!(output.contains(r#""password": [redacted]"#), "{output}");
        assert!(output.contains("<b>hi</b>"), "{output}");
    }
}
