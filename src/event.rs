//! The event dispatched when a request holds XSS.

use std::net::IpAddr;

use laravel::event::Event;
use laravel::queue::Queueable;
use serde_json::{Map, Value};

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
#[derive(Debug, Clone, Event, Queueable)]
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
