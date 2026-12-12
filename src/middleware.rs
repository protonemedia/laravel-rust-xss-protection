//! The `XssCleanInput` middleware.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use laravel::http::{Middleware, Next, Request, Response};
use serde_json::{Map, Value};

use crate::anti_xss::remove_control_characters;
use crate::{AntiXss, MaliciousInputFound, TemplateTags, XssProtection};

type SkipWhen = Arc<dyn Fn(&Request) -> bool + Send + Sync>;
type SkipKeyWhen = Arc<dyn Fn(&str, &Value, &Request) -> bool + Send + Sync>;

/// Top-level password keys skipped during the input walk.
pub(crate) const PASSWORD_FIELDS: [&str; 3] = ["password", "password_confirmation", "current_password"];

/// Removes cross-site scripting from request input.
///
/// Eligible strings in object-shaped input run through [`AntiXss`], including strings in nested
/// arrays and objects. The middleware also strips template tags and invisible control characters.
/// By default a changed string becomes `null`. Booleans, numbers, and `null` are
/// left alone, and so are the top-level `password`, `password_confirmation`, and
/// `current_password` fields.
///
/// The [`XssProtection`] config section sets the options, and the builder methods override them
/// for one registration. Attach the middleware to the routes that handle forms:
///
/// ```
/// use laravel::routing::Router;
/// use xss_protection::XssCleanInput;
///
/// async fn store() {}
///
/// pub fn routes(route: &mut Router) {
///     route.post("/account", store).middleware(XssCleanInput::new());
/// }
/// ```
///
/// To register it globally, pass `configure` to the application builder's `with_middleware`.
///
/// ```
/// use laravel::config::Config;
/// use laravel::http::MiddlewareConfig;
/// use xss_protection::XssCleanInput;
///
/// fn configure(middleware: &mut MiddlewareConfig, _: &Config) {
///     middleware.append(XssCleanInput::except(["post.body"]).skip_when(|request| request.resembles("admin/*")));
/// }
/// ```
///
/// A registration on a route runs after a global or group registration, on input that one already
/// cleaned, and logs a warning the first time that happens on each route. To give a route settings
/// of its own, exclude the group's registration with `without_middleware::<XssCleanInput>()` before
/// adding the route's.
///
/// Like `TrimStrings`, the middleware transforms loaded input immediately and later input as it
/// is read. It reads the body before the handler only when it must act
/// first: to reject the request, to dispatch [`MaliciousInputFound`], to run a
/// [`skip_key_when`](Self::skip_key_when) callback, or to look for uploads that aren't allowed.
#[derive(Clone, Default)]
#[must_use]
pub struct XssCleanInput {
    except: Vec<String>,
    skip_when: Vec<SkipWhen>,
    skip_key_when: Vec<SkipKeyWhen>,
    overrides: Overrides,
    anti_xss: Option<AntiXss>,
    template_tags: Option<TemplateTags>,
}

#[derive(Debug, Clone, Copy, Default)]
#[allow(clippy::struct_field_names)]
struct Overrides {
    allow_file_uploads: Option<bool>,
    allow_template_tags: Option<bool>,
    completely_replace_malicious_input: Option<bool>,
    terminate_request_on_malicious_input: Option<bool>,
    dispatch_event_on_malicious_input: Option<bool>,
}

/// The options for one request: the config section with the registration's overrides.
#[derive(Debug, Clone, Copy)]
struct Options {
    allow_file_uploads: bool,
    allow_template_tags: bool,
    completely_replace_malicious_input: bool,
    terminate_request_on_malicious_input: bool,
    dispatch_event_on_malicious_input: bool,
}

impl XssCleanInput {
    /// Clean every field except the password fields.
    pub fn new() -> Self {
        Self::default()
    }

    /// Clean every field except these, named by dot-notation path, such as `bio` or
    /// `post.body`.
    ///
    /// The top-level `password`, `password_confirmation`, and `current_password` fields are
    /// always left alone as well.
    pub fn except<I, S>(fields: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            except: fields.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }

    /// Skip requests that the callback accepts, such as the requests to an admin area.
    pub fn skip_when(mut self, callback: impl Fn(&Request) -> bool + Send + Sync + 'static) -> Self {
        self.skip_when.push(Arc::new(callback));
        self
    }

    /// Leave a field alone when the callback accepts its dot-notation key, its value, and the
    /// request. The disallowed-upload check passes `null` for a detected file key.
    ///
    /// The callback needs every value before the handler runs, so the middleware reads the body
    /// first.
    pub fn skip_key_when(mut self, callback: impl Fn(&str, &Value, &Request) -> bool + Send + Sync + 'static) -> Self {
        self.skip_key_when.push(Arc::new(callback));
        self
    }

    /// Allow uploads, or reject a detected, unskipped file with `403 Forbidden`. Register this
    /// check before middleware that consumes multipart input. Its multipart body limit is 16 MiB.
    pub const fn allow_file_uploads(mut self, allow: bool) -> Self {
        self.overrides.allow_file_uploads = Some(allow);
        self
    }

    /// Leave template tags such as `{{ name }}` in the input, or strip them.
    pub const fn allow_template_tags(mut self, allow: bool) -> Self {
        self.overrides.allow_template_tags = Some(allow);
        self
    }

    /// Replace a field that holds XSS with `null`, or only remove its malicious parts.
    pub const fn completely_replace_malicious_input(mut self, replace: bool) -> Self {
        self.overrides.completely_replace_malicious_input = Some(replace);
        self
    }

    /// Reject a request that holds XSS with a `403 Forbidden`, or let it through cleaned.
    pub const fn terminate_request_on_malicious_input(mut self, terminate: bool) -> Self {
        self.overrides.terminate_request_on_malicious_input = Some(terminate);
        self
    }

    /// Dispatch [`MaliciousInputFound`] when a request holds XSS, or don't.
    pub const fn dispatch_event_on_malicious_input(mut self, dispatch: bool) -> Self {
        self.overrides.dispatch_event_on_malicious_input = Some(dispatch);
        self
    }

    /// Clean with this cleaner instead of the one the config section describes.
    pub fn anti_xss(mut self, anti_xss: AntiXss) -> Self {
        self.anti_xss = Some(anti_xss);
        self
    }

    /// Strip these template tags instead of the config section's.
    pub fn template_tags(mut self, template_tags: TemplateTags) -> Self {
        self.template_tags = Some(template_tags);
        self
    }

    fn options(&self, config: &XssProtection) -> Options {
        let overrides = self.overrides;
        Options {
            allow_file_uploads: overrides.allow_file_uploads.unwrap_or(config.allow_file_uploads),
            allow_template_tags: overrides.allow_template_tags.unwrap_or(config.allow_template_tags),
            completely_replace_malicious_input: overrides
                .completely_replace_malicious_input
                .unwrap_or(config.completely_replace_malicious_input),
            terminate_request_on_malicious_input: overrides
                .terminate_request_on_malicious_input
                .unwrap_or(config.terminate_request_on_malicious_input),
            dispatch_event_on_malicious_input: overrides
                .dispatch_event_on_malicious_input
                .unwrap_or(config.dispatch_event_on_malicious_input),
        }
    }

    fn cleaner(&self, config: &XssProtection, options: Options, skipped: Vec<String>) -> InputCleaner {
        let template_tags = (!options.allow_template_tags).then(|| {
            self.template_tags
                .clone()
                .unwrap_or_else(|| config.template_tags.clone())
        });

        InputCleaner {
            anti_xss: self.anti_xss.clone().unwrap_or_else(|| config.anti_xss()),
            template_tags,
            skipped,
            completely_replace: options.completely_replace_malicious_input,
        }
    }

    fn skipped_keys(&self, input: &Map<String, Value>, files: &[String], request: &Request) -> Vec<String> {
        let mut skipped = self.except.clone();
        if self.skip_key_when.is_empty() {
            return skipped;
        }

        let skips = |key: &str, value: &Value| self.skip_key_when.iter().any(|callback| callback(key, value, request));
        each_leaf(input, &mut |key, value| {
            if skips(key, value) {
                skipped.push(key.to_owned());
            }
        });
        for key in files {
            if skips(key, &Value::Null) {
                skipped.push(key.clone());
            }
        }

        skipped
    }
}

impl fmt::Debug for XssCleanInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XssCleanInput")
            .field("except", &self.except)
            .field("skip_when", &self.skip_when.len())
            .field("skip_key_when", &self.skip_key_when.len())
            .field("overrides", &self.overrides)
            .field("anti_xss", &self.anti_xss)
            .field("template_tags", &self.template_tags)
            .finish()
    }
}

/// Marks a request that a registration of the middleware already cleaned.
#[derive(Debug, Clone, Copy)]
struct Cleaned;

/// The routes [`warn_when_stacked`] has warned about.
static WARNED_ROUTES: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Warns once per route that a second registration runs on input that an earlier one already
/// cleaned, so the later registration's settings can't keep what the earlier one removed.
fn warn_when_stacked(request: &Request) {
    let route = request
        .current_route()
        .map_or_else(|| request.path().to_owned(), |route| route.uri().to_owned());
    let key = format!("{} {route}", request.method());
    {
        let mut warned = WARNED_ROUTES.lock().unwrap_or_else(PoisonError::into_inner);
        if warned.contains(&key) {
            return;
        }
        warned.push(key);
    }

    tracing::warn!(
        route = %route,
        "xss_protection: an earlier XssCleanInput cleaned the input before this route's own XssCleanInput, so the route's settings can't keep what the earlier one removed. Exclude the earlier registration with without_middleware::<XssCleanInput>(), or register the middleware in the web or api group instead of the global middleware."
    );
}

impl Middleware for XssCleanInput {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        if request.extension::<Cleaned>().is_some() {
            warn_when_stacked(&request);
        }
        if self.skip_when.iter().any(|skip| skip(&request)) {
            return Ok(next.run(request).await);
        }
        request.extensions_mut().insert(Cleaned);

        let config = laravel::config().get::<XssProtection>().cloned().unwrap_or_default();
        let options = self.options(&config);

        // A global middleware that reads the body reads it under the global body limits, before
        // a route's own `LimitUploads` applies. So the body is only read here when something must
        // happen before the handler runs. Otherwise the cleaner runs as an input transform, as
        // `TrimStrings` does, when the handler reads the input.
        let checks_files = !options.allow_file_uploads && is_multipart(&request);
        let eager = options.terminate_request_on_malicious_input
            || options.dispatch_event_on_malicious_input
            || !self.skip_key_when.is_empty()
            || checks_files;

        if !eager {
            let cleaner = self.cleaner(&config, options, self.except.clone());
            request.transform_input(move |input| {
                cleaner.clean(input);
            });
            return Ok(next.run(request).await);
        }

        // Uploads never reach the input that a middleware sees, so the form's file parts are
        // listed from the body itself, before the request reads it.
        let mut rejected_files = Vec::new();
        if checks_files {
            let (rebuilt, files) = uploaded_files(request).await?;
            request = rebuilt;
            rejected_files = files;
        }

        request.load_input().await?;
        // The query string isn't part of the body input, so it's read on its own, and the body
        // wins where both have a key.
        let query = query_input(&request);
        let mut original_input = query.clone();
        original_input.extend(request.parse::<Map<String, Value>>()?);

        let skipped = self.skipped_keys(&original_input, &rejected_files, &request);
        rejected_files.retain(|key| !skipped.contains(key));

        // The transform runs now on the loaded input, and again whenever the request reads the
        // query string or re-reads its body. Only the first run reports its keys.
        let cleaner = self.cleaner(&config, options, skipped);
        let mut cleaned_query = query;
        let query_keys = cleaner.clean(&mut cleaned_query);
        let report = Arc::new(Mutex::new(Some(Vec::new())));
        let reported = Arc::clone(&report);
        request.transform_input(move |input| {
            let keys = cleaner.clean(input);
            if let Some(report) = reported.lock().unwrap_or_else(PoisonError::into_inner).as_mut() {
                report.extend(keys);
            }
        });
        let body_keys = report
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .unwrap_or_default();
        let mut sanitized_keys = query_keys;
        for key in body_keys {
            if !sanitized_keys.contains(&key) {
                sanitized_keys.push(key);
            }
        }

        // A file can't be taken out of a request, so a request with files that aren't allowed is
        // rejected rather than passed on with the files still attached.
        let xss_found = !sanitized_keys.is_empty();
        sanitized_keys.extend(rejected_files.iter().cloned());

        if sanitized_keys.is_empty() {
            return Ok(next.run(request).await);
        }

        if options.dispatch_event_on_malicious_input {
            MaliciousInputFound {
                sanitized_keys,
                original_input,
                sanitized_input: {
                    let mut sanitized = cleaned_query;
                    sanitized.extend(request.parse::<Map<String, Value>>()?);
                    sanitized
                },
                method: request.method().to_string(),
                path: request.path().to_owned(),
                ip: request.ip(),
            }
            .dispatch()
            .await?;
        }

        if options.terminate_request_on_malicious_input && xss_found {
            return Err(laravel::abort_with(403, "Malicious input found."));
        }
        if !rejected_files.is_empty() {
            return Err(laravel::abort_with(403, "File uploads are not allowed."));
        }

        Ok(next.run(request).await)
    }
}

/// The most a form without allowed uploads may send, as `LimitUploads` allows by default.
const MAX_FORM_BYTES: usize = 16 * 1024 * 1024;

/// The dot-notation keys of the form's uploaded files, and the request rebuilt from the same
/// bytes. A file input left empty sends a part without a name or content, which isn't an upload.
async fn uploaded_files(request: Request) -> laravel::Result<(Request, Vec<String>)> {
    use http_body_util::BodyExt;
    use laravel::axum::body::Body;

    let content_type = request.header("content-type").unwrap_or_default().to_owned();
    let (parts, body) = request.into_http().into_parts();
    let bytes = http_body_util::Limited::new(body, MAX_FORM_BYTES)
        .collect()
        .await
        .map_err(|_| laravel::abort_with(413, "The form is too large."))?
        .to_bytes();

    let boundary = multer::parse_boundary(&content_type)
        .map_err(|error| laravel::abort_with(400, format!("Invalid multipart body: {error}")))?;
    let stream = futures_util::stream::once(std::future::ready(Ok::<_, std::convert::Infallible>(bytes.clone())));
    let mut multipart = multer::Multipart::new(stream, boundary);

    let mut files = Vec::new();
    let mut lists: Vec<(String, usize)> = Vec::new();
    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|error| laravel::abort_with(400, format!("Invalid multipart body: {error}")))?
    {
        let (Some(name), Some(file_name)) = (field.name().map(str::to_owned), field.file_name().map(str::to_owned))
        else {
            continue;
        };
        let has_content = field
            .chunk()
            .await
            .ok()
            .flatten()
            .is_some_and(|chunk| !chunk.is_empty());
        if file_name.is_empty() && !has_content {
            continue;
        }
        files.push(dot_notation(&name, &mut lists));
    }

    let request = Request::from_http(laravel::axum::http::Request::from_parts(parts, Body::from(bytes)));
    Ok((request, files))
}

/// `photos[]` becomes `photos.0`, then `photos.1`, and `user[avatar]` becomes `user.avatar`.
fn dot_notation(name: &str, lists: &mut Vec<(String, usize)>) -> String {
    let mut segments = Vec::new();
    let (first, mut rest) = name.split_once('[').map_or((name, ""), |(first, rest)| (first, rest));
    segments.push(first.to_owned());
    while let Some((segment, after)) = rest.split_once(']') {
        if segment.is_empty() {
            let prefix = segments.join(".");
            let index = match lists.iter_mut().find(|(list, _)| *list == prefix) {
                Some((_, next)) => {
                    *next += 1;
                    *next - 1
                }
                None => {
                    lists.push((prefix, 1));
                    0
                }
            };
            segments.push(index.to_string());
        } else {
            segments.push(segment.to_owned());
        }
        rest = after.strip_prefix('[').unwrap_or("");
    }
    segments.join(".")
}

/// The query string's parameters, with `filter[name]` nested as `filter.name` and `tags[]` as a
/// list, as the framework reads them.
fn query_input(request: &Request) -> Map<String, Value> {
    let mut input = Map::new();
    let Some(query) = request.uri().query() else {
        return input;
    };
    for (name, value) in form_urlencoded::parse(query.as_bytes()) {
        let (first, mut rest) = name.split_once('[').map_or((&*name, ""), |(first, rest)| (first, rest));
        let mut segments = vec![first.to_owned()];
        while let Some((segment, after)) = rest.split_once(']') {
            segments.push(segment.to_owned());
            rest = after.strip_prefix('[').unwrap_or("");
        }
        insert(&mut input, &segments, Value::String(value.into_owned()));
    }
    input
}

fn insert(object: &mut Map<String, Value>, segments: &[String], value: Value) {
    let Some((first, rest)) = segments.split_first() else {
        return;
    };
    if first.is_empty() {
        return;
    }
    let Some((next, _)) = rest.split_first() else {
        object.insert(first.clone(), value);
        return;
    };
    let slot = object.entry(first.clone()).or_insert_with(|| {
        if next.is_empty() {
            Value::Array(Vec::new())
        } else {
            Value::Object(Map::new())
        }
    });
    match slot {
        Value::Array(items) if next.is_empty() => {
            if rest.len() == 1 {
                items.push(value);
            }
        }
        Value::Object(nested) => insert(nested, rest, value),
        _ => {}
    }
}

fn is_multipart(request: &Request) -> bool {
    request
        .header("content-type")
        .is_some_and(|content_type| content_type.trim_start().to_ascii_lowercase().starts_with("multipart/"))
}

/// Cleans input maps: the transform the middleware registers.
struct InputCleaner {
    anti_xss: AntiXss,
    template_tags: Option<TemplateTags>,
    skipped: Vec<String>,
    completely_replace: bool,
}

impl InputCleaner {
    /// Clean every string in the input, and return the keys that changed.
    fn clean(&self, input: &mut Map<String, Value>) -> Vec<String> {
        let mut sanitized = Vec::new();
        for (key, value) in input.iter_mut() {
            if PASSWORD_FIELDS.contains(&key.as_str()) {
                continue;
            }
            self.walk(value, key, &mut sanitized);
        }
        sanitized
    }

    fn walk(&self, value: &mut Value, path: &str, sanitized: &mut Vec<String>) {
        match value {
            Value::String(string) => {
                if self.skipped.iter().any(|skipped| skipped == path) {
                    return;
                }
                if let Some(cleaned) = self.clean_string(string) {
                    sanitized.push(path.to_owned());
                    *value = if self.completely_replace {
                        Value::Null
                    } else {
                        Value::String(cleaned)
                    };
                }
            }
            Value::Array(items) => {
                for (index, item) in items.iter_mut().enumerate() {
                    self.walk(item, &format!("{path}.{index}"), sanitized);
                }
            }
            Value::Object(object) => {
                for (key, item) in object.iter_mut() {
                    self.walk(item, &format!("{path}.{key}"), sanitized);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }

    /// The cleaned string, or `None` when the string is clean.
    fn clean_string(&self, value: &str) -> Option<String> {
        let output = clean_string(&self.anti_xss, self.template_tags.as_ref(), value);

        (output != value).then_some(output)
    }
}

/// Cleans one string as the middleware cleans a field: XSS first, then the control characters of
/// a string without XSS, then the template tags, unless they're allowed.
pub(crate) fn clean_string(anti_xss: &AntiXss, template_tags: Option<&TemplateTags>, value: &str) -> String {
    let cleaned = anti_xss.inspect(value);
    let mut output = cleaned.output;
    if !cleaned.xss_found {
        output = remove_control_characters(&output, true, true);
    }
    if let Some(template_tags) = template_tags {
        output = template_tags.clean(&output);
    }

    output
}

fn each_leaf(input: &Map<String, Value>, visit: &mut impl FnMut(&str, &Value)) {
    fn walk(value: &Value, path: &str, visit: &mut impl FnMut(&str, &Value)) {
        match value {
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    walk(item, &format!("{path}.{index}"), visit);
                }
            }
            Value::Object(object) => {
                for (key, item) in object {
                    walk(item, &format!("{path}.{key}"), visit);
                }
            }
            leaf => visit(path, leaf),
        }
    }

    for (key, value) in input {
        walk(value, key, visit);
    }
}
