"""Breaks one behaviour of the crate at a time and checks that the test suite notices.

Run it from the root of the crate, optionally with the names of the mutations to run:

    python3 scripts/check-mutations.py
    python3 scripts/check-mutations.py "terminate ignored"

Each mutation replaces one line, runs `cargo test --no-fail-fast`, and restores the file. A
mutation the tests don't catch is reported as SURVIVED, and needs a test. An EQUIVALENT
mutation can't change behaviour, so it is expected to survive.
"""
import os
import re
import subprocess
import sys

ROOT = os.getcwd()
MUTATIONS = [
    ("password fields cleaned", "src/middleware.rs",
     '["password", "password_confirmation", "current_password"]', '["_a", "_b", "_c"]'),
    ("partial replacement by default", "src/config.rs",
     '"XSS_PROTECTION_COMPLETELY_REPLACE_MALICIOUS_INPUT", default = true', '"XSS_PROTECTION_COMPLETELY_REPLACE_MALICIOUS_INPUT", default = false'),
    ("upload check off", "src/middleware.rs",
     "let checks_files = !options.allow_file_uploads && is_multipart(&request);", "let checks_files = false && is_multipart(&request);"),
    ("empty file input counted", "src/middleware.rs",
     "if file_name.is_empty() && !has_content {", "if false && file_name.is_empty() && !has_content {"),
    ("list index off by one", "src/middleware.rs",
     "segments.push(index.to_string());", "segments.push((index + 1).to_string());"),
    ("except list ignored", "src/middleware.rs",
     "if self.skipped.iter().any(|skipped| skipped == path) {", "if false && self.skipped.iter().any(|skipped| skipped == path) {"),
    ("event misses body input", "src/middleware.rs",
     "original_input.extend(request.parse::<Map<String, Value>>()?);", "let _ = request.parse::<Map<String, Value>>()?;"),
    ("query keys not reported", "src/middleware.rs",
     "let query_keys = cleaner.clean(&mut cleaned_query);", "let query_keys: Vec<String> = { let _ = cleaner.clean(&mut cleaned_query.clone()); Vec::new() };"),
    ("terminate ignored", "src/middleware.rs",
     "if options.terminate_request_on_malicious_input && xss_found {", "if false && options.terminate_request_on_malicious_input && xss_found {"),
    # voku/anti-xss already removes invisible characters from a string with XSS, so removing them
    # again changes nothing. Laravel PHP's middleware has the same redundant condition.
    ("control characters always removed (equivalent)", "src/middleware.rs",
     "if !cleaned.xss_found {", "if true || !cleaned.xss_found {"),
    ("template tags not stripped", "src/middleware.rs",
     "output = template_tags.clean(&output);", "let _ = template_tags.clean(&output);"),
    ("null replaced with empty string", "src/middleware.rs",
     "*value = if self.completely_replace {\n                        Value::Null", "*value = if self.completely_replace {\n                        Value::String(String::new())"),
    ("Debug redaction off", "src/event.rs",
     "if PASSWORD_FIELDS.contains(&key.as_str()) {", "if false && PASSWORD_FIELDS.contains(&key.as_str()) {"),
    ("no warning when stacked", "src/middleware.rs",
     "if request.extension::<Cleaned>().is_some() {", "if false && request.extension::<Cleaned>().is_some() {"),
    ("warning on every request", "src/middleware.rs",
     "        if warned.contains(&key) {\n            return;", "        if false && warned.contains(&key) {\n            return;"),
    ("clean() ignores allow_template_tags", "src/lib.rs",
     "let template_tags = (!section.allow_template_tags).then_some(&section.template_tags);", "let template_tags = Some(&section.template_tags);"),
    ("unknown event handlers kept", "src/anti_xss/mod.rs",
     "if !value.contains('<') || !EVENT_HANDLER_QUICK_CHECK.is_match(value) {", "if true || !EVENT_HANDLER_QUICK_CHECK.is_match(value) {"),
    ("namespaced scripts kept", "src/anti_xss/mod.rs",
     "(?:%3C|¼|<)\\s*(?:[\\p{L}_][\\p{L}\\p{N}_.-]*:)?script", "(?:%3C|¼|<)\\s*script"),
    ("ISO-2022-JP escapes ignored", "src/anti_xss/mod.rs",
     "if input.contains(\"\\x1B(\") || input.contains(\"\\x1B$\") {", "if false {"),
    ("prose after a colon removed", "src/anti_xss/mod.rs",
     "find(|&end| !is_prose_after_colon(&value[end..]))", "find(|_| true)"),
    ("text after a less-than sign before a line break encoded", "src/anti_xss/mod.rs",
     "]+[\\p{{L}}\\d\\s]*\\n?\\z", "]+\\p{{L}}*\\s*\\n?\\z"),
]

env = dict(os.environ, PATH=os.path.expanduser("~/.cargo/bin") + ":" + os.environ["PATH"], RUSTFLAGS="-A warnings")
ONLY = set(sys.argv[1:])
for name, path, old, new in MUTATIONS:
    if ONLY and name not in ONLY:
        continue
    file = os.path.join(ROOT, path)
    original = open(file).read()
    if original.count(old) != 1:
        print(f"SKIP {name}: target found {original.count(old)} times", flush=True)
        continue
    open(file, "w").write(original.replace(old, new))
    try:
        run = subprocess.run(["cargo", "test", "--locked", "--no-fail-fast", "-q"], cwd=ROOT, env=env, capture_output=True, text=True)
        output = run.stdout + run.stderr
        # Each failing test, or the test binary when only its summary names it, such as a doctest.
        failed = sorted(set(re.findall(r"^    ([A-Za-z_][\w:]*)$", output, re.M)))
        failed += sorted(set(re.findall(r"to rerun pass `(--[^`]+)`", output)))
        if "error[E" in output:
            print(f"COMPILE-ERROR {name}", flush=True)
        elif run.returncode == 0:
            print(f"{'EQUIVALENT' if name.endswith('(equivalent)') else 'SURVIVED'} {name}", flush=True)
        else:
            print(f"KILLED {name}: {', '.join(failed[:8])}{' ...' if len(failed) > 8 else ''} ({len(failed)})", flush=True)
    finally:
        open(file, "w").write(original)
