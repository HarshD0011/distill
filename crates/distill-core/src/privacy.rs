//! Best-effort presentation redaction, never used as analyzer input.
use regex::Regex;
use std::sync::OnceLock;

pub fn redact_value(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => *text = redact(text),
        serde_json::Value::Array(items) => items.iter_mut().for_each(redact_value),
        serde_json::Value::Object(items) => {
            for (key, value) in items {
                let lower = key.to_ascii_lowercase();
                if [
                    "password",
                    "token",
                    "secret",
                    "api_key",
                    "api-key",
                    "access_key",
                    "access-key",
                    "authorization",
                ]
                .iter()
                .any(|part| lower.contains(part))
                {
                    *value = serde_json::json!("[REDACTED]");
                } else {
                    redact_value(value);
                }
            }
        }
        _ => {}
    }
}

/// Redact common credentials, tokens, headers, and private keys for display/logging.
///
/// # Panics
/// Panics only if a built-in regular expression fails to compile.
#[must_use]
pub fn redact(text: &str) -> String {
    static RULES: OnceLock<Vec<Regex>> = OnceLock::new();
    let rules = RULES.get_or_init(|| [
        r"(?i)([a-z][a-z0-9+.-]*://)[^\s/@:]*:[^\s/@]+@",
        r#"(?i)((?:authorization|proxy-authorization)\s*:\s*(?:bearer|basic)?\s*)[^\s'\";]+"#,
        r#"(?i)((?:[a-z0-9_-]*?(?:token|password|passwd|secret|api[-_]?key|access[-_]?key|private[-_]?key)[a-z0-9_-]*|AWS_ACCESS_KEY_ID)\s*[=:]\s*)(?:"[^"\n]*"|'[^'\n]*'|[^\s'\";]+)"#,
        r#"(?i)((?:--password|--token|--secret|--api[-_]?key|--access[-_]?key|-u|--user)(?:\s+|=))(?:"[^"\n]*"|'[^'\n]*'|[^\s;]+)"#,
        r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|A(?:KIA|SIA)[A-Z0-9]{16}|AIza[0-9A-Za-z_-]{30,}|xox[baprs]-[0-9A-Za-z-]{10,})\b",
        r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    ].into_iter().map(|pattern| Regex::new(pattern).expect("built-in redaction regex")).collect());
    rules.iter().fold(text.to_owned(), |value, rule| {
        rule.replace_all(&value, |caps: &regex::Captures<'_>| {
            format!(
                "{}[REDACTED]{}",
                caps.get(1).map_or("", |m| m.as_str()),
                if caps.get(1).is_some_and(|m| m.as_str().ends_with("://")) {
                    "@"
                } else {
                    ""
                }
            )
        })
        .into_owned()
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn presentation_removes_common_credentials() {
        let text = super::redact(
            "TOKEN=top-secret curl -H 'Authorization: Bearer abcdef' https://user:pass@example.com --password xyz",
        );
        for secret in ["top-secret", "abcdef", "user:pass", "xyz"] {
            assert!(!text.contains(secret), "{text}");
        }
        assert!(text.contains("example.com"));
        let text = super::redact("PASSWORD='two secret words' --token \"another secret phrase\"");
        assert!(
            !text.contains("words") && !text.contains("phrase"),
            "{text}"
        );
    }

    #[test]
    fn presentation_redacts_headers_equals_flags_db_urls_and_modern_tokens() {
        let text = super::redact(
            "curl -H 'x-api-key: sec_hdr_123' -H 'x-goog-api-key: goog_456' --api-key=flag_789 postgres://admin:dbpass99@db.local:5432/app redis://:redispw@127.0.0.1:6379 github_pat_1234567890abcdefghij AIzaSyD1234567890123456789012345678901 xoxb-1234567890-abcdef",
        );
        for secret in [
            "sec_hdr_123",
            "goog_456",
            "flag_789",
            "dbpass99",
            "redispw",
            "github_pat_1234567890abcdefghij",
            "AIzaSyD1234567890123456789012345678901",
            "xoxb-1234567890-abcdef",
        ] {
            assert!(!text.contains(secret), "secret leaked in: {text}");
        }
    }
}
