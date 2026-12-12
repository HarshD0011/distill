'use strict';
function redact(text) {
  return text.replace(/([a-z][a-z0-9+.-]*:\/\/)[^\s/@:]*:[^\s/@]+@/gi, '$1[REDACTED]@')
    .replace(/((?:authorization|proxy-authorization)\s*:\s*(?:bearer|basic)?\s*)[^\s'";]+/gi, '$1[REDACTED]')
    .replace(/((?:[a-z0-9_-]*(?:token|password|passwd|secret|api[-_]?key|access[-_]?key|private[-_]?key)[a-z0-9_-]*|AWS_ACCESS_KEY_ID)\s*[=:]\s*)(?:"[^"\n]*"|'[^'\n]*'|[^\s'";]+)/gi, '$1[REDACTED]')
    .replace(/((?:--password|--token|--secret|--api[-_]?key|--access[-_]?key|-u|--user)(?:\s+|=))(?:"[^"\n]*"|'[^'\n]*'|[^\s;]+)/gi, '$1[REDACTED]')
    .replace(/\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|A(?:KIA|SIA)[A-Z0-9]{16}|AIza[0-9A-Za-z_-]{30,}|xox[baprs]-[0-9A-Za-z-]{10,})\b/g, '[REDACTED]')
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '[REDACTED]');
}
function redactValue(value) {
  if (typeof value === 'string') return redact(value);
  if (Array.isArray(value)) return value.map(redactValue);
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, /password|secret|token|api[-_]?key|access[-_]?key|authorization/i.test(key) ? '[REDACTED]' : redactValue(item)]));
  return value;
}
module.exports = { redact, redactValue };
