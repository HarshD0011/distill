'use strict';
const SECRET_KEY_PATTERN = /(?:token|password|passwd|secret|api[-_]?key|access[-_]?key|private[-_]?key|aws_access_key_id)/i;
const ASSIGNMENT_KEY_PATTERN = /(?<![a-z0-9_-])([a-z0-9_-]+)\s*[=:]\s*/gi;
const ASSIGNMENT_VALUE_PATTERN = /(?:"[^"\n]*"|'[^'\n]*'|[^\s'";]+)/y;

function redactSecretAssignments(text) {
  let out = '';
  let cursor = 0;
  ASSIGNMENT_KEY_PATTERN.lastIndex = 0;
  let match;
  while ((match = ASSIGNMENT_KEY_PATTERN.exec(text)) !== null) {
    if (!SECRET_KEY_PATTERN.test(match[1])) continue;
    const valueStart = ASSIGNMENT_KEY_PATTERN.lastIndex;
    ASSIGNMENT_VALUE_PATTERN.lastIndex = valueStart;
    const valueMatch = ASSIGNMENT_VALUE_PATTERN.exec(text);
    if (!valueMatch) continue;
    out += text.slice(cursor, valueStart) + '[REDACTED]';
    cursor = ASSIGNMENT_VALUE_PATTERN.lastIndex;
    ASSIGNMENT_KEY_PATTERN.lastIndex = cursor;
  }
  return cursor === 0 ? text : out + text.slice(cursor);
}

function redact(text) {
  const withoutSecrets = text.replace(/((?<![a-z0-9+.-])[a-z][a-z0-9+.-]*:\/\/)[^\s/@:]*:[^\s/@]+@/gi, '$1[REDACTED]@')
    .replace(/((?:authorization|proxy-authorization)\s*:\s*(?:(?:bearer|basic)\s+)?)[^\s'";]+/gi, '$1[REDACTED]');
  return redactSecretAssignments(withoutSecrets)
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
