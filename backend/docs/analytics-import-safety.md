# Analytics log import safety

## Overview

`LogProcessor.import_json_logs` (and its module-level wrapper `import_json_logs`)
recomputes export safety from each entry's actual content instead of trusting the
`sanitized`, `export_safe`, and `export_signature` fields carried in the input
payload.  Entries that fail validation are quarantined (dropped from the returned
list).  A structured rejection report — counts by reason token, no entry contents
— is available via `import_json_logs_with_report`.

## Why input flags are not trusted

An imported payload is an untrusted external document.  Accepting `export_safe:
true` from the input would allow a crafted payload to inject entries with
sensitive counter keys, unredacted leak words, or over-long message summaries
while bypassing the safety gate that all internally produced entries must pass.

## Validation pipeline

After constructing a `LogEntry` from each raw JSON object (with label and counter
filtering applied), `import_json_logs` calls
`LogProcessor.validate_log_export_safety(entry)` — the mutating instance method.
On pass, it sets `entry.export_safe = True`, `entry.sanitized = True`, and
computes a fresh `entry.export_signature`.  On fail, the entry is dropped and its
rejection reasons contribute to the per-reason count in the report.

The module-level `validate_log_export_safety` function performs these checks (in
order):

| Check | Reason token |
| :--- | :--- |
| `message_summary` > 512 UTF-8 bytes | `message_summary_too_long` |
| `message_summary` contains an unredacted sensitive value | `message_contains_unredacted_sensitive_value` |
| `endpoint_pattern` does not match the sanitized form | `endpoint_pattern_not_sanitized` |
| `labels` count > 32 | `labels_count_exceeded` |
| Label key outside `ALLOWED_DIMENSION_VOCABULARY` | `invalid_label_key` |
| Label key or value looks like a hex hash or file path | `dimension_rejected_hash` / `dimension_rejected_filename` |
| Label value > 256 UTF-8 bytes | `label_value_too_long` |
| `counters` count > 32 | `counters_count_exceeded` |
| Counter key invalid | `invalid_counter_key` |
| Counter value is `bool` or non-`int` | `invalid_counter_value` |
| A key in `SENSITIVE_FIELD_HINTS` appears in labels or counters | `sensitive_hint_in_labels` / `sensitive_hint_in_counters` |
| A `DURABLE_LEAK_WORDS` word appears in `message_summary` without a `[REDACTED:]` marker nearby | `leak_category_word` |

Note: `_filter_labels` runs *before* validation and silently drops label pairs
whose key is outside the vocabulary or whose value looks like a hash or filename.
An entry with only unknown label keys arrives at validation with empty labels; the
validation check on those dropped pairs is therefore superseded by the earlier
filter.  Counter keys that match `COUNTER_KEY_PATTERN` but appear in
`SENSITIVE_FIELD_HINTS` (e.g. `password`, `secret`) are **not** filtered by
`_filter_counters` — they are caught by `validate_log_export_safety`.

## Rejection report

`LogProcessor.import_json_logs_with_report` returns `(List[LogEntry], Dict[str, int])`.
The second element maps each base reason token to the number of entries rejected
for that reason:

```python
entries, report = proc.import_json_logs_with_report(payload)
# report example: {"sensitive_hint_in_counters": 3, "leak_category_word": 1}
```

Reason tokens with a per-key suffix (e.g. `invalid_label_key:foo`) are normalised
to their base token (e.g. `invalid_label_key`) before counting, so the number of
distinct buckets stays bounded regardless of input cardinality.  No entry
content — ids, messages, label keys or values, counter keys or values — appears
in the report.

The module-level `import_json_logs_with_report` function is a convenience wrapper
that creates a fresh `LogProcessor` and delegates.

## Backward compatibility

`import_json_logs` (instance method and module-level function) still returns
`List[LogEntry]` and raises `AnalyticsImportError` for invalid compressed
payloads, exactly as before.  The only observable behaviour change is:

- Entries that claim `export_safe: true` or `sanitized: true` in the input
  payload are now validated; those that fail are dropped instead of returned.
- `export_safe`, `sanitized`, and `export_signature` on returned entries are
  always recomputed, never copied from the input.

Callers that relied on importing entries with pre-set flags (e.g. round-trip
tests feeding the output of `export_json_logs` back into `import_json_logs`)
continue to work: a legitimately exported entry carries content that passes
validation, so it is accepted and receives the same flags set via recomputation.

## Interface summary

```python
# Instance methods on LogProcessor
proc.import_json_logs(serialized, compressed=False, max_entries=64, max_import_bytes=MAX_IMPORT_BYTES)
    -> List[LogEntry]

proc.import_json_logs_with_report(serialized, compressed=False, max_entries=64, max_import_bytes=MAX_IMPORT_BYTES)
    -> Tuple[List[LogEntry], Dict[str, int]]

# Module-level convenience wrappers (create a fresh LogProcessor each call)
import_json_logs(serialized, compressed=False, max_entries=64, max_import_bytes=MAX_IMPORT_BYTES)
    -> List[LogEntry]

import_json_logs_with_report(serialized, compressed=False, max_entries=64, max_import_bytes=MAX_IMPORT_BYTES)
    -> Tuple[List[LogEntry], Dict[str, int]]
```

Both are re-exported by `analytics.__init__` and appear in `analytics.__all__`.
