### Fixed
- Bound the decompressed size of compressed analytics log imports: imports now reject oversized, truncated, or undecodable compressed payloads instead of falling back to plain text, with a new max_import_bytes limit (default 4,194,304).
