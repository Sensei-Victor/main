### Security

- Canonical metadata hashing now serializes with `allow_nan=False`. Metadata
  containing `NaN`, `Infinity`, `-Infinity` or an overflowing literal such as
  `1e999` is rejected with `METADATA_INVALID_FIELD`, both at the embed API
  boundary and when unpacking envelopes.
- `sourceHash` and `proofId` are folded to lowercase before hashing and
  embedding, so the same statement always produces one canonical metadata
  hash. Lowercase input hashes exactly as before. Hashes recorded for
  upper- or mixed-case digests must be recomputed.
