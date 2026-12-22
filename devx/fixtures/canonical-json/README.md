# Canonical JSON Hashing Vectors

Deterministic, synthetic test vectors shared by the Python backend
(`backend/envelope.py`), the TypeScript CLI (`cli/src/hashing.ts`,
`cli/src/metadata.ts`, `cli/src/manifest.ts`) and the frontend manifest
serializer (`frontend/src/proofManifest.ts`). They prove that every
implementation produces the same canonical string and SHA-256 digest.

## Contents

- `vectors.json` — Contains:
  - `encoding`: the shared canonical encoding rules.
  - `vectors`: inputs with their expected `canonical` string and `sha256`
    digest, covering flat objects, nested objects and arrays, empty containers,
    Unicode keys/values and control escapes, top-level `sourceHash`/`proofId`
    case folding, and the existing pinned metadata statement.
  - `rejectedNonFinite`: inputs plus a JSON path whose placeholder value must be
    replaced with `NaN`, `Infinity` or `-Infinity`; both canonical serialization
    and hashing must reject these instead of emitting `null` or a bare token.

## Canonical Encoding Contract

- **Object keys**: sorted recursively by Unicode code point; array order is
  preserved.
- **Separators**: compact `,` and `:` with no insignificant whitespace.
- **Strings**: ASCII-only escaping matching Python
  `json.dumps(..., ensure_ascii=True)`, including lowercase `\uXXXX` escapes
  and surrogate pairs for astral code points.
- **Hex digest fields**: top-level `sourceHash` and `proofId` values that are
  exactly 32-byte hex strings are folded to lowercase before serialization;
  nested fields keep their original case.
- **Non-finite numbers**: `NaN`, `Infinity` and `-Infinity` anywhere in the
  input are rejected; they are never serialized.
- **Digest**: SHA-256 of the UTF-8 bytes of the canonical string, lowercase hex.

## Verification

- Backend (from `backend/`):
  ```bash
  python -m pytest test_canonical_json_vectors.py
  ```
- Devx fixture checks (from the repository root):
  ```bash
  python -m pytest devx/test_canonical_json_vectors.py
  ```
- CLI (from `cli/`):
  ```bash
  npm test -- test/canonical-json-vectors.test.ts
  ```
- Frontend (from `frontend/`):
  ```bash
  npm test -- src/canonicalJson.vectors.test.ts
  ```
