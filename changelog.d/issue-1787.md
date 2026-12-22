### Added
- Shared canonical JSON hashing vectors under `devx/fixtures/canonical-json/` covering nested objects, Unicode, digest-case folding and rejected non-finite values, executed by the backend, CLI and frontend test suites (#1787).

### Fixed
- CLI `canonicalMetadataHash` and frontend `serializeManifest` now recursively sort nested object keys and preserve nested fields (such as `selectiveDisclosure`) instead of relying on a top-level `JSON.stringify` replacer.
- CLI and frontend canonical JSON serialization now match the backend's ASCII escaping and lowercase top-level `sourceHash`/`proofId` folding, and reject `NaN`/`Infinity` consistently (#1787).
