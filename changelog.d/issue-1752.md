### Fixed

- Show "Dispute status unavailable" on provenance results when the open
  dispute count read fails. `useOpenDisputeCount` now returns a
  discriminated loading, known, or unavailable state, and the provenance
  record carries that status, so a failed read is no longer shown the
  same way as a known zero open disputes (#1752).
