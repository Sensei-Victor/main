### Security

- Report files over the secret scanner size cap as explicit
  `unscanned_oversized_file` findings instead of returning no findings.
  Oversized files are not read, the finding is not written to the baseline
  by `--update-baseline`, and a baseline entry cannot suppress it (#1781).
