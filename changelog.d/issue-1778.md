### Security
- `scripts/backup.sh` now fails closed: it exits non-zero before archiving when no GPG recipient or symmetric key is configured, instead of generating a random key and printing it to CI logs (#1778).

### Added
- `--encryption-key-file <path>` / `BACKUP_ENCRYPTION_KEY_FILE` for `scripts/backup.sh`; gpg reads the passphrase from the file so the key stays out of argv. `--encryption-key` is deprecated and warns (#1778).

### Fixed
- `scripts/backup.sh --output-dir` now stages the backup inside the output directory, so `tar` can find it and the backup drill no longer fails with "Cannot open" (#1778).
