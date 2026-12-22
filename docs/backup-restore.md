# Backup archive restoration

The restore command decrypts a backup and validates the complete tar archive before extracting any archived file.

~~~bash
./scripts/restore.sh <backup-file.gpg> [--output-dir <path>] [--encryption-key <key>]
~~~

The validator requires one top-level backup directory and exactly one root manifest.json. It rejects absolute paths, parent traversal, duplicate paths, links, devices, FIFOs, and unsupported entry types. Every manifest item must identify exactly one archived file by basename, and its SHA-256 digest must match before extraction begins.

Files are created exclusively with restrictive permissions. Existing backup directories are not overwritten. If validation fails, no archive members are extracted and the restore command stops without generating a restore plan.

Run focused tests with:

~~~bash
python -m unittest backend.test_restore_archive
~~~
