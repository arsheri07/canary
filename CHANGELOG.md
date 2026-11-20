# Changelog

## 2026-11-20

### Added
- **Signed baselines.** Every snapshot carries an HMAC-SHA256 signature keyed by a random 256-bit secret in `~/.canary/baseline.key` (created with mode `0600`). `check` and `watch` verify it in constant time and refuse a tampered baseline with exit code 3.
- **`.canaryignore`.** Glob patterns (one per line, `#` comments) for files that churn on purpose. Patterns are frozen into the signed baseline at `baseline` time, so editing the ignore file later cannot hide changes; the ignore file itself is never ignored.
- `check --json` reports `baseline_signed`.
- `CANARY_HOME` environment variable to relocate the store (used by the tests).
- 11 tests (47 total), including attacks on Canary's own baseline.

### Changed
- Snapshots are written atomically (temp file + `os.replace`).
- Baselines saved before this release load as "unsigned" with a warning instead of failing; re-run `baseline` to sign them.

### Fixed
- `check --json --update` returned before re-baselining, so the update never happened.

## 2026-08-26
- Initial release: SHA-256 fingerprinting, Shannon entropy, six-signal ransomware scoring, 36 tests.
