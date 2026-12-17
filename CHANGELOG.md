# Changelog

## Unreleased

## 0.1.1 - 2026-12-17

### Changed

- The trusted CLI runner replaces literal occurrences of supplied secret values
  with `[REDACTED]` in child stdout and stderr by default.

## 0.1.0 - 2026-12-17

### Added

- Dedicated Linux secret service with local Unix socket access, owner
  administration, per-key Unix UID grants and metadata-only audit.
- Protected HTTPS requests, a loopback proxy and a trusted CLI runner.
- Owner CLI operations to create, rotate, replace UID grants and revoke keys
  using revision checks for changes to existing keys.
- MCP metadata listing and protected requests alongside `get_status`.
- Example systemd unit and operator guidance for setup, backup, recovery and
  optional Hub administration.
