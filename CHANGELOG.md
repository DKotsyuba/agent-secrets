# Changelog

## Unreleased

### Added

- Dedicated Linux secret service with local Unix socket access, owner
  administration, per-key Unix UID grants and metadata-only audit.
- Protected HTTPS requests, a loopback proxy and a trusted CLI runner.
- Owner CLI operations to create, rotate, replace UID grants and revoke keys
  using revision checks for changes to existing keys.
- MCP metadata listing and protected requests alongside `get_status`.
- Example systemd unit and operator guidance for setup, backup, recovery and
  optional Hub administration.
