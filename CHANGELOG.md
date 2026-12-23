# Changelog

## Unreleased

- `cargo xtask standard check` now runs `xtask/check-bridge-only.sh`, which
  refuses tracked code that writes text into an agent session without Agent
  Bridge.

## 0.1.4

### Changed

- New keys are trusted. CLI `put` defaults to trusted and accepts
  `--mode trusted` for compatibility.
- Existing protected records stay encrypted and disabled. Only the owner can
  list their redacted metadata or revoke them. Historical request audit
  entries remain readable.
- The packaged service uses only Unix sockets.

### Removed

- Protected HTTPS forwarding, the CLI `request` and `proxy` commands, the
  Unix `request` operation and the `secret_http_request` MCP tool.

## 0.1.3

### Added

- Fresh vault setup with Agent Hub 0.4.56 using an owner-only terminal code
  from `agent-secrets init` and a short-lived, single-use setup ticket. The
  same flow converts a legacy vault while preserving its entries and grants.

### Changed

- The example service starts a fresh vault uninitialized and locked without
  `--key-file`. Legacy installations keep their existing key configuration
  until conversion to passkey mode.

## 0.1.2

### Added

- Optional passkey and recovery unlock with Agent Hub 0.4.54. Activation
  re-encrypts the vault with a fresh data key and converts it to a format
  that starts locked and cannot be opened by legacy executables.
- Owner Hub sessions with per-tab logout and a global vault lock that
  blocks new agent credential access until unlock.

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
