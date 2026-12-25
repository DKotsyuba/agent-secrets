# Changelog

## Unreleased

### Changed

- Rust 1.101.0 builds and checks the project. New dependency releases are resolved only
  after they are a week old. Unused dependencies fail the lint check. Release
  binaries no longer contain build machine paths.

## 0.2.1

### Added

- A wildcard such as `*.example.com` in the allowed hosts of a key. It covers every
  host exactly one label below the name. A vault with a wildcard does not load in
  0.2.0, and Agent Hub needs 0.4.60 to show it.
- Public releases for Linux x86-64 with an `install.sh` that verifies checksums.
- A documentation index and a delivery guide.

## 0.2.0

### Added

- A marker proxy in the service. It replaces markers with values in HTTPS and WSS
  requests to allowed hosts and masks the values in responses. Each request is
  checked against the current vault and recorded before it is sent.
- Allowed hosts and a body permission for each key, set with `put` or the owner
  operation `domains`, and shown by `list` and the MCP tool `list_secrets`. A key
  without allowed hosts cannot be used.

### Changed

- `run` gives the command a marker instead of the value, together with proxy and
  certificate settings. The command inherits stdout and stderr directly.
- On a terminal, `run` leaves Ctrl-C and Ctrl-\ to the command and returns its status.
- The packaged service may use IPv4 and IPv6 to connect to allowed hosts.
- In passkey mode the owner UID administers keys only with a session through
  the `hub` wrapper. Without one it lists and uses only keys granted to it, and
  CLI administration returns `forbidden`. Legacy mode is unchanged.
- Administration and key use have separate audit logs of 1000 records each.
  Repeated use collapses into one record with a count, refusals carry a reason,
  and successful `list` and `audit` calls are no longer recorded.
- 0.1.4 state loads unchanged, but 0.1.4 cannot load state with the new fields.
- `cargo xtask standard check` now runs `xtask/check-bridge-only.sh`, which
  refuses tracked code that writes text into an agent session without Agent
  Bridge.

### Removed

- The Unix operation `env` and the output masking of `run`. No operation returns a
  credential value.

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
