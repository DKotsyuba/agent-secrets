# Changelog

## Unreleased

### Changed

- Delivery uses the shared crate `agent-mcp-delivery` from github.com/DKotsyuba/agent-mcp-libs (pinned by commit) instead of a private copy; the installer now refuses a bundle for another product or target and a missing installation lock in an existing layout. Its tests are the product's `tests/delivery.rs`. The gate runs `cargo test --doc` only when a workspace member has a library target, because with none Cargo fails instead of selecting zero doctests.
- Responses are rendered by the shared crate `agent-mcp-presentation` from github.com/DKotsyuba/agent-mcp-libs (pinned by commit) instead of a private copy; rendered output is unchanged.
- Stale test scratch cleanup accepts only canonical decimal PIDs and is skipped when the PID namespace is unknown.
- Gate test scratch directories are named with the PID namespace and a random suffix, and stale cleanup only removes directories of exited processes from the same namespace.
- The integration-test check ignores commented-out module lines and requires `autotests = false`.
- CI installs cargo-nextest into a runner-owned directory added to `PATH` (macOS runners lack `~/.cargo/bin`).
- `cargo xtask check` follows the Rust gate standard: tests run under cargo-nextest (required; CI installs 0.9.149 from a checksum-verified archive) with every failure reported, doctests via `cargo test --doc`, and test temporaries in a fresh tmpfs directory (`XTASK_TEST_TMPFS=0` opts out). Integration tests build into one `it` binary: every `tests/*.rs` must be a module of `tests/it/main.rs`. Release acceptance runs `--test it <suite>::` filters and refuses a filter that selects no tests. The dev profile keeps line-table debug info only (`--profile debugging` for full).
- Run release checks and payload construction in parallel while keeping publication gated on both.
- Seed separate check/package dependency caches from main; document focused checks for local iteration.
- Reuse Cargo dependency builds and versioned cargo-deny tooling in CI and release jobs.
- Run Clippy/tests once for featureless workspaces; retain both default and all-features configurations when workspace features exist.

### Fixed

- Modern MCP 2026-07-28 tools/list includes a 60000 ms private cache lifetime; legacy catalog responses stay unchanged.
- Raw stdio regression tests cover modern/legacy tools/list and modern server/discover; supported protocol revisions are explicit.

### Added

- Initial agent-secrets working set: the read-only `get_status` identity tool and
  the local development gate.

No published release is implied by the Cargo package version.
