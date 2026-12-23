# Agent Secrets agent instructions

Start with the [documentation index](docs/index.md). Read
[architecture.md](docs/architecture.md) for behavior and
[MCP_RESPONSE_STANDARD.md](docs/MCP_RESPONSE_STANDARD.md) for the
`rust-minijinja-v1` response profile.

## Workflow

`cargo xtask check` is the full non-mutating gate. It requires cargo-nextest.
Its `standard check` step also runs `xtask/check-bridge-only.sh`, which refuses
tracked code that writes text into an agent session without Agent Bridge;
reviewed exceptions live in `bridge-only.allow`.
Set `XTASK_TEST_TMPFS=0` to keep test temporaries off tmpfs. With prepared
dependencies, use `cargo nextest run -p agent-secrets --offline --locked` for
iteration. Add each new `tests/*.rs` as a module of `tests/it/main.rs`.
If socket-based CLI tests need a shorter Unix socket path, set
`AGENT_RUN_TEST_SOCKET_TMP` to a short writable directory with protected
ancestors.

Use `cargo xtask add-tool NAME --effect read --response entity|page|ack` to add
a typed skeleton. The Rust registry in `src/tools/mod.rs` defines the tools.
`schemas/tools.json` is an exported snapshot. Run `cargo xtask contract update`
explicitly and review the diff. Generated stubs block release until their
behavior and tests are reviewed.

## Boundaries

Keep the service on one Linux host under its dedicated Unix UID. Derive caller
authority from kernel peer credentials. Treat project labels as metadata and
keep owner mutations and trusted value retrieval out of MCP. Hub administration
requires owner proof and uses only its explicit operation allowlist.

Keep credentials out of diagnostics, audit, metadata, fixtures and MCP views.
No operation returns a value: `run` gives a command only markers, and the service
substitutes values in TLS connections to allowed hosts. Accept requests only over the
Unix socket and open outbound connections only to allowed hosts. Keep legacy protected records
encrypted and disabled, with redacted metadata and revocation available only
to the owner.
Reserve MCP stdout for protocol traffic. Render normal MCP text with strict
embedded MiniJinja over small typed views. Preserve execution outcome, exact
identifiers and recovery information even when rendering fails.

Use Rust 2024, resolver 3, the pinned toolchain, the committed application lock,
`publish = false` and shared lints. Avoid Python and Node scripting dependencies.
Additional service or database infrastructure needs a product requirement.

## Delivery

The Linux service and its clients use one binary. Package locally only after
committing source. Release preparation defaults to preview and never pushes.
The publisher checks qualification, tag/source/run identity, cargo-deny,
unfinished stubs and the actual payload. Keep qualification tied to evidence.
Pruning, systemd changes and MCP host registration require explicit action.
Template updates are dry-run three-way plans. Resolve conflicts through Git
review. Report native and host tests as passed only when those runs provide
evidence.
