# Agent Secrets

Agent Secrets manages credentials for agents on one Linux host. A service
running under a dedicated Unix UID stores the credentials and enforces access
per key. The CLI and stdio MCP server connect over a Unix socket.

Trusted keys give a permitted process the actual value in its environment.
`agent-secrets run` masks exact injected values in the command's stdout and
stderr, including matches split across writes. The default marker is
`[REDACTED]`. Masking reduces accidental disclosure. Use the runner only when
the process, its descendants and the account running it can handle the value.

A project label organizes keys. Linux UIDs determine who can use them, so agents
sharing a UID share the same access across projects.

Agent Secrets 0.1.4 removes protected HTTPS forwarding and the loopback proxy.
Existing protected keys stay encrypted and disabled. See the
[upgrade policy](docs/operations.md#upgrade-from-protected-forwarding).

## Install and set up

For a fresh Linux installation, have the host administrator install the
binary and configure the service, owner UID and trusted socket. The service
starts locked and uninitialized without vault key files. As the configured
owner, run `agent-secrets init` in a private interactive terminal, enter the
one-time code in your trusted Agent Hub, and enroll a passkey and recovery
secret. Fresh setup uses Agent Secrets 0.1.4 and Agent Hub 0.4.57.
Follow the [service setup and owner walkthrough](docs/operations.md#service-setup).
For an existing legacy vault, follow the
[upgrade procedure](docs/operations.md#upgrade-a-legacy-vault) before editing
the installed unit.

## CLI example

After setting up and opening the vault, run
`agent-secrets list` to see accessible metadata. The CLI and MCP use the
system socket and configured service UID by default. In passkey mode the owner
administers keys in Hub. In legacy mode the owner can also use the CLI. This
example creates a key and grants it to the example UID `2001`. Replace the UID with the
intended account's numeric UID. Supply the value from an owner-private file
through stdin.

```sh
agent-secrets put EXAMPLE_API --description "Example API" --project demo \
  --uid 2001 < /path/to/private/value
```

A permitted account can then supply the credential to its trusted command.

```sh
agent-secrets run --secret EXAMPLE_API -- /path/to/trusted-command
```

Use [the CLI reference](docs/operations.md#cli) for rotation, grant changes,
revocation and trusted commands. For MCP registration and
optional Hub administration, follow the [operator guide](docs/operations.md).

## MCP tools

| Tool | Purpose |
| --- | --- |
| `get_status` | Report server identity and status. |
| `list_secrets` | List key metadata visible to the caller's Unix UID. |

## Development

Read [AGENTS.md](AGENTS.md) and the [architecture](docs/architecture.md) before
changing the service boundary or tool contract. Run
`cargo nextest run -p agent-secrets --offline --locked` for focused checks with
prepared dependencies and `cargo xtask check` for the full gate. See
[SECURITY.md](SECURITY.md) for credential handling and reporting.
