# Agent Secrets

Agent Secrets manages credentials for agents on one Linux host. A service
running under a dedicated Unix UID stores the credentials and enforces access
per key. The CLI and stdio MCP server connect over a Unix socket.

A credential value never leaves the service except inside an HTTPS or secure
WebSocket request to a host the owner allowed for that key.
`agent-secrets run` starts a command with an inert marker in the usual variable.
The service replaces the marker on the way to the host and masks the value in the
response. The same script runs unchanged elsewhere with the real value.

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
secret. Fresh setup uses Agent Secrets 0.2.1 and Agent Hub 0.4.60.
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
  --uid 2001 --domain api.example.com < /path/to/private/value
```

A permitted account can then use the key without seeing it.

```sh
agent-secrets run --secret EXAMPLE_API -- sh -c \
  'curl -H "Authorization: Bearer $EXAMPLE_API" https://api.example.com/v1/status'
```

Programs need standard proxy and certificate settings and HTTP/1.1. See
[running a command](docs/operations.md#run-a-command) for the limits.

Use [the CLI reference](docs/operations.md#cli) for rotation, grant changes,
revocation and allowed hosts. For MCP registration and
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
