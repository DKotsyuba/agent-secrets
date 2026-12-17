# Agent Secrets

Agent Secrets manages credentials for agents on one Linux host. A service
running under a dedicated Unix UID stores the credentials and enforces access
per key. The CLI and stdio MCP server connect over a Unix socket.

- **Protected** keys let a permitted account send an authenticated JSON request
  to one owner-approved HTTPS URL and method. The service supplies the bearer
  credential to the upstream.
- **Trusted** keys give a permitted process the actual value in its environment.
  `agent-secrets run` masks exact injected values in the command's stdout and
  stderr, including matches split across writes. The default marker is
  `[REDACTED]`.
  Use this mode only when the process, its descendants and the account running
  it can handle the credential.

A project label organizes keys. Linux UIDs determine who can use them, so agents
sharing a UID share the same access across projects. An allowed protected request
can still spend money, consume quotas or change upstream state.

## Install and set up

For a fresh Linux installation, have the host administrator install the
binary and configure the service, owner UID and trusted socket. The service
starts locked and uninitialized without vault key files. As the configured
owner, run `agent-secrets init` in a private interactive terminal, enter the
one-time code in your trusted Agent Hub, and enroll a passkey and recovery
secret. Fresh setup uses Agent Secrets 0.1.3 and Agent Hub 0.4.56.
Follow the [service setup and owner walkthrough](docs/operations.md#service-setup).
For an existing legacy vault, follow the
[upgrade procedure](docs/operations.md#upgrade-a-legacy-vault) before editing
the installed unit.

## CLI example

After setting up and opening the vault, run
`agent-secrets list` to see accessible metadata. The CLI and MCP use the
system socket and configured service UID by default. This owner example creates
a key and grants it to the example UID `2001`. Before supplying a credential,
replace the example URL with an approved HTTPS endpoint on a domain you
control, and replace the UID with the intended account's numeric UID. Use a
DNS hostname. The service rejects `.invalid`, `.test`, localhost and IP
addresses. Supply the value from an owner-private file through stdin.

```sh
agent-secrets put EXAMPLE_API --description "Example API" --project demo \
  --mode protected --url https://api.example.com/v1/action --method POST \
  --uid 2001 < /path/to/private/value
```

A permitted account can then call it with JSON on stdin.

```sh
printf '%s\n' '{"dry_run":true}' | agent-secrets request EXAMPLE_API
```

Use [the CLI reference](docs/operations.md#cli) for rotation, grant changes,
revocation, trusted commands and the loopback proxy. For MCP registration and
optional Hub administration, follow the [operator guide](docs/operations.md).

## MCP tools

| Tool | Purpose |
| --- | --- |
| `get_status` | Report server identity and status. |
| `list_secrets` | List key metadata visible to the caller's Unix UID. |
| `secret_http_request` | Use a protected key for its approved HTTPS request. |

## Development

Read [AGENTS.md](AGENTS.md) and the [architecture](docs/architecture.md) before
changing the service boundary or tool contract. Run
`cargo nextest run -p agent-secrets --offline --locked` for focused checks with
prepared dependencies and `cargo xtask check` for the full gate. See
[SECURITY.md](SECURITY.md) for credential handling and reporting.
