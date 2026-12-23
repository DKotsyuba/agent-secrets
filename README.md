# Agent Secrets

Coding agents need API keys to do real work, but a key placed in an environment variable or a file can end up in a log, a commit or a prompt. Agent Secrets keeps the keys inside a separate Linux service. A command gets a harmless marker instead of the key, and the service swaps in the real value only on the way to a host you allowed.

## What you can do

- **Keep values away from agents.** No command, tool or API returns a stored value. Printing the variable shows only a marker that stops working when the command ends.
- **Limit where each key can go.** Give every key a list of hosts such as `api.example.com` or `*.example.com`. Requests to other hosts carry only the marker.
- **Decide who can use a key.** Grant each key to specific Linux accounts, withdraw it at any time and review its use in the audit.
- **Leave scripts unchanged.** Programs read the usual variable, such as `OPENAI_API_KEY`, so the same script runs in CI with the real value.

## Quick start

Requires Linux x86-64 and `curl`. Install version `0.2.1` and verify the binary:

```sh
curl -fsSL https://github.com/DKotsyuba/agent-secrets/releases/download/v0.2.1/install.sh | bash -s -- --version 0.2.1 --repo DKotsyuba/agent-secrets
"$HOME/.local/bin/agent-secrets" --version
```

You should see `agent-secrets 0.2.1`. The installer verifies checksums. It starts no service and changes no system settings.

Keys live in a system service under its own account, which a host administrator sets up once. Follow [service setup](docs/operations.md#service-setup). Passkey setup and key administration need [Agent Hub](https://github.com/DKotsyuba/agent-hub/releases/tag/v0.4.60) 0.4.60 or newer.

With the service running and a key granted to your account, use it without seeing it:

```sh
agent-secrets run --secret EXAMPLE_API -- sh -c \
  'curl -H "Authorization: Bearer $EXAMPLE_API" https://api.example.com/v1/status'
```

## How it fits

You ask an agent to check usage at a provider. The agent sees that `EXAMPLE_API` exists and may be sent to `api.example.com`, then runs a script through `agent-secrets run`. The script sends the marker as if it were the key. The service checks the account, the key and the host, records the use, puts the real value into the request and masks it in the response.

Agent Secrets works alongside the rest of the local stack:

- **Agent Hub** is where the owner unlocks the vault with a passkey, adds keys, sets hosts and grants, and reads the audit.
- **Claude Code, Codex and other MCP clients** can list key names and allowed hosts, never values.
- **Agent Run** workers use the keys granted to their Linux account.

## Limits

Markers work in HTTPS and secure WebSocket requests over HTTP/1.1 on port 443, from programs that honor the standard proxy and certificate settings. They do not work for databases, SSH, gRPC or APIs that sign requests with the key, such as AWS. A process that may use a key can still do anything the key permits at its allowed hosts. See [running a command](docs/operations.md#run-a-command) and the [security boundary](SECURITY.md).

## Documentation

- [Documentation index](docs/index.md) — full map of guides, contracts and references
- [Operations](docs/operations.md) — service setup, CLI, upgrades, MCP registration, backup and recovery
- [Architecture](docs/architecture.md) — authorization, socket protocol, marker proxy and vault modes
- [Delivery and development](docs/delivery.md) — checks, packaging, releases and platform support
- [Security boundary](SECURITY.md) — trust model and private reporting
- [Agent instructions](AGENTS.md) · [Agent skill](skills/agent-secrets/SKILL.md) · [Changelog](CHANGELOG.md)
