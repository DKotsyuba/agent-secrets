# Agent Secrets documentation

Start with the [README](../README.md) for an overview, or open the guide for your task.

## Getting started and operations

- [Service setup](operations.md#service-setup) — accounts, systemd unit, socket access and first owner setup.
- [CLI](operations.md#cli) and [running a command](operations.md#run-a-command) — commands, allowed hosts, markers and program limits.
- [Upgrade to the marker proxy](operations.md#upgrade-to-the-marker-proxy) and [upgrade from protected forwarding](operations.md#upgrade-from-protected-forwarding).
- [MCP registration](operations.md#mcp-registration) — the read-only tools `get_status` and `list_secrets`.
- [Backup and restore](operations.md#backup-and-restore) and [passkey vault recovery](operations.md#recover-a-passkey-vault).
- [Hub administration](operations.md#hub-administration) — unlocking, keys, hosts, grants and audit.

## Architecture and contracts

- [Architecture](architecture.md) — authorization, local wire protocol, marker proxy and vault modes.
- [Security boundary](../SECURITY.md) — trust model, masking limits and private reporting.

## Contributor and family standards

- [Agent instructions](../AGENTS.md) — checks, boundaries and delivery rules.
- [Delivery and development](delivery.md) — platform support, checks, packaging and releases.
- [MCP response standard](MCP_RESPONSE_STANDARD.md) — the `rust-minijinja-v1` response profile.
- [Read-only observation](READ_ONLY_OBSERVATION.md) — guidance for programmatic readers.
- [Family contract summary](FAMILY_CONTRACT.md).

## Supporting files

- [systemd unit](../packaging/agent-secrets.service)
- [Agent skill](../skills/agent-secrets/SKILL.md)
- [MCP tool schemas](../schemas/tools.json)
- [Changelog](../CHANGELOG.md)
