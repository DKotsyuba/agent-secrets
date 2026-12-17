---
name: agent-secrets
description: Discover Agent Secrets status and UID-visible key metadata through local MCP tools.
---

# Agent Secrets

Use `get_status` to identify the server and `list_secrets` to find the exact
key name among the metadata visible to your Unix UID. Keep credentials out of
tool arguments. Legacy protected keys are disabled and only the owner can
list or revoke them.

An unavailable key may require owner action. Give the owner the key name and
requested use without requesting any value, setup code, ticket or unlock
proof. The configured owner runs `agent-secrets init` privately and completes
setup in their trusted Hub. MCP provides status and metadata only. Use the
permitted CLI runner only when the user explicitly authorizes giving the
command the actual credential. The command or its descendants can copy the
value. Exact-value masking on stdout and stderr reduces accidental disclosure.

Project labels organize metadata. Agents sharing a Unix UID share the same
grants across projects.
