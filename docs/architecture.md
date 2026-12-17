# Architecture

One binary provides the Linux secret service, its CLI clients and a stdio MCP
adapter. The service runs under a dedicated Unix UID and owns the persistent
vault state. The CLI and MCP adapters connect to its Unix socket.
Hub 0.4.56 provides a same-origin owner administration adapter for setup and
ongoing administration.

## Authorization

The service reads the caller UID from kernel peer credentials. The configured
owner UID can administer keys and read the audit trail. The owner has access
to all keys. For other callers, list and use are scoped to the UIDs granted on
each key. An empty grant list limits access to the owner. Every process under
a given UID has the same authority, across all projects.

A key name is globally unique and matches `[A-Z][A-Z0-9_]{0,63}`. The
optional project slug is an organizational label. The owner chooses the key's
mode at creation. Grant edits change UIDs only. Rotation changes the value
only. A stale revision cannot overwrite a concurrent change.

Protected use sends the stored value as a bearer credential to the exact
configured HTTPS URL and method. Protected values use only visible ASCII
bytes (`0x21` through `0x7E`). POST sends JSON and GET requires a null
request body. A protected request exposes the status and JSON body returned
by the approved upstream. Treat that upstream as trusted with the credential
and request, and treat its output as data. Use can incur costs and produce side
effects. Trusted use delivers the actual value to the CLI runner for injection
into the child process environment. The process can pass it on or disclose it.

The CLI and MCP verify the server UID. With both environment overrides omitted,
they use `/run/agent-secrets/secrets.sock` and the numeric UID in the root-owned
`/etc/agent-secrets/server.uid`. Custom clients and portable tests should set
`AGENT_SECRETS_SOCKET` and `AGENT_SECRETS_SERVER_UID` together.

## Local wire protocol

Each Unix socket connection carries one bounded UTF-8 JSON request line and
one bounded UTF-8 JSON reply line. A request is an object with an `op` field.
The reply is `{"ok":true,"data":…}` on success or
`{"ok":false,"error":"fixed_code"}` on failure. Error codes are
`invalid_request`, `forbidden`, `not_found`, `conflict`, `unavailable`,
`upstream` and `expired`.

| Operation | Additional request fields | Success data | Access |
| --- | --- | --- | --- |
| `list` | None | Array of visible metadata records | Caller-scoped |
| `audit` | None | Newest-first audit array | Owner |
| `put` | Metadata fields except `revision`, plus string `value` | `{"name":string}` | Owner |
| `rotate` | `name`, `revision`, string `value` | `{"name":string}` | Owner |
| `grant` | `name`, `revision`, array `uids` | `{"name":string}` | Owner |
| `revoke` | `name`, `revision` | `{"name":string}` | Owner |
| `request` | `name`, `body` (JSON or null) | `{"status":number,"body":JSON}` | Protected key, permitted UID |
| `env` | `name` | `{"value":string}` | Trusted key, permitted UID |

Every metadata record includes `name` and `description` as strings,
`project` as a slug or null, `mode` as `protected` or `trusted`, `url`
as a string or null, `method` as `GET`, `POST` or null, `uids` as an
array of numeric Unix UIDs, `expires_at` as Unix seconds or null and
`revision` as an unsigned integer in the JavaScript safe integer range.
Protected keys require a URL and method. Trusted keys require both fields
to be null. `put` creates a new key and returns `conflict` on a duplicate.
`grant` replaces the grant list, including clearing it with `[]`, and
increments the revision under the same limits as other revision changes.
`revoke` removes the key immediately for subsequent operations.

Every audit entry contains numeric Unix seconds `at`, numeric `uid`, string
`op`, `name` as a string or null, and boolean `ok`. Audit records grant
changes and excludes values and request payloads.

## Client boundaries

The trusted CLI runner is the supported consumer of `env`. The service
authorizes it by peer UID and key mode, so any process under an eligible UID
with socket access can read a trusted value using the wire protocol.
The runner inherits stdin and captures the child's stdout and stderr in
separate pipes. Each byte stream has its own incremental matcher for all
nonempty injected values. It retains only a possible match prefix between
reads and replaces the union of overlapping matches with a marker that cannot
form an injected value within the marker or across its edges.
Bounded output queues keep backpressure local to each stream and output
errors stop the command. After the child exits, each pipe has a cumulative read
budget. Downstream writes can finish at the reader's pace. This filtering
protects captured output from accidental exact-value disclosure. The child still receives the actual
values and runs with the caller's authority.

The authoritative MCP registry is `src/tools/mod.rs` and `schemas/tools.json`
is its exported snapshot. MCP exposes `get_status`, `list_secrets` and
`secret_http_request`. Grant replacement, other owner operations and trusted
value retrieval are unavailable over MCP. The adapter renders bounded typed
views with strict embedded MiniJinja under the
[MCP response standard](MCP_RESPONSE_STANDARD.md), with protocol traffic only
on stdout. Treat provider response bodies as untrusted input to presentation.

The CLI proxy binds to `127.0.0.1` and accepts `POST /` using an ephemeral
bearer token independent of the upstream secret. Its actual URL and token
appear only on terminal stderr. The proxy uses a 15-second timeout. The
service still applies the launcher UID's protected key permissions for
forwarded requests. For an upstream POST, a timeout, upstream error or lost
reply can leave the effect uncertain.

## Hub administration and vault modes

Agent Secrets owns the vault and enforces credential grants. Hub is the owner
UI and transport. All operations below require the configured owner peer UID
on the Unix socket. The existing direct CLI and agent operations retain their
UID checks while the vault is open.

On a clean state directory, omitting `--key-file` starts the service in
uninitialized mode, locked across restarts and without vault keys on disk.
In legacy mode, the service opens the vault with its matching master key file.
Startup fails closed for legacy state with a missing or invalid key and for
incomplete or corrupt existing vault state. Explicit `--key-file` retains legacy startup
behavior. A v2 vault ignores that argument and starts locked.

Setup writes `vault.bin` atomically in `agent-secrets/v2` format, using the
same activation path as legacy conversion. It encrypts the vault with a fresh
random 32-byte data key and saves only authenticated passkey and recovery
wrappers for that key. Conversion preserves legacy entries and grants, and
refused setup leaves legacy state intact. Passkey mode rejects reinitialization.
A failed reply after the rename can leave setup committed. Keep the
recovery secret and check `vault_status` before deciding how to proceed.

Hub uses same-origin HTTPS `POST /api/v1/secrets` with
`Content-Type: application/json`, the existing origin protections, and
`Cache-Control: no-store` on replies. The header `X-Secrets-Token` carries
the setup ticket, legacy static token or daemon-generated opaque passkey
session, depending on the operation. Keys, IDs, tickets, tokens and sessions
are 64 lowercase hex characters. Passkey IDs
are SHA-256 hashes of the WebAuthn credential's raw ID.

Unlock requires possession of secret wrapping material. Hub requires a
discoverable WebAuthn credential with PRF and explicit user verification.
The browser derives a 32-byte wrapping key locally via HKDF from the PRF
output and sends it through private same-origin HTTPS to Hub, which forwards
it over the Unix socket. Recovery uses a browser-generated random 32-byte
secret through the same path. The daemon authenticates the unwrap against
the stored slots on every unlock, including while already open. Public
credential IDs and assertion fields confer no authority. The daemon keeps
no WebAuthn public keys and performs no server-side assertion signature check.

| HTTP `op` | Additional body fields | Required header | Success `data` |
| --- | --- | --- | --- |
| `vault_status` | None | None | `{"mode":"uninitialized"\|"legacy"\|"passkey","locked":boolean}` |
| `vault_pair` | `code` (16 lowercase hex characters) | None | `{"ticket":string,"expires_in":900}` |
| `vault_setup` | `id`, `key`, `recovery` (all distinct and nonzero) | Setup ticket | `{"session":string}` |
| `vault_unlock` | `key` (PRF-derived key or recovery secret) | None | `{"session":string}` |
| `vault_activate` | `id`, `key`, `recovery` (all distinct and nonzero) | Legacy token | `{"session":string}` |
| `vault_keys` | None | Session | `{"ids":string[]}` (passkey IDs only) |
| `vault_add` | `id`, `key` | Session | `{"done":true}` |
| `vault_remove` | `id` | Session | `{"done":true}` |
| `vault_recovery` | `recovery` | Session | `{"done":true}` |
| `vault_logout` | None | Session | `{"done":true}` |
| `vault_lock` | None | Session | `{"done":true}` |

The local owner-only `vault_init` operation takes no additional fields and
returns `{"code":string,"expires_in":600}` to the interactive CLI. It is
absent from public GET, HTTP POST, the `hub` wrapper and MCP. The service
generates the code and ticket with OS cryptographic randomness and retains
only hashes in memory. Pairing and setup check and consume proofs under the
vault lock. The code is single-use, expires after 10 minutes and is
invalidated after five wrong attempts. The 15-minute, single-use ticket
authorizes only setup in uninitialized or legacy mode. Reissuing a code or
restarting the service invalidates outstanding codes and tickets.

Activation with a static token is legacy-only. Once activated, the static token grants no
access. Sessions last at most 12 hours. Logout revokes the tab's session.
Lock revokes all sessions and locks the daemon against new agent access.
Lock can race a protected request already in flight. The caller can receive
`unavailable` even if the upstream action succeeded and the service could
no longer record it in the audit trail. Check the upstream outcome before
retrying.
Passkey removal and recovery replacement revoke other sessions. The vault
supports up to eight passkeys and requires at least one.

Hub forwards `vault_status`, `vault_pair`, `vault_unlock` and `vault_activate`
with the body unchanged. It adds a top-level `ticket` from the header to
`vault_setup`, and a top-level `session` to the session-authenticated vault
operations.
For `list`, `audit`, `put`, `grant`, `rotate` and `revoke`, Hub sends
`{"op":"hub","session":string|null,"request":object}`, with the original
wire request as `request`. Hub sends null only after verifying the legacy
static token against the private owner token file. The daemon allows only
those six inner operations and checks mode and session atomically under the
same vault lock before dispatch. The wrapper returns the original wire reply
unchanged.

Hub preserves the JSON reply envelope and returns HTTP 200 on success.
Missing or malformed owner proof, or a legacy token that fails Hub
verification, returns HTTP 401 with `unauthorized`. An otherwise well-formed
proof that the daemon denies on the `hub` wrapper returns HTTP 403.
Unavailable integration returns HTTP 503 with `unavailable`.
The daemon returns `forbidden` for invalid keys, sessions or invalid or
expired pairing proofs,
`invalid_request` for malformed requests, `conflict` for duplicates, wrong
mode or removal of the last passkey, and `unavailable` for ordinary agent
operations while locked. Keep credentials and session headers out of logs,
errors, arguments and URLs. If browser storage is permitted, Hub keeps the
verified legacy token in the tab's `sessionStorage` in legacy mode and stores
only the opaque session there in passkey mode. Hub normalizes the entered
code to lowercase and strips whitespace and hyphens before sending it. Keep
codes, tickets, PRF and recovery bytes transient and out of browser storage.
Never replay a mutation automatically.
