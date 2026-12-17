# Architecture

One binary provides the Linux secret service, its CLI clients and a stdio MCP
adapter. The service runs under a dedicated Unix UID and owns the persistent
state and master key. The CLI and MCP adapters connect to its Unix socket.
Hub 0.4.51 can optionally provide a same-origin owner administration adapter.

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

Hub accepts only `list`, `audit`, `put`, `rotate` and `revoke` through
same-origin `POST /api/v1/secrets` with `Content-Type: application/json`.
It runs under the configured owner UID and checks the `X-Secrets-Token`
header against a private token file in constant time, including on list
requests. The header carries a random 64-character lowercase hex token held
only in transient component memory while unlocked. Apply the existing
same-origin mutation guard. Keep secret input transient through submission
and out of replies, logs, URLs, caches and browser storage. Never replay a
mutation automatically.

Hub preserves the wire reply shape and marks replies `no-store`. Successful
operations return HTTP 200. Missing or invalid owner proof returns HTTP 401
and `{"ok":false,"error":"unauthorized"}`. Missing integration configuration
or an unavailable producer returns HTTP 503 and
`{"ok":false,"error":"unavailable"}`.
