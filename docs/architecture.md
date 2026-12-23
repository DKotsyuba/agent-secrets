# Architecture

One binary provides the Linux secret service, its CLI clients and a stdio MCP
adapter. The service runs under a dedicated Unix UID and owns the persistent
vault state. The CLI and MCP adapters connect to its Unix socket.
Hub 0.4.60 provides a same-origin owner administration adapter for setup and
ongoing administration.

## Authorization

The service reads the caller UID from kernel peer credentials. List and use of
trusted keys are scoped to the UIDs granted on each key. Every process under
a given UID has the same authority, across all projects.

Owner authority over keys means listing every key, administering keys and
reading the audit. How the configured owner UID obtains it depends on the
vault mode:

- In passkey mode it needs a valid owner session through the `hub` wrapper.
  Without one, the owner UID is an ordinary caller. It lists and uses only keys
  granted to it, and `put`, `rotate`, `grant`, `domains`, `revoke` and `audit`
  return `forbidden`. An agent running under the owner UID therefore has no
  more access than its grants.
- In legacy mode the owner UID itself has that authority, and it can use any
  trusted key. An empty grant list then limits use to the owner.

A key name is globally unique and matches `[A-Z][A-Z0-9_]{0,63}`. The
optional project slug is an organizational label. New keys are trusted.
Grant edits change UIDs only. Rotation changes the value only. A `domains`
edit replaces the destination policy only. A stale revision cannot overwrite a
concurrent change.

The destination policy of a key consists of two fields:

- `domains` lists the hosts the value may be sent to, at most 32. Each is
  a lowercase ASCII DNS name of at most 253 bytes with at least one dot and a
  last label that starts with a letter. International names use punycode.
  Ports, IP addresses, trailing dots, duplicates and other spellings are
  refused without normalization. An empty list permits no destination.
  `*.example.com` covers every host exactly one label below `example.com`, as
  in certificates. It covers neither `example.com` nor `a.b.example.com`. The
  star must be the whole first label, and the name after it needs a dot itself.
  The service does not know public suffixes, so it accepts `*.co.uk` or
  `*.github.io`, below which anyone can register a host.
- `body` also permits the value in request bodies and client WebSocket
  messages. It defaults to false.

The vault checks this policy for every request of the [marker
proxy](#marker-proxy). It decides all keys of one request together, releases
values only after their use is durably recorded and releases nothing if one key
is refused. No operation returns a value to a client.

Legacy protected records remain encrypted and reserve their names until
revoked. They are disabled for all UIDs, including the owner. Only a caller with
owner authority can list their redacted metadata or revoke them.

The CLI and MCP verify the server UID. With both environment overrides omitted,
they use `/run/agent-secrets/secrets.sock` and the numeric UID in the root-owned
`/etc/agent-secrets/server.uid`. Custom clients and portable tests should set
`AGENT_SECRETS_SOCKET` and `AGENT_SECRETS_SERVER_UID` together.

## Local wire protocol

Each Unix socket connection carries one bounded UTF-8 JSON request line and
one bounded UTF-8 JSON reply line. After the reply, `run` and `connect` keep
the connection open. A request is an object with an `op` field.
The reply is `{"ok":true,"data":…}` on success or
`{"ok":false,"error":"fixed_code"}` on failure. Error codes are
`invalid_request`, `forbidden`, `not_found`, `conflict`, `unavailable`
and `expired`.

| Operation | Additional request fields | Success data | Access |
| --- | --- | --- | --- |
| `list` | None | Array of visible metadata records | Caller-scoped |
| `audit` | None | Newest-first audit array | Owner |
| `put` | `name`, `description`, `project`, `mode`, `uids`, `expires_at`, string `value`, optional `domains` and `body` | `{"name":string}` | Owner |
| `rotate` | `name`, `revision`, string `value` | `{"name":string}` | Owner |
| `grant` | `name`, `revision`, array `uids` | `{"name":string}` | Owner |
| `domains` | `name`, `revision`, array `domains`, boolean `body` | `{"name":string}` | Owner |
| `revoke` | `name`, `revision` | `{"name":string}` | Owner |
| `run` | array `names` of 1 to 32 keys | `{"run":string,"ca":string,"keys":[{"name","marker","domains"}]}` | Trusted keys, permitted UID |
| `connect` | `run`, `host` | `{}`, then a relayed TLS connection | UID that opened the run |

"Owner" means owner authority as defined above: the `hub` wrapper with a session
in passkey mode, the owner UID in legacy mode.

Every metadata record includes `name` and `description` as strings,
`project` as a slug or null, `mode` as `trusted` or legacy `protected`,
`uids` as an array of numeric Unix UIDs, `expires_at` as Unix seconds or
null, `revision` as an unsigned integer in the JavaScript safe integer
range, `domains` as an array of allowed hosts and `body` as a boolean. The compatibility fields `url` and `method` are null or absent.
The Unix `put` operation accepts only `mode: "trusted"` and rejects unknown
fields. It accepts omitted or null `url` and `method` for compatibility.
`put` creates a new key and returns `conflict` on a duplicate, including
a disabled legacy record with that name.
`grant` replaces the grant list, including clearing it with `[]`, and
increments the revision under the same limits as other revision changes.
`domains` replaces both destination fields under the same rules.
`revoke` removes the key immediately for subsequent operations.
`run` and `connect` are described under [marker proxy](#marker-proxy).

Every audit entry contains numeric Unix seconds `at`, numeric `uid`, string
`op`, `name` as a string or null, and boolean `ok`. The audit excludes values
and request payloads. Successful `list` and `audit` calls are not recorded and
do not rewrite the vault. The service keeps two logs of 1000 records each:

- The administrative log holds operations that ran with owner authority.
- The use log holds every use of a key and every call refused for lack of owner
  authority. Callers cannot displace administrative records with either.

Use log entries add `count`, a fixed `reason` code when `ok` is false, and
`domain` when a valid host was involved. The operation `use` is a value sent, or
refused, by the marker proxy. The operation `run` is a refused attempt to open a
run, with a null `name` if no such key exists. Opening a run successfully uses no
key and is not recorded. An entry joins an otherwise identical one from the last five
minutes, which moves to the front with the latest time and the total `count`. The reply
merges both logs by time. The order of entries from different logs within the
same second is not significant. Entries written before these logs were split
stay in the administrative log without the added fields, and historical
`request` entries remain readable. The largest possible reply fits the wire
limit.

## Marker proxy

`agent-secrets run` puts a marker in the variable that holds the real value in
other environments. The service swaps the marker for the value inside an
outgoing HTTPS or WSS request to an allowed host. A program needs no change if
it reads the variable and respects the standard proxy and certificate variables.

```text
command -- CONNECT --> runner -- Unix socket --> service -- verified TLS --> allowed host
                         |
                         +------- untouched bytes ------------------------> any other host
```

### Runner and service

The runner listens on an ephemeral port of `127.0.0.1` and accepts only CONNECT
with the random token of its run. Every caller without the token gets the same 407
reply. A connection has 5 seconds to send its request, and at most 64 connections
without the token stay open, of which a new one replaces the oldest. If the host is
on the list of a key of the run and the port is 443, the runner relays the
connection to the service with `connect`. It connects to all other hosts directly,
with the network rights of its own account. A marker sent there is worthless, and
the service neither sees nor records the request. `connect` answers `forbidden` for
a host outside the lists that applied when the run opened. If a key allows a
wildcard and its hosts answer under any name, an eligible process can fill the use
records with invented names and push out older ones.

The service alone holds values, terminates TLS and connects to allowed hosts. It
creates a certificate authority in memory at start. The key never leaves the
process. The runner writes the system roots and the public certificate to a
private temporary file for the child.

### Run lifetime

A run lasts as long as the connection that opened it. The kernel closes that
connection when the runner ends, including after SIGKILL. The run ID and markers
then stop working, and open relayed connections close. A marker is random and
belongs to one key in one run. A foreign UID with a run ID gets `forbidden`.

The hosts that the runner relays are fixed when the run opens. All permissions are
checked again for each request, including later requests on one connection, and for
each WebSocket message with a marker. A run therefore loses access at once when
the owner removes a grant or host, or locks the vault. It needs a restart to reach
a newly allowed host.

The service connects to the host before it decides about a request. If that
connection is lost afterwards, the request is answered with a 502 and never sent on
another one, because the vault may have been locked or changed in the meantime.

### Requests

- Both sides speak only HTTP/1.1. The upstream certificate must verify against the
  system roots and the requested host. An allowed host can resolve to any address.
- The CONNECT host is the destination. The service overwrites `Host` with it and
  refuses an absolute target that names another host.
- Markers are replaced in the request target, in header values and in decoded Basic
  credentials. The target gets percent-encoded values. A value that is not a legal
  header value is refused.
- With the body permission, a body of at most 8 MiB is buffered and replaced. JSON
  bodies get JSON-escaped values, form bodies percent-encoded ones, others the raw
  value. This limit applies to every request to a host for which any key of the run
  has the body permission. A body that pauses for 30 seconds is refused with 408.
- Without the body permission, a body is streamed. A marker in it ends the upstream
  request before it is complete.
- Connection headers, `Range`, `If-Range`, trailers and offers of compression are
  removed. The message framing is always written anew.

A refusal is HTTP 403, 400, 405, 408 or 413 with
`{"error":"agent_secrets_refused","reason":string}`. The reason names the key and
the cause. HTTP 502 and 503 with `agent_secrets_unavailable` mean that the host, its
response, the vault or the capacity was the problem.

### Responses

Values of all keys of the run are replaced by their markers in header values and
bodies. This covers the raw, percent-encoded and JSON-escaped forms and the Basic
credentials of the request, also across chunks. JSON escapes are recognized up to
three levels deep, as in JSON quoted inside a JSON string, in any mix with
percent-encoding. Overlapping matches become one marker. Values sent with a request
stay masked in its response after a rotation or revocation.

What arrives when must not tell the client whether a text resembles a value. The
service therefore forwards a body up to its last newline at once, which no value can
contain, and holds a fixed number of bytes after it until more text or the end
arrives. This is the length of the longest match, rounded up to a power of two:
about 50 bytes for each character of the longest value or Basic credential of the
run, so 2 KiB for 40 characters. Event streams and other lines arrive without delay.
A stream without newlines lags by that amount. If the host fails, the held bytes are
dropped.

A response with a content encoding is replaced by a 502, because it cannot be
checked. The reason phrase is dropped, and so is `Content-Length`, except in
responses to HEAD and with status 304, which have no body.

A host can still return a value in a form the service does not recognize, such as
Base64, a hash or single parts of it. An allowed host is trusted with the value.

### WebSocket

Handshakes follow the request rules. Extensions are removed, so messages are never
compressed. Messages are reassembled up to 16 MiB before they are checked. A marker
in a client message needs the body permission. Values are JSON-escaped if the
message is JSON. The service closes both sides with 1008 after a refusal or a vault
lock or if a message stops arriving for 30 seconds, with 1009 for a message that is
too large, also after masking, and with 1013 when it is busy.
Other close codes, ping and pong pass through.

### Limits

The service allows 128 runs and 256 relayed connections, and half of each for one
UID. They do not occupy the slots of ordinary operations. Request heads are limited
to 64 KiB. A response may stay silent for 20 minutes. A run carries 256 tunnels at
one time.

The received bytes of all buffered bodies and messages together are limited to 128
MiB, and to 64 MiB for one UID. Working copies and the results of a replacement come
on top. A result never exceeds 8 MiB for a body and 16 MiB for a message.

Each request that uses a key costs one durable vault write. Requests of one UID wait
for each other before they queue for the vault, so that the owner and other accounts
wait for at most one of them.

The reply to `list` is limited to 1 MiB. The new fields make each entry longer, so a
vault with more than about 1,580 keys whose descriptions all use the full 512 bytes
no longer fits after an upgrade from 0.1.4.

Unsupported are HTTP/2, gRPC, plain HTTP and `ws://`, other protocols,
ports other than 443 and APIs that sign requests with the key.

## Client boundaries

The CLI runner opens a run and starts the command. It holds markers, the run ID
and a local proxy token, but never a value. Any process under an eligible UID
with socket access can open a run itself and gains nothing beyond the same
policy.

The runner passes stdin, stdout and stderr to the child unchanged. A child that
prints its environment prints markers.

The authoritative MCP registry is `src/tools/mod.rs` and `schemas/tools.json`
is its exported snapshot. MCP exposes `get_status` and `list_secrets`.
Owner operations and runs are unavailable over MCP.
`list_secrets` shows the allowed hosts and body permission of each trusted key.
It shows only the number of hosts if the names exceed 96 bytes. The adapter renders bounded typed
views with strict embedded MiniJinja under the
[MCP response standard](MCP_RESPONSE_STANDARD.md), with protocol traffic only
on stdout.

## Hub administration and vault modes

Agent Secrets owns the vault and enforces credential grants. Hub is the owner
UI and transport. All operations below require the configured owner peer UID
on the Unix socket. Direct CLI and agent operations follow the
[authorization rules](#authorization) while the vault is open.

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
Passkey removal and recovery replacement revoke other sessions. The vault
supports up to eight passkeys and requires at least one.

Hub forwards `vault_status`, `vault_pair`, `vault_unlock` and `vault_activate`
with the body unchanged. It adds a top-level `ticket` from the header to
`vault_setup`, and a top-level `session` to the session-authenticated vault
operations.
For `list`, `audit`, `put`, `grant`, `rotate` and `revoke`, Hub sends
`{"op":"hub","session":string|null,"request":object}`. The daemon also accepts
`domains` in this wrapper. The HTTP `put` body
accepts an omitted `mode` or `mode: "trusted"` and rejects endpoint options.
Hub normalizes it to the Unix `put` request with `mode: "trusted"`. Hub
sends a null session only after verifying the legacy
static token against the private owner token file. The daemon allows only
those seven inner operations and checks mode and session atomically under the
same vault lock before dispatch. During rollout, Hub accepts list replies
from older daemons with endpoint fields and omits the endpoint details
from its response. For disabled legacy keys the panel offers revocation only.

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
