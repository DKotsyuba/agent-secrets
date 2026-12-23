# Marker proxy contract

Working contract for branch `feat/marker-proxy`. The final change folds the
lasting parts into `architecture.md` and `operations.md` and deletes this file.

## Goal

A credential value never leaves the service except inside an outgoing HTTPS or
secure WebSocket connection to a domain the owner allowed for that key.
`agent-secrets run --secret NAME -- CMD` keeps the ordinary environment
variable name and puts an inert marker in it. The service replaces the marker
on the wire. The same script runs unchanged in CI and production, where the
variable holds the real value.

Out of scope: sandboxing, spend accounting, wildcard domains, HTTP/2, gRPC,
non-HTTP protocols, request-signing APIs, clear-text HTTP and `ws://`.

## Part 1: keys, authority and audit

### Key metadata

- `domains`: list of exact host names. Lowercase ASCII DNS names (punycode for
  IDN) with at least one dot, no trailing dot, port, wildcard or IP literal,
  at most 253 bytes each and 32 per key, unique. Reject other input, do not
  normalize it. An empty list means the key cannot be used anywhere.
- `body`: boolean, default false. Allows substitution in request bodies and in
  client-to-server WebSocket messages.
- Both default when absent in stored state and are omitted from storage while
  they hold the default, so an existing vault loads unchanged.
- `list` returns both fields. `put` accepts both as optional.
- New owner operation `domains` with `name`, `revision`, `domains`, `body`.
  It replaces both values under the same revision rules as `grant`. The `hub`
  wrapper allows it. CLI: `domains NAME --revision N [--domain HOST]... [--body]`.
- Legacy protected records remain disabled and revoke-only.

### Authority

- In passkey mode the raw owner UID has no owner authority over keys. `put`,
  `rotate`, `grant`, `domains`, `revoke` and `audit` need a valid owner session
  through the `hub` wrapper. A raw `list` from the owner UID returns only keys
  granted to that UID, exactly as for any other caller.
- `vault_*` operations keep their current checks.
- Legacy mode keeps the current raw owner behavior.
- The `env` operation is removed. No operation returns a credential value.

### Audit

- Successful `list` and `audit` calls are not recorded.
- Administrative records and use records have separate bounds, so use can never
  displace administration. Keep 1000 of each.
- A use record holds time, UID, key name, domain, success, and for refusals a
  fixed reason code. Consecutive identical use records collapse into one with a
  count and the latest time.
- The `audit` reply stays an array, newest first, within the wire limit in the
  worst case. New fields are absent on old records.
- A use record is durable before the value is sent upstream.

## Part 2: proxy

### Split of work

The runner is a small local CONNECT proxy in the agent account. It listens on
an ephemeral `127.0.0.1` port and requires a random per-run token in
`Proxy-Authorization`.

- Host is on a domain list of a key in this run and the port is 443: relay the
  connection to the service over a Unix socket.
- Any other host: connect directly from the runner and relay bytes untouched.
  That traffic keeps the agent's own network rights, and a marker in it is
  worthless.
- Anything except CONNECT: refuse with a short explanation.

The service is the only party that holds values, terminates TLS and connects to
listed domains. It never opens a connection to a host outside the lists.

### Run lifetime

- The runner opens a run on the service socket with the key names. The service
  checks each grant and expiry for the peer UID and returns a run ID, one random
  marker per key, the domain list per key, and the public CA certificate.
- The run lives as long as that connection stays open. Closing it invalidates
  the run and its markers. Bound the number of open runs globally and per UID,
  separately from the ordinary request slots.
- A relayed connection names its run ID and target host. The peer UID must be
  the UID that opened the run.
- Grant, expiry, domain, body permission, revocation and vault lock are checked
  against the current vault for every request, not cached from the run start.
- A marker is unpredictable, unique per run and key, and only `[A-Za-z0-9]`.

### CA

The service creates its CA in memory at start. The private key never touches
disk or leaves the process. The runner writes the system roots plus the public
certificate to a private temporary file, removed when the run ends.
Leaf certificates carry AKI, SKI, key usage, server auth and the exact DNS name.

### Child environment

- `NAME=marker` for each key. `PATH` and `LD_*` stay reserved, and so do the
  variables below.
- `HTTPS_PROXY` and `https_proxy`, `WSS_PROXY` and `wss_proxy`: runner URL with the token.
  Leave `HTTP_PROXY` alone. Append `localhost,127.0.0.1,::1` to `NO_PROXY` and
  `no_proxy` without losing existing entries.
- `NODE_USE_ENV_PROXY=1`. `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`,
  `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE` and `GIT_SSL_CAINFO` point to the
  combined bundle.
- The child inherits stdin, stdout and stderr directly. Output masking has no
  purpose once the child holds only markers: remove it. Keep exit codes, signal
  forwarding and terminal job control working as documented.

### Requests

- Offer and speak only HTTP/1.1 on both sides. Verify the upstream certificate
  against the system roots and the CONNECT host.
- The destination is the CONNECT host. Overwrite `Host` with it. Refuse an
  absolute-form target that names another host.
- Replace markers in the request target and in header values. Decode Basic
  credentials, replace, encode again. Never replace in the method, header names
  or `Host`.
- A marker of a key that may not be used on this host, or in the body without
  permission, refuses the request before any upstream byte carries a value.
  The reply is HTTP 403 with JSON `{"error":"agent_secrets_refused","reason":...}`
  naming the key and the cause in plain English, never a value.
- Body with permission: buffer up to 8 MiB, replace, fix the length. Larger
  bodies are refused with 413. Escape the value for `application/json`, and
  percent-encode it for form bodies and the request target.
- Body without permission: stream it and stop with a refusal if a marker of the
  run appears, including one split across chunks.
- Reject ambiguous framing. Never forward hop-by-hop headers, except the
  WebSocket upgrade handled below.

### Responses

- Ask upstream for identity encoding. If a response to a listed host still
  carries a content encoding, fail closed with 502.
- Replace every real value of the run's keys in header values and in the body
  with its marker, including values split across chunks, the percent-encoded
  and JSON-escaped forms, and the re-encoded Basic credentials that were sent.
- Stream: server-sent events must arrive without waiting for the end of the
  response. Hold back only a possible prefix of a match.
- Drop trailers. Allow long quiet responses, at least 15 minutes between bytes.

### WebSocket

- Support the HTTP/1.1 upgrade to `wss` endpoints. Handshake headers and target
  follow the request rules above, including `Sec-WebSocket-Protocol`, whose
  echoed value in the 101 response is masked.
- Remove `Sec-WebSocket-Extensions` so that messages are never compressed.
- Client to server: a marker in a message is replaced when `body` allows it and
  JSON-escaped when the message is JSON. Otherwise the proxy closes the
  connection with code 1008 and a short reason.
- Server to client: mask real values in text and binary messages with the same
  rules as response bodies. Fragmented messages must not hide a match.
- Forward ping, pong and close with their codes. Limit a message to 16 MiB.
- Re-check authority for every client message in which a marker is replaced. End
  open WebSocket connections when the vault locks or the run ends.

### Failure and secrecy

- Values never appear in logs, errors, audit or panics. Wipe owned buffers
  that held them.
- Every failure is closed: the client sees an error, never a partly replaced
  request.
- The daemon stays responsive to ordinary operations while proxying. Bound
  concurrent proxied connections, header size and every buffer. Do not hold the
  vault lock during network I/O.

## Decisions after part 1

- One durable vault write per proxied request that uses a key is accepted.
  Run it off the async executor so that streams of other requests keep moving.
- Collapse a use record into an identical one from the last five minutes, not
  only into the newest, and move it to the front. Two busy keys must not flush
  the log.
- Refused administration by callers without owner authority stays in the use log.
- Listed domains may resolve to any address. The owner chose the host, and the
  upstream certificate must still verify against the system roots.
- Masking needs a separate internal read of the values of the run's keys that is
  not recorded as a use. It never leaves the process. Values used by a request
  stay masked in its response even if the key is rotated or revoked meanwhile.

## Tests that must exist

Unit fixtures with fake values only, no external network. A local TLS upstream
injected inside the crate records what arrived. Do not add production flags,
environment variables or endpoints that weaken certificate checks for tests.

Cover at least: two domains on one key, two keys in one request, query, custom
header, Basic, JSON and form bodies with values that need escaping, wrong
domain, body without permission, revoked key and changed domains between two
requests of one run, locked vault, foreign UID using a run ID, use after the run
ended, markers of another run, `Host` spoofing, split matches in both
directions, echoed values in every encoding above, an encoded response, event
streaming latency, WebSocket handshake, text, binary, fragmented messages,
refusal and close codes, audit bounds and collapsing, loading a vault written
by 0.1.4, and the raw owner UID being refused in passkey mode.
