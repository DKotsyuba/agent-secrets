# Operations

## Service setup

1. Have the host administrator place the Linux binary at
   `/usr/local/bin/agent-secrets` and review
   [the systemd unit](../packaging/agent-secrets.service). The example assumes
   the dedicated service account `agent-secrets` and an existing
   `agent-run` group. Create a root-owned `/etc/agent-secrets` directory
   with mode `0755`. Provision a root-owned
   `/etc/agent-secrets/service.env` file with the numeric owner UID, for
   example `AGENT_SECRETS_OWNER_UID=1000` for owner UID `1000`.
   The unit requires this file and passes the configured UID to the service.
   Use only the host's approved access to the socket directory and socket.
   The owner and any intended agent account need socket access before the
   service can evaluate key grants.
2. Before starting the service, have the owner provision a file containing
   exactly 32 cryptographically random raw bytes at
   `/etc/agent-secrets/master.key`. Set its owner to the service UID and
   mode to `0600`. The key stays outside the service-owned state directory
   at `/var/lib/agent-secrets`, whose mode is `0700`. Preserve the master
   key across restarts. A new random key cannot recover state written with
   the previous one.
3. For default client discovery, provision a root-owned
   `/etc/agent-secrets/server.uid` containing the numeric UID of
   `agent-secrets` as a decimal line, readable by the intended CLI and MCP
   accounts. The default socket is `/run/agent-secrets/secrets.sock`. With
   explicit paths, set both `AGENT_SECRETS_SOCKET` and
   `AGENT_SECRETS_SERVER_UID`. Use the pair for portable tests and supply
   the fixture service UID, which is distinct from the owner setting.
4. Have the administrator install and start the reviewed unit explicitly.
   Systemd creates the runtime directory with mode `0750` and the state
   directory with mode `0700`. The unit gives the service no capabilities,
   hides home directories and makes the system filesystem read-only apart
   from service-managed writable paths and private temporary storage. It
   permits Unix sockets and IPv4/IPv6 for DNS and HTTPS. Use the independent
   Hub token file under the owner account if enabling Hub.

Before storing credentials, validate connectivity and peer identity with
fixtures. Verify that an intended UID can see and use a key with a fixture
grant, an ungranted UID cannot use it, and an agent UID cannot administer it.
Confirm trusted value retrieval is absent from MCP and Hub. A binary package
or unit syntax check alone cannot establish effective host isolation.

## CLI

| Command | Input or behavior |
| --- | --- |
| `serve --socket PATH --state-dir DIR --key-file FILE --owner-uid UID` | Runs the local service. |
| `list` | Shows metadata visible to the caller. |
| `audit` | Shows owner-only audit records, newest first. |
| `put NAME [--description TEXT] [--project SLUG] --mode trusted\|protected [--url URL --method GET\|POST] [--uid UID]… [--expires-at UNIX]` | Creates a key. The value comes from stdin. |
| `rotate NAME --revision N` | Replaces the value from stdin. |
| `grant NAME --revision N [--uid UID]…` | Replaces the entire UID list and increments the revision. Omit all `--uid` flags to clear agent grants. The value, mode and endpoint stay as configured. |
| `revoke NAME --revision N` | Removes the key. |
| `request NAME` | Uses a protected key. Reads JSON on stdin. Empty input means null. For GET, provide null or empty input. |
| `run --secret NAME [--secret NAME]… -- COMMAND ARGS...` | Runs the command with the named trusted values in its environment and masks matching stdout and stderr. `PATH` and names beginning with `LD_` are reserved. |
| `proxy NAME [--port N]` | Exposes a protected key to a loopback client for the lifetime of the proxy. The default port is 0 for OS allocation. |
| `mcp` | Serves the MCP tools over stdio. |

For `put` and `rotate`, protected credential values use only visible ASCII
bytes (`0x21` through `0x7E`). `rotate` replaces a single stored credential.
The master key continues to protect the state and must be backed up separately.

Take the current revision from `list` before rotating, changing grants or
revoking. If confirmation is lost or a revision conflicts, read current
metadata and audit before deciding whether to submit another mutation.
Revoking a local key does not invalidate copies or undo requests already
sent upstream.

Only launch trusted commands you are willing to give the actual values.
Those values may be inherited or copied by the child. Keep values out of
shell arguments, history, logs and transcripts.

`run` replaces exact, nonempty injected values in each original output stream
with `[REDACTED]` by default. If an injected value could appear within the
marker or form across its edges, the runner uses `[MASKED]`, or a tab if
neither bracketed marker is safe.
It masks substrings, so short values can also change unrelated
output. Adjacent matches get separate markers and overlapping matches share
one. It preserves other bytes, including binary data, and inherits stdin as
provided. The command sees pipes on stdout and stderr, which can change its
buffering, terminal detection and formatting. Filtering covers each stream
independently. Encoded, transformed or partial values and values split across
the two streams can still be disclosed. Files, network traffic, direct terminal
writes and other channels remain under the command's control.

After both streams drain, `run` returns the child's exit code or 128 plus its
terminating signal. A downstream broken pipe returns 141. Other output errors
return 1. After child exit, each pipe has a two-second cumulative budget for
reads, including pipes with continuing output. If a pipe exhausts its budget,
output can be incomplete and the runner returns 1 once queued output has
drained. Time spent waiting for downstream writes does not use this budget.

With no terminal on the three standard descriptors, the command runs in its
own process group. Background helpers can continue after a normal exit if
they close both output pipes. The runner stops remaining group members on
cancellation, output failure or a read budget timeout. With a terminal, the
command shares the caller's group to preserve terminal input and job control,
so cleanup targets the direct child. Descendants outside the managed group
can outlive the runner. On HUP, INT, QUIT or TERM, the runner forwards the
signal and keeps draining both streams for up to one second before forced
cleanup, then returns 128 plus the received signal.

A proxy listens on `127.0.0.1:<port>` and accepts `POST /`. Its terminal
stderr shows the actual URL and a temporary bearer independent of the
upstream credential. Run it from a private terminal. Supply the temporary
bearer through a private input to the local HTTP client for the
`Authorization: Bearer` header. Keep it out of command arguments, captured
stderr, shared logs and URLs. The proxy times out after 15 seconds. An upstream
error, timeout or lost reply can leave the outcome of an upstream POST
uncertain. Check the upstream outcome before deciding whether to resend it.
Stop the proxy when its local client is done.

## MCP registration

In your MCP host, register a local stdio server with executable
`/usr/local/bin/agent-secrets` and argument `mcp`. The MCP process runs under
the host's Unix account and uses that UID's grants. Omit both connection
environment variables for the default socket and service UID file, or
configure them together for a custom service. Verify discovery with
`get_status` and use `list_secrets` to confirm visible metadata. Have the
owner perform administrative actions through the CLI or the supported subset
in Hub.

## Backup and restore

Schedule a consistent backup with the administrator. Stop the service and
copy its state from `/var/lib/agent-secrets` while writes are quiescent.
Back up the matching `/etc/agent-secrets/master.key` separately. Treat both
copies as sensitive and restrict access to each. Record the service and owner
UID configuration and binary version without including values in backup notes.
Back up the optional Hub token independently or provision a new one during
recovery.

To restore, take the service offline and preserve the current files for
recovery. Restore the state directory to `/var/lib/agent-secrets` with
mode `0700` and its matching key to `/etc/agent-secrets/master.key` with
mode `0600`, both owned by the dedicated service UID. Check the expected
server UID and the owner UID in `service.env` before starting the compatible
service.
Review metadata, audit, expiry and grants before restoring agent access. An
older snapshot can restore previous grants or credential values. Reconcile
them with the current authorization decisions, including any revocations and
upstream credential rotations after the snapshot. Test recovery using fixture
data before relying on backups.

## Optional Hub administration

With Hub 0.4.51, explicitly configure the integration under the same Unix UID
as the Agent Secrets owner and provide the service socket and expected
service UID. Provision a private owner-only `0600` token file at
`~/.config/agent-secrets/hub.token` containing a random 64-character lowercase
hex token. Use an approved private source of randomness and keep the token out
of shell history, URLs and logs.

From a private terminal on the Hub host, the owner can retrieve the token with
`cat ~/.config/agent-secrets/hub.token`. Paste it into the Hub unlock field
in a trusted same-origin session and lock the panel when finished. Hub keeps
the token in memory only while unlocked and requires it even for listing.
The panel supports listing, audit, creation, rotation, grant changes and
revocation. As in the CLI, a project label organizes the
view while access belongs to the numeric Unix UID across all projects.
