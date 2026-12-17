# Operations

## Service setup

The CLI and MCP are clients of the local Linux service. A client-only
installation connects to an existing service. First-time setup requires the
running service, its configured owner UID and a trusted socket. Use Agent
Secrets 0.1.3 and Agent Hub 0.4.56 for fresh setup. For an existing vault,
follow the [legacy upgrade procedure](#upgrade-a-legacy-vault).
The standalone owner flow uses the CLI and Hub. It requires no agent or MCP
registration.

1. Have the host administrator place the Linux binary at
   `/usr/local/bin/agent-secrets` and review
   [the systemd unit](../packaging/agent-secrets.service). The example assumes
   the dedicated service account `agent-secrets` and an existing
   `agent-run` group. For standalone setup, have the administrator create a
   dedicated socket group, such as `agent-secrets-socket`, and set
   `Group=agent-secrets-socket` in the local copy of the unit before installing
   it. Grant group membership only to the owner account. Start a fresh owner
   login and launch or restart Hub with the updated group credentials. Verify
   effective membership in both the owner's CLI session and the Hub process.
   Create a root-owned `/etc/agent-secrets` directory
   with mode `0755`. Provision a root-owned
   `/etc/agent-secrets/service.env` file with the numeric owner UID, for
   example `AGENT_SECRETS_OWNER_UID=1000` for owner UID `1000`.
   The unit requires this file and passes the configured UID to the service.
   Use only the host's approved access to the socket directory and socket.
   The owner and any intended agent account need socket access before the
   service can evaluate key grants.
2. For default client discovery, provision a root-owned
   `/etc/agent-secrets/server.uid` containing the numeric UID of
   `agent-secrets` as a decimal line, readable by the intended CLI and MCP
   accounts. The default socket is `/run/agent-secrets/secrets.sock`. With
   explicit paths, set both `AGENT_SECRETS_SOCKET` and
   `AGENT_SECRETS_SERVER_UID`. Use the pair for portable tests and supply
   the fixture service UID, which is distinct from the owner setting.
   Both UID configuration files contain nonsecret identity settings.
3. Have the administrator install and start the reviewed unit explicitly.
   Systemd creates the runtime directory with mode `0750` and the state
   directory with mode `0700`. The unit gives the service no capabilities,
   hides home directories and makes the system filesystem read-only apart
   from service-managed writable paths and private temporary storage. It
   permits Unix sockets and IPv4/IPv6 for DNS and HTTPS. The fresh unit omits
   `--key-file`. A clean state directory is required for fresh startup. The
   service then starts uninitialized and locked and can restart in that state.
   Ordinary vault access requires completed setup. Explicitly supplying
   `--key-file` retains legacy creation behavior on clean state.

If an existing vault is missing `vault.bin` or `vault.lock`, or its state is
damaged, preserve the remaining files and restore a matching backup. Never
delete either file to retry setup. If both files are lost, the local files
cannot distinguish that loss from a fresh install. Restore the backup before
starting the service against that directory.

### Set up as the owner

1. Run Hub under the configured Agent Secrets owner UID. Set
   `AGENT_HUB_SECRETS_SOCKET=/run/agent-secrets/secrets.sock` in Hub's
   environment. Set `AGENT_HUB_SECRETS_SERVER_UID` to the numeric service UID
   recorded in `server.uid`. For a custom socket, use its absolute path.
   Leave `master.key` and `hub.token` unprovisioned on fresh installs.
2. As that owner, on the service host, open a private interactive terminal
   and run `agent-secrets init` without arguments. Keep the terminal out of
   recordings and agent sessions. If the service is unreachable, ask the
   host administrator to check the running service, socket access and the
   configured service UID before retrying.
3. In the Secrets panel of your trusted HTTPS Hub, enter the displayed code.
   The code is shown in four groups of four and works once within 10 minutes.
   Keep it out of chat, logs, screenshots and command arguments. Finish setup
   within 15 minutes of pairing. Enroll a discoverable WebAuthn passkey with
   PRF support and user verification. Confirm the recovery secret by
   re-entering it. Store it securely off-host, separately from vault backups.
4. If you cancel, a proof expires, or the service restarts during pairing,
   run `agent-secrets init` again in the private terminal and use the new
   code. This replaces any outstanding code and pending ticket. If the final
   reply was lost, check vault status first and keep the recovery secret.
   Passkey mode means setup has already committed. After setup,
   [back up the vault](#backup-and-restore) and verify your unlock methods.

Before storing credentials, validate connectivity and peer identity with
fixtures. Verify that an intended UID can see and use a key with a fixture
grant, an ungranted UID cannot use it, and an agent UID cannot administer it.
Confirm trusted value retrieval is absent from MCP and Hub. A binary package
or unit syntax check alone cannot establish effective host isolation.

## CLI

| Command | Input or behavior |
| --- | --- |
| `serve --socket PATH --state-dir DIR [--key-file FILE] --owner-uid UID` | Runs the local service. Existing legacy state requires its matching key file. |
| `init` | Issues a single-use setup code to the configured owner in an interactive terminal. Also works on legacy state for conversion. |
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
Back up the vault and its matching unlock material as described below.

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
For a legacy vault, separately back up the matching
`/etc/agent-secrets/master.key`. For a passkey vault, retain the v2 state
and separately protect recovery material that unlocks that snapshot. Older
snapshots can still accept their original passkeys or recovery secret.
Record the service and owner UID configuration and binary version without
including secret material. Back up the optional legacy Hub token separately
or provision a new one during legacy recovery.

Removing a passkey or replacing the recovery secret updates the live slots
without rotating the v2 data key. Someone with an old v2 header and its
then-valid passkey-derived key or recovery secret can recover the data key
and decrypt later snapshots encrypted with it if they obtain those snapshots.
Protect all copies, including saved headers, and retire obsolete copies
according to your retention policy.

To restore, take the service offline and preserve the current files for
recovery. Restore the state directory to `/var/lib/agent-secrets` with mode
`0700` and dedicated service UID ownership. For legacy state, also restore
its matching key file with mode `0600` and service UID ownership. Check
that the restored legacy unit points to that file with `--key-file`. Before
starting a compatible service, check the expected server UID in `server.uid`
and the owner UID in `service.env`. A passkey vault starts locked and requires a passkey
or recovery secret valid for the restored snapshot.
Review metadata, audit, expiry and grants before restoring agent access. An
older snapshot can restore previous grants or credential values. Reconcile
them with the current authorization decisions, including any revocations and
upstream credential rotations after the snapshot. Test recovery using fixture
data before relying on backups.

## Hub administration

Hub provides the owner UI and transports requests to Agent Secrets, which
owns the vault and enforces grants. Passkey mode uses an opaque owner session.
The legacy token flow remains available for legacy vaults with a private
owner-only `0600` token file at `~/.config/agent-secrets/hub.token`. Keep
the token out of shell history, URLs and logs.

In legacy mode, the owner can retrieve the token from a private terminal on
the Hub host with
`cat ~/.config/agent-secrets/hub.token`. Paste it into the Hub unlock field
in a trusted same-origin HTTPS session and lock the panel when finished. If
browser storage is permitted, Hub keeps the verified legacy token in the
tab's `sessionStorage`. Hub requires owner proof even for listing. In
passkey mode, only the opaque session is stored there.
The panel supports listing, audit, creation, rotation, grant changes and
revocation. As in the CLI, a project label organizes the
view while access belongs to the numeric Unix UID across all projects.

### Upgrade a legacy vault

1. Take a consistent pre-activation backup of the legacy vault and its matching
   master key. Preserve it securely for legacy recovery.
2. Keep the existing installed unit and its `--key-file` path while upgrading
   the daemon to Agent Secrets 0.1.3 and Hub to 0.4.56. Use the same state
   directory and preserve its matching master key. Retire older Hub instances
   before conversion. An old Hub runs with raw local owner authority and can bypass
   the new Hub session boundary while the vault is open. Keep wrapper
   failures closed. Never fall back to raw owner requests.
3. Follow [the private owner setup steps](#set-up-as-the-owner) to convert the
   existing entries and grants to passkey mode. Keep the recovery secret and
   verify passkey mode after a failed or lost reply before retrying. Add and
   verify a second usable passkey before relying on passkey access.
4. After confirming passkey mode, take a v2 backup. The administrator can then
   remove the `--key-file` argument when reviewing the installed unit. Keep
   any legacy backup and matching master key
   restricted for as long as you retain them. Never run a legacy executable
   against converted state. Returning to legacy requires restoring a legacy
   snapshot and matching key, which discards changes made since the snapshot.

### Recover a passkey vault

If a passkey is lost, unlock with another passkey or the recovery secret. Add
and verify the replacement before removing the old passkey. Replace exposed
recovery material and update the off-host copy. Keep the unlock material
needed for any retained snapshots you intend to restore. Losing all usable
passkeys and matching recovery material makes a v2 vault unrecoverable.
If the vault data key or stored credentials may have been exposed, move to
a fresh vault data key, re-enroll passkeys, establish new recovery material
and rotate affected credentials at their upstream providers.

Use tab logout to revoke one Hub session. Use global lock to revoke all
sessions and block new agent credential access until an authorized unlock.
Values already delivered remain exposed to their recipients. A protected
request already in flight can succeed upstream while the caller receives
`unavailable` and the audit trail has no record of that success. Check the
upstream outcome and avoid automatic retries.
A restart also leaves a passkey vault locked.
