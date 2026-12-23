# Operations

## Service setup

The CLI and MCP are clients of the local Linux service. A client-only
installation connects to an existing service. First-time setup requires the
running service, its configured owner UID and a trusted socket. Use Agent
Secrets 0.2.1 and Agent Hub 0.4.60 for fresh setup. For a legacy master-key vault,
follow the [legacy upgrade procedure](#upgrade-a-legacy-vault).
The standalone owner flow uses the CLI and Hub. It requires no agent or MCP
registration.

1. Have the host administrator place the Linux binary at
   `/usr/local/bin/agent-secrets` as described in [install](delivery.md#install)
   and review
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
   from service-managed writable paths and private temporary storage. Besides
   Unix sockets it permits IPv4 and IPv6, because the service itself connects to
   the allowed hosts. The host needs DNS, outbound TCP port 443 for the service
   account and system root certificates. The fresh unit omits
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
In passkey mode, also verify that the owner UID cannot administer keys from the
CLI. Confirm that `agent-secrets run --secret NAME -- env` shows a marker. A binary package
or unit syntax check alone cannot establish effective host isolation.

## CLI

| Command | Input or behavior |
| --- | --- |
| `serve --socket PATH --state-dir DIR [--key-file FILE] --owner-uid UID` | Runs the local service. Existing legacy state requires its matching key file. |
| `init` | Issues a single-use setup code to the configured owner in an interactive terminal. Also works on legacy state for conversion. |
| `list` | Shows metadata visible to the caller. |
| `audit` | Shows owner-only administration and use records, newest first. |
| `put NAME [--description TEXT] [--project SLUG] [--mode trusted] [--uid UID]… [--expires-at UNIX] [--domain HOST]… [--body]` | Creates a trusted key. The value comes from stdin. |
| `rotate NAME --revision N` | Replaces the value from stdin. |
| `grant NAME --revision N [--uid UID]…` | Replaces the entire UID list and increments the revision. Omit all `--uid` flags to clear agent grants. |
| `domains NAME --revision N [--domain HOST]… [--body]` | Replaces the allowed hosts and the body permission and increments the revision. Omit all `--domain` flags to allow no host, and omit `--body` to withdraw the body permission. |
| `revoke NAME --revision N` | Removes the key. |
| `run --secret NAME [--secret NAME]… -- COMMAND ARGS...` | Runs the command with a marker for each named key in its environment. The service replaces markers in requests to allowed hosts. |
| `mcp` | Serves the MCP tools over stdio. |

The CLI carries no owner session. In passkey mode `audit`, `put`, `rotate`,
`grant`, `domains` and `revoke` return `forbidden` even for the owner UID, and
`list` and `run` cover only keys granted to the calling UID. Administer keys in
Hub instead. In legacy mode the owner UID can use all of these commands.

Allowed hosts are lowercase names such as `api.example.com`. `*.example.com` allows
every host one label below `example.com`, but not `example.com` itself or deeper
names. Use it only if one party controls all of these hosts, because each of them can
receive the value. Prefer exact names if you know them. A key without
allowed hosts cannot be used anywhere. Allow the body permission only if the API
needs the key in a request body or WebSocket message, because a host that stores
bodies can make the value readable elsewhere. See
[authorization](architecture.md#authorization) for the format.

The optional `--mode trusted` flag keeps existing trusted creation scripts
compatible. `put` rejects `--mode protected`, `--url` and `--method`.
Back up the vault and its matching unlock material as described below.

Take the current revision from `list` before rotating, changing grants or
revoking. If confirmation is lost or a revision conflicts, read current
metadata and audit before deciding whether to submit another mutation.
Revoke any exposed copies at the credential provider as well.

### Run a command

`run` gives the command `NAME=AGENTSECRETS…` for each key. The command uses the
variable as if it held the value. The service puts the value into HTTPS and WSS
requests to the allowed hosts and turns it back into the marker in responses. See
[marker proxy](architecture.md#marker-proxy) for the exact rules.

The runner also sets these variables, which cannot be key names:

- `HTTPS_PROXY` and `WSS_PROXY` in both spellings, with a token for this run.
  An existing HTTPS proxy setting is replaced. `HTTP_PROXY` stays as it is.
- `NO_PROXY` and `no_proxy`, extended by `localhost,127.0.0.1,::1`. A host that is
  already excluded there receives the marker instead of the value.
- `NODE_USE_ENV_PROXY=1`.
- `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`
  and `GIT_SSL_CAINFO`, which point to a temporary file with the system roots and
  the certificate of the service. The file is removed at the end. A killed runner
  leaves it behind, but it holds only public certificates.

`PATH` and names beginning with `LD_` are reserved too.

These programs do not work with a key: programs with their own certificate store
or without proxy support, programs that speak only HTTP/2, APIs that sign requests
with the key and anything that is not HTTP. They send the marker or fail to connect.

The runner connects directly to every host that is on no list of the run's keys, and
to every port other than 443. Such a host receives the marker, usually answers that
the key is invalid, and there is neither a 403 nor an audit record.

If a request is refused, the program sees HTTP 403 with `agent_secrets_refused` and
a reason. The audit shows the same refusal. Only the owner can change the allowed
hosts, the body permission and the grants. Changes apply to the next request.
Restart the run to use a newly allowed host.

The command inherits stdin, stdout and stderr. `run` returns its exit code or 128
plus its terminating signal, and 1 with an error code on stderr if the command did
not start.

With no terminal on the three standard descriptors, the command runs in its own
process group. Background helpers can continue after a normal exit, but their
markers no longer work. With a terminal, the command shares the caller's group to
preserve terminal input and job control. The terminal then sends Ctrl-C and Ctrl-\
to the command itself. The runner ignores INT and QUIT, waits for the command and
returns its status, so an interactive program can handle them and go on.

On HUP or TERM, and without a terminal also on INT or QUIT, the runner forwards the
signal, waits up to one second, kills what is left of the command or its group and
returns 128 plus the received signal. Descendants outside the managed group can
outlive the runner.

## Upgrade from protected forwarding

Schedule a maintenance window with the owner. The service restart interrupts
vault access, ends existing passkey owner sessions and leaves a passkey
vault locked.

1. Retire old Hub instances, long-lived proxies and CLI/MCP clients before
   the cutover. Take a [consistent backup](#backup-and-restore) with the
   matching unlock material.
2. Replace and restart the daemon with Agent Secrets 0.1.4 **before**
   upgrading Hub to 0.4.57 or upgrading and restarting CLI/MCP clients.
   The daemon enforces the disabled-record policy. Upgraded clients cannot
   guarantee that policy while the old daemon is running. Keep the existing
   state directory and unlock configuration.
3. After the daemon and Hub are upgraded, the owner must unlock a passkey
   vault again with a passkey or the recovery secret before vault access
   resumes.

To convert a master-key vault to passkey mode, follow the
[separate conversion procedure](#upgrade-a-legacy-vault).

Protected HTTPS forwarding is removed. Update workflows that use
`agent-secrets request`, `agent-secrets proxy`, the Unix socket `request`
operation or the MCP tool `secret_http_request`. Provision a fresh credential as
a trusted key, allow its hosts, grant the intended UID and use `run`.

Existing protected records stay encrypted and disabled. Only the owner can
list their redacted metadata and revoke them using the current revision.
Non-owner lists omit them. The service refuses value retrieval, rotation,
grant changes and creation under an occupied name. The owner can revoke a
disabled key to free its name for a new trusted key with a fresh credential.
Valid historical request audit entries remain readable.

An older daemon that supports forwarding can treat restored protected
records as usable. Keep restores on Agent Secrets 0.1.4 or later to preserve
the disabled policy.

## Upgrade to the marker proxy

State from Agent Secrets 0.1.4 loads unchanged in both vault modes. Existing
keys start with no allowed hosts and no body permission. Before upgrading a
passkey vault, grant the owner UID every key that programs under that UID need,
because its implicit access ends. Use Hub for all key administration afterward.
Hub needs its own support for `domains` before it can edit allowed hosts.

`run` no longer gives a command the value. The Unix operation `env` is removed, so
replace the service and the CLI together. An older CLI gets `invalid_request` from
the new service.

1. In the installed unit, set `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` as
   in the [packaged unit](../packaging/agent-secrets.service). Keep the other
   restrictions. Check that the service account can reach DNS and TCP port 443.
2. Install the binary, restart the service and unlock the vault.
3. Set the allowed hosts of every key. Until then its marker reaches the host
   unchanged. Add the body permission only where an API needs it.
4. Programs that need the value itself, such as those that sign requests, cannot
   use Agent Secrets. Provide their credentials in another way.

A vault with a wildcard host does not load in 0.2.0. Remove the wildcards before
returning to it. Agent Hub before 0.4.60 rejects the list of such a vault, so upgrade
Hub first.

The first recorded use, or the first key with allowed hosts, adds fields that
0.1.4 refuses to load. Take a [consistent backup](#backup-and-restore) before
the upgrade. Returning to 0.1.4 means restoring that backup, which discards
later changes. A vault with more than about 1,580 keys with full 512-byte
descriptions no longer fits the reply to `list`. Revoke unused keys first.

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
revocation. For legacy protected keys it shows disabled status and offers
only revocation. As in the CLI, a project label organizes the
view while access belongs to the numeric Unix UID across all projects.

### Upgrade a legacy vault

1. Take a consistent pre-activation backup of the legacy vault and its matching
   master key. Preserve it securely for legacy recovery.
2. Follow the [daemon-first upgrade order](#upgrade-from-protected-forwarding).
   Keep the installed unit's `--key-file` path, the same state directory and
   the matching master key. An old Hub uses raw owner requests, which the
   service honors only until conversion to passkey mode. Keep wrapper failures
   closed. Never fall back to raw owner requests.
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
Values already delivered remain exposed to their recipients.
A restart also leaves a passkey vault locked.
