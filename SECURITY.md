# Security

Agent Secrets assumes a trusted Linux host administrator, a dedicated service
account and a trusted configured owner. The kernel supplies local peer UIDs.
The service checks each key's UID grants for access. Key administration needs
the owner UID and, in passkey mode, a valid owner session. Socket filesystem
permissions limit who can reach the service. Processes sharing a Linux UID act
as one principal across all project labels. In legacy mode, and during setup,
software running as the owner can administer the service.

Fresh service startup leaves the vault uninitialized and locked. The daemon
issues setup codes only to the configured owner UID over the Unix socket.
Run `agent-secrets init` in a private interactive terminal and use the code
only in your trusted HTTPS Hub. Hub transports pairing and setup requests.
Agent Secrets enforces code and ticket expiry, single use and setup scope.
Keep both proofs out of logs, URLs, agent transcripts and browser storage.
Once setup succeeds, the passkey vault starts locked after every restart.

No operation returns a credential value. An eligible process gets a marker, and
the service replaces it only inside a verified TLS connection to a host the owner
allowed for the key. The process can still do everything the key permits at that
host, including spending. Grant keys to accounts you trust with that use, and give
keys narrow rights at the provider.

An allowed host is trusted with the value. A wildcard such as `*.example.com` trusts
every host one label below the name, including forgotten or customer-controlled
ones. The service masks the value in responses
in its raw, percent-encoded, JSON-escaped and Basic forms, but cannot recognize
other transformations. Masking covers only the keys of the current run. If a host
stores a value, a later run without that key can read it there in clear, also from
the same host. Do not give the body permission for hosts that return stored content,
such as notes, files, issues or logs, and do not allow a host that shows request data
through another host. Responses may contain other credentials that the host issues.
The service does not hide those.

The service accepts requests over the local Unix socket and opens connections only
to allowed hosts. Its certificate authority exists in memory and is trusted only by
commands started with `run`. The local port of a run requires a random token, which
other processes of the same UID can read. Legacy protected records
stay encrypted and disabled. Only the owner can list their redacted metadata
or revoke them. The upgrade never grants access to their stored values.

Protect vault backups and their matching unlock material. A retained legacy
backup and its master key can expose credentials from before conversion. A
converted backup can still be unlocked with material valid when it was taken.
Store recovery material securely off-host and separately from vault backups.

Online passkey removal and recovery replacement leave the v2 data key in
place. An old v2 header and its then-valid passkey-derived key or recovery
secret can expose any later snapshot an attacker obtains that uses the same
data key. Protect all copies and retire obsolete ones according to your
retention policy. Respond to compromise with a fresh vault data key,
passkey re-enrollment, new recovery material and rotation of affected upstream
credentials.

Passkey mode protects encrypted state at rest. Unlock sends secret PRF-derived
wrapping material or the recovery secret through private same-origin HTTPS
and the local socket. Use only a trusted Hub origin and serving host. Software
serving the page can capture unlock material, and compromise of the service
UID or trusted host administrator is outside the confidentiality boundary.
An open vault serves eligible local callers under the existing UID grants.
Global lock blocks new requests and ends open WebSocket sessions, but cannot undo
upstream effects.

Keep the legacy Hub token file private and use the token only in a trusted
Hub session.

Report security issues through
[private vulnerability reporting](https://github.com/DKotsyuba/agent-secrets/security/advisories/new),
not in a public issue. Describe the affected
entry point, required account or permission, and observed impact using fixtures.
Keep real credentials, token values, sensitive payloads and private state out of
issues, logs, screenshots and reproduction transcripts.
