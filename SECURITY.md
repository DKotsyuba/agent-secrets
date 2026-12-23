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

A trusted key gives the actual value to an eligible process through the CLI
runner. The process, its descendants and the account running it can disclose
the credential. Exact-value masking on captured stdout and stderr reduces
accidental disclosure. Restrict grants to accounts and commands you trust with
the actual value.

The daemon communicates over the local Unix socket. Legacy protected records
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
Global lock blocks new access, but cannot undo disclosure or upstream effects.

Keep the legacy Hub token file private and use the token only in a trusted
Hub session.

Report security issues privately to the repository owner. Describe the affected
entry point, required account or permission, and observed impact using fixtures.
Keep real credentials, token values, sensitive payloads and private state out of
issues, logs, screenshots and reproduction transcripts.
