# Security

Agent Secrets assumes a trusted Linux host administrator, a dedicated service
account and a trusted configured owner. The kernel supplies local peer UIDs.
The service checks the owner UID for administration and checks each key's UID
grants for agent access. Socket filesystem permissions limit who can reach the
service. Processes sharing a Linux UID act as one principal across all project
labels. Software running as the owner can administer the service.

A protected key gives an eligible caller the power to use the approved HTTPS
endpoint. The approved upstream sees the bearer credential and request and must
be trusted with both. It also controls the returned data. An eligible caller
can consume quota, incur costs or trigger provider-side effects. A trusted
key gives the actual value to an eligible process through the CLI runner, and
that process, its subprocesses or the account running it can disclose it.
Restrict grants to accounts you trust with the access each key confers.

Protect the service's state and master key, and control access to backups.
Compromise of the service UID, the trusted host administrator or both halves of
a backup is outside the confidentiality boundary. Hub administration adds a
separate owner-token boundary. Keep the token file private and use it only in
the trusted Hub session. Treat the loopback proxy token as a temporary
credential with the authority to use its protected key.

Report security issues privately to the repository owner. Describe the affected
entry point, required account or permission, and observed impact using fixtures.
Keep real credentials, token values, sensitive payloads and private state out of
issues, logs, screenshots and reproduction transcripts.
