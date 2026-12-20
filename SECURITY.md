# Security policy

Diego OS holds personal health, finance and learning records, so security reports get priority.

## Reporting a vulnerability

Please **don't open a public issue**. Report it privately through
[GitHub Security Advisories](https://github.com/Chere3/diego-os/security/advisories/new).

Include what you found, how to reproduce it, and the impact you expect. You'll get an acknowledgement within a few days.

## Scope

Reports are especially welcome for anything that would let a client of the MCP server, the remote connector, the gateway or the API:

- **write** anything: an event, a source, or any action on a federated service;
- read data **outside** the published read-only surface, including tokens, device identifiers, DSNs or file paths;
- bypass the publication rule, `argument_rules`, `drop_keys`, attestation or the sealed audit;
- escape the Landlock and seccomp sandboxes of the remote unit or of a launched child;
- obtain or reuse OAuth tokens, or get a client approved without the owner typing its code;
- read past audit records without the offline key;
- read Places location data in the clear anywhere outside the owner's browser, or read presence without the owner role;
- see, through the family token or the family door, what the family censoring is meant to hide.

Prompt injection through third-party text (mail, bank descriptions, Teams messages, Canvas titles) is in scope when it leads to one of the outcomes above.

## Design references

- Threat model and residual risks: [`docs/diego-os/12-remote.md`](docs/diego-os/12-remote.md)
- Gateway rule, attestation and scrubbing: [`docs/diego-os/11-gateway.md`](docs/diego-os/11-gateway.md)
- Encryption at rest and backups: [`docs/diego-os/03-encryption.md`](docs/diego-os/03-encryption.md), [`docs/diego-os/07-backup-restore.md`](docs/diego-os/07-backup-restore.md)
- Live reads and the family door: [`docs/diego-os/09-ui.md`](docs/diego-os/09-ui.md)
- Places and presence: [`docs/diego-os/13-places.md`](docs/diego-os/13-places.md), [`docs/diego-os/15-presence.md`](docs/diego-os/15-presence.md)

## Not in scope

- The deployment files in `deploy/` describe one specific machine with placeholders. Misconfigurations that only exist after adapting them aren't vulnerabilities in this code, but feedback is welcome.
- Denial of service on your own instance.
