# Backup and restore

- **Code:** `src/diego_os/backup.py`
- **Commands:** `diego-os backup` (daily) and `diego-os restore-test [--file …] -v`

## What the daily backup does

1. **Consistent snapshot:** a `REPEATABLE READ` transaction exports its snapshot. A per-table fingerprint (count and sorted md5) is computed on it and `pg_dump --snapshot` dumps exactly that data.
2. **Encryption in a pipe:** `pg_dump -Fc`, inside the container → `age -R ~/.config/diego-os/backup-recipient.pub` → `~/backups/diego-os/diego-os-<date>.dump.age` (0600, folder 0700). The plaintext never touches disk.
3. **Manifest:** next to the backup, `….manifest.json` is stored, with no secrets: the fingerprint, the sha256 of the ciphertext, the size and the Postgres image.
4. **Restore test:**
   - Starts a throwaway Postgres (same pinned image, on tmpfs, on `127.0.0.1` and a random port).
   - Decrypts with the private key read from 1Password; it goes through a pipe (`/dev/fd`), never through disk.
   - Runs `pg_restore --exit-on-error` and compares the fingerprint with the manifest. Any difference is a failure.
5. **Retention:** the last 14 days and the first backup of each of the last 12 months are kept.
6. **Status:** written to `~/.local/state/diego-os/backup-status.json`, which the watchdog reads.

**Measured on 2026-11-16:** 2,857 events → 388 KB encrypted; backup + restore + verification in 6–9 s.

## Keys and what they protect

- **Public (not secret):** `~/.config/diego-os/backup-recipient.pub`.
- **Private:** `op://Hermes Automation/Diego OS Backup/private key`.
  - It is in the vault the service account **can** read, because the daily restore test needs it.
  - Separate from the volume key (`Diego OS/vault_passphrase`): losing one does not take the other with it.
- **Protects** against a stolen disk or backup folder, or a copy outside the server.
- **Does not protect** against someone with a shell on zephyr as diego: they could read the key. It is the same limit accepted for v0.1.
- **Pending (P6):** the backups live on the same disk as the database. An off-server copy is missing; it can go as is because it is already encrypted.

## Restoring by hand (if the database is lost)

```sh
# 1) Volume and Postgres up (see 03-encryption.md). If the database is damaged, reinitialize it as that document says.
# 2) Roles and an empty database:
~/proyectos/diego-os/.venv/bin/diego-os bootstrap
# 3) Restore the most recent backup (the key goes through a pipe, not to disk):
f=$(ls ~/backups/diego-os/*.dump.age | tail -1)
export OP_SERVICE_ACCOUNT_TOKEN="$(cat ~/.config/hermes/credentials/op-service-account-token)"
age -d -i <(op read "op://Hermes Automation/Diego OS Backup/private key?ssh-format=openssh") "$f" \
  | podman exec -i -u postgres diego-os-postgres pg_restore --clean --if-exists -d diego_os
# 4) Check:
~/proyectos/diego-os/.venv/bin/diego-os restore-test -v
```

If a backup does not restore, you hear about it the next day: `backup-status.json` says so and the watchdog sends "The last Diego OS backup failed".
