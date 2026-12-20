#!/bin/sh
# Creates the 1Password items Diego OS needs. Run it on YOUR Mac, with `op` connected to your account
# (1Password app → Settings → Developer → "Integrate with 1Password CLI").
# The zephyr service account is read only, so it cannot create them.
#
# It never prints secrets: passwords are generated in memory and reach `op` through stdin.
# It is idempotent: if an item already exists, it leaves it as is.
set -eu

SHARED_VAULT="Hermes Automation"   # the zephyr service account reads it
PRIVATE_VAULT="${PRIVATE_VAULT:-}" # the service account does NOT read it: the location key lives here

command -v op >/dev/null || { echo "1Password CLI is missing (brew install 1password-cli)"; exit 1; }
command -v python3 >/dev/null || { echo "python3 is missing (xcode-select --install)"; exit 1; }
op whoami >/dev/null 2>&1 || { echo "op has no session: turn on the app integration"; exit 1; }

if [ -z "$PRIVATE_VAULT" ]; then
  for v in "Private" "Personal" "Privado"; do
    if op vault get "$v" >/dev/null 2>&1; then PRIVATE_VAULT="$v"; break; fi
  done
fi
[ -n "$PRIVATE_VAULT" ] || { echo "Could not find your private vault; run it with PRIVATE_VAULT='<name>'"; exit 1; }

exists() { op item get "$1" --vault "$2" >/dev/null 2>&1; }

# 1) Diego OS passwords (vault shared with zephyr, read only for the service account).
if exists "Diego OS" "$SHARED_VAULT"; then
  echo "· 'Diego OS' already exists in $SHARED_VAULT"
else
  python3 - <<'PY' | op item create --vault "$SHARED_VAULT" - >/dev/null
import json, secrets
names = ["vault_passphrase", "db_owner_password", "db_writer_password", "db_reader_password", "api_token"]
print(json.dumps({
    "title": "Diego OS",
    "category": "SECURE_NOTE",
    "notesPlain": "Diego OS secrets (~/proyectos/diego-os on zephyr). Do not copy to files.",
    "fields": [{"label": n, "type": "CONCEALED",
                "value": secrets.token_urlsafe(48 if n == "vault_passphrase" else 32)} for n in names],
}))
PY
  echo "✓ 'Diego OS' created in $SHARED_VAULT"
fi

# 2) Backup key (shared vault: the automatic restore test needs the private key).
if exists "Diego OS Backup" "$SHARED_VAULT"; then
  echo "· 'Diego OS Backup' already exists in $SHARED_VAULT"
else
  op item create --category "SSH Key" --title "Diego OS Backup" --vault "$SHARED_VAULT" \
     --ssh-generate-key ed25519 >/dev/null
  echo "✓ 'Diego OS Backup' created in $SHARED_VAULT"
fi

# 3) Location key (PRIVATE vault: no process on zephyr can read it).
if exists "Diego OS Location" "$PRIVATE_VAULT"; then
  echo "· 'Diego OS Location' already exists in $PRIVATE_VAULT"
else
  op item create --category "SSH Key" --title "Diego OS Location" --vault "$PRIVATE_VAULT" \
     --ssh-generate-key ed25519 >/dev/null
  echo "✓ 'Diego OS Location' created in $PRIVATE_VAULT"
fi

echo
echo "Give Diego OS this PUBLIC key (it is not secret):"
op read "op://$PRIVATE_VAULT/Diego OS Location/public key"
