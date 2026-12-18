#!/bin/sh
# Crea los ítems de 1Password que necesita Diego OS. Córrelo en TU Mac, con `op` conectado a tu cuenta
# (app de 1Password → Ajustes → Desarrollador → "Integrar con 1Password CLI").
# La service account de zephyr es de solo lectura, así que no puede crearlos.
#
# Nunca imprime secretos: las contraseñas se generan en memoria y llegan a `op` por stdin.
# Es idempotente: si un ítem ya existe, lo deja como está.
set -eu

SHARED_VAULT="Hermes Automation"   # lo lee la service account de zephyr
PRIVATE_VAULT="${PRIVATE_VAULT:-}" # NO lo lee la service account: aquí vive la llave de ubicación

command -v op >/dev/null || { echo "Falta 1Password CLI (brew install 1password-cli)"; exit 1; }
command -v python3 >/dev/null || { echo "Falta python3 (xcode-select --install)"; exit 1; }
op whoami >/dev/null 2>&1 || { echo "op no tiene sesión: activa la integración con la app"; exit 1; }

if [ -z "$PRIVATE_VAULT" ]; then
  for v in "Private" "Personal" "Privado"; do
    if op vault get "$v" >/dev/null 2>&1; then PRIVATE_VAULT="$v"; break; fi
  done
fi
[ -n "$PRIVATE_VAULT" ] || { echo "No encontré tu vault privado; córrelo con PRIVATE_VAULT='<nombre>'"; exit 1; }

exists() { op item get "$1" --vault "$2" >/dev/null 2>&1; }

# 1) Contraseñas de Diego OS (vault compartido con zephyr, solo lectura para la service account).
if exists "Diego OS" "$SHARED_VAULT"; then
  echo "· 'Diego OS' ya existe en $SHARED_VAULT"
else
  python3 - <<'PY' | op item create --vault "$SHARED_VAULT" - >/dev/null
import json, secrets
names = ["vault_passphrase", "db_owner_password", "db_writer_password", "db_reader_password", "api_token"]
print(json.dumps({
    "title": "Diego OS",
    "category": "SECURE_NOTE",
    "notesPlain": "Secretos de Diego OS (~/proyectos/diego-os en zephyr). No copiar a archivos.",
    "fields": [{"label": n, "type": "CONCEALED",
                "value": secrets.token_urlsafe(48 if n == "vault_passphrase" else 32)} for n in names],
}))
PY
  echo "✓ 'Diego OS' creado en $SHARED_VAULT"
fi

# 2) Llave de respaldos (vault compartido: la prueba de restauración automática necesita la privada).
if exists "Diego OS Backup" "$SHARED_VAULT"; then
  echo "· 'Diego OS Backup' ya existe en $SHARED_VAULT"
else
  op item create --category "SSH Key" --title "Diego OS Backup" --vault "$SHARED_VAULT" \
     --ssh-generate-key ed25519 >/dev/null
  echo "✓ 'Diego OS Backup' creado en $SHARED_VAULT"
fi

# 3) Llave de ubicación (vault PRIVADO: ningún proceso de zephyr la puede leer).
if exists "Diego OS Location" "$PRIVATE_VAULT"; then
  echo "· 'Diego OS Location' ya existe en $PRIVATE_VAULT"
else
  op item create --category "SSH Key" --title "Diego OS Location" --vault "$PRIVATE_VAULT" \
     --ssh-generate-key ed25519 >/dev/null
  echo "✓ 'Diego OS Location' creado en $PRIVATE_VAULT"
fi

echo
echo "Pásale a Diego OS esta llave PÚBLICA (no es secreta):"
op read "op://$PRIVATE_VAULT/Diego OS Location/public key"
