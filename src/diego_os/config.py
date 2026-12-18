"""Rutas y referencias fijas. Nada de secretos aquí: solo referencias op://."""

from __future__ import annotations

import os
from pathlib import Path
from zoneinfo import ZoneInfo

TZ = ZoneInfo("America/Mexico_City")
HOME = Path.home()

# Token de la service account de 1Password (solo lectura, vault "Hermes Automation").
OP_TOKEN_FILE = HOME / ".config" / "hermes" / "credentials" / "op-service-account-token"
OP_BIN = "/usr/bin/op"

# Referencias a secretos de Diego OS. El ítem lo crea Diego en 1Password.
OP_ITEM = "op://Hermes Automation/Diego OS"
OP_REF_DB_PASSWORD = {
    "dos_owner": f"{OP_ITEM}/db_owner_password",
    "dos_writer": f"{OP_ITEM}/db_writer_password",
    "dos_reader": f"{OP_ITEM}/db_reader_password",
}

DB_HOST = os.environ.get("DIEGO_OS_DB_HOST", "127.0.0.1")
DB_PORT = int(os.environ.get("DIEGO_OS_DB_PORT", "15432"))
DB_NAME = os.environ.get("DIEGO_OS_DB_NAME", "diego_os")

# Fuentes existentes (solo lectura).
HEALTH_DB = Path(os.environ.get(
    "DIEGO_OS_HEALTH_DB", HOME / ".local" / "share" / "hermes" / "google-health" / "health.sqlite3"
))
# Almacén crudo del mismo colector (G6): una fila gzip de JSON por (tipo, día). Vive junto a HEALTH_DB.
HEALTH_RAW_DB_NAME = "raw.sqlite3"

# Diego Money (Whisper Money) MCP. Token Sanctum "hermes", solo habilidad mcp:read (verificado 2026-11-16).
DIEGO_MONEY_MCP_URL = os.environ.get("DIEGO_OS_DIEGO_MONEY_MCP_URL", "http://127.0.0.1:18882/mcp")
OP_REF_DIEGO_MONEY_TOKEN = "op://Hermes Automation/examplemoneyitem0000000003/password"
OP_REF_API_TOKEN = f"{OP_ITEM}/api_token"

# cuadra (github Chere3/cuadra): libro SQLite de estados de cuenta conciliados. Lo escribe SOLO cuadra
# (`finance ingest` → `finance commit`); Diego OS lo abre con mode=ro. Vive en el vault cifrado (carpeta 700,
# archivos 600). Sin archivo, el adaptador falla: no se calla un hueco.
CUADRA_DB = Path(os.environ.get("DIEGO_OS_CUADRA_DB", "/srv/diego-os/cuadra/finance.sqlite"))
# cuenta de cuadra → cuenta de Whisper, explícito (nunca por nombre). Modo 600 o el adaptador se niega.
CUADRA_ACCOUNTS = Path(os.environ.get(
    "DIEGO_OS_CUADRA_ACCOUNTS", HOME / ".config" / "diego-os" / "cuadra_accounts.toml"))

# Tenaz (MacBook Air): la Mac empuja cada hora un `tenaz-export/1` (.json.gz) por SSH con comando forzado
# (`diego-os ingest-tenaz`). El buzón vive DENTRO del vault LUKS2: los datos residen cifrados en zephyr.
TENAZ_INBOX = Path(os.environ.get("DIEGO_OS_TENAZ_INBOX", "/srv/diego-os/inbox/tenaz"))
# Si el vault no está montado, /srv/diego-os es una carpeta del disco SIN cifrar: el ingest se niega.
TENAZ_VAULT_MOUNT = Path(os.environ.get("DIEGO_OS_TENAZ_VAULT_MOUNT", "/srv/diego-os"))
TENAZ_MAX_GZ_BYTES = 50 * 1024 * 1024
TENAZ_MAX_JSON_BYTES = 400 * 1024 * 1024  # tope al descomprimir (bomba gzip)
TENAZ_KEEP_COPIES = 24

AGE_BIN = "/usr/bin/age"
SHRED_BIN = "/usr/bin/shred"

# Bitácoras de auditoría SELLADAS (sealed_log.py): cada registro se cifra con age hacia estas llaves públicas.
# La privada ("Diego OS Audit") vive SOLO en la bóveda personal de Diego en 1Password, que la service account de
# zephyr no puede leer (mismo modelo que 02-location.md): ni con el servidor entero se leen los registros.
# Sin este archivo (o si es inseguro) los registros se descartan; nunca se escriben en texto plano.
AUDIT_RECIPIENTS = Path(os.environ.get(
    "DIEGO_OS_AUDIT_RECIPIENTS", HOME / ".config" / "diego-os" / "audit-recipients.txt"))

# Respaldos: cifrados con age hacia la llave pública de "Diego OS Backup". La privada está en el mismo
# vault que la service account (lo exige la prueba de restauración automática). Ver 07-backup-restore.md.
BACKUP_DIR = Path(os.environ.get("DIEGO_OS_BACKUP_DIR", HOME / "backups" / "diego-os"))
BACKUP_RECIPIENT = HOME / ".config" / "diego-os" / "backup-recipient.pub"
BACKUP_STATUS = HOME / ".local" / "state" / "diego-os" / "backup-status.json"
OP_REF_BACKUP_PRIVATE_KEY = "op://Hermes Automation/Diego OS Backup/private key?ssh-format=openssh"

# UAG Canvas LMS (dominio aprendizaje): solo lectura por código (canvas_client.py), nunca cargado en el MCP
# ni en diego-os-remote. El ítem "UAG Canvas" lo crea Diego en 1Password (credential; opcionales: base_url, expires).
UAG_CANVAS_DEFAULT_BASE_URL = "https://uagonline.instructure.com"
UAG_CANVAS_ALLOWED_HOSTS = frozenset({"uag.instructure.com", "uagonline.instructure.com"})
OP_ITEM_UAG_CANVAS = "op://Hermes Automation/UAG Canvas"
OP_REF_UAG_CANVAS_TOKEN = f"{OP_ITEM_UAG_CANVAS}/credential"
OP_REF_UAG_CANVAS_BASE_URL = f"{OP_ITEM_UAG_CANVAS}/base_url"
OP_REF_UAG_CANVAS_EXPIRES = f"{OP_ITEM_UAG_CANVAS}/expires"

