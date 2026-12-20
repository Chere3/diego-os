"""Fixed paths and references. No secrets here: only op:// references."""

from __future__ import annotations

import os
from pathlib import Path
from zoneinfo import ZoneInfo

TZ = ZoneInfo("America/Mexico_City")
HOME = Path.home()

# 1Password service account token (read-only, vault "Hermes Automation").
OP_TOKEN_FILE = HOME / ".config" / "hermes" / "credentials" / "op-service-account-token"
OP_BIN = "/usr/bin/op"

# 1Password Connect (deploy/quadlet/op-connect.pod, docs/diego-os/setup/op-connect.md): PRIMARY backend of
# secrets.op_read; it does not count against the account's daily limit. Loopback only (secrets.py rejects any other
# host). Access token (read-only, vault "Hermes Automation"), 0600: without it, Connect is not tried.
OP_CONNECT_HOST = os.environ.get("DIEGO_OS_OP_CONNECT_HOST", "http://127.0.0.1:18890")
OP_CONNECT_TOKEN_FILE = Path(os.environ.get(
    "DIEGO_OS_OP_CONNECT_TOKEN_FILE", HOME / ".config" / "hermes" / "credentials" / "op-connect-token"))

# References to Diego OS secrets. Diego creates the item in 1Password.
OP_ITEM = "op://Hermes Automation/Diego OS"
OP_REF_DB_PASSWORD = {
    "dos_owner": f"{OP_ITEM}/db_owner_password",
    "dos_writer": f"{OP_ITEM}/db_writer_password",
    "dos_reader": f"{OP_ITEM}/db_reader_password",
}

DB_HOST = os.environ.get("DIEGO_OS_DB_HOST", "127.0.0.1")
DB_PORT = int(os.environ.get("DIEGO_OS_DB_PORT", "15432"))
DB_NAME = os.environ.get("DIEGO_OS_DB_NAME", "diego_os")

# Existing sources (read-only).
HEALTH_DB = Path(os.environ.get(
    "DIEGO_OS_HEALTH_DB", HOME / ".local" / "share" / "hermes" / "google-health" / "health.sqlite3"
))
# Raw store of the same collector (G6): one gzip JSON row per (type, day). Lives next to HEALTH_DB.
HEALTH_RAW_DB_NAME = "raw.sqlite3"

# Diego Money (Whisper Money) MCP. Sanctum token "hermes", mcp:read ability only (verified 2026-11-16).
DIEGO_MONEY_MCP_URL = os.environ.get("DIEGO_OS_DIEGO_MONEY_MCP_URL", "http://127.0.0.1:18882/mcp")
OP_REF_DIEGO_MONEY_TOKEN = "op://Hermes Automation/examplemoneyitem0000000003/password"
OP_REF_API_TOKEN = f"{OP_ITEM}/api_token"
# Optional: dashboard token for the family (censored view, family.py). Without the field, there is no family access.
OP_REF_API_FAMILY_TOKEN = f"{OP_ITEM}/family_token"
# If the 1Password item has no family_token (the service account only reads), this private file (0600).
FAMILY_TOKEN_FILE = Path(os.environ.get("DIEGO_OS_FAMILY_TOKEN_FILE", HOME / ".config" / "diego-os" / "family-token"))
# What is censored for the family (family.py). Private: the repo has a public mirror. Without it, no family access.
FAMILY_RULES = Path(os.environ.get("DIEGO_OS_FAMILY_RULES", HOME / ".config" / "diego-os" / "family.toml"))

# Places (location.py, docs/diego-os/13-places.md): end-to-end encrypted location history. The store only keeps
# ciphertext (inside the LUKS volume); the key lives in Diego's PERSONAL vault, never on zephyr.
LOCATION_STORE = Path(os.environ.get("DIEGO_OS_LOCATION_STORE", "/srv/diego-os/location"))
# Local base map (Protomaps .pmtiles from OpenStreetMap): the browser never requests tiles from third parties.
LOCATION_TILES = Path(os.environ.get("DIEGO_OS_LOCATION_TILES", "/srv/diego-os/tiles"))
# Phone token (OwnTracks, Basic auth): it only APPENDS ciphertext. 1Password if the field exists; otherwise a 0600 file.
OP_REF_LOCATION_INGEST_TOKEN = f"{OP_ITEM}/location_ingest_token"
LOCATION_INGEST_TOKEN_FILE = Path(os.environ.get(
    "DIEGO_OS_LOCATION_INGEST_TOKEN_FILE", HOME / ".config" / "diego-os" / "location-ingest-token"))

# cuadra (github Chere3/cuadra): SQLite ledger of reconciled bank statements. ONLY cuadra writes it
# (`finance ingest` → `finance commit`); Diego OS opens it with mode=ro. It lives in the encrypted vault (folder 700,
# files 600). Without the file, the adapter fails: a gap is never hidden.
CUADRA_DB = Path(os.environ.get("DIEGO_OS_CUADRA_DB", "/srv/diego-os/cuadra/finance.sqlite"))
# cuadra account → Whisper account, explicit (never by name). Mode 600 or the adapter refuses.
CUADRA_ACCOUNTS = Path(os.environ.get(
    "DIEGO_OS_CUADRA_ACCOUNTS", HOME / ".config" / "diego-os" / "cuadra_accounts.toml"))

# Tenaz (MacBook Air): every hour the Mac pushes a `tenaz-export/1` (.json.gz) over SSH with a forced command
# (`diego-os ingest-tenaz`). The inbox lives INSIDE the LUKS2 vault: the data rests encrypted on zephyr.
TENAZ_INBOX = Path(os.environ.get("DIEGO_OS_TENAZ_INBOX", "/srv/diego-os/inbox/tenaz"))
# If the vault is not mounted, /srv/diego-os is an UNENCRYPTED folder on disk: the ingest refuses.
TENAZ_VAULT_MOUNT = Path(os.environ.get("DIEGO_OS_TENAZ_VAULT_MOUNT", "/srv/diego-os"))
TENAZ_MAX_GZ_BYTES = 50 * 1024 * 1024
TENAZ_MAX_JSON_BYTES = 400 * 1024 * 1024  # cap when decompressing (gzip bomb)
TENAZ_KEEP_COPIES = 24

AGE_BIN = "/usr/bin/age"
SHRED_BIN = "/usr/bin/shred"

# SEALED audit logs (sealed_log.py): each record is encrypted with age to these public keys.
# The private key ("Diego OS Audit") lives ONLY in Diego's personal 1Password vault, which the zephyr service account
# cannot read (same model as 02-location.md): not even the whole server can read the records.
# Without this file (or if it is unsafe) the records are dropped; they are never written in plaintext.
# Mac app (docs/diego-os/16-mac-app.md): the dashboard runs from the Mac (http://localhost:4317) and only asks zephyr
# for DATA. The only origins the API and the ingest answer with CORS (exact; the token is still required and there
# are never cookies). Empty = no CORS.
APP_ORIGINS = tuple(o.strip() for o in os.environ.get("DIEGO_OS_APP_ORIGINS", "http://localhost:4317").split(",")
                    if o.strip())

# Presence (presence.py): casa ↔ fuera (home ↔ away) changes are sealed to the audit log keys, PINNED by
# fingerprint (the same as deploy/remote.toml and the API unit): if someone changes audit-recipients.txt, sealing stops.
PRESENCE_AUDIT_PINS = tuple(p for p in os.environ.get(
    "DIEGO_OS_PRESENCE_AUDIT_PINS", "e79215eba45e81b16ec5a4adcc2e9b02395a2c3ac5f033fac2498d44892737da").split(",") if p)
AUDIT_RECIPIENTS = Path(os.environ.get(
    "DIEGO_OS_AUDIT_RECIPIENTS", HOME / ".config" / "diego-os" / "audit-recipients.txt"))

# Backups: encrypted with age to the "Diego OS Backup" public key. The private key is in the same vault as
# the service account (the automatic restore test requires it). See 07-backup-restore.md.
BACKUP_DIR = Path(os.environ.get("DIEGO_OS_BACKUP_DIR", HOME / "backups" / "diego-os"))
BACKUP_RECIPIENT = HOME / ".config" / "diego-os" / "backup-recipient.pub"
BACKUP_STATUS = HOME / ".local" / "state" / "diego-os" / "backup-status.json"
OP_REF_BACKUP_PRIVATE_KEY = "op://Hermes Automation/Diego OS Backup/private key?ssh-format=openssh"

# UAG Canvas LMS (domain aprendizaje): read-only by code (canvas_client.py), never loaded in the MCP
# nor in diego-os-remote. Diego creates the "UAG Canvas" item in 1Password (credential; optional: base_url, expires).
UAG_CANVAS_DEFAULT_BASE_URL = "https://uagonline.instructure.com"
UAG_CANVAS_ALLOWED_HOSTS = frozenset({"uag.instructure.com", "uagonline.instructure.com"})
OP_ITEM_UAG_CANVAS = "op://Hermes Automation/UAG Canvas"
OP_REF_UAG_CANVAS_TOKEN = f"{OP_ITEM_UAG_CANVAS}/credential"
OP_REF_UAG_CANVAS_BASE_URL = f"{OP_ITEM_UAG_CANVAS}/base_url"
OP_REF_UAG_CANVAS_EXPIRES = f"{OP_ITEM_UAG_CANVAS}/expires"

