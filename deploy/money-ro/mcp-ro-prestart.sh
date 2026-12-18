#!/bin/sh
# Diego Money, fase 2: ExecStartPre de diego-money-mcp-ro.service. Deja en $XDG_RUNTIME_DIR (tmpfs de diego), los dos
# en 0600, y nunca imprime valores:
# - diego-money-mcp-ro.compose.env: WM_MCP_RO_IMAGE = la imagen por digest de compose.private.yml (exactamente UNA
#   línea image: ghcr.io/whisper-money/whisper-money…, y fijada por sha256; si no, falla y la instancia no arranca);
# - diego-money-mcp-ro.env: mcp-ro.env.tpl renderizada por `op inject` con la service account (solo lectura) de
#   Hermes. ExecStopPost borra los dos.
set -eu
umask 077
: "${XDG_RUNTIME_DIR:?XDG_RUNTIME_DIR no definido}"
HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
COMPOSE=/home/user/proyectos/whisper-money-diego/compose.private.yml
REPO_RE='ghcr\.io/whisper-money/whisper-money'
TOKEN_FILE="$HOME/.config/hermes/credentials/op-service-account-token"
OUT_ENV="$XDG_RUNTIME_DIR/diego-money-mcp-ro.env"
OUT_COMPOSE="$XDG_RUNTIME_DIR/diego-money-mcp-ro.compose.env"

lines=$(grep -Ec "^[[:space:]]*image:[[:space:]]*[\"']?$REPO_RE[@:]" "$COMPOSE" || true)
pinned=$(grep -E "^[[:space:]]*image:[[:space:]]*$REPO_RE@sha256:[0-9a-f]{64}[[:space:]]*$" "$COMPOSE" \
         | sed -E 's/^[[:space:]]*image:[[:space:]]*//; s/[[:space:]]*$//' || true)
if [ "$lines" != 1 ] || [ -z "$pinned" ] || [ "$(printf '%s\n' "$pinned" | wc -l)" != 1 ]; then
    echo "diego-money-mcp-ro: compose.private.yml must pin exactly one whisper-money image by sha256" >&2
    exit 1
fi
printf 'WM_MCP_RO_IMAGE=%s\n' "$pinned" > "$OUT_COMPOSE.tmp"
mv -f "$OUT_COMPOSE.tmp" "$OUT_COMPOSE"

[ -r "$TOKEN_FILE" ] || { echo "diego-money-mcp-ro: 1Password service-account credential unavailable" >&2; exit 1; }
rm -f "$OUT_ENV"
OP_SERVICE_ACCOUNT_TOKEN=$(tr -d '\r\n' < "$TOKEN_FILE")
export OP_SERVICE_ACCOUNT_TOKEN
/usr/bin/op inject --in-file "$HERE/mcp-ro.env.tpl" --out-file "$OUT_ENV" --file-mode 0600 >/dev/null
unset OP_SERVICE_ACCOUNT_TOKEN
chmod 600 "$OUT_ENV" "$OUT_COMPOSE"
