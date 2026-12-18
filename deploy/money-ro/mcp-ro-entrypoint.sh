#!/bin/bash
# Diego Money, fase 2: arranque de la instancia MCP de SOLO LECTURA. Reemplaza al /entrypoint.sh de la imagen
# (compose.mcp-ro.yml lo monta de solo lectura en /mcp-ro/entrypoint.sh). Escrito a partir del /entrypoint.sh del
# contenedor en marcha (imagen 479c2f85, leído con `podman exec … cat` el 2026-12-14); lo que importa es lo que
# NO hace:
# - nada de `php artisan migrate`: el esquema es de la app principal (y wm_mcp_ro no podría);
# - nada de `passport:keys` ni `key:generate`: sin OAuth aquí, y sin APP_KEY se niega a arrancar (el original
#   genera una llave nueva y la IMPRIME en el log);
# - nada de config:cache (dejaría la contraseña de la base en bootstrap/cache/config.php) ni de storage:link;
# - supervisord SOLO con nginx, php-fpm y redis (mcp-ro-supervisord.conf): sin colas, scheduler ni SSR.
set -euo pipefail
umask 0002

echo "=== Diego Money MCP (solo lectura) ==="

APP_ROOT=/app

# Falla cerrado si le dieron otra cuenta (p. ej. la de la app principal, que tiene ALL PRIVILEGES).
if [ "${DB_USERNAME:-}" != "wm_mcp_ro" ]; then
    echo "ERROR: DB_USERNAME must be wm_mcp_ro" >&2
    exit 1
fi
# ...o si Laravel pudiera conectarse con otra cuenta que la de DB_USERNAME: una url (pisa usuario y contraseña), un
# socket, otra conexión (DB_CONNECTION; la `prod` usa PROD_DB_URL), una config cacheada o un .env que agregue
# variables. Las del entorno son las mismas que hace `diego-os attest money` (PHP_GRANTS); aquí, además, nunca debe
# haber config cacheada (dejaría la contraseña en disco). Solo se imprimen nombres, nunca valores.
for var in DB_URL DATABASE_URL PROD_DB_URL DB_SOCKET APP_CONFIG_CACHE; do
    if [ -n "${!var:-}" ]; then
        echo "ERROR: $var must be empty (Laravel would not connect as DB_USERNAME)" >&2
        exit 1
    fi
done
if [ "${DB_CONNECTION:-}" != "mysql" ]; then
    echo "ERROR: DB_CONNECTION must be mysql" >&2
    exit 1
fi
if [ -e "$APP_ROOT/bootstrap/cache/config.php" ]; then
    echo "ERROR: bootstrap/cache/config.php exists (cached config would override the environment)" >&2
    exit 1
fi
# Laravel carga .env o .env.<APP_ENV> (los .env*.example de la imagen no).
if [ -e "$APP_ROOT/.env" ] || { [ -n "${APP_ENV:-}" ] && [ -e "$APP_ROOT/.env.${APP_ENV}" ]; }; then
    echo "ERROR: a .env file Laravel would load exists (it could add DB_URL or other settings)" >&2
    exit 1
fi
if [[ ! "${APP_KEY:-}" =~ ^base64: ]]; then
    echo "ERROR: APP_KEY missing or invalid (this instance never generates one)" >&2
    exit 1
fi

# /app/storage es tmpfs (compose): carpetas que Laravel espera.
mkdir -p /app/storage/app/public /app/storage/framework/cache/data /app/storage/framework/sessions \
         /app/storage/framework/views /app/storage/logs
chown -R www-data:www-data /app/storage
chmod -R 775 /app/storage

echo "Waiting for MySQL at ${DB_HOST:-mysql}:${DB_PORT:-3306} as wm_mcp_ro..."
attempt=0
until php -r '
    $h = getenv("DB_HOST") ?: "mysql";
    $p = getenv("DB_PORT") ?: "3306";
    $d = getenv("DB_DATABASE") ?: "whisper_money";
    try {
        new PDO("mysql:host=$h;port=$p;dbname=$d", getenv("DB_USERNAME"), getenv("DB_PASSWORD"),
                [PDO::ATTR_TIMEOUT => 5, PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        exit(0);
    } catch (Throwable $e) {
        exit(1);
    }' 2>/dev/null; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 30 ]; then
        echo "ERROR: could not connect to MySQL as wm_mcp_ro after $attempt attempts" >&2
        exit 1
    fi
    sleep 2
done
echo "MySQL is ready."

# Solo cachés sin secretos, en el sistema de archivos del contenedor (se va con `down`).
php artisan route:cache
php artisan event:cache
chown -R www-data:www-data /app/storage /app/bootstrap/cache

echo "=== launching nginx, php-fpm and redis ==="
exec /usr/bin/supervisord -c /mcp-ro/supervisord.conf
