#!/bin/bash
# Diego Money, phase 2: startup of the READ-ONLY MCP instance. Replaces the image's /entrypoint.sh
# (compose.mcp-ro.yml mounts it read-only at /mcp-ro/entrypoint.sh). Written from the running container's
# /entrypoint.sh (image 479c2f85, read with `podman exec … cat` on 2026-12-14); what matters is what it
# does NOT do:
# - no `php artisan migrate`: the schema belongs to the main app (and wm_mcp_ro could not anyway);
# - no `passport:keys` or `key:generate`: no OAuth here, and without APP_KEY it refuses to start (the original
#   generates a new key and PRINTS it to the log);
# - no config:cache (it would leave the database password in bootstrap/cache/config.php) and no storage:link;
# - supervisord ONLY with nginx, php-fpm and redis (mcp-ro-supervisord.conf): no queues, scheduler or SSR.
set -euo pipefail
umask 0002

echo "=== Diego Money MCP (read-only) ==="

APP_ROOT=/app

# Fail closed if it was given another account (e.g. the main app's, which has ALL PRIVILEGES).
if [ "${DB_USERNAME:-}" != "wm_mcp_ro" ]; then
    echo "ERROR: DB_USERNAME must be wm_mcp_ro" >&2
    exit 1
fi
# ...or if Laravel could connect with an account other than DB_USERNAME's: a url (overrides user and password), a
# socket, another connection (DB_CONNECTION; `prod` uses PROD_DB_URL), a cached config or a .env that adds
# variables. The environment checks are the same ones `diego-os attest money` does (PHP_GRANTS); here, also, there
# must never be a cached config (it would leave the password on disk). Only names are printed, never values.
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
# Laravel loads .env or .env.<APP_ENV> (not the image's .env*.example files).
if [ -e "$APP_ROOT/.env" ] || { [ -n "${APP_ENV:-}" ] && [ -e "$APP_ROOT/.env.${APP_ENV}" ]; }; then
    echo "ERROR: a .env file Laravel would load exists (it could add DB_URL or other settings)" >&2
    exit 1
fi
if [[ ! "${APP_KEY:-}" =~ ^base64: ]]; then
    echo "ERROR: APP_KEY missing or invalid (this instance never generates one)" >&2
    exit 1
fi

# /app/storage is tmpfs (compose): folders Laravel expects.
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

# Only caches without secrets, on the container's filesystem (gone with `down`).
php artisan route:cache
php artisan event:cache
chown -R www-data:www-data /app/storage /app/bootstrap/cache

echo "=== launching nginx, php-fpm and redis ==="
exec /usr/bin/supervisord -c /mcp-ro/supervisord.conf
