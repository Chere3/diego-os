# Diego Money, fase 2: entorno del contenedor diego-money-mcp-ro. Plantilla de `op inject`: mcp-ro-prestart.sh la
# renderiza a $XDG_RUNTIME_DIR/diego-money-mcp-ro.env (0600) y diego-money-mcp-ro.service la borra al detenerse.
# Sin secretos literales: solo referencias de 1Password al ítem "Diego Money MCP RO" (bóveda Hermes Automation).
# Formato de env-file de podman: CLAVE=valor tal cual (sin comillas). Los valores no secretos copian los de la app
# principal (leídos del contenedor el 2026-12-14); SUBSCRIPTIONS_ENABLED importa: la compuerta de plan de las
# herramientas depende de él.
APP_NAME=Diego-Money-MCP-RO
APP_ENV=production
APP_DEBUG=false
APP_URL=http://127.0.0.1:18882
APP_KEY={{ op://Hermes Automation/Diego Money MCP RO/app_key }}
APP_LOCALE=en
APP_FALLBACK_LOCALE=en
APP_FAKER_LOCALE=en_US
DB_CONNECTION=mysql
DB_DATABASE=whisper_money
DB_USERNAME=wm_mcp_ro
DB_PASSWORD={{ op://Hermes Automation/Diego Money MCP RO/db_password }}
CACHE_STORE=redis
REDIS_HOST=127.0.0.1
REDIS_PORT=6379
# Sin sesiones ni correo de verdad. Las colas quedan en `database`: si algo en el camino de lectura despachara un
# job, el INSERT en jobs falla (1142) ANTES de correr nada (con `sync` el job correría aquí mismo).
SESSION_DRIVER=array
QUEUE_CONNECTION=database
MAIL_MAILER=array
# Registros: stderr del contenedor, que compose.mcp-ro.yml manda a un archivo propio acotado (k8s-file, 1 MB), no al
# journal. Con el INSERT en mcp_tool_calls (create-user.sql) una llamada normal no deja nada; un 1142/1143 aquí es una
# escritura inesperada (README, paso 6). Sin DB_URL, DB_SOCKET ni otra DB_CONNECTION: el entrypoint se negaría.
LOG_CHANNEL=stderr
LOG_LEVEL=warning
SUBSCRIPTIONS_ENABLED=false
REGISTRATION_ENABLED=false
