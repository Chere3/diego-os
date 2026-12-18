-- Diego Money, fase 2: usuario MySQL de SOLO LECTURA para la instancia MCP diego-money-mcp-ro.
-- PLANTILLA: no se aplica sola (ver README.md, paso 3). Se corre como root DENTRO de whisper-money-diego_mysql_1,
-- renderizada por `op inject` y pasada por un pipe: la contraseña nunca queda en disco, en argv ni en el historial.
--
-- Host: la subred de la red de podman whisper-money-diego_default (10.89.1.0/24 el 2026-12-14; verificar antes con
--   podman network inspect whisper-money-diego_default (ver Subnets; sin llaves dobles aqui por op inject)
-- y, si cambió, reemplazar 10.89.1.% en TODAS las líneas).
--
-- Lo que puede (y nada más; `diego-os attest money` lo comprueba con SHOW GRANTS y falla si hay de más o de menos):
-- - SELECT en `whisper\_money`.* : la base completa (las herramientas de lectura de la allowlist del gateway).
--   La barra importa: sin ella, "_" es comodín y el permiso cubriría cualquier base "whisper?money".
-- - UPDATE (last_used_at, updated_at) en personal_access_tokens: Sanctum (Guard.php) actualiza last_used_at en
--   CADA solicitud y no lo rescata; sin esto cada llamada sería un 500. Solo esas dos columnas: ni abilities, ni
--   token, ni expires_at, ni ninguna tabla de finanzas.
-- - INSERT en mcp_tool_calls (solo esa tabla): la métrica de uso de McpTool::handle (usuario, herramienta y hora; la
--   app principal ya la escribe en fase 1). Sin él, CADA llamada deja en los registros del contenedor un
--   QueryException rescatado con el SQL y sus valores (usuario, herramienta, hora): un rastro en texto plano, fuera de
--   la bitácora sellada. Así, un 1142/1143 en `podman logs` siempre significa una escritura inesperada (paso 6). El
--   verificador acepta también la variante sin este GRANT (si Diego prefiere quitarlo).
--
-- La contraseña: campo db_password del ítem "Diego Money MCP RO" (bóveda Hermes Automation), generada SOLO con
-- letras y dígitos (va dentro de una cadena SQL entre comillas simples).

CREATE USER 'wm_mcp_ro'@'10.89.1.%'
  IDENTIFIED BY '{{ op://Hermes Automation/Diego Money MCP RO/db_password }}'
  WITH MAX_USER_CONNECTIONS 20
  PASSWORD EXPIRE NEVER
  ACCOUNT UNLOCK;

GRANT SELECT ON `whisper\_money`.* TO 'wm_mcp_ro'@'10.89.1.%';

GRANT UPDATE (`last_used_at`, `updated_at`) ON `whisper_money`.`personal_access_tokens` TO 'wm_mcp_ro'@'10.89.1.%';

GRANT INSERT ON `whisper_money`.`mcp_tool_calls` TO 'wm_mcp_ro'@'10.89.1.%';

SHOW GRANTS FOR 'wm_mcp_ro'@'10.89.1.%';
