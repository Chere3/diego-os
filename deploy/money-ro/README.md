# Diego Money: instancia MCP de solo lectura (fase 2). PREPARADA, NO APLICADA

Nada de esta carpeta está instalado ni corriendo. Los pasos de abajo los corre Diego, en orden. La pila principal
(`whisper-money-diego`, `compose.private.yml`, `diego-money.service`) no se modifica en ningún paso.

## Qué es y por qué

Hoy el namespace `money` del gateway es de solo lectura por tres cosas, y ninguna está en la base:

1. El token Sanctum "hermes" (id 4) solo tiene la habilidad `mcp:read`.
2. `WriteTool::respond()` rechaza la escritura si el token no tiene `mcp:write`. Es una compuerta por herencia en
   el código del upstream, y ese código se actualiza solo cada domingo (`diego-money-update.timer`).
3. La allowlist del gateway, más `policy.py`.

La base de la app principal no frena nada por sí sola: su usuario puede escribir.

La fase 2 agrega una frontera en MySQL. Es una segunda instancia con el **mismo digest** que la app principal:

- Escucha solo en `127.0.0.1:18882`. Nunca va a Funnel ni a `tailscale serve`.
- Se conecta a la misma MySQL con el usuario `wm_mcp_ro`, que solo tiene `SELECT` sobre la base, `UPDATE` sobre
  dos columnas de fecha (`personal_access_tokens.last_used_at` y `updated_at`, que Sanctum escribe en cada
  solicitud) e `INSERT` en `mcp_tool_calls` (la métrica de uso; ver paso 3).

Aunque el upstream rompa la compuerta, MySQL rechaza cualquier escritura (error 1142 o 1143). Esto se comprobó el
2026-12-14 en un MySQL 8.0 desechable con `create-user.sql` tal cual:

- `UPDATE` de `abilities`: 1143.
- `INSERT`, `DELETE` y `DROP` en otras tablas: 1142.
- `UPDATE` de `last_used_at`: funciona.

`diego-os attest money` (src/diego_os/attest_money.py) lo verifica fuera de banda y deja su resultado en
`~/.local/state/diego-os/attest/money.json`. Revisa tres capas:

- **binding:** la imagen y el digest, el puerto exacto y que el gateway apunte a él.
- **token_scope:** las habilidades del token del gateway, y la compuerta revisada en el código que corre.
- **database:** `SHOW GRANTS` por la propia conexión de la app.

El gateway lo lee con `src/diego_os/gateway/attest_file.py:load_external_attestation` (mecanismo `external-file` de
`src/diego_os/gateway/attest.py`; estrofa money de `deploy/gateway.toml`: `attestation_file`, capas `token_scope` y
`database`, 8 h de frescura, ligado a la url y al id del bearer). No es obligatorio: mientras database dé
`not_enforced`, `gateway_status` dice `attested_read_only: false` con `reason: check_failed:external-file.database` y
money se sigue publicando. Volverlo obligatorio (`require_attestation = true`) es decisión de Diego después de la
fase 2. Dentro de `diego-os-remote.service` la carpeta se monta de solo lectura
(`BindReadOnlyPaths=-%h/.local/state/diego-os/attest`): tiene que existir antes de arrancar el servicio.

## Estado medido (2026-12-14, fase 1, contra 18881)

| capa | resultado |
|---|---|
| binding | ok: imagen `sha256:5eecbb7f…`, solo `127.0.0.1:18881->80/tcp`, red bridge |
| token_scope | ok: el token 4 tiene exactamente `["mcp:read"]` |
| database | **`not_enforced: app user has ALL PRIVILEGES`** |

Detalle de token_scope: la ruta `/mcp` va a `WhisperMoneyServer` con `auth:sanctum`, y `WriteTool::respond` empieza
con el rechazo. Hay 52 herramientas registradas: 31 `WriteTool` y 21 `#[IsReadOnly]`. Ninguna sobrescribe
`respond()`, `handle()` ni `name()`, y las 13 de la allowlist son `#[IsReadOnly]` y no `WriteTool`.

## Archivos

| archivo | qué |
|---|---|
| `create-user.sql` | Plantilla de `op inject` para el usuario `wm_mcp_ro@10.89.1.%` y sus `GRANT`. Se corre como root dentro de `whisper-money-diego_mysql_1`. |
| `compose.mcp-ro.yml` | El contenedor `diego-money-mcp-ro`. Toma la imagen por digest de `compose.private.yml`. Solo `127.0.0.1:18882`, `/app/storage` en tmpfs, `no-new-privileges`, red externa `whisper-money-diego_default` y registros en un archivo propio acotado (`k8s-file`, 1 MB), no en el journal. |
| `mcp-ro-entrypoint.sh` | Arranque montado de solo lectura. No corre `migrate` ni `passport:keys`. No genera ni imprime `APP_KEY`, no hace `config:cache` y exige `DB_USERNAME=wm_mcp_ro`, `DB_CONNECTION=mysql` y que nada más cambie la cuenta: `DB_URL`, `DATABASE_URL`, `PROD_DB_URL`, `DB_SOCKET` y `APP_CONFIG_CACHE` vacíos, sin `bootstrap/cache/config.php` y sin `.env` ni `.env.<APP_ENV>` (lo mismo que comprueba el verificador). |
| `mcp-ro-supervisord.conf` | Solo nginx, php-fpm y redis. Sin colas, scheduler, SSR ni memcached. |
| `mcp-ro.env.tpl` | Entorno del contenedor. Solo referencias `op://` al ítem "Diego Money MCP RO". |
| `mcp-ro-prestart.sh` | `ExecStartPre`. Escribe el digest y el entorno renderizado en `$XDG_RUNTIME_DIR`, los dos en 0600. |
| `diego-money-mcp-ro.service` | Unit de usuario: `up -d` y `down` con podman-compose, encola `diego-os-attest.service` al arrancar (sin esperarla), borra los archivos al detenerse. |
| `diego-os-attest.service` / `.timer` | `diego-os attest money` cada 6 h y 5 min después de que arranca el gestor de usuario. |
| `mcp-ro-smoke.py` | Prueba de humo: llama una vez cada herramienta de la allowlist contra 18882. Imprime solo ok/ERROR y tamaño, nunca datos. |

Supuestos verificados el 2026-12-14 en el contenedor en marcha (imagen `479c2f85`), con `podman exec … cat`:

- `/entrypoint.sh` corre `migrate --force`, genera `passport:keys` y, sin `APP_KEY`, crea e imprime una.
- `supervisord.conf` levanta nginx, php-fpm, memcached, redis, inertia-ssr, 6 workers de cola y el scheduler.
- php-fpm tiene `clear_env = no`, así que los workers heredan el entorno del contenedor y no hace falta
  `config:cache`.
- No hay `/app/.env`. Sí vienen `.env.example` y `.env.production.example` en la imagen, pero Laravel no los carga.
- La app principal crea `bootstrap/cache/config.php` al arrancar (`config:cache`; `podman diff` lo marca como
  agregado, no viene en la imagen). El verificador mide la conexión de esa caché. La instancia de solo lectura no la
  crea y su entrypoint se niega a arrancar si existe (verificado el 2026-12-14).
- La red `whisper-money-diego_default` es `10.89.1.0/24`.

## Fase 1 (opcional, ya): solo la atestación

Funciona sin la fase 2 y no cambia nada en Diego Money: solo escribe el archivo.

```sh
cp ~/proyectos/diego-os/deploy/money-ro/diego-os-attest.{service,timer} ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user start diego-os-attest.service      # una corrida ahora
python3 -c 'import json,os; print(json.load(open(os.path.expanduser("~/.local/state/diego-os/attest/money.json")))["layers"])'
systemctl --user enable --now diego-os-attest.timer
```

El resultado esperado es `binding` y `token_scope` ok, y `database` con `not_enforced`.

## Aplicar la fase 2 (Diego)

0. **Revisar** esta carpeta en el repo. Los scripts deben ser ejecutables:
   `ls -l ~/proyectos/diego-os/deploy/money-ro/*.sh`.

1. **1Password** (cuenta de Diego; la service account es de solo lectura). Crear el ítem **"Diego Money MCP RO"**
   en la bóveda **Hermes Automation** con dos campos de contraseña:
   - `db_password`: generada, de 32 caracteres, **solo letras y dígitos**, porque va dentro de una cadena SQL.
   - `app_key`: `base64:` seguido de 32 bytes aleatorios en base64. Se genera en la terminal sin guardarla con
     `printf 'base64:%s\n' "$(head -c 32 /dev/urandom | base64)"` y se pega en la app de 1Password. Es otra llave,
     no la de la app principal.

2. **Subred.** Confirmar que sigue siendo `10.89.1.0/24`:
   ```sh
   podman network inspect whisper-money-diego_default --format '{{json .Subnets}}'
   ```
   Si cambió, reemplazar `10.89.1.%` en todo `create-user.sql`.

3. **Usuario MySQL** (como root, por un pipe: la contraseña no toca el disco, argv ni el historial):
   ```sh
   cd ~/proyectos/diego-os/deploy/money-ro
   ~/.local/bin/op-hermes inject --in-file create-user.sql \
     | podman exec -i whisper-money-diego_mysql_1 sh -c \
       'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql --no-defaults -uroot --batch --raw --skip-column-names'
   ```
   Tiene que imprimir exactamente estas cuatro líneas (el orden puede variar):
   ```
   GRANT USAGE ON *.* TO `wm_mcp_ro`@`10.89.1.%`
   GRANT SELECT ON `whisper\_money`.* TO `wm_mcp_ro`@`10.89.1.%`
   GRANT INSERT ON `whisper_money`.`mcp_tool_calls` TO `wm_mcp_ro`@`10.89.1.%`
   GRANT UPDATE (`last_used_at`, `updated_at`) ON `whisper_money`.`personal_access_tokens` TO `wm_mcp_ro`@`10.89.1.%`
   ```
   El `INSERT` en `mcp_tool_calls` va por omisión: sin él, cada llamada deja en los registros del contenedor un error
   rescatado con el SQL y sus valores (usuario, herramienta y hora), un rastro en texto plano fuera de la bitácora
   sellada. El verificador también acepta la variante sin esa línea.

4. **Instalar e iniciar la instancia:**
   ```sh
   cp ~/proyectos/diego-os/deploy/money-ro/diego-money-mcp-ro.service ~/.config/systemd/user/
   systemctl --user daemon-reload
   systemctl --user start diego-money-mcp-ro.service
   ```
   Se deja sin `enable` hasta pasar el paso 6. Al arrancar, el unit solo **encola** `diego-os-attest.service` (si
   está instalada) y no la espera: hasta el paso 8 esa atestación sigue mirando la app principal (fase 1).

5. **Comprobar el contenedor:**
   ```sh
   podman ps --filter name=diego-money-mcp-ro --format '{{.Names}} {{.Ports}}'
   # debe decir: diego-money-mcp-ro 127.0.0.1:18882->80/tcp (y nada más publicado)
   podman exec diego-money-mcp-ro supervisorctl -c /mcp-ro/supervisord.conf status
   # debe listar solo nginx, php-fpm y redis, en RUNNING
   ```

6. **Prueba de humo.** Usa el token del gateway contra 18882 y solo lecturas de la allowlist:
   ```sh
   ~/proyectos/diego-os/.venv/bin/python -I ~/proyectos/diego-os/deploy/money-ro/mcp-ro-smoke.py
   podman logs diego-money-mcp-ro 2>&1 | grep -E '1142|1143|SQLSTATE' || echo "sin errores de privilegios"
   ```
   Las 13 deben salir `ok`. Cualquier 1142 o 1143 significa que una herramienta "de lectura" escribe: **no seguir** y
   avisar. (Solo si se quitó el `INSERT` en `mcp_tool_calls` del paso 3, un 1142 sobre esa tabla es esperado.)

7. **Mover a los consumidores a 18882.** Son cambios de código o de configuración, cada uno con su propia
   revisión:
   - `deploy/gateway.toml`: la `url` de money pasa a `http://127.0.0.1:18882/mcp`.
   - `deploy/systemd-user/diego-os-remote.service`: agregar `18882` a `--connect-tcp`. Las pruebas comparan esa
     lista con la config. Después, reiniciar `diego-os-remote.service`, lo que corta un momento el conector de
     claude.ai, y reconectar el `diego-os-mcp` de Hermes.
   - `src/diego_os/config.py`: el `DIEGO_MONEY_MCP_URL` por omisión, que usan los adaptadores.
   - `~/.hermes/scripts/whisper_money_finance_context.py`: `MCP_URL`. Está fuera del repo.

8. **Atestación de fase 2.**
   ```sh
   cp ~/proyectos/diego-os/deploy/money-ro/diego-os-attest.{service,timer} ~/.config/systemd/user/   # si no se hizo en la fase 1
   systemctl --user edit diego-os-attest.service
   #   [Service]
   #   Environment="DIEGO_OS_ATTEST_MONEY_ARGS=--app-container=diego-money-mcp-ro"
   systemctl --user daemon-reload
   systemctl --user start diego-os-attest.service
   python3 -c 'import json,os; print(json.load(open(os.path.expanduser("~/.local/state/diego-os/attest/money.json")))["layers"])'
   ```
   La línea del drop-in va **tal cual**: entre comillas y con `=` entre la opción y el valor. systemd parte
   `Environment=` y `$DIEGO_OS_ATTEST_MONEY_ARGS` en los espacios; con `--app-container diego-money-mcp-ro` el valor se
   pierde y cada corrida sale con error sin escribir nada.

   Las tres capas deben salir en `true`. Si `systemctl --user start` falla, mirar primero
   `journalctl --user -u diego-os-attest.service` (p. ej. un drop-in mal escrito). Si `binding` falla con "published
   ports are not exactly…", el gateway todavía apunta a 18881 (paso 7).

9. **Dejarlo permanente:**
   `systemctl --user enable diego-money-mcp-ro.service diego-os-attest.timer && systemctl --user start diego-os-attest.timer`.

## Reversa

Cada paso es independiente y la pila principal nunca se tocó.

```sh
systemctl --user disable --now diego-os-attest.timer                          # si se quiere quitar la atestación
# Volver gateway.toml (y config.py y el script de Hermes) a 18881 y reiniciar diego-os-remote.service.
systemctl --user disable --now diego-money-mcp-ro.service                     # hace `down` y borra los .env
rm -f ~/.config/systemd/user/diego-money-mcp-ro.service && systemctl --user daemon-reload
printf "DROP USER 'wm_mcp_ro'@'10.89.1.%%';\n" \
  | podman exec -i whisper-money-diego_mysql_1 sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql --no-defaults -uroot'
rm -f "$XDG_RUNTIME_DIR"/diego-money-mcp-ro*.env                                # por si quedó algo
# Opcional: borrar el ítem "Diego Money MCP RO" de 1Password.
```

## Riesgos y notas

- **Actualización semanal.** `deployment/update.py` vuelve a fijar el digest en `compose.private.yml` y reinicia solo
  la pila principal. La instancia de solo lectura sigue con el digest viejo hasta que se reinicie, y mientras tanto
  `binding` falla (`container image is not the pinned digest`). Eso es fallar cerrado. Para que no pase, hace falta
  que `update.py` reinicie también `diego-money-mcp-ro.service` y corra `diego-os attest money` al final. Es un
  cambio aparte y necesita aprobación.
- **Pennant.** Si una versión nueva agrega un flag que la app principal todavía no resolvió para el usuario, la
  instancia de solo lectura no puede insertarlo en `features` (1142), y `tools/list` puede fallar hasta que la app
  principal lo resuelva. El síntoma es un 1142 sobre `features` en `podman logs`.
- **Entorno en el almacén de podman.** Mientras el contenedor exista, podman guarda su entorno, contraseña
  incluida. `down` (en `ExecStop`) lo elimina. Es igual que en la pila principal.
- **Tiempo del verificador.** `diego-os attest money` tiene un tope propio de 240 s (cada `podman` recibe lo que
  queda, máximo 90 s). Con un podman colgado escribe un documento fallido antes del `TimeoutStartSec=300` del unit, en
  vez de que systemd lo mate y siga valiendo el último `ok`.
- **Registros del contenedor.** Van a un archivo propio (`k8s-file`, tope de 1 MB) que `down` borra, no al journal
  persistente (el driver por omisión de podman aquí es journald). El paso 6 los lee igual con `podman logs`.
- **Endurecimiento posible, no probado:** `read_only: true` en el contenedor, con tmpfs para `/var/run`, `/var/log`,
  `/var/lib/nginx`, `/tmp` y `/app/bootstrap/cache`. Requiere arrancarlo para comprobarlo.

## Lo que necesita aprobación de Diego

- Crear el ítem "Diego Money MCP RO" (con `db_password` y `app_key`) en 1Password.
- Crear el usuario MySQL `wm_mcp_ro` y sus `GRANT` como root (paso 3), incluido el `INSERT` en `mcp_tool_calls`
  (por omisión; quitarlo es posible, ver paso 3).
- Un contenedor y un unit de usuario nuevos, de larga vida, en la red de podman existente (pasos 4 y 9).
- Instalar y habilitar `diego-os-attest.timer`. No es un cron de Hermes.
- Mover a los consumidores a 18882 (paso 7). Incluye reiniciar `diego-os-remote.service` y editar el script de
  Hermes, que está fuera del repo.
- Opcionales:
  - El cambio a `update.py`.
  - La regla de nginx para el token 4.
