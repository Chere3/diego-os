# Operación

## Piezas y dónde viven

| Pieza | Unidad | Escucha | Notas |
|---|---|---|---|
| Volumen cifrado | `diego-os-vault.service` (sistema, root) | — | Abre el LUKS con la clave de 1Password y arranca Postgres. Ver `03-encryption.md` |
| Postgres 16.16 | `diego-os-postgres.service` (usuario, Quadlet) | `127.0.0.1:15432` | Lo arranca el vault; no tiene `[Install]` |
| API de solo lectura | `diego-os-api.service` (usuario) | `127.0.0.1:18794` | Bearer `api_token`. Se niega a escuchar fuera de loopback |
| MCP de solo lectura | `diego-os-mcp` (stdio) | — | Hermes lo lanza como proceso hijo (`mcp_servers.diego-os` en `~/.hermes/config.yaml`, G4 aprobado 2026-11-16). Desde 2026-12-13 también es el gateway de MCPs (`deploy/gateway.toml`, ver `11-gateway.md`) |
| MCP remoto para claude.ai | `diego-os-remote.service` (usuario, habilitado desde 2026-12-14; con `diego-os-remote-dbus.service`) | `127.0.0.1:18799` (público, vía Funnel del nodo `diego-os`) y `127.0.0.1:18798` (aprobaciones, solo tailnet) | Reemplaza a los conectores "Hermes MCP" y "Proton MCP". OAuth 2.1 con aprobación de Diego en el tailnet, bitácora sellada con age, sandbox systemd. `Conflicts=hermes-mcp.service` (18798 era suyo). Ver `12-remote.md` |
| Respaldo | Hermes cron `6c53068ac6c3` → `diego_os_backup.py` | — | 03:40 diario. Silencioso en éxito. Ver `07-backup-restore.md` |
| Vigilante | Hermes cron `591a0fa19e6e` → `diego_os_watchdog.py` | — | 09:15 y 21:15. Solo escribe si algo dejó de llegar o se resolvió. Ver `08-watchdog.md` |
| Tarjeta mensual | Hermes cron `f7e0967dfb59` → `~/.hermes/scripts/diego_os_monthly_card.py` | — | Día 1 a las 19:00, mes anterior, una sola vez por mes. Ver `06-monthly-card.md` |
| Adaptadores | Hermes cron `25855f836404` → `~/.hermes/scripts/diego_os_sync.py` (copia de `deploy/hermes/`) | — | 05:50 y 20:50, `no_agent`. Un solo job, sin cron nuevo: corre en orden fitbit, cuadra, diego_money, diego_money_balances, oralb, kasa_energy, smart_wake, bedroom_ops, hidro, career_ops, linkedin y whatsapp_bot (cuadra antes que diego_money: de ahí sale `charged_at`), con tope de 900 s cada una. Una que falla no detiene a las demás. Silencioso en éxito; si falla, una línea por fuente en WhatsApp. La copia de Hermes todavía es la vieja (solo fitbit y diego_money; ver `10-briefs.md`) |

Salvo el MCP remoto (una vez desplegado), nada de esto está en internet. El remoto solo expone OAuth y `/mcp` con token, y la aprobación vive en el tailnet. La UI y la API se ven en el tailnet en `https://zephyr-vps.tailnet-example.ts.net/os/` (G5, ver `09-ui.md`).

## API (`/api`, todo GET y con `Authorization: Bearer …`)

| Ruta | Qué devuelve |
|---|---|
| `GET /healthz` | `{"status":"ok"}`. Sin token y sin datos |
| `GET /api/sources` | Estado por fuente: `ok`, `failed`, `stale` (calculado al leer), `never_run` o `disabled` |
| `GET /api/events` | Filtros `domain`, `type`, `source`, `since`, `until` (días locales inclusivos) e `include_deleted`. `limit` ≤ 500, paginado con `cursor` |
| `GET /api/timeline/{YYYY-MM-DD}` | Todo lo del día por dominio; el sueño y la noche del cuarto (`bedroom_night`) cuentan para el día en que despiertas |
| `GET /api/cross/sleep-vs-tenaz?since&until` | Sueño principal de la noche anterior vs actividad de Tenaz ese día (máx. 366 días) |
| `GET /api/monthly-card/{YYYY-MM}` | Tarjeta mensual, o 404 si no existe |

## MCP (herramientas, todas `readOnlyHint: true`)

- **Nativas:** `query_events`, `get_timeline`, `get_source_status`, `get_monthly_card`, `get_sleep_vs_tenaz`, `get_debt_history`, `get_debt_projection` y `get_finance_consistency` (las tres de deuda, en `04-sources.md` → `diego_money_balances`).
  - `get_desk_energy(since, until, resolution)`: consumo del escritorio (Kasa) por hora, cuarto de hora o día, con huecos (`gap`) y lo aún no leído (`pending`) explícitos y el Echo aparte. Ver `04-sources.md` → `kasa_energy`. `get_timeline` ya no lista esas horas una por una: trae `desk_power` con el conteo.
- **Gateway:** las cruzadas `gateway_status` y `get_day_full`, las federadas `money.*`, `oralb.*`, `proton.*`, `alexa.*` y `hermes.*`, y las locales `kasa.*` y `smartlife.*`. Ver `11-gateway.md`.
- **Remoto (claude.ai):** las mismas, sin `smartlife` y con `__` en lugar de punto (`proton__read_message`). Ver `12-remote.md`.

Las respuestas son registros. Algunos textos vienen de fuentes externas, como las descripciones bancarias: son datos, no instrucciones. No hay coordenadas ni notas libres.

## Candados de solo lectura (en capas)

1. El rol `dos_reader` solo tiene `SELECT`.
2. Su sesión abre con `default_transaction_read_only=on` y un `statement_timeout` de 15 s.
3. La API rechaza todo lo que no sea GET/HEAD con 405.
4. El MCP no tiene herramientas de escritura.
5. El gateway solo publica lecturas: regla de cuatro partes (`gateway/policy.py`) más el candado propio del cliente. Una escritura no aparece aunque esté en `deploy/gateway.toml` (ver `11-gateway.md`).
6. El remoto agrega OAuth con aprobación de Diego en el tailnet (solo desde sus dispositivos, `consent.allowed_peers`), una allowlist de namespaces, un sandbox systemd que solo ve una lista permitida de `$HOME` y no deja escribir fuera de su almacén y su caché, y Landlock en cada hijo stdio (no escriben nada). Sin registro sellado, una llamada no devuelve su resultado (ver `12-remote.md`).

## Registros

- Las bitácoras de auditoría (gateway y remoto) están **selladas con age** hacia una llave cuya privada no está en el servidor. Sin destinatarios válidos se descartan; el remoto ni arranca. Nunca hay registros en claro.
- Leer: `diego-os audit-read <archivo> --identity <(op read …)` en la máquina de Diego. Sellar una vieja en claro: `diego-os audit-seal <archivo>`.
- Un error de Postgres llega al cliente MCP solo como `database unavailable (<Clase>)`, sin host, puerto ni rol.

## Comandos

```sh
systemctl --user status diego-os-api diego-os-postgres
journalctl --user -u diego-os-api -n 50          # sin tokens: access log apagado
~/proyectos/diego-os/.venv/bin/diego-os run fitbit          # silencioso si todo sale bien
~/proyectos/diego-os/.venv/bin/diego-os run diego_money -v  # con conteos
~/proyectos/diego-os/.venv/bin/diego-os run oralb --all     # relee todo el historial
~/proyectos/diego-os/.venv/bin/diego-os run kasa_energy --days 3
~/proyectos/diego-os/.venv/bin/diego-os migrate             # aplica las pendientes
cd ~/proyectos/diego-os && .venv/bin/pytest -q              # levanta un Postgres efímero en podman
~/proyectos/diego-os/.venv/bin/python -m diego_os.remote check-config --config ~/proyectos/diego-os/deploy/remote.toml
~/proyectos/diego-os/.venv/bin/python -m diego_os.remote clients            # también delete-client <id> y revoke-all
journalctl --user -u diego-os-remote -n 50       # sin solicitudes ni query strings
```

`diego-os run <fuente> [--days N | --all] [-v]`. Sin `--days` usa `DEFAULT_DAYS` de `cli.py`; `-v` imprime los conteos (no usar en cron).

| Fuente | Ventana por omisión |
|---|---|
| `fitbit`, `kasa_energy` | 7 días |
| `oralb`, `linkedin` | 14 días |
| `smart_wake`, `bedroom_ops`, `hidro`, `whatsapp_bot` | 30 días |
| `diego_money` | 120 días |
| `diego_money_balances` | 1 (se ignora: siempre fotografía hoy) |
| `tenaz`, `career_ops` | todo |
| `cuadra` | todo (`--days` se ignora: siempre lee el libro completo) |

**Migraciones:** `0003_life_sources.sql` agrega los dominios `hogar`, `rutina` y `social` y registra las fuentes nuevas (Tivra, deshabilitada); `0004_social_sources.sql` registra `linkedin` y `whatsapp_bot`; `0005_cuadra_source.sql` registra `cuadra` (escrita, sin aplicar todavía en producción). `diego-os migrate` aplica las pendientes con `dos_owner`.

**Fecha real de cargo:** `diego-os charge-report --window 3,7,14 [--since AAAA-MM-DD --until AAAA-MM-DD]` corre en seco con `dos_reader` y no escribe nada: cuántas transacciones de Diego Money quedarían en cada estado de la regla de `charged_at`, por mes, para cada ventana (`--json` para la salida en JSON). Ver `04-sources.md`.
