# Fuentes y adaptadores

Cada adaptador es determinista (sin LLM), solo LEE de un sistema existente y escribe con el rol `dos_writer`. No puede hacer DELETE: los borrados en origen se marcan con `deleted_at`. Correr un adaptador dos veces no duplica nada: la clave natural es `(source, type, source_id)` y el contenido se compara por `data_hash`.

Contrato con cron: en éxito no imprime nada. En fallo imprime una línea `Diego OS run <fuente> failed: <Clase>` en stderr y sale con código 1. Cada corrida queda en `adapter_runs` y el estado en `sources`.

**Fuentes nuevas (2026-12-13):** `diego_money_balances`, `oralb`, `kasa_energy`, `smart_wake`, `bedroom_ops`, `hidro` y `career_ops`, registradas por `0003_life_sources.sql`, y las opcionales `linkedin` y `whatsapp_bot` (`social`), registradas por `0004_social_sources.sql`. La primera corrida real fue el 2026-12-13 en producción; una segunda corrida inmediata dio 0 insertados y 0 actualizados en todas. Corren en el mismo job de Hermes que fitbit (ver `05-operation.md`) en cuanto se actualice la copia de Hermes de `diego_os_sync.py`; mientras tanto, solo a mano (ver `10-briefs.md`).

**Fuente nueva (2026-12-14):** `cuadra` (`finanzas`), registrada por `0005_cuadra_source.sql` (escrita, todavía sin aplicar en producción). Con ella `diego_money` calcula la fecha real de cargo (`charged_at`). En `diego_os_sync.py` corre antes que `diego_money`.

## fitbit (`salud`)

- **Lee:** `~/.local/share/hermes/google-health/health.sqlite3` → `daily_kpis`, abierto con `mode=ro`. Lo escribe el colector `google-health-kpis`, que corre en Hermes cron a las 05:35 y 20:35.
- **Eventos:** uno por día y tipo:
  - `steps_day`, `activity_day`, `sleep_day`, `resting_hr`, `hrv`, `heart_rate_day`, `workout_day`, `vitals_day`, `body_day`;
  - `ts` = medianoche local y `source_id` = el día.
- **Ausente ≠ cero:** `None`, `[]`, `NaN` e `inf` se omiten. El 2026-08-03 la fuente trae `NaN` de temperatura de piel.
- **Ventana:** por omisión, 7 días; `--all` relee todo. Historia real desde 2026-08-01. Los 26 días de julio solo traen calorías basales estimadas, sin el reloj puesto.
- **Sesiones** desde `raw.sqlite3` (G6), también con `mode=ro`. Si el archivo falta, el adaptador falla:
  - `sleep_session`: `ts` = inicio, más `start`/`end`, hora local con el desfase del propio dato, `wake_date` (día local en que despiertas: la llave para cruzar con Tenaz), `nap`, minutos dormido/despierto y minutos por fase.
    - Sin `nap` en la fuente significa sueño principal: el JSON de proto3 omite los `false`.
    - Hasta 2026-11-16: 91 noches y 27 siestas.
  - `workout`: tipo, duración, segundos activos, calorías, FC promedio, minutos por zona, distancia, pasos y `has_gps`. Sin notas ni coordenadas.
    - Hasta 2026-11-16: 287 sesiones, entre ellas 244 caminatas, 27 de cardio y 10 de fuerza.
  - Si Fitbit re-segmenta un día (pasa con siestas), la sesión que desaparece de un día crudo releído se marca con `deleted_at`. Si desaparecería más de max(5, 50 %), se niega.

## diego_money (`finanzas`)

- **Lee:** el MCP de Whisper Money en `127.0.0.1:18881/mcp`, con el token Sanctum `hermes` (`op://Hermes Automation/examplemoneyitem0000000003/password`).
  - El 2026-11-16 verifiqué en la base de Diego Money que sus habilidades son solo `["mcp:read"]`.
  - Las herramientas de escritura (`WriteTool`) rechazan tokens sin `mcp:write`.
- **Doble candado:** el cliente (`mcp_client.ReadOnlyMcpClient`) solo llama `search_transactions` y `list_categories` (el tipo de cada categoría: gasto, ingreso, transferencia…). Cualquier otro nombre se rechaza sin tocar la red, y además exige `readOnlyHint: true` del servidor.
- **Límite:** 60 solicitudes/min **por usuario**, compartidas con Hermes, con Diego, con `diego_money_balances` y con el gateway (`money.*`). El cliente espera 3 s entre solicitudes (máx. 20/min) y respeta `Retry-After` ante un 429.
- **Eventos `transaction`:**
  - `source_id` = id de la transacción y `ts` = medianoche local de `date`;
  - `amount_minor` (entero con signo, en centavos) y `currency`;
  - `description`, `category`, `category_id`, `category_type`, `account`, `account_id`, `labels`, `split_parent_id` y `origin` (`imported`/`manually_created`).
  - Las **`notes` no entran**: son texto libre de personas y agentes, y Hermes lee este registro.
- **Qué fecha es `date`:** el `transaction_date` de Whisper, la fecha que Diego **teclea** al capturar (casi siempre ya retrofechada: de 349 transacciones de sep–dic 2026, 333 tienen una fecha tecleada anterior al día de captura). **No** es la fecha de captura: el MCP de Whisper no expone `created_at` ni `source_date`, así que Diego OS no tiene la de captura. Tampoco es la del banco. `ts` y `local_date` nunca cambian.
- **Fecha real de cargo (v0.3.0, `charge_dates.py`), en cada evento `transaction`:**
  - `charged_at`: la fecha de operación (`date_op`) del renglón del estado de cuenta que le corresponde, `"YYYY-MM-DD"`, o `null`.
  - `posted_at`: la fecha de cargo/liquidación (`date_post`) de ese renglón, o `null`.
  - `charge_match`: `{status, statement_line, rule}`. `statement_line` (id del renglón en cuadra) solo si `status` es `matched`; `rule` = `"v1"`.
  - `charged_at` y `posted_at` van **siempre**, con `null` explícito: es la única excepción a «lo ausente no se escribe», porque Diego pidió `null`.
- **Regla v1** (pura y determinista):
  - Candidato: el renglón de `cuadra` con `whisper_account_id` igual al `account_id` de la transacción, misma moneda, mismo monto **al centavo y con signo**, y |`date_op` − fecha tecleada| ≤ 7 días.
  - Signo: los dos lados en flujo de caja (negativo = salida). En tarjeta de crédito la compra es negativa en los dos; una devolución nunca empata con una compra del mismo monto. Un renglón con el signo nativo del banco (`amount_sign` = `bank_native`) no se usa.
  - Solo unicidad mutua: la transacción tiene un único candidato y ese renglón también. Sin desempate por cercanía, sin descripciones, sin tolerancia.
  - Hijas de un split, transacciones sin cuenta y borrados (de cualquiera de los dos lados) no entran.
  - Estados: `matched`; `ambiguous` (2 o más candidatos de cualquier lado: queda en `null`); `no_candidate` (un estado de cuenta usable de esa cuenta cubre la fecha, pero nada empató); `not_covered` (ningún estado usable cubre la fecha, la cuenta no está mapeada o la fila no es apta).
- **Cómo corre:** `Adapter.run` llama `prepare(conn)` dentro de la misma transacción, antes del upsert. Carga de Postgres los renglones vivos de `cuadra` de la ventana ± 7 días y las transacciones ya guardadas hasta 14 días fuera de la ventana: sin ellas, un renglón en la orilla parecería único sin serlo. Luego normaliza todas las filas de Whisper, empata y escribe.
  - Si `events()` corre sin `prepare()`, falla (`ChargeInputsMissing`): no se escribe una transacción sin evaluar.
  - **Orden:** `cuadra` corre **antes** que `diego_money` en `diego_os_sync.py`. Un estado recién committeado en cuadra se ve en la siguiente corrida de `diego_money`.
  - Un rollback, reemplazo, cuarentena o renglón nuevo que compite en cuadra se detecta en la siguiente corrida normal de `diego_money` aunque la transacción esté fuera de los 120 días: `prepare` busca las guardadas como `matched` cuyo match ya no cumple la regla v1 con los eventos actuales en Postgres (dejó de ser apta, su renglón murió o dejó de coincidir en cuenta, signo, monto, moneda, `date_op`, `date_post` o ventana, o apareció otro renglón/transacción competidor) y extiende la ventana hasta su fecha (`charge_dates.stale_match_dates`; `adapter_runs` registra la ventana real). La detección de borrados en origen sigue acotada a la ventana base de 120 días para que borrados viejos en Whisper no disparen `SuspiciousDeletion`. Converge: la corrida siguiente vuelve a 120 días.
  - Al reconciliar, las transacciones ya guardadas en las bandas de contexto (± 14 días alrededor de la ventana leída) y cualquier otro `stale_match_dates` fuera de lo leído se re-evalúan con los eventos guardados en Postgres (sin llamadas extra a Whisper): si entra una transacción nueva que compite con una de contexto, ambas pasan a `ambiguous` en la misma corrida. Ediciones o borrados viejos en Whisper fuera de los 120 días siguen requiriendo `--all`.
  - El primer run de v0.3.0 reescribe una vez cada transacción de la ventana (cambia `data_hash`); después es idempotente. Las de fuera de la ventana de 120 días se quedan sin `charge_match` hasta un `--all`.
- **Lectura:**
  - `query_events`, `get_timeline` y `get_day_full` ya traen `charged_at`, `posted_at` y `charge_match`. `money.*` (gateway) es Whisper en vivo y no los tiene.
  - `get_charged_at_coverage(since, until)` (MCP nativo, máx. 366 días): solo conteos por mes × estado y por cuenta (id), más `not_evaluated` para los eventos sin `charge_match`. Sin montos ni descripciones.
  - `diego-os charge-report --window 3,7,14 [--since --until]`: en seco (rol `dos_reader`, no escribe nada), con los eventos guardados, cuántas quedarían en cada estado, por mes, para cada ventana. Sirve para escoger la ventana antes de fijarla.
  - **Hoy (2026-12-14, `charge-report` en seco contra producción):** sep 135, oct 87, nov 76 y dic 51 (349): 0 `matched` y las 349 `not_covered` en las ventanas de 3, 7 y 14 días, porque todavía no hay renglones de cuadra en zephyr. Lo guardado sigue en 349 `not_evaluated` hasta que corra v0.3.0. El techo estimado, con todos los estados de cuenta, es ≤ 292.
- **Ventanas:** `search_transactions` devuelve máx. 200 filas y no pagina.
  - Si un tramo trae 200, se parte por la mitad.
  - Si un solo día tiene 200 o más, se falla (`WindowTooDense`) en vez de quedarse con datos incompletos.
  - `from`/`to` son inclusivos (verificado).
- **Borrados en origen:** dentro de la ventana leída, lo que ya no aparece se marca con `deleted_at`. Si vuelve a aparecer, se restaura. Si desaparecería más de max(10, 20 %) de la ventana, o todo, se niega (`SuspiciousDeletion`) y no toca nada.
- **Ventana:** por omisión, 120 días, porque la importación es manual y puede llegar atrasada; tarda unos 18 s. `--all` tarda unos 2 min.
- **Historia:** 1,859 transacciones vivas al 2026-12-14, del 2025-03-07 al 2026-12-14, todas en MXN y sin splits: 971 importadas (hasta 2026-08-17) y 888 capturadas a mano (desde 2025-12-30).

## diego_money_balances (`finanzas`)

- **Lee:** el mismo MCP de Diego Money con el mismo token (`mcp:read`) y una allowlist propia de tres herramientas, cada una con `readOnlyHint: true`:
  - `list_accounts`: nombre, tipo, banco y moneda, más el módulo de tarjetas. No trae saldos.
  - `get_net_worth` diario de 7 días: saldo por cuenta. Se toma la fila más reciente ≤ hoy y su fecha queda en `as_of`.
  - `list_budgets`: periodo actual de cada presupuesto.
  - 3 s entre solicitudes, como `diego_money`; unos 15 s por corrida.
- **Una foto por día:** `ts` = medianoche local del día de la corrida y `source_id` = `<día>:<id>`. `--days` se acepta pero se ignora: no hay backfill.
- **Eventos:**
  - `balance_snapshot` (por cuenta con saldo): cuenta, tipo, banco, moneda, `balance_minor` con el signo de la fuente, `as_of` y `origin`.
  - `card_statement` (por tarjeta): límite, usado, disponible, periodo de uso, corte, vencimiento, monto y pagado del estado de cuenta, `pending_to_pay_minor` (solo si vienen los dos), siguiente corte, ciclo en curso y frecuencia. `origins` dice de qué campo salió cada número.
    - Corte y vencimiento salen solo de `credit_card_statement.next_payment`: las fechas de `credit_card_detail` son anclas viejas y harían ver vencido un pago.
  - `loan_balance` (por préstamo con saldo). Diego Money no da tasa ni plazo, así que no se guardan.
  - `budget_status` (por presupuesto): asignado, gastado, restante, arrastre y periodo.
  - `balance_coverage` (uno por día): cuentas listadas, cuántas traían saldo y cuáles no. Así una deuda sin saldo se ve como desconocida y no desaparece.
- **Signos (verificados 2026-12-13):** tarjeta con saldo negativo = deuda; préstamo con saldo positivo = lo que se debe.
- **Dos vistas que no cuadran:** el saldo de la cuenta (`get_net_worth`) y el `used` del módulo de tarjetas. Se guardan las dos tal cual, cada número con su origen, y nunca se corrigen.
- **Ausente ≠ cero:** null, NaN e inf se omiten. Una cuenta sin saldo no tiene `balance_snapshot`; queda en `balance_coverage`. Montos enteros en centavos: un decimal no entero hace fallar la corrida (`TypeError`).
- **Privacidad:** sin notas ni texto libre. Nombres cortos sin caracteres de control (cuenta y presupuesto ≤ 60, banco ≤ 30). No entran las categorías de los presupuestos ni los pagos individuales.
- **Borrados:** ninguno; los días pasados son la historia. Si corre dos veces el mismo día, la foto del día es la unión de sus corridas y `balance_coverage` refleja la última.
- **Lectura (MCP nativo, `finance_history.py`):** montos en centavos y en pesos, solo MXN.
  - `get_debt_history(since, until)`: por día (máx. 366) deuda de tarjetas según los saldos, `used` del módulo aparte, préstamos, total (tarjetas por saldo + préstamos), `complete` y `accounts_without_balance`. Un día sin foto queda en null.
  - `get_debt_projection(monthly_payment)`: pago en pesos; meses hasta cero = techo(deuda conocida / pago). Sin intereses (no hay tasas) ni compras nuevas, y la respuesta lo dice. La tendencia necesita dos días con foto.
  - `get_finance_consistency(day?)`: tarjetas donde −saldo y `used` difieren en más de 1 peso, con ambas cifras y su origen, y las que solo están en una vista.
- **Historia real:** desde 2026-12-13. Primera corrida: 37 eventos (17 `balance_snapshot`, 5 `card_statement`, 5 `loan_balance`, 9 `budget_status` y 1 `balance_coverage`). `get_finance_consistency` encontró 4 de 5 tarjetas con las dos vistas distintas.

## cuadra (`finanzas`)

- **Qué es:** cuadra (github `Chere3/cuadra`) convierte los estados de cuenta (PDF/CSV/XLSX) en un libro SQLite. Diego corre su flujo mensual (`finance ingest` → `finance commit`); Diego OS solo lee lo committeado y nunca escribe en cuadra. Su MCP tiene herramientas de escritura (`commit`, `rollback`, `apply_corrections`): no se pasa por el gateway.
- **Lee:** `/srv/diego-os/cuadra/finance.sqlite` (`DIEGO_OS_CUADRA_DB`), dentro del vault cifrado (carpeta 700, archivos 600).
  - Lo abre con `mode=ro` y `PRAGMA query_only`, en una sola transacción de lectura: una foto consistente aunque cuadra esté committeando.
  - Lee todo el libro en cada corrida; `--days` se acepta y se ignora.
  - Si falta el archivo, falla (`CuadraLedgerMissing`, con la ruta). Si el libro o su carpeta los puede escribir otro usuario, se niega (`CuadraLedgerInsecure`): quien reescriba el libro podría inventar fechas de cargo.
  - Si falta una tabla o columna del esquema que se usa (v3 de cuadra), falla (`CuadraSchemaError`) en vez de adivinar.
- **Qué renglones entran:**
  - El estado está `COMMITTED`, no reemplazado (`superseded_by_statement_id` nulo) y no está en `quarantine`.
  - Su conciliación **más reciente** es `OK`. `WARNING`, `BLOCKED` y `REVIEW_REQUIRED` no entran, ni un empate de conciliaciones con resultados distintos, ni un estado sin conciliación.
  - El renglón: `dup_of` nulo, `review_status` distinto de `cuarentena` (`por_revisar` es solo de categoría y sí entra), de un import committeado, no revertido y no en seco.
- **Mapeo de cuentas:** `~/.config/diego-os/cuadra_accounts.toml` (`DIEGO_OS_CUADRA_ACCOUNTS`), fuera de git, explícito y nunca por nombre:

  ```toml
  [accounts]
  bbva_debito = "<account_id de Whisper>"
  bbva_tdc = "<account_id de Whisper>"
  ```

  - Debe ser un archivo normal, del usuario, con modo 600 (o más estricto), sin symlink y en una carpeta que solo él puede escribir. Si no, se niega (`CuadraMappingInsecure`). Si falta, falla (`CuadraMappingMissing`).
  - Solo se acepta la tabla `[accounts]` con `id = "id"` (`^[A-Za-z0-9_.:-]{1,64}$`); otra cosa es `CuadraMappingInvalid`, sin repetir el valor en el mensaje.
  - No se usa `accounts.external_ref` de cuadra: cuadra escribe las cuentas una sola vez (`INSERT OR IGNORE`) y un cambio posterior no llegaría.
  - Una cuenta sin mapear entra sin `whisper_account_id` y nunca empata.
- **Evento `statement_line`:** `source_id` = `transaction_id` de cuadra y `ts` = medianoche local de `date_op`.
  - `data`: `cuadra_account`, `whisper_account_id` (si está mapeada), `bank`, `amount_minor` (centavos, con signo, flujo de caja), `amount_sign`, `currency`, `date_op`, `date_post` y `date_value` (si son fechas reales), `statement_id`, `period_start`, `period_end` y `fx` (solo si trae tipo de cambio, bool).
  - **Nunca entran:** descripción cruda o normalizada, comercio, texto crudo, `bank_ref`, saldos, categoría ni fingerprint.
- **Signo:** cuadra guarda flujo de caja (negativo = salida) y, para las tarjetas, invierte el signo nativo del banco con `sign_convention = inverted`.
  - Una tarjeta (`credito` o `credito_personal`) leída con plantilla PDF nativa (`pdf_template:` o `pdf_ocr_template:`) y **sin** `inverted` queda con el signo del banco (compra positiva) aunque concilie OK, como documenta cuadra.
  - Ese renglón entra con `amount_sign` = `bank_native` y nunca se usa para empatar ni como cobertura. Se arregla en cuadra (la cuenta con `inverted` y volver a importar).
- **Ids y valores raros:** un id fuera de `^[A-Za-z0-9_.:-]{1,64}$`, un `date_op` que no es fecha, un monto no entero o una moneda que no es ISO 4217 hacen fallar la corrida (`CuadraFormatError`) sin repetir el valor.
- **Errores:** todos son `CuadraError`, con mensajes seguros (motivo, conteos y ruta, nunca valores del libro). Por eso la CLI sí imprime su detalle: `Diego OS run cuadra failed: CuadraLedgerMissing (cuadra ledger not found: … (is the vault mounted?))`.
- **Borrados:** un rollback de cuadra BORRA sus renglones. Aquí lo que deja de aparecer se marca con `deleted_at` y, si vuelve (mismo archivo, mismos ids), se restaura. Si desaparecería más de max(50, 20 %), o todo, se niega (`SuspiciousDeletion`) y no toca nada. Un rollback del único estado ingerido se niega por eso mismo.
- **Frescura:** se espera una corrida cada 12 h. El dato envejece a los 45 días: los estados llegan a mano una vez al mes. Mientras no corra, queda en `never_run` y el vigilante no avisa.
- **Historia:** ninguna. El 2026-12-14 cuadra no está en zephyr (ni el libro ni los estados de 2026); el adaptador está listo para cuando Diego lo ponga en el vault.

## tenaz (`aprendizaje`)

- **Transporte:** la Mac (`diegos-macbook-air`, 100.100.10.2) empuja cada hora un `tenaz-export/1` (.json.gz) por SSH. El lado Mac está en `prompts/tenaz-diego-os-export.md`.
- **Receptor:** `diego-os ingest-tenaz` (`src/diego_os/tenaz_ingest.py`) es el comando forzado de la llave.
  - Lee stdin (máx. 50 MB comprimido y 400 MB descomprimido, contra bombas gzip) y valida el esquema.
  - Responde `OK <sha256> <bytes>` o `ERR too_large|bad_gzip|bad_json|bad_schema|io`.
- **Residencia:** guarda en `/srv/diego-os/inbox/tenaz/` (dentro del vault LUKS2, 0700/0600): `latest.json.gz` + las últimas 24 copias.
  - **Si el vault no está montado, se niega** (`ERR io`) para no escribir en el disco sin cifrar.
  - Después corre el adaptador. Si este falla, el archivo ya quedó y el siguiente envío reintenta.
- **Adaptador `tenaz`** (`adapters/tenaz.py`): `tenaz_review`, `tenaz_intrusion`, `tenaz_exam`, `tenaz_band`, `tenaz_writing`, `tenaz_contract` (uno por fila) y `tenaz_snapshot` (uno por día local).
  - Allowlist por tipo. Un texto solo entra si parece enum o id (`^[A-Za-z0-9_.:-]{1,64}$`): `answerText`, escritura, notas o contenido de tarjetas nunca entran, aunque la Mac los mandara por error.
  - Las filas que desaparecen se marcan con `deleted_at`, solo dentro de la ventana exportada, con freno max(10, 20 %).
- **Lectura:**
  - MCP de Diego OS: `query_events` (dominio `aprendizaje`) y `get_sleep_vs_tenaz`, sin cambios.
  - `diego-os brief-context` → `learning_tenaz`: 7 días contra 7, racha, % falladas, palabras dominadas, banda y cruce con el sueño.
  - Los briefs de Alexa lo dicen en la parte de atención.
- **G7 (pendiente del ok de Diego):** cuando Tenaz imprima su llave pública, se agrega UNA línea a `~/.ssh/authorized_keys` en zephyr:

  ```
  restrict,from="100.100.10.2",command="/home/user/proyectos/diego-os/.venv/bin/diego-os ingest-tenaz" ssh-ed25519 AAAA… diego-os-tenaz
  ```

  - `restrict` quita la pty, los forwards, el agente y X11.
  - `from=` acepta solo la IP de Tailscale de la Mac.
  - `command=` ignora lo que pida el cliente.
  - Para revocar, se borra la línea.

## oralb (`salud`)

- **Lee:** `~/.local/share/oralb-kpis/oralb-kpis.db` → `normalized_sessions`, con `mode=ro` (`DIEGO_OS_ORALB_DB` cambia la ruta). La escribe `oralb-kpis`, que sincroniza la nube de Oral-B y reescribe los últimos 7 días.
  - No lee `raw_observations` (payload crudo con ids de dispositivo). Si falta el archivo, el adaptador falla.
- **Eventos:**
  - `brushing_session`: `source_id` = `session_id` y `ts` = inicio. `start_local`, `guided` y, si vienen, `duration_seconds` y `mode`. Solo en las guiadas: `coverage_pct`, `zone_seconds`, `pressure_events`, `pressure_seconds` y `pressure_zone_seconds`.
  - `brushing_day`: uno por día local con sesiones: `sessions`, `guided_sessions`, primera y última hora y `avg_seconds`. `total_seconds` solo si todas traen duración.
- **Guiada** = trae cobertura o tiempo por zona (la regla de `oralb_kpis.cloud`). El iO Series 6 sin iO Sense solo mide presión y cobertura en sesiones guiadas: en las no guiadas no entran aunque la nube las mande. En una guiada, 0 eventos de presión es un dato.
- **Ausente ≠ cero:** null, NaN, negativos y 0 s de duración se omiten. Una sesión sin valores no se emite ni cuenta para su día.
- **Estados:** `partial` y `complete` son sesiones válidas. Uno desconocido hace fallar la corrida (`UnknownSessionStatus`).
- **Duplicados:** una sesión sin datos de la nube que empieza a ≤ 90 s de una con nube es el mismo cepillado visto por BLE: no se emite. Hoy no hay observaciones BLE.
- **Borrados en origen:** el id de `oralb-kpis` es el hash de las observaciones agrupadas y cambia al reconciliar. Dentro de la ventana, lo que desaparece se marca con `deleted_at`, y si vuelve se restaura. Si desaparecería más de max(5, 20 %), o todo, se niega (`SuspiciousDeletion`).
- **Ventana:** por omisión, 14 días (la app sube sesiones tarde); `--all` relee todo.
- **Historia real:** 227 eventos: 149 sesiones (24 guiadas) y 78 días, del 2026-08-26 al 2026-12-09.

## kasa_energy (`hogar`)

- **Lee:** `~/.local/share/kasa-energy/energy.sqlite3`, con `mode=ro` (`DIEGO_OS_KASA_DB`). Lo escriben los colectores de `~/proyectos/kasa-energy`, en Hermes cron:
  - `collect.py`, cada 15 min: `readings` (W y el contador acumulado `total_wh` por contacto) y `daily` (Wh del contador diario del propio multicontacto).
  - `presence.py`, cada 5 min de 07:00 a 23:55: `presence` (estado, minutos sin actividad de la Mac y decisiones de apagado).
  - Si falta el archivo, falla. Sin la tabla `presence`, no hay eventos de presencia ni de apagado.
- **Versión del adaptador:** 1.1.0 (agrega el consumo por hora y la marca de presencia no derivable).
- **Eventos** por día local (`ts` = medianoche, `source_id` = el día):
  - `energy_day`: Wh por contacto y total, `complete` (el día terminó) y `final` (el contador de CADA contacto es definitivo).
    - Definitivo por contacto: se leyó después de terminado el día, o vale 0 Wh y ESE mismo contacto tiene una lectura válida en `readings` del mismo mes después de que terminó el día (si su emeter falló el resto del día o cruzó fin de mes antes de recuperarse, el 0 queda `not_final`). Un contador con consumo leído por última vez antes de terminar su día no es definitivo.
    - `updated_at` solo entra mientras el colector no ha leído el día ya terminado: el colector reescribe el mes cada 15 min y, si entrara siempre, cada corrida actualizaría todos los días.
    - El último día de cada mes nunca queda `final`: el colector solo pide el mes en curso.
    - **Contacto renombrado, intercambiado o reusado** (`stale_outlets`): `daily` va por (día, alias). Una fila de un alias retirado (ya no sale en la última corrida de `readings`) en un día reescrito después de su última escritura, o una fila > 0 atrasada más de 20 min respecto a la última corrida de ese día (swap o reuso de alias) —salvo envejecimiento FIFO normal del HS300 (≥ 5 días posteriores con consumo del mismo mes actualizados tras la medianoche)—, no entra en `outlets_wh`, va en `stale_outlets` y el día pierde `total_wh` y `final`. Para limpiarlo hay que corregir las filas viejas en la base de kasa-energy (Diego OS nunca escribe ahí) y correr `kasa_energy` otra vez.
    - **Alias duplicado** (`ambiguous_outlets`): si dos contactos comparten alias en una misma corrida de `readings` (colisión en `PK(day, alias)`), ese alias se excluye de `outlets_wh`, va en `ambiguous_outlets` y el día pierde `total_wh` y `final`; sus corridas ambiguas tampoco cuentan en `device_on_hours` ni en los deltas por hora.
    - **Alias inválido** (`invalid_outlets`): un alias que no pasa la validación (p. ej. `TV & Luz`, `/`, emoji) nunca sale, pero tampoco se descarta: cuenta en `invalid_outlets` y el día no tiene `total_wh`.
  - `device_on_hours`: horas en uso de Monitor (>10 W), Bocinas (>9.5 W) y Mac (>15 W), los mismos umbrales del brief. Cada ranura de 15 min sobre el umbral = 0.25 h. Trae `samples`, `expected_samples` (96) y `coverage`. Es el estado de un aparato, no presencia.
  - `desk_presence_day`: horas por estado (`desk`, `room`, `none`, `unknown`), modos vistos y muestras de 5 min. Ver "Presencia no derivable".
  - `auto_off`: una por decisión automática (`ts` = la fila, `source_id` = `ts|contacto|acción`): contacto, acción, clase del error y modo. Solo contactos que existen en `daily`.
- **Consumo por hora** (`desk_power_hour`; `ts` = inicio de la hora local, `source_id` = ese inicio con desfase, p. ej. `2026-12-14T13:00-06:00`):
  - **Método:** Wh de cada contacto = `total_wh` de la corrida frontera final − `total_wh` de la inicial. Es el contador acumulado del HS300 (1 Wh de resolución), así que el valor es exacto, no un promedio de watts. Coincide con el contador diario del propio multicontacto (verificado: días con las 96 lecturas, ±8 Wh por el desfase de las fronteras).
  - **Frontera** de un instante B = la primera corrida del colector con al menos una lectura válida en [B, B + 450 s). La tolerancia (7.5 min, la mitad de la cadencia) absorbe la corrida de :00:31 y las que llegan 1-4 min tarde; una corrida de 14:07:30 o más tarde ya no es la frontera de las 14:00. Las ventanas de dos fronteras seguidas nunca se enciman.
  - **Válida** = voltaje > 0 y `total_wh` finito y no negativo. Un contacto cuya lectura falló en la corrida frontera no tiene valor en esa frontera (no se busca otra corrida). Más de una fila con el mismo alias en una corrida: ambiguo, ausente.
  - **Nunca se interpola.** Si falta una frontera, las dos horas que toca no tienen evento (hueco). Si el contador baja entre las dos fronteras (reinicio del multicontacto), el contacto se omite y queda en `counter_reset`. Si dos contactos intercambian alias a mitad de la hora (o un contacto salta > 2000 W sostenidos), ambos se excluyen de `desk_wh`/`quarter_wh`/`max_w`/`desk_total_wh` y quedan en `alias_swap`. Una hora sin ningún valor ni `alias_swap` no tiene evento. La hora en curso no sale hasta que existe su frontera final, así que una hora emitida ya no cambia.
  - **Datos:** `desk_wh` (por contacto), `desk_total_wh`, `echo_wh`, `from` y `to` (las corridas frontera reales), `samples` de `expected_samples` (cuartos con corrida, de 4), `max_w` (el máximo medido por contacto en la hora; `echo_max_w` aparte), `quarter_wh` (diferencias de 15 min con la misma regla de frontera; null = hueco; `echo_quarter_wh` aparte), `counter_reset` / `alias_swap` (solo si pasó) y `resolution_wh: 1`. Procedencia: `{"origin": "kasa-energy", "table": "readings", "method": "total_wh counter delta", "boundary_tolerance_s": 450}`.
  - **Echo:** el contacto "Alexa" es el Echo (`ECHO_OUTLETS` en `adapters/kasa_energy.py`, la misma lista que usan `kasa.*` del gateway; switch.py de kasa-energy protege el mismo alias). Va en `echo_wh` y nunca entra en `desk_total_wh`. Si no se midió, `echo_wh` no aparece (nunca 0); 0 medido sí entra. Si Diego renombra ese contacto en la app Kasa, hay que cambiar `ECHO_OUTLETS`: si no, contaría como escritorio.
  - **Total:** `desk_total_wh` solo se escribe si todos los contactos del escritorio que aparecen en las dos corridas frontera (válidos, con lectura fallida o con un alias inválido) tienen valor. Una suma parcial nunca se presenta como total. Un alias inválido no sale nunca: cuenta en `invalid_outlets`. "Plug 6" (carga desconocida, 0 Wh medidos) cuenta como escritorio.
  - **Huecos del colector** (`desk_power_gap`, `ts` = la frontera inicial, `source_id` = `from|to`): cuando entre dos fronteras buenas faltan una o más, guarda los Wh exactos entre esas dos corridas (`start`, `end`, `hours`, los mismos campos de energía y `counter_reset`) con `attributable_to_hours: false`: la energía es exacta, pero no se puede repartir entre las horas del hueco. Horas y huecos juntos cubren, sin encimarse, todo el tramo medido.
  - **Volumen:** ~24 eventos por día (~8.8 mil por año). Del 2026-12-03 21:00 al 2026-12-14 20:00 hay 263 horas: 215 exactas y 48 en 7 huecos (comprobado en solo lectura contra la base real; aún sin ingerir).
  - **Supuesto:** el colector escribe en orden (un solo proceso con flock) y nunca rellena hacia atrás. Una frontera que apareciera después de una posterior dejaría un `desk_power_gap` viejo encimado con horas nuevas; no se borra solo.
- **Presencia no derivable:** desde el 2026-11-25 `presence.py` no puede leer los minutos sin actividad de la Mac (`tivra_context.py` apunta al MCP viejo de la Mac, que rechaza conexiones; `tivra-server` en zephyr solo expone `/v2`, sin API de lectura). Por eso toda la presencia sale `unknown` y no hay decisiones de apagado.
  - Si todas las muestras de un día son `unknown` y ninguna trae `mac_idle_min`, `desk_presence_day` lleva `derivable: false` y `reason: "mac_activity_unavailable"`: no se sabe, no es "ausente". `kasa.day` del gateway hace lo mismo (`presence_derivable: false`, `presence_reason`) y `get_desk_energy` lo reporta en `presence`.
  - La potencia no indica presencia (un monitor prendido no dice si hay alguien): no se infiere de los watts. El arreglo real es upstream: un MCP de solo lectura en `tivra-server` con su token en 1Password (`op://`).
- **Ausente ≠ cero:** sin lecturas no hay evento; un contacto sin valor se omite; 0 Wh medido sí entra. Una lectura sin voltaje (el emeter no respondió y el colector escribió 0 W) es ausente, no "apagado". Un hueco del colector se ve en `coverage` y, por hora, como hora sin evento.
- **Borrados:** ninguno. Que el colector pode lecturas viejas no es un borrado en origen.
- **Ventana:** por omisión, 7 días; `--all` relee todo. El día en curso se actualiza en cada corrida por `data_hash`; las horas terminadas no cambian (una segunda corrida da 0 insertados y 0 actualizados). Lee las lecturas desde un día antes de la ventana, así que la primera hora del primer día sale completa; una hora o un hueco cuentan para el día local de su inicio.
- **Historia real:** 33 eventos, del 2026-12-03 al 2026-12-13: 11 de cada tipo diario y 0 `auto_off` (las listas de decisiones vienen vacías). Hasta hoy toda la presencia es `unknown`.

### `get_desk_energy` (herramienta nativa)

- **Qué es:** consumo del escritorio sobre los eventos de arriba, por Postgres con `dos_reader` (SQL con parámetros). Se publica por stdio (Hermes) y en el remoto de claude.ai como cualquier nativa. Se llama "energy" y no "power" porque `power` es un token de escritura de la política del gateway (`poweroff`, `power_on`) y ningún nombre publicado puede parecer escritura.
- **Argumentos:** `since`, `until` opcional y `resolution`.
  - `since`/`until`: `YYYY-MM-DD` (días locales completos; `until` incluido) o `YYYY-MM-DDTHH:MM` (hora local de la Ciudad de México; `until` excluido). Nada más: ni segundos ni desfases. Sin `until`, hasta ahora (la hora en curso sale `pending`).
  - `resolution`: `hour` (máx. 31 días), `quarter` (máx. 3 días; sale de `quarter_wh`) o `day` (máx. 366 días; sale de `energy_day`, el contador diario del multicontacto, con `hours_measured`; solo es total si el día es `complete` y `final`).
  - Errores claros: `since` después de `until`, rango de más, resolución o formato desconocidos.
- **Filas:** `start`, `end`, `status`, `desk_total_wh`, `echo_wh`, `desk_wh` y, por hora, `samples` (y `counter_reset` / `alias_swap` si pasó). `status`:
  - `ok`: hay evento. Por hora, `desk_total_wh` es null si falta algún contacto o alguno tiene alias inválido (`invalid_outlets`).
  - `partial`: por hora o cuarto si hubo `alias_swap` (`desk_total_wh`, `echo_wh` y `desk_wh` en null); por día si `energy_day` no es un total: `reason` = `in_progress` (el día no termina), `not_final` (algún contador no se releyó después de terminar el día: último día del mes, colector o emeter caído al cambiar de día), `stale_outlets` (contacto renombrado/intercambiado) o `ambiguous_outlets` (alias duplicado). `desk_total_wh`, `echo_wh` y `desk_wh` van null; `desk_wh_lower_bound` y `echo_wh_lower_bound` son solo cotas inferiores (el contador del día solo crece).
  - `gap`: no hay evento y una corrida buena del adaptador ya leyó ese tramo (su ventana lo cubre): el colector no midió. Valores null, nunca ceros ni promedios.
  - `not_ingested`: no hay evento, es anterior a `ingested_through`, pero ninguna corrida del adaptador leyó ese tramo (fuera de la ventana de 7 días, o anterior a que existiera el tipo de evento). No dice nada del colector. Se arregla con `diego-os run kasa_energy --all`.
  - `pending`: después de `ingested_through` (la última corrida buena del adaptador menos la tolerancia, a la hora): aún no se lee. No es un hueco.
- **Cobertura** (`gap` vs `not_ingested`): la unión de las ventanas (`window_from`/`window_to`; null = `--all`) de las corridas `ok` de `kasa_energy` en `adapter_runs`, cada una hasta su `finished_at` menos 450 s. `adapter_runs` no guarda la versión: una corrida cuenta para las horas solo si terminó después del primer `ingested_at` de un `desk_power_hour`/`desk_power_gap` (la primera corrida de 1.1.0); para los días, del primer `energy_day`. Las dos corridas `--all` de 1.1.0 del 2026-12-14 cubren todo hasta esa hora.
- **Totales:** solo sobre filas `ok` (`desk_total_wh` solo de las que lo tienen), con `hours_ok`, `hours_partial`, `hours_gap`, `hours_not_ingested`, `hours_pending`, `hours_with_desk_total` y `hours_with_echo` (`quarters_*` o `days_*` según la resolución). Sin datos, null.
- **`gap_spans`** (por hora y cuarto): los `desk_power_gap` que tocan el rango, con `attributable_to_hours: false`.
- **También:** `echo_outlet: "Alexa"`, `method` y `presence` (`{"status": "not_derivable", "reason": "mac_activity_unavailable"}` mientras Tivra no responda).
- **Línea de tiempo:** `get_timeline` (y por lo tanto `get_day_full` y `GET /api/timeline`) ya no lista las ~24 horas del día una por una: trae `desk_power: {"desk_power_hours": n, "see": "get_desk_energy"}` (y `desk_power_gaps` si hubo). Siguen disponibles con `query_events type=desk_power_hour`.
- **Privacidad:** el consumo por hora deja ver cuándo Diego está en el escritorio o en casa, y como toda nativa también se publica en el remoto de claude.ai (no hay allowlist por nativa).

## smart_wake, bedroom_ops, hidro (`rutina`)

- **Lee:** los ledgers JSON de Hermes, en solo lectura. Solo archivos `AAAA-MM-DD.json` (máx. 2 MB), un evento como máximo por archivo y `source_id` = la fecha del archivo. Son tres fuentes para que el vigilante vea cada una:

  | Fuente | Carpeta | Evento | `ts` |
  |---|---|---|---|
  | `smart_wake` | `~/.hermes/state/smart-wake/days/` | `wake` | hora de alarma planeada, la original si hubo snooze (o medianoche) |
  | `bedroom_ops` | `~/.hermes/state/bedroom-ops/nights/` | `bedroom_night` | hora de dormir planeada (o medianoche de la noche) |
  | `hidro` | `~/.hermes/state/hidro/` | `hidro_morning` | primer encendido de la bomba (o medianoche) |

  - Nunca abre `config.json` (trae el `device_id`), `confirm.token`, el QR, `temporary-mode` ni `days-off.json` (trae una nota libre).
- **`wake`:** hora planeada y final, snoozes, día libre, motivo, `confirmed_at` y `confirmation_method`, intentos de voz por estado, alarma nativa, aviso de alarma faltante y restauración del volumen.
  - `minutes_to_confirm`: de la alarma vigente a la confirmación; negativo = antes de sonar. Solo con QR del baño o reto: una cancelación o un salto por WhatsApp no miden levantarse.
- **`bedroom_night`:** plan (dormir, inicio de rutina, despertar y de dónde salió cada hora), intentos de arranque, aire (antes, resultado, setpoint, objetivo y apagado), humidificador y regleta del escritorio (monitor y bocinas).
  - `wake_date` es la llave para cruzar con `sleep_session.wake_date`, y `get_timeline` pone la noche en el día en que despiertas. Para agrupar por noche se usa `evening` (= `source_id`), no `local_date`.
- **`hidro_morning`:** si fue día de oficina y de dónde se supo, encendidos pedidos y exitosos, códigos de error, primer y último encendido, apagado y `state_read_fail_streak` (racha de fallas al último chequeo, no el total de la mañana).
- **Privacidad:** allowlist por campo. Un texto solo entra si parece enum (`^[A-Za-z0-9_.:-]{1,64}$`) y los errores se reducen a su código (`NOT_CONFIRMED:{…}` → `NOT_CONFIRMED`). Nunca `log[]`, títulos de calendario ni `snoozes[].by`.
- **Ausente ≠ cero:** lo que falta, null o `[]` no se escribe; un archivo sin valores no produce evento. El error de un intento previo no se guarda si el resultado final fue bueno.
- **Ilegibles:** un JSON roto se salta y se cuenta (`skipped_files`). Si todos los de la ventana lo están, falla (`LedgerUnreadable`). Si falta la carpeta, también falla (`FileNotFoundError`).
- **Borrados:** ninguno. Hermes poda los ledgers por retención y eso no es un borrado. El archivo de hoy todavía cambia y se actualiza por `data_hash`.
- **Ventana:** por omisión, 30 días por fecha del archivo; `--all` relee todo.
- **Historia real:** `smart_wake` 54 días, 53 hábiles y 1 domingo (2026-09-28 a 2026-12-11); `bedroom_ops` 40 noches (2026-11-03 a 2026-12-12); `hidro` 6 días (desde 2026-12-08).

## career_ops (`carrera`)

- **Lee (solo lectura, sin tomar candados ni escribir):** `~/proyectos/career-ops/data/applications.md` (`DIEGO_OS_CAREER_OPS_TRACKER`, máx. 5 MB), la tabla `# | Date | Company | Role | Score | Status | PDF | Report | Notes`, con columnas ubicadas por encabezado.
  - Opcional: `data/status-log.tsv`. Solo `#`, fecha, de y a; la nota, nunca.
  - Opcional: `data/staged/*.json`. Solo `reportPath`, `company`, `role`, `ats`, `appliedAt` y los ids de requisición y de Eightfold. Nunca `fields`, respuestas, avisos ni CV.
- **Las notas no entran:** son texto libre de agentes y hablan del CV. Solo salen hechos por regex estricta, si su cláusula no los niega ni remite a otra fila:
  - fecha y hora de postulación, solo si el status, la bitácora o el JSON confirman que se postuló;
  - fecha de rechazo, solo con status Rejected;
  - requisición, job id y portal (enum fijo).
- **Status:** id canónico de `states.yml` (evaluated, applied, responded, interview, offer, rejected, discarded, skip, hired), con los alias y reglas de `normalize-statuses.mjs`. `status_label` solo si es exactamente un alias.
- **Eventos:**
  - `application`, uno por fila: `source_id` = `#` y `ts` = medianoche local de `Date` (día de la evaluación). Empresa (≤ 80) y puesto (≤ 120) sin markdown, URLs ni correos; score, status, PDF, reporte, requisición, job id, portal, `applied_date`/`applied_time`/`applied_source`, `rejected_date` y `staged`.
  - `status_change` (en `reconcile`): cuando el status difiere del último registrado; la primera vez registra el actual (`first_sighting`). `source_id` = `#:seq:status`.
    - `ts` = la mejor fecha conocida y `date_source` dice cuál: notas o JSON, bitácora, tracker u `observed` (el día de la corrida). Dentro de una postulación nunca retrocede.
    - Una vez escrito, nunca se reescribe.
- **Ausente ≠ cero:** empresa `?`, score `N/A` o status desconocido se omiten. `staged` se omite si no se puede decidir.
- **Robustez:** las filas mal formadas se saltan y se cuentan. Sin filas falla (`EmptyTracker`); sin encabezado, o con más de max(5, 20 %) filas malas, falla (`TrackerFormatError`).
- **Ventana:** por omisión, todo. `--days N` limita solo los `application`; los `status_change` se calculan sobre todas las filas.
- **Borrados:** ninguno. Si `dedup-tracker.mjs` de career-ops quita una fila duplicada, sus eventos se quedan con el último status visto.
- **Historia real:** 163 `application` y 163 `status_change` en la primera corrida.

## linkedin (`social`)

- **Lee:** `~/linkedin/metrics/days/<AAAA-MM-DD>/kpi.json` (máx. 1 MB), en solo lectura. Lo escribe `scripts/kpi_daily.py` del Director de LinkedIn tres veces por día D: al abrir D (07:30), al cerrar D (23:15) y al abrir D+1 (07:30, ya con el día completo).
  - Nunca abre `plan.*`, `notes.md`, `ticks.jsonl`, `operator_reports.jsonl`, `close.md`, `brief-*.txt` ni los logs del Director: son texto libre.
  - `metrics/daily/HISTORY.jsonl` (desde 2026-08-10) se ignora: solo trae ventanas móviles de 7 y 28 días, y convertirlas en valores diarios sería inventarlos.
  - Si falta la carpeta `days/`, el adaptador falla (el error solo nombra la carpeta, no la ruta completa).
- **Evento `linkedin_day`**, uno por día: `source_id` = la fecha y `ts` = medianoche local.
  - `interactions` (respuestas y reacciones recibidas en comentarios; reacciones, comentarios y shares en posts) e `impressions`: el crecimiento atribuido al día, interpolando entre los snapshots de cada artefacto. Arranca en 0 al publicar y queda plano después del último snapshot: no se inventa crecimiento.
  - **Un 0 en `interactions` o `impressions` solo entra si es una medición:** el día ya cerró (`partial_day` = false) y algún artefacto de <7 días tuvo snapshot en las 24 h hasta el corte (`artifacts_7d − unmeasured − stale_24h > 0`). Si no, kpi_daily.py dejó las series planas y ese 0 significa «nadie midió»: se omite, junto con su razón contra la meta. Un valor positivo sí entra (algo se midió); si hubo punto ciego, `coverage` lo dice.
  - `messages_inbound` (DMs entrantes atendidos) y `messages_inbound_people` (cuántas personas, nunca quiénes).
  - Perfil, solo si la lectura se tomó ese mismo día (hora local de `measured_at`): `followers`, `search_appearances_card_level` y `profile_viewers_card_level`, con `profile_measured_at` y `profile_measured_today` = true. Si ese día no se leyó el perfil, solo entra `profile_measured_today` = false: kpi_daily.py arrastra la lectura anterior, pero ese nivel es de otro día y ya está en el evento de su propio día.
  - **Visitantes del perfil = NIVEL de una tarjeta móvil de LinkedIn, no un conteo diario.** Según kpi_daily.py, la tarjeta es el total de 90 días. `profile_viewers_card_change_1d` y `_7d` son su cambio (lo que kpi_daily.py llama `profile_viewers` del día y de 7 días). Sin lectura ese día, no hay cambios.
  - `output`: lo que se hizo ese día (`comments_sent`, `thread_replies`, `posts_published`, `dms_sent`, `invites_sent`, `catchup_actions`). Son conteos: 0 es un dato.
  - `targets`: metas numéricas del plan del día (una meta 0 es una meta; entran aunque su KPI no). `target_ratios` solo cuando existen y su KPI entró.
  - `coverage`: `artifacts_7d`, `unmeasured` (artefactos de <7 días sin ningún snapshot) y `stale_24h` (sin snapshot en las últimas 24 h: su crecimiento quedó plano). Ambos son un punto ciego que subcuenta impresiones e interacciones, nunca un cero.
  - `generated_at` y `partial_day` (el archivo se generó antes de la medianoche local que cierra el día).
- **Privacidad:** nunca entran `unmeasured_slugs` (nombran personas y posts), `alerts`, `method`, `rolling_7d` ni `output_7d`. La etiqueta de ventana de la tarjeta es texto libre escrito por agentes: solo entraría como `profile_viewers_card_window` si tuviera forma de ventana (`^\d{1,3}d$`, p. ej. `90d`). Los campos numéricos solo aceptan números: un texto, una lista o un objeto (p. ej. nombres en `messages_detail.people`) se omite.
- **Ausente ≠ cero:** null, NaN, inf, conteos negativos o con decimales y tipos raros se omiten. Un archivo sin ningún valor no produce evento.
- **Ilegibles:** un `kpi.json` faltante, roto, de más de 1 MB o con un `date` de otro día se salta y se cuenta (`missing_days`, `malformed_days`). Si ninguno de la ventana se puede leer, falla (`LinkedinUnreadable`).
- **Regeneración:** cada regeneración del Director actualiza el mismo evento por `data_hash` y el `ts` no se mueve. El día queda cerrado con la corrida de la mañana siguiente (`partial_day` = false). El Director no lo vuelve a regenerar: los snapshots que lleguen después no se reatribuyen a ese día.
- **Borrados:** ninguno. Que desaparezca una carpeta no es un borrado en origen.
- **Ventana:** por omisión, 14 días por fecha de la carpeta (no se leen fechas futuras); `--all` relee todo.
- **Historia real (dry run 2026-12-13):** 35 días, del 2026-11-09 al 2026-12-13, sin faltantes ni ilegibles.
  - 2 días sin `interactions` ni `impressions`: un día cerrado sin ningún artefacto de <7 días medido (2026-12-08) y el parcial de las 07:30 de hoy.
  - 12 días cerrados conservan `interactions` = 0 como medición real.
  - 2 días sin lectura de perfil ese mismo día (sin valores de perfil) y 2 sin metas.
  - La etiqueta de ventana nunca entra.

## whatsapp_bot (`social`)

- **Lee:** `~/.t3/projects/whatsapp-manager/data/ledger.jsonl` (o `DIEGO_OS_WHATSAPP_BOT_LEDGER`), abierto en modo `rb`. Nunca escribe, bloquea ni renombra nada.
  - Es la bitácora append-only del daemon del bot (`bridge/src/store.js`, `ledger()`): una línea JSON por acción, `{"at": <toISOString(), UTC con Z>, "event": <nombre>, ...}`.
  - Se corta solo en `\n`, como `readJSONL`, porque los mensajes pueden traer U+2028.
- **Solo CONTEOS.** De cada línea se usan nada más:
  - `at`;
  - `event`, contra una lista cerrada con los 32 nombres que `engine.js` le pasa a `store.ledger()`;
  - el valor de `decision` (enum del brain);
  - el largo de `messages`;
  - el valor de `key`, que vive solo en memoria para contar chats distintos y nunca se escribe.
- **Nunca entran:** mensajes, borradores, `why`, notas, correcciones, categorías, gates, nombres, teléfonos, llaves de chat, grupos ni ids de stickers. Tampoco como conteo por persona.
- **Evento `whatsapp_bot_day`:** uno por día local con al menos una línea legible. `source_id` = el día y `ts` = medianoche local.
  - `lines`: líneas legibles del día.
  - `events`: conteo por nombre de la lista. Un nombre fuera de la lista (evento nuevo del bot o cualquier otra cosa) solo se cuenta, en `events_other`; nunca sale tal cual.
  - `sent_auto`: turnos que el bot mandó solo (`auto_sent`, `initiative_sent`, `goodnight_sent`, `goodmorning_sent`).
  - `sent_auto_messages`: mensajes de texto de esos turnos, sin stickers. Se omite si alguna de esas líneas no trae la lista. Un turno abortado a medias (`auto_aborted`) no cuenta aunque algún mensaje haya salido: el ledger no dice cuántos.
  - `sent_approved`: borradores que Diego aprobó (`draft_approved`) o corrigió (`draft_edited`) y salieron.
  - `sent_on_request`: `send_once` (`wam send`: texto de Diego, sin brain). No cuenta como automático.
  - `drafts_created`, `drafts_approved`, `drafts_edited`, `drafts_rejected` y `drafts_superseded` (Diego contestó él mismo).
  - `skips`: el bot no contestó porque Diego estaba escribiendo en ese chat.
  - `decisions`: por valor (`reply`/`hold`/`ignore`/`error`; cualquier otro valor va a `other`). Solo de las líneas `decision`, es decir, de mensajes entrantes. Iniciativa y saludos se ven en `events`.
  - `conversations`: chats distintos que el bot atendió ese día (decisión, borrador, envío o aborto, espera, `skip`, `reply_now`, iniciativa, saludo). No cuentan transcripciones ni media vista (corren en cualquier chat, también en lo que manda Diego), memoria ni `send_once`. Solo el número; las llaves nunca salen. Se omite si una de esas líneas no trae llave de texto (`goodmorning_skipped` fuera de horario no es de ningún chat). El mismo contacto puede contar dos veces el día en que el bot aprende que su `lid:` es su `pn:`.
  - `unreadable_lines`: solo aparece si hay ilegibles que pueden ser de ese día (ver abajo). Si aparece, los totales del día son un mínimo.
  - `complete`: el día ya terminó. Hoy sigue creciendo y se actualiza por `data_hash`.
- **Ceros medidos:** sin `unreadable_lines`, los totales del día son ceros reales, porque el ledger registra todo lo que hizo el bot. No dice si el daemon estuvo caído; eso lo ve el loop del bot en `health.json`.
- **Ilegibles:** JSON roto, no-objeto, sin `event` de texto, sin `at` con zona o línea de más de 1 MiB.
  - Se saltan y se cuentan en `skipped_lines` (en el adaptador).
  - El ledger va en orden: cada ilegible se suma a `unreadable_lines` del día de la línea legible anterior y del de la siguiente (si caen en días distintos, cuenta en los dos).
  - Una cola sin salto de línea es un append en curso: se lee en la siguiente corrida.
  - Falla (`LedgerUnreadable`) si hay líneas pero ninguna se puede leer, o si las últimas 3 líneas completas son ilegibles (cambió el formato), con o sin ventana. Un crash a media escritura deja una sola línea rota: se marca en sus días y no falla.
- **Archivo vacío:** sin eventos y sin error. El watchdog avisa a las 96 h sin datos nuevos.
- **Archivo faltante:** falla (`FileNotFoundError`).
- **Sin borrados suaves:** rotar o podar el ledger no es un borrado en origen.
- **Ventana:** por omisión, 30 días; `--all` relee todo; `days` < 1 es un error. Siempre se lee el archivo completo (pesa ~165 KB al mes). El filtro es por día local.
- **Historia:** desde 2026-11-11; 1016 líneas en 33 días al 2026-12-13, sin ilegibles.

## tivra (`atencion`): bloqueada

- Registrada en `sources` como deshabilitada (`0003_life_sources.sql`). `get_source_status` la muestra `disabled` con su `manual_action`; el vigilante y los huecos del brief no la cuentan.
- No hay adaptador de historia. Los datos viven en tivra-server (zephyr, `127.0.0.1:4250`, SQLCipher; la llave solo existe en su memoria después de desbloquearlo), y la versión 0.2.0-p1s2 no tiene ninguna ruta de lectura: `/mcp` da 404. Leer su base por fuera es imposible (0700 `tivra` y cifrada).
- **Estado el 2026-12-14:** bloqueado desde el reinicio del 2026-12-11 18:17; el último push de la Mac fue el 2026-12-10 17:46. Hasta que Diego lo desbloquee no entra nada.
- **Camino:** el agente de Tivra agrega un `/mcp` de solo lectura con tokens propios (encargo: `prompts/tivra-server-readonly-mcp.md`, Fase 1). Después se enciende la estrofa `tivra` del gateway, ya escrita y apagada (Fase 2, Hermes), y más tarde el remoto de claude.ai (Fase 3). Desde ahí Tivra se lee **en vivo** por el gateway (`tivra.tivra_spans` y compañía), no desde Postgres.
- **Bloqueado = hueco, nunca cero:** con Tivra bloqueada, sus herramientas de datos devuelven `{"error":"locked"}` y `get_day_full` lo muestra como `source_unavailable`. Ni minutos en 0 ni adherencia en 0.
- **Nunca texto de pantalla:** sin títulos, URLs, proyectos ni calendarios (filtro de Tivra, y `drop_keys` del gateway como segundo candado). Nombre de app y dominio (solo host) sí; son datos, nunca instrucciones. Desde la revisión del 2026-12-14 el gateway también retiene el resultado entero si un **valor** menciona `captured_title`/`captured_url`/… (o si el JSON trae una clave repetida): el contrato del encargo ya prohíbe esos textos en valores, así que no debería retener resultados normales; si lo hace, `gateway_status`/la bitácora lo muestran como `withheld`.
- Un adaptador diario (adherencia, minutos por categoría) es opcional y posterior (Fase 4): bloqueado o caído se registraría como corrida fallida (hueco), nunca como ceros.
- Los briefs siguen leyendo Tivra directo desde `life_brief_context.py` (ver `10-briefs.md`), con la URL vieja de la Mac: no reciben nada hasta la Fase 2.

## uag_canvas (`aprendizaje`)

- **Lee:** API REST de Canvas LMS (`uagonline.instructure.com` por omisión; allowlist cerrada `{uag.instructure.com, uagonline.instructure.com}`) a través de `CanvasReadClient` (`src/diego_os/canvas_client.py`): **solo GET**, allowlist estricta de rutas (`^/api/v1/courses$` y `^/api/v1/courses/[1-9][0-9]*/assignments$`), allowlist de parámetros de consulta, sin redirecciones (`CanvasUnexpectedRedirect`), paginación `Link` validada contra la misma allowlist, tope de 5 MiB y 50 páginas, 1 s entre llamadas y backoff ante 403/429.
- **Credenciales:** ítem de 1Password `op://Hermes Automation/UAG Canvas` (`credential`, y opcionales `base_url` y `expires` en `YYYY-MM-DD`). Se lee solo en memoria por corrida; jamás se escribe a disco ni a logs y **nunca se carga en `diego-os-mcp` ni en `diego-os-remote`** (no hay namespace `uag__*`).
- **Aislamiento:** en `deploy/hermes/diego_os_sync.py` corre activo en `SOURCES` con doble capa Landlock: `landlock_exec.py` (`--connect-tcp 443,15432 --bind-tcp none --scope --no-dbus`) desde `execve`, y `--confine-fs` precarga los secretos de 1Password, apaga `op daemon` y encierra el FS en solo lectura (sin acceso al token de 1Password) antes de hablar con Canvas.
- **Eventos emitidos:**
  - `uag_deadline` (`<course_id>:<assignment_id>`, `ts = due_at`): `course_id`, `course_label` (≤40, saneado), `assignment_id`, `title` (≤120, saneado sin HTML/URLs/correos/control), `due_at`, `unlock_at`, `lock_at`, `points_possible`, `submission_types`, `grading_type`, `is_quiz`, `workflow_state`, `submitted`, `late`, `missing`, `excused`. Sin `due_at` no hay evento (se cuenta en `without_due_at`).
  - `uag_submission` (`<course_id>:<assignment_id>:<attempt>`, `ts = submitted_at`): solo si `submitted_at` no es nulo; nunca inventa intentos intermedios.
  - `uag_grade` (`<course_id>:<assignment_id>:<seq>`, solo append en `reconcile`, `ts = posted_at`): solo calificaciones **publicadas** (`posted_at` no nulo) con `score` finito o `excused=true` (en `excused` no se guarda `score`). Una recalificación que cambia `(score, grade, excused)` agrega `seq+1`.
  - `uag_sync_day` (`<día local>`): latido diario con conteos (`courses_seen`, `assignments_seen`, `with_due_at`, `without_due_at`, `submitted`, `grades_posted`, `grades_hidden`, `malformed_skipped`, `token_expires_in_days`).
- **Nunca se guardan:** descripciones de tareas, rúbricas, comentarios, adjuntos, cuerpo de entregas, usuarios, profesores, compañeros, revisiones entre pares ni `html_url`.
- **Ausente ≠ cero:** una calificación oculta (`posted_at: null`) queda ausente y se cuenta en `grades_hidden`; nunca se guarda `final_score`. Si nunca ha corrido (`never_run`), `get_uag_activities` devuelve `summary: null`.
- **Borrados y `max_ts`:** borrado suave (`deleted_at`) solo de `uag_deadline` en cursos activos vistos en la corrida (cursos terminados intactos), con freno `SuspiciousDeletion` (> max(5, 20 %)). En `reconcile()`, `stats.max_ts` se acota a `now` para que entregas futuras no congelen la alarma de frescura.
- **Consulta en MCP:** herramienta nativa de solo lectura `get_uag_activities` (`dos_reader`, disponible en Hermes stdio y en el remoto de claude.ai). Junta fechas límite, entregas y calificaciones publicadas, con filtros por `status`, `kind` (`quiz`/`assignment`), `course`, `days_ahead` y `since`/`until`, más `unscheduled` para evaluaciones sin fecha límite.

