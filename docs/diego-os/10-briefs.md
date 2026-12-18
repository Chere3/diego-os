# Briefs ejecutivos con todos los datos (v2, 2026-11-26)

Diego pidió que los briefs de Alexa (06:50 matutino, 21:10 nocturno) dejen de ser genéricos: insights, cifras explícitas y todos los dominios de su vida. También autorizó decir datos confidenciales (saldos, deudas, comercios, apps) porque el brief es privado y suena solo en su Echo `DIEGO ALEXA`.

## Qué cambió

| Pieza | Dónde vive | Cambio |
|---|---|---|
| `life_brief_context.py` (nuevo) | `deploy/hermes/` → `~/.hermes/scripts/` | Junta finanzas completas, atención de la Mac completa, Diego OS longitudinal, rutina de despertar y dormir, y tareas de Hermes que fallaron. |
| `alexa_morning_context.py` / `alexa_evening_context.py` | `deploy/hermes/` → `~/.hermes/scripts/` | Cambian `financial_kpis_month_to_date` (solo agregados) y `mac_attention_tivra` por `life_previous_day` / `life_today`. Se quitó `cron_health` (4 KB de ruido); ahora va `automation_failures` con solo las que fallan. |
| `diego-os brief-context` (nuevo) | `src/diego_os/brief.py` | JSON de solo lectura: horas reales de dormir y despertar, regularidad, 14 días contra los 14 anteriores, siestas, días desde fuerza o cardio; gasto a 30 días contra los 30 anteriores por categoría, comercio y día de la semana; 6 meses. |
| Contratos | `~/proyectos/alexa-mcp-server-secure/docs/alexa-{morning,evening}-brief-cron.md` | Número + comparación + consecuencia, conexiones entre dominios, 2-3 acciones con número o fecha, cobertura mínima (dinero, cuerpo, atención, agenda), 1800-2800 caracteres. |
| Reproductor | `~/proyectos/alexa-mcp-server-secure/scripts/speak_alexa_*` | Hasta 2800 caracteres como **dos mensajes seguidos** (≤1400 c/u, corte en el último punto que cabe) dentro de UNA secuencia `SerialNode` de Alexa: una sola llamada, un solo recibo. Con ≤1400 caracteres el payload es idéntico al anterior. |

## Fuentes de `life_brief_context.py`

- **Diego Money** (MCP, token `mcp:read`, allowlist de 6 herramientas que deben traer `readOnlyHint: true`, 1.2 s entre llamadas, 9 llamadas):
  - flujo exacto del mes y su proyección;
  - presupuestos con ritmo (`exceeded`, `ahead_of_pace`, `spent_with_zero_budget`);
  - saldo por cuenta y su cambio a 7 días;
  - liquidez, deuda en tarjetas y préstamos, AFORE, y el patrimonio oficial de Diego Money;
  - tarjetas: corte, pago, vencimiento, uso y `upcoming_payments` de los próximos 21 días;
  - gasto del mes por categoría, 6 meses, movimientos de 7 días y los 10 más grandes del mes, metas.
  - Los préstamos vienen con saldo positivo (lo que se debe). El patrimonio de Diego Money no es la suma simple de saldos, así que el brief usa su cifra tal cual.
  - Las `notes` nunca salen: son texto libre de personas y agentes.
- **Tivra:**
  - apps con minutos y porcentaje, y dominios (solo el host, sin títulos ni URLs);
  - minutos por hora, primera y última actividad;
  - bloques del plan con minutos en plan y fuera de plan;
  - adherencia de hoy y de 7 días.
  - Descarta spans `seed` y `locked`.
- **Diego OS:** `diego-os brief-context` (rol `dos_reader`).
- **Ledgers locales:** `state/smart-wake/days/*.json` (minutos de la alarma al QR del baño) y `state/bedroom-ops/nights/*.json` (hora planeada de dormir).
- **Hermes:** `cron/jobs.json` (solo las tareas habilitadas que fallan).

Cada sección corre en su propio hilo y falla sola (`status: unavailable`). Medido el 2026-11-26: unos 15 s y unos 30 KB de contexto adicional.

## Verificación hecha

- `pytest`: 83 pruebas pasan, entre ellas `tests/test_brief.py` (ausente ≠ cero, borrados fuera, texto hostil tratado como dato).
- Pruebas del reproductor en `alexa-mcp-server-secure/scripts/test_speak_alexa_*.py`: corte en una oración, `SerialNode`, rechazo de más de 2800 caracteres o sin punto para cortar.
- Corrida real de los dos colectores con el venv de Hermes: todas las secciones `available`.
- Dry-run de los dos reproductores con un guion de 1621 caracteres: `parts` = [1302, 318].
- **No probado en vivo:** que Amazon acepte la secuencia `SerialNode` de dos `Alexa.Speak`. Es el formato que usa alexa-remote2 y el primer brief lo prueba. Si falla, el ledger queda `uncertain_or_failed`, el watchdog de recibos avisa y no hay reintento. Cómo volver atrás: pedir al contrato máximo 1400 caracteres; el payload de un solo mensaje no cambió.

## Integraciones que darían más detalle

Pendientes: Tenaz (lado zephyr + G7), sincronización bancaria automática, nutrición, agua y peso (nulos en Fitbit), presión arterial (sin medidor). El brief los nombra en voz desde `data_gaps`. Hechos: Tivra ya incluye el Pixel (`by_device`); Oral-B conectado el 2026-11-26 (fix de SECRET_HASH con `auth_username`, 127 sesiones), sincronizado por `oralb_sync.py`.

## Tendencia de la deuda y huecos de todas las fuentes (2026-12-13)

### `debt_trend` en `diego-os brief-context`

Sale de las fotos diarias de `diego_money_balances` (`finance_history.py`): usa la foto más reciente entre 30 días antes y el día del brief. Montos en pesos MXN; `status` es `available` o `unavailable`.

| Campo | Qué es |
|---|---|
| `snapshot_date`, `complete` | Día de la foto usada; `complete: false` = falta el saldo de alguna deuda (desconocida, no cero) |
| `total_debt_mxn` | Tarjetas según el saldo de la cuenta + préstamos |
| `credit_card_debt_mxn`, `loan_debt_mxn` | Las dos partes del total |
| `card_module_used_mxn` | `used` del módulo de tarjetas, aparte: no entra al total |
| `change_7d_mxn`, `change_30d_mxn` | Total contra la foto de 7 y 30 días antes de `snapshot_date`; negativo = la deuda bajó |
| `days_with_snapshot_30d` | Días con foto en la ventana |
| `cards_not_matching_card_module` | Cuántas tarjetas no cuadran entre las dos vistas (`get_finance_consistency`) |

- **Null, no cero:** un cambio es null si no hay foto justo 7 (o 30) días antes, o si uno de los dos totales es null; un total es null si no hay ninguna cifra conocida. Sin fotos: `{"status":"unavailable","reason":"no_snapshots"}`.
- **Historia corta:** la primera foto es del 2026-12-13, así que los dos cambios son null al empezar. Con fotos diarias, el de 7 días aparece el 2026-12-20 y el de 30 días el 2027-01-12.

### `_data_gaps` con todas las fuentes de Diego OS

- `life_brief_context.py` ya no revisa solo `fitbit` y `diego_money`: cualquier fuente de Diego OS en `failed` o `stale` sale por nombre ("Diego OS no está recibiendo el cepillado (Oral-B)"), en el área `sistemas`, prioridad media, con `since` = último éxito.
- `stale` aquí es el de `get_source_status`: el último éxito del adaptador es más viejo que `stale_after`.
- `disabled` (Tivra) y `never_run` (una fuente que aún no corre) no son huecos. Tenaz conserva su propio aviso.

### Despliegue en Hermes (pendiente)

- Hermes corre copias en `~/.hermes/scripts/` de `deploy/hermes/life_brief_context.py` y `deploy/hermes/diego_os_sync.py`. El 2026-12-13 las dos copias siguen siendo las viejas: **falta copiar las nuevas.**
- `life_brief_context.py` ahora también protege `_energy_section` con las mismas guardas que `KasaEnergyAdapter` (`total_wh: null` + `total_wh_reason` si el día sigue en curso, tiene alias renombrados/intercambiados/duplicados, NULL o contadores `not_final`; `hours_in_use` exige voltaje > 0 y deduplica bloques de 15 min).
- `debt_trend` ya llega al contexto del brief aun con la copia vieja: sale de `diego-os brief-context`, que corre desde el repo (instalación editable). Lo que falta es copiar `life_brief_context.py` (`_data_gaps` y `_energy_section`) y `diego_os_sync.py`.
- Hasta entonces, los adaptadores nuevos solo corren a mano. Cuando se venzan (25 h después de su última corrida), el vigilante los reportará como "no ha corrido bien" (ver `08-watchdog.md`).
