# Vigilante (solo "dejó de llegar")

- **Código:** `src/diego_os/watchdog.py`
- **Comando:** `diego-os watchdog`. Su stdout es el mensaje de WhatsApp; vacío si no cambió nada.

| Revisa | Avisa si | Notas |
|---|---|---|
| Datos de una fuente | el último dato (`last_event_ts`) es más viejo que su `stale_after` (tabla abajo) | **Diego Money no:** su frescura ya la vigila la tarea existente `whisper_money_stale_alert`, y no se duplica |
| Adaptador | no tiene una corrida exitosa en 2 × `expected_every` + 1 h (25 h para todas las fuentes nuevas) | Las fuentes `never_run` (una fuente nueva antes de su primera corrida) y las deshabilitadas (`tivra`) nunca avisan |
| Respaldo | el último falló o tiene más de 36 h | Lee `backup-status.json` |

## `stale_after` por fuente

| Fuente | `stale_after` | Por qué |
|---|---|---|
| `fitbit` | 36 h | Dos colectas al día |
| `diego_money` | 8 días | No se revisa aquí (ver arriba) |
| `tenaz` | 48 h | — |
| `diego_money_balances` | 36 h | Una foto por día con `ts` del día de la corrida: mide que el adaptador corra, no que Diego importe movimientos |
| `oralb` | 96 h | La nube de Oral-B se llena cuando el teléfono sincroniza: días sin sesiones nuevas son normales |
| `kasa_energy` | 36 h | El colector corre cada 15 min |
| `smart_wake` | 96 h | La alarma solo existe en días hábiles: un fin de semana largo son 72-96 h sin archivo |
| `bedroom_ops`, `hidro` | 72 h | — |
| `career_ops` | 14 días | Las postulaciones no llegan todos los días |
| `linkedin` | 72 h | El Director escribe `kpi.json` dos o tres veces al día |
| `whatsapp_bot` | 96 h | El bot escribe todos los días (saludos, decisiones); 4 días en silencio = se cayó |
| `cuadra` | 45 días | Los estados de cuenta llegan a mano una vez al mes; mide la `date_op` más reciente del libro. Mientras no haya corrido (`never_run`), no avisa |
| `uag_canvas` | 36 h | Dos corridas al día con latido `uag_sync_day` (`max_ts` acotado a ahora). Además avisa una vez (`token:uag_canvas`) cuando `token_expires_in_days ≤ 10` leyendo el último `uag_sync_day` (sin tocar 1Password) |
| `tivra` | 36 h | Deshabilitada: nunca avisa |

- Los valores viven en la tabla `sources` (`0001_init.sql`, `0003_life_sources.sql`, `0004_social_sources.sql`, `0005_cuadra_source.sql`, `0006_uag_source.sql`).
- **Pendiente:** mientras `~/.hermes/scripts/diego_os_sync.py` sea la copia vieja (solo fitbit y diego_money), las fuentes nuevas solo corren a mano. 25 h después de su última corrida, el vigilante dirá "El adaptador de … no ha corrido bien desde …" (ver `10-briefs.md`).
- **Frecuencia de los avisos:** uno cuando aparece el problema y otro cuando se resuelve. Nunca repite.
- **Sin valores de salud:** jamás menciona pasos, frecuencia cardiaca, sueño ni ninguna otra cifra (regla "salud sin ansiedad"). Hay una prueba que lo verifica.
- **Si el vigilante falla** (por ejemplo, porque Postgres está caído), Hermes manda el error como alerta.
