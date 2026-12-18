# Tarjeta mensual de salud

- **Código:** `src/diego_os/card.py`
- **Entrega:** Hermes cron `f7e0967dfb59`, día 1 a las 19:00, por WhatsApp, con el mes anterior. Queda también en la base, desde donde la leen el panel (`GET /api/monthly-card/YYYY-MM`) y el MCP (`get_monthly_card`).

## Qué mide (decidido por Diego)

| Métrica | Meta | Cómo se calcula |
|---|---|---|
| Pasos | ≥8,000/día | Promedio de los días **con dato**, más cuántos días llegaron a 8,000 |
| Hora de despertar | DE ≤30 min | Desviación estándar (muestral) de la hora local de despertar. Solo sueño principal (`nap: false`), por `wake_date`. La meta se evalúa sobre el número redondeado que se muestra |
| Cardio | 150–300 min/semana | **Active Zone Minutes** de Fitbit (decisión 2026-11-16): promedio diario de los días con dato × 7. Más de 300 se muestra "arriba del rango; también suma", sin regaño |
| Fuerza | ≥2 sesiones/semana | Sesiones `workout` de tipo `STRENGTH_TRAINING`/`WEIGHTLIFTING` ÷ días del mes × 7. Requiere ≥10 días con el reloj puesto |
| FC en reposo | (sin meta) | Promedio del mes y pendiente lineal de los últimos 90 días, en lpm por mes. Solo si hay ≥45 días con dato |
| Presión arterial | — | Sin fuente todavía |

- **Ausente ≠ cero:** con menos de 10 días con dato, la métrica dice "datos insuficientes" y no compite por la acción.
- **Tendencia:** cada métrica muestra su valor del mes anterior.

## Una acción, sin puntaje

- **Cómo se elige:** gana la meta no cumplida con la mayor brecha relativa. En empate, el orden es fuerza → cardio → pasos → despertar.
- **Si todo está en meta**, la acción es: "Sigue igual este mes".
- **No hay puntaje compuesto** ni lenguaje de alarma.

## Entrega exactamente una vez

- `diego-os card --deliver` calcula y guarda la tarjeta.
- Imprime el texto solo si ese mes no se había entregado (`monthly_cards.delivered_at`) y lo marca en la misma transacción. Si la tarea se repite, no manda nada.
- **Límite conocido:** si WhatsApp fallara después de imprimir, el mes ya quedó marcado. El error queda en `last_delivery_error` de la tarea, y se reenvía con `diego-os card --month YYYY-MM --print`.

## Comandos

```sh
diego-os card --month 2026-10 --print   # calcula, guarda e imprime (no marca como entregada)
diego-os card                           # mes anterior, solo guarda
```
