# Ubicación: diseño de privacidad

- **Fecha:** 2026-11-16
- **Estado (2026-11-16):** llave `Diego OS Location` creada por Diego en su vault privado (huella `SHA256:KTRDVYfh…BQ`). Verificado que la service account de zephyr no la puede leer. Backfill: 19 rutas cifradas (las 19 sesiones con `hasGps`, 2026-08-04 → 2026-09-01), 9.4 MB, 0 coincidencias de texto plano TCX en la base. El colector solo pide el TCX si `exerciseMetadata.hasGps` es `true` (google-health-kpis `70d97f6`).
- **Decisión de Diego:** guardar las rutas GPS "bajo bastante encripción y muy pocas formas de obtenerlas". Más adelante quiere un historial de ubicaciones para automatizaciones inteligentes.

## v0.1: rutas de ejercicio (Google Health, TCX)

| Capa | Qué protege |
|---|---|
| El colector descarga el TCX y **lo cifra en memoria** con `age` hacia una llave pública (`ssh-ed25519`). El texto plano nunca toca disco, logs ni la base | Que exista una copia legible en cualquier lado |
| Solo se guarda el ciphertext en `raw.sqlite3` → `gps_tracks(point_name, day, fetched_at, recipient_sha256, ciphertext)` | — |
| La llave **privada** vive solo en el **vault privado** de Diego en 1Password (ítem `Diego OS Location`). La service account de zephyr **no tiene acceso** a ese vault | Que un agente, script o atacante con shell en zephyr (incluso root, gracias al sudo sin contraseña) pueda descifrar |
| Más adelante, `raw.sqlite3` pasa al volumen LUKS | Una segunda capa en reposo |
| Sin la llave pública configurada (`~/.config/diego-os/location-recipient.pub`), las rutas **ni se descargan** | El estado por defecto es seguro |

**Formas de leer una ruta: una sola.** Diego, en una máquina con su 1Password desbloqueado (biometría o contraseña maestra):

```sh
op read "op://Private/Diego OS Location/private key?ssh-format=openssh" | \
  age -d -i /dev/stdin <archivo.age>
```

No existe ninguna herramienta de MCP, API ni UI que devuelva coordenadas. Los metadatos que sí son visibles (hora, tipo de ejercicio, distancia y elevación agregadas) ya estaban en el snapshot diario.

**Lo que esto NO protege:**
- Google conserva las rutas en su nube.
- Un atacante que compromete la Mac de Diego con 1Password abierto.
- La llave pública es pública por diseño: cualquiera puede cifrar hacia ella, pero no descifrar.

## v0.2+: historial de ubicaciones para automatizaciones (pendiente de diseño)

- **No hay fuente todavía.** Google Timeline ya solo vive en el teléfono, sin API. Opciones: una app en el Pixel que reporte por Tailscale (tipo OwnTracks) o derivarla de lo que ya existe (Wi-Fi de casa, Tailscale, rutas).
- **Hay un conflicto real:** una automatización que reacciona a la ubicación necesita leerla sin que Diego intervenga, y eso abre una forma más de obtenerla. Propuesta de principio: el servidor **nunca** recibe coordenadas en claro para automatizaciones. El teléfono calcula y envía solo **estados gruesos** ("en casa", "fuera", "en el gym", "viajando"), y las coordenadas crudas siguen el mismo esquema cifrado de arriba. Se decide en su propia pieza, con su propio "ok".
