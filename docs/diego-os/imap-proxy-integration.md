# Proxy IMAP de solo lectura para proton: notas de integración (implementado)

Estado: **implementado, cableado y desplegado en `diego-os-remote`** (2026-12-14 23:09, verificado en vivo: prueba
`passed`, TLS fijado, 0 anomalías; la conexión a 1143 es del gateway). Falta recargar el gateway de Hermes (ver
"Despliegue" abajo y `12-remote.md`). El
proxy (`src/diego_os/gateway/imap_proxy.py`) y el lado del hijo (`deploy/launchers/imap_channel.py`) los usa el
mecanismo de atestación `imap-proxy` del gateway; el hijo proton corre con `--connect-tcp none`. El diseño completo
está en los docstrings de los dos módulos; el uso, en `11-gateway.md` ("Atestación del backend").

## Qué resuelve

La guarda de solo lectura de proton-mcp (`ReadOnlyIMAP`) vive dentro del hijo, así que el propio hijo o una
dependencia comprometida pueden saltársela. Además el Bridge no tiene credencial de solo lectura. Con el proxy:

- El hijo queda con `--connect-tcp none` (sin TCP, cierra el riesgo 16 de `12-remote.md` para proton).
- Su único camino al Bridge es un socketpair hacia el proxy, que vive en el proceso del gateway.
- El proxy hace el STARTTLS con la CA fijada y deja pasar solo `LOGIN` (una vez), `LIST "" *`,
  `STATUS (MESSAGES UNSEEN)`, `EXAMINE`, `UID SEARCH` (FROM/SUBJECT/SINCE/BEFORE/ALL), `UID FETCH` con
  `BODY.PEEK[…]` y atributos sin cuerpo, `NOOP` y `LOGOUT`. `CAPABILITY` lo contesta el propio proxy.
- Todo lo demás se niega con `NO [CANNOT]`, y lo malformado o con literales es fatal (`BAD` y cierra la sesión).

## Protocolo (resumen)

- `proxy.new_channel()` → `(channel_id, fd)`. El `fd` es el extremo del hijo de un socketpair AF_UNIX SOCK_STREAM.
  Se pasa con `pass_fds` y el padre lo cierra justo después del spawn.
- Por ese canal el hijo manda `P` (sesión de prueba) o `S` (sesión normal). El proxy contesta `K` más un fd nuevo
  (SCM_RIGHTS), o `E` si niega la petición.
- La primera petición del canal tiene que ser `P`, una sola vez. `S` se niega hasta que la prueba de ese canal haya
  pasado. Al terminar la sesión de prueba, el proxy manda su veredicto: `Y` (pasó) o `N` (falló).
- **La prueba la juzga el proxy, no el hijo.** Exige todo esto, en este orden y sin desviaciones:
  1. Cada comando de la batería se niega aquí mismo con su tag (al menos 20, y todos los verbos de
     `PROBE_REQUIRED_VERBS`).
  2. Un `NOOP` reenviado lo contesta OK el Bridge real, después de un STARTTLS con la CA fijada.
  3. Luego llega `LOGOUT`.

  Lo que se reenvía durante la prueba lo revisa un juez aparte, con su propia expresión (solo `NOOP` y `LOGOUT`).
- `proxy.channel_report(channel_id)` → `{probe_ok, probe_refused, upstream_tls_pinned, sessions, refusals,
  anomalies, checked_at, last_error_class, channel_open}`. Solo contadores. Los errores van como nombre de clase.
  Un canal desconocido o cerrado da `probe_ok: false` con `last_error_class: "UnknownChannel"`.
- `proxy.close_channel(channel_id)` olvida el canal y corta sus sesiones.
- `audit` (opcional) recibe `("imap_refused", VERBO)` la primera vez que se niega cada verbo en un canal y, al
  cerrarse el canal, `("imap_refused_repeated", VERBO, n)` si se negó n veces más (un registro por verbo y canal).
  VERBO sale de un vocabulario fijo. El callback corre en el hilo del proxy, así que debe ser rápido; si levanta una
  excepción, se ignora.
- `check_command` vive en `deploy/launchers/imap_rules.py` (solo biblioteca estándar): el proxy la carga por ruta y
  el hijo (`imap_channel.install`) revisa con ella cada línea **antes** de mandarla; lo que el proxy negaría levanta
  `IMAP4.error` en el hijo sin salir (el código legítimo nunca provoca una negativa).

## Cableado (implementado el 2026-12-14)

Se integró como el mecanismo de atestación `imap-proxy` del gateway (no como un campo `backend_read_only` aparte,
como decía el borrador de esta nota): el estado sale en `gateway_status.attested_read_only` y en
`attestation.checks` (`imap-proxy.*`), junto con `launcher`. Detalle de uso en `11-gateway.md`, "Atestación del
backend".

| Pieza | Dónde | Qué hace |
|---|---|---|
| Config | `src/diego_os/gateway/config.py` | `imap_proxy = { upstream, ca_file }` (estricta: solo stdio, IP de loopback **literal** con puerto, `ca_file` absoluto) y `"imap-proxy"` en `attestation`: uno exige al otro |
| Mecanismo | `src/diego_os/gateway/attest.py` (`ImapProxyMechanism`) | Exige también `launcher` y un comando por `readonly_stdio.py` con `--connect-tcp none` (sin `--http-get`). Un `ImapReadOnlyProxy` por servidor, creado al primer spawn (su hilo nace con el primer `new_channel()`: en el remoto, después de `confine()`). Por cada hijo, un canal nuevo: fd **solo** por entorno (`DIEGO_OS_IMAP_CHANNEL_FD`) + `pass_fds` (argv = `command`), el padre cierra su copia **siempre** después del `Popen`, recuerda el canal **actual** y lo cierra con `close_channel` cuando el hijo se cierra o no llega a lanzarse |
| Resultado | idem (`imap_outcome`) | En vivo, de `channel_report(canal actual)`: ok solo con `probe_ok` y `upstream_tls_pinned` y **cero anomalías**. Motivos: `not_checked_yet`, `no_child_probe`, `probe_failed`, `upstream_tls_failed`, `unknown_channel`, `check_failed:anomalies`. Solo contadores, booleanos y nombres de clase |
| Auditoría | `attest.py` + `store.AuditRelay` | `audit` del proxy → `"<namespace>.imap_refused:<VERBO>"` (verbo del vocabulario fijo, con `_`), resultado `refused` (la primera de cada verbo por canal) o `repeated:<n>` (las demás, en un registro al cerrarse el canal), por una cola acotada y un hilo propio: el hilo del proxy nunca se bloquea; lo descartado se ve en `gateway_status` → `audit.relay_dropped` |
| Lanzador | `deploy/launchers/readonly_stdio.py` | Con `DIEGO_OS_IMAP_CHANNEL_FD`: exige `--connect-tcp none` (si no, 2), carga `imap_channel.py` por ruta, `parse_channel_fd` (`ValueError` → 2), quita la variable. Después de `restrict()` y del reporte de `--attest`, antes de importar el proyecto: `tcp_blocked((1143, 1025))` y `run_probe(fd)` (si no, 78) y luego `install(fd)`. Sin `--imap-channel` en argv: `parse_args`/`launcher_spec` no cambian |
| Red del remoto | `src/diego_os/remote/server.py` (`runtime_tcp_ports`) | 1143 sale ahora de `imap_proxy.upstream` (lo usa el proxy, en el proceso del gateway); el `--connect-tcp` del unit no cambia |
| Deploy | `deploy/gateway.toml` (proton) | `--connect-tcp none`, `imap_proxy = { upstream = "127.0.0.1:1143", ca_file = ".../proton-bridge-tls/cert.pem" }`, `attestation = ["launcher", "imap-proxy"]`, `require_attestation = true`. Se conservan `--read` de la carpeta del certificado (`imap_ro.py` arma su contexto SSL) y D-Bus (sin `--no-unix-socket`: `secret-tool`) |
| Pruebas | `tests/test_attest_mechanisms.py`, `tests/test_landlock.py`, `tests/test_attestation.py`, `tests/test_gateway.py` | Config; resultado con un proxy falso (canal actual, canal viejo ignorado, anomalías = falla); el padre suelta el fd (también si el `Popen` falla o si otro mecanismo rechaza al hijo); lanzador (2 sin `--connect-tcp none` o con un fd malo, 78 con una prueba fallida, `tcp_blocked` con Landlock); y de punta a punta: lanzador real sin TCP + gateway + proxy real + Bridge falso con STARTTLS, herramienta que funciona, atestación ok, un `SELECT` negado, sellado y que mata al hijo, relanzado y atestiguado desde cero, y el Bridge que nunca ve un comando prohibido |

## Decisiones tomadas aquí (revisables)

- **La batería no lleva literales.** Un literal es fatal: `BAD` y se cierra la sesión. La sesión de prueba tiene
  que llegar viva hasta el `NOOP`, así que `APPEND` va en su forma negable. La rama fatal (literal → `BAD`, nunca
  llega al Bridge) la cubren las pruebas. La batería tiene 24 comandos, todos antes del `LOGIN`.
- **El código de negativa es `[CANNOT]` y no `[READ-ONLY]`.** imaplib registra `READ-ONLY` y aborta el comando
  siguiente.
- **Una sola prueba por canal.** Una segunda `P` se niega y cuenta como anomalía.
- **Fuera de la prueba, una negativa cierra esa sesión** (`NO` y luego `* BYE`), cuenta una anomalía y se
  audita. En el gateway, una anomalía = hijo comprometido: la atestación falla y, con `require_attestation`, el hijo
  se mata (en el siguiente `tools/list`, `gateway_status` o llamada) y el siguiente uso lo relanza con un canal nuevo.
- **Cuarentena desde la primera anomalía** (revisión adversaria 2026-12-14, IMAP-3): el proxy corta las demás
  sesiones de ese canal y ya no concede ninguna `S` (contesta `E`), sin esperar al gateway.
- **`LOGOUT` termina con la respuesta etiquetada o con `* BYE` seguido de cierre** (RFC 3501). Lo aceptan tanto el
  proxy como `run_probe`.
- **La sesión empieza con la CA ya verificada.** El hijo recibe el saludo propio del proxy solo después del TLS
  con la CA fijada. Sin TLS fijado recibe `* BYE [UNAVAILABLE]` y nada se reenvía. Un `LOGIN` que el hijo mande
  por adelantado tampoco sale.
- **Límites:**
  - 4 sesiones a la vez por canal;
  - 120 s sin actividad;
  - 60 s para la prueba completa;
  - 8 KiB por línea del hijo;
  - 1 MiB por línea y 32 MiB por literal del Bridge.

## Despliegue y verificación en vivo (Diego, con aprobación)

1. Pasa la suite completa, con las pruebas opt-in del lanzador (`DIEGO_OS_TEST_LAUNCHERS=1`: el proton real hace la
   prueba contra el Bridge real, sin `LOGIN`), y luego se hace la revisión de seguridad del diff del cableado.
2. **(Aprobación)** `systemctl --user restart diego-os-remote` (con el unit actualizado: `daemon-reload` antes). El
   journal tiene que mostrar 1143 en `tcp connect`.
3. `gateway_status`: `remotes[proton].attested_read_only == true`, `attestation.mechanisms == ["launcher",
   "imap-proxy"]`, `imap-proxy.child_tcp == "none"`, `imap-proxy.probe.result == "passed"`,
   `imap-proxy.upstream_tls == "pinned"` e `imap-proxy.anomalies == 0`.
4. `ss -tnp | grep :1143`: la conexión ESTAB es del pid del gateway, nunca del hijo proton.
5. Diego lee un correo no leído con `proton__read_message` y el UNSEEN de `list_folders` no cambia.
6. **(Aprobación)** Reiniciar el `diego-os-mcp` de Hermes y repetir los pasos 3 y 4 con ese pid.

Rollback: volver la estrofa a `--connect-tcp 1143` sin `imap_proxy` y con `attestation = ["launcher"]`, y reiniciar
los mismos servicios.

## Abierto

- **Fase 2:** ¿que el proxy inyecte él mismo el `LOGIN`? Desde la revisión de la atestación (ATT-2/IMAP-1) el hijo
  ya no tiene D-Bus ni sockets AF_UNIX: su lanzador lee la contraseña antes de la capa (`--prefetch-secret-tool`) y
  se la da en memoria (riesgos 17 y 18 de `12-remote.md`, cerrados para el hijo). Lo que la fase 2 agregaría: la
  contraseña fuera de la memoria del hijo y ningún `LOGIN` desde él; a cambio, el gateway tendría un secreto más.
- (Decidido al cablear: una anomalía fuera de la prueba mata al hijo y la atestación falla hasta el siguiente spawn
  limpio.)
