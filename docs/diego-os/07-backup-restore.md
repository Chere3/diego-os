# Respaldo y restauración

- **Código:** `src/diego_os/backup.py`
- **Comandos:** `diego-os backup` (diario) y `diego-os restore-test [--file …] -v`

## Qué hace el respaldo diario

1. **Snapshot consistente:** una transacción `REPEATABLE READ` exporta su snapshot. Sobre él se calcula una huella por tabla (conteo y md5 ordenado) y `pg_dump --snapshot` vuelca exactamente esos datos.
2. **Cifrado en tubería:** `pg_dump -Fc`, dentro del contenedor → `age -R ~/.config/diego-os/backup-recipient.pub` → `~/backups/diego-os/diego-os-<fecha>.dump.age` (0600, carpeta 0700). El texto plano nunca toca disco.
3. **Manifest:** junto al respaldo se guarda `….manifest.json`, sin secretos: la huella, el sha256 del cifrado, el tamaño y la imagen de Postgres.
4. **Prueba de restauración:**
   - Levanta un Postgres efímero (misma imagen fijada, en tmpfs, en `127.0.0.1` y un puerto aleatorio).
   - Descifra con la llave privada leída de 1Password; pasa por un pipe (`/dev/fd`), nunca por disco.
   - Ejecuta `pg_restore --exit-on-error` y compara la huella con el manifest. Cualquier diferencia es un fallo.
5. **Retención:** se conservan los últimos 14 días y el primer respaldo de cada uno de los últimos 12 meses.
6. **Estado:** se escribe en `~/.local/state/diego-os/backup-status.json`, que lee el vigilante.

**Medido el 2026-11-16:** 2,857 eventos → 388 KB cifrados; respaldo + restauración + verificación en 6–9 s.

## Llaves y lo que protege

- **Pública (no es secreta):** `~/.config/diego-os/backup-recipient.pub`.
- **Privada:** `op://Hermes Automation/Diego OS Backup/private key`.
  - Está en el vault que la service account **sí** puede leer, porque la prueba de restauración diaria la necesita.
  - Separada de la clave del volumen (`Diego OS/vault_passphrase`): perder una no arrastra a la otra.
- **Protege** el disco o la carpeta de respaldos robados, o una copia fuera del servidor.
- **No protege** contra alguien con shell en zephyr como diego: podría leer la llave. Es el mismo límite aceptado para v0.1.
- **Pendiente (P6):** los respaldos viven en el mismo disco que la base. Falta una copia fuera del servidor, que puede ir tal cual porque ya va cifrada.

## Restaurar a mano (si se pierde la base)

```sh
# 1) Volumen y Postgres arriba (ver 03-encryption.md). Si la base está dañada, reinicializarla según ese documento.
# 2) Roles y base vacía:
~/proyectos/diego-os/.venv/bin/diego-os bootstrap
# 3) Restaurar el respaldo más reciente (la llave va por pipe, no a disco):
f=$(ls ~/backups/diego-os/*.dump.age | tail -1)
export OP_SERVICE_ACCOUNT_TOKEN="$(cat ~/.config/hermes/credentials/op-service-account-token)"
age -d -i <(op read "op://Hermes Automation/Diego OS Backup/private key?ssh-format=openssh") "$f" \
  | podman exec -i -u postgres diego-os-postgres pg_restore --clean --if-exists -d diego_os
# 4) Comprobar:
~/proyectos/diego-os/.venv/bin/diego-os restore-test -v
```

Si un respaldo no restaura, avisa al día siguiente: lo dice `backup-status.json` y el vigilante manda "El último respaldo de Diego OS falló".
