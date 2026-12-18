# Cifrado en reposo

- **Fecha:** 2026-11-16 (G1 aprobado por Diego)
- **Archivos:** `deploy/vault/diego-os-vault`, `deploy/systemd/diego-os-vault.service`, `deploy/quadlet/diego-os-postgres.container`

## Qué está cifrado y cómo

| Pieza | Dónde | Cifrado |
|---|---|---|
| Volumen de Diego OS | `/var/lib/diego-os/vault.img` (32 GiB, `fallocate`, 0600 root) → montado en `/srv/diego-os` (0700 diego) | LUKS2, `aes-xts-plain64`, llave de 512 bits, PBKDF `argon2id` (1 GiB). ext4 montado `noatime,nodev,nosuid,noexec` |
| Postgres 16.16 | `/srv/diego-os/pgdata/pg16`, contenedor rootless `diego-os-postgres` | Dentro del volumen. Checksums de datos activos |
| Respaldos | (pieza de backup) | `age` hacia la llave pública `Diego OS Backup` (`~/.config/diego-os/backup-recipient.pub`) |
| Rutas GPS | `raw.sqlite3` → `gps_tracks` | `age` hacia `Diego OS Location` (vault privado). Ver `02-location.md` |

La clave del volumen es `op://Hermes Automation/Diego OS/vault_passphrase` (64 caracteres aleatorios). Nunca se escribe a disco: va de `op read` a `cryptsetup --key-file=-` por una tubería.

## Arranque y apagado

1. Al boot, `diego-os-vault.service` (root, `After=network-online.target user@1000.service`) corre `/usr/local/libexec/diego-os-vault open`:
   - lee la clave de 1Password con la service account de solo lectura;
   - abre el LUKS y monta;
   - arranca `diego-os-postgres.service` (unidad de usuario de diego, generada por Quadlet).
2. Si la red o 1Password no responden, falla y reintenta cada 60 s. No retrasa a Hermes ni a ningún otro servicio.
3. Postgres no arranca si `/srv/diego-os` no está montado (`ExecStartPre=mountpoint`). Así nunca crea datos fuera del cifrado.
4. Al apagar, el orden es inverso: el vault se detiene antes que el gestor de usuario. Su `close` detiene Postgres limpio, desmonta y cierra el LUKS.

## Red y accesos de Postgres

- Publica solo `127.0.0.1:15432`. No hay nada en Tailscale ni en internet.
- `pg_hba`: `local peer` + `host scram-sha-256` para todo lo demás. No hay `trust`.
- Superusuario `postgres`: contraseña aleatoria desechable que nadie guardó. Se administra con `podman exec -u postgres diego-os-postgres psql` (peer).
- Roles `dos_owner` (migraciones), `dos_writer` (adaptadores, sin DELETE) y `dos_reader` (API/MCP). Sus contraseñas están en el ítem `Diego OS`.
- `diego-os bootstrap` crea los roles y les fija la contraseña. Envía solo el **verificador SCRAM** calculado en el cliente, así que Postgres nunca recibe la contraseña en claro.

## Qué protege y qué no

- **Protege:** el disco o un respaldo del servidor robados o copiados en frío; los datos quedan ilegibles sin 1Password.
- **No protege:** a nadie con shell en zephyr mientras el volumen está montado. Todos los procesos corren como diego (límite aceptado en v0.1). La protección ahí son los roles de Postgres y que el MCP sea de solo lectura.
- **Si se pierde el ítem `Diego OS` de 1Password, el volumen es irrecuperable.** Los respaldos dependen de otra llave (`Diego OS Backup`), así que una pérdida no arrastra a la otra.

## Operación

```sh
systemctl status diego-os-vault.service            # ¿abierto?
systemctl --user status diego-os-postgres.service  # ¿Postgres arriba?
sudo systemctl stop diego-os-vault.service         # detiene Postgres, desmonta y cierra
sudo systemctl start diego-os-vault.service        # vuelve a abrir con la clave de 1Password
```

Para crecer el volumen:
1. `sudo systemctl stop diego-os-vault`
2. `sudo truncate -s +16G /var/lib/diego-os/vault.img`
3. Abrir a mano y luego `sudo cryptsetup resize diego-os` + `sudo resize2fs /dev/mapper/diego-os`

Para rotar la clave:
1. Generar la nueva en 1Password.
2. `cryptsetup luksAddKey` con la vieja y la nueva por `--key-file` / `--new-keyfile` desde `op read`.
3. `luksRemoveKey` de la vieja.
