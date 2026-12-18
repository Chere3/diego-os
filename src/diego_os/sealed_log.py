"""Bitácora sellada (`dos-sealed-v1`): cada registro se cifra con age hacia llaves PÚBLICAS cuya privada NO vive
en este servidor. Quien se lleve el archivo (o el servidor entero, con la service account incluida) no puede
leerla: solo Diego, en su máquina, con la llave privada de su bóveda personal de 1Password (el mismo modelo de
llave fuera de línea que docs/diego-os/02-location.md).

Formato: una línea por registro, `dos-sealed-v1 <base64 de un archivo age>\\n`. Antes de cifrar, el JSON
compacto se rellena con espacios hasta un múltiplo de `pad` bytes: el largo de la línea no delata el del
registro (qué herramienta, qué cliente, cuánto tardó).

Reglas:
- El texto plano solo viaja por stdin hacia `age -r <llave> [-r <llave>…]`: nunca en argv, en el entorno ni en disco.
  Las llaves son EXACTAMENTE las que pasaron la revisión (y el fijado): age nunca vuelve a leer el archivo de
  destinatarios, así que cambiarlo entre la revisión y el sello (o en su lugar, con el mismo tamaño y el mtime de
  antes) no cambia hacia quién se sella.
- Destinatarios (por omisión config.AUDIT_RECIPIENTS): cada línea que no es comentario es `age1…`,
  `ssh-ed25519 …` o `ssh-rsa …`. Se rechaza el archivo si:
  - trae algo con pinta de llave privada (AGE-SECRET-KEY, PRIVATE KEY);
  - otros pueden escribirlo (él o su carpeta): quien cambie la pública podría leer lo que venga después;
  - alguna pública es de una llave cuya privada SÍ está en este servidor (la de respaldos, que la service account
    lee; las llaves de host de ssh; las de ~/.ssh y las de ~/.config/diego-os con su privada al lado, p. ej.
    tenaz-sshd/ssh_host_ed25519_key.pub): con ella cualquiera con una shell aquí leería la bitácora;
  - con `pinned` (el remoto: server.audit_recipient_sha256), alguna llave no está fijada. Huella de una llave:
    SHA-256 en hex de "<tipo> <base64>" (ssh, sin comentario) o de la cadena "age1…" (age). Quien logre cambiar el
    archivo por SU pública no recibe nada: se deja de sellar;
  - age no puede sellar hacia él (sello de prueba real: un typo en el bech32 o una llave ssh truncada pasan la
    revisión de formato, pero age los rechaza).
- Sin destinatarios válidos, o si age falla, el registro se DESCARTA. Nunca hay respaldo en texto plano.
- append() nunca levanta excepción: devuelve False si el registro no quedó sellado. Tras un fallo, `available` es
  False hasta que un sello de prueba (como mucho uno cada probe_interval segundos) o el siguiente append salen
  bien: quien depende de la bitácora (el remoto) deja de atender en vez de atender sin registro.
- Escritura: bajo flock del archivo (entre procesos e instancias), una línea completa o nada. Si el write falla o
  queda corto, el archivo se recorta a su tamaño anterior; y si el último byte no es "\\n" (un proceso muerto a
  media línea), la nueva línea empieza con uno: una línea rota nunca deja ilegible el registro siguiente.
- age nunca corre en el hilo de un loop de eventos: ahí `reason` solo hace la revisión sin sello de prueba (y no la
  guarda) y `available` no lanza el sello de recuperación. append() y lo demás se llaman desde hilos de trabajo.

Lectura (solo en la máquina de Diego): read_sealed(archivo, identidad) o `diego-os audit-read`.
Bitácoras viejas en texto plano: seal_file() o `diego-os audit-seal` (sella y luego `shred -u`).
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import errno
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import threading
import time
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from . import config

MAGIC = "dos-sealed-v1"
AGE_HEADER = b"age-encryption.org/v1\n"
# age no necesita nada del entorno para cifrar hacia destinatarios ni para descifrar con un archivo.
AGE_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
AGE_TIMEOUT_SECONDS = 10.0
SEAL_FILE_TIMEOUT_SECONDS = 600.0
MAX_RECIPIENTS_BYTES = 64 * 1024
MAX_IDENTITY_BYTES = 32 * 1024  # cabe de sobra en el búfer de un pipe (se escribe antes de lanzar age)
MAX_LINE_BYTES = 1024 * 1024
PROBE_INTERVAL_SECONDS = 5.0

_AGE_RECIPIENT = re.compile(r"^age1[0-9a-z]{50,}$")
_SSH_RECIPIENT = re.compile(r"^(?:ssh-ed25519|ssh-rsa) AAAA[0-9A-Za-z+/]+={0,3}(?: [^\r\n]*)?$")
_PRIVATE_MARKERS = ("AGE-SECRET-KEY", "PRIVATE KEY")

# Motivos (cortos, sin rutas ni contenido): gateway_status los muestra tal cual.
RECIPIENTS_MISSING = "recipients_missing"
RECIPIENTS_UNREADABLE = "recipients_unreadable"
RECIPIENTS_INSECURE = "recipients_insecure_permissions"
RECIPIENTS_PRIVATE_KEY = "private_key_in_recipients"
RECIPIENTS_EMPTY = "recipients_empty"
RECIPIENTS_INVALID = "recipients_invalid"
RECIPIENTS_REJECTED = "recipients_rejected_by_age"
RECIPIENTS_DECRYPTABLE = "recipient_decryptable_on_server"
RECIPIENTS_NOT_PINNED = "recipient_not_pinned"
AGE_MISSING = "age_missing"
SEAL_FAILED = "last_seal_failed"


class SealError(RuntimeError):
    """Error de seal_file/read_sealed. El mensaje solo trae motivos y rutas, nunca contenido."""


def private_dir(path: Path) -> None:
    """Crea la carpeta 0700 si no existe. Una que ya existe no se toca: puede ser compartida (p. ej.
    ~/.local/state/diego-os) y los archivos que se escriben en ella ya son 0600."""
    if path.is_dir():
        return
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path, 0o700)


def _recipients_signature(path: Path) -> tuple[int, ...] | None:
    """Lo que cambia si alguien toca el archivo o su carpeta. ctime incluido: reescribirlo en su lugar con el mismo
    tamaño y devolverle el mtime con utime cambia el ctime (que un proceso sin privilegios no puede fijar)."""
    try:
        st = os.stat(path)
        parent = os.stat(path.parent)
    except OSError:
        return None
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_mode, st.st_uid,
            parent.st_dev, parent.st_ino, parent.st_mode, parent.st_uid)


def _key_material(line: str) -> str | None:
    """La llave de una línea de destinatario (sin comentario), o None si la línea no es un destinatario."""
    if _AGE_RECIPIENT.fullmatch(line):
        return line
    if _SSH_RECIPIENT.fullmatch(line):
        kind, blob = line.split()[:2]
        return f"{kind} {blob}"
    return None


def _public_keys(text: str) -> set[str]:
    return {key for raw in text.splitlines() if (key := _key_material(raw.strip())) is not None}


MAX_HELD_SCAN = 512  # tope de archivos .pub revisados bajo ~/.config/diego-os


def _on_event_loop() -> bool:
    """True si este hilo corre un loop de asyncio (ahí nunca se lanza age: bloquearía todas las conexiones)."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


def recipient_fingerprint(key: str) -> str:
    """Huella para fijar un destinatario: SHA-256 en hex de "<tipo> <base64>" (ssh, sin comentario) o de "age1…"."""
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def recipient_fingerprints(path: Path | str) -> list[str]:
    """Huellas de las llaves de un archivo de destinatarios (sin validarlo). Para check-config y la documentación:
    una pública no es secreta."""
    try:
        with open(path, "rb") as f:
            text = f.read(MAX_RECIPIENTS_BYTES).decode("utf-8", "replace")
    except OSError:
        return []
    return sorted({recipient_fingerprint(key) for key in _public_keys(text)})


def _pubs_with_private_sibling(root: Path) -> list[Path]:
    """Los .pub bajo `root` (sin seguir symlinks de carpetas) cuya privada (el mismo nombre sin .pub) existe."""
    found: list[Path] = []
    for folder, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        for name in sorted(files):
            if name.endswith(".pub"):
                found.append(Path(folder) / name)
        if len(found) >= MAX_HELD_SCAN:
            break
    return [p for p in found[:MAX_HELD_SCAN] if p.with_suffix("").exists()]


def held_key_files() -> list[Path]:
    """Públicas cuya llave PRIVADA vive en este servidor: la de respaldos (la service account lee su privada para la
    prueba de restauración), las llaves de host de ssh, y las de ~/.ssh y ~/.config/diego-os (p. ej. la llave de
    host de tenaz-sshd) que tienen su privada al lado."""
    files = [config.BACKUP_RECIPIENT, *sorted(Path("/etc/ssh").glob("ssh_host_*_key.pub"))]
    files += [p for p in sorted((config.HOME / ".ssh").glob("*.pub")) if p.with_suffix("").exists()]
    files += _pubs_with_private_sibling(config.HOME / ".config" / "diego-os")
    return files


def server_held_keys(files: Iterable[Path] | None = None) -> set[str]:
    """Llaves (tipo + material) de held_key_files(). Un archivo que no se puede leer se ignora (p. ej. ~/.ssh,
    oculto dentro del sandbox del servicio: ahí lo revisa check-config, que corre fuera)."""
    keys: set[str] = set()
    for path in held_key_files() if files is None else files:
        try:
            with open(path, "rb") as f:
                text = f.read(MAX_RECIPIENTS_BYTES).decode("utf-8", "replace")
        except OSError:
            continue
        keys |= _public_keys(text)
    return keys


def _age_recipient_args(keys: Iterable[str]) -> list[str]:
    """`-r <llave>` por cada llave ya revisada (una pública no es secreta: puede ir en argv)."""
    args: list[str] = []
    for key in sorted(keys):
        args += ["-r", key]
    return args


def _probe_seal(age: str, keys: Iterable[str]) -> bool:
    """Sello de prueba de verdad hacia esas llaves (`age -r …`) sobre una entrada vacía, a la basura."""
    args = _age_recipient_args(keys)
    if not args:
        return False
    try:
        proc = subprocess.run([age, *args], input=b"", stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              env=dict(AGE_ENV), timeout=AGE_TIMEOUT_SECONDS, check=False, close_fds=True)
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0 and proc.stdout.startswith(AGE_HEADER)


def recipient_keys(path: Path, age_bin: str | None = None, *, held_keys: Iterable[str] | None = None,
                   probe: bool = True, pinned: Iterable[str] | None = None) -> tuple[str | None, frozenset[str]]:
    """(motivo, llaves): motivo None si el archivo sirve para sellar, y entonces las llaves (tipo + material, sin
    comentario) hacia las que se sella; si no, el motivo (corto) y ninguna llave. Ver check_recipients."""
    age = age_bin or config.AGE_BIN
    none: frozenset[str] = frozenset()
    if not os.access(age, os.X_OK):
        return AGE_MISSING, none
    try:
        st = os.stat(path)
        parent = os.stat(path.parent)
    except FileNotFoundError:
        return RECIPIENTS_MISSING, none
    except OSError:
        return RECIPIENTS_UNREADABLE, none
    if not stat.S_ISREG(st.st_mode):
        return RECIPIENTS_UNREADABLE, none
    # Solo el dueño (o root) puede cambiarlo: quien cambie la pública leería todo lo que venga después.
    if st.st_mode & 0o022 or st.st_uid not in (os.geteuid(), 0) or parent.st_uid not in (os.geteuid(), 0):
        return RECIPIENTS_INSECURE, none
    # Una carpeta que otros pueden escribir permite cambiar el archivo por otro (sin sticky bit, ni eso).
    if parent.st_mode & 0o002 or (parent.st_mode & 0o020 and not parent.st_mode & stat.S_ISVTX):
        return RECIPIENTS_INSECURE, none
    if st.st_size > MAX_RECIPIENTS_BYTES:
        return RECIPIENTS_INVALID, none
    try:
        # Se lee UNA vez: lo que se revisa es exactamente lo que se usa para sellar.
        with open(path, "rb") as f:
            text = f.read(MAX_RECIPIENTS_BYTES + 1).decode("utf-8")
    except UnicodeDecodeError:
        return RECIPIENTS_INVALID, none
    except OSError:
        return RECIPIENTS_UNREADABLE, none
    if len(text.encode("utf-8")) > MAX_RECIPIENTS_BYTES:
        return RECIPIENTS_INVALID, none
    if any(marker in text.upper() for marker in _PRIVATE_MARKERS):
        return RECIPIENTS_PRIVATE_KEY, none
    keys: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key = _key_material(line)
        if key is None:
            return RECIPIENTS_INVALID, none
        keys.add(key)
    if not keys:
        return RECIPIENTS_EMPTY, none
    if keys & set(server_held_keys() if held_keys is None else held_keys):
        return RECIPIENTS_DECRYPTABLE, none
    if pinned is not None and {recipient_fingerprint(k) for k in keys} - {p.strip().lower() for p in pinned}:
        return RECIPIENTS_NOT_PINNED, none
    if probe and not _probe_seal(age, keys):
        return RECIPIENTS_REJECTED, none
    return None, frozenset(keys)


def check_recipients(path: Path, age_bin: str | None = None, *, held_keys: Iterable[str] | None = None,
                     probe: bool = True, pinned: Iterable[str] | None = None) -> str | None:
    """None si el archivo sirve para sellar; si no, el motivo (corto). held_keys: públicas prohibidas (por omisión
    server_held_keys()); pinned: si se da, cada llave debe tener su huella (recipient_fingerprint) en esta lista
    (vacía = ninguna sirve); probe: además, un sello de prueba con age (hacia las llaves leídas, con -r)."""
    return recipient_keys(path, age_bin, held_keys=held_keys, probe=probe, pinned=pinned)[0]


def _pad(data: bytes, pad: int) -> bytes:
    return data + b" " * (-len(data) % pad)


class SealedLog:
    """Bitácora append-only sellada con age. Segura entre hilos; entre procesos (y entre instancias) cada línea se
    escribe bajo flock del archivo, con O_APPEND. pinned: huellas permitidas de los destinatarios (None = sin
    fijar, como el gateway por stdio)."""

    def __init__(self, path: Path | str, recipients_path: Path | str | None = None, *,
                 age_bin: str | None = None, pad: int = 512, timeout: float = AGE_TIMEOUT_SECONDS,
                 probe_interval: float = PROBE_INTERVAL_SECONDS, pinned: Iterable[str] | None = None):
        self.path = Path(path)
        self.recipients_path = Path(recipients_path) if recipients_path is not None else config.AUDIT_RECIPIENTS
        self.pinned = frozenset(p.strip().lower() for p in pinned) if pinned is not None else None
        self.age_bin = age_bin or config.AGE_BIN
        self.pad = max(1, int(pad))
        self.timeout = timeout
        self.probe_interval = probe_interval
        self.dropped = 0
        self._lock = threading.Lock()
        # (firma del archivo, motivo, llaves revisadas): se sella SOLO hacia esas llaves.
        self._checked: tuple[tuple[int, ...] | None, str | None, frozenset[str]] | None = None
        # Tras un append fallido (age falló, no se pudo escribir…): no disponible hasta que algo salga bien.
        self._failing = False
        self._next_probe = 0.0

    # --- destinatarios ---

    def _reason(self, *, blocking: bool = True) -> str | None:
        """Revalida solo si el archivo (o su carpeta) cambió: si Diego lo instala después de arrancar, se
        empieza a sellar sin reiniciar; si alguien lo vuelve escribible para otros, se deja de sellar.
        blocking=False (en un loop de eventos): sin sello de prueba y sin guardar el resultado; lo completo lo hace
        el siguiente append, que corre en un hilo."""
        signature = _recipients_signature(self.recipients_path)
        checked = self._checked
        if checked is not None and signature is not None and checked[0] == signature:
            return checked[1]
        if not blocking:
            return check_recipients(self.recipients_path, self.age_bin, probe=False, pinned=self.pinned)
        reason, keys = recipient_keys(self.recipients_path, self.age_bin, pinned=self.pinned)
        self._checked = (signature, reason, keys)
        return reason

    def _keys(self) -> frozenset[str]:
        """Las llaves de la última revisión buena (vacío si no la hay). Llamar después de _reason()."""
        checked = self._checked
        return checked[2] if checked is not None and checked[1] is None else frozenset()

    @property
    def reason(self) -> str | None:
        """None si se puede sellar; si no, por qué no (recipients_missing, private_key_in_recipients…). En el hilo
        de un loop de eventos nunca lanza age (ver _reason)."""
        try:
            return self._reason(blocking=not _on_event_loop())
        except Exception:  # noqa: BLE001 - nunca rompe a quien pregunta
            return RECIPIENTS_UNREADABLE

    @property
    def failing(self) -> bool:
        """True si el último intento de sellar falló (y no ha habido uno bueno desde entonces)."""
        return self._failing

    @property
    def available(self) -> bool:
        """True si se puede sellar: destinatarios válidos y, si el último append falló, un sello de prueba bueno.
        En el hilo de un loop de eventos no hay sello de prueba: tras un fallo da False (lo recupera un hilo)."""
        if self.reason is not None:
            return False
        if not self._failing:
            return True
        return False if _on_event_loop() else self._recover()

    def _mark_failed(self) -> None:
        self.dropped += 1
        self._failing = True
        self._next_probe = time.monotonic() + self.probe_interval

    def _recover(self) -> bool:
        """Sello de prueba (sin escribir ningún registro) y apertura del archivo para agregar. Como mucho uno cada
        probe_interval segundos: quien abusa no multiplica el trabajo de age."""
        with self._lock:
            if not self._failing:
                return True
            now = time.monotonic()
            if now < self._next_probe:
                return False
            self._next_probe = now + self.probe_interval
            try:
                if self._reason() is not None or self._seal(b" " * self.pad) is None:
                    return False
                private_dir(self.path.parent)
                fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                os.close(fd)
            except Exception:  # noqa: BLE001 - sigue sin estar disponible
                return False
            self._failing = False
            return True

    # --- escritura ---

    def _seal(self, plaintext: bytes) -> bytes | None:
        """Sella hacia las llaves de la última revisión (nunca relee el archivo: lo revisado es lo que se usa)."""
        args = _age_recipient_args(self._keys())
        if not args:
            return None
        try:
            proc = subprocess.run([self.age_bin, *args], input=plaintext,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=dict(AGE_ENV),
                                  timeout=self.timeout, check=False, close_fds=True)
        except (OSError, subprocess.SubprocessError):
            return None
        if proc.returncode != 0 or not proc.stdout.startswith(AGE_HEADER):
            return None
        return proc.stdout

    def _write(self, line: bytes) -> None:
        """Una línea completa o nada, bajo flock del archivo (el servicio, la CLI y otra instancia escriben al
        mismo): si el write falla o queda corto, se recorta al tamaño de antes. Si la última línea quedó rota (un
        proceso muerto a media escritura), la nueva empieza en una línea propia."""
        private_dir(self.path.parent)
        fd = os.open(self.path, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.EINVAL, "not a regular file")
            if st.st_mode & 0o077:
                os.fchmod(fd, 0o600)
            size = st.st_size
            if size and os.pread(fd, 1, size - 1) != b"\n":
                line = b"\n" + line
            try:
                view = memoryview(line)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise OSError(errno.EIO, "short write")
                    view = view[written:]
            except BaseException:
                with contextlib.suppress(OSError):
                    os.ftruncate(fd, size)
                raise
        finally:
            os.close(fd)  # suelta el flock

    def append(self, record: dict[str, Any]) -> bool:
        """Sella y agrega un registro. True solo si la línea cifrada quedó escrita. Nunca levanta."""
        try:
            data = json.dumps(record, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
        except (TypeError, ValueError):
            with self._lock:
                self.dropped += 1
            return False
        plaintext = _pad(data, self.pad)
        del data
        with self._lock:
            try:
                if self._reason() is not None:
                    self.dropped += 1
                    return False
                sealed = self._seal(plaintext)
                if sealed is None:
                    self._mark_failed()
                    return False
                self._write(f"{MAGIC} {base64.b64encode(sealed).decode('ascii')}\n".encode("ascii"))
                self._failing = False
                return True
            except Exception:  # noqa: BLE001 - la bitácora nunca rompe a quien la llama (ni escribe a stdout)
                self._mark_failed()
                return False


# --- lectura (máquina de Diego) ---

def _decrypt(age_bin: str, identity: bytes, blob: bytes) -> bytes | None:
    """La identidad viaja por un pipe (/dev/fd/N): se lee una sola vez (sirve con `--identity <(op read …)`) y
    nunca toca disco."""
    read_fd, write_fd = os.pipe()
    try:
        try:
            os.write(write_fd, identity)
        finally:
            os.close(write_fd)
        proc = subprocess.run([age_bin, "-d", "-i", f"/dev/fd/{read_fd}"], input=blob, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, env=dict(AGE_ENV), timeout=AGE_TIMEOUT_SECONDS,
                              check=False, pass_fds=(read_fd,))
    except (OSError, subprocess.SubprocessError):
        return None
    finally:
        os.close(read_fd)
    return proc.stdout if proc.returncode == 0 else None


def read_sealed(path: Path | str, identity_path: Path | str, *, age_bin: str | None = None
                ) -> Iterator[dict[str, Any]]:
    """Descifra cada línea con `age -d -i <identidad>` y devuelve sus registros, en orden. Una línea dañada no
    detiene la lectura: sale como {"_corrupt": True, "_line": n, "_reason": "bad_prefix" | "bad_base64" |
    "decrypt_failed" | "bad_json"}."""
    age = age_bin or config.AGE_BIN
    try:
        identity = Path(identity_path).read_bytes()
    except OSError as exc:
        raise SealError(f"cannot read identity {identity_path}: {type(exc).__name__}") from None
    if len(identity) > MAX_IDENTITY_BYTES or not identity.strip():
        raise SealError(f"identity {identity_path} is empty or too large")
    try:
        with open(path, "rb") as f:
            for number, raw in enumerate(f, start=1):
                line = raw.strip()
                if not line:
                    continue
                yield _read_line(age, identity, number, line)
    except OSError as exc:
        raise SealError(f"cannot read {path}: {type(exc).__name__}") from None


def _read_line(age: str, identity: bytes, number: int, line: bytes) -> dict[str, Any]:
    def corrupt(reason: str) -> dict[str, Any]:
        return {"_corrupt": True, "_line": number, "_reason": reason}

    prefix, _, payload = line.partition(b" ")
    if prefix != MAGIC.encode() or not payload or len(line) > MAX_LINE_BYTES:
        return corrupt("bad_prefix")
    try:
        blob = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError):
        return corrupt("bad_base64")
    if not blob.startswith(AGE_HEADER):
        return corrupt("bad_base64")
    plaintext = _decrypt(age, identity, blob)
    if plaintext is None:
        return corrupt("decrypt_failed")
    try:
        record = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return corrupt("bad_json")
    return record if isinstance(record, dict) else corrupt("bad_json")


# --- sellar bitácoras viejas en texto plano ---

def seal_file(src: Path | str, dst: Path | str, *, recipients_path: Path | str | None = None,
              age_bin: str | None = None) -> int:
    """Cifra un archivo completo con age (hacia las llaves revisadas, `-r`) en dst (0600; nunca sobreescribe). Verifica que dst no esté vacío,
    empiece con la cabecera de age y sea más grande que src. NO borra src. Devuelve los bytes de dst."""
    src, dst = Path(src), Path(dst)
    recipients = Path(recipients_path) if recipients_path is not None else config.AUDIT_RECIPIENTS
    age = age_bin or config.AGE_BIN
    reason, keys = recipient_keys(recipients, age)
    if reason is not None:
        raise SealError(f"cannot seal: {reason}")
    try:
        src_fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise SealError(f"cannot open {src}: {type(exc).__name__}") from None
    try:
        src_stat = os.fstat(src_fd)
        if not stat.S_ISREG(src_stat.st_mode):
            raise SealError(f"{src} is not a regular file")
        try:
            dst_fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        except FileExistsError:
            raise SealError(f"{dst} already exists (refusing to overwrite)") from None
        except OSError as exc:
            raise SealError(f"cannot create {dst}: {type(exc).__name__}") from None
        ok = False
        try:
            os.fchmod(dst_fd, 0o600)
            try:
                proc = subprocess.run([age, *_age_recipient_args(keys)], stdin=src_fd, stdout=dst_fd,
                                      stderr=subprocess.DEVNULL, env=dict(AGE_ENV),
                                      timeout=SEAL_FILE_TIMEOUT_SECONDS, check=False)
            except (OSError, subprocess.SubprocessError) as exc:
                raise SealError(f"age failed: {type(exc).__name__}") from None
            if proc.returncode != 0:
                raise SealError(f"age failed (exit {proc.returncode})")
            os.fsync(dst_fd)
            size = os.fstat(dst_fd).st_size
            with open(dst, "rb") as check:
                header = check.read(len(AGE_HEADER))
            if size == 0 or header != AGE_HEADER or size <= src_stat.st_size:
                raise SealError(f"{dst} is not a complete age file")
            ok = True
            return size
        finally:
            os.close(dst_fd)
            if not ok:
                dst.unlink(missing_ok=True)
    finally:
        os.close(src_fd)
