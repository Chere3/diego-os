"""CLI de Diego OS.

Contrato con Hermes cron (`no_agent: true`): en éxito stdout queda VACÍO; en fallo, una línea
sanitizada en stderr y código 1 (Hermes lo entrega por WhatsApp). Nunca imprime valores ni secretos.
"""

from __future__ import annotations

import argparse
import json
import sys

from . import db
from .adapters import ADAPTERS
from .adapters.cuadra import CuadraError

# Ventana por omisión de cada adaptador (None = todo el historial; diego_money_balances siempre fotografía hoy).
DEFAULT_DAYS = {"fitbit": 7, "diego_money": 120, "tenaz": None, "diego_money_balances": 1, "oralb": 14,
                "kasa_energy": 7, "smart_wake": 30, "bedroom_ops": 30, "hidro": 30, "career_ops": None,
                "linkedin": 14, "whatsapp_bot": 30, "cuadra": None, "uag_canvas": None}


def _confine_readonly_fs(adapter: object) -> None:
    """Precarga secretos de 1Password, apaga op daemon y encierra el FS en lista de solo lectura (sin token de op)."""
    from pathlib import Path

    from . import landlock, secrets

    prefetch = getattr(adapter, "prefetch_secrets", None)
    if callable(prefetch):
        prefetch()
    secrets.go_offline()
    secrets.stop_op_daemon()
    ll = landlock.impl()
    repo_root = str(Path(__file__).resolve().parents[2])
    ll.restrict(ll.Policy(
        read=("/usr", "/etc", "/proc/self", "/dev/urandom", repo_root, "-/home/user/.pyenv/versions/3.12.12"),
        write=("/dev/null",),
    ))


def _run(args: argparse.Namespace) -> int:
    from collections import Counter

    adapter_cls = ADAPTERS[args.source]
    kwargs = {"days": None if args.all else (args.days or DEFAULT_DAYS[args.source])}
    adapter = adapter_cls(**kwargs)
    if args.dry_run:
        if args.confine_fs:
            _confine_readonly_fs(adapter)
        by_type = Counter(event.type for event in adapter.events())
        print(json.dumps({
            "source": args.source, "dry_run": True, "seen": sum(by_type.values()),
            "by_type": dict(sorted(by_type.items())),
        }))
        return 0
    with db.connect("dos_writer") as conn:
        if args.confine_fs:
            _confine_readonly_fs(adapter)
        stats = adapter.run(conn)
    if args.verbose:
        print(json.dumps({
            "source": args.source, "seen": stats.seen, "inserted": stats.inserted,
            "updated": stats.updated, "unchanged": stats.unchanged,
        }))
    return 0


def _migrate(_: argparse.Namespace) -> int:
    with db.connect("dos_owner") as conn:
        applied = db.migrate(conn)
    if applied:
        print("applied: " + ", ".join(applied))
    return 0


def _card(args: argparse.Namespace) -> int:
    from . import card as card_mod

    month = card_mod.Month.parse(args.month) if args.month else card_mod.Month.previous()
    with db.connect("dos_writer") as conn:
        built = card_mod.build(conn, month)
        card_mod.save(conn, built)
        if args.deliver:
            text = card_mod.deliver_once(conn, month)
            if text:
                print(text)
        elif args.print:
            print(built["text"])
    return 0


def _backup(_: argparse.Namespace) -> int:
    from . import backup

    backup.run_daily()
    return 0


def _restore_test(args: argparse.Namespace) -> int:
    from pathlib import Path

    from . import backup

    result = backup.restore_test(Path(args.file) if args.file else None)
    if args.verbose:
        print(json.dumps(result))
    return 0


def _watchdog(_: argparse.Namespace) -> int:
    from . import watchdog

    with db.connect("dos_reader") as conn:
        message = watchdog.check(conn)
    if message:
        print(message)
    return 0


def _brief_context(args: argparse.Namespace) -> int:
    from datetime import date

    from . import brief

    day = date.fromisoformat(args.day) if args.day else None
    with db.connect("dos_reader") as conn:
        print(json.dumps(brief.brief_context(conn, day), ensure_ascii=False, default=str))
    return 0


def _windows(value: str) -> list[int]:
    try:
        windows = [int(part) for part in value.split(",")]
    except ValueError:
        raise argparse.ArgumentTypeError("--window: comma-separated whole days, e.g. 3,7,14") from None
    if not windows or any(not 0 <= w <= 60 for w in windows) or len(set(windows)) != len(windows):
        raise argparse.ArgumentTypeError("--window: distinct whole days between 0 and 60")
    return windows


def _charge_report(args: argparse.Namespace) -> int:
    """En seco (rol dos_reader, transacción de solo lectura): cuántas transacciones de Diego Money quedarían en
    cada estado de la regla de charged_at, por mes, para cada ventana. Solo conteos; no escribe nada."""
    from datetime import date, datetime, timedelta

    from . import charge_dates, config

    until = date.fromisoformat(args.until) if args.until else datetime.now(config.TZ).date()
    since = date.fromisoformat(args.since) if args.since else until - timedelta(days=119)
    with db.connect("dos_reader") as conn:
        report = charge_dates.dry_run_report(conn, since, until, args.window)
    if args.json:
        print(json.dumps(report))
        return 0
    header = f"{'mes':<8}" + "".join(f"{s:>14}" for s in charge_dates.STATUSES) + f"{'total':>8}"
    print(f"charge-report (regla {report['rule']}, en seco) {report['since']} .. {report['until']}")
    for block in report["windows"]:
        print(f"\nventana ±{block['window_days']} días")
        print(header)
        for m in block["months"]:
            print(f"{m['month']:<8}" + "".join(f"{m[s]:>14}" for s in charge_dates.STATUSES) + f"{m['total']:>8}")
        if not block["months"]:
            print("(sin transacciones en el rango)")
    return 0


def _ingest_tenaz(_: argparse.Namespace) -> int:
    from . import tenaz_ingest

    return tenaz_ingest.main()


def _bootstrap(_: argparse.Namespace) -> int:
    from .bootstrap import bootstrap
    bootstrap()
    return 0


def _audit_read(args: argparse.Namespace) -> int:
    """Para la máquina de Diego: descifra una bitácora sellada e imprime un JSON por línea. Las líneas dañadas
    van a stderr (solo número y motivo) y el código de salida es 1 si hubo alguna."""
    from . import sealed_log

    corrupt = 0
    for record in sealed_log.read_sealed(args.file, args.identity):
        if record.get("_corrupt") is True:
            corrupt += 1
            print(f"diego-os audit-read: line {record['_line']} corrupt ({record['_reason']})", file=sys.stderr)
            continue
        print(json.dumps(record, ensure_ascii=False))
    return 1 if corrupt else 0


def _audit_seal(args: argparse.Namespace) -> int:
    """Sella una bitácora vieja en texto plano en FILE.<YYYYmmdd-HHMMSS>.age y, solo si la copia sellada quedó
    verificada y el original no cambió mientras tanto, borra el original con `shred -u`. Imprime solo rutas y
    tamaños."""
    import os
    import subprocess
    from datetime import datetime
    from pathlib import Path

    from . import config, sealed_log

    src = Path(args.file).expanduser().absolute()
    before = os.stat(src, follow_symlinks=False)
    dst = src.with_name(f"{src.name}.{datetime.now(config.TZ).strftime('%Y%m%d-%H%M%S')}.age")
    size = sealed_log.seal_file(src, dst)
    after = os.stat(src, follow_symlinks=False)
    if (before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns):
        dst.unlink(missing_ok=True)
        raise sealed_log.SealError(f"{src} changed while sealing (still being written?); nothing removed")
    print(f"sealed {src} ({before.st_size} bytes) -> {dst} ({size} bytes)")
    proc = subprocess.run([config.SHRED_BIN, "-u", str(src)], stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=300, check=False)
    if proc.returncode != 0 or src.exists():
        raise sealed_log.SealError(f"shred failed (exit {proc.returncode}); plaintext still at {src}")
    print(f"shredded {src}")
    return 0


def _attest(args: argparse.Namespace) -> int:
    from . import attest_money

    return attest_money.run_cli(args)


def _attest_teams(args: argparse.Namespace) -> int:
    from . import attest_teams

    return attest_teams.run_cli(args)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="diego-os")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="corre un adaptador (silencioso si todo sale bien)")
    run.add_argument("source", choices=sorted(ADAPTERS))
    run.add_argument("--days", type=int, default=None, help="ventana en días (ver DEFAULT_DAYS)")
    run.add_argument("--all", action="store_true", help="relee todo el historial de la fuente")
    run.add_argument("--dry-run", action="store_true",
                     help="lee la fuente e imprime solo conteos por tipo sin escribir en Postgres")
    run.add_argument("--confine-fs", action="store_true",
                     help="tras precargar secretos de 1Password, encierra el FS en Landlock de solo lectura")
    run.add_argument("-v", "--verbose", action="store_true", help="imprime conteos (no usar en cron)")
    run.set_defaults(func=_run)
    mig = sub.add_parser("migrate", help="aplica migraciones pendientes (rol dos_owner)")
    mig.set_defaults(func=_migrate)
    card = sub.add_parser("card", help="calcula y guarda la tarjeta mensual (por omisión, el mes anterior)")
    card.add_argument("--month", help="YYYY-MM")
    card.add_argument("--print", action="store_true", help="imprime el texto")
    card.add_argument("--deliver", action="store_true",
                      help="imprime el texto SOLO si ese mes no se había entregado y lo marca (para cron)")
    card.set_defaults(func=_card)
    bk = sub.add_parser("backup", help="respaldo cifrado + prueba de restauración + retención (silencioso)")
    bk.set_defaults(func=_backup)
    rt = sub.add_parser("restore-test", help="restaura un respaldo en un Postgres efímero y compara la huella")
    rt.add_argument("--file", help="ruta del .dump.age (por omisión, el más reciente)")
    rt.add_argument("-v", "--verbose", action="store_true")
    rt.set_defaults(func=_restore_test)
    wd = sub.add_parser("watchdog", help="avisa (stdout) solo si algo dejó de llegar o se resolvió")
    wd.set_defaults(func=_watchdog)
    bc = sub.add_parser("brief-context", help="JSON longitudinal (sueño, actividad, gasto) para los briefs de Hermes")
    bc.add_argument("--day", help="YYYY-MM-DD (por omisión, hoy)")
    bc.set_defaults(func=_brief_context)
    it = sub.add_parser("ingest-tenaz", help="comando forzado SSH: recibe tenaz-export/1 por stdin (OK/ERR)")
    it.set_defaults(func=_ingest_tenaz)
    boot = sub.add_parser("bootstrap", help="crea roles y base en el Postgres de producción (idempotente)")
    boot.set_defaults(func=_bootstrap)
    ar = sub.add_parser("audit-read", help="descifra una bitácora sellada (dos-sealed-v1) con tu llave privada")
    ar.add_argument("file", help="bitácora .sealed")
    ar.add_argument("--identity", required=True,
                    help="identidad age o llave ssh privada (p. ej. <(op read …) desde tu bóveda personal)")
    ar.set_defaults(func=_audit_read)
    ase = sub.add_parser("audit-seal", help="sella una bitácora vieja en texto plano y la borra con shred -u")
    ase.add_argument("file", help="bitácora en texto plano (se crea FILE.<fecha>.age)")
    ase.set_defaults(func=_audit_seal)
    cr = sub.add_parser("charge-report",
                        help="en seco: cuántas transacciones tendrían charged_at, por mes y estado (solo conteos)")
    cr.add_argument("--window", type=_windows, default=[3, 7, 14], help="ventanas en días, p. ej. 3,7,14")
    cr.add_argument("--since", help="YYYY-MM-DD (por omisión, until − 119 días)")
    cr.add_argument("--until", help="YYYY-MM-DD (por omisión, hoy)")
    cr.add_argument("--json", action="store_true", help="imprime JSON en vez de la tabla")
    cr.set_defaults(func=_charge_report)
    at = sub.add_parser("attest", help="verificación fuera de banda de solo lectura (escribe su archivo de atestación)")
    at_sub = at.add_subparsers(dest="target", required=True)
    atm = at_sub.add_parser("money", help="Diego Money: binding, token_scope y database (ver attest_money.py)")
    atm.add_argument("--print", action="store_true", help="imprime el documento (sin secretos)")
    atm.add_argument("--output", help="ruta del archivo (por omisión, ~/.local/state/diego-os/attest/money.json)")
    atm.add_argument("--app-container", help="contenedor de la app (fase 2: diego-money-mcp-ro)")
    atm.add_argument("--mysql-container", help="contenedor de MySQL")
    atm.add_argument("--compose", help="compose con el digest fijado (compose.private.yml)")
    atm.add_argument("--gateway-config", help="gateway.toml (por omisión, el del gateway)")
    atm.set_defaults(func=_attest)
    att = at_sub.add_parser("teams", help="Microsoft Teams proxy RO: binding, proxy_policy y child_sandbox")
    att.add_argument("--print", action="store_true", help="imprime el documento (sin secretos)")
    att.add_argument("--output", help="ruta del archivo (por omisión, ~/.local/state/diego-os/attest/teams.json)")
    att.add_argument("--service", help="unit systemd de usuario (por omisión, teams-mcp-ro.service)")
    att.add_argument("--proxy-script", help="ruta de deploy/teams-ro/server.py")
    att.add_argument("--node", help="ruta del binario de Node fijado")
    att.add_argument("--entry", help="ruta de msteams-mcp/dist/index.js")
    att.add_argument("--gateway-config", help="gateway.toml (por omisión, el del gateway)")
    att.set_defaults(func=_attest_teams)
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except Exception as exc:  # noqa: BLE001 - frontera de proceso: mensaje sanitizado
        target = getattr(args, "source", None) or getattr(args, "target", None) or args.command
        # Mensajes seguros (sin secretos ni contenido): BackupError, SealError, AttestError (solo motivos y rutas)
        # y CuadraError (motivos, conteos y rutas; nunca valores del libro de cuadra).
        safe = type(exc).__name__ in ("BackupError", "SealError", "AttestError") or isinstance(exc, CuadraError)
        detail = str(exc) if safe else ""
        print(f"Diego OS {args.command} {target} failed: {type(exc).__name__}" + (f" ({detail})" if detail else ""),
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
