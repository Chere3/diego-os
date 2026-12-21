"""Diego OS CLI.

Contract with Hermes cron (`no_agent: true`): on success stdout stays EMPTY; on failure, one sanitized
line on stderr and exit code 1 (Hermes delivers it over WhatsApp). Never prints values or secrets.
"""

from __future__ import annotations

import argparse
import json
import sys

from . import db
from .adapters import ADAPTERS
from .adapters.cuadra import CuadraError
from .secrets import SecretUnavailable

# Default window per adapter (None = full history; diego_money_balances always snapshots today).
DEFAULT_DAYS = {"fitbit": 7, "diego_money": 120, "tenaz": None, "diego_money_balances": 1, "oralb": 14,
                "kasa_energy": 7, "smart_wake": 30, "bedroom_ops": 30, "hidro": 30, "career_ops": None,
                "linkedin": 14, "whatsapp_bot": 30, "cuadra": None, "uag_canvas": None, "tivra": 3, "agents": 3}


def _confine_readonly_fs(adapter: object) -> None:
    """Prefetch 1Password secrets, stop the op daemon and confine the FS to a read-only list (no op token)."""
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
        message = watchdog.check(conn, extra=watchdog.extra_problems)
    if message:
        print(message)
    return 0


def _secrets(args: argparse.Namespace) -> int:
    from . import secrets

    if args.action == "clear-cache":
        removed = secrets.clear_shared_cache()
        if args.verbose:
            print(json.dumps({"removed": removed}))
        return 0
    print(json.dumps(secrets.report(probe=args.probe, ratelimit=True if args.ratelimit else None),
                     ensure_ascii=False, indent=1))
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
    """Dry run (dos_reader role, read-only transaction): how many Diego Money transactions would end up in each
    status of the charged_at rule, per month, for each window. Counts only; writes nothing."""
    from datetime import date, datetime, timedelta

    from . import charge_dates, config

    until = date.fromisoformat(args.until) if args.until else datetime.now(config.TZ).date()
    since = date.fromisoformat(args.since) if args.since else until - timedelta(days=119)
    with db.connect("dos_reader") as conn:
        report = charge_dates.dry_run_report(conn, since, until, args.window)
    if args.json:
        print(json.dumps(report))
        return 0
    header = f"{'month':<8}" + "".join(f"{s:>14}" for s in charge_dates.STATUSES) + f"{'total':>8}"
    print(f"charge-report (rule {report['rule']}, dry run) {report['since']} .. {report['until']}")
    for block in report["windows"]:
        print(f"\nwindow ±{block['window_days']} days")
        print(header)
        for m in block["months"]:
            print(f"{m['month']:<8}" + "".join(f"{m[s]:>14}" for s in charge_dates.STATUSES) + f"{m['total']:>8}")
        if not block["months"]:
            print("(no transactions in range)")
    return 0


def _ingest_tenaz(_: argparse.Namespace) -> int:
    from . import tenaz_ingest

    return tenaz_ingest.main()


def _bootstrap(_: argparse.Namespace) -> int:
    from .bootstrap import bootstrap
    bootstrap()
    return 0


def _audit_read(args: argparse.Namespace) -> int:
    """For Diego's machine: decrypt a sealed log and print one JSON per line. Damaged lines go to stderr (line
    number and reason only) and the exit code is 1 if there was any."""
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
    """Seal an old plaintext log into FILE.<YYYYmmdd-HHMMSS>.age and, only if the sealed copy was verified and
    the original did not change meanwhile, delete the original with `shred -u`. Prints only paths and sizes."""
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


def _mac_snapshot(args: argparse.Namespace) -> int:
    from . import mac_snapshot

    print(json.dumps(mac_snapshot.snapshot()))
    return 0


def _smartlife_snapshot(args: argparse.Namespace) -> int:
    from .gateway import smartlife

    return smartlife.run_cli(args.python, args.script, args.dir, args.timeout, verbose=args.verbose)


def main(argv: list[str] | None = None) -> int:
    args_in = sys.argv[1:] if argv is None else argv
    if args_in[:1] == ["agents"]:       # the agents collector has its own parser and never loads the database layer
        from .agents import cli as agents_cli
        return agents_cli.main(args_in[1:])
    # Short commands (adapters, brief-context, attest, watchdog…): shared in-RAM secret cache (secret_cache.py),
    # so each run doesn't spend the 1Password daily limit. Never the backup key.
    from . import secrets

    secrets.use_shared_cache()
    parser = argparse.ArgumentParser(prog="diego-os")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="run an adapter (silent if all goes well)")
    run.add_argument("source", choices=sorted(ADAPTERS))
    run.add_argument("--days", type=int, default=None, help="window in days (see DEFAULT_DAYS)")
    run.add_argument("--all", action="store_true", help="re-read the source's full history")
    run.add_argument("--dry-run", action="store_true",
                     help="read the source and print only counts per type, without writing to Postgres")
    run.add_argument("--confine-fs", action="store_true",
                     help="after prefetching 1Password secrets, confine the FS with read-only Landlock")
    run.add_argument("-v", "--verbose", action="store_true", help="print counts (do not use in cron)")
    run.set_defaults(func=_run)
    mig = sub.add_parser("migrate", help="apply pending migrations (dos_owner role)")
    mig.set_defaults(func=_migrate)
    card = sub.add_parser("card", help="compute and save the monthly card (default: the previous month)")
    card.add_argument("--month", help="YYYY-MM")
    card.add_argument("--print", action="store_true", help="print the text")
    card.add_argument("--deliver", action="store_true",
                      help="print the text ONLY if that month was not delivered yet, and mark it (for cron)")
    card.set_defaults(func=_card)
    bk = sub.add_parser("backup", help="encrypted backup + restore test + retention (silent)")
    bk.set_defaults(func=_backup)
    rt = sub.add_parser("restore-test", help="restore a backup into a throwaway Postgres and compare the fingerprint")
    rt.add_argument("--file", help="path of the .dump.age (default: the most recent)")
    rt.add_argument("-v", "--verbose", action="store_true")
    rt.set_defaults(func=_restore_test)
    wd = sub.add_parser("watchdog", help="alert (stdout) only if something stopped arriving or recovered")
    wd.set_defaults(func=_watchdog)
    sec = sub.add_parser("secrets", help="1Password backend in use, failures, cache and daily limit (no values)")
    sec.add_argument("action", choices=("status", "clear-cache"),
                     help="status: status JSON; clear-cache: clear the shared in-RAM cache (after rotating)")
    sec.add_argument("--probe", action="store_true", help="read dos_reader ONLY through Connect and report ok or the failure")
    sec.add_argument("--ratelimit", action="store_true", help="always include `op service-account ratelimit`")
    sec.add_argument("-v", "--verbose", action="store_true", help="clear-cache: print how many were removed")
    sec.set_defaults(func=_secrets)
    bc = sub.add_parser("brief-context", help="longitudinal JSON (sleep, activity, spending) for the Hermes briefs")
    bc.add_argument("--day", help="YYYY-MM-DD (default: today)")
    bc.set_defaults(func=_brief_context)
    it = sub.add_parser("ingest-tenaz", help="SSH forced command: receives tenaz-export/1 on stdin (OK/ERR)")
    it.set_defaults(func=_ingest_tenaz)
    boot = sub.add_parser("bootstrap", help="create roles and database in the production Postgres (idempotent)")
    boot.set_defaults(func=_bootstrap)
    ar = sub.add_parser("audit-read", help="decrypt a sealed log (dos-sealed-v1) with your private key")
    ar.add_argument("file", help=".sealed log")
    ar.add_argument("--identity", required=True,
                    help="age identity or private ssh key (e.g. <(op read …) from your personal vault)")
    ar.set_defaults(func=_audit_read)
    ase = sub.add_parser("audit-seal", help="seal an old plaintext log and delete it with shred -u")
    ase.add_argument("file", help="plaintext log (FILE.<date>.age is created)")
    ase.set_defaults(func=_audit_seal)
    cr = sub.add_parser("charge-report",
                        help="dry run: how many transactions would get charged_at, per month and status (counts only)")
    cr.add_argument("--window", type=_windows, default=[3, 7, 14], help="windows in days, e.g. 3,7,14")
    cr.add_argument("--since", help="YYYY-MM-DD (default: until − 119 days)")
    cr.add_argument("--until", help="YYYY-MM-DD (default: today)")
    cr.add_argument("--json", action="store_true", help="print JSON instead of the table")
    cr.set_defaults(func=_charge_report)
    at = sub.add_parser("attest", help="read-only out-of-band verification (writes its attestation file)")
    at_sub = at.add_subparsers(dest="target", required=True)
    atm = at_sub.add_parser("money", help="Diego Money: binding, token_scope and database (see attest_money.py)")
    atm.add_argument("--print", action="store_true", help="print the document (no secrets)")
    atm.add_argument("--output", help="file path (default: ~/.local/state/diego-os/attest/money.json)")
    atm.add_argument("--app-container", help="app container (phase 2: diego-money-mcp-ro)")
    atm.add_argument("--mysql-container", help="MySQL container")
    atm.add_argument("--compose", help="compose file with the pinned digest (compose.private.yml)")
    atm.add_argument("--gateway-config", help="gateway.toml (default: the gateway's)")
    atm.set_defaults(func=_attest)
    att = at_sub.add_parser("teams", help="Microsoft Teams RO proxy: binding, proxy_policy and child_sandbox")
    att.add_argument("--print", action="store_true", help="print the document (no secrets)")
    att.add_argument("--output", help="file path (default: ~/.local/state/diego-os/attest/teams.json)")
    att.add_argument("--service", help="systemd user unit (default: teams-mcp-ro.service)")
    att.add_argument("--proxy-script", help="path of deploy/teams-ro/server.py")
    att.add_argument("--node", help="path of the pinned Node binary")
    att.add_argument("--entry", help="path of msteams-mcp/dist/index.js")
    att.add_argument("--gateway-config", help="gateway.toml (default: the gateway's)")
    att.set_defaults(func=_attest_teams)
    sl = sub.add_parser("smartlife-snapshot",
                        help="run devices.py list and write the Smart Life snapshot (the gateway reads it)")
    sl.add_argument("--python", help="python with tuya_sharing (default: the ~/proyectos/smartlife venv)")
    sl.add_argument("--script", help="devices.py (default: ~/proyectos/smartlife/devices.py)")
    sl.add_argument("--dir", help="snapshot folder (default: /srv/diego-os/smartlife)")
    sl.add_argument("--timeout", type=float, default=60.0, help="devices.py time limit in seconds")
    sl.add_argument("-v", "--verbose", action="store_true", help="print a summary (no device data)")
    sl.set_defaults(func=_smartlife_snapshot)
    ms = sub.add_parser("mac-snapshot", help="snapshot of web/ and deploy/mac on the mac-app branch (the Mac app pulls it)")
    ms.set_defaults(func=_mac_snapshot)
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except Exception as exc:  # noqa: BLE001 - process boundary: sanitized message
        target = getattr(args, "source", None) or getattr(args, "target", None) or args.command
        # SecretUnavailable only names backends and failure classes (rate_limited, unreachable…), never the value.
        secret_detail = str(exc) if isinstance(exc, SecretUnavailable) else ""
        # Safe messages (no secrets or content): BackupError, SealError, AttestError (reasons and paths only)
        # and CuadraError (reasons, counts and paths; never values from the cuadra workbook).
        safe = type(exc).__name__ in ("BackupError", "SealError", "AttestError", "SnapshotError") or isinstance(exc, CuadraError)
        detail = str(exc) if safe else ""
        detail = detail or secret_detail
        print(f"Diego OS {args.command} {target} failed: {type(exc).__name__}" + (f" ({detail})" if detail else ""),
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
