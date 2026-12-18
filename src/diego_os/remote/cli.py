"""CLI del MCP remoto: `python -m diego_os.remote <comando> [--config RUTA]` (o `diego-os-remote`).

- serve: los dos puertos en un proceso (lo corre diego-os-remote.service).
- check-config: valida y muestra lo que se publicaría (namespaces, nombres, puertos, URLs) y por qué no
  arrancaría. Sin secretos; no arranca nada, no crea carpetas, no lee 1Password. Sale 1 si no arrancaría.
- clients: clientes OAuth registrados (prefijo del id, nombre, hosts de redirect, alta, concesiones vivas).
- delete-client ID: borra un cliente (id o prefijo único de ≥8) y revoca sus concesiones.
- revoke-all: revoca todos los códigos y tokens (no los clientes). Funciona con el servicio corriendo.

Las acciones sobre el almacén quedan en la bitácora sellada (si se puede sellar; si no, se hacen igual y se avisa
en stderr: revocar nunca debe fallar por la bitácora).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from ..sealed_log import SealedLog, check_recipients
from . import settings


def _config(args: argparse.Namespace) -> settings.RemoteConfig:
    return settings.load(Path(args.config).expanduser() if args.config else None)


def _store(cfg: settings.RemoteConfig) -> Any:
    from .oauth import Store

    return Store(cfg.oauth_store)


def _audit(cfg: settings.RemoteConfig, event: str, client: str | None = None, reason: str | None = None) -> None:
    from .server import remote_event

    pins = cfg.audit_recipient_sha256
    if not remote_event(SealedLog(cfg.audit_path, cfg.audit_recipients, pinned=pins), event, client, reason=reason):
        print(f"warning: not audited ({check_recipients(cfg.audit_recipients, pinned=pins) or 'seal failed'})",
              file=sys.stderr)


def _serve(args: argparse.Namespace) -> int:
    from .server import serve

    return serve(Path(args.config).expanduser() if args.config else None)


def _check_config(args: argparse.Namespace) -> int:
    from .server import describe, startup_problems

    cfg = _config(args)
    info = describe(cfg)
    problems = startup_problems(cfg)
    state = cfg.state_dir
    lines = [
        f"config:          {info['config']}",
        f"connector URL:   {info['connector_url']}   (paste exactly this in claude.ai)",
        f"public:          {info['listen']}  <- Tailscale Funnel ({info['public_url']})",
        f"approvals:       {info['approvals_listen']}  <- tailscale serve, tailnet only ({info['approval_url']})",
        f"tailnet login:   {info['tailnet_login']}",
        f"approve from:    {', '.join(info['allowed_peers']) or '-'}  (consent.allowed_peers: Diego's devices only)",
        f"state dir:       {state} ({'exists' if state.exists() else 'will be created 0700'})",
        (f"audit log:       {info['audit_log']} (sealed with age to {info['audit_recipients']}: "
        f"{check_recipients(cfg.audit_recipients, pinned=cfg.audit_recipient_sha256) or 'ok'}; "
        f"{len(info['audit_recipient_sha256'])} pinned key(s))"),
        f"gateway config:  {info['gateway_config']}",
        f"namespaces:      {', '.join(info['requested_namespaces']) or '-'}",
    ]
    if info["namespaces_missing_or_disabled"]:
        lines.append(f"  not published (missing or disabled in gateway config): "
                     f"{', '.join(info['namespaces_missing_or_disabled'])}")
    limits = info["rate_limits"]
    lines += [
        (f"rate limits:     {limits['oauth_per_minute_per_client']}/min per OAuth endpoint and client (anonymous "
         f"callers share one window; /register is global), {limits['pending_per_minute']}/min /pending per waiting "
         f"browser, {limits['tool_calls_per_minute_per_client']}/min tool calls per client"),
        f"native tools ({len(info['native_tools'])}): {', '.join(info['native_tools'])}",
        "gateway tools (allowlist; each is verified read-only live before it is listed):",
    ]
    for namespace, names in info["gateway_tools"].items():
        lines.append(f"  {namespace} ({len(names)}): {', '.join(names) or '-'}")
    lines.append("problems: " + ("none" if not problems else ""))
    lines += [f"  - {p}" for p in problems]
    print("\n".join(lines))
    return 1 if problems else 0


def _clients(args: argparse.Namespace) -> int:
    cfg = _config(args)
    if not cfg.oauth_store.exists():
        print("no clients (store does not exist yet)")
        return 0
    clients = _store(cfg).list_clients()
    if not clients:
        print("no clients")
    for c in clients:
        print(f"{c['id']}  {c['created_at']}  grants={c['active_grants']}  "
              f"redirect={','.join(c['redirect_hosts']) or '-'}  name={c['name'] or '-'}")
    return 0


def _delete_client(args: argparse.Namespace) -> int:
    cfg = _config(args)
    if not cfg.oauth_store.exists():
        print("no such client", file=sys.stderr)
        return 1
    try:
        result = _store(cfg).delete_client(args.client_id)
    except ValueError as exc:  # prefijo ambiguo
        print(str(exc), file=sys.stderr)
        return 1
    if result is None:
        print("no such client", file=sys.stderr)
        return 1
    _audit(cfg, "cli.delete_client", result["client"], reason=f"grants={result['grants']}")
    print(f"deleted client {result['client']} (revoked {result['grants']} grants)")
    return 0


def _revoke_all(args: argparse.Namespace) -> int:
    cfg = _config(args)
    if not cfg.oauth_store.exists():
        print("revoked: 0 access tokens, 0 refresh tokens, 0 codes")
        return 0
    counts = _store(cfg).revoke_all()
    _audit(cfg, "cli.revoke_all", reason=f"access={counts['access']},refresh={counts['refresh']},"
                                          f"codes={counts['codes']}")
    print(f"revoked: {counts['access']} access tokens, {counts['refresh']} refresh tokens, {counts['codes']} codes")
    return 0


def main(argv: list[str] | None = None) -> int:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", help="remote.toml (default: $DIEGO_OS_REMOTE_CONFIG or deploy/remote.toml)")
    parser = argparse.ArgumentParser(prog="diego-os-remote",
                                     description="Diego OS remote MCP for claude.ai (read-only, OAuth 2.1)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("serve", parents=[common], help="run the public and approval ports").set_defaults(func=_serve)
    sub.add_parser("check-config", parents=[common],
                   help="validate and show what would be published (no secrets)").set_defaults(func=_check_config)
    sub.add_parser("clients", parents=[common], help="list registered OAuth clients").set_defaults(func=_clients)
    dc = sub.add_parser("delete-client", parents=[common], help="delete a client and revoke its grants")
    dc.add_argument("client_id", help="full id or a unique prefix of at least 8 characters")
    dc.set_defaults(func=_delete_client)
    sub.add_parser("revoke-all", parents=[common],
                   help="revoke every code and token (clients stay)").set_defaults(func=_revoke_all)
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except settings.RemoteConfigError as exc:
        print(f"diego-os-remote {args.command}: invalid config: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - frontera de proceso: solo la clase (y el mensaje de ConfigError)
        from ..gateway import ConfigError

        detail = f": {exc}" if isinstance(exc, ConfigError) else ""
        print(f"diego-os-remote {args.command} failed: {type(exc).__name__}{detail}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
