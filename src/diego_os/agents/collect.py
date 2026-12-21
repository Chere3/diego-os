"""The collector: the only process that reads credentials and raw agent logs. Writes two sanitized snapshots.

Run by a systemd timer (deploy/systemd-user/diego-os-agents-collect.*) in a sandbox. Silent on success; on failure one
line `Diego OS agents collect failed: <Class>` on stderr and exit 1. Never prints a value.

Stages are independent: a provider that cannot be read, a T3 database that is locked or GitHub being down only marks that
part of the snapshot with a status word. The snapshot is always written, so a dashboard shows "claude: credential_expired"
instead of a stale picture that looks fine. Every snapshot carries `generated_at`; readers treat an old one as stale.
"""

from __future__ import annotations

import fcntl
import json
import os
import time
import tomllib
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .. import config
from . import aggregate, hermes, limits, pricing, repos, scan, settings, t3
from .projects_map import ProjectResolver

CONFIG_FILE = Path(os.environ.get("DIEGO_OS_AGENTS_CONFIG", settings.HOME / ".config" / "diego-os" / "agents.toml"))


def load_config(path: Path | None = None) -> dict[str, Any]:
    try:
        raw = (path or CONFIG_FILE).read_bytes()
    except OSError:
        return {}
    try:
        doc = tomllib.loads(raw.decode())
    except (ValueError, UnicodeDecodeError):
        return {}
    return doc if isinstance(doc, dict) else {}


def write_snapshot(path: Path, doc: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, separators=(",", ":"), allow_nan=False)
    os.replace(tmp, path)


def mint_credentials(path: Path | None = None) -> list[str]:
    """Write ONLY the fields the collector needs to a 0600 file in the runtime tmpfs. Returns what was minted."""
    target = path or settings.MINIMIZED_CREDENTIALS
    creds = limits.extract_credentials()
    token = os.environ.get("DIEGO_OS_GITHUB_TOKEN", "")
    cred_dir = os.environ.get("CREDENTIALS_DIRECTORY", "")
    if not token and cred_dir:  # systemd ImportCredential=: encrypted at rest, optional
        try:
            token = (Path(cred_dir) / "diego-os.github-token").read_text(encoding="utf-8").strip()
        except OSError:
            token = ""
    if not token and settings.OP_REF_GITHUB_TOKEN:
        from ..secrets import SecretUnavailable, op_read
        try:
            token = op_read(settings.OP_REF_GITHUB_TOKEN)
        except SecretUnavailable:
            token = ""
    if token:
        creds["github"] = {"token": token.strip()}
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = target.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(creds, fh)
    os.replace(tmp, target)
    return sorted(creds)


def _samples_path() -> Path:
    return settings.CACHE_DIR / "limit-samples.json"


def _load_samples() -> dict[str, list[list[float]]]:
    try:
        doc = json.loads(_samples_path().read_text())
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


def _record_samples(samples: dict[str, list[list[float]]], limit: dict[str, Any], now: float) -> None:
    for w in limit.get("windows", []):
        key = f"{limit['provider']}:{w['id']}"
        series = samples.setdefault(key, [])
        if not series or series[-1][1] != w["used_percent"] or now - series[-1][0] >= 1800:
            series.append([round(now), w["used_percent"]])
        del series[:-1500]
        cutoff = now - 8 * 86400
        while series and series[0][0] < cutoff:
            series.pop(0)


def collect_limits(creds: dict[str, dict[str, Any]], now: float, prior: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    prior_limits = prior.get("limits", {}) if isinstance(prior, dict) else {}
    samples = _load_samples()
    for provider, fetch in (("claude", limits.claude_limits), ("codex", limits.codex_limits)):
        old = prior_limits.get(provider)
        if isinstance(old, dict) and old.get("status") == "ok" and old.get("source") == "oauth":
            fetched = limits._epoch(old.get("fetched_at"))
            if fetched and now - fetched < settings.LIMITS_TTL_SECONDS:
                # Within the TTL reuse the last answer (the timer may run more often than the providers like).
                result[provider] = old
                continue
        res = fetch(creds.get(provider), now=now)
        if res["status"] != "ok" and provider == "claude":
            fallback = limits.claude_limits_from_t3(now=now)
            if fallback:
                fallback["oauth_status"] = res["status"]
                fallback["plan"] = res.get("plan")
                res = fallback
        result[provider] = res
    for res in result.values():
        if res.get("status") == "ok":
            _record_samples(samples, res, now)
            for w in res["windows"]:
                limits.annotate({"windows": [w]}, samples.get(f"{res['provider']}:{w['id']}"), now=now)
    try:
        save = _samples_path()
        save.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = save.with_suffix(".tmp")
        tmp.write_text(json.dumps(samples, separators=(",", ":")))
        tmp.replace(save)
    except OSError:
        pass
    return result


def _limits_daily(lims: dict[str, Any], today: str, since_day: str) -> dict[str, dict[str, float]]:
    """The highest used % each window reached per local day (kept in the cache: a window's value is instantaneous)."""
    path = settings.CACHE_DIR / "limits-daily.json"
    try:
        days = json.loads(path.read_text())
        if not isinstance(days, dict):
            days = {}
    except (OSError, ValueError):
        days = {}
    slot = days.setdefault(today, {})
    for res in lims.values():
        if res.get("status") != "ok":
            continue
        for w in res["windows"]:
            key = f"{res['provider']}:{w['id']}"
            slot[key] = max(slot.get(key, 0.0), w["used_percent"])
    days = {d: v for d, v in days.items() if d >= since_day}
    repos.save_json_private(path, days)
    return days


def collect_usage(now: datetime, resolver: ProjectResolver, prior: dict[str, Any], creds: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    tz = config.TZ
    stages: dict[str, Any] = {}
    prices = pricing.PriceBook.load()
    stages["prices_refresh"] = pricing.refresh_cache()
    if stages["prices_refresh"] == "downloaded":
        prices = pricing.PriceBook.load()
    records, stats = scan.scan_all()
    now_ms = int(now.timestamp() * 1000)
    agg = aggregate.aggregate(records, prices, resolver, tz, now_ms=now_ms)
    since_day = (now.astimezone(tz).date() - timedelta(days=settings.RETENTION_DAYS)).isoformat()
    ledger_path = settings.CACHE_DIR / "hermes-ledger.json"
    ledger = hermes.load_ledger(ledger_path)
    # Each stage is independent: a bad value in Hermes' or T3's files marks that stage, never the whole snapshot.
    try:
        stages["hermes"] = hermes.observe(ledger, tz, prices, now=now)
        hermes.prune(ledger, since_day=since_day)
        hermes.save_ledger(ledger_path, ledger)
        hermes_rows = hermes.rows(ledger, since_day=since_day)
    except Exception as exc:  # noqa: BLE001 - class only
        stages["hermes"] = f"error:{type(exc).__name__}"
        hermes_rows = []
    daily = [*agg["daily"], *hermes_rows]
    try:
        buckets = t3.read_usage_buckets()
        daily = t3.backfill(daily, [b for b in buckets if b["provider"] != "hermes"], since_day=since_day)
        stages["t3_buckets"] = {"rows": len(buckets), "backfilled": sum(1 for r in daily if r["surface"] == "t3-history")}
    except Exception as exc:  # noqa: BLE001
        stages["t3_buckets"] = f"error:{type(exc).__name__}"
    lims = collect_limits(creds, now.timestamp(), prior)
    plans = settings.PLAN_PRICE_USD
    return {
        "schema": settings.SCHEMA, "kind": "usage", "generated_at": now.astimezone(UTC).isoformat(timespec="seconds"),
        "host": os.uname().nodename, "tz": str(tz),
        "collector": {"version": settings.COLLECTOR_VERSION, "ms": int((time.monotonic() - started) * 1000),
                      "scan": {"files": stats.files_seen, "read": stats.files_read, "records": stats.records,
                               "malformed": stats.malformed, "ms": stats.ms}, "stages": stages},
        "pricing": {"source": prices.source, "unpriced_models": agg["unpriced_models"],
                    "note": "API-equivalent: what these tokens cost at list prices. Subscriptions are flat; not a bill."},
        "plans": plans, "limits_daily": _limits_daily(lims, now.astimezone(tz).date().isoformat(), since_day),
        "hermes_baseline": hermes.baseline(ledger), "limits": lims, "daily": daily, "hourly": agg["hourly"], "sessions": agg["sessions"],
    }


def collect_projects(now: datetime, resolver: ProjectResolver, usage: dict[str, Any], creds: dict[str, Any],
                     cfg: dict[str, Any], t3_roots: list[tuple[str, str]]) -> dict[str, Any]:
    started = time.monotonic()
    tz = config.TZ
    t3_state = t3.read_state(lambda root: resolver.resolve(root), now=now)
    extra = [Path(root) for root, _ in t3_roots]
    found = repos.discover(extra=extra)
    git: dict[str, dict[str, Any]] = {}
    for path in found:
        git[resolver.resolve(str(path))] = {"path_name": path.name, **repos.git_info(path, tz, now=now)}
    # GitHub: only repos owned by the token's user (or listed owners). Others are git-only (third-party clones).
    gh_cache_path = settings.CACHE_DIR / "github.json"
    gh_cache = repos.load_github_cache(gh_cache_path)
    token = (creds.get("github") or {}).get("token") or os.environ.get("DIEGO_OS_GITHUB_TOKEN")
    gh: dict[str, Any]
    if not token:
        # No token: serve NO cached repos (a frozen CI result would keep raising alerts) but keep the login, which the
        # "owned" decision needs.
        gh = {"status": "no_token", "repos": {}, "fetched_at": None, "login": gh_cache.get("login")}
    elif repos.fresh(gh_cache, time.time()):
        gh = gh_cache
    else:
        owners = {o for o in cfg.get("github_owners", []) if isinstance(o, str)}
        slugs = sorted({g["remote"] for g in git.values() if g.get("remote")})
        gh = repos.github_overview(token, slugs, gh_cache, now=time.time(), owners=owners)
        repos.save_json_private(gh_cache_path, gh)
    # Third-party text: an upstream clone's commit subject/author never enters a snapshot (Hermes would read it).
    login = gh.get("login")
    for g in git.values():
        remote = g.get("remote")
        owned = not remote or (login is not None and remote.split("/")[0].lower() == str(login).lower())
        if not owned and isinstance(g.get("last_commit"), dict):
            g["last_commit"] = {k: v for k, v in g["last_commit"].items() if k in ("sha", "ts")}
    cutoff7 = (now.astimezone(tz).date() - timedelta(days=6)).isoformat()
    cutoff30 = (now.astimezone(tz).date() - timedelta(days=29)).isoformat()
    spend: dict[str, dict[str, Any]] = defaultdict(lambda: {"cost_7d": 0.0, "cost_30d": 0.0, "tokens_7d": 0,
                                                          "messages_7d": 0, "by_day": defaultdict(float),
                                                          "models": defaultdict(float)})
    for r in usage["daily"]:
        s = spend[r["project"]]
        tok = r["in"] + r["cw5"] + r["cw1"] + r["cr"] + r["out"]
        if r["day"] >= cutoff30:
            s["cost_30d"] += r["cost"]
            s["by_day"][r["day"]] += r["cost"]
        if r["day"] >= cutoff7:
            s["cost_7d"] += r["cost"]
            s["tokens_7d"] += tok
            s["messages_7d"] += r["messages"]
            s["models"][r["model"]] += r["cost"]
    hidden = {"unattributed", "unknown"}
    names = sorted((set(git) | set(t3_state.get("per_project", {})) | {n for n in spend if spend[n]["cost_30d"] > 0}) - hidden)
    projects = []
    gh_repos = gh.get("repos", {})
    for name in names:
        g = git.get(name)
        slug = (g or {}).get("remote")
        s = spend.get(name)
        projects.append({
            "name": name, "kind": "repo" if g else "workspace", "git": g,
            "github": gh_repos.get(slug) if slug else None,
            "t3": (t3_state.get("per_project") or {}).get(name),
            "agents": None if s is None else {
                "cost_7d": round(s["cost_7d"], 2), "cost_30d": round(s["cost_30d"], 2), "tokens_7d": s["tokens_7d"],
                "messages_7d": s["messages_7d"], "cost_by_day": {d: round(v, 2) for d, v in sorted(s["by_day"].items())},
                "models": {m: round(v, 2) for m, v in sorted(s["models"].items(), key=lambda kv: -kv[1])[:4]}},
        })
    return {
        "schema": settings.SCHEMA, "kind": "projects", "generated_at": now.astimezone(UTC).isoformat(timespec="seconds"),
        "host": os.uname().nodename, "tz": str(tz),
        "collector": {"version": settings.COLLECTOR_VERSION, "ms": int((time.monotonic() - started) * 1000),
                      "stages": {"git": len(git), "github": gh.get("status"), "t3": t3_state.get("status")}},
        "github": {"status": gh.get("status"), "fetched_at": gh.get("fetched_at"), "login": gh.get("login"),
                   "awaiting_review": gh.get("awaiting_review", [])},
        "t3": {k: v for k, v in t3_state.items() if k not in ("per_project",)},
        "projects": projects,
    }


def run(*, credentials: Path | None = None, now: datetime | None = None) -> None:
    now = now or datetime.now(UTC)
    settings.CACHE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock = open(settings.CACHE_DIR / "collect.lock", "a+")  # noqa: SIM115 - held for the process lifetime
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return                                   # another run is in progress
    cfg = load_config()
    creds = limits.read_credentials(credentials)
    t3_roots = t3.read_projects()
    aliases = {k: v for k, v in (cfg.get("project_aliases") or {}).items() if isinstance(k, str) and isinstance(v, str)}
    resolver = ProjectResolver(str(settings.HOME), t3_roots, aliases)
    try:
        prior = json.loads(settings.USAGE_SNAPSHOT.read_text())
    except (OSError, ValueError):
        prior = {}
    usage = collect_usage(now, resolver, prior, creds)
    write_snapshot(settings.USAGE_SNAPSHOT, usage)
    projects = collect_projects(now, resolver, usage, creds, cfg, t3_roots)
    write_snapshot(settings.PROJECTS_SNAPSHOT, projects)
