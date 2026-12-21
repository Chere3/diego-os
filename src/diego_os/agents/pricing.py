"""API list prices per model (LiteLLM's public price table) -> "API-equivalent cost" of a token count.

This is what the same tokens would cost at API list prices. A subscription is flat, so it is NOT a bill; the dashboard
labels it "API-equivalent value". A model with no known price keeps its tokens and is reported as unpriced (cost None):
an unknown price is a gap, never zero.

Price source, newest wins: DIEGO_OS_AGENTS_CACHE/litellm-prices.json (downloaded at most daily by the collector) or the
file T3 Code already keeps (~/.t3/userdata/usage-model-rates.json, same table). A tiny built-in table covers the case
where neither exists.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import settings

_TIER = re.compile(r"^(?P<base>.+?)_above_(?P<n>\d+)k_tokens$")
_DATE_SUFFIX = re.compile(r"-(?:\d{4}-\d{2}-\d{2}|\d{8})$")

# Per-token USD. Only used when no table file is readable.
BUILTIN: dict[str, dict[str, float]] = {
    "claude-opus-5-5": {"input_cost_per_token": 4e-6, "output_cost_per_token": 2e-5,
                        "cache_read_input_token_cost": 2e-7, "cache_creation_input_token_cost": 5e-6,
                        "cache_creation_input_token_cost_above_1hr": 8e-6},
    "claude-sonnet-5-5": {"input_cost_per_token": 2e-6, "output_cost_per_token": 1e-5,
                          "cache_read_input_token_cost": 1e-7, "cache_creation_input_token_cost": 2.5e-6,
                          "cache_creation_input_token_cost_above_1hr": 4e-6},
    "claude-haiku-5-5": {"input_cost_per_token": 1e-7, "output_cost_per_token": 5e-7,
                         "cache_read_input_token_cost": 1e-8, "cache_creation_input_token_cost": 1.25e-7,
                         "cache_creation_input_token_cost_above_1hr": 2e-7},
    "gpt-5.5": {"input_cost_per_token": 5e-6, "output_cost_per_token": 3e-5,
                "cache_read_input_token_cost": 5e-7},
}


@dataclass(frozen=True)
class Tokens:
    input: int = 0            # uncached input
    cache_write_5m: int = 0
    cache_write_1h: int = 0
    cache_read: int = 0
    output: int = 0           # includes reasoning

    @property
    def context(self) -> int:
        return self.input + self.cache_write_5m + self.cache_write_1h + self.cache_read


class PriceBook:
    def __init__(self, table: dict[str, dict[str, Any]], source: str, as_of: float | None = None):
        self.table = table
        self.source = source
        self.as_of = as_of
        self._memo: dict[str, dict[str, Any] | None] = {}
        self._tiers: dict[tuple[int, str], tuple[float | None, list[tuple[int, float]]]] = {}

    @classmethod
    def load(cls, cache_dir: Path | None = None, t3_rates: Path | None = None) -> PriceBook:
        candidates = [((cache_dir or settings.CACHE_DIR) / "litellm-prices.json", "litellm-cache"),
                      (t3_rates or settings.T3_RATES, "t3-litellm")]
        best: tuple[float, dict, str] | None = None
        for path, label in candidates:
            try:
                doc = json.loads(path.read_text())
                table = doc.get("document", doc) if isinstance(doc, dict) else None
                if not isinstance(table, dict) or len(table) < 100:
                    continue
                stamp = path.stat().st_mtime
            except (OSError, ValueError):
                continue
            if best is None or stamp > best[0]:
                best = (stamp, table, label)
        if best is None:
            return cls(BUILTIN, "builtin")
        return cls(best[1], best[2], best[0])

    def lookup(self, model: str) -> dict[str, Any] | None:
        if model in self._memo:
            return self._memo[model]
        found: dict[str, Any] | None = None
        for name in (model, _DATE_SUFFIX.sub("", model), model.removeprefix("anthropic/"), model.removeprefix("openai/")):
            row = self.table.get(name)
            if isinstance(row, dict) and "input_cost_per_token" in row:
                found = row
                break
        self._memo[model] = found
        return found

    def _rate(self, row: dict[str, Any], key: str, context: int) -> float | None:
        """Per-token rate for `key`, using the highest `_above_<N>k_tokens` tier the context passes."""
        memo_key = (id(row), key)
        entry = self._tiers.get(memo_key)
        if entry is None:
            tiers = sorted((int(m["n"]) * 1000, float(v)) for k, v in row.items()
                           if (m := _TIER.match(k)) and m["base"] == key and isinstance(v, (int, float)))
            base = row.get(key)
            entry = self._tiers[memo_key] = (float(base) if isinstance(base, (int, float)) else None, tiers)
        rate, tiers = entry
        for threshold, value in tiers:
            if context > threshold:
                rate = value
        return rate

    def cost(self, model: str, t: Tokens) -> float | None:
        """USD, or None if the model has no price (or lacks a rate the tokens need)."""
        row = self.lookup(model)
        if row is None:
            return None
        ctx = t.context
        in_r = self._rate(row, "input_cost_per_token", ctx)
        out_r = self._rate(row, "output_cost_per_token", ctx)
        if in_r is None or out_r is None:
            return None
        read_r = self._rate(row, "cache_read_input_token_cost", ctx)
        w5_r = self._rate(row, "cache_creation_input_token_cost", ctx)
        w1_r = self._rate(row, "cache_creation_input_token_cost_above_1hr", ctx)
        if read_r is None:
            read_r = in_r
        if w5_r is None:
            w5_r = in_r
        if w1_r is None:
            w1_r = w5_r
        return (t.input * in_r + t.cache_write_5m * w5_r + t.cache_write_1h * w1_r
                + t.cache_read * read_r + t.output * out_r)

    def cache_savings(self, model: str, t: Tokens) -> float | None:
        """What the cache reads saved against paying the uncached input rate."""
        row = self.lookup(model)
        if row is None:
            return None
        ctx = t.context
        in_r = self._rate(row, "input_cost_per_token", ctx)
        read_r = self._rate(row, "cache_read_input_token_cost", ctx)
        if in_r is None or read_r is None:
            return None
        return t.cache_read * (in_r - read_r)


def refresh_cache(cache_dir: Path | None = None, *, max_age_seconds: float = 86400.0) -> str:
    """Download LiteLLM's table at most once a day (collector only). Returns 'fresh', 'downloaded' or an error word."""
    from .http import HttpError, get_json

    path = (cache_dir or settings.CACHE_DIR) / "litellm-prices.json"
    try:
        if time.time() - path.stat().st_mtime < max_age_seconds:
            return "fresh"
    except OSError:
        pass
    try:
        doc = get_json(settings.LITELLM_PRICES_URL, {}, hosts=("raw.githubusercontent.com",), max_bytes=40_000_000)
    except HttpError as exc:
        return f"error:{exc.word}"
    if not isinstance(doc, dict) or len(doc) < 100:
        return "error:shape"
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc), encoding="utf-8")
    tmp.replace(path)
    return "downloaded"
