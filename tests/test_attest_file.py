"""Loader puro de atestaciones externas (src/diego_os/gateway/attest_file.py): falla cerrado ante cualquier duda."""

from __future__ import annotations

import copy
import json
import os
from datetime import UTC, datetime, timedelta

import pytest

from diego_os.gateway import attest_file as af

ENDPOINT = "http://127.0.0.1:18881/mcp"
NOW = datetime(2026, 12, 14, 20, 0, tzinfo=UTC)
MAX_AGE = 8 * 3600


def good_doc(**changes) -> dict:
    doc = {
        "verifier_version": af.WHISPER_MONEY_V1,
        "checked_at": (NOW - timedelta(hours=1)).isoformat(timespec="seconds"),
        "endpoint": ENDPOINT,
        "token_id": 4,
        "image_digest": "sha256:" + "ab" * 32,
        "db_user": "wm_mcp_ro@10.89.1.%",
        "grants_sha256": "cd" * 32,
        "source_sha256": "ef" * 32,
        "layers": {
            "binding": {"ok": True, "reason": "ok"},
            "token_scope": {"ok": True, "reason": "ok"},
            "database": {"ok": True, "reason": "ok"},
        },
        "checks": [
            {"layer": "binding", "name": "published_ports", "ok": True, "detail": "only 127.0.0.1:18881->80/tcp"},
            {"layer": "token_scope", "name": "token_abilities", "ok": True, "detail": 'abilities exactly ["mcp:read"]'},
            {"layer": "database", "name": "db_grants", "ok": True, "detail": "exactly SELECT …"},
        ],
    }
    doc.update(changes)
    return doc


def fail_layer(doc: dict, layer: str, reason: str) -> dict:
    doc = copy.deepcopy(doc)
    doc["layers"][layer] = {"ok": False, "reason": reason}
    for check in doc["checks"]:
        if check["layer"] == layer:
            check["ok"], check["detail"] = False, reason
    return doc


def write(tmp_path, doc, *, raw: str | None = None, mode: int = 0o600):
    path = tmp_path / "money.json"
    path.write_text(raw if raw is not None else json.dumps(doc))
    os.chmod(path, mode)
    return path


def load(path, **overrides):
    kwargs = {"expected_endpoint": ENDPOINT, "expected_token_id": 4, "required_layers": ["token_scope", "database"],
              "max_age_seconds": MAX_AGE, "now": NOW}
    kwargs.update(overrides)
    return af.load_external_attestation(path, **kwargs)


def test_all_good(tmp_path):
    result = load(write(tmp_path, good_doc()))
    assert result == {
        "ok": True, "reason": "ok", "checked_at": "2026-12-14T19:00:00+00:00", "age_seconds": 3600,
        "checks": [{"layer": "binding", "ok": True, "reason": "ok"},
                   {"layer": "token_scope", "ok": True, "reason": "ok"},
                   {"layer": "database", "ok": True, "reason": "ok"}],
    }


def test_missing_file(tmp_path):
    result = load(tmp_path / "nope.json")
    assert result == {"ok": False, "reason": "missing", "checked_at": None, "age_seconds": None, "checks": []}


def test_stale_and_future(tmp_path):
    old = good_doc(checked_at=(NOW - timedelta(seconds=MAX_AGE + 1)).isoformat())
    assert load(write(tmp_path, old))["reason"] == "stale"
    edge = good_doc(checked_at=(NOW - timedelta(seconds=MAX_AGE)).isoformat())
    assert load(write(tmp_path, edge))["ok"] is True
    future = good_doc(checked_at=(NOW + timedelta(minutes=10)).isoformat())
    assert load(write(tmp_path, future))["reason"] == "from_future"
    skew = good_doc(checked_at=(NOW + timedelta(seconds=60)).isoformat())
    assert load(write(tmp_path, skew))["ok"] is True


def test_wrong_endpoint_and_token(tmp_path):
    path = write(tmp_path, good_doc())
    assert load(path, expected_endpoint="http://127.0.0.1:18882/mcp")["reason"] == "endpoint_mismatch"
    assert load(path, expected_token_id=3)["reason"] == "token_id_mismatch"
    assert load(write(tmp_path, good_doc(token_id=None)))["reason"] == "token_id_mismatch"
    assert load(write(tmp_path, good_doc(endpoint=None)))["reason"] == "endpoint_mismatch"


def test_wrong_version(tmp_path):
    assert load(write(tmp_path, good_doc(verifier_version="whisper_money/2")))["reason"] == \
        "unsupported_verifier_version"


def test_required_layer_not_ok(tmp_path):
    doc = fail_layer(good_doc(), "database", "not_enforced: app user has ALL PRIVILEGES")
    result = load(write(tmp_path, doc))
    assert result["ok"] is False
    assert result["reason"] == "database: not_enforced: app user has ALL PRIVILEGES"
    assert result["checks"][-1] == {"layer": "database", "ok": False,
                                    "reason": "not_enforced: app user has ALL PRIVILEGES"}
    # Si solo se pide token_scope, la falla de database no importa…
    assert load(write(tmp_path, doc), required_layers=["token_scope"])["ok"] is True


def test_binding_is_always_required(tmp_path):
    doc = fail_layer(good_doc(), "binding", "published ports are not exactly 127.0.0.1:18881->80/tcp")
    result = load(write(tmp_path, doc), required_layers=["token_scope"])
    assert result["ok"] is False and result["reason"].startswith("binding: ")
    assert [c["layer"] for c in result["checks"]] == ["binding", "token_scope"]


def test_missing_layer_is_malformed(tmp_path):
    doc = good_doc()
    del doc["layers"]["database"]
    assert load(write(tmp_path, doc))["reason"] == "bad_schema:layers"


@pytest.mark.parametrize("raw", ["", "{", "[]", "null", '{"a": 1}', "\xff", '{"token_id": NaN}'])
def test_malformed_files(tmp_path, raw):
    path = tmp_path / "money.json"
    path.write_bytes(raw.encode("latin-1"))
    os.chmod(path, 0o600)
    result = load(path)
    assert result["ok"] is False and result["reason"] in ("malformed_json", "bad_schema:top_level")


def test_duplicate_keys_are_malformed(tmp_path):
    raw = json.dumps(good_doc())[:-1] + ', "token_id": 4}'
    assert load(write(tmp_path, None, raw=raw))["reason"] == "malformed_json"


@pytest.mark.parametrize("change, reason", [
    (lambda d: d.update(extra=1), "bad_schema:top_level"),
    (lambda d: d.pop("source_sha256"), "bad_schema:top_level"),
    (lambda d: d.update(token_id="4"), "bad_schema:token_id"),
    (lambda d: d.update(token_id=True), "bad_schema:token_id"),
    (lambda d: d.update(token_id=0), "bad_schema:token_id"),
    (lambda d: d.update(checked_at="2026-12-14T19:00:00"), "bad_schema:checked_at"),
    (lambda d: d.update(checked_at="yesterday"), "bad_schema:checked_at"),
    (lambda d: d.update(image_digest="sha256:XYZ"), "bad_schema:image_digest"),
    (lambda d: d.update(grants_sha256="AB" * 32), "bad_schema:grants_sha256"),
    (lambda d: d.update(db_user="a\nb"), "bad_schema:db_user"),
    (lambda d: d.update(endpoint=""), "bad_schema:endpoint"),
    (lambda d: d["layers"]["binding"].update(ok="true"), "bad_schema:layers.binding"),
    (lambda d: d["layers"]["binding"].update(extra=1), "bad_schema:layers.binding"),
    (lambda d: d["layers"]["binding"].update(reason="x" * 301), "bad_schema:layers.binding.reason"),
    (lambda d: d["layers"].update(extra={"ok": True, "reason": "ok"}), "bad_schema:layers"),
    (lambda d: d.update(checks={}), "bad_schema:checks"),
    (lambda d: d["checks"][0].update(layer="other"), "bad_schema:checks[0]"),
    (lambda d: d["checks"][0].update(name="Bad Name"), "bad_schema:checks[0].name"),
    (lambda d: d["checks"][0].update(ok=1), "bad_schema:checks[0].ok"),
    (lambda d: d["checks"][0].update(detail="\x1b[31m"), "bad_schema:checks[0].detail"),
    (lambda d: d["checks"][0].pop("detail"), "bad_schema:checks[0]"),
    (lambda d: d.update(checks=[{"layer": "binding", "name": "x", "ok": True, "detail": "x"}] * 201),
     "bad_schema:checks"),
])
def test_exact_schema(tmp_path, change, reason):
    doc = good_doc()
    change(doc)
    result = load(write(tmp_path, doc))
    assert result["ok"] is False and result["reason"] == reason
    assert result["checks"] == []


@pytest.mark.parametrize("mutate", [
    # Capa en verdadero con un check fallido.
    lambda d: d["checks"][1].update(ok=False),
    # Capa en verdadero sin ningún check.
    lambda d: d.update(checks=[c for c in d["checks"] if c["layer"] != "database"]),
    # Capa en falso con todos sus checks bien.
    lambda d: d["layers"]["token_scope"].update(ok=False),
])
def test_layers_must_agree_with_checks(tmp_path, mutate):
    doc = good_doc()
    mutate(doc)
    assert load(write(tmp_path, doc))["reason"] == "inconsistent_layers"


def test_file_safety(tmp_path, monkeypatch):
    path = write(tmp_path, good_doc())
    link = tmp_path / "link.json"
    link.symlink_to(path)
    assert load(link)["reason"] == "unreadable"
    assert load(write(tmp_path, good_doc(), mode=0o620))["reason"] == "bad_permissions"
    assert load(write(tmp_path, good_doc(), mode=0o602))["reason"] == "bad_permissions"
    assert load(write(tmp_path, good_doc(), mode=0o640))["ok"] is True  # solo lectura para el grupo: sí
    assert load(tmp_path)["reason"] == "not_regular_file"
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo, 0o600)
    assert load(fifo)["reason"] == "not_regular_file"
    big = write(tmp_path, None, raw=" " * (af.MAX_FILE_BYTES + 1))
    assert load(big)["reason"] == "too_large"
    path = write(tmp_path, good_doc())
    monkeypatch.setattr(af.os, "geteuid", lambda: os.getuid() + 1)
    assert load(path)["reason"] == "bad_owner"


def test_unreadable_file(tmp_path):
    path = write(tmp_path, good_doc(), mode=0o000)
    if os.access(path, os.R_OK):  # root
        pytest.skip("root reads anything")
    assert load(path)["reason"] == "unreadable"


@pytest.mark.parametrize("overrides, reason", [
    ({"expected_endpoint": ""}, "bad_arguments:expected_endpoint"),
    ({"expected_endpoint": None}, "bad_arguments:expected_endpoint"),
    ({"expected_token_id": None}, "bad_arguments:expected_token_id"),
    ({"expected_token_id": True}, "bad_arguments:expected_token_id"),
    ({"expected_token_id": 0}, "bad_arguments:expected_token_id"),
    ({"expected_token_id": "4"}, "bad_arguments:expected_token_id"),
    ({"required_layers": []}, "bad_arguments:required_layers"),
    ({"required_layers": "database"}, "bad_arguments:required_layers"),
    ({"required_layers": ["database", "vibes"]}, "bad_arguments:required_layers"),
    ({"max_age_seconds": 0}, "bad_arguments:max_age_seconds"),
    ({"max_age_seconds": -5}, "bad_arguments:max_age_seconds"),
    ({"max_age_seconds": float("nan")}, "bad_arguments:max_age_seconds"),
    ({"max_age_seconds": float("inf")}, "bad_arguments:max_age_seconds"),
    ({"max_age_seconds": True}, "bad_arguments:max_age_seconds"),
    ({"max_age_seconds": 31 * 24 * 3600}, "bad_arguments:max_age_seconds"),
    ({"now": datetime(2026, 12, 14, 20, 0)}, "bad_arguments:now"),
    ({"now": "2026-12-14T20:00:00+00:00"}, "bad_arguments:now"),
])
def test_bad_arguments_fail_closed(tmp_path, overrides, reason):
    result = load(write(tmp_path, good_doc()), **overrides)
    assert result["ok"] is False and result["reason"] == reason


def test_never_raises(tmp_path):
    result = af.load_external_attestation(None, expected_endpoint=ENDPOINT, expected_token_id=4,  # type: ignore[arg-type]
                                          required_layers=["database"], max_age_seconds=MAX_AGE, now=NOW)
    assert result["ok"] is False and result["reason"].startswith("error:")


def test_other_timezones_are_fine(tmp_path):
    from zoneinfo import ZoneInfo

    local = (NOW - timedelta(minutes=5)).astimezone(ZoneInfo("America/Mexico_City")).isoformat()
    assert load(write(tmp_path, good_doc(checked_at=local)))["age_seconds"] == 300


def test_validate_document_is_the_same_rule():
    assert af.validate_document(good_doc()) is None
    assert af.validate_document(good_doc(extra=1)) == "bad_schema:top_level"
    assert af.validate_document("nope") == "bad_schema:top_level"
