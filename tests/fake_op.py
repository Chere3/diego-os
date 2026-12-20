#!/usr/bin/env python3
"""Fake `op` for the secrets.py tests. Never touches 1Password.

Reads the scenario from FAKE_OP_SCENARIO (JSON): {"connect": mode, "service_account": mode, "values": {ref: value},
"ratelimit": [rows of `op service-account ratelimit --format json`], "ratelimit_mode": mode}.
mode: "ok" | "rate_limited" | "down" | "not_found" | "unauthorized" | "empty" | "slow" | "binary".
Logs every call (backend and reference; NEVER values or tokens) to FAKE_OP_LOG, one JSON line per call,
together with the OP_* variables it received (names only) and whether the token matches FAKE_OP_EXPECT_*.
"""

import json
import os
import sys
import time

ERRORS = {
    "rate_limited": "[ERROR] 2026/12/18 11:57:42 could not read secret '{ref}': could not get item: Too many requests. "
                    "Your client has been rate-limited. Try again in  seconds",
    "down": "[ERROR] could not read secret '{ref}': Get \"http://127.0.0.1:1/v1/vaults\": dial tcp 127.0.0.1:1: "
            "connect: connection refused",
    "not_found": "[ERROR] could not read secret '{ref}': \"Hermes Automation\" isn't a vault in this account.",
    "unauthorized": "[ERROR] could not read secret '{ref}': (401) Invalid bearer token",
}


def main() -> int:
    argv = sys.argv[1:]
    with open(os.environ["FAKE_OP_SCENARIO"], encoding="utf-8") as fh:
        scenario = json.load(fh)
    if os.environ.get("OP_CONNECT_HOST"):
        backend, token = "connect", os.environ.get("OP_CONNECT_TOKEN", "")
        expected = os.environ.get("FAKE_OP_EXPECT_CONNECT_TOKEN")
    else:
        backend, token = "service_account", os.environ.get("OP_SERVICE_ACCOUNT_TOKEN", "")
        expected = os.environ.get("FAKE_OP_EXPECT_SA_TOKEN")
    if argv[:2] == ["service-account", "ratelimit"]:
        with open(os.environ["FAKE_OP_LOG"], "a", encoding="utf-8") as log:
            log.write(json.dumps({"backend": "ratelimit", "argv": argv,
                                  "op_env": sorted(k for k in os.environ if k.startswith("OP_")),
                                  "token_ok": token == expected if expected is not None else True}) + "\n")
        mode = scenario.get("ratelimit_mode", "ok")
        if mode in ERRORS:
            print(ERRORS[mode].format(ref="-"), file=sys.stderr)
            return 1
        print(json.dumps(scenario.get("ratelimit", [])))
        return 0
    ref = argv[-1] if argv else ""
    with open(os.environ["FAKE_OP_LOG"], "a", encoding="utf-8") as log:
        log.write(json.dumps({"backend": backend, "argv": argv[:-1], "ref": ref,
                              "op_env": sorted(k for k in os.environ if k.startswith("OP_")),
                              "token_ok": expected is None or token == expected}) + "\n")
    mode = scenario.get(backend, "ok")
    if mode == "slow":
        time.sleep(float(scenario.get("sleep", 5)))
        mode = "ok"
    if mode in ERRORS:
        print(ERRORS[mode].format(ref=ref), file=sys.stderr)
        return 1
    if mode == "empty":
        return 0
    if mode == "binary":                         # non-UTF-8 output (must not crash secrets.py)
        sys.stdout.buffer.write(b"\xff\xfe" + scenario.get("values", {}).get(ref, "").encode())
        return 0
    value = scenario.get("values", {}).get(ref)
    if value is None:
        print(ERRORS["not_found"].format(ref=ref), file=sys.stderr)
        return 1
    sys.stdout.write(value)
    return 0


if __name__ == "__main__":
    sys.exit(main())
