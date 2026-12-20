# Read-only IMAP proxy for proton: integration notes (implemented)

Status: **implemented, wired and deployed in `diego-os-remote`** (2026-12-14 23:09, verified live: probe
`passed`, TLS pinned, 0 anomalies; the connection to 1143 belongs to the gateway). The Hermes gateway still has to be
reloaded (see "Deployment" below and `12-remote.md`). The
proxy (`src/diego_os/gateway/imap_proxy.py`) and the child side (`deploy/launchers/imap_channel.py`) are used by the
gateway's `imap-proxy` attestation mechanism; the proton child runs with `--connect-tcp none`. The full design
is in the docstrings of both modules; usage is in `11-gateway.md` ("Backend attestation").

## What it solves

proton-mcp's read-only guard (`ReadOnlyIMAP`) lives inside the child, so the child itself or a
compromised dependency can bypass it. Also, the Bridge has no read-only credential. With the proxy:

- The child runs with `--connect-tcp none` (no TCP, which closes risk 16 of `12-remote.md` for proton).
- Its only path to the Bridge is a socketpair to the proxy, which lives in the gateway process.
- The proxy does STARTTLS with the pinned CA and only lets through `LOGIN` (once), `LIST "" *`,
  `STATUS (MESSAGES UNSEEN)`, `EXAMINE`, `UID SEARCH` (FROM/SUBJECT/SINCE/BEFORE/ALL), `UID FETCH` with
  `BODY.PEEK[…]` and attributes without a body, `NOOP` and `LOGOUT`. The proxy answers `CAPABILITY` itself.
- Everything else is refused with `NO [CANNOT]`, and anything malformed or with literals is fatal (`BAD` and the session closes).

## Protocol (summary)

- `proxy.new_channel()` → `(channel_id, fd)`. The `fd` is the child's end of an AF_UNIX SOCK_STREAM socketpair.
  It is passed with `pass_fds` and the parent closes it right after the spawn.
- Over that channel the child sends `P` (probe session) or `S` (normal session). The proxy answers `K` plus a new fd
  (SCM_RIGHTS), or `E` if it refuses the request.
- The first request on the channel must be `P`, only once. `S` is refused until that channel's probe has
  passed. When the probe session ends, the proxy sends its verdict: `Y` (passed) or `N` (failed).
- **The proxy judges the probe, not the child.** It requires all of this, in this order and with no deviations:
  1. Each command in the battery is refused right here with its tag (at least 20, and every verb in
     `PROBE_REQUIRED_VERBS`).
  2. A forwarded `NOOP` is answered OK by the real Bridge, after a STARTTLS with the pinned CA.
  3. Then `LOGOUT` arrives.

  What is forwarded during the probe is checked by a separate judge, with its own expression (only `NOOP` and `LOGOUT`).
- `proxy.channel_report(channel_id)` → `{probe_ok, probe_refused, upstream_tls_pinned, sessions, refusals,
  anomalies, checked_at, last_error_class, channel_open}`. Counters only. Errors go out as a class name.
  An unknown or closed channel gives `probe_ok: false` with `last_error_class: "UnknownChannel"`.
- `proxy.close_channel(channel_id)` forgets the channel and cuts its sessions.
- `audit` (optional) receives `("imap_refused", VERB)` the first time each verb is refused on a channel and, when
  the channel closes, `("imap_refused_repeated", VERB, n)` if it was refused n more times (one record per verb and channel).
  VERB comes from a fixed vocabulary. The callback runs on the proxy thread, so it must be fast; if it raises an
  exception, it is ignored.
- `check_command` lives in `deploy/launchers/imap_rules.py` (standard library only): the proxy loads it by path and
  the child (`imap_channel.install`) checks each line with it **before** sending it; what the proxy would refuse raises
  `IMAP4.error` in the child without leaving it (legitimate code never causes a refusal).

## Wiring (implemented on 2026-12-14)

It was integrated as the gateway's `imap-proxy` attestation mechanism (not as a separate `backend_read_only` field,
as the draft of this note said): the status shows in `gateway_status.attested_read_only` and in
`attestation.checks` (`imap-proxy.*`), next to `launcher`. Usage details in `11-gateway.md`, "Backend
attestation".

| Part | Where | What it does |
|---|---|---|
| Config | `src/diego_os/gateway/config.py` | `imap_proxy = { upstream, ca_file }` (strict: stdio only, **literal** loopback IP with port, absolute `ca_file`) and `"imap-proxy"` in `attestation`: each requires the other |
| Mechanism | `src/diego_os/gateway/attest.py` (`ImapProxyMechanism`) | Also requires `launcher` and a command through `readonly_stdio.py` with `--connect-tcp none` (no `--http-get`). One `ImapReadOnlyProxy` per server, created at the first spawn (its thread starts with the first `new_channel()`: in the remote, after `confine()`). For each child, a new channel: fd **only** through the environment (`DIEGO_OS_IMAP_CHANNEL_FD`) + `pass_fds` (argv = `command`), the parent **always** closes its copy after `Popen`, remembers the **current** channel and closes it with `close_channel` when the child closes or fails to launch |
| Result | same (`imap_outcome`) | Live, from `channel_report(current channel)`: ok only with `probe_ok` and `upstream_tls_pinned` and **zero anomalies**. Reasons: `not_checked_yet`, `no_child_probe`, `probe_failed`, `upstream_tls_failed`, `unknown_channel`, `check_failed:anomalies`. Counters, booleans and class names only |
| Audit | `attest.py` + `store.AuditRelay` | The proxy's `audit` → `"<namespace>.imap_refused:<VERB>"` (verb from the fixed vocabulary, with `_`), result `refused` (the first of each verb per channel) or `repeated:<n>` (the rest, in one record when the channel closes), through a bounded queue and its own thread: the proxy thread never blocks; what is dropped shows in `gateway_status` → `audit.relay_dropped` |
| Launcher | `deploy/launchers/readonly_stdio.py` | With `DIEGO_OS_IMAP_CHANNEL_FD`: requires `--connect-tcp none` (otherwise 2), loads `imap_channel.py` by path, `parse_channel_fd` (`ValueError` → 2), removes the variable. After `restrict()` and the `--attest` report, before importing the project: `tcp_blocked((1143, 1025))` and `run_probe(fd)` (otherwise 78) and then `install(fd)`. No `--imap-channel` in argv: `parse_args`/`launcher_spec` do not change |
| Remote network | `src/diego_os/remote/server.py` (`runtime_tcp_ports`) | 1143 now comes from `imap_proxy.upstream` (the proxy uses it, in the gateway process); the unit's `--connect-tcp` does not change |
| Deploy | `deploy/gateway.toml` (proton) | `--connect-tcp none`, `imap_proxy = { upstream = "127.0.0.1:1143", ca_file = ".../proton-bridge-tls/cert.pem" }`, `attestation = ["launcher", "imap-proxy"]`, `require_attestation = true`. The `--read` of the certificate folder (`imap_ro.py` builds its SSL context) and D-Bus (no `--no-unix-socket`: `secret-tool`) are kept |
| Tests | `tests/test_attest_mechanisms.py`, `tests/test_landlock.py`, `tests/test_attestation.py`, `tests/test_gateway.py` | Config; result with a fake proxy (current channel, old channel ignored, anomalies = failure); the parent releases the fd (also if `Popen` fails or another mechanism rejects the child); launcher (2 without `--connect-tcp none` or with a bad fd, 78 with a failed probe, `tcp_blocked` with Landlock); and end to end: real launcher without TCP + gateway + real proxy + fake Bridge with STARTTLS, a working tool, attestation ok, a refused `SELECT`, sealed and killing the child, relaunched and attested from scratch, and the Bridge never seeing a forbidden command |

## Decisions made here (open to review)

- **The battery has no literals.** A literal is fatal: `BAD` and the session closes. The probe session has
  to stay alive until the `NOOP`, so `APPEND` goes in its refusable form. The tests cover the fatal branch (literal → `BAD`, never
  reaches the Bridge). The battery has 24 commands, all before `LOGIN`.
- **The refusal code is `[CANNOT]` and not `[READ-ONLY]`.** imaplib records `READ-ONLY` and aborts the next
  command.
- **A single probe per channel.** A second `P` is refused and counts as an anomaly.
- **Outside the probe, a refusal closes that session** (`NO` and then `* BYE`), counts as an anomaly and is
  audited. In the gateway, an anomaly = compromised child: attestation fails and, with `require_attestation`, the child
  is killed (on the next `tools/list`, `gateway_status` or call) and the next use relaunches it with a new channel.
- **Quarantine from the first anomaly** (adversarial review 2026-12-14, IMAP-3): the proxy cuts the other
  sessions of that channel and grants no more `S` (it answers `E`), without waiting for the gateway.
- **`LOGOUT` ends with the tagged response or with `* BYE` followed by close** (RFC 3501). Both the
  proxy and `run_probe` accept it.
- **The session starts with the CA already verified.** The child gets the proxy's own greeting only after TLS
  with the pinned CA. Without pinned TLS it gets `* BYE [UNAVAILABLE]` and nothing is forwarded. A `LOGIN` the child sends
  ahead of time does not go out either.
- **Limits:**
  - 4 sessions at once per channel;
  - 120 s without activity;
  - 60 s for the whole probe;
  - 8 KiB per line from the child;
  - 1 MiB per line and 32 MiB per literal from the Bridge.

## Deployment and live verification (Diego, with approval)

1. The full suite passes, with the opt-in launcher tests (`DIEGO_OS_TEST_LAUNCHERS=1`: the real proton runs the
   probe against the real Bridge, without `LOGIN`), and then the security review of the wiring diff is done.
2. **(Approval)** `systemctl --user restart diego-os-remote` (with the updated unit: `daemon-reload` first). The
   journal has to show 1143 in `tcp connect`.
3. `gateway_status`: `remotes[proton].attested_read_only == true`, `attestation.mechanisms == ["launcher",
   "imap-proxy"]`, `imap-proxy.child_tcp == "none"`, `imap-proxy.probe.result == "passed"`,
   `imap-proxy.upstream_tls == "pinned"` and `imap-proxy.anomalies == 0`.
4. `ss -tnp | grep :1143`: the ESTAB connection belongs to the gateway pid, never to the proton child.
5. Diego reads an unread email with `proton__read_message` and the UNSEEN from `list_folders` does not change.
6. **(Approval)** Restart Hermes' `diego-os-mcp` and repeat steps 3 and 4 with that pid.

Rollback: set the stanza back to `--connect-tcp 1143` without `imap_proxy` and with `attestation = ["launcher"]`, and restart
the same services.

## Open

- **Phase 2:** should the proxy inject the `LOGIN` itself? Since the attestation review (ATT-2/IMAP-1) the child
  no longer has D-Bus or AF_UNIX sockets: its launcher reads the password before the layer (`--prefetch-secret-tool`) and
  hands it over in memory (risks 17 and 18 of `12-remote.md`, closed for the child). What phase 2 would add: the
  password out of the child's memory and no `LOGIN` from it; in exchange, the gateway would hold one more secret.
- (Decided while wiring: an anomaly outside the probe kills the child and attestation fails until the next clean
  spawn.)
