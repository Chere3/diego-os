# Architecture

Diego OS is three things that share one Postgres database:

1. **Ingest**: deterministic adapters that turn each source into typed events.
2. **Store**: an append-only `events` table, plus source health and run accounting, inside an encrypted volume.
3. **Read surfaces**: an MCP server (stdio and remote), a read-only HTTP API with a dashboard, and quiet operational jobs.

On top of the read surfaces sits the **MCP gateway**. It federates other live services (personal finance, Teams, mail, toothbrush, agent status, smart home) into the same MCP connection, without giving any client a way to write.

![Architecture](assets/architecture.svg)

## 1. The event model

Every fact is one row in `events`:

| Column | Meaning |
|---|---|
| `id` | Deterministic hash of `(source, type, ts, source_id)`. Re-ingesting the same fact is a no-op. |
| `source`, `domain`, `type` | e.g. `fitbit` / `salud` / `sleep_session`, `diego_money` / `finanzas` / `transaction` |
| `ts`, `local_date` | Timezone-aware instant, plus the local calendar day (America/Mexico_City). |
| `data` | JSON payload. Money is integer minor units (`amount_minor`, MXN cents). Sleep belongs to its **wake** day. |
| `data_hash` | Content hash. An update is written only if the payload changed. |
| `provenance` | Adapter, adapter version and run id. |
| `deleted_at` | Soft delete. The reconcile pass marks rows that disappeared at the source. Readers never see them. |

`sources` holds each source's expected cadence, staleness window and last success. `adapter_runs` counts every sync: `seen / inserted / updated / unchanged / deleted`. The watchdog and `get_source_status` read these, so "stale" is a fact, not a guess.

### Roles

| Role | Can |
|---|---|
| `dos_owner` | Migrations only. |
| `dos_writer` | `SELECT, INSERT, UPDATE` on `events` and `adapter_runs`, `UPDATE` on `sources`. **No `DELETE` or `TRUNCATE` anywhere.** |
| `dos_reader` | `SELECT` only, and every connection starts with `default_transaction_read_only=on`. |

The API, the MCP server and the dashboard all connect as `dos_reader`.

## 2. Ingest

```mermaid
sequenceDiagram
    autonumber
    participant S as Scheduler (Hermes cron / systemd timer)
    participant A as Adapter (diego-os sync <source>)
    participant X as Source (API, file, MCP, export)
    participant P as Postgres (dos_writer)
    S->>A: run
    A->>P: INSERT adapter_runs (started)
    A->>X: read (read-only credentials from op:// refs, kept in memory)
    X-->>A: records
    A->>A: normalise → Event(source, domain, type, source_id, ts, data)
    A->>P: upsert by id, write only if data_hash changed
    A->>P: reconcile: soft-delete rows missing at the source
    A->>P: UPDATE adapter_runs (counts), sources (status ok, last_event_ts)
    Note over A,P: Any exception → run marked failed with the error CLASS only.<br/>The source keeps its last good data.
```

Adapters treat third-party text (bank descriptions, message bodies, assignment titles) as opaque data. It's stored, never interpreted, and every reader is told it's untrusted.

## 3. The MCP server

`diego-os-mcp` is a stdio process with no listener. Hermes Agent spawns it as a child. The remote server builds the same server object and serves it over Streamable HTTP.

- **Tools** are all annotated `readOnlyHint: true, destructiveHint: false`. Their schemas are compacted (no titles or `$schema` noise, short descriptions). Every tool takes `response_format: markdown | json`, and any response over 25,000 characters is truncated with an explicit notice and a hint for narrowing the query.
- **Resources** carry the detailed semantics, so tool descriptions can stay short. Examples: `diego-os://docs/finance` and `diego-os://schema/events`.
- **Prompts** are reusable workflows: a daily brief, a finance check, UAG deadlines and a health review.
- Errors: a bad argument returns the validation message. A database failure returns `database unavailable (<ErrorClass>)` and never the DSN or query.

## 4. The gateway

The gateway turns one MCP connection into a read-only view of several live services.

```mermaid
flowchart LR
    C[MCP client] -->|tools/list| G{Gateway}
    G -->|tools/list| R1[money]
    G -->|tools/list| R2[teams]
    G -->|tools/list| R3[proton]
    G -->|tools/list| R4[oralb / hermes]
    G -->|tools/list| R5[alexa]
    subgraph rule [Publication rule: all must hold]
      direction TB
      a[in allowlist] --> b[offered now]
      b --> c[readOnlyHint true and destructiveHint not true]
      c --> d[name has no write-like token]
      d --> e[backend attestation fresh, if required]
    end
    G --- rule
```

A remote tool is published as `<namespace>.<tool>` only if it passes the rule. At call time:

1. `argument_rules` bounds risky arguments (for example IMAP folder names and UIDs) **before** forwarding. If a value is out of range, the call returns `bad_arguments` without echoing the value.
2. The result goes through `drop_keys`, which removes token and device-identifier keys at any depth, case- and separator-insensitive. If a forbidden key can't be removed cleanly, the whole result is withheld.
3. The result is validated as an MCP result and truncated to the character cap.

### Backend attestation

Annotations are a promise from the server. Attestation is evidence that the backend **can't** write:

| Mechanism | Used by | Evidence |
|---|---|---|
| `launcher` | oralb, proton, hermes | The child runs under `landlock_exec.py`: Landlock FS + TCP, a seccomp filter, no new privileges. From inside, it reports a nonce-bound result of probes (canary read/append, sibling create, TCP connects, SysV IPC, abstract sockets, signals). All of them must be denied. |
| `imap-proxy` | proton | The child has no TCP at all. Mail goes through a proxy that allows only read commands and quarantines the channel on the first anomaly. |
| `external-file` | money, teams | An out-of-band verifier (`diego-os attest money\|teams`) on a timer writes a 0600 JSON verdict bound to the endpoint URL and the bearer token's id or SHA-256, with a maximum age. **money**: pinned image digest, the token's scopes, and the read-only DB user's grants. **teams**: the proxy's allowlist and `markRead` policy, plus the child's seccomp, environment and listening sockets. |

With `require_attestation = true`, a failing or stale verdict makes the namespace publish **nothing**, and its calls return `source_unavailable` with `attestation_failed`.

## 5. The remote connector (claude.ai)

```mermaid
sequenceDiagram
    autonumber
    participant U as claude.ai
    participant F as Tailscale Funnel (tagged node)
    participant R as diego-os-remote (sandboxed unit)
    participant A as Sealed audit (age)
    participant G as Gateway / Postgres
    U->>F: POST /mcp + Bearer (TLS)
    F->>R: proxied to 127.0.0.1
    R->>R: Host check, deadlines, size caps, OAuth token valid for THIS resource (RFC 8707)
    R->>R: call_guard: audit sealable? rate limit (60/min/client)?
    R->>A: append record (padded, encrypted to an offline key)
    R->>G: execute read-only
    G-->>R: result
    R->>R: drop_keys, validate, truncate
    R-->>U: result
    Note over R,A: If the record can't be sealed, the call is refused.
```

- **Auth.** OAuth 2.1 with dynamic client registration. Approving a new client happens only on a consent page inside the tailnet, reached through a socket owned by root, and the user must type the code their claude.ai window shows. Access tokens last 1 hour. Refresh tokens last 30 days and rotate; reusing a rotated one revokes the whole grant.
- **Sandbox.** `ProtectHome=tmpfs` with an explicit bind list. After startup the 1Password token is hidden, `bind` and `listen` are dropped, all UDP is blocked, and outbound TCP is allowlisted with Landlock plus seccomp (covering what Landlock can't see: TCP Fast Open, MPTCP, SCTP, io_uring).
- **Audit.** One sealed file. Each line is `dos-sealed-v1 <base64 age payload>`, padded so its length doesn't reveal which tool ran. The recipient keys are pinned by SHA-256.

## 6. API and dashboard

The FastAPI app accepts `GET` and `HEAD` only and refuses to bind to anything but loopback. Every route except `/healthz` needs the bearer token, compared in constant time. The UI is a prebuilt React app with a strict CSP: `script-src 'self'`, no inline scripts and no third-party requests. A test forbids `dangerouslySetInnerHTML`, `innerHTML`, `eval` and external URLs in `web/src`.

## 7. Operations

| Job | Behaviour |
|---|---|
| Watchdog | Runs twice a day. Prints nothing when healthy. Prints one line when a source stopped arriving, an adapter stopped succeeding, a backup failed, or one of those resolved. |
| Backup | Runs nightly. `pg_dump` from a `REPEATABLE READ` snapshot is piped through `age` and never touches disk in plaintext. A manifest records per-table fingerprints. A restore test loads it into an ephemeral Postgres and compares. |
| Monthly card | Runs on the 1st. Steps, wake-time regularity, cardio (Active Zone Minutes), strength sessions and resting heart rate, each against a goal and with its trend, plus **one** suggested action. No composite score. |

## 8. Testing

- **Over 1,800 tests**, each run against a throwaway Postgres container.
- **Real-kernel tests** for Landlock and seccomp (skipped when the kernel can't run them).
- **Adversarial fixtures**: prompt-injection strings in transactions, forged attestation files, symlink swaps, oversized and malformed JSON, DNS rebinding, and stolen and rotated refresh tokens.
- **An eval set** (`tests/evals/diego_os_mcp_eval.xml`) of questions with no tool hints. A harness (`tests/evals/run_model_eval.py`) has a real model pick tools from the full catalog and runs those calls against a seeded database.
