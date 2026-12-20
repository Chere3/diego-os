# Architecture

Diego OS is three things that share one Postgres database:

1. **Ingest**: deterministic adapters that turn each source into typed events.
2. **Store**: an append-only `events` table, plus source health and run accounting, inside an encrypted volume.
3. **Read surfaces**: an MCP server (stdio and remote), a read-only HTTP API with a dashboard, and quiet operational jobs.

On top of the read surfaces sits the **MCP gateway**. It federates other live services (personal finance, Teams, mail, toothbrush, agent status, smart home) into the same MCP connection, without giving any client a way to write.

Beside the event log there are two smaller stores that never go through `events`: **Places**, an end-to-end encrypted location history the server cannot read, and **presence**, a coarse home/away state derived from a Smart Life snapshot.

![Architecture](assets/architecture.svg)

## 1. The event model

Every fact is one row in `events`:

| Column | Meaning |
|---|---|
| `id` | Deterministic hash of `(source, type, ts, source_id)`. Re-ingesting the same fact is a no-op. |
| `source`, `domain`, `type` | e.g. `fitbit` / `salud` / `sleep_session`, `diego_money` / `finanzas` / `transaction`. Domain values are fixed identifiers from the first schema (`salud` = health, `finanzas` = finance) and stay as they are. |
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

Two namespaces are local, not remote: `kasa` reads the desk power strip's collector database, and `smartlife` reads the Smart Life snapshot file (section 8). Neither talks to a device or a cloud at call time.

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

The FastAPI app accepts `GET` and `HEAD` only and refuses to bind to anything but loopback. Every route except `/healthz` needs a bearer token, compared in constant time. The UI is a prebuilt React app with a strict CSP: `script-src 'self'`, no inline scripts and no third-party requests. A test forbids `dangerouslySetInnerHTML`, `innerHTML`, `eval` and external URLs in `web/src`.

### Live reads

Most views read the event log. Some cards read live services instead, through `GET /api/live/<key>` (`api_live.py`):

- **A closed list, not a proxy.** 16 keys, each mapped to one read-only gateway tool. The server builds every argument, dates included. The client only picks the key and, for two of them, a day up to 40 days back.
- **Only six namespaces**: `kasa`, `smartlife`, `alexa`, `oralb`, `money`, `hermes`, plus `gateway_status`. Never `proton` or `teams`: they carry third-party text, not data to chart.
- **Cache and caps.** Each key is cached in memory for 30 s to 5 min, with one call in flight per key and one per namespace. Real calls are capped at 20 per minute per namespace and per role.
- **Sealed audit, fail closed.** Every real call is sealed with `age` to the same offline key as the remote connector (`via: "api"`). If the log can't seal, the read returns `503 audit_unavailable` and the remote is not called.
- **Startup.** With `--gateway`, the API follows the remote's startup: it checks the audit recipients and file permissions before reading secrets, reads every secret once, cuts itself off from 1Password, and adds a Landlock + seccomp layer that allows TCP only to Postgres and the configured remotes.

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser (dashboard)
    participant P as diego-os-api
    participant A as Sealed audit (age)
    participant G as Gateway
    B->>P: GET /os/api/live/money_cashflow + Bearer
    P->>P: key in LIVE? role? cached? quota for this namespace and role?
    P->>A: seal record (client = dashboard or family)
    P->>G: money.get_cashflow(from, to) built by the server
    G-->>P: result (allowlist, attestation, drop_keys already applied)
    P-->>B: {key, tool, fetched_at, cached, data}
    Note over P,A: No seal, no call. A down remote is a 503 gap, never empty data.
```

### The family door

The same process can serve a second, censored dashboard for the family:

- **Two tokens.** The family token must differ from the owner's and be 32 to 128 URL-safe characters. If the token or the rules file is missing or unsafe, the family gets 401 and the owner's dashboard keeps working.
- **Censoring on the server** (`family.py`). For the family role, every JSON response, from any route, is rewritten before it leaves: one spending category and its budget fold into "Personal". Amounts, dates and accounts stay, so totals still add up. Under `/api`, anything that is not JSON is withheld. Which category is hidden lives in a private file outside the repo.
- **Its own port.** The family door is a second local port with its own uvicorn server, published to the internet with Tailscale Funnel. The role comes from the socket that accepted the connection, not from a header. There, only the family token works. The door has its own request limits (family and anonymous counted apart), 4 reads at once and 16 connections, and asks not to be indexed. The owner's port stays tailnet-only.
- **Owner-only routes.** Location and presence return 404 to the family, as if they didn't exist.

## 7. Places: encrypted location history

Places keeps a location history that the server stores but cannot read.

```mermaid
flowchart LR
    Ph[Phone: OwnTracks] -->|"secretbox(point) with the Places key"| I[diego-os-location<br/>write-only ingest]
    Br[Browser: Places view] -->|"encrypted imports and labels"| I
    I -->|append ciphertext| St[(Location store<br/>LUKS volume)]
    St -->|ciphertext, owner role only| API[diego-os-api]
    API -->|ciphertext| Br
    Br -->|decrypt in memory| Map[Heat map, timeline, places<br/>local OpenStreetMap tiles]
```

- **The key** is 24 to 32 ASCII characters. It lives in a password manager, in OwnTracks and, while unlocked, in the tab's memory. It is never on the server, in `localStorage` in the clear, in a URL or in the API. Each message is `nonce || secretbox(...)` (XSalsa20-Poly1305). Lose the key and the history is lost; there is no recovery by design.
- **Ingest** (`diego-os-location`) only writes. It accepts encrypted OwnTracks messages (a plaintext message is rejected with 422 and nothing is written) and encrypted blobs from the browser (imports, labels, keyring). It has no read route. Its Landlock + seccomp layer allows no outbound `connect()` at all.
- **Reading** goes through `diego-os-api`, owner role only: a day's ciphertext, a blob, or base-map tiles. No MCP tool returns location, so neither Hermes nor claude.ai can see it.
- **The browser** decrypts, builds stays, trips and places in memory, and draws them on a local OpenStreetMap base map (no tile is requested from a third party). Google Timeline exports are encrypted in the browser before upload. The page locks itself after idle time and wipes the key. The key can be rotated; old keys are kept in an encrypted keyring.
- **Known limit**: the server serves the page's JavaScript. A compromised server could serve code that takes the key at the next unlock. The Mac app (section 9) closes that gap.

## 8. Smart Life snapshot and presence

**The snapshot.** A timer (`diego-os smartlife-snapshot`, every 5 minutes) runs the Smart Life client in its own sandbox and writes `states.json` and a 40-day history to the encrypted volume. Only plugs, switches, lights and air conditioners keep status codes; cameras, gates and unknown devices keep only name, category and online. The gateway's `smartlife.*` tools read that file and treat it as hostile input. A snapshot older than 15 minutes is `source_unavailable`, never "the last known state".

**Presence** (`presence.py`) turns one Smart Life device into a coarse state: `casa` (home), `fuera` (away) or `desconocido` (unknown).

```mermaid
sequenceDiagram
    autonumber
    participant Ph as Phone (Smart Life geofence)
    participant T as Tuya cloud
    participant S as Snapshot timer
    participant P as presence.py
    participant L as Sealed history (age)
    Ph->>T: on leaving / arriving: flip the flag device
    S->>T: read device states (every 5 min)
    S->>P: states
    P->>P: read the flag, then drop that device from the snapshot and history
    P->>P: write presence.json {state, since, sampled_at}
    P->>L: on a change only: seal the transition to the offline key
```

- **No coordinates** reach the server. An old snapshot, an offline flag or a missing config gives `desconocido`: absent is not away.
- **Readers**: local automations through the stdio MCP (`get_presence`, which the remote does not publish) and the owner's dashboard. Not claude.ai and not the family: "away" says when the house is empty.
- **History** of changes is sealed to an offline key and kept 90 days. The server can append to it but cannot read it.
- **Automations** may act only on a change, never on a level, and only low-harm ones (turning things off).

## 9. The Mac app

The whole dashboard can run as a local app on the Mac, so the code that handles the Places key does not come from the server.

- `npm run build:mac` builds the UI with the API origin fixed. `diego-os mac-snapshot` publishes the web source and `deploy/mac` to a `mac-app` branch.
- On the Mac, `deploy/mac/diego-os-mac` fetches a new commit and shows the diff, then builds only after it is approved (`npm ci --ignore-scripts`). It serves the files on `127.0.0.1:4317` only, checks the `Host` header, sets a CSP whose `connect-src` is the server alone, and checks each file in memory against a pinned manifest. If anything changed, it does not start.
- On the server, the API sends CORS headers only for that exact origin, only under `/os/api`, and never on the family door. The token is still required on every call.
- **Status**: built and tested on the server (unit tests, a full dry run, and a browser against an isolated server). Not yet installed on a real Mac.

## 10. Operations

| Job | Behaviour |
|---|---|
| Watchdog | Runs twice a day. Prints nothing when healthy. Prints one line when a source stopped arriving, an adapter stopped succeeding, a backup failed, or one of those resolved. |
| Backup | Runs nightly. `pg_dump` from a `REPEATABLE READ` snapshot is piped through `age` and never touches disk in plaintext. A manifest records per-table fingerprints. A restore test loads it into an ephemeral Postgres and compares. |
| Monthly card | Runs on the 1st. Steps, wake-time regularity, cardio (Active Zone Minutes), strength sessions and resting heart rate, each against a goal and with its trend, plus **one** suggested action. No composite score. |

## 11. Testing

- **Over 2,000 tests**, each run against a throwaway Postgres container.
- **Real-kernel tests** for Landlock and seccomp (skipped when the kernel can't run them).
- **Adversarial fixtures**: prompt-injection strings in transactions, forged attestation files, symlink swaps, oversized and malformed JSON, DNS rebinding, and stolen and rotated refresh tokens.
- **An eval set** (`tests/evals/diego_os_mcp_eval.xml`) of questions with no tool hints. A harness (`tests/evals/run_model_eval.py`) has a real model pick tools from the full catalog and runs those calls against a seeded database.
