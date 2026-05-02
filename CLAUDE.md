# driftnet-demo-ui

Guided demo app showcasing Driftnet.io for a 30–45 min sales/SE slot. Built
around two product superpowers: **cross-dataset pivoting** (one finding seeds
the next query) and **summarization** (millions of records → one chart).
User enters a domain, IP CIDR, or known IOC; the app walks Acts 1–4 of the
demo flow, with results cached in a session-scoped SQLite DB so each step
can pivot off prior findings.

## Stack & runtime

- Conda env `driftnet-demo-ui` (Python)
- Streamlit frontend (`ui/`) — never calls Driftnet directly
- FastAPI backend that proxies Driftnet (`api/`)
- `httpx.AsyncClient` for the Driftnet client (concurrent calls inside one route)
- `sqlite3` (stdlib) for ephemeral per-session result cache
- Pydantic v2 for request/response models
- Altair for Act 4 summarization charts (no extra JS deps)
- Token via `os.environ.get("DRIFTNET_API_TOKEN")` or UI sidebar

## Build / test / run

| Command | Purpose |
|---|---|
| `bash 0_setup.sh` | First-time env setup |
| `source ./1_driftnet-init.sh` | Start both services foreground; Ctrl+C stops everything |
| `bash 2_step_demo.sh` | Force-kill both services |
| `pytest -q` | Run tests |
| `ruff check . && ruff format .` | Lint + format |

`1_driftnet-init.sh` must be **sourced** so `conda activate` and exported env
vars survive into the shell. Uvicorn runs in the background, Streamlit in the
foreground; an EXIT trap kills uvicorn when Streamlit exits.

## Folder layout

```
driftnet-demo/
├── api/
│   ├── main.py             # FastAPI app + route registration
│   ├── driftnet.py         # async DriftnetClient (httpx + asyncio.Semaphore)
│   ├── models.py           # Pydantic response models (flat, UI-ready)
│   ├── cache.py            # SQLite session cache helpers
│   ├── dql.py              # dql_and / dql_or / dql_not composers
│   └── routes/
│       ├── admin.py        # token, quota, session delete, validate
│       ├── ct.py           # /ct
│       ├── fdns.py         # /domain/fdns
│       ├── whois.py        # /domain/whois  + /domain/whois/reverse
│       ├── dns.py          # /dns/txt, /dns/mx, /dns/reverse
│       ├── scan.py         # /scan/ports
│       ├── bodies.py       # /scan/bodies (HTTP body search)
│       ├── jarm.py         # /scan/jarm
│       ├── favicon.py      # /scan/favicons
│       ├── ja4tscan.py     # /scan/ja4tscan
│       ├── refs.py         # /ref/cve, /suggest/domains
│       └── summarize.py    # /summarize  — facets for Act 4
├── ui/
│   ├── app.py              # Streamlit entrypoint, step router, sidebar
│   ├── config.py           # STEPS, STEP_INDICES, FINGERPRINT_PAGES, ACT3_MODES
│   ├── steps/              # one file per guided step + tool
│   │   ├── ct.py, fdns.py, whois.py, scan.py, bodies.py
│   │   ├── jarm.py, favicon.py, ja4tscan.py
│   │   └── act3_soc.py, act3_tprm.py, act3_brand.py
│   ├── tools/              # sidebar tools (not part of linear flow)
│   │   ├── summarize.py    # Act 4 faceted charts
│   │   └── reverse_whois.py
│   └── components/
│       ├── tables.py, fingerprint_cards.py, pivots.py, target_input.py
│       └── charts.py       # Altair bar/donut for summaries
├── data/                   # gitignored — session SQLite files
├── tests/
├── 0_setup.sh, 1_driftnet-init.sh, 2_step_demo.sh
└── requirements.txt
```

## Project-specific env vars

| Variable | Required? | Default | Purpose |
|---|---|---|---|
| `DRIFTNET_API_TOKEN` | no* | — | Driftnet bearer token; can be set via UI |
| `DRIFTNET_API_BASE` | no | `https://api.driftnet.io/v1` | Override for staging/proxy |
| `API_BASE_URL` | no | `http://localhost:8000` | Streamlit → FastAPI URL |
| `SESSION_DB_DIR` | no | `data/` | Per-session SQLite directory |
| `SESSION_TTL_MINUTES` | no | `60` | Auto-purge older session DBs |
| `MAX_RESULTS_PER_STEP` | no | `200` | Hard cap per UI call |
| `DEMO_MODE` | no | `live` | `live` or `replay` (replays recorded JSON) |
| `REPLAY_FIXTURE_DIR` | no | `fixtures/` | JSON snapshots for fallback demo |
| `REQUESTS_CA_BUNDLE` | no | — | Corporate TLS proxy CA |

*Token is optional at startup; calls fail until one is set via the sidebar.

## Demo flow (Acts) the UI implements

- **Act 1 — Build the picture**: CT → FDNS → WHOIS → DNS TXT/MX → reverse WHOIS pivot.
- **Act 2 — Cross-dataset pivot**: Port Scan → HTTP body → JARM → Favicon → IP WHOIS/BGP. Favicon is the emotional peak; JARM-pivot finds infra siblings.
- **Act 3 — Threat angle (toggleable)**: three modes selectable from sidebar:
  - `soc` — IOC in, JARM/JA4TScan pivot to campaign infra, CT-pivot on cert subjects.
  - `tprm` — vendor scorecard: exposed bad ports + CVE-correlated banners → `/ref/cve` (KEV flag).
  - `brand` — `/suggest/domains` typo-permutations → CT + FDNS to find weaponized ones; favicon-hash pivot to find phishing infra carrying the brand's favicon.
- **Act 4 — Summarize for upstairs**: sidebar tool, not a linear step. Renders Altair charts from `summarize=` responses (`port-tcp`, `server-banner`, `tld`, `asn`).

## API endpoints

| Endpoint | Driftnet source | Notes |
|---|---|---|
| `GET /ct` | `ct/log` | `host:{domain}`, `prefix=true` for `*.domain` |
| `GET /domain/fdns` | `domain/fdns` | `most_recent=true` |
| `GET /domain/whois` | `domain/whois` | single record |
| `GET /domain/whois/reverse` | `domain/whois/reverse` | by registrant org or email |
| `GET /dns/txt` | `dns/txt` | parses SPF/DMARC/DKIM into flags |
| `GET /dns/mx` | `dns/mx` | |
| `GET /dns/reverse` | `dns/reverse` | PTR lookup, used in Act 3 SOC |
| `GET /scan/ports` | `scan/protocols` | `most_recent=true`; honeypot flag |
| `GET /scan/bodies` | `scan/protocols/bodies` | HTTP body search; supports `expression=` |
| `GET /scan/jarm` | `scan/jarm` | IP only; `most_recent=true`; type `jarm-fuzzyhash` |
| `GET /scan/favicons` | `scan/favicons` | use `field=ip:{ip}` (NOT `ip=`) |
| `GET /scan/ja4tscan` | `scan/ja4tscan` | IP only; `most_recent=true` |
| `GET /ref/cve` | `ref/cve` | KEV flag exposed in response model |
| `GET /suggest/domains` | `suggest/domains` | typosquat permutations; quota-free |
| `GET /summarize` | any (passthrough) | proxies `summarize=` + `summary_cardinality=true` |
| `GET /admin/quota` | `admin/user` | cached per session |
| `PUT /admin/token` | — | hot-swap; recreates DriftnetClient on `app.state` |
| `DELETE /session/{id}` | — | deletes session SQLite DB |

## Conventions specific to this project

- **Session model**: each Streamlit session gets a UUID; cache writes to
  `data/{session_id}.db`, deleted on session end or TTL expiry. Throwaway —
  never migrate schemas in place.
- **Step ordering** is enforced UI-side. Each API endpoint is independent;
  `ui/app.py` is the state machine.
- **Pagination**: every backend route accepts `max_results`, defaults to
  `MAX_RESULTS_PER_STEP`. Never paginate the full 10k cap in a demo path.
- **Always pass `most_recent=true`** on `scan/protocols`, `scan/jarm`,
  `scan/favicons`, `scan/ja4tscan`, `domain/fdns` unless the demo is
  specifically about historical observations.
- **Favicon uses `field=ip:{ip}`**, not `ip=` — unlike jarm/ja4tscan.
- **JARM type**: map from `jarm-fuzzyhash`, not `jarm-hash`.
- **Honeypot flag**: surface as visible warning banner + highlighted column;
  never silently filter.
- **Quota**: rendered in sidebar every page load. < 50 → banner + disable
  destructive pivots (full CIDR sweeps, body searches without expression).
- **DQL building**: use `dql_and`/`dql_or`/`dql_not` composers; always
  parenthesize. Demo prefers `expression=` over individual flags — looks
  like a real query language.
- **Backend never returns raw Driftnet JSON**. Every route maps
  `{type, context, value}` items into flat Pydantic models.
- **Replay mode**: `DEMO_MODE=replay` short-circuits the Driftnet client and
  serves from `fixtures/` — used as the meeting safety net if live queries
  time out (Driftnet can return 524 after 100s).
- **Quota-free endpoints** (`/ref/docs`, `/suggest/*`) are used freely during
  prep validation; mark them in route docstrings.
- **Pre-staged backup targets**: `fixtures/backup_targets.json` lists 2–3
  domains known to return non-empty favicon/JARM results.

## Overrides from master CLAUDE.md

- HTTP client is **`httpx`, not `requests`** — FastAPI needs async, and we
  want one consistent client across the codebase.
- The Driftnet client lives in `api/driftnet.py` as an **async** class with
  an `asyncio.Semaphore(5)` to respect Driftnet's per-token concurrency cap.

## Don't-do list

- Don't call Driftnet from Streamlit. UI → FastAPI → Driftnet, always.
- Don't persist results across sessions. Export to JSON if reproducibility
  is needed.
- Don't show raw Driftnet item arrays in the UI — map to typed models first.
- Don't chain steps server-side into one giant pipeline call.
- Don't check `data/` into git. Only `.gitkeep` is tracked.
- Don't hardcode the Driftnet base URL — read `DRIFTNET_API_BASE`.
- Don't add Celery/Redis/queues. The demo is interactive and synchronous.
- Don't use `ja4x` — that endpoint does not exist. Use `scan/favicons`.
- Don't use individual flag params when an `expression=` works — the query
  language is part of the pitch.
- Don't burn quota on `summarize` during prep without `summary_cardinality`
  off; cardinality counts cost extra.