# driftnet-demo

A guided demo app for [Driftnet.io](https://driftnet.io) capabilities, designed for a 30–45 min demo experience. Enter a domain or IP CIDR and walk through a structured investigation flow.

## Demo flow

### Linear steps (domain or IP)

| Step | What it shows |
|---|---|
| **CT Logs** | Subdomain discovery via certificate transparency logs |
| **FDNS** | Forward DNS resolution of discovered subdomains; pivot from CT results |
| **WHOIS** | Registrar, registration dates, nameservers, registrant org |
| **Port Scan** | Open ports with service names and honeypot detection |

### Fingerprint tools (sidebar, any target)

| Tool | What it shows |
|---|---|
| **JARM** | TLS server fingerprinting — identifies TLS stack and known C2 frameworks |
| **Favicon** | Favicon hash fingerprinting — identifies software by icon hash |
| **JA4TScan** | TCP stack fingerprinting — attributes OS or device type |

All three tools match results against a local reference table and flag known C2 frameworks, CDNs, and network devices with color-coded badges.

### Act 3 modes (sidebar, threat angle)

| Mode | What it shows |
|---|---|
| **SOC** | IOC-in pivot — JARM/JA4TScan campaign infra, CT pivot on cert subjects |
| **Exposure Scan** | Port scan an IP or CIDR, filter to high-risk ports, look up CVEs per finding |
| **Typosquat Detection** | Typosquat permutations via `/suggest/domains` → CT + FDNS to find weaponized lookalike domains |

### Analysis tools (sidebar, bulk)

| Tool | What it shows |
|---|---|
| **Threat Correlation** | Bulk JARM + Favicon + JA4TScan + bad-port scan across all discovered IPs; flags C2 frameworks, implants, and exposed services in one pass |
| **CVE Exposure** | Bulk port scan all IPs, filter to high-risk ports, auto-fetch CVEs with CVSS / EPSS / KEV status |

Both tools read from FDNS results (populated by either CT Logs → Bulk Resolve or the FDNS step). After CT Logs bulk resolve, shortcut buttons let you jump directly to any of them without completing the full linear flow.

## Architecture

```
Browser → Streamlit (ui/) → FastAPI (api/) → Driftnet API
```

Streamlit never calls Driftnet directly. All Driftnet calls go through the FastAPI backend, which rate-limits to 5 concurrent requests per token and maps raw Driftnet items to flat typed Pydantic models before returning them to the UI.

Results are cached in a per-session SQLite DB and auto-purged after 60 minutes.

## Prerequisites

- **Conda** — used to manage the Python environment (see install instructions below)
- **A Driftnet API token** — optional at startup; paste it into the sidebar after launch

### Installing Conda

If you don't have Conda installed, install **Miniconda** (minimal, recommended):

**macOS / Linux:**
```bash
# Download and run the installer
curl -fsSLo miniconda.sh https://repo.anaconda.com/miniconda/Miniconda3-latest-$(uname -s)-$(uname -m).sh
bash miniconda.sh -b -p "$HOME/miniconda3"

# Add conda to your shell (pick one)
~/miniconda3/bin/conda init bash   # for bash
~/miniconda3/bin/conda init zsh    # for zsh

# Restart your terminal, then verify
conda --version
```

**Windows:**
Download and run the installer from https://docs.conda.io/en/latest/miniconda.html

## Setup

**First time only** — creates the `driftnet-demo-ui` conda env and installs all dependencies:

```bash
bash 0_setup.sh
```

If `conda` is not found, the script will print an error and exit.

## Personal configuration (.env.local)

Machine-specific settings (API token, corporate CA bundle) go in `.env.local` at the project root. This file is gitignored and never committed.

```bash
cp env.local.example .env.local
# then edit .env.local with your values
```

`env.local.example` documents all available options with inline comments. The two most common settings:

**API token** — choose one approach:

```bash
# Option A: paste it directly
export DRIFTNET_API_TOKEN="dn_live_xxxxxxxxxxxx"

# Option B: pull from macOS Keychain (no plaintext token on disk)
# Store once: security add-generic-password -a "$USER" -s "Driftnet" -w "dn_live_xxxx"
_dn_token="$(security find-generic-password -a "$USER" -s "Driftnet" -w 2>/dev/null || true)"
[[ -n "${_dn_token}" ]] && export DRIFTNET_API_TOKEN="${_dn_token}"
unset _dn_token
```

**Corporate TLS proxy** — only needed if your network intercepts TLS (Cloudflare Gateway, Zscaler, etc.). Public or home users skip this entirely. `CAs/cloudflare_warp.pem` is committed for SSC SE use. `0_setup.sh` can also copy new bundles from `../../` into `CAs/` automatically:

```bash
export REQUESTS_CA_BUNDLE=./CAs/cloudflare_warp.pem
```

**Port overrides** — if the default ports are already taken on your machine, `1_driftnet-init.sh` auto-increments to the next free port. To pin specific ports instead:

```bash
export API_PORT=8000
export UI_PORT=8501
```

If `.env.local` is absent the script starts fine — the token can always be pasted into the sidebar at runtime.

## Running

Source the init script to activate the env and start both services:

```bash
source ./1_driftnet-init.sh
```

This must be **sourced** (not run directly) so `conda activate` takes effect in your shell.

What it does:
1. Sources `.env.local` if present (token, CA bundle, any other personal config)
2. Activates the `driftnet-demo-ui` conda env
3. Starts the FastAPI backend on `:8000` (logs to `/tmp/driftnet-api.log`)
4. Starts the Streamlit frontend on `:8501`

Both services run in the foreground — **press Ctrl+C to stop everything**.

Then open `http://localhost:8501` in your browser.

### API token

`DRIFTNET_API_TOKEN` is optional at startup. If it is not set, paste it directly into the **API Token** expander in the sidebar. The sidebar shows the masked token prefix so you know what is loaded; the **Validate** button confirms the token is working before you run queries.

## Environment variables

All variables are optional. Set them in `.env.local` or export them before sourcing `1_driftnet-init.sh`.

| Variable | Default | Purpose |
|---|---|---|
| `DRIFTNET_API_TOKEN` | — | Driftnet bearer token (can be set via UI) |
| `DRIFTNET_API_BASE` | `https://api.driftnet.io/v1` | Override for staging or proxy |
| `API_PORT` | `8000` | FastAPI listen port; auto-increments on conflict |
| `UI_PORT` | `8501` | Streamlit listen port; auto-increments on conflict |
| `API_BASE_URL` | `http://localhost:{API_PORT}` | Streamlit → FastAPI base URL (set automatically) |
| `SESSION_DB_DIR` | `data/` | Directory for per-session SQLite files |
| `SESSION_TTL_MINUTES` | `60` | Auto-purge sessions older than this |
| `MAX_RESULTS_PER_STEP` | `200` | Hard cap on results returned per step |
| `REQUESTS_CA_BUNDLE` | — | Path to CA bundle for corporate TLS proxy |

## Development

```bash
# Lint and format
ruff check . && ruff format .

# Run tests
pytest -q
```

## Project layout

```
driftnet-demo/
├── 0_setup.sh              # First-time env setup (run once)
├── 1_driftnet-init.sh      # Session startup (source each time)
├── env.local.example       # Template for .env.local (copy and edit; never committed)
├── api/
│   ├── main.py             # FastAPI app, lifespan, route registration
│   ├── driftnet.py         # Async DriftnetClient (httpx, Semaphore(5))
│   ├── cache.py            # Per-session SQLite helpers + TTL purge
│   ├── models.py           # Pydantic v2 response models
│   ├── dql.py              # dql_and / dql_or / dql_not composers
│   └── routes/             # One module per endpoint
│       ├── admin.py        # Token, quota, validate, session delete
│       ├── ct.py, fdns.py, whois.py, scan.py
│       ├── dns.py          # TXT, MX, reverse PTR
│       ├── jarm.py, favicon.py, ja4tscan.py
│       ├── threat.py       # /threat/correlate — JARM + Favicon + JA4TScan + ports
│       └── refs.py         # /ref/cve, /suggest/domains
├── ui/
│   ├── app.py              # Streamlit entrypoint, step router, sidebar
│   ├── config.py           # STEPS, FINGERPRINT_PAGES, ACT3_MODES, ANALYSIS_TOOLS
│   ├── steps/              # One render() per step and tool
│   │   ├── ct.py, fdns.py, whois.py, scan.py
│   │   ├── jarm.py, favicon.py, ja4tscan.py
│   │   ├── threat_correlate.py, cve_exposure.py
│   │   └── act3_soc.py, act3_exposure.py, act3_brand.py
│   └── components/         # Shared widgets
│       ├── tables.py, fingerprint_cards.py, pivots.py
│       └── target_input.py
├── data/                   # Session SQLite files (gitignored)
├── tests/
└── requirements.txt
```
