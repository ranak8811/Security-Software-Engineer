# Q01: EASM Python Scanner (`easm-scan.py`)

Passive External Attack Surface Management (EASM) scanner that evaluates a domain's external security posture using public, non-intrusive checks (`tls`, `dns`, `http_headers`, `email`). Both the CLI and HTTP API share the same core library (`easm/`).

## Supported Python Version
- Python **3.13+** (tested on Python 3.13.3)

## Setup (Local with `uv` or `pip`)

```bash
cd q01
uv venv .venv --python 3.13
source .venv/bin/activate
uv pip install -r requirements.txt
```

## CLI Usage

```bash
# Single domain (report to stdout, logs to stderr)
python3 easm-scan.py example.com

# Batch scan with bounded concurrency and raw observation capture
python3 easm-scan.py --input domains.txt --out results/ --concurrency 20 --save-raw raw_obs/

# Offline deterministic replay (zero network I/O)
python3 easm-scan.py --replay raw_obs/

# CI-friendly exit codes (--fail-on critical|high|medium|low|info)
python3 easm-scan.py example.com --fail-on high
```

## HTTP API Service

```bash
# 1. Create a tenant API key (plaintext is shown once, stored as SHA-256 hash)
python3 easm-scan.py keys create --name dev-client

# 2. Start the API server + background worker
python3 easm-scan.py serve --port 8080 --db easm.db
```

Key endpoints:
- `POST /v1/scans` (requires `X-Easm-Tenant-Key`, honours `Idempotency-Key`, returns `202` + `Location`)
- `GET /v1/scans/{id}` (status and per-domain progress; returns `404` for other tenants)
- `GET /v1/scans/{id}/findings` (filter by `severity`, `check`, `domain`; cursor pagination)
- `DELETE /v1/scans/{id}` (cancel queued/running scan)
- `GET /v1/domains/{domain}/findings` (latest findings for a domain)
- `GET /healthz`, `GET /readyz`

## Running Tests & Static Checks

All tests run offline with recorded fixtures and stubbed network checks:

```bash
pytest -v
ruff check .
mypy --strict easm/ easm-scan.py tests/
```

## Docker (Non-Root Container)

Start the API + background worker (using Docker or Colima on macOS):

```bash
docker compose up --build -d
```

Run the CLI inside the same image:

```bash
docker compose run --rm easm-api python3 easm-scan.py example.com
docker compose run --rm easm-api python3 easm-scan.py keys create --name docker-client --db /data/easm.db
```
