# Q02: MalwareBazaar CVE Threat-Intel Pipeline (`mb-cve.py`)

Metadata-only threat-intelligence ingestion pipeline that collects malware sample metadata referencing CVEs from the MalwareBazaar API, validates and quarantines malformed records (`holding_pen`), stores normalized many-to-many records in SQLite with raw landing zone replayability and incremental checkpoints, and exports deterministic `mb-cve-record/2` JSON.

## Supported Python Version
- Python **3.13+** (tested on Python 3.13.3)

## API Behavior Note (Pagination vs Limit)
MalwareBazaar's `get_taginfo` endpoint (used to query CVE tags) does **not** support cursor/page pagination; it returns the latest records up to `limit` (default `10`). This pipeline documents and honours that limit, stores raw responses unchanged in `raw_responses`, and tracks per-CVE `watermark_first_seen` checkpoints for incremental syncs.

## Setup (Local with `uv` or `pip`)

```bash
cd q02
uv venv .venv --python 3.13
source .venv/bin/activate
uv pip install -r requirements.txt
```

## Usage

Set your free MalwareBazaar API key at runtime (never commit it):

```bash
export MBX_INTEL_TOKEN="your-api-key-here"

# Single CVE export
python3 mb-cve.py CVE-2017-11882 --out results/CVE-2017-11882.json

# Watchlist incremental sync
python3 mb-cve.py sync --watchlist cves.txt --db intel.db

# Offline re-transformation from raw landing zone (zero API calls)
python3 mb-cve.py replay --db intel.db
```

## Running Tests & Static Checks

All tests use `httpx.MockTransport` with zero live API calls:

```bash
pytest -v
ruff check .
mypy --strict intel/ mb-cve.py tests/
```

## Docker (Non-Root Container)

Pass `MBX_INTEL_TOKEN` at runtime (never baked into the image):

```bash
MBX_INTEL_TOKEN="your-api-key-here" docker compose up --build
```
