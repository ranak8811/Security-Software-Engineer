# Security Software Engineering & Threat Intelligence Suite

A three-part security engineering repository covering **passive External Attack Surface Management (EASM)**, **CVE-linked malware threat intelligence ingestion**, and **internet-wide exposure triage** using Shodan and Censys Platform.

## Repository Structure

```text
Security-Software-Engineer/
├── q01/                  # Passive EASM CLI scanner & multi-tenant FastAPI service
│   ├── easm/             # Core checks (tls, dns, http_headers, email), SSRF guard, API, worker, DB
│   ├── easm-scan.py      # Unified CLI & HTTP API entrypoint
│   ├── results/          # Sample scan reports (example.com, iana.org, python.org)
│   ├── tests/            # Offline unit & API tests with recorded fixtures
│   ├── Dockerfile        # Non-root Python 3.13 container
│   └── docker-compose.yml
├── q02/                  # MalwareBazaar CVE threat-intelligence ETL pipeline
│   ├── intel/            # 6-stage pipeline, HTTP client, SQLite persistence, models
│   ├── mb-cve.py         # CLI for single CVE export, watchlist sync, and offline replay
│   ├── cves.txt          # Sample CVE watchlist
│   ├── results/          # Sample mb-cve-record/2 JSON export (CVE-2017-11882.json)
│   ├── tests/            # Offline pipeline tests using httpx.MockTransport
│   ├── Dockerfile        # Non-root Python 3.13 container
│   └── docker-compose.yml
└── q03/                  # Passive external exposure & alert triage report
    └── report.md         # Shodan & Censys (CenQL) analysis of Cluster-W and Cluster-P in Japan
```

---

## Modules Overview

### 1. `q01/` — Passive EASM Scanner & Multi-Tenant API (`easm-scan.py`)

A non-intrusive External Attack Surface Management scanner with a shared core library (`easm/`) backing both a CLI and an asynchronous FastAPI service.

- **Pluggable Passive Checks:**
  - **TLS/SSL (`tls`):** X.509 certificate expiry/soon-to-expire detection, deprecated protocol detection (`TLSv1`, `TLSv1.1`, `SSLv3`), weak RSA/ECDSA key sizes, and weak signature algorithms (`MD5`, `SHA-1`).
  - **DNS (`dns`):** Missing `CAA` records, single authoritative `NS`, dangling `CNAME` targets (subdomain takeover risk), credential/token patterns or RFC1918 private IPs leaked in `TXT` records, and linked asset discovery.
  - **HTTP Security Headers (`http_headers`):** Checks for `HSTS`, `CSP`, clickjacking protection (`X-Frame-Options` / `frame-ancestors`), `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Server` / `X-Powered-By` version disclosure.
  - **Email Security (`email`):** Audits `SPF` (missing, `+all`, `?all`), `DMARC` (missing, `p=none`), and common `DKIM` selectors.
- **SSRF & Anti-DNS-Rebinding Protection:** Resolves and validates every target IP (including across HTTP redirect hops), blocking loopback, RFC1918 private, link-local, multicast, CGNAT (`100.64.0.0/10`), and IPv4-mapped IPv6 addresses, and pins connections directly to the validated IP.
- **Multi-Tenant API & Operations:** Tenant API keys (`X-Easm-Tenant-Key`) stored as SHA-256 hashes, strict cross-tenant `404` isolation, `Idempotency-Key` support, background worker queue, cursor-paginated findings, deterministic offline replay (`--replay`), and CI-friendly severity exit codes (`--fail-on`).

See [`q01/README.md`](q01/README.md) for full CLI flags and API endpoints.

---

### 2. `q02/` — MalwareBazaar CVE Threat-Intelligence Pipeline (`mb-cve.py`)

A metadata-only threat-intelligence ingestion pipeline that collects malware sample metadata referencing CVEs from the MalwareBazaar API and outputs deterministic `mb-cve-record/2` JSON.

- **Explicit 6-Stage Pipeline:** `extract → validate → normalise → deduplicate → load → export`.
- **Data Integrity & Replayability:** Stores unchanged raw API responses in a `raw_responses` landing zone for zero-API-call offline re-transformation (`replay`), quarantines malformed records in a `holding_pen` table, and deduplicates samples by `sha256_hash` while merging tags.
- **Incremental Sync & Safe Shutdown:** Tracks per-CVE `watermark_first_seen` checkpoints in SQLite and handles `SIGINT`/`SIGTERM` cleanly to finish the active checkpoint before exiting.
- **Runtime Secret Hygiene:** Reads `MBX_INTEL_TOKEN` strictly from environment variables at runtime (never committed or baked into Docker images).

See [`q02/README.md`](q02/README.md) for usage details and API pagination notes.

---

### 3. `q03/` — External Exposure & Threat Analysis Report (`q03/report.md`)

A passive telemetry assessment of **Cluster-W (`WP2SHELL`)** and **Cluster-P (`PHP2SHELL`)** exposure in **Japan (`JP`)** using **Shodan** and **Censys Platform (CenQL)**.

- **Scope & Findings:** Correlated 218 Censys and 60 Shodan hits across top Japanese ASNs (`AS16509` AWS, `AS9370` SAKURA Internet, `AS8075` Azure, `AS4713` NTT/OCN, `AS63949` Akamai/Linode) and verified cross-platform overlap.
- **False-Positive Triage:** Separated genuine exposure signals from informational and defensive noise, including honeypot canaries (`php2shell-canary`), patched PHP runtime headers (`PHP/7.4.33-php2shell-fix`), security vendor check pages, and CVE advisories.
- **Risk & Remediation:** Documented RCE/data-breach risks (including Japan's APPI notification impact), header hardening (`expose_php = Off`), triage playbooks, and coordination with JPCERT/CC.

---

## Quick Start

### Prerequisites
- Python **3.13+** (`uv` or `pip`)
- Docker / Docker Compose (optional, for containerized execution)

### Running `q01` (EASM Scanner & API)

```bash
cd q01
uv venv .venv --python 3.13 && source .venv/bin/activate
uv pip install -r requirements.txt

# Single-domain passive scan
python3 easm-scan.py example.com

# Or run the API + background worker in Docker
docker compose up --build -d
```

### Running `q02` (CVE Threat-Intel Pipeline)

```bash
cd q02
uv venv .venv --python 3.13 && source .venv/bin/activate
uv pip install -r requirements.txt

export MBX_INTEL_TOKEN="your-malwarebazaar-api-key"

# Export a single CVE
python3 mb-cve.py CVE-2017-11882 --out results/CVE-2017-11882.json

# Incremental watchlist sync
python3 mb-cve.py sync --watchlist cves.txt --db intel.db
```

---

## Testing & Static Analysis

Both `q01` and `q02` test suites run completely offline using recorded fixtures and `httpx.MockTransport` (zero live network calls):

```bash
# In q01/
pytest -v
ruff check .
mypy --strict easm/ easm-scan.py tests/

# In q02/
pytest -v
ruff check .
mypy --strict intel/ mb-cve.py tests/
```

---

## Author

**MD. Anwar Hossain** — [GitHub](https://github.com/ranak8811) · [LinkedIn](https://www.linkedin.com/in/ranak8811/) · [Portfolio](https://anwar-portfolio-a49f2.web.app/)
