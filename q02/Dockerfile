FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN useradd --create-home --shell /bin/bash appuser

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY mb-cve.py cves.txt ./
COPY intel/ ./intel/

RUN mkdir -p /data && chown -R appuser:appuser /app /data

USER appuser

CMD ["python3", "mb-cve.py", "sync", "--watchlist", "cves.txt", "--db", "/data/intel.db"]
