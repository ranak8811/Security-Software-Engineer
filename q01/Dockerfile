FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN useradd --create-home --shell /bin/bash appuser

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY easm-scan.py .
COPY easm/ ./easm/

RUN mkdir -p /data && chown -R appuser:appuser /app /data

USER appuser

EXPOSE 8080

CMD ["python3", "easm-scan.py", "serve", "--host", "0.0.0.0", "--port", "8080", "--db", "/data/easm.db"]
