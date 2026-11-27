"""FastAPI HTTP service sharing the same core scanner library."""

from __future__ import annotations

import hashlib
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from easm.db import Database
from easm.input_norm import InvalidDomainError, normalize_domain
from easm.worker import ScanFn, ScanWorker


class APIError(Exception):
    """Consistent JSON error exception for all API error responses."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status_code = status_code
        self.code = code
        self.message = message
        self.headers = headers or {}


class CreateScanRequest(BaseModel):
    domains: list[str] = Field(min_length=1, max_length=100)


def _canonical_body_hash(domains: list[str]) -> str:
    payload = json.dumps({"domains": domains}, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def create_app(
    db_path: Path,
    rate_limit_per_min: int = 30,
    max_concurrent_jobs: int = 4,
    scan_fn: ScanFn | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application with background worker."""
    db = Database(db_path)
    worker = ScanWorker(
        db=db,
        max_concurrent_jobs=max_concurrent_jobs,
        scan_fn=scan_fn,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await worker.start()
        try:
            yield
        finally:
            await worker.stop()

    app = FastAPI(title="EASM Scanner API", version="1.0.0", lifespan=lifespan)

    # --- Unified JSON Error Handlers ---

    @app.exception_handler(APIError)
    async def handle_api_error(_req: Request, exc: APIError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": {"code": exc.code, "message": exc.message}},
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(_req: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={"error": {"code": "validation_error", "message": str(exc.errors())}},
        )

    @app.exception_handler(HTTPException)
    async def handle_http_exception(_req: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": {"code": "http_error", "message": str(exc.detail)}},
        )

    # --- Auth & Rate Limit Dependency ---

    def require_tenant(
        x_easm_tenant_key: str | None = Header(default=None, alias="X-Easm-Tenant-Key"),
    ) -> str:
        if not x_easm_tenant_key:
            raise APIError(401, "unauthorized", "Missing X-Easm-Tenant-Key header.")
        tenant_id = db.authenticate_key(x_easm_tenant_key)
        if tenant_id is None:
            raise APIError(401, "unauthorized", "Invalid or revoked API key.")

        allowed, retry_after = db.check_rate_limit(tenant_id, rate_limit_per_min)
        if not allowed:
            raise APIError(
                429,
                "rate_limited",
                "Rate limit exceeded. Try again later.",
                headers={"Retry-After": str(retry_after)},
            )
        return tenant_id

    # --- Operational Endpoints ---

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz() -> dict[str, str]:
        return {"status": "ready"}

    # --- Core Scan Endpoints ---

    @app.post("/v1/scans", status_code=202)
    async def submit_scan(
        body: CreateScanRequest,
        tenant_id: str = Depends(require_tenant),
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        req_hash = _canonical_body_hash(body.domains)

        if idempotency_key:
            idem = db.check_or_begin_idempotency(tenant_id, idempotency_key, req_hash)
            state = idem["state"]
            if state == "mismatch":
                raise APIError(
                    422,
                    "idempotency_mismatch",
                    "Idempotency-Key reused with a different request body.",
                )
            if state == "in_progress":
                raise APIError(
                    409,
                    "idempotency_conflict",
                    "A request with this Idempotency-Key is still being processed.",
                )
            if state == "replay":
                return JSONResponse(
                    status_code=int(idem["status_code"]),
                    content=idem["response"],
                    headers={"Location": f"/v1/scans/{idem['scan_id']}"},
                )

        normalized_domains: list[str] = []
        try:
            for raw in body.domains:
                norm = normalize_domain(raw)
                if norm not in normalized_domains:
                    normalized_domains.append(norm)
        except InvalidDomainError as exc:
            if idempotency_key:
                db.delete_idempotency(tenant_id, idempotency_key)
            raise APIError(400, "invalid_domain", str(exc)) from exc

        scan_id = db.create_scan(tenant_id, normalized_domains)
        response_payload = {
            "scan_id": scan_id,
            "status": "queued",
            "domains": normalized_domains,
        }
        if idempotency_key:
            db.complete_idempotency(tenant_id, idempotency_key, scan_id, response_payload, 202)

        return JSONResponse(
            status_code=202,
            content=response_payload,
            headers={"Location": f"/v1/scans/{scan_id}"},
        )

    @app.get("/v1/scans/{scan_id}")
    async def get_scan_status(
        scan_id: str,
        tenant_id: str = Depends(require_tenant),
    ) -> dict[str, Any]:
        # Return 404 (never 403) if scan does not exist or belongs to another tenant
        scan = db.get_scan_for_tenant(scan_id, tenant_id)
        if scan is None:
            raise APIError(404, "not_found", f"Scan '{scan_id}' not found.")
        return scan

    @app.delete("/v1/scans/{scan_id}")
    async def cancel_scan(
        scan_id: str,
        tenant_id: str = Depends(require_tenant),
    ) -> dict[str, str]:
        cancelled = db.cancel_scan(scan_id, tenant_id)
        if not cancelled:
            raise APIError(404, "not_found", f"Scan '{scan_id}' not found.")
        return {"scan_id": scan_id, "status": "cancelled"}

    @app.get("/v1/scans/{scan_id}/findings")
    async def get_scan_findings(
        scan_id: str,
        tenant_id: str = Depends(require_tenant),
        severity: str | None = Query(default=None),
        check: str | None = Query(default=None),
        domain: str | None = Query(default=None),
        cursor: int = Query(default=0, ge=0),
        limit: int = Query(default=50, ge=1, le=200),
    ) -> dict[str, Any]:
        result = db.list_findings_cursor(
            scan_id=scan_id,
            tenant_key_id=tenant_id,
            severity=severity,
            check=check,
            domain=domain,
            cursor=cursor,
            limit=limit,
        )
        if result is None:
            raise APIError(404, "not_found", f"Scan '{scan_id}' not found.")
        items, next_cursor = result
        return {"scan_id": scan_id, "items": items, "next_cursor": next_cursor}

    @app.get("/v1/domains/{domain}/findings")
    async def get_domain_findings(
        domain: str,
        tenant_id: str = Depends(require_tenant),
    ) -> dict[str, Any]:
        try:
            norm = normalize_domain(domain)
        except InvalidDomainError as exc:
            raise APIError(400, "invalid_domain", str(exc)) from exc
        items = db.get_latest_domain_findings(norm, tenant_id)
        return {"domain": norm, "items": items}

    return app
