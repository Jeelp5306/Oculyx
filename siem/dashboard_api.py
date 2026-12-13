"""Dashboard FastAPI router and app (auth, RBAC, audit trail, device revocation)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, FastAPI, Query, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from siem.auth import (
    DashboardAPIError,
    UserRole,
    create_auth_router,
    error_payload,
    request_id,
    require_csrf,
    require_roles,
)
from siem.storage import Storage


def create_dashboard_router(
    storage: Storage,
    *,
    clock: Callable[[], datetime] | None = None,
    rate_limit_max_requests: int = 100,
    rate_limit_window_seconds: int = 60,
) -> APIRouter:
    """Build the /v1 dashboard API router."""
    get_now = clock or (lambda: datetime.now(timezone.utc))

    def _bind_runtime(request: Request) -> None:
        request.state.storage = storage
        request.state.clock = get_now

    router = APIRouter(prefix="/v1", dependencies=[Depends(_bind_runtime)])
    router.include_router(
        create_auth_router(
            storage,
            clock=get_now,
            rate_limit_max_requests=rate_limit_max_requests,
            rate_limit_window_seconds=rate_limit_window_seconds,
        )
    )

    @router.get("/health", tags=["health"])
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @router.get("/audit", tags=["audit"])
    def list_audit(
        limit: int = Query(default=100, ge=1, le=500),
        _session: dict[str, Any] = Depends(require_roles(UserRole.ADMIN, UserRole.AUDITOR)),
    ) -> dict[str, Any]:
        return {"items": storage.list_audit_logs(limit=limit)}

    @router.delete("/devices/{device_id}", tags=["devices"])
    def revoke_device(
        device_id: str,
        session: dict[str, Any] = Depends(require_roles(UserRole.ADMIN)),
        _csrf: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        revoked = storage.revoke_device(device_id, actor=session["username"], now=get_now())
        if revoked is None:
            raise DashboardAPIError(
                status.HTTP_404_NOT_FOUND,
                "device_not_found",
                f"Device '{device_id}' was not found.",
            )
        return {"device": revoked}

    return router


def create_dashboard_app(
    storage: Storage | None = None,
    *,
    clock: Callable[[], datetime] | None = None,
    rate_limit_max_requests: int = 100,
    rate_limit_window_seconds: int = 60,
) -> FastAPI:
    """Create the FastAPI application for the dashboard surface."""
    store = storage or Storage()
    get_now = clock or (lambda: datetime.now(timezone.utc))
    app = FastAPI(title="Hybrid SIEM Dashboard API", version="1.0.0")
    app.state.storage = store
    app.state.clock = get_now

    @app.exception_handler(DashboardAPIError)
    async def _handle_api_error(request: Request, exc: DashboardAPIError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=error_payload(exc.code, exc.message, request_id(request)),
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content=error_payload("invalid_request", str(exc.errors()), request_id(request)),
        )

    app.include_router(
        create_dashboard_router(
            store,
            clock=get_now,
            rate_limit_max_requests=rate_limit_max_requests,
            rate_limit_window_seconds=rate_limit_window_seconds,
        )
    )
    return app
