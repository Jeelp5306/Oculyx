"""Minimal FastAPI server entrypoint for Dashboard API and built React frontend."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from siem.adapters import OpenSearchAdapter
from siem.agent_api import create_agent_app
from siem.ca import InternalCA
from siem.dashboard_api import create_dashboard_app
from siem.storage import Storage

_DEFAULT_STATIC_DIR = Path(__file__).resolve().parent.parent / "frontend" / "dist"


def create_app(
    storage: Storage | None = None,
    *,
    static_dir: Path | str | None = None,
) -> FastAPI:
    """Build the dashboard FastAPI app and optionally serve built frontend assets."""
    db_path = os.environ.get("SIEM_DB_PATH", "siem.db")
    store = storage if storage is not None else Storage(db_path)
    app = create_dashboard_app(store)

    dist_env = os.environ.get("SIEM_STATIC_DIR")
    resolved_dir = Path(static_dir or dist_env or _DEFAULT_STATIC_DIR).resolve()
    index_file = resolved_dir / "index.html"

    if index_file.is_file():
        assets_dir = resolved_dir / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="frontend-assets")

        @app.get("/", include_in_schema=False)
        def serve_root() -> FileResponse:
            return FileResponse(index_file)

        @app.get("/{full_path:path}", include_in_schema=False)
        def serve_spa(full_path: str) -> FileResponse:
            if full_path == "v1" or full_path.startswith("v1/"):
                raise HTTPException(status_code=404, detail="Not found")
            candidate = (resolved_dir / full_path).resolve()
            if candidate.is_file() and candidate.is_relative_to(resolved_dir):
                return FileResponse(candidate)
            return FileResponse(index_file)

    return app


def create_agent_server_app(
    storage: Storage | None = None,
    ca: InternalCA | None = None,
) -> FastAPI:
    """Build the agent ingest/enrolment FastAPI app using env config."""
    db_path = os.environ.get("SIEM_DB_PATH", "siem.db")
    store = storage if storage is not None else Storage(db_path)
    ca_dir = os.environ.get("SIEM_CA_DIR")
    authority = ca if ca is not None else InternalCA(ca_dir)
    opensearch = OpenSearchAdapter.from_env()
    return create_agent_app(store, authority, opensearch=opensearch)


class _LazyASGIApp:
    """Defer Storage/DB initialization until the first ASGI lifespan/request call."""

    def __init__(self) -> None:
        self._app: FastAPI | None = None

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if self._app is None:
            self._app = create_app()
        await self._app(scope, receive, send)


app = _LazyASGIApp()


async def _serve_dual(
    host: str,
    dashboard_port: int,
    agent_port: int,
    storage: Storage,
) -> None:
    import uvicorn

    dashboard_server = uvicorn.Server(
        uvicorn.Config(create_app(storage), host=host, port=dashboard_port, log_level="info")
    )
    servers = [dashboard_server.serve()]
    if agent_port > 0:
        agent_app = create_agent_server_app(storage)
        agent_server = uvicorn.Server(
            uvicorn.Config(agent_app, host=host, port=agent_port, log_level="info")
        )
        servers.append(agent_server.serve())
    await asyncio.gather(*servers)


def main() -> None:
    db_path = os.environ.get("SIEM_DB_PATH", "siem.db")
    host = os.environ.get("SIEM_HOST", "0.0.0.0")
    dashboard_port = int(os.environ.get("SIEM_PORT", "8000"))
    agent_port = int(os.environ.get("SIEM_AGENT_PORT", "8443"))
    storage = Storage(db_path)
    asyncio.run(_serve_dual(host, dashboard_port, agent_port, storage))


if __name__ == "__main__":
    main()
