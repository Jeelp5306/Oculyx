"""Minimal FastAPI server entrypoint for Dashboard API and built React frontend."""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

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


def main() -> None:
    import uvicorn

    host = os.environ.get("SIEM_HOST", "127.0.0.1")
    port = int(os.environ.get("SIEM_PORT", "8000"))
    uvicorn.run(create_app(), host=host, port=port)


if __name__ == "__main__":
    main()
