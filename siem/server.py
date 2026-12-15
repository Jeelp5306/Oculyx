"""Minimal FastAPI server entrypoint for Dashboard API and built React frontend."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from siem.adapters import OpenSearchAdapter
from siem.agent_api import create_agent_app
from siem.auth import UserRole, ensure_user
from siem.ca import InternalCA
from siem.dashboard_api import create_dashboard_app
from siem.storage import Storage

_BUNDLE_ROOT = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
_DEFAULT_STATIC_DIR = _BUNDLE_ROOT / "frontend" / "dist"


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


def _bootstrap_admin_if_needed(storage: Storage, username: str | None) -> None:
    """Create an initial mssp_admin account via interactive prompt when requested or DB is empty."""
    with storage._lock:
        has_users = storage._conn.execute("SELECT 1 FROM users LIMIT 1").fetchone() is not None
    if username is None and has_users:
        return
    if username is None and not sys.stdin.isatty():
        return
    if username is None:
        print("No dashboard users found in database. Create the first admin account:")
        entered = input("Username [admin]: ").strip()
        target_user = entered or "admin"
    else:
        target_user = username.strip() or "admin"

    while True:
        pw = getpass.getpass(f"Password for '{target_user}' (min 8 chars): ")
        if len(pw) >= 8:
            break
        print("Password must be at least 8 characters.")
    rec = ensure_user(storage, target_user, pw, UserRole.MSSP_ADMIN)
    print(f"Admin user '{rec['username']}' ready (role={rec['role']}).")
    print(f"Add TOTP MFA secret to your authenticator app: {rec['totp_secret']}")


def _open_browser_when_ready(url: str) -> None:
    for _ in range(40):
        try:
            with urllib.request.urlopen(f"{url}/v1/health", timeout=0.5):
                webbrowser.open(url)
                return
        except Exception:
            time.sleep(0.25)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Oculyx SIEM Server (Dashboard + Agent Ingest)")
    parser.add_argument("--host", default=os.environ.get("SIEM_HOST", "0.0.0.0"), help="Bind host")
    parser.add_argument("--port", type=int, default=int(os.environ.get("SIEM_PORT", "8000")), help="Dashboard HTTP port")
    parser.add_argument("--agent-port", type=int, default=int(os.environ.get("SIEM_AGENT_PORT", "8443")), help="Agent ingest port (0 disables)")
    parser.add_argument("--db", default=os.environ.get("SIEM_DB_PATH", "siem.db"), help="SQLite database path")
    parser.add_argument("--ca-dir", default=os.environ.get("SIEM_CA_DIR", "data/ca"), help="Internal CA directory")
    parser.add_argument("--create-admin", metavar="USERNAME", help="Interactively create/ensure an mssp_admin user and exit")
    parser.add_argument("--no-browser", action="store_true", help="Do not automatically open the browser")
    args = parser.parse_args(argv)

    os.environ["SIEM_DB_PATH"] = args.db
    os.environ["SIEM_CA_DIR"] = args.ca_dir
    os.environ.setdefault("SIEM_COOKIE_SECURE", "false")

    storage = Storage(args.db)
    if args.create_admin:
        _bootstrap_admin_if_needed(storage, args.create_admin)
        return
    _bootstrap_admin_if_needed(storage, None)

    browser_host = "127.0.0.1" if args.host in {"0.0.0.0", "::"} else args.host
    dash_url = f"http://{browser_host}:{args.port}"
    print(
        f"Oculyx SIEM starting\n"
        f"  Dashboard UI : {dash_url}\n"
        f"  Agent API    : http://{args.host}:{args.agent_port}\n"
        f"  Database     : {Path(args.db).resolve()}\n"
        f"  CA Directory : {Path(args.ca_dir).resolve()}",
        flush=True,
    )
    if not args.no_browser and getattr(sys, "frozen", False):
        threading.Thread(target=_open_browser_when_ready, args=(dash_url,), daemon=True).start()

    asyncio.run(_serve_dual(args.host, args.port, args.agent_port, storage))


if __name__ == "__main__":
    main()
