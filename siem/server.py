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
from siem.agent_tls import agent_tls_mode, ensure_server_certificate, uvicorn_tls_options
from siem.auth import UserRole, ensure_user
from siem.ca import InternalCA
from siem.dashboard_api import create_dashboard_app
from siem.intel import configure_persistent_secret_dir
from siem.storage import Storage

_BUNDLE_ROOT = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
_DEFAULT_STATIC_DIR = _BUNDLE_ROOT / "frontend" / "dist"
# Short, so a new address (DHCP, VPN) is in the certificate before agents notice.
_SERVER_CERT_CHECK_SECONDS = 60


def create_app(
    storage: Storage | None = None,
    *,
    static_dir: Path | str | None = None,
) -> FastAPI:
    """Build the dashboard FastAPI app and optionally serve built frontend assets."""
    db_path = os.environ.get("SIEM_DB_PATH", "siem.db")
    store = storage if storage is not None else Storage(db_path)
    if store.db_path != ":memory:" and not store.db_path.startswith("file:"):
        configure_persistent_secret_dir(Path(store.db_path).resolve().parent)
    else:
        configure_persistent_secret_dir(None)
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
    return create_agent_app(
        store,
        authority,
        opensearch=opensearch,
        trust_client_cert_header=agent_tls_mode() == "proxy",
    )


def build_agent_server_config(storage: Storage, *, host: str, port: int) -> Any:
    """Build the agent listener: mTLS by default, or loopback HTTP behind a trusted proxy."""
    import uvicorn

    ca_dir = Path(_resolve_default_ca_dir(storage.db_path))
    ca = InternalCA(ca_dir)
    app = create_agent_server_app(storage, ca)
    if agent_tls_mode() == "proxy":
        proxy_host = os.environ.get("SIEM_AGENT_HOST", "127.0.0.1")
        return uvicorn.Config(app, host=proxy_host, port=port, log_level="info")
    crt_path, key_path, _ = ensure_server_certificate(ca, ca_dir)
    return uvicorn.Config(
        app,
        host=host,
        port=port,
        log_level="info",
        **uvicorn_tls_options(crt_path, key_path, ca_dir / "ca.crt"),
    )


async def _keep_server_certificate_fresh(config: Any) -> None:
    """Reissue the listener certificate when it nears expiry or this machine's addresses change."""
    ca_dir = Path(_resolve_default_ca_dir())
    while True:
        await asyncio.sleep(_SERVER_CERT_CHECK_SECONDS)
        try:
            crt_path, key_path, reissued = await asyncio.to_thread(
                lambda: ensure_server_certificate(InternalCA(ca_dir), ca_dir)
            )
            if reissued:
                config.ssl.load_cert_chain(crt_path, key_path)
        except (OSError, ValueError) as exc:
            print(f"Agent TLS certificate refresh failed, will retry: {exc}", file=sys.stderr)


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
    refresher: asyncio.Task[None] | None = None
    if agent_port > 0:
        agent_config = build_agent_server_config(storage, host=host, port=agent_port)
        servers.append(uvicorn.Server(agent_config).serve())
        if agent_config.is_ssl:
            refresher = asyncio.create_task(_keep_server_certificate_fresh(agent_config))
    try:
        await asyncio.gather(*servers)
    finally:
        if refresher is not None:
            refresher.cancel()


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


def _resolve_default_db_path() -> str:
    """Resolve the default SQLite path, finding a parent project siem.db when launched from dist/."""
    env_val = os.environ.get("SIEM_DB_PATH")
    if env_val:
        return env_val
    cwd_db = Path.cwd() / "siem.db"
    if cwd_db.is_file():
        return str(cwd_db)
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        for candidate in (exe_dir / "siem.db", exe_dir.parent / "siem.db"):
            if candidate.is_file():
                return str(candidate)
    return "siem.db"


def _resolve_default_ca_dir(db_path: str | None = None) -> str:
    """Resolve the default CA directory next to the active database or project root."""
    env_val = os.environ.get("SIEM_CA_DIR")
    if env_val:
        return env_val
    cwd_ca = Path.cwd() / "data" / "ca"
    if cwd_ca.is_dir():
        return str(cwd_ca)
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        for base in (exe_dir, exe_dir.parent):
            ca_cand = base / "data" / "ca"
            if ca_cand.is_dir() or (base / "siem.db").is_file():
                return str(ca_cand)
    if db_path and Path(db_path).resolve().parent != Path.cwd().resolve():
        return str(Path(db_path).resolve().parent / "data" / "ca")
    return "data/ca"


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Oculyx SIEM Server (Dashboard + Agent Ingest)")
    parser.add_argument("--host", default=os.environ.get("SIEM_HOST", "0.0.0.0"), help="Bind host")
    parser.add_argument("--port", type=int, default=int(os.environ.get("SIEM_PORT", "8000")), help="Dashboard HTTP port")
    parser.add_argument("--agent-port", type=int, default=int(os.environ.get("SIEM_AGENT_PORT", "8443")), help="Agent ingest port (0 disables)")
    parser.add_argument("--db", default=None, help="SQLite database path")
    parser.add_argument("--ca-dir", default=None, help="Internal CA directory")
    parser.add_argument("--create-admin", metavar="USERNAME", help="Interactively create/ensure an mssp_admin user and exit")
    parser.add_argument("--no-browser", action="store_true", help="Do not automatically open the browser")
    args = parser.parse_args(argv)

    args.db = args.db or _resolve_default_db_path()
    args.ca_dir = args.ca_dir or _resolve_default_ca_dir(args.db)

    os.environ["SIEM_DB_PATH"] = args.db
    os.environ["SIEM_CA_DIR"] = args.ca_dir
    os.environ["SIEM_AGENT_PORT"] = str(args.agent_port)
    os.environ.setdefault("SIEM_COOKIE_SECURE", "false")

    storage = Storage(args.db)
    if args.create_admin:
        _bootstrap_admin_if_needed(storage, args.create_admin)
        return
    _bootstrap_admin_if_needed(storage, None)

    browser_host = "127.0.0.1" if args.host in {"0.0.0.0", "::"} else args.host
    dash_url = f"http://{browser_host}:{args.port}"
    if args.agent_port <= 0:
        agent_line = "disabled"
    elif agent_tls_mode() == "proxy":
        agent_line = f"port {args.agent_port}, plain HTTP for a TLS-terminating reverse proxy"
    else:
        agent_line = f"https://{args.host}:{args.agent_port} (mutual TLS)"
    print(
        f"Oculyx SIEM starting\n"
        f"  Dashboard UI : {dash_url}\n"
        f"  Agent API    : {agent_line}\n"
        f"  Database     : {Path(args.db).resolve()}\n"
        f"  CA Directory : {Path(args.ca_dir).resolve()} (give agents ca.crt, never the .key files)",
        flush=True,
    )
    if not args.no_browser and getattr(sys, "frozen", False):
        threading.Thread(target=_open_browser_when_ready, args=(dash_url,), daemon=True).start()

    asyncio.run(_serve_dual(args.host, args.port, args.agent_port, storage))


if __name__ == "__main__":
    main()
