"""Dashboard authentication (scrypt + TOTP MFA), hardened sessions, CSRF, and RBAC."""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import os
import secrets
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from typing import Any
from uuid import uuid4

import pyotp
from fastapi import APIRouter, Depends, Request, Response, status
from pydantic import BaseModel, Field

from siem.agent_api import SlidingWindowRateLimiter
from siem.schema import _normalize_utc
from siem.storage import Storage, hash_token

SESSION_COOKIE_NAME = "siem_session"
CSRF_HEADER_NAME = "X-CSRF-Token"
SESSION_IDLE_TIMEOUT = timedelta(minutes=30)
SESSION_MAX_LIFETIME = timedelta(hours=8)
MFA_CHALLENGE_TTL_SECONDS = 300
MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 900

_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32


class UserRole(StrEnum):
    ADMIN = "admin"
    ANALYST = "analyst"
    AUDITOR = "auditor"
    MSSP_ADMIN = "mssp_admin"
    MSSP_ANALYST = "mssp_analyst"
    TENANT_ADMIN = "tenant_admin"
    TENANT_VIEWER = "tenant_viewer"


MSSP_ROLES = frozenset({UserRole.MSSP_ADMIN, UserRole.MSSP_ANALYST})


class DashboardAPIError(Exception):
    """Structured API error matching docs/api.md error envelope."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.headers = headers


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=512)


class MFARequest(BaseModel):
    challenge_token: str = Field(min_length=1, max_length=512)
    code: str = Field(min_length=6, max_length=16)


def request_id(request: Request) -> str:
    header_id = request.headers.get("x-request-id", "").strip()
    return header_id or f"req_{uuid4().hex[:8]}"


def error_payload(code: str, message: str, req_id: str) -> dict[str, Any]:
    return {"error": {"code": code, "message": message, "request_id": req_id}}


def hash_password(password: str) -> str:
    """Hash a password using stdlib scrypt with a random 16-byte salt."""
    salt = os.urandom(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    salt_b64 = base64.b64encode(salt).decode("ascii")
    dk_b64 = base64.b64encode(dk).decode("ascii")
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt_b64}${dk_b64}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored scrypt hash in constant time."""
    try:
        algo, n_s, r_s, p_s, salt_b64, dk_b64 = stored_hash.split("$", 5)
        if algo != "scrypt":
            return False
        salt = base64.b64decode(salt_b64.encode("ascii"), validate=True)
        expected = base64.b64decode(dk_b64.encode("ascii"), validate=True)
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


def create_user(
    storage: Storage,
    username: str,
    password: str,
    role: UserRole | str,
    *,
    tenant_id: str = "default",
    totp_secret: str | None = None,
) -> dict[str, Any]:
    """Create a dashboard user with scrypt password hash and TOTP secret."""
    clean_role = str(UserRole(role))
    secret = totp_secret or pyotp.random_base32()
    return storage.create_user(
        username, hash_password(password), clean_role, secret, tenant_id=tenant_id
    )


def ensure_user(
    storage: Storage,
    username: str,
    password: str,
    role: UserRole | str,
    *,
    tenant_id: str = "default",
    totp_secret: str | None = None,
) -> dict[str, Any]:
    """Idempotently provision a dashboard user if absent."""
    clean_role = str(UserRole(role))
    secret = totp_secret or pyotp.random_base32()
    return storage.ensure_user(
        username, hash_password(password), clean_role, secret, tenant_id=tenant_id
    )


def resolve_tenant_scope(
    session: dict[str, Any],
    requested_tenant_id: str | None = None,
    *,
    for_write: bool = False,
) -> str | None:
    """Enforce server-side tenant isolation; only MSSP roles may query/switch tenants."""
    user_tenant = str(session.get("tenant_id") or "default")
    req_tid = requested_tenant_id.strip() if requested_tenant_id else None
    if session.get("role") in MSSP_ROLES:
        if req_tid:
            return req_tid
        return user_tenant if for_write else None
    if req_tid is not None and req_tid != user_tenant:
        raise DashboardAPIError(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Cross-tenant access denied.",
        )
    return user_tenant


def _cookie_secure() -> bool:
    """Default Secure cookies on; allow explicit SIEM_COOKIE_SECURE=false for local HTTP dev."""
    return os.environ.get("SIEM_COOKIE_SECURE", "true").strip().lower() not in {"false", "0", "no"}


def _resolve_runtime(request: Request) -> tuple[Storage, Callable[[], datetime]]:
    storage = getattr(request.state, "storage", None) or getattr(request.app.state, "storage", None)
    if storage is None:
        raise RuntimeError("Dashboard storage is not bound to request or app state.")
    clock = getattr(request.state, "clock", None) or getattr(request.app.state, "clock", None)
    return storage, clock or (lambda: datetime.now(timezone.utc))


def _check_lockout(
    storage: Storage,
    user: dict[str, Any],
    now: datetime,
    *,
    action: str,
) -> None:
    locked_until = user.get("locked_until")
    if not locked_until:
        return
    locked_dt = _normalize_utc(locked_until)
    if now < locked_dt:
        retry_after = max(1, math.ceil((locked_dt - now).total_seconds()))
        storage.append_audit_log(
            actor=user["username"],
            action=action,
            target=user["username"],
            details={"retry_after": retry_after},
            now=now,
        )
        raise DashboardAPIError(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "account_locked",
            "Account is temporarily locked due to repeated failed attempts.",
            headers={"Retry-After": str(retry_after)},
        )


def require_session(request: Request) -> dict[str, Any]:
    """Validate siem_session cookie, enforce idle (30m) and max (8h) timeouts, and touch activity."""
    # Surface separation: dashboard never trusts client cert headers or TLS peer cert.
    storage, get_now = _resolve_runtime(request)
    now = get_now()
    raw_cookie = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_cookie:
        raise DashboardAPIError(
            status.HTTP_401_UNAUTHORIZED,
            "not_authenticated",
            "Authentication required.",
        )

    session_id_hash = hash_token(raw_cookie)
    session = storage.get_session(session_id_hash)
    if session is None:
        raise DashboardAPIError(
            status.HTTP_401_UNAUTHORIZED,
            "not_authenticated",
            "Session is invalid or expired.",
        )

    expires_at = _normalize_utc(session["expires_at"])
    last_active_at = _normalize_utc(session["last_active_at"])
    if now >= expires_at or now >= last_active_at + SESSION_IDLE_TIMEOUT:
        storage.delete_session(session_id_hash)
        storage.append_audit_log(
            actor=session["username"],
            action="auth.session_expired",
            target=session["username"],
            now=now,
        )
        raise DashboardAPIError(
            status.HTTP_401_UNAUTHORIZED,
            "session_expired",
            "Session has expired.",
        )

    storage.touch_session(session_id_hash, now=now)
    return session


def require_csrf(
    request: Request,
    session: dict[str, Any] = Depends(require_session),
) -> dict[str, Any]:
    """Enforce X-CSRF-Token header matching the authenticated session."""
    storage, get_now = _resolve_runtime(request)
    provided = request.headers.get(CSRF_HEADER_NAME.lower(), "")
    if not provided or not hmac.compare_digest(provided, session["csrf_token"]):
        storage.append_audit_log(
            actor=session["username"],
            action="auth.csrf_failed",
            target=request.url.path,
            details={"method": request.method},
            now=get_now(),
        )
        raise DashboardAPIError(
            status.HTTP_403_FORBIDDEN,
            "invalid_csrf_token",
            "Missing or invalid CSRF token.",
        )
    return session


def require_roles(*allowed_roles: UserRole | str) -> Callable[..., dict[str, Any]]:
    """Return a FastAPI dependency enforcing the allowed RBAC roles."""
    allowed = frozenset(str(UserRole(r)) for r in allowed_roles)

    def _enforce_role(
        request: Request,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        if session["role"] not in allowed:
            storage, get_now = _resolve_runtime(request)
            storage.append_audit_log(
                actor=session["username"],
                action="auth.rbac_denied",
                target=request.url.path,
                details={
                    "role": session["role"],
                    "required_roles": sorted(allowed),
                    "method": request.method,
                },
                now=get_now(),
            )
            raise DashboardAPIError(
                status.HTTP_403_FORBIDDEN,
                "forbidden",
                "Role not allowed for this action.",
            )
        return session

    return _enforce_role


def create_auth_router(
    storage: Storage,
    *,
    clock: Callable[[], datetime] | None = None,
    rate_limit_max_requests: int = 100,
    rate_limit_window_seconds: int = 60,
) -> APIRouter:
    """Create /auth routes for login, TOTP MFA, logout, and session inspection."""
    router = APIRouter(prefix="/auth", tags=["auth"])
    get_now = clock or (lambda: datetime.now(timezone.utc))
    limiter = SlidingWindowRateLimiter(rate_limit_max_requests, rate_limit_window_seconds)

    def _rate_limit(key: str, now: datetime) -> None:
        retry_after = limiter.check(key, now)
        if retry_after is not None:
            raise DashboardAPIError(
                status.HTTP_429_TOO_MANY_REQUESTS,
                "rate_limited",
                "Too many authentication requests.",
                headers={"Retry-After": str(retry_after)},
            )

    @router.post("/login", status_code=status.HTTP_200_OK)
    def login(body: LoginRequest, request: Request) -> dict[str, Any]:
        now = get_now()
        client_host = request.client.host if request.client else "unknown"
        _rate_limit(f"login:{client_host}:{body.username}", now)

        user = storage.get_user(body.username)
        if user is not None:
            _check_lockout(storage, user, now, action="auth.login_locked")

        if user is None or not verify_password(body.password, user["password_hash"]):
            if user is not None:
                attempts, locked_until = storage.record_user_login_failure(
                    user["username"],
                    max_attempts=MAX_FAILED_LOGINS,
                    lockout_seconds=LOCKOUT_SECONDS,
                    now=now,
                )
            else:
                attempts, locked_until = 0, None
            storage.append_audit_log(
                actor=body.username,
                action="auth.login_failed",
                target=body.username,
                details={"failed_attempts": attempts, "locked": locked_until is not None},
                now=now,
            )
            raise DashboardAPIError(
                status.HTTP_401_UNAUTHORIZED,
                "invalid_credentials",
                "Invalid username or password.",
            )

        user_tenant = str(user.get("tenant_id") or "default")
        # Failures are cleared only after MFA succeeds; resetting here would let someone who
        # knows the password guess TOTP codes without ever reaching the lockout.
        challenge_token = secrets.token_urlsafe(32)
        storage.create_mfa_challenge(
            hash_token(challenge_token),
            user["username"],
            user["role"],
            tenant_id=user_tenant,
            ttl_seconds=MFA_CHALLENGE_TTL_SECONDS,
            now=now,
        )
        storage.append_audit_log(
            actor=user["username"],
            action="auth.login_password_ok",
            target=user["username"],
            details={"role": user["role"], "tenant_id": user_tenant},
            tenant_id=user_tenant,
            now=now,
        )
        return {"mfa_required": True, "challenge_token": challenge_token}

    @router.post("/mfa", status_code=status.HTTP_200_OK)
    def verify_mfa(body: MFARequest, request: Request, response: Response) -> dict[str, Any]:
        now = get_now()
        client_host = request.client.host if request.client else "unknown"
        _rate_limit(f"mfa:{client_host}", now)

        challenge_hash = hash_token(body.challenge_token)
        challenge = storage.get_mfa_challenge(challenge_hash)
        if (
            challenge is None
            or challenge["used_at"] is not None
            or now >= _normalize_utc(challenge["expires_at"])
        ):
            actor = challenge["username"] if challenge is not None else "unknown"
            storage.append_audit_log(
                actor=actor,
                action="auth.mfa_failed",
                target=actor,
                details={"reason": "invalid_or_expired_challenge"},
                now=now,
            )
            raise DashboardAPIError(
                status.HTTP_401_UNAUTHORIZED,
                "invalid_mfa_challenge",
                "MFA challenge is invalid or expired.",
            )

        user = storage.get_user(challenge["username"])
        if user is None or not user.get("totp_secret"):
            raise DashboardAPIError(
                status.HTTP_401_UNAUTHORIZED,
                "invalid_mfa_challenge",
                "MFA challenge is invalid or expired.",
            )
        _check_lockout(storage, user, now, action="auth.mfa_locked")

        code = body.code.strip()
        if not pyotp.TOTP(user["totp_secret"]).verify(code, for_time=now, valid_window=1):
            attempts, locked_until = storage.record_user_login_failure(
                user["username"],
                max_attempts=MAX_FAILED_LOGINS,
                lockout_seconds=LOCKOUT_SECONDS,
                now=now,
            )
            storage.append_audit_log(
                actor=user["username"],
                action="auth.mfa_failed",
                target=user["username"],
                details={"failed_attempts": attempts, "locked": locked_until is not None},
                now=now,
            )
            raise DashboardAPIError(
                status.HTTP_401_UNAUTHORIZED,
                "invalid_mfa_code",
                "Invalid one-time authentication code.",
            )

        if not storage.consume_mfa_challenge(challenge_hash, now=now):
            raise DashboardAPIError(
                status.HTTP_401_UNAUTHORIZED,
                "invalid_mfa_challenge",
                "MFA challenge has already been used.",
            )

        user_tenant = str(user.get("tenant_id") or "default")
        storage.reset_user_login_failures(user["username"])
        session_id = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(32)
        max_seconds = int(SESSION_MAX_LIFETIME.total_seconds())
        storage.create_session(
            hash_token(session_id),
            user["username"],
            user["role"],
            csrf_token,
            tenant_id=user_tenant,
            max_seconds=max_seconds,
            now=now,
        )
        storage.append_audit_log(
            actor=user["username"],
            action="auth.mfa_success",
            target=user["username"],
            details={"role": user["role"], "tenant_id": user_tenant},
            tenant_id=user_tenant,
            now=now,
        )

        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=session_id,
            httponly=True,
            secure=_cookie_secure(),
            samesite="strict",
            path="/",
            max_age=max_seconds,
        )
        return {
            "user": {"username": user["username"], "role": user["role"]},
            "tenant_id": user_tenant,
            "csrf_token": csrf_token,
        }

    @router.post("/logout", status_code=status.HTTP_200_OK)
    def logout(
        response: Response,
        session: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, str]:
        now = get_now()
        storage.delete_session(session["session_id_hash"])
        storage.append_audit_log(
            actor=session["username"],
            action="auth.logout",
            target=session["username"],
            now=now,
        )
        response.delete_cookie(
            key=SESSION_COOKIE_NAME,
            path="/",
            httponly=True,
            secure=_cookie_secure(),
            samesite="strict",
        )
        return {"status": "ok"}

    @router.get("/me", status_code=status.HTTP_200_OK)
    def me(session: dict[str, Any] = Depends(require_session)) -> dict[str, str]:
        payload = {
            "username": session["username"],
            "role": session["role"],
            "csrf_token": session["csrf_token"],
        }
        tid = str(session.get("tenant_id") or "default")
        if tid != "default":
            payload["tenant_id"] = tid
        return payload

    return router
