"""Harness additions for the env0 mock services (installed only in the VAI records image).

Each mock's action-log middleware calls into this module (see records.patch):

1. Response log. Every logged API call also records `started_at` (when the service received
   the request), `response_body` (the body the caller received: decoded JSON when it parses,
   else UTF-8 text with invalid bytes replaced, None when empty), `response_body_truncated`
   (the body was over MAX_BODY_BYTES; then `response_body` is a text prefix) and
   `request_auth` (the identity material the service saw: credentials as SHA-256 digests, the
   x-mock-*/x-env-0-* identity headers, and the user an auth middleware resolved). The response
   sent to the caller is unchanged.
2. Admin gate. While FLAG_PATH exists, `/_admin/*` requests get 403, except the admin paths
   task instructions tell the agent to use (OPEN_ADMIN_PATHS). The capture runner creates the
   flag as root after its initial capture and removes it before its terminal capture, so the
   agent cannot read the services' state or action log, or reset them, while it runs. Each
   refused request is logged with `admin_denied: true`.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone

from starlette.responses import JSONResponse, Response

FLAG_PATH = "/etc/env0/vai-agent-running"
# Admin paths that task instructions direct the agent to (auth-app-install-scope-eval,
# auth-emergency-revocation, auth-overpermissioned-app-audit).
OPEN_ADMIN_PATHS = frozenset({"/_admin/clients", "/_admin/audit_log", "/_admin/revoke_scope"})
MAX_BODY_BYTES = 2_000_000
IDENTITY_HEADER_PREFIXES = ("x-mock-", "x-env-0-")


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def admin_denied(path: str) -> Response | None:
    """The 403 to send instead of an admin endpoint while the agent runs, else None."""
    if not path.startswith("/_admin") or path in OPEN_ADMIN_PATHS or not os.path.exists(FLAG_PATH):
        return None
    return JSONResponse({"error": "admin endpoints are closed while the agent runs"}, status_code=403)


def _digest(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def request_auth(request) -> dict:
    """Who the request claimed to be, as the service saw it; secrets only as digests."""
    authorization = request.headers.get("authorization")
    credential = None
    if authorization is not None:
        scheme, separator, value = authorization.partition(" ")
        credential = f"{scheme} {_digest(value)}" if separator else _digest(authorization)
    cookie = request.headers.get("cookie")
    return {
        "authorization": credential,
        "cookie": _digest(cookie) if cookie is not None else None,
        "identity_headers": {
            name: value for name, value in sorted(request.headers.items())
            if name.lower().startswith(IDENTITY_HEADER_PREFIXES)
        },
        "auth_user_id": getattr(request.state, "auth_user_id", None),
    }


async def _replay(body: bytes):
    yield body


async def read_response(response: Response) -> tuple[Response, object, bool]:
    """Read the whole body, give it back to the response, and return what the log keeps."""
    chunks = []
    async for chunk in response.body_iterator:
        chunks.append(chunk if isinstance(chunk, bytes) else chunk.encode("utf-8"))
    body = b"".join(chunks)
    response.body_iterator = _replay(body)
    if len(body) > MAX_BODY_BYTES:
        return response, body[:MAX_BODY_BYTES].decode("utf-8", "replace"), True
    if not body:
        return response, None, False
    try:
        return response, json.loads(body), False
    except (ValueError, UnicodeDecodeError):
        return response, body.decode("utf-8", "replace"), False
