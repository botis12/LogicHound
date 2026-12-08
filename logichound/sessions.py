"""Load CLI-supplied auth sessions (user A / user B) for the ecosystem run.

Layer 1 goal: let the operator hand logichound one or two already-authenticated
identities (cookies / headers / bearer token) WITHOUT putting the secret values
on the command line (where they would leak into shell history, `ps`, and logs).

So the CLI flags take a *file path*; the secret material lives in that file and
is only ever held in memory as a UserSession. Nothing here logs a secret value,
and callers print role NAMES only.

Accepted file formats (auto-detected):

1. JSON object::

       {"name": "userA",
        "cookies": {"session": "..."},
        "headers": {"X-Api-Key": "..."},
        "token": "eyJ..."}

2. Line-based (one directive per line; blank lines and `# comments` ignored)::

       # a raw Cookie header
       Cookie: session=abc; other=def
       # any other `Name: value` line becomes a request header
       X-Api-Key: 12345
       # a bare `k=v; k2=v2` line (no `Name:`) is treated as a cookie string
       session=abc; other=def
       # a lone bearer token line
       Bearer eyJhbGciOi...

A `token:` / `Authorization: Bearer ...` becomes UserSession.token (the client
adds the `Authorization: Bearer` header from it).

SAFETY: this module refuses any path that lives under a directory named
``secrets`` (case-insensitive) so the ecosystem run never reads from a
protected secrets/ folder.
"""
from __future__ import annotations

import json
import os
from typing import Dict, Optional, Tuple

from .config import UserSession


class SessionError(Exception):
    """Raised when a session file cannot be read or parsed."""


def _refuse_secrets_path(path: str) -> None:
    """Refuse any path that sits under a `secrets/` directory."""
    parts = os.path.normpath(os.path.abspath(path)).split(os.sep)
    if any(p.lower() == "secrets" for p in parts):
        raise SessionError(
            f"refusing to read session file under a 'secrets/' directory: {path!r}"
        )


def _split_cookie_string(s: str) -> Dict[str, str]:
    """Parse a `k=v; k2=v2` cookie string into a dict (bad pairs skipped)."""
    out: Dict[str, str] = {}
    for pair in (s or "").split(";"):
        pair = pair.strip()
        if not pair or "=" not in pair:
            continue
        k, v = pair.split("=", 1)
        k = k.strip()
        if k:
            out[k] = v.strip()
    return out


def _parse_json(text: str, default_name: str) -> UserSession:
    try:
        obj = json.loads(text)
    except ValueError as exc:  # pragma: no cover - defensive
        raise SessionError(f"invalid session JSON: {exc}") from exc
    if not isinstance(obj, dict):
        raise SessionError("session JSON must be an object")
    name = str(obj.get("name") or default_name).strip() or default_name
    cookies = {str(k): str(v) for k, v in (obj.get("cookies") or {}).items()}
    headers = {str(k): str(v) for k, v in (obj.get("headers") or {}).items()}
    token = obj.get("token")
    return UserSession(
        name=name,
        cookies=cookies,
        headers=headers,
        token=str(token) if token else None,
    )


def _parse_lines(text: str, default_name: str) -> UserSession:
    cookies: Dict[str, str] = {}
    headers: Dict[str, str] = {}
    token: Optional[str] = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        low = line.lower()
        if low.startswith("bearer "):
            token = line[len("bearer "):].strip()
            continue
        if ":" in line:
            name, value = line.split(":", 1)
            name, value = name.strip(), value.strip()
            if name.lower() == "cookie":
                cookies.update(_split_cookie_string(value))
            elif name.lower() == "authorization" and value.lower().startswith("bearer "):
                token = value[len("bearer "):].strip()
            elif name:
                headers[name] = value
            continue
        # No `Name:` -> treat the whole line as a cookie string.
        cookies.update(_split_cookie_string(line))
    if not cookies and not headers and not token:
        raise SessionError("session file contained no cookies, headers or token")
    return UserSession(name=default_name, cookies=cookies, headers=headers, token=token)


def load_session_file(path: str, default_name: str) -> UserSession:
    """Load one session file into a UserSession. Never logs secret values."""
    if not path:
        raise SessionError("empty session path")
    _refuse_secrets_path(path)
    if not os.path.isfile(path):
        raise SessionError(f"session file not found: {path!r}")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        raise SessionError(f"could not read session file {path!r}: {exc}") from exc
    stripped = text.lstrip()
    if stripped.startswith("{"):
        return _parse_json(text, default_name)
    return _parse_lines(text, default_name)


def load_sessions(
    session_a: Optional[str],
    session_b: Optional[str],
    name_a: str = "userA",
    name_b: str = "userB",
) -> Tuple[UserSession, ...]:
    """Load session A (required when any is given) and optional session B.

    Returns a tuple of UserSession in baseline-first order: (A,) or (A, B).
    Raises SessionError if B is given without A, or on any parse problem.
    """
    if session_b and not session_a:
        raise SessionError("--session-b was given without --session-a (A is the baseline)")
    out = []
    if session_a:
        out.append(load_session_file(session_a, name_a))
    if session_b:
        out.append(load_session_file(session_b, name_b))
    return tuple(out)
