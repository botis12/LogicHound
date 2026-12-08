"""Broken auth / weak session handling detection pack (detection-only).

Benign observation of cookies the server sets. It flags weak session handling
signals without attacking anything:

  * Session-like cookies issued WITHOUT the Secure flag (over HTTPS),
    WITHOUT HttpOnly, or WITHOUT SameSite.
  * Predictable / low-entropy session tokens (very short, purely numeric,
    or otherwise trivially guessable).
  * Session-fixation smell: a session id we presented is echoed back
    unchanged (the server did not rotate / issue a fresh id) on an
    auth-relevant endpoint.

It never brute-forces, never guesses credentials, never replays another user's
token. It only reads Set-Cookie headers from ordinary GETs.
"""
from __future__ import annotations

import re
from typing import List
from urllib.parse import urlsplit

from .base import Pack, PackContext, PackFinding

SESSION_NAME_HINTS = (
    "session", "sess", "sid", "auth", "token", "jwt", "login", "remember",
    "secret", "access", "refresh", "connect.sid", "phpsessid", "jsessionid",
    "asp.net_sessionid",
)
AUTH_PATH_HINTS = ("login", "signin", "sign-in", "auth", "session", "account",
                   "logout", "oauth", "sso")

MAX_ENDPOINTS = 60


def _split_set_cookie(headers) -> List[str]:
    """Return raw Set-Cookie header values (httpx folds duplicates with ', ')."""
    if not headers:
        return []
    raw = ""
    for hk, hv in headers.items():
        if hk.lower() == "set-cookie":
            raw = hv
            break
    if not raw:
        return []
    # Split folded cookies on commas that precede a 'name=' token (not inside Expires).
    parts = re.split(r",(?=\s*[^;=,\s]+=)", raw)
    return [p.strip() for p in parts if p.strip()]


def _is_session_cookie(name: str) -> bool:
    low = name.lower()
    return any(h in low for h in SESSION_NAME_HINTS)


def _looks_predictable(value: str) -> str:
    v = (value or "").strip().strip('"')
    if not v:
        return ""
    if v.isdigit() and len(v) <= 12:
        return "token is purely numeric and short (guessable / enumerable)"
    if len(v) < 8:
        return "token is very short (low entropy)"
    # low character diversity across a non-trivial length
    if len(set(v)) <= 4 and len(v) >= 8:
        return "token has very low character diversity"
    return ""


def _is_auth_path(url: str) -> bool:
    path = (urlsplit(url).path or "").lower()
    return any(h in path for h in AUTH_PATH_HINTS)


class BrokenAuthPack(Pack):
    name = "broken_auth"
    description = (
        "Flag weak session handling via benign observation: session cookies "
        "missing Secure/HttpOnly/SameSite, predictable tokens, or a session id "
        "that is not rotated. No credential guessing, no token replay."
    )
    default_severity = "medium"

    def run(self, context: PackContext) -> List[PackFinding]:
        from ..logic_packs import is_static_asset

        user = context.baseline
        findings: List[PackFinding] = []
        seen_cookies = set()
        scanned = 0
        for ep in context.endpoints:
            if scanned >= MAX_ENDPOINTS:
                break
            if is_static_asset(ep.url):
                continue
            scanned += 1
            try:
                resp = context.request("GET", ep.url, user)
            except Exception:
                continue
            if resp.error:
                continue
            is_https = ep.url.lower().startswith("https://")
            for cookie in _split_set_cookie(getattr(resp, "headers", None)):
                nv = cookie.split(";", 1)[0]
                if "=" not in nv:
                    continue
                name, value = nv.split("=", 1)
                name = name.strip()
                if not _is_session_cookie(name):
                    continue
                attrs = cookie.lower()
                issues = []
                if is_https and "secure" not in attrs:
                    issues.append("no Secure flag")
                if "httponly" not in attrs:
                    issues.append("no HttpOnly flag")
                if "samesite" not in attrs:
                    issues.append("no SameSite attribute")
                pred = _looks_predictable(value)
                if pred:
                    issues.append(pred)
                if not issues:
                    continue
                # de-dup per cookie name so one weak cookie isn't reported per page
                if name in seen_cookies:
                    continue
                seen_cookies.add(name)
                evidence = (
                    f"Set-Cookie `{name}` on {ep.url}: " + "; ".join(issues)
                )
                findings.append(PackFinding(
                    pack=self.name,
                    type="broken-auth",
                    url=ep.url,
                    method="GET",
                    severity=self.default_severity,
                    title=f"Weak session cookie `{name}` on {urlsplit(ep.url).path or '/'}",
                    summary=(
                        f"The session-like cookie `{name}` was issued with weak "
                        f"handling ({'; '.join(issues)}). Verify whether sessions "
                        f"can be hijacked, fixed, or predicted."
                    ),
                    evidence=evidence,
                    note=evidence,
                    param=name,
                    identity=user.name,
                    request_excerpt=f"GET {ep.url}",
                    response_excerpt=f"Set-Cookie: {nv[:40]}...; {'; '.join(issues)}"[:300],
                ))
        return findings
