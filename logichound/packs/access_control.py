"""Access-control / BAC detection pack (detection-only).

Flags privileged-looking endpoints that appear reachable without proper
authentication (unauthenticated GET returns HTTP 200 that is not an obvious
login/deny page). Humans must verify impact; this pack does not escalate
privileges or mutate state.
"""
from __future__ import annotations

from typing import List
from urllib.parse import urlsplit

from ..config import UserSession
from .base import Pack, PackContext, PackFinding

PRIVILEGED_HINTS = (
    "admin", "manage", "dashboard", "settings", "internal", "console",
    "panel", "backend", "privileged", "staff", "moderator", "ops",
    "superuser", "sysadmin", "control-panel", "controlpanel",
)

_DENY_MARKERS = (
    "login", "sign in", "sign-in", "forbidden", "not authorized",
    "unauthorized", "access denied", "please log in", "authentication required",
)

MAX_ENDPOINTS = 80
UNAUTH = UserSession(name="unauth")


def _looks_denied(body: str) -> bool:
    low = (body or "").lower()
    return len(low.strip()) < 40 or any(m in low for m in _DENY_MARKERS)


def _is_privileged(url: str) -> bool:
    path = (urlsplit(url).path or "").lower()
    return any(h in path for h in PRIVILEGED_HINTS)


class AccessControlPack(Pack):
    name = "access_control"
    description = (
        "Flag privileged-looking endpoints reachable without authentication "
        "(broken access control / forced browsing signal)."
    )
    default_severity = "high"

    def run(self, context: PackContext) -> List[PackFinding]:
        from ..logic_packs import is_static_asset

        findings: List[PackFinding] = []
        scanned = 0
        for ep in context.endpoints:
            if scanned >= MAX_ENDPOINTS:
                break
            if is_static_asset(ep.url):
                continue
            if not _is_privileged(ep.url):
                continue
            scanned += 1
            try:
                resp = context.request(ep.method or "GET", ep.url, UNAUTH)
            except Exception:
                continue
            if resp.error or resp.status != 200 or _looks_denied(resp.body or ""):
                continue

            # Soft content signal: body has some substance
            body_len = len((resp.body or "").strip())
            if body_len < 80:
                continue

            evidence = (
                f"unauthenticated {ep.method or 'GET'} to privileged path "
                f"returned HTTP {resp.status} ({resp.length}B, not a login/deny page)"
            )
            findings.append(PackFinding(
                pack=self.name,
                type="broken-access-control",
                url=ep.url,
                method=ep.method or "GET",
                severity=self.default_severity,
                title=f"Privileged endpoint reachable without auth: {ep.url}",
                summary=(
                    "A privileged-looking path returned HTTP 200 to an "
                    "unauthenticated request without an obvious login or denial "
                    "page. Verify authorization and forced-browsing controls."
                ),
                evidence=evidence,
                note=evidence,
                identity="unauth",
                request_excerpt=f"{ep.method or 'GET'} {ep.url}",
                response_excerpt=(
                    f"status={resp.status} length={resp.length} "
                    f"body_preview={(resp.body or '')[:160]!r}"
                ),
            ))
        return findings
