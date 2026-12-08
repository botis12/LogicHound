"""Open-redirect detection pack (detection-only, benign marker).

Looks for redirect-like query parameters, substitutes a benign external marker
URL (https://example.com/...), and observes whether the response redirects
toward that marker (Location header, meta-refresh, or obvious JS location
assignment). No weaponization, no phishing payload, no follow-on requests to
the marker host.
"""
from __future__ import annotations

import re
from typing import List, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .base import Pack, PackContext, PackFinding

# Benign, well-known documentation host — never contacted by this pack.
MARKER_HOST = "example.com"
MARKER_URL = f"https://{MARKER_HOST}/logichound-redirect-check"

REDIRECT_PARAMS = (
    "redirect", "redirect_uri", "redirect_url", "redirecturl",
    "url", "next", "return", "returnurl", "return_url", "returnto",
    "goto", "dest", "destination", "continue", "redir", "rurl",
    "callback", "callback_url", "relaystate", "target", "out",
)

_META_REFRESH_RE = re.compile(
    r'<meta[^>]+http-equiv=["\']?refresh["\']?[^>]+content=["\'][^"\']*url=([^"\'>\s]+)',
    re.IGNORECASE,
)
_JS_LOC_RE = re.compile(
    r"""(?:window\.)?location(?:\.href)?\s*=\s*['"]([^'"]+)['"]""",
    re.IGNORECASE,
)

MAX_ENDPOINTS = 80
MAX_PARAMS = 4


def _set_param(url: str, key: str, value: str) -> str:
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    out = [(k, value if k == key else v) for k, v in pairs]
    return urlunsplit((parts.scheme, parts.netloc, parts.path,
                       urlencode(out), parts.fragment))


def _redirect_params(params) -> List[str]:
    keys = []
    for k in params:
        low = k.lower()
        if low in REDIRECT_PARAMS or any(h in low for h in ("redirect", "return", "callback")):
            keys.append(k)
    return keys[:MAX_PARAMS]


def _location_points_at_marker(location: str) -> bool:
    if not location:
        return False
    low = location.strip().lower()
    if MARKER_HOST in low:
        return True
    # Absolute or protocol-relative pointing at the marker
    if low.startswith("//") and MARKER_HOST in low:
        return True
    return False


def _body_redirect_signals(body: str) -> Tuple[bool, str]:
    """Observe meta-refresh / JS location assignment toward the marker."""
    if not body:
        return False, ""
    m = _META_REFRESH_RE.search(body)
    if m and _location_points_at_marker(m.group(1)):
        return True, f"meta-refresh -> {m.group(1)[:120]}"
    m = _JS_LOC_RE.search(body)
    if m and _location_points_at_marker(m.group(1)):
        return True, f"js-location -> {m.group(1)[:120]}"
    if MARKER_HOST in body.lower() and ("location" in body.lower() or "refresh" in body.lower()):
        return True, "body references marker host near a redirect construct"
    return False, ""


class OpenRedirectPack(Pack):
    name = "open_redirect"
    description = (
        "Detect open redirects by substituting a benign external marker into "
        "redirect-like parameters and observing redirect behaviour."
    )
    default_severity = "medium"

    def run(self, context: PackContext) -> List[PackFinding]:
        from ..logic_packs import is_static_asset

        user = context.baseline
        findings: List[PackFinding] = []
        scanned = 0
        for ep in context.endpoints:
            if scanned >= MAX_ENDPOINTS:
                break
            if is_static_asset(ep.url):
                continue
            keys = _redirect_params(ep.params)
            if not keys:
                continue
            scanned += 1
            for key in keys:
                probe_url = _set_param(ep.url, key, MARKER_URL)
                try:
                    resp = context.request("GET", probe_url, user)
                except Exception:
                    continue
                if resp.error:
                    continue
                headers = getattr(resp, "headers", None) or {}
                # header names may be lower-cased by httpx
                location = ""
                for hk, hv in headers.items():
                    if hk.lower() == "location":
                        location = hv
                        break

                flagged = False
                how = ""
                if resp.status in (301, 302, 303, 307, 308) and _location_points_at_marker(location):
                    flagged = True
                    how = f"HTTP {resp.status} Location: {location[:200]}"
                else:
                    body_hit, how_body = _body_redirect_signals(resp.body or "")
                    if body_hit:
                        flagged = True
                        how = how_body

                if not flagged:
                    continue

                evidence = (
                    f"param '{key}' set to benign marker {MARKER_URL}; "
                    f"observed: {how}"
                )
                findings.append(PackFinding(
                    pack=self.name,
                    type="open-redirect",
                    url=ep.url,
                    method="GET",
                    severity=self.default_severity,
                    title=f"Possible open redirect via `{key}` on {ep.url}",
                    summary=(
                        f"Setting `{key}` to a benign external marker caused a "
                        f"redirect toward `{MARKER_HOST}`. Verify manually that "
                        f"arbitrary external destinations are accepted."
                    ),
                    evidence=evidence,
                    note=evidence,
                    param=key,
                    identity=user.name,
                    request_excerpt=f"GET {probe_url}",
                    response_excerpt=how[:300],
                ))
        return findings
