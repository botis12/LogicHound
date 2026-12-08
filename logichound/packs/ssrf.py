"""SSRF detection pack (detection-only, benign external marker).

Looks for URL/host-like query parameters, substitutes a benign, well-known
EXTERNAL documentation host (example.com) as the value, and observes whether
the response shows signs of the SERVER fetching that URL (reflected fetched
content, or a server-side fetch error mentioning the marker). It then compares
against a control value that is a harmless non-URL token.

HARD safety rules:
  * Never points a parameter at internal infrastructure, metadata IPs, or the
    target's own private ranges — only at the benign external marker host.
  * Never exfiltrates data and never follows up with a request to the marker.
  * Detection-only: it FLAGS a likely SSRF *surface* for manual verification.
"""
from __future__ import annotations

from typing import List
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .base import Pack, PackContext, PackFinding

# Benign, well-known documentation host — never contacted by this pack.
MARKER_HOST = "example.com"
MARKER_URL = f"https://{MARKER_HOST}/logichound-ssrf-probe"
CONTROL_VALUE = "logichound-ssrf-control"

# Parameter names that commonly carry a URL/host the server may fetch.
URL_PARAMS = (
    "url", "uri", "href", "link", "src", "source", "dest", "destination",
    "target", "host", "domain", "server", "site", "feed", "rss", "callback",
    "webhook", "image", "img", "imageurl", "image_url", "avatar", "icon",
    "load", "fetch", "proxy", "remote", "resource", "endpoint", "api",
    "upstream", "origin", "forward", "path", "file", "document", "data",
    "preview", "thumbnail", "download",
)

# Signals in the body that the SERVER actually performed a fetch.
_FETCHED_CONTENT = (
    "example domain",                     # body of example.com was reflected
    "illustrative examples in documents",
)
_FETCH_ERRORS = (
    "could not resolve", "name resolution", "getaddrinfo", "connection refused",
    "econnrefused", "failed to connect", "no route to host", "connection timed out",
    "curl error", "unknownhostexception", "name or service not known",
    "proxyerror", "connectionerror", "request failed", "timeout while fetching",
    "invalid url", "unable to fetch", "error fetching", "fetch failed",
)

MAX_ENDPOINTS = 80
MAX_PARAMS = 4


def _set_param(url: str, key: str, value: str) -> str:
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    out = [(k, value if k == key else v) for k, v in pairs]
    return urlunsplit((parts.scheme, parts.netloc, parts.path,
                       urlencode(out), parts.fragment))


def _url_params(params) -> List[str]:
    keys = []
    for k in params:
        low = k.lower()
        if low in URL_PARAMS or any(
            h in low for h in ("url", "uri", "host", "dest", "link", "src", "fetch")
        ):
            keys.append(k)
    return keys[:MAX_PARAMS]


def _fetch_signal(body: str) -> str:
    low = (body or "").lower()
    for s in _FETCHED_CONTENT:
        if s in low:
            return f"server appears to have fetched & reflected marker ('{s}')"
    for s in _FETCH_ERRORS:
        if s in low and MARKER_HOST in low:
            return f"server-side fetch error for marker host ('{s}')"
    for s in _FETCH_ERRORS:
        if s in low:
            return f"server-side fetch error observed ('{s}')"
    return ""


class SSRFPack(Pack):
    name = "ssrf"
    description = (
        "Detect likely SSRF surfaces: substitute a benign external marker into "
        "URL/host-like parameters and observe server-side fetch behaviour. "
        "Never targets internal infra; flags surfaces for manual verification."
    )
    default_severity = "high"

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
            keys = _url_params(ep.params)
            if not keys:
                continue
            scanned += 1
            for key in keys:
                probe_url = _set_param(ep.url, key, MARKER_URL)
                control_url = _set_param(ep.url, key, CONTROL_VALUE)
                try:
                    probe = context.request("GET", probe_url, user)
                    control = context.request("GET", control_url, user)
                except Exception:
                    continue
                if probe.error:
                    continue

                signal = _fetch_signal(probe.body or "")
                # Only flag when the URL-value probe shows a fetch signal that the
                # harmless control value does NOT (reduces reflection-only noise).
                control_signal = _fetch_signal(control.body or "") if not control.error else ""
                if not signal or signal == control_signal:
                    continue

                evidence = (
                    f"param '{key}' set to benign marker {MARKER_URL}; {signal}. "
                    f"Control value '{CONTROL_VALUE}' did not reproduce it."
                )
                findings.append(PackFinding(
                    pack=self.name,
                    type="ssrf",
                    url=ep.url,
                    method="GET",
                    severity=self.default_severity,
                    title=f"Possible SSRF surface via `{key}` on {ep.url}",
                    summary=(
                        f"Setting `{key}` to a benign external URL produced a "
                        f"server-side fetch signal. Verify manually (out-of-band) "
                        f"whether the server fetches attacker-controlled URLs; do "
                        f"not point it at internal infrastructure without explicit "
                        f"authorization."
                    ),
                    evidence=evidence,
                    note=evidence,
                    param=key,
                    identity=user.name,
                    request_excerpt=f"GET {probe_url}",
                    response_excerpt=f"status={probe.status} len={probe.length}; {signal}"[:300],
                ))
        return findings
