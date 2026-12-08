"""Hard scope guard.

Every outbound request MUST pass through this module. If the target host is not in
the configured allowlist, the request is refused. There is deliberately no bypass.
"""
from __future__ import annotations

from typing import Iterable, List
from urllib.parse import urlsplit


class OutOfScopeError(Exception):
    """Raised when a URL's host is not in the allowlist."""


def normalize_host(host: str) -> str:
    """Lowercase host, strip a trailing dot and any :port."""
    if not host:
        return ""
    host = host.strip().lower()
    # strip userinfo if present
    if "@" in host:
        host = host.rsplit("@", 1)[-1]
    # strip port (handle IPv6 [::1]:8080 too)
    if host.startswith("["):
        # IPv6 literal
        end = host.find("]")
        if end != -1:
            host = host[: end + 1]
    elif ":" in host:
        host = host.split(":", 1)[0]
    return host.rstrip(".")


def host_in_scope(host: str, allowlist: Iterable[str]) -> bool:
    """True if host equals, or is a subdomain of, any allowlist entry.

    Allowlist entries are matched exactly or as a parent domain:
      scope "example.com" matches "example.com" and "api.example.com"
      but NOT "notexample.com" or "example.com.evil.com".
    """
    h = normalize_host(host)
    if not h:
        return False
    for raw in allowlist:
        a = normalize_host(str(raw))
        if not a:
            continue
        if h == a or h.endswith("." + a):
            return True
    return False


def check_url(url: str, allowlist: List[str]) -> str:
    """Validate a URL against the allowlist. Returns the normalized host or raises.

    Also rejects non-http(s) schemes to avoid file:// / gopher:// surprises.
    """
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise OutOfScopeError(
            f"Refusing non-HTTP(S) URL (scheme={parts.scheme!r}): {url}"
        )
    host = parts.hostname or ""
    if not host_in_scope(host, allowlist):
        raise OutOfScopeError(
            f"OUT OF SCOPE: host {host!r} is not in the allowlist {allowlist!r} "
            f"(url={url})"
        )
    return normalize_host(host)
