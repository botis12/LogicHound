"""A small sync HTTP wrapper over httpx.

Responsibilities:
  - attach a chosen user's session (cookies + headers + token)
  - respect a global rate limit (requests/second)
  - route EVERY request through guard.check_url (no bypass)
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Dict, List, Optional

from . import guard
from .config import Config, UserSession

try:
    import httpx
except ImportError as exc:  # pragma: no cover - import guard
    raise SystemExit(
        "httpx is required. Install it with: pip install httpx"
    ) from exc


@dataclass
class Response:
    """A lightweight, picklable view of an HTTP response."""

    url: str
    user: str
    status: int
    length: int
    body: str
    error: Optional[str] = None
    elapsed_ms: float = 0.0          # wall-clock of the HTTP call (not rate-limit wait)
    headers: Optional[Dict[str, str]] = None  # response headers (e.g. Location)

    @property
    def ok(self) -> bool:
        return self.error is None


class RateLimiter:
    def __init__(self, rate_per_sec: float) -> None:
        self.min_interval = 1.0 / rate_per_sec if rate_per_sec > 0 else 0.0
        self._last = 0.0

    def wait(self) -> None:
        if self.min_interval <= 0:
            return
        now = time.monotonic()
        delta = now - self._last
        if delta < self.min_interval:
            time.sleep(self.min_interval - delta)
        self._last = time.monotonic()


class HttpClient:
    """Guarded, rate-limited HTTP client."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self.allowlist: List[str] = config.scope
        self.limiter = RateLimiter(config.rate_limit)
        self._client = httpx.Client(
            timeout=config.timeout,
            verify=config.verify_tls,
            follow_redirects=False,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "HttpClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def request(
        self,
        method: str,
        url: str,
        user: UserSession,
    ) -> Response:
        # HARD scope check first - raises OutOfScopeError if not allowed.
        guard.check_url(url, self.allowlist)

        self.limiter.wait()
        started = time.monotonic()
        try:
            resp = self._client.request(
                method.upper(),
                url,
                headers=user.effective_headers(),
                cookies=user.cookies or None,
            )
            elapsed_ms = (time.monotonic() - started) * 1000.0
            body = resp.text or ""
            hdrs = {str(k): str(v) for k, v in (resp.headers or {}).items()}
            return Response(
                url=url,
                user=user.name,
                status=resp.status_code,
                length=len(resp.content or b""),
                body=body,
                elapsed_ms=elapsed_ms,
                headers=hdrs,
            )
        except guard.OutOfScopeError:
            raise
        except Exception as exc:  # network/timeout/etc.
            return Response(
                url=url,
                user=user.name,
                status=0,
                length=0,
                body="",
                error=f"{type(exc).__name__}: {exc}",
                elapsed_ms=(time.monotonic() - started) * 1000.0,
            )
