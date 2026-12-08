"""Ingest a katana / httpx urls.txt file into a list of endpoints."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Dict, List
from urllib.parse import parse_qs, urlsplit


@dataclass
class Endpoint:
    url: str
    method: str = "GET"
    host: str = ""
    path: str = ""
    params: Dict[str, List[str]] = field(default_factory=dict)

    @property
    def has_params(self) -> bool:
        return bool(self.params)


def parse_url(url: str, method: str = "GET") -> Endpoint:
    parts = urlsplit(url)
    params = parse_qs(parts.query, keep_blank_values=True)
    return Endpoint(
        url=url,
        method=method.upper(),
        host=(parts.hostname or "").lower(),
        path=parts.path or "/",
        params=params,
    )


def load_urls(path: str) -> List[Endpoint]:
    """Read a urls file. One URL per line.

    Accepts optional "METHOD url" form (e.g. "GET https://..."). Lines that are
    blank or start with '#' are ignored. Non-http(s) lines are skipped.
    """
    if not os.path.isfile(path):
        raise FileNotFoundError(f"urls file not found: {path}")

    endpoints: List[Endpoint] = []
    seen = set()
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            method = "GET"
            token = line
            parts = line.split(None, 1)
            if len(parts) == 2 and parts[0].isalpha() and parts[0].isupper():
                method, token = parts[0], parts[1].strip()
            if not (token.startswith("http://") or token.startswith("https://")):
                continue
            key = (method, token)
            if key in seen:
                continue
            seen.add(key)
            endpoints.append(parse_url(token, method))
    return endpoints
