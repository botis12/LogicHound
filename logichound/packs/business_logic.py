"""Business-logic tampering surface detection (detection-only).

Observes whether price/quantity/parameter values that SHOULD be decided (or
validated) server-side are instead accepted from the client. For money/quantity
parameters it substitutes a harmless, altered-but-valid value (e.g. quantity 1,
a small decimal price) and checks whether the server accepts it (HTTP 200, no
validation error) and reflects the altered value back. That is a surface a human
should verify by attempting a real (authorized) order.

HARD safety rules:
  * GET only — never POSTs, never places an order, never completes a purchase.
  * Values are harmless and plausible (no negative balances, no huge amounts);
    destructive price *writes* remain a manual step, not something this pack does.
  * Detection-only: flags the surface, does not exploit it.

Complements ``logic_packs.pack_price_quantity`` (which flags negative-value
acceptance); overlapping findings are collapsed by the FP-filter layer.
"""
from __future__ import annotations

import re
from typing import List
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .base import Pack, PackContext, PackFinding

MONEY_PARAMS = ("price", "amount", "cost", "total", "sum", "fee", "discount",
                "balance", "unitprice", "unit_price", "subtotal")
QTY_PARAMS = ("qty", "quantity", "count", "qnty", "num", "number", "items")

# Error/denial signatures meaning the altered value was rejected (so NOT a smell).
_REJECT_MARKERS = ("invalid", "error", "not allowed", "forbidden", "must be",
                   "out of range", "validation", "rejected", "bad request")

MAX_ENDPOINTS = 60
MAX_PARAMS = 4


def _set_param(url: str, key: str, value: str) -> str:
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    out = [(k, value if k == key else v) for k, v in pairs]
    return urlunsplit((parts.scheme, parts.netloc, parts.path,
                       urlencode(out), parts.fragment))


def _is_number(v: str) -> bool:
    return bool(re.fullmatch(r"-?\d+(\.\d+)?", (v or "").strip()))


def _tamper_value(param_low: str, original: str) -> str:
    """A harmless, plausible altered value for this money/qty param."""
    if any(h in param_low for h in QTY_PARAMS):
        return "1" if original.strip() != "1" else "2"
    # money-like: a small, obviously different but harmless decimal
    return "1.00" if original.strip() != "1.00" else "2.00"


def _target_params(params) -> List[str]:
    keys = []
    for k in params:
        low = k.lower()
        if any(h == low or h in low for h in (MONEY_PARAMS + QTY_PARAMS)):
            vals = params.get(k) or [""]
            if _is_number(vals[0]):
                keys.append(k)
    return keys[:MAX_PARAMS]


class BusinessLogicPack(Pack):
    name = "business_logic"
    description = (
        "Flag business-logic tampering surfaces: substitute a harmless altered "
        "price/quantity value and observe whether the server accepts and "
        "reflects it. GET-only, no orders, detection-only."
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
            keys = _target_params(ep.params)
            if not keys:
                continue
            scanned += 1
            for key in keys:
                original = (ep.params.get(key) or [""])[0]
                tampered = _tamper_value(key.lower(), original)
                probe_url = _set_param(ep.url, key, tampered)
                try:
                    resp = context.request("GET", probe_url, user)
                except Exception:
                    continue
                if resp.error or resp.status != 200:
                    continue
                low = (resp.body or "").lower()
                if any(m in low for m in _REJECT_MARKERS):
                    continue
                # Accepted AND the altered value reflected back = tampering smell.
                if tampered not in (resp.body or ""):
                    continue

                evidence = (
                    f"param '{key}' changed from '{original}' to harmless '{tampered}'; "
                    f"server returned HTTP 200 and reflected the altered value "
                    f"without a validation error."
                )
                findings.append(PackFinding(
                    pack=self.name,
                    type="business-logic",
                    url=ep.url,
                    method="GET",
                    severity=self.default_severity,
                    title=f"Possible price/quantity tampering via `{key}` on {urlsplit(ep.url).path or '/'}",
                    summary=(
                        f"A client-supplied value for `{key}` was accepted and "
                        f"reflected without server-side validation. Verify (with an "
                        f"authorized test account, no real purchase) whether the "
                        f"server trusts client-controlled price/quantity."
                    ),
                    evidence=evidence,
                    note=evidence,
                    param=key,
                    identity=user.name,
                    request_excerpt=f"GET {probe_url}",
                    response_excerpt=f"status={resp.status} reflected '{tampered}' for '{key}'"[:300],
                ))
        return findings
