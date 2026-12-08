"""Mass-assignment / over-posting surface detection (detection-only).

Sends a benign, INNOCUOUS extra field alongside an otherwise normal GET and
observes whether the server appears to accept/absorb it (reflects the marker
value back in a structured/echoed response). That reflection is a smell that
the endpoint may bind client-supplied fields without an allow-list — a human
should verify whether a *sensitive* field (role, is_admin, …) can be injected.

HARD safety rules:
  * The extra field name is a neutral marker (``logichound_probe``) that cannot
    escalate privileges — it is never ``role``/``admin``/``is_admin``/etc.
  * The value is a harmless marker string.
  * GET only; no writes, no privilege fields, no destructive actions.
  * Detection-only: flags the surface, does not exploit it.
"""
from __future__ import annotations

from typing import List
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .base import Pack, PackContext, PackFinding

EXTRA_FIELD = "logichound_probe"
MARKER_VALUE = "lh-mass-assign-9f3a"

MAX_ENDPOINTS = 60


def _add_param(url: str, key: str, value: str) -> str:
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    pairs.append((key, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path,
                       urlencode(pairs), parts.fragment))


def _looks_structured(body: str) -> bool:
    """Heuristic: response looks like JSON / an echoed object, not a full HTML page."""
    b = (body or "").strip()
    if not b:
        return False
    if b[:1] in "{[":
        return True
    low = b.lower()
    # echoed key/value style without being a big HTML document
    return ("logichound_probe" in low) and ("<html" not in low or len(b) < 4000)


class MassAssignmentPack(Pack):
    name = "mass_assignment"
    description = (
        "Flag mass-assignment / over-posting surfaces: add a benign innocuous "
        "extra field and observe whether the server reflects/accepts it. No "
        "privilege fields, GET-only, detection-only."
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
            # Only endpoints that already take parameters are plausible binders.
            if not ep.has_params:
                continue
            scanned += 1
            probe_url = _add_param(ep.url, EXTRA_FIELD, MARKER_VALUE)
            try:
                baseline = context.request("GET", ep.url, user)
                probe = context.request("GET", probe_url, user)
            except Exception:
                continue
            if probe.error:
                continue

            marker_in_probe = MARKER_VALUE in (probe.body or "")
            marker_in_baseline = MARKER_VALUE in (baseline.body or "") if not baseline.error else False
            if not marker_in_probe or marker_in_baseline:
                continue
            # Reflected marker only matters as a mass-assignment smell when it
            # shows up in a structured/echoed response (accepted as a field),
            # not merely bounced inside a generic error page.
            if not _looks_structured(probe.body or ""):
                continue

            evidence = (
                f"added benign extra field '{EXTRA_FIELD}={MARKER_VALUE}'; the "
                f"server reflected it in a structured response (not present in the "
                f"baseline), suggesting the field was accepted/bound."
            )
            findings.append(PackFinding(
                pack=self.name,
                type="mass-assignment",
                url=ep.url,
                method="GET",
                severity=self.default_severity,
                title=f"Possible mass-assignment surface on {urlsplit(ep.url).path or '/'}",
                summary=(
                    f"The endpoint accepted and reflected an unexpected benign "
                    f"field (`{EXTRA_FIELD}`). Verify manually whether sensitive "
                    f"fields (e.g. role / is_admin / price) can also be injected "
                    f"via over-posting."
                ),
                evidence=evidence,
                note=evidence,
                param=EXTRA_FIELD,
                identity=user.name,
                request_excerpt=f"GET {probe_url}",
                response_excerpt=f"status={probe.status} reflected '{EXTRA_FIELD}'"[:300],
            ))
        return findings
