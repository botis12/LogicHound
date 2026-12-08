"""Shared false-positive filtering layer for detection packs.

Detection packs are deliberately eager: they flag *surfaces* for a human to
verify. That produces noise. This layer runs AFTER the packs and BEFORE the
findings reach the bounty report. It does three things, all offline (it never
sends a request):

1. **Confidence scoring** — map each finding to a 0.0-1.0 confidence from its
   type and the strength of the observed signal (clear HTTP redirect vs. a
   soft body hint, reflected fetched content vs. a generic error string, …).
2. **Noise reduction** — drop findings that match known-benign patterns
   (static assets, obvious login/deny pages, latency-only race notes, empty
   evidence) or whose confidence falls below a floor.
3. **De-duplication** — collapse findings that describe the same issue
   (same pack/type + normalised URL path + param + identity), keeping the
   highest-confidence instance.

The layer is pure and deterministic; it is safe to run repeatedly.
"""
from __future__ import annotations

from typing import Dict, List, Sequence, Tuple
from urllib.parse import urlsplit

from .base import PackFinding

# Confidence floor: findings below this are treated as noise and suppressed.
MIN_CONFIDENCE = 0.25

# Base confidence per finding type (strength of a *clean* signal of that type).
_BASE_CONFIDENCE: Dict[str, float] = {
    "idor": 0.75,
    "open-redirect": 0.7,
    "broken-access-control": 0.6,
    "ssrf": 0.5,
    "broken-auth": 0.55,
    "session": 0.55,
    "mass-assignment": 0.45,
    "business-logic": 0.45,
    "price-tampering": 0.45,
}
_DEFAULT_BASE = 0.4

# Phrases in the evidence/note that STRENGTHEN confidence (a concrete signal).
_STRONG_HINTS = (
    "location:", "http 30", "status=30", "meta-refresh", "js-location",
    "reflected fetched", "fetched content", "example domain",
    "set-cookie", "no secure flag", "no httponly", "not rotated",
    "reflected marker", "accepted extra field", "similarity 0.9",
    "similarity 1.0",
)
# Phrases that WEAKEN confidence (soft/indirect signal).
_WEAK_HINTS = (
    "body references", "may indicate", "soft signal", "possible",
    "candidate", "appears to",
)

def _is_static_asset(url: str) -> bool:
    try:
        from ..logic_packs import is_static_asset
        return is_static_asset(url)
    except Exception:  # pragma: no cover - defensive
        return False


def _is_latency_only_race(note: str) -> bool:
    try:
        from ..logic_packs import is_latency_only_race_note
        return is_latency_only_race_note(note)
    except Exception:  # pragma: no cover - defensive
        return False


def _path_key(url: str) -> str:
    """Normalised path (host + path, no query values) for de-duplication."""
    try:
        p = urlsplit(url)
        return f"{(p.hostname or '').lower()}{p.path or '/'}"
    except ValueError:
        return url


def _label(conf: float) -> str:
    if conf >= 0.7:
        return f"high ({conf:.0%})"
    if conf >= 0.45:
        return f"medium ({conf:.0%})"
    return f"low ({conf:.0%})"


def score_confidence(f: PackFinding) -> float:
    """Return a 0.0-1.0 confidence for one finding (does not mutate it)."""
    base = _BASE_CONFIDENCE.get(f.type, _DEFAULT_BASE)
    text = f"{f.evidence} {f.note} {f.summary} {f.response_excerpt}".lower()
    bonus = 0.0
    if any(h in text for h in _STRONG_HINTS):
        bonus += 0.2
    if any(h in text for h in _WEAK_HINTS):
        bonus -= 0.15
    # A finding with no evidence at all is weak.
    if not (f.evidence or f.note or f.response_excerpt):
        bonus -= 0.2
    conf = base + bonus
    return max(0.0, min(1.0, conf))


def is_noise(f: PackFinding) -> bool:
    """True if the finding matches a known-benign / baseline pattern.

    Packs already drop obvious login/deny pages at detection time, so this layer
    only removes structural noise: static assets and latency-only race notes.
    (Deny-page suppression is intentionally NOT done on the evidence text, which
    can legitimately read e.g. "not a login/deny page".)
    """
    if _is_static_asset(f.url):
        return True
    if _is_latency_only_race(f.note):
        return True
    return False


def filter_findings(
    findings: Sequence[PackFinding],
    *,
    min_confidence: float = MIN_CONFIDENCE,
) -> List[PackFinding]:
    """Score, de-noise and de-duplicate findings.

    Mutates each kept finding's ``confidence`` / ``confidence_label`` in place
    and returns the surviving findings, highest-confidence first within a dup
    group. Order across groups is preserved by first appearance.
    """
    best: Dict[Tuple[str, str, str, str], PackFinding] = {}
    order: List[Tuple[str, str, str, str]] = []
    for f in findings:
        if is_noise(f):
            continue
        conf = score_confidence(f)
        if conf < min_confidence:
            continue
        f.confidence = conf
        f.confidence_label = _label(conf)
        key = (f.pack or f.type, f.type, _path_key(f.url), f.param or f.identity)
        existing = best.get(key)
        if existing is None:
            best[key] = f
            order.append(key)
        elif conf > existing.confidence:
            best[key] = f
    return [best[k] for k in order]
