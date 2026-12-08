"""Response diffing and finding classification.

A finding compares a baseline response (userA, who is authorized) against the same
request replayed as userB and as unauthenticated.

FLAG rule (CONFIRMED / needs-review): the replayed identity got HTTP 200 AND the
body similarity to userA's response is > 0.9 -> that identity likely saw data it
should not have (possible IDOR / broken access control).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional

# Prefer rapidfuzz if available (faster), else fall back to stdlib difflib.
try:  # pragma: no cover - import-path choice
    from rapidfuzz.distance import Indel

    def _similarity(a: str, b: str) -> float:
        if not a and not b:
            return 1.0
        return Indel.normalized_similarity(a, b)

    SIMILARITY_BACKEND = "rapidfuzz"
except ImportError:  # pragma: no cover - import-path choice
    from difflib import SequenceMatcher

    def _similarity(a: str, b: str) -> float:
        if not a and not b:
            return 1.0
        return SequenceMatcher(None, a, b).ratio()

    SIMILARITY_BACKEND = "difflib"


SIMILARITY_THRESHOLD = 0.9

# When the UNAUTHENTICATED replay also returns 200 with similarity above this
# value, the endpoint is served identically to anonymous visitors -> it is a
# public page, not a broken-access-control issue. Such "CONFIRMED" replays are
# downgraded to PUBLIC so they do not create false positives.
PUBLIC_SIMILARITY_THRESHOLD = 0.9


def body_similarity(a: str, b: str) -> float:
    """Return a 0..1 similarity ratio between two response bodies."""
    return float(_similarity(a or "", b or ""))


class Verdict(str, Enum):
    CONFIRMED = "CONFIRMED"      # needs human review - likely access-control issue
    LIKELY_OK = "LIKELY_OK"      # behaves as expected (denied / different content)
    PUBLIC = "PUBLIC"            # public page: anonymous sees same content, not IDOR


@dataclass
class ReplayResult:
    """One replayed identity's outcome for a single endpoint."""

    user: str
    status: int
    length: int
    similarity: float
    verdict: Verdict
    error: Optional[str] = None


@dataclass
class Finding:
    url: str
    method: str
    baseline_user: str
    baseline_status: int
    baseline_length: int
    replays: List[ReplayResult] = field(default_factory=list)

    @property
    def is_flagged(self) -> bool:
        return any(r.verdict == Verdict.CONFIRMED for r in self.replays)


def classify(
    baseline_status: int,
    baseline_body: str,
    replay_status: int,
    replay_body: str,
    replay_error: Optional[str] = None,
) -> tuple[Verdict, float]:
    """Decide a verdict for one replay vs the baseline.

    CONFIRMED when the replayer got 200 AND body similarity to the
    authorized baseline exceeds the threshold.
    """
    if replay_error:
        return Verdict.LIKELY_OK, 0.0
    sim = body_similarity(baseline_body, replay_body)
    if replay_status == 200 and sim > SIMILARITY_THRESHOLD:
        return Verdict.CONFIRMED, sim
    return Verdict.LIKELY_OK, sim


# Identity names treated as "anonymous / unauthenticated".
UNAUTH_NAMES = frozenset({"unauth", "unauthenticated", "anon", "anonymous"})


def _is_unauth(user: str) -> bool:
    return (user or "").strip().lower() in UNAUTH_NAMES


def apply_public_downgrade(
    finding: "Finding",
    public_threshold: float = PUBLIC_SIMILARITY_THRESHOLD,
) -> "Finding":
    """Downgrade false-positive CONFIRMED verdicts for public pages, in place.

    A CONFIRMED verdict means some replayed identity got 200 with a body nearly
    identical to the authorized baseline. That is only a real access-control
    issue if an *unauthorized* identity should NOT have seen it. If the
    UNAUTHENTICATED replay ALSO got 200 with high similarity to the baseline,
    then anonymous visitors already see the same content: the endpoint is a
    public page (e.g. "/", "/catalog", "/login"), not an IDOR.

    In that case every CONFIRMED replay for this endpoint (including the unauth
    one) is downgraded to PUBLIC. Classic IDORs are preserved: if the unauth
    replay was denied (302/401/403 -> LIKELY_OK, or any non-200), nothing is
    downgraded and an other-user 200/high-sim stays CONFIRMED.
    """
    unauth = next((r for r in finding.replays if _is_unauth(r.user)), None)
    if unauth is None:
        return finding

    unauth_is_public = (
        unauth.error is None
        and unauth.status == 200
        and unauth.similarity > public_threshold
    )
    if not unauth_is_public:
        return finding

    for r in finding.replays:
        if r.verdict == Verdict.CONFIRMED:
            r.verdict = Verdict.PUBLIC
    return finding
