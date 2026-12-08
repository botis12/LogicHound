"""Detection packs package.

Public surface:
  Pack, PackContext, PackFinding  — interface
  builtin_packs()                 — default pack instances
  run_packs(context, packs=...)   — execute selected packs (FP-filtered)
  filter_findings(...)            — shared false-positive filtering layer
"""
from __future__ import annotations

from typing import Iterable, List, Optional, Sequence, Type

from .access_control import AccessControlPack
from .base import Pack, PackContext, PackFinding, findings_to_dicts
from .broken_auth import BrokenAuthPack
from .business_logic import BusinessLogicPack
from .fp_filter import filter_findings, score_confidence
from .idor_pack import IDORPack
from .mass_assignment import MassAssignmentPack
from .open_redirect import OpenRedirectPack
from .ssrf import SSRFPack

__all__ = [
    "Pack",
    "PackContext",
    "PackFinding",
    "findings_to_dicts",
    "IDORPack",
    "OpenRedirectPack",
    "AccessControlPack",
    "SSRFPack",
    "BrokenAuthPack",
    "MassAssignmentPack",
    "BusinessLogicPack",
    "filter_findings",
    "score_confidence",
    "builtin_packs",
    "run_packs",
]


def builtin_packs() -> List[Pack]:
    """Default detection packs (detection-only)."""
    return [
        IDORPack(),
        OpenRedirectPack(),
        AccessControlPack(),
        SSRFPack(),
        BrokenAuthPack(),
        MassAssignmentPack(),
        BusinessLogicPack(),
    ]


def run_packs(
    context: PackContext,
    packs: Optional[Sequence[Pack]] = None,
    *,
    apply_fp_filter: bool = True,
) -> List[PackFinding]:
    """Run each pack; concatenate findings. Guard is enforced per request.

    By default the shared false-positive filter (confidence scoring, noise
    reduction, de-duplication) is applied before findings are returned.
    """
    selected = list(packs) if packs is not None else builtin_packs()
    out: List[PackFinding] = []
    for pack in selected:
        out.extend(pack.run(context))
    if apply_fp_filter:
        out = filter_findings(out)
    return out
