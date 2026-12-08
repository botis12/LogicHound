"""IDOR / broken-access-control pack — wraps the existing idor.run engine.

Behavior is unchanged: multi-account replay + response diff. This pack only
adapts the result into the PackFinding interface so it can sit beside other
detection packs. Callers that import logichound.idor.run keep working.
"""
from __future__ import annotations

from typing import List

from .. import diff, idor
from ..diff import Verdict
from .base import Pack, PackContext, PackFinding


class IDORPack(Pack):
    name = "idor"
    description = (
        "Multi-account IDOR / broken-access-control detection: replay each "
        "endpoint as other users and unauthenticated, flag near-identical 200s."
    )
    default_severity = "high"

    def run(self, context: PackContext) -> List[PackFinding]:
        raw = idor.run(
            context.config,
            list(context.endpoints),
            client=context.client,
        )
        out: List[PackFinding] = []
        for f in raw:
            if not f.is_flagged:
                continue
            confirmed = [r for r in f.replays if r.verdict == Verdict.CONFIRMED]
            for r in confirmed:
                evidence = (
                    f"baseline `{f.baseline_user}` HTTP {f.baseline_status} "
                    f"len={f.baseline_length}; as `{r.user}` HTTP {r.status} "
                    f"len={r.length} similarity={r.similarity:.3f}"
                )
                out.append(PackFinding(
                    pack=self.name,
                    type="idor",
                    url=f.url,
                    method=f.method,
                    severity=self.default_severity,
                    title=f"Possible IDOR on {f.method} {f.url}",
                    summary=(
                        f"Identity `{r.user}` received a response highly similar "
                        f"to baseline user `{f.baseline_user}` "
                        f"(similarity {r.similarity:.3f}). Verify horizontal "
                        f"access control manually."
                    ),
                    evidence=evidence,
                    note=evidence,
                    identity=r.user,
                    request_excerpt=f"{f.method} {f.url}",
                    response_excerpt=(
                        f"status={r.status} length={r.length} "
                        f"similarity={r.similarity:.3f}"
                    ),
                ))
        return out
