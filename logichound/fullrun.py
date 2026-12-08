"""Full / scheduled-run helpers: build and write the run summary.

The summary is a short, human-readable digest of a ``--full`` run:
run timestamp, scope hosts, counts (endpoints scanned, findings total, new
findings, new high/critical) and one bullet per NEW high/critical finding.
It is always written, even when nothing new was found, so a scheduler can
rely on the file existing.

Offline only: this module sends no requests and never stores secrets. URLs are
passed through ``triage.redact_url`` before being written.
"""
from __future__ import annotations

import datetime as _dt
import os
from dataclasses import dataclass, field
from typing import Any, Iterable, List, Optional, Sequence

from . import store

HIGH_SEVERITIES = ("critical", "high")
NOTE_MAX = 160


@dataclass
class SummaryItem:
    type: str
    url: str
    param: str
    severity: str
    note: str


@dataclass
class RunSummary:
    ts: str
    scope: List[str]
    endpoints_scanned: int
    findings_total: int
    new_findings: int
    items: List[SummaryItem] = field(default_factory=list)   # NEW high/critical
    triage_mode: str = "off"
    notes: List[str] = field(default_factory=list)

    @property
    def new_high_critical(self) -> int:
        return len(self.items)


def _short(s: str, n: int = NOTE_MAX) -> str:
    s = " ".join((s or "").split())
    return s if len(s) <= n else s[: n - 3] + "..."


def _safe_url(url: str) -> str:
    try:
        from .triage import redact_url
        return redact_url(url)
    except Exception:  # pragma: no cover - defensive
        return url


def _redact(text: str) -> str:
    try:
        from .triage import redact_text
        return redact_text(text, 1000)
    except Exception:  # pragma: no cover - defensive
        return text


def build_summary(
    findings: Sequence[Any],
    new_fingerprints: Optional[Iterable[str]],
    *,
    scope: Sequence[str],
    endpoints_scanned: int,
    triage_result: Any = None,
    ts: Optional[str] = None,
    notes: Optional[List[str]] = None,
) -> RunSummary:
    """Build a RunSummary from normalized ``ingest.Finding`` objects.

    new_fingerprints: fingerprints the state DB reported as NEW this run.
        ``None`` means state was unavailable -> every finding counts as new.
    triage_result: optional ``triage.TriageResult``; when given, its severity
        and true-positive verdicts are used (filtered FPs are excluded).
        Otherwise the built-in heuristic severity is used.
    """
    from . import triage as triage_mod

    ts = ts or _dt.datetime.now().isoformat(timespec="seconds")
    findings = list(findings or [])
    unique_fps = {store.fingerprint(f) for f in findings}
    if new_fingerprints is None:
        new_set = set(unique_fps)
    else:
        new_set = set(new_fingerprints) & unique_fps

    # (finding, severity, note) candidates
    cands = []
    if triage_result is not None:
        for it in triage_result.items:
            if not it.is_true_positive:
                continue
            note = it.justification or it.finding.evidence
            cands.append((it.finding, it.severity, note))
    else:
        seen = set()
        for f in findings:
            fp = store.fingerprint(f)
            if fp in seen:
                continue
            seen.add(fp)
            cands.append((f, triage_mod.heuristic_severity(f), f.evidence))

    items: List[SummaryItem] = []
    done = set()
    for f, sev, note in cands:
        fp = store.fingerprint(f)
        if fp in done or fp not in new_set or sev not in HIGH_SEVERITIES:
            continue
        done.add(fp)
        safe = _safe_url(f.url)
        note = (note or "").replace(f.url, safe) if f.url else (note or "")
        items.append(SummaryItem(type=f.type, url=safe,
                                 param=f.param or "-", severity=sev,
                                 note=_short(_redact(note))))
    items.sort(key=lambda i: (HIGH_SEVERITIES.index(i.severity), i.type, i.url))

    return RunSummary(
        ts=ts, scope=list(scope or []), endpoints_scanned=endpoints_scanned,
        findings_total=len(unique_fps), new_findings=len(new_set),
        items=items,
        triage_mode=(triage_result.mode_used if triage_result is not None else "off"),
        notes=list(notes or []),
    )


def render_text(s: RunSummary) -> str:
    lines = [
        "logichound run summary",
        "======================",
        f"Run timestamp       : {s.ts}",
        f"Scope hosts         : {', '.join(s.scope) or '-'}",
        f"Endpoints scanned   : {s.endpoints_scanned}",
        f"Findings total      : {s.findings_total}",
        f"New findings        : {s.new_findings}",
        f"New high/critical   : {s.new_high_critical}",
        f"Triage mode         : {s.triage_mode}",
        "",
    ]
    if s.items:
        lines.append("NEW high/critical findings (verify manually before reporting):")
        for i in s.items:
            lines.append(f"- [{i.severity.upper()}] {i.type} | {i.url} | "
                         f"param: {i.param} | {i.note}")
    else:
        lines.append("No new high/critical findings this run.")
    for n in s.notes:
        lines.append(f"Note: {n}")
    return "\n".join(lines) + "\n"


def render_markdown(s: RunSummary) -> str:
    lines = [
        "# logichound run summary", "",
        f"- **Run timestamp:** {s.ts}",
        f"- **Scope hosts:** {', '.join(s.scope) or '-'}",
        f"- **Endpoints scanned:** {s.endpoints_scanned}",
        f"- **Findings total:** {s.findings_total}",
        f"- **New findings:** {s.new_findings}",
        f"- **New high/critical:** {s.new_high_critical}",
        f"- **Triage mode:** {s.triage_mode}", "",
    ]
    if s.items:
        lines.append("## New high/critical findings")
        lines.append("")
        for i in s.items:
            lines.append(f"- **{i.severity.upper()}** `{i.type}` {i.url} "
                         f"(param: `{i.param}`) - {i.note}")
    else:
        lines.append("**No new high/critical findings this run.**")
    if s.notes:
        lines.append("")
        lines.extend(f"> {n}" for n in s.notes)
    return "\n".join(lines) + "\n"


def write_summary(s: RunSummary, out_dir: str, markdown: bool = True) -> List[str]:
    """Write summary_<ts>.txt (+ .md). Returns the written paths."""
    os.makedirs(out_dir, exist_ok=True)
    stamp = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    base = os.path.join(out_dir, f"summary_{stamp}")
    n = 1
    while os.path.exists(base + ".txt"):
        n += 1
        base = os.path.join(out_dir, f"summary_{stamp}_{n}")
    paths = [base + ".txt"]
    with open(paths[0], "w", encoding="utf-8") as fh:
        fh.write(render_text(s))
    if markdown:
        paths.append(base + ".md")
        with open(paths[1], "w", encoding="utf-8") as fh:
            fh.write(render_markdown(s))
    return paths


def print_summary(s: RunSummary, paths: List[str]) -> None:
    print(f"Run summary     : {paths[0]}  (new high/critical: "
          f"{s.new_high_critical}, new: {s.new_findings}, total: {s.findings_total})")
