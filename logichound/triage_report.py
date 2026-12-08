"""Render a TriageResult to a Markdown report (grouped critical -> info)."""
from __future__ import annotations

import datetime as _dt
import os
from typing import List

from .triage import SEVERITY_ORDER, TriagedFinding, TriageResult
from . import report as _report

try:
    from rich.console import Console
    from rich.table import Table
    _HAVE_RICH = True
except ImportError:  # pragma: no cover
    _HAVE_RICH = False

REPORTS_DIR = _report.REPORTS_DIR


def _fence(text: str) -> str:
    """Put untrusted tool/target text in a code block it cannot break out of."""
    text = (text or "").replace("```", "'''").strip()
    return "```\n" + text + "\n```"


def _item_md(n: int, it: TriagedFinding) -> List[str]:
    f = it.finding
    flag = "TRUE POSITIVE (needs human verification)" if it.is_true_positive \
        else "FALSE POSITIVE / filtered"
    lines = [f"#### {n}. {f.type.upper()} - {f.url or '(no url)'}", ""]
    lines.append(f"- **Type:** {f.type}")
    lines.append(f"- **URL:** {f.url or '-'}")
    if f.param:
        lines.append(f"- **Parameter:** `{f.param}`")
    lines.append(f"- **Severity:** {it.severity}"
                 + (f" (tool said: {f.severity_raw})" if f.severity_raw else ""))
    if it.confidence is not None:
        lines.append(f"- **Confidence (LLM):** {it.confidence:.2f}")
    lines.append(f"- **Verdict:** {flag}")
    lines.append(f"- **Why:** {it.reason}")
    if getattr(it, "memory_status", ""):
        lines.append(f"- **Memory:** `{it.memory_status}`"
                     + (" (sibling id)" if it.memory_match == "family" else ""))
    if it.justification:
        lines.append(f"- **Severity justification:** {it.justification}")
    lines.append(f"- **Source(s):** {', '.join(it.sources or [f.source])}"
                 + (f" (+{it.duplicates} duplicate(s) merged)" if it.duplicates else "")
                 + f" - id `{f.id}` - scored by: {it.mode}")
    lines.append("")
    lines.append("**Evidence:**")
    lines.append("")
    lines.append(_fence(f.evidence))
    lines.append("")
    lines.append("**PoC / repro outline:**")
    lines.append("")
    lines.append(it.poc or "_n/a_")
    lines.append("")
    return lines


def write_markdown(result: TriageResult, out_dir: str = REPORTS_DIR) -> str:
    os.makedirs(out_dir, exist_ok=True)
    ts = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(out_dir, f"logichound_triage_{ts}.md")

    tps = result.true_positives
    fps = result.filtered
    L: List[str] = ["# logichound triage report", ""]
    L.append(f"- Generated: {_dt.datetime.now().isoformat(timespec='seconds')}")
    L.append(f"- Triage mode requested: **{result.mode_requested}**; "
             f"scoring used: **{result.mode_used}**")
    L.append(f"- Raw findings ingested: {result.raw_count}; after dedupe: "
             f"{len(result.items)}")
    L.append(f"- Likely true positives: **{len(tps)}**; filtered as false "
             f"positives: {len(fps)}")
    L.append("")
    if result.notes:
        L.append("## Notes")
        L.append("")
        seen = set()
        for n in result.notes:
            if n not in seen:
                seen.add(n)
                L.append(f"- {n}")
        L.append("")
    L.append("> Triage is a prioritization aid, not proof. Verify every finding "
             "by hand, and only against targets you are authorized to test.")
    L.append("")

    L.append("## Summary")
    L.append("")
    L.append("| Severity | Count |")
    L.append("|----------|-------|")
    for sev in SEVERITY_ORDER:
        L.append(f"| {sev} | {sum(1 for i in tps if i.severity == sev)} |")
    L.append("")

    n = 0
    for sev in SEVERITY_ORDER:
        group = [i for i in tps if i.severity == sev]
        L.append(f"## {sev.capitalize()} ({len(group)})")
        L.append("")
        if not group:
            L.append("_None._")
            L.append("")
            continue
        for it in group:
            n += 1
            L.extend(_item_md(n, it))

    L.append(f"## Filtered / likely false positives ({len(fps)})")
    L.append("")
    if not fps:
        L.append("_None._")
        L.append("")
    else:
        for it in fps:
            n += 1
            L.extend(_item_md(n, it))

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L))
    return path


def print_summary(result: TriageResult, path: str) -> None:
    tps = result.true_positives
    if _HAVE_RICH:
        c = Console()
        t = Table(title="logichound triage")
        t.add_column("Severity")
        t.add_column("Count", justify="right")
        for sev in SEVERITY_ORDER:
            t.add_row(sev, str(sum(1 for i in tps if i.severity == sev)))
        t.add_row("filtered (FP)", str(len(result.filtered)))
        c.print(t)
        for n in dict.fromkeys(result.notes):
            c.print(f"[yellow]note:[/yellow] {n}")
        c.print(f"[bold]Mode:[/bold] {result.mode_used}  "
                f"[bold]Triage report:[/bold] {path}")
    else:
        print("=== logichound triage ===")
        for sev in SEVERITY_ORDER:
            print(f"{sev:9}: {sum(1 for i in tps if i.severity == sev)}")
        print(f"filtered (FP): {len(result.filtered)}")
        for n in dict.fromkeys(result.notes):
            print(f"note: {n}")
        print(f"Mode: {result.mode_used}\nTriage report: {path}")
