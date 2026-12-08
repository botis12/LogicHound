"""Reporting: Markdown file + console summary."""
from __future__ import annotations

import datetime as _dt
import json
import os
from typing import List

from .diff import Finding, Verdict, SIMILARITY_BACKEND, SIMILARITY_THRESHOLD

try:  # rich is optional for the console summary
    from rich.console import Console
    from rich.table import Table

    _HAVE_RICH = True
except ImportError:  # pragma: no cover
    _HAVE_RICH = False


REPORTS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "reports"
)


def _flagged(findings: List[Finding]) -> List[Finding]:
    return [f for f in findings if f.is_flagged]


def write_markdown(findings: List[Finding], out_dir: str = REPORTS_DIR) -> str:
    os.makedirs(out_dir, exist_ok=True)
    ts = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(out_dir, f"logichound_report_{ts}.md")

    flagged = _flagged(findings)
    tested = [f for f in findings if f.replays]

    lines: List[str] = []
    lines.append("# logichound report")
    lines.append("")
    lines.append(f"- Generated: {_dt.datetime.now().isoformat(timespec='seconds')}")
    lines.append(f"- Similarity backend: `{SIMILARITY_BACKEND}` "
                 f"(flag threshold > {SIMILARITY_THRESHOLD})")
    lines.append(f"- Endpoints ingested: {len(findings)}")
    lines.append(f"- Endpoints tested (baseline 200): {len(tested)}")
    lines.append(f"- **CONFIRMED (needs review): {len(flagged)}**")
    lines.append("")
    lines.append("> All testing must be against targets you are explicitly "
                 "authorized to assess.")
    lines.append("")

    lines.append("## CONFIRMED findings (needs human review)")
    lines.append("")
    if not flagged:
        lines.append("_None. No replay met the flag rule (replayer 200 + "
                     "similarity > threshold)._")
        lines.append("")
    else:
        lines.append("| # | Method | URL | As user | Status | Len | Similarity |")
        lines.append("|---|--------|-----|---------|--------|-----|------------|")
        n = 0
        for f in flagged:
            for r in f.replays:
                if r.verdict == Verdict.CONFIRMED:
                    n += 1
                    lines.append(
                        f"| {n} | {f.method} | {f.url} | `{r.user}` | "
                        f"{r.status} | {r.length} | {r.similarity:.3f} |"
                    )
        lines.append("")
        lines.append("### Evidence")
        lines.append("")
        for f in flagged:
            lines.append(f"#### {f.method} {f.url}")
            lines.append("")
            lines.append(f"- Baseline user `{f.baseline_user}`: "
                         f"status {f.baseline_status}, length {f.baseline_length}")
            for r in f.replays:
                mark = "FLAG" if r.verdict == Verdict.CONFIRMED else "ok"
                err = f" error={r.error}" if r.error else ""
                lines.append(
                    f"- [{mark}] as `{r.user}`: status {r.status}, "
                    f"length {r.length}, similarity {r.similarity:.3f}{err}"
                )
            lines.append("")

    lines.append("## All tested endpoints")
    lines.append("")
    if not tested:
        lines.append("_No endpoint returned a 200 baseline, so nothing was replayed._")
        lines.append("")
    else:
        lines.append("| Method | URL | Baseline | Replays (user:status:sim:verdict) |")
        lines.append("|--------|-----|----------|-----------------------------------|")
        for f in tested:
            reps = "; ".join(
                f"{r.user}:{r.status}:{r.similarity:.2f}:{r.verdict.value}"
                for r in f.replays
            )
            lines.append(
                f"| {f.method} | {f.url} | {f.baseline_status} | {reps} |"
            )
        lines.append("")

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return path


def write_findings_json(findings: List[Finding], out_dir: str = REPORTS_DIR) -> str:
    """Persist raw IDOR findings as JSON so the triage step can ingest them later."""
    os.makedirs(out_dir, exist_ok=True)
    ts = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(out_dir, f"logichound_findings_{ts}.json")
    payload = []
    for f in findings:
        payload.append({
            "url": f.url,
            "method": f.method,
            "baseline_user": f.baseline_user,
            "baseline_status": f.baseline_status,
            "baseline_length": f.baseline_length,
            "replays": [
                {
                    "user": r.user,
                    "status": r.status,
                    "length": r.length,
                    "similarity": r.similarity,
                    "verdict": r.verdict.value,
                    "error": r.error,
                }
                for r in f.replays
            ],
        })
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    return path


def print_summary(findings: List[Finding], report_path: str) -> None:
    flagged = _flagged(findings)
    tested = [f for f in findings if f.replays]

    if _HAVE_RICH:
        console = Console()
        table = Table(title="logichound summary")
        table.add_column("Metric")
        table.add_column("Value", justify="right")
        table.add_row("Endpoints ingested", str(len(findings)))
        table.add_row("Tested (baseline 200)", str(len(tested)))
        table.add_row("CONFIRMED (needs review)", str(len(flagged)))
        console.print(table)
        if flagged:
            ft = Table(title="CONFIRMED - needs review")
            ft.add_column("Method")
            ft.add_column("URL")
            ft.add_column("As user")
            ft.add_column("Status", justify="right")
            ft.add_column("Sim", justify="right")
            for f in flagged:
                for r in f.replays:
                    if r.verdict == Verdict.CONFIRMED:
                        ft.add_row(f.method, f.url, r.user,
                                   str(r.status), f"{r.similarity:.3f}")
            console.print(ft)
        console.print(f"[bold]Report written:[/bold] {report_path}")
    else:
        print("=== logichound summary ===")
        print(f"Endpoints ingested      : {len(findings)}")
        print(f"Tested (baseline 200)   : {len(tested)}")
        print(f"CONFIRMED (needs review): {len(flagged)}")
        for f in flagged:
            for r in f.replays:
                if r.verdict == Verdict.CONFIRMED:
                    print(f"  [FLAG] {f.method} {f.url} as {r.user} "
                          f"-> {r.status} sim={r.similarity:.3f}")
        print(f"Report written: {report_path}")
