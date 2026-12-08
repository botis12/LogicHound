"""Past-findings memory: structured, local, per-project (never secrets/).

Every ecosystem run appends/updates its findings in ``<memory_dir>/findings.jsonl``
(one JSON object per line, keyed by a stable fingerprint). The AI summary step
reads the relevant entries back so the model knows what was already seen, what a
human marked false-positive / reported, and can prioritise NEW signal.

Stored fields are already redacted (URLs go through ``triage.redact_url``,
notes through ``triage.redact_text``); no cookies/tokens/session values are ever
passed in here. Status is human-curated: new | confirmed | false-positive |
reported | fixed (default "new").

SAFETY: a memory dir under any ``secrets/`` folder is refused.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

FILENAME = "findings.jsonl"
# Optional human-curated notes (past report summaries / known-FP lessons), read
# into the AI context. Plain Markdown, redacted + capped before a model sees it.
NOTES_FILENAME = "notes.md"
MAX_NOTES_CHARS = 2000
STATUSES = ("new", "confirmed", "false-positive", "reported", "fixed")
DEFAULT_MEMORY_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "memory")


class MemoryError_(Exception):
    """Memory store problem (bad path / bad status)."""


def _now() -> str:
    return _dt.datetime.now().isoformat(timespec="seconds")


def refuse_secrets_path(path: str) -> None:
    parts = os.path.normpath(os.path.abspath(path)).split(os.sep)
    if any(p.lower() == "secrets" for p in parts):
        raise MemoryError_(f"refusing to use a 'secrets/' directory: {path!r}")


def fingerprint(f: Dict[str, Any]) -> str:
    """Stable id: source|type|host+path|param|identity|template-or-name."""
    parts = urlsplit(str(f.get("url") or ""))
    key = "|".join([
        str(f.get("source") or ""), str(f.get("type") or ""),
        (parts.hostname or "").lower() + parts.path,
        str(f.get("param") or ""), str(f.get("identity") or ""),
        str(f.get("template") or f.get("name") or ""),
    ])
    return hashlib.sha1(key.encode("utf-8", "replace")).hexdigest()[:12]


class MemoryStore:
    def __init__(self, directory: Optional[str] = None):
        self.dir = directory or DEFAULT_MEMORY_DIR
        refuse_secrets_path(self.dir)
        self.path = os.path.join(self.dir, FILENAME)

    # ---- io
    def load(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        if not os.path.isfile(self.path):
            return out
        with open(self.path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                if isinstance(obj, dict) and obj.get("fingerprint"):
                    out.append(obj)
        return out

    def _save(self, entries: Iterable[Dict[str, Any]]) -> None:
        os.makedirs(self.dir, exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            for e in entries:
                fh.write(json.dumps(e, sort_keys=True) + "\n")
        os.replace(tmp, self.path)

    # ---- write
    def record_run(self, target: str, findings: List[Dict[str, Any]],
                   program: str = "") -> Dict[str, int]:
        """Upsert this run's findings. Returns {"new": n, "seen": n}."""
        from .triage import redact_text, redact_url
        entries = {e["fingerprint"]: e for e in self.load()}
        now, new, seen = _now(), 0, 0
        for f in findings:
            fp = fingerprint(f)
            cur = entries.get(fp)
            if cur is None:
                new += 1
                entries[fp] = {
                    "fingerprint": fp, "target": target, "program": program,
                    "source": str(f.get("source") or ""),
                    "type": str(f.get("type") or f.get("template") or ""),
                    "name": redact_text(str(f.get("name") or ""), 120),
                    "severity": str(f.get("severity") or "unknown"),
                    "url": redact_url(str(f.get("url") or "")),
                    "param": str(f.get("param") or ""),
                    "identity": str(f.get("identity") or ""),
                    "note": redact_text(str(f.get("note") or ""), 200),
                    "status": "new", "first_seen": now, "last_seen": now,
                    "run_count": 1,
                }
            else:
                seen += 1
                cur["last_seen"] = now
                cur["run_count"] = int(cur.get("run_count", 1)) + 1
                cur["severity"] = str(f.get("severity") or cur.get("severity"))
        self._save(entries.values())
        return {"new": new, "seen": seen}

    def resolve(self, fp_or_prefix: str) -> Optional[str]:
        """Full fingerprint for an exact id or a unique prefix (>= 4 chars)."""
        fp_or_prefix = (fp_or_prefix or "").strip().lower()
        fps = [e["fingerprint"] for e in self.load()]
        if fp_or_prefix in fps:
            return fp_or_prefix
        if len(fp_or_prefix) < 4:
            return None
        hits = [f for f in fps if f.startswith(fp_or_prefix)]
        return hits[0] if len(hits) == 1 else None

    def mark(self, fp: str, status: str) -> bool:
        if status not in STATUSES:
            raise MemoryError_(f"status must be one of {STATUSES}")
        full = self.resolve(fp)
        if full is None:
            return False
        entries = self.load()
        for e in entries:
            if e["fingerprint"] == full:
                e["status"] = status
                e["status_changed"] = _now()
        self._save(entries)
        return True

    # ---- notes (optional, human-curated)
    @property
    def notes_path(self) -> str:
        return os.path.join(self.dir, NOTES_FILENAME)

    def load_notes(self) -> str:
        """Redacted, capped text from ``<memory_dir>/notes.md`` ("" if absent).

        This is where Master Bruce drops SHORT, REDACTED summaries of past
        reports / known false positives so the AI triage learns from them. It is
        reference text only - never executed, never a scan input, never secrets.
        """
        if not os.path.isfile(self.notes_path):
            return ""
        with open(self.notes_path, "r", encoding="utf-8", errors="replace") as fh:
            raw = fh.read()
        from .triage import redact_text
        return redact_text(raw, MAX_NOTES_CHARS)

    # ---- read
    def lookup(self, f: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        fp = fingerprint(f)
        return next((e for e in self.load() if e["fingerprint"] == fp), None)

    def relevant(self, host: str, findings: List[Dict[str, Any]],
                 limit: int = 25) -> List[Dict[str, Any]]:
        """Past entries for this host.

        Order: entries matching this run (exact fingerprint or same family),
        then human verdicts (false-positive / reported / fixed / confirmed),
        then the rest; newest first inside each band. Human verdicts are what
        the model needs most, so they are never crowded out by "new" noise.
        """
        host = (host or "").lower()
        cur = {fingerprint(f) for f in findings}
        fams = {family_key(f) for f in findings}
        mine = [e for e in self.load()
                if host and (urlsplit(e.get("url", "")).hostname or "").lower()
                .endswith(host)]

        def band(e):
            if e["fingerprint"] in cur or (
                    e.get("status") not in (None, "", "new") and family_key(e) in fams):
                return 0
            return 1 if e.get("status") not in (None, "", "new") else 2
        mine.sort(key=lambda e: e.get("last_seen", ""), reverse=True)
        mine.sort(key=band)
        return mine[:limit]


# --------------------------------------------------------------- FP memory
#
# A human verdict should outlive one exact URL: an FP marked on /item/1 also
# covers /item/2. ``family_key`` collapses ids in the path so verdicts carry
# over to "the same issue on a sibling object". Exact fingerprint wins.

_ID_SEG = re.compile(r"^(\d+|[0-9a-f]{8,}|[0-9a-f]{8}-[0-9a-f-]{27,})$", re.I)
# Lower number = look at it first.
STATUS_PRIORITY = {"new": 0, "": 0, "confirmed": 1, "reported": 2, "fixed": 3,
                   "false-positive": 4}
_SEV_ORDER = ("critical", "high", "medium", "low", "info", "unknown")


def _ftype(f: Dict[str, Any]) -> str:
    return str(f.get("type") or f.get("template") or f.get("name") or "").lower()


def family_key(f: Dict[str, Any]) -> str:
    """type|host|path-with-ids-collapsed|param (source-agnostic)."""
    parts = urlsplit(str(f.get("url") or ""))
    segs = ["{id}" if _ID_SEG.match(s) else s.lower()
            for s in parts.path.split("/")]
    return "|".join([_ftype(f), (parts.hostname or "").lower(), "/".join(segs),
                     str(f.get("param") or "").lower()])


def memory_status_for(f: Dict[str, Any], entries: Iterable[Dict[str, Any]]
                      ) -> Tuple[str, str]:
    """(status, match) where match is "exact" | "family" | "" (unknown)."""
    fp, fam = fingerprint(f), family_key(f)
    family_hit = ""
    for e in entries or ():
        st = str(e.get("status") or "")
        if st not in STATUSES:
            continue
        if e.get("fingerprint") == fp:
            return st, "exact"
        # only human verdicts propagate to siblings ("new" carries no signal)
        if st != "new" and not family_hit and family_key(e) == fam:
            family_hit = st
    return (family_hit, "family") if family_hit else ("", "")


def annotate_findings(findings: List[Dict[str, Any]],
                      entries: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Copies of findings with ``memory_status`` / ``memory_match`` added."""
    entries = list(entries or ())
    out = []
    for f in findings:
        st, how = memory_status_for(f, entries)
        g = dict(f)
        g["memory_status"], g["memory_match"] = st, how
        out.append(g)
    return out


def rank_findings(findings: List[Dict[str, Any]],
                  entries: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Annotated findings, NEW signal first, known FPs last, then by severity."""
    def key(g):
        sev = str(g.get("severity") or "unknown").lower()
        return (STATUS_PRIORITY.get(g.get("memory_status", ""), 0),
                _SEV_ORDER.index(sev) if sev in _SEV_ORDER else len(_SEV_ORDER))
    return sorted(annotate_findings(findings, entries), key=key)


def memory_counts(annotated: List[Dict[str, Any]]) -> Dict[str, int]:
    c: Dict[str, int] = {}
    for g in annotated:
        k = g.get("memory_status") or "new"
        c[k] = c.get(k, 0) + 1
    return c


_GROUPS = (
    ("false-positive", "KNOWN FALSE POSITIVES (human verdict - do NOT re-raise "
                       "these or the same issue on sibling ids)"),
    ("reported", "ALREADY REPORTED (would be duplicates - mention only if impact grew)"),
    ("fixed", "FIXED (re-raise only if it is clearly back = regression)"),
    ("confirmed", "CONFIRMED BY HUMAN (real; build on / chain these)"),
    ("new", "SEEN BEFORE, NOT YET REVIEWED"),
)


def format_memory_context(entries: List[Dict[str, Any]]) -> str:
    if not entries:
        return "No past findings recorded for this target."
    lines: List[str] = []
    for status, title in _GROUPS:
        grp = [e for e in entries if (e.get("status") or "new") == status]
        if not grp:
            continue
        lines.append(f"{title}:")
        for e in grp:
            lines.append(
                f"- [{e.get('status')}] {str(e.get('severity')).upper()} "
                f"{e.get('type') or e.get('name')} {e.get('url')}"
                + (f" param={e['param']}" if e.get("param") else "")
                + (f" as {e['identity']}" if e.get("identity") else "")
                + f" (seen {e.get('run_count')}x, first {e.get('first_seen')})")
    return "\n".join(lines)
