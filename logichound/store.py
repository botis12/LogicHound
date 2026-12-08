"""Persistent finding-state store (SQLite, stdlib only).

Lets repeat runs tell NEW findings from ones already seen.

Each finding gets a stable *fingerprint*: sha256 over
    vuln type | normalized URL (scheme://host/path, query VALUES dropped)
    | sorted parameter names | tool signature (e.g. nuclei template-id,
    ``replay:<user>`` for IDOR)
Severity, evidence text, similarity scores, timestamps and query values are
deliberately NOT part of the fingerprint, so the same issue maps to the same row
across runs even if its severity rating or response bytes change.

This module performs no network I/O. It never stores request/response bodies.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import os
import sqlite3
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit

DEFAULT_DB_PATH = ".logichound-state.db"
SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    fingerprint  TEXT PRIMARY KEY,
    type         TEXT NOT NULL,
    url          TEXT NOT NULL,
    param        TEXT NOT NULL DEFAULT '',
    signature    TEXT NOT NULL DEFAULT '',
    source       TEXT NOT NULL DEFAULT '',
    severity     TEXT NOT NULL DEFAULT '',
    first_seen   TEXT NOT NULL,
    last_seen    TEXT NOT NULL,
    run_count    INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS runs (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        TEXT NOT NULL,
    total     INTEGER NOT NULL,
    new_count INTEGER NOT NULL
);
"""


def _now() -> str:
    return _dt.datetime.now().isoformat(timespec="seconds")


def _get(obj: Any, name: str) -> str:
    if isinstance(obj, dict):
        v = obj.get(name)
    else:
        v = getattr(obj, name, None)
    return "" if v is None else str(v)


def _norm_url(url: str) -> Tuple[str, List[str]]:
    """(scheme://host/path, sorted unique query param names); values dropped."""
    try:
        p = urlsplit(url or "")
    except ValueError:
        return (url or "").strip(), []
    base = f"{p.scheme.lower()}://{p.netloc.lower()}{p.path}"
    if base.endswith("/") and p.path != "/":
        base = base.rstrip("/")
    names = sorted({k.lower() for k, _ in parse_qsl(p.query, keep_blank_values=True)})
    return base, names


def _norm_params(param: str, url_names: List[str]) -> str:
    if param:
        names = sorted({x.strip().lower() for x in param.split(",") if x.strip()})
    else:
        names = url_names
    return ",".join(names)


def fingerprint(finding: Any) -> str:
    """Stable 40-hex fingerprint for an ``ingest.Finding`` (or dict/duck type)."""
    base, url_names = _norm_url(_get(finding, "url"))
    parts = [
        _get(finding, "type").strip().lower(),
        base,
        _norm_params(_get(finding, "param"), url_names),
        _get(finding, "template").strip().lower(),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8", "replace")).hexdigest()[:40]


@dataclass
class RunResult:
    """Outcome of ``record_run``: fingerprints split into new vs already seen."""
    new: List[str] = field(default_factory=list)
    seen: List[str] = field(default_factory=list)

    @property
    def new_set(self) -> set:
        return set(self.new)


@dataclass
class KnownFinding:
    fingerprint: str
    type: str
    url: str
    param: str
    signature: str
    source: str
    severity: str
    first_seen: str
    last_seen: str
    run_count: int


class FindingStore:
    """SQLite-backed store. Use ``open(db_path)``; the schema auto-creates."""

    def __init__(self, conn: sqlite3.Connection, path: str):
        self._conn = conn
        self.path = path

    # -- lifecycle ---------------------------------------------------------
    @classmethod
    def open(cls, db_path: str = DEFAULT_DB_PATH) -> "FindingStore":
        if db_path != ":memory:":
            d = os.path.dirname(os.path.abspath(db_path))
            os.makedirs(d, exist_ok=True)
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        conn.executescript(_SCHEMA)
        conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES('schema_version', ?)",
                     (str(SCHEMA_VERSION),))
        conn.commit()
        return cls(conn, db_path)

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "FindingStore":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- API ---------------------------------------------------------------
    def record_run(self, findings: Iterable[Any], now: Optional[str] = None) -> RunResult:
        """Record one run's findings. Returns which fingerprints are new vs seen.

        Duplicates within the run collapse to one fingerprint. For known rows,
        ``last_seen`` is bumped, ``run_count`` incremented (once per run) and
        severity/source refreshed. Order of the result follows first appearance."""
        ts = now or _now()
        result = RunResult()
        ordered: Dict[str, Any] = {}
        for f in findings or []:
            ordered.setdefault(fingerprint(f), f)

        cur = self._conn.cursor()
        try:
            for fp, f in ordered.items():
                row = cur.execute("SELECT 1 FROM findings WHERE fingerprint=?",
                                  (fp,)).fetchone()
                base, url_names = _norm_url(_get(f, "url"))
                sev = _get(f, "severity_raw") or _get(f, "severity")
                if row is None:
                    cur.execute(
                        "INSERT INTO findings(fingerprint,type,url,param,signature,"
                        "source,severity,first_seen,last_seen,run_count) "
                        "VALUES(?,?,?,?,?,?,?,?,?,1)",
                        (fp, _get(f, "type").lower(), _get(f, "url"),
                         _norm_params(_get(f, "param"), url_names),
                         _get(f, "template"), _get(f, "source"), sev, ts, ts))
                    result.new.append(fp)
                else:
                    cur.execute(
                        "UPDATE findings SET last_seen=?, run_count=run_count+1, "
                        "severity=CASE WHEN ?<>'' THEN ? ELSE severity END, "
                        "source=CASE WHEN ?<>'' THEN ? ELSE source END "
                        "WHERE fingerprint=?",
                        (ts, sev, sev, _get(f, "source"), _get(f, "source"), fp))
                    result.seen.append(fp)
            cur.execute("INSERT INTO runs(ts,total,new_count) VALUES(?,?,?)",
                        (ts, len(ordered), len(result.new)))
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise
        return result

    def list_findings(self) -> List[KnownFinding]:
        """All known findings, oldest first."""
        rows = self._conn.execute(
            "SELECT * FROM findings ORDER BY first_seen, fingerprint").fetchall()
        return [KnownFinding(**{k: r[k] for k in r.keys()}) for r in rows]

    def run_count(self) -> int:
        return int(self._conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0])


def open(db_path: str = DEFAULT_DB_PATH) -> FindingStore:  # noqa: A001
    """Module-level convenience: ``store.open(path)``."""
    return FindingStore.open(db_path)


def filter_new(findings: Iterable[Any], result: RunResult) -> List[Any]:
    """Keep only findings whose fingerprint is in ``result.new``."""
    new = result.new_set
    return [f for f in findings if fingerprint(f) in new]
