"""Ingest + normalize raw findings from the pipeline's tools.

Supported inputs:
  * nuclei   - ``-jsonl`` output (one JSON object per line; a JSON array also works)
  * sqlmap   - its output directory (``<out>/<host>/log`` + ``target.txt``) or a
               saved console log
  * logichound's own IDOR findings (``logichound_findings_*.json`` written by
    ``report.write_findings_json``, or in-memory ``diff.Finding`` objects)

Everything is parsed defensively: missing files / fields / bad lines are skipped,
never raised. This module performs NO network I/O.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import parse_qsl, urlsplit

EVIDENCE_MAX = 600
SNIPPET_MAX = 400

# Canonical finding types used across triage.
T_SQLI = "sqli"
T_XSS = "xss"
T_SSRF = "ssrf"
T_IDOR = "idor"
T_REDIRECT = "open-redirect"
T_LFI = "lfi"
T_RCE = "rce"
T_XXE = "xxe"
T_TAKEOVER = "takeover"
T_EXPOSURE = "exposure"
T_MISCONFIG = "misconfig"
T_CVE = "cve"
T_INFO = "info"
T_OTHER = "other"


@dataclass
class Finding:
    id: str
    source: str            # nuclei | sqlmap | logichound
    url: str
    type: str              # canonical type (see T_* above)
    severity_raw: str      # severity as reported by the tool ("" if none)
    evidence: str
    request: str = ""
    response_snippet: str = ""
    param: str = ""        # vulnerable parameter if known (used for dedupe)
    template: str = ""     # tool-specific signature, e.g. nuclei template-id

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


# ---------------------------------------------------------------- helpers

def _trunc(s: Any, n: int) -> str:
    s = "" if s is None else str(s)
    return s if len(s) <= n else s[: n - 3] + "..."


def _make_id(*parts: str) -> str:
    h = hashlib.sha1("|".join(parts).encode("utf-8", "replace")).hexdigest()
    return h[:10]


def _norm_sev(s: Any) -> str:
    s = str(s or "").strip().lower()
    return s if s in ("critical", "high", "medium", "low", "info") else (
        "info" if s == "informational" else "")


_TYPE_RULES = [
    (T_SQLI, ("sqli", "sql-injection", "sql_injection", "sql injection")),
    (T_XSS, ("xss", "cross-site-scripting", "cross site scripting")),
    (T_SSRF, ("ssrf",)),
    (T_REDIRECT, ("open-redirect", "open redirect", "redirect")),
    (T_LFI, ("lfi", "local-file", "path-traversal", "directory-traversal",
             "file-inclusion", "file inclusion")),
    (T_RCE, ("rce", "command-injection", "code-injection", "remote-code",
             "deserialization", "ssti")),
    (T_XXE, ("xxe",)),
    (T_IDOR, ("idor", "bac", "broken-access", "broken access", "authz")),
    (T_TAKEOVER, ("takeover",)),
    (T_EXPOSURE, ("exposure", "exposed", "disclosure", "unauth", "default-login",
                  "default-credentials")),
    (T_MISCONFIG, ("misconfig", "misconfiguration", "cors", "missing-header",
                   "header")),
    (T_CVE, ("cve",)),
    (T_INFO, ("tech", "detect", "fingerprint", "waf", "favicon", "metadata",
              "info")),
]


def classify_type(*hints: str) -> str:
    """Map free-form hints (template-id, tags, name) to a canonical type."""
    blob = " ".join(h.lower() for h in hints if h)
    tokens = set(re.split(r"[^a-z0-9]+", blob))
    for ctype, needles in _TYPE_RULES:
        for n in needles:
            if "-" in n or " " in n or "_" in n:
                if n in blob:
                    return ctype
            elif len(n) <= 4:        # short needles: whole-token match only
                if n in tokens:
                    return ctype
            elif n in blob:
                return ctype
    return T_OTHER


# ------------------------------------------------------------------ nuclei

def parse_nuclei_obj(obj: Dict[str, Any]) -> Optional[Finding]:
    if not isinstance(obj, dict):
        return None
    info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
    template = str(obj.get("template-id") or obj.get("templateID") or "")
    name = str(info.get("name") or "")
    tags = info.get("tags") or []
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",")]
    url = str(obj.get("matched-at") or obj.get("matched") or obj.get("url")
              or obj.get("host") or "")
    if not url and not template:
        return None

    ftype = classify_type(template, " ".join(map(str, tags)), name)
    sev = _norm_sev(info.get("severity"))
    matcher = obj.get("matcher-name") or ""
    extracted = obj.get("extracted-results") or []
    ev_parts = [name or template]
    if matcher:
        ev_parts.append(f"matcher={matcher}")
    if extracted:
        ev_parts.append("extracted=" + ", ".join(map(str, extracted))[:200])
    if info.get("description"):
        ev_parts.append(str(info["description"]).strip())
    evidence = _trunc(" | ".join(ev_parts), EVIDENCE_MAX)

    param = ""
    fz = obj.get("fuzzing_parameter") or obj.get("fuzzing-parameter")
    if fz:
        param = str(fz)

    return Finding(
        id="nuclei-" + _make_id(template, url, str(matcher)),
        source="nuclei",
        url=url,
        type=ftype,
        severity_raw=sev,
        evidence=evidence,
        request=_trunc(obj.get("request"), SNIPPET_MAX),
        response_snippet=_trunc(obj.get("response"), SNIPPET_MAX),
        param=param,
        template=template,
    )


def parse_nuclei(path: str) -> List[Finding]:
    """Parse a nuclei -jsonl file (or a JSON array file). Never raises."""
    out: List[Finding] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return out
    stripped = text.lstrip()
    objs: List[Any] = []
    if stripped.startswith("["):
        try:
            data = json.loads(text)
            objs = data if isinstance(data, list) else []
        except ValueError:
            objs = []
    else:
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                objs.append(json.loads(line))
            except ValueError:
                continue
    for o in objs:
        f = parse_nuclei_obj(o)
        if f:
            out.append(f)
    return out


# ------------------------------------------------------------------ sqlmap

_SQLMAP_MARKER = re.compile(
    r"sqlmap identified the following injection point|"
    r"Parameter: .+\((GET|POST|URI|Cookie|Header|custom)", re.I)
_PARAM_RE = re.compile(r"^Parameter:\s*(.+?)\s*\((\w[\w ]*)\)\s*$", re.M)
_TYPE_RE = re.compile(r"^\s*Type:\s*(.+?)\s*$", re.M)
_TITLE_RE = re.compile(r"^\s*Title:\s*(.+?)\s*$", re.M)
_PAYLOAD_RE = re.compile(r"^\s*Payload:\s*(.+?)\s*$", re.M)
_CONSOLE_VULN_RE = re.compile(
    r"(GET|POST|URI|Cookie|User-Agent|Referer|Host)\s+parameter\s+'([^']+)'\s+"
    r"is vulnerable", re.I)


def _sqlmap_target_url(directory: str, text: str) -> str:
    tfile = os.path.join(directory, "target.txt")
    try:
        with open(tfile, "r", encoding="utf-8", errors="replace") as fh:
            first = fh.readline().strip()
        m = re.search(r"(https?://\S+)", first)
        if m:
            return m.group(1)
    except OSError:
        pass
    m = re.search(r"^\s*(?:URL|target URL)[^:\n]*:\s*(https?://\S+)", text,
                  re.I | re.M)
    if m:
        return m.group(1)
    m = re.search(r"testing URL '([^']+)'", text)
    if m:
        return m.group(1)
    # sqlmap names the output dir after the host (host or host_port)
    host = os.path.basename(os.path.normpath(directory))
    return f"http://{host}" if host and host not in (".", "") else ""


def parse_sqlmap_text(text: str, url: str = "") -> List[Finding]:
    out: List[Finding] = []
    if not text:
        return out
    if not url:
        m = re.search(r"testing URL '([^']+)'", text) or \
            re.search(r"(https?://[^\s'\"]+)", text)
        url = m.group(1) if m and m.lastindex else ""

    # Block form: "Parameter: id (GET)\n  Type: ...\n  Title: ...\n  Payload: ..."
    blocks = re.split(r"(?m)^(?=Parameter:\s)", text)
    for blk in blocks:
        pm = _PARAM_RE.match(blk.strip().split("\n", 1)[0]) if blk.startswith(
            "Parameter:") else None
        if not pm:
            continue
        param, place = pm.group(1), pm.group(2)
        types = _TYPE_RE.findall(blk)
        titles = _TITLE_RE.findall(blk)
        payloads = _PAYLOAD_RE.findall(blk)
        technique = "; ".join(types) or "unknown technique"
        ev = f"sqlmap confirmed injection in {place} parameter '{param}' ({technique})"
        if titles:
            ev += f" - {titles[0]}"
        if payloads:
            ev += f" - payload: {payloads[0]}"
        out.append(Finding(
            id="sqlmap-" + _make_id(url, param, place),
            source="sqlmap",
            url=url,
            type=T_SQLI,
            severity_raw="",
            evidence=_trunc(ev, EVIDENCE_MAX),
            request=_trunc(f"{place} {url} param={param}", SNIPPET_MAX),
            response_snippet=_trunc(blk.strip(), SNIPPET_MAX),
            param=param,
            template=technique,
        ))
    if out:
        return out

    # Console form: "GET parameter 'id' is vulnerable."
    for place, param in _CONSOLE_VULN_RE.findall(text):
        out.append(Finding(
            id="sqlmap-" + _make_id(url, param, place),
            source="sqlmap", url=url, type=T_SQLI, severity_raw="",
            evidence=f"sqlmap reports {place} parameter '{param}' is vulnerable",
            request=_trunc(f"{place} {url} param={param}", SNIPPET_MAX),
            param=param, template="console",
        ))
    return out


def parse_sqlmap(path: str) -> List[Finding]:
    """Parse a sqlmap output dir (recursively) or a single log file."""
    out: List[Finding] = []
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            return out
        return parse_sqlmap_text(text, _sqlmap_target_url(os.path.dirname(path), text))
    if not os.path.isdir(path):
        return out
    for root, _dirs, files in os.walk(path):
        for fn in files:
            if fn != "log" and not fn.endswith((".log", ".txt")):
                continue
            if fn == "target.txt":
                continue
            fpath = os.path.join(root, fn)
            try:
                with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            if not _SQLMAP_MARKER.search(text) and not _CONSOLE_VULN_RE.search(text):
                continue
            out.extend(parse_sqlmap_text(text, _sqlmap_target_url(root, text)))
    return out


# --------------------------------------------------------- logichound IDOR

def parse_idor_records(records: Iterable[Dict[str, Any]]) -> List[Finding]:
    """Normalize logichound IDOR records (dicts as written by write_findings_json).

    Only CONFIRMED replays become findings (one per endpoint+user)."""
    out: List[Finding] = []
    for rec in records or []:
        if not isinstance(rec, dict):
            continue
        url = str(rec.get("url") or "")
        method = str(rec.get("method") or "GET")
        for r in rec.get("replays") or []:
            if not isinstance(r, dict) or str(r.get("verdict")) != "CONFIRMED":
                continue
            user = str(r.get("user") or "?")
            sim = r.get("similarity")
            try:
                sim_s = f"{float(sim):.3f}"
            except (TypeError, ValueError):
                sim_s = "?"
            ev = (f"Replay as '{user}' returned HTTP {r.get('status')} "
                  f"(len {r.get('length')}) with body similarity {sim_s} to the "
                  f"baseline user '{rec.get('baseline_user')}' "
                  f"(baseline HTTP {rec.get('baseline_status')}, "
                  f"len {rec.get('baseline_length')})")
            qs = urlsplit(url).query
            param = ",".join(k for k, _ in parse_qsl(qs)) if qs else ""
            out.append(Finding(
                id="idor-" + _make_id(method, url, user),
                source="logichound", url=url, type=T_IDOR,
                severity_raw="", evidence=_trunc(ev, EVIDENCE_MAX),
                request=f"{method} {url} (as {user})",
                response_snippet=f"status={r.get('status')} length={r.get('length')}",
                param=param, template=f"replay:{user}",
            ))
    return out


def parse_idor_json(path: str) -> List[Finding]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return []
    if isinstance(data, dict):
        data = data.get("findings") or []
    return parse_idor_records(data if isinstance(data, list) else [])


def from_idor_findings(findings: Iterable[Any]) -> List[Finding]:
    """Convert in-memory ``diff.Finding`` objects (from idor.run) to Findings."""
    recs = []
    for f in findings or []:
        try:
            recs.append({
                "url": f.url, "method": f.method,
                "baseline_user": f.baseline_user,
                "baseline_status": f.baseline_status,
                "baseline_length": f.baseline_length,
                "replays": [{
                    "user": r.user, "status": r.status, "length": r.length,
                    "similarity": r.similarity,
                    "verdict": getattr(r.verdict, "value", str(r.verdict)),
                } for r in f.replays],
            })
        except AttributeError:
            continue
    return parse_idor_records(recs)


# --------------------------------------------------------------- directory

def _looks_like_nuclei(path: str) -> bool:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            head = fh.read(4096)
    except OSError:
        return False
    return ('"template-id"' in head or '"templateID"' in head
            or '"matched-at"' in head)


def ingest_dir(path: str) -> List[Finding]:
    """Scan a findings directory (or single file) and ingest everything found.

    nuclei: ``*.jsonl`` / ``*.json`` containing nuclei records
    logichound: ``logichound_findings*.json``
    sqlmap: any sqlmap output dirs / log files below ``path``
    Missing path -> empty list."""
    results: List[Finding] = []
    if not path or not os.path.exists(path):
        return results
    if os.path.isfile(path):
        files = [path]
        sqlmap_root = None
    else:
        files = []
        for root, _d, fs in os.walk(path):
            for fn in fs:
                files.append(os.path.join(root, fn))
        sqlmap_root = path

    for fp in sorted(files):
        fn = os.path.basename(fp).lower()
        if fn.startswith("logichound_findings") and fn.endswith(".json"):
            results.extend(parse_idor_json(fp))
        elif fn.endswith((".jsonl", ".json")) and _looks_like_nuclei(fp):
            results.extend(parse_nuclei(fp))
    if sqlmap_root:
        results.extend(parse_sqlmap(sqlmap_root))
    else:
        results.extend(parse_sqlmap(path) if os.path.basename(path).lower() in (
            "log",) or path.lower().endswith((".log", ".txt")) else [])
    return results
