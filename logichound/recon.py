"""Optional parameter + content discovery that enriches the URL list.

Shells out to tools the user already has on PATH (never installs anything):
  * arjun - hidden GET/POST parameter discovery on the known endpoints
  * ffuf  - content/path discovery with a small wordlist

Both are OPTIONAL. If a binary is missing it is skipped with a note - never a crash.

Safety properties:
  * Every URL that gets ADDED to the list passes guard.check_url (scope allowlist).
    The tools are also only ever pointed at URLs that already passed the guard.
  * Subprocesses are run without a shell, with hard timeouts, and every run is capped
    (max endpoints for arjun, max origins for ffuf, ffuf -maxtime).
  * The global rate_limit is translated to ffuf `-rate` and arjun `-d` / `-t 1`.
  * Discovery runs UNAUTHENTICATED (no cookies/tokens are passed to the tools).
  * Only GET results are merged back. Arjun POST/JSON params are reported in the notes
    but NOT added: the replay engine sends no body, and blindly replaying POSTs could
    change state on the target.
"""
from __future__ import annotations

import json
import math
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .config import Config
from .discover import Endpoint, parse_url
from .guard import OutOfScopeError, check_url

# Small built-in wordlist (override with config `recon.wordlist` or --wordlist).
DEFAULT_WORDLIST: Tuple[str, ...] = (
    "admin", "administrator", "api", "api/v1", "api/v2", "account", "accounts",
    "backup", "backups", "config", "console", "dashboard", "debug", "dev",
    "docs", "download", "downloads", "export", "files", "graphql", "health",
    "internal", "invoice", "invoices", "login", "logout", "manage", "metrics",
    "old", "order", "orders", "portal", "private", "profile", "register",
    "reset", "robots.txt", "search", "settings", "static", "status", "swagger",
    "swagger.json", "openapi.json", "test", "upload", "uploads", "user",
    "users", "v1", "v2", "wp-admin", ".git/HEAD", ".env", "sitemap.xml",
)

FFUF_MATCH_CODES = "200,204,301,302,307"

DEFAULTS: Dict[str, Any] = {
    "wordlist": None,              # path to a custom wordlist (one entry per line)
    "max_arjun_endpoints": 20,     # cap on endpoints sent to arjun
    "max_ffuf_origins": 5,         # cap on scheme://host origins sent to ffuf
    "arjun_timeout": 120,          # seconds per arjun run (hard kill)
    "ffuf_maxtime": 90,            # seconds per ffuf run (ffuf -maxtime)
    "max_new_urls": 500,           # global cap on URLs added
}

# runner(cmd, timeout) -> (returncode, stderr_text). Injectable for tests.
Runner = Callable[[List[str], float], Tuple[int, str]]


@dataclass
class ReconResult:
    endpoints: List[Endpoint] = field(default_factory=list)   # full merged list
    added: List[Endpoint] = field(default_factory=list)       # only the new ones
    notes: List[str] = field(default_factory=list)
    dropped_out_of_scope: List[str] = field(default_factory=list)
    skipped_post_params: Dict[str, List[str]] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _opts(config: Config) -> Dict[str, Any]:
    o = dict(DEFAULTS)
    extra = getattr(config, "recon", None) or {}
    for k in DEFAULTS:
        if extra.get(k) is not None:
            o[k] = extra[k]
    return o


def _default_runner(cmd: List[str], timeout: float) -> Tuple[int, str]:
    """Run a command with NO shell and a hard timeout. Never raises."""
    try:
        cp = subprocess.run(
            cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE, timeout=timeout, shell=False,
        )
        return cp.returncode, (cp.stderr or b"").decode("utf-8", "replace")[-500:]
    except subprocess.TimeoutExpired:
        return -9, f"timed out after {timeout}s"
    except OSError as exc:
        return -1, f"could not execute: {exc}"


def _strip_query(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, p.path or "/", "", ""))


def _origin(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}"


def _norm_key(url: str) -> Tuple[str, str]:
    """Dedupe key: (method-agnostic) url with sorted query."""
    p = urlsplit(url)
    q = urlencode(sorted(parse_qsl(p.query, keep_blank_values=True)))
    return (urlunsplit((p.scheme, p.netloc.lower(), p.path or "/", q, "")), "")


def _guarded(url: str, scope: List[str], res: ReconResult) -> bool:
    try:
        check_url(url, scope)
        return True
    except OutOfScopeError:
        if url not in res.dropped_out_of_scope:
            res.dropped_out_of_scope.append(url)
        return False


# ---------------------------------------------------------------------------
# parsers (pure; unit-tested with fabricated files)
# ---------------------------------------------------------------------------

def parse_arjun_json(path: str) -> List[Tuple[str, str, List[str]]]:
    """Return [(url, METHOD, [params])] from an Arjun -oJ file. Tolerant of formats."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return []
    out: List[Tuple[str, str, List[str]]] = []

    def add(url: Any, method: Any, params: Any) -> None:
        if not isinstance(url, str) or not isinstance(params, list):
            return
        names = [str(p) for p in params if isinstance(p, (str, int)) and str(p)]
        if names:
            out.append((url, str(method or "GET").upper(), names))

    if isinstance(data, dict):
        for url, info in data.items():
            if isinstance(info, dict):
                if "params" in info:
                    add(url, info.get("method"), info.get("params"))
                else:  # {"GET": [...], "POST": [...]}
                    for m, plist in info.items():
                        add(url, m, plist)
            elif isinstance(info, list):
                add(url, "GET", info)
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                add(item.get("url"), item.get("method"), item.get("params"))
    return out


def parse_ffuf_json(path: str) -> List[str]:
    """Return the discovered URLs from an `ffuf -of json -o` file."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return []
    urls: List[str] = []
    for r in (data.get("results") or []) if isinstance(data, dict) else []:
        if isinstance(r, dict) and isinstance(r.get("url"), str):
            urls.append(r["url"])
    return urls


# ---------------------------------------------------------------------------
# tool steps
# ---------------------------------------------------------------------------

def _run_arjun(binary: str, endpoints: List[Endpoint], config: Config,
               o: Dict[str, Any], runner: Runner, tmp: str, res: ReconResult,
               seen: set) -> None:
    bases: List[str] = []
    for ep in endpoints:
        b = _strip_query(ep.url)
        if b not in bases:
            bases.append(b)
    cap = int(o["max_arjun_endpoints"])
    if len(bases) > cap:
        res.notes.append(f"arjun: capped at {cap} of {len(bases)} endpoints.")
        bases = bases[:cap]
    delay = max(0, math.ceil(1.0 / config.rate_limit))
    for i, base in enumerate(bases):
        out = os.path.join(tmp, f"arjun_{i}.json")
        cmd = [binary, "-u", base, "-m", "GET", "-oJ", out, "-t", "1",
               "-d", str(delay), "-T", "10", "-q"]
        rc, err = runner(cmd, float(o["arjun_timeout"]))
        if rc != 0 and not os.path.exists(out):
            res.notes.append(f"arjun: {base} -> no output (rc={rc}) {err.strip()[:120]}")
            continue
        for url, method, params in parse_arjun_json(out):
            if not _guarded(url, config.scope, res):
                continue
            if method != "GET":
                lst = res.skipped_post_params.setdefault(url, [])
                lst.extend(n for n in params if n not in lst)
                continue
            p = urlsplit(url)
            existing = parse_qsl(p.query, keep_blank_values=True)
            have = {k for k, _ in existing}
            new = [n for n in params if n not in have]
            if not new:
                continue
            q = urlencode(existing + [(n, "1") for n in new])
            full = urlunsplit((p.scheme, p.netloc, p.path or "/", q, ""))
            if _guarded(full, config.scope, res):
                _add(full, res, seen, o)


def _run_ffuf(binary: str, endpoints: List[Endpoint], config: Config,
              o: Dict[str, Any], runner: Runner, tmp: str, res: ReconResult,
              seen: set, wordlist_path: Optional[str]) -> None:
    origins: List[str] = []
    for ep in endpoints:
        og = _origin(ep.url)
        if og not in origins:
            origins.append(og)
    cap = int(o["max_ffuf_origins"])
    if len(origins) > cap:
        res.notes.append(f"ffuf: capped at {cap} of {len(origins)} origins.")
        origins = origins[:cap]

    wl = wordlist_path or o.get("wordlist")
    if wl and not os.path.isfile(str(wl)):
        res.notes.append(f"ffuf: wordlist {wl!r} not found - using built-in list.")
        wl = None
    if not wl:
        wl = os.path.join(tmp, "builtin_wordlist.txt")
        with open(wl, "w", encoding="utf-8") as fh:
            fh.write("\n".join(DEFAULT_WORDLIST) + "\n")

    rate = max(1, int(round(config.rate_limit)))
    for i, og in enumerate(origins):
        if not _guarded(og + "/", config.scope, res):
            continue
        out = os.path.join(tmp, f"ffuf_{i}.json")
        maxtime = int(o["ffuf_maxtime"])
        cmd = [binary, "-u", f"{og}/FUZZ", "-w", str(wl), "-o", out, "-of", "json",
               "-mc", FFUF_MATCH_CODES, "-ac", "-s", "-rate", str(rate),
               "-t", str(min(rate, 5)), "-timeout", "10", "-maxtime", str(maxtime)]
        rc, err = runner(cmd, float(maxtime) + 15.0)
        if rc != 0 and not os.path.exists(out):
            res.notes.append(f"ffuf: {og} -> no output (rc={rc}) {err.strip()[:120]}")
            continue
        for url in parse_ffuf_json(out):
            if _guarded(url, config.scope, res):
                _add(url, res, seen, o)


def _add(url: str, res: ReconResult, seen: set, o: Dict[str, Any]) -> None:
    key = _norm_key(url)
    if key in seen:
        return
    if len(res.added) >= int(o["max_new_urls"]):
        if not any("max_new_urls" in n for n in res.notes):
            res.notes.append(f"recon: max_new_urls={o['max_new_urls']} reached; "
                             "further results ignored.")
        return
    seen.add(key)
    ep = parse_url(url, "GET")
    res.added.append(ep)
    res.endpoints.append(ep)


# ---------------------------------------------------------------------------
# public API
# ---------------------------------------------------------------------------

def run_recon(config: Config, endpoints: List[Endpoint], *,
              use_arjun: bool = True, use_ffuf: bool = True,
              wordlist: Optional[str] = None,
              runner: Optional[Runner] = None) -> ReconResult:
    """Enrich `endpoints` with discovered params/paths. Never raises on tool problems.

    Only in-scope endpoints are fed to the tools; only in-scope results are merged.
    """
    run = runner or _default_runner
    o = _opts(config)
    res = ReconResult(endpoints=list(endpoints))

    scoped: List[Endpoint] = []
    for ep in endpoints:
        if _guarded(ep.url, config.scope, res):
            scoped.append(ep)
    res.dropped_out_of_scope.clear()  # input drops are the CLI's business
    seen = {_norm_key(e.url) for e in endpoints}

    if not scoped:
        res.notes.append("recon: no in-scope endpoints - nothing to discover.")
        return res

    with tempfile.TemporaryDirectory(prefix="logichound_recon_") as tmp:
        for name, wanted, step in (
            ("arjun", use_arjun, "params"),
            ("ffuf", use_ffuf, "content"),
        ):
            if not wanted:
                continue
            binary = shutil.which(name)
            if not binary:
                res.notes.append(f"{name}: not found on PATH - skipped "
                                 f"({step} discovery).")
                continue
            try:
                if name == "arjun":
                    _run_arjun(binary, scoped, config, o, run, tmp, res, seen)
                else:
                    _run_ffuf(binary, scoped, config, o, run, tmp, res, seen, wordlist)
            except Exception as exc:  # defensive: recon must never kill a scan
                res.notes.append(f"{name}: failed ({type(exc).__name__}: {exc}) - skipped.")
    return res


def print_summary(res: ReconResult, out=print) -> None:
    out(f"Discovery       : +{len(res.added)} new URLs "
        f"(total {len(res.endpoints)}), dropped out-of-scope: "
        f"{len(res.dropped_out_of_scope)}")
    for n in res.notes:
        out(f"  note: {n}")
    for url, params in res.skipped_post_params.items():
        out(f"  note: arjun non-GET params on {url}: {sorted(set(params))} "
            "(reported only, not replayed)")
