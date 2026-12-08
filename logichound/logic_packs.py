"""Layer 3: ACTIVE business-logic probe packs + A-vs-B differential checks.

Unlike ``logic_probe`` (suggestions only, never sends requests), this module
DOES send requests - but only through ``HttpClient`` so every URL passes the
scope guard and the global rate limit. It is built for AUTHORIZED labs only and
is opt-in from the CLI (``--logic-packs``; race burst needs ``--race`` too).

Safety rules baked in:
  * Read-biased: probes mutate query-string values and re-GET. It never POSTs,
    never places orders, never writes - price/quantity *write* tampering stays a
    human suggestion (see logic_probe).
  * Bounded: hard caps on endpoints / params / mutations / race burst size.
  * Every request is guarded + rate-limited (race burst is a small, explicit,
    opt-in exception that still guards each URL).
  * Findings are plain dicts shaped like the ecosystem's other findings so they
    flow into the memory store (memory.fingerprint) and the combined report.
"""
from __future__ import annotations

import concurrent.futures as _fut
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from . import diff
from .config import Config, UserSession
from .discover import Endpoint
from .http_client import HttpClient

# Parameter name hints (lower-case substring match).
MONEY_PARAMS = ("price", "amount", "cost", "total", "qty", "quantity",
                "count", "qnty", "sum", "balance", "discount", "fee")
ID_PARAMS = ("id", "uid", "userid", "user_id", "account", "accountid",
             "account_id", "order", "orderid", "order_id", "invoice", "doc",
             "number", "num", "pid", "no")
ROLE_PARAMS = ("role", "admin", "is_admin", "isadmin", "access", "priv",
               "privilege", "level", "group", "type", "mode")

# Path/param hints for later-stage workflow pages that should normally require a
# completed prior step (and usually a session). Reaching them directly is a
# workflow-skip / forced-browsing smell to verify.
WORKFLOW_HINTS = ("confirm", "complete", "success", "receipt", "invoice",
                  "thank-you", "thankyou", "download", "step", "finish",
                  "approved", "summary", "ticket")
STEP_PARAMS = ("step", "stage", "state", "next", "phase", "status", "page")
# Paths where a cross-user / unauth hit is more than routine (chaining fuel).
SENSITIVE_HINTS = ("admin", "account", "settings", "profile", "billing",
                   "payment", "api", "internal", "manage", "dashboard",
                   "user", "order", "invoice", "token", "key", "secret")
# Error/empty signatures that mean a "200" page is really a denial, so a
# workflow-skip hit on it is NOT interesting.
_DENY_MARKERS = ("login", "sign in", "sign-in", "forbidden", "not authorized",
                 "unauthorized", "access denied", "please log in", "error")

# Hard caps so an authorized-lab run never turns into a flood.
MAX_ENDPOINTS = 60
MAX_PARAMS_PER_EP = 4
RACE_DEFAULT = 5
RACE_MAX = 20
# Recorded on real status/length-divergent races only (not an emission trigger).
# Latency-only jitter at/above this may be mentioned in the note as context.
RACE_TIMING_SPREAD_MS = 250.0

# Static-asset noise learned from authorized ginandjuice.shop lab runs:
# /resources/*.js/css differentials and latency-only races flooded reports.
# First path segment only, so /order/resources/invoice is NOT treated as static.
STATIC_EXTENSIONS = (
    ".js", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".webp", ".avif", ".wasm",
    ".mp3", ".mp4", ".webm", ".txt",
)
STATIC_DIR_SEGMENTS = frozenset({
    "resources", "static", "assets", "css", "js", "fonts", "images", "img",
    "media", "vendor", "favicon",
})

UNAUTH = UserSession(name="unauth")


# --------------------------------------------------------------- helpers

def _set_param(url: str, key: str, value: str) -> str:
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    out = [(k, value if k == key else v) for k, v in pairs]
    return urlunsplit((parts.scheme, parts.netloc, parts.path,
                       urlencode(out), parts.fragment))


def _timing_stats(samples: List[float]) -> Optional[Dict[str, float]]:
    """min/mean/max/spread (ms) over non-null latency samples, or None."""
    vals = [float(x) for x in samples if x is not None]
    if len(vals) < 2:
        return None
    lo, hi = min(vals), max(vals)
    return {"min_ms": lo, "max_ms": hi, "mean_ms": sum(vals) / len(vals),
            "spread_ms": hi - lo, "n": float(len(vals))}


def _is_intlike(v: str) -> bool:
    v = (v or "").strip()
    return bool(v) and (v.lstrip("-").isdigit())


def is_sensitive_path(url: str) -> bool:
    low = (urlsplit(url).path or "").lower()
    return any(h in low for h in SENSITIVE_HINTS)


def is_static_asset(url: str) -> bool:
    """True for public static assets (JS/CSS/images/fonts) and static dirs.

    Matches a first path segment such as /resources/ or a static extension
    (.js, .css, .map, .png, …). Does not treat the site root as static.
    """
    try:
        path = (urlsplit(url or "").path or "").lower()
    except ValueError:
        return False
    if not path or path == "/":
        return False
    clean = path.rstrip("/")
    if any(clean.endswith(ext) for ext in STATIC_EXTENSIONS):
        return True
    parts = [p for p in path.split("/") if p]
    return bool(parts) and parts[0] in STATIC_DIR_SEGMENTS


def is_latency_only_race_note(note: str) -> bool:
    """True when a race-variance note shows one status and one body length.

    Used as a belt-and-braces check (triage / leftover notes). Packs should
    not emit this pattern in the first place.
    """
    n = note or ""
    if "length-variants=1" not in n:
        return False
    m = re.search(r"status=\[([^\]]*)\]", n)
    if not m:
        return False
    inner = m.group(1).strip()
    return bool(inner) and "," not in inner


def _looks_denied(body: str) -> bool:
    low = (body or "").lower()
    return len(low.strip()) < 40 or any(m in low for m in _DENY_MARKERS)


def _finding(ftype: str, url: str, param: str, severity: str, note: str,
             identity: str = "", pack: str = "") -> Dict[str, Any]:
    return {"source": "logic", "type": ftype, "severity": severity,
            "url": url, "param": param, "identity": identity,
            "note": note, "template": f"logic:{pack or ftype}"}


def sessions_for(config: Config) -> List[UserSession]:
    """Identities for the differential matrix: configured users + unauth.

    Mirrors idor's selection (users[0] is the baseline / owner). CLI Layer-1
    sessions land in config.users, so A and B arrive here automatically.
    """
    users = list(config.users or [])
    if not users:
        return [UNAUTH]
    out = list(users)
    if not any(u.name == UNAUTH.name for u in out):
        out.append(UNAUTH)
    return out


# ------------------------------------------------------------- packs

def pack_price_quantity(client: HttpClient, ep: Endpoint, user: UserSession,
                        baseline) -> List[Dict[str, Any]]:
    """Flag numeric money/qty params that accept a negative value with HTTP 200.

    Read-only: mutates the query value and re-GETs. A human verifies whether the
    negative/zero value actually changes a price or quantity downstream.
    """
    if is_static_asset(ep.url):
        return []
    out: List[Dict[str, Any]] = []
    money = [k for k in ep.params if any(h in k.lower() for h in MONEY_PARAMS)]
    for key in money[:MAX_PARAMS_PER_EP]:
        val = (ep.params[key] or [""])[0]
        if not _is_intlike(val):
            continue
        r = client.request("GET", _set_param(ep.url, key, "-1"), user)
        if r.error:
            continue
        if r.status == 200:
            out.append(_finding(
                "price-tampering", ep.url, key, "medium",
                f"param '{key}' accepted value -1 with HTTP 200 (baseline "
                f"HTTP {baseline.status}); verify price/quantity tampering "
                f"manually - do NOT auto-submit orders.",
                identity=user.name, pack="price_quantity"))
    return out


def pack_role_param(client: HttpClient, ep: Endpoint, user: UserSession,
                    baseline) -> List[Dict[str, Any]]:
    """Flag role/privilege-looking params that change the response when set to
    'admin' (possible privilege escalation via parameter)."""
    if is_static_asset(ep.url):
        return []
    out: List[Dict[str, Any]] = []
    roles = [k for k in ep.params if any(h == k.lower() or h in k.lower()
                                         for h in ROLE_PARAMS)]
    for key in roles[:MAX_PARAMS_PER_EP]:
        r = client.request("GET", _set_param(ep.url, key, "admin"), user)
        if r.error or baseline.error or baseline.status != 200:
            continue
        if r.status == 200:
            sim = diff.body_similarity(baseline.body, r.body)
            if sim < diff.SIMILARITY_THRESHOLD:
                out.append(_finding(
                    "privilege-param", ep.url, key, "high",
                    f"param '{key}'=admin changed the response (similarity "
                    f"{sim:.2f} vs baseline); check for privilege escalation.",
                    identity=user.name, pack="role_param"))
    return out


def pack_id_mutation(client: HttpClient, ep: Endpoint, user: UserSession,
                     baseline) -> List[Dict[str, Any]]:
    """Sequential-IDOR candidate: as the OWNER, can we also read id-1 / id+1?

    If the baseline user can read neighbouring numeric ids with 200s whose
    bodies look like the same resource type, that's a horizontal-access smell to
    verify manually. (Layer 1 already does the cross-user replay.)"""
    if is_static_asset(ep.url):
        return []
    out: List[Dict[str, Any]] = []
    if baseline.error or baseline.status != 200:
        return out
    ids = [k for k in ep.params if any(h == k.lower() for h in ID_PARAMS)
           and _is_intlike((ep.params[k] or [""])[0])]
    for key in ids[:MAX_PARAMS_PER_EP]:
        base_val = int((ep.params[key] or ["0"])[0])
        hits = 0
        for delta in (-1, 1):
            r = client.request("GET", _set_param(ep.url, key, str(base_val + delta)), user)
            if r.error:
                continue
            if r.status == 200 and diff.body_similarity(baseline.body, r.body) > 0.6:
                hits += 1
        if hits:
            out.append(_finding(
                "sequential-idor", ep.url, key, "high",
                f"owner '{user.name}' also read {hits} neighbouring '{key}' "
                f"value(s) with HTTP 200 of similar shape; verify these belong "
                f"to other users (horizontal access).",
                identity=user.name, pack="id_mutation"))
    return out


def _has_auth(u: UserSession) -> bool:
    """True if the identity actually carries a session (cookies/headers/token)."""
    return bool(u.cookies or u.headers or u.token)


def differential_matrix(client: HttpClient, ep: Endpoint,
                        identities: List[UserSession]) -> List[Dict[str, Any]]:
    """A-vs-B(-vs-unauth) role matrix for one endpoint.

    Fetch as the baseline (identities[0]) and every other identity; flag any
    non-baseline identity that gets 200 with a body very similar to the
    baseline's authorized 200 (seeing data it likely should not).

    Skipped when the baseline identity has no real session: without an
    authenticated baseline every page looks "shared" and the matrix is just
    noise (that case is Layer-1 idor's public-page job, not a differential)."""
    if is_static_asset(ep.url):
        return []
    if len(identities) < 2 or not _has_auth(identities[0]):
        return []
    base = client.request(ep.method, ep.url, identities[0])
    if base.error or base.status != 200:
        return []
    out: List[Dict[str, Any]] = []
    for other in identities[1:]:
        r = client.request(ep.method, ep.url, other)
        if r.error or r.status != 200:
            continue
        sim = diff.body_similarity(base.body, r.body)
        if sim > diff.SIMILARITY_THRESHOLD and not diff._is_unauth(other.name):
            out.append(_finding(
                "differential-access", ep.url, "", "high",
                f"'{other.name}' saw '{identities[0].name}'-only content "
                f"(similarity {sim:.2f}); cross-user access to verify.",
                identity=other.name, pack="role_matrix"))
        elif sim > diff.SIMILARITY_THRESHOLD and diff._is_unauth(other.name):
            out.append(_finding(
                "unauth-access", ep.url, "", "high",
                f"unauthenticated request saw '{identities[0].name}' content "
                f"(similarity {sim:.2f}); verify it is not a public page.",
                identity=other.name, pack="role_matrix"))
    return out


def race_probe(client: HttpClient, ep: Endpoint, user: UserSession,
               n: int = RACE_DEFAULT) -> List[Dict[str, Any]]:
    """OPT-IN race helper: fire a small concurrent GET burst and report response
    variance (a possible race window). GET only; bounded; each URL still guarded.

    This is a *hook* for a human to investigate; it does not exploit anything."""
    if is_static_asset(ep.url):
        return []
    n = max(2, min(int(n), RACE_MAX))
    results = []
    with _fut.ThreadPoolExecutor(max_workers=n) as pool:
        futs = [pool.submit(client.request, "GET", ep.url, user) for _ in range(n)]
        for f in futs:
            try:
                results.append(f.result())
            except Exception:
                pass
    ok = [r for r in results if not r.error]
    if len(ok) < 2:
        return []
    statuses = {r.status for r in ok}
    lengths = {r.length for r in ok}
    timing = _timing_stats([r.elapsed_ms for r in ok])
    # Only status or body-length divergence is a race signal. Latency-only
    # jitter (all same HTTP status, length-variants=1) is network noise — it
    # flooded authorized ginandjuice.shop lab reports (homepage + static JS).
    if len(statuses) <= 1 and len(lengths) <= 1:
        return []
    note = (f"{len(ok)} concurrent GETs returned differing "
            f"status={sorted(statuses)} / length-variants={len(lengths)}")
    if timing is not None:
        note += (f"; latency min/mean/max={timing['min_ms']:.0f}/"
                 f"{timing['mean_ms']:.0f}/{timing['max_ms']:.0f}ms "
                 f"spread={timing['spread_ms']:.0f}ms")
        if timing["spread_ms"] >= RACE_TIMING_SPREAD_MS:
            note += " (wide latency spread)"
    note += "; possible race window - verify manually."
    f = _finding("race-variance", ep.url, "", "low", note,
                 identity=user.name, pack="race")
    if timing is not None:
        f["timing"] = timing
    return [f]


def pack_workflow_skip(client: HttpClient, ep: Endpoint,
                      identities: List[UserSession]) -> List[Dict[str, Any]]:
    """Forced-browsing / workflow-skip probe (GET only, read-biased).

    When an endpoint looks like a *later* workflow stage (path or a step param),
    a user who never completed the earlier steps - or an anonymous visitor -
    should not get a real page. We GET it unauthenticated (and, if available, as
    a low/other identity) and flag a 200 that is NOT an obvious denial/login so a
    human can verify the step can be skipped. No POST, no state change."""
    if is_static_asset(ep.url):
        return []
    path = (urlsplit(ep.url).path or "").lower()
    step_param = any(any(h == k.lower() or h in k.lower() for h in STEP_PARAMS)
                     for k in ep.params)
    if not (any(h in path for h in WORKFLOW_HINTS) or step_param):
        return []
    out: List[Dict[str, Any]] = []
    # Prefer the unauth identity; fall back to the last configured (likely lower-priv).
    probe = next((u for u in identities if diff._is_unauth(u.name)),
                 identities[-1] if identities else UNAUTH)
    r = client.request("GET", ep.url, probe)
    if r.error or r.status != 200 or _looks_denied(r.body):
        return []
    sens = is_sensitive_path(ep.url)
    out.append(_finding(
        "workflow-skip", ep.url, "", "high" if sens else "medium",
        f"later-stage page reachable with a direct GET as '{probe.name}' "
        f"(HTTP 200, {r.length}B, not a login/deny page); verify the prior "
        f"workflow step / authorization can be skipped. Read-only probe - do "
        f"NOT auto-advance or submit the workflow.",
        identity=probe.name, pack="workflow_skip"))
    return out


# Which finding types, seen together on a host, suggest a chain worth a human
# look. Each entry: (type-a, type-b, suggested impact note).
_CHAIN_RULES = (
    ("sequential-idor", "privilege-param",
     "enumerable object ids + a privilege/role parameter -> try reading or acting "
     "on another user's object while elevated (horizontal + vertical)."),
    ("differential-access", "price-tampering",
     "cross-user data exposure + value tampering on the same app -> a tampered "
     "value seen/acted on in another account could become an account-impacting abuse."),
    ("workflow-skip", "differential-access",
     "a skippable workflow step + cross-user access -> reaching a later stage in "
     "another user's context."),
    ("unauth-access", "sequential-idor",
     "anonymous access + enumerable ids -> unauthenticated enumeration of "
     "per-user resources."),
)


# Three-finding patterns: a full attack-chain story when all parts appear on the
# same host. Reported on top of (not instead of) the pairwise hints, but a triple
# supersedes its own sub-pairs so the human doesn't get three near-duplicate hints.
_CHAIN_RULES_3 = (
    (("sequential-idor", "privilege-param", "workflow-skip"),
     "enumerable ids + a privilege/role param + a skippable workflow step -> "
     "full chain: elevate, enumerate another user's object, and drive it through "
     "the skipped step in their context (horizontal + vertical + logic)."),
    (("unauth-access", "sequential-idor", "differential-access"),
     "anonymous access + enumerable ids + cross-user exposure -> unauthenticated "
     "enumeration that reaches another user's data end to end."),
    (("differential-access", "price-tampering", "workflow-skip"),
     "cross-user access + value tampering + a skippable step -> a tampered value "
     "pushed through a later stage affecting another account (business-logic chain)."),
)


def pack_chain_suggestions(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """SUGGESTIONS ONLY - sends nothing. Correlate same-host findings into
    creative-chaining hints for the human. Output findings are info-severity and
    clearly marked as hypotheses to verify, never as confirmed vulnerabilities.

    Emits 3-finding chain stories first; a pairwise hint is suppressed when both
    of its types are already covered by a reported triple on that host."""
    by_host: Dict[str, Dict[str, List[Dict[str, Any]]]] = {}
    for f in findings:
        host = (urlsplit(str(f.get("url") or "")).hostname or "").lower()
        if not host:
            continue
        by_host.setdefault(host, {}).setdefault(str(f.get("type") or ""), []).append(f)
    out: List[Dict[str, Any]] = []
    for host, types in by_host.items():
        covered: set = set()
        for trio, note in _CHAIN_RULES_3:
            if all(types.get(t) for t in trio):
                seen = " + ".join(f"{t} @ {types[t][0].get('url') or ''}" for t in trio)
                out.append(_finding(
                    "chain-suggestion", f"https://{host}/", "", "info",
                    f"HYPOTHESIS (3-step, verify manually, no exploit run): {note} "
                    f"Seen: {seen}.",
                    pack="chain"))
                covered.update(trio)
        for ta, tb, note in _CHAIN_RULES:
            if types.get(ta) and types.get(tb):
                if ta in covered and tb in covered:
                    continue      # already told as part of a richer 3-step chain
                ua = types[ta][0].get("url") or ""
                ub = types[tb][0].get("url") or ""
                out.append(_finding(
                    "chain-suggestion", f"https://{host}/", "", "info",
                    f"HYPOTHESIS (verify manually, no exploit run): {note} "
                    f"Seen: {ta} @ {ua} + {tb} @ {ub}.",
                    pack="chain"))
    return out


# ----------------------------------------------------------- orchestrator

def run_logic_packs(config: Config, endpoints: List[Endpoint],
                    client: Optional[HttpClient] = None, *,
                    enable_race: bool = False,
                    race_n: int = RACE_DEFAULT,
                    max_endpoints: int = MAX_ENDPOINTS) -> List[Dict[str, Any]]:
    """Run every pack over the (already in-scope) endpoints. Returns finding dicts.

    One shared HttpClient; the baseline identity is config.users[0] (or unauth).
    """
    own = client is None
    if client is None:
        client = HttpClient(config)
    identities = sessions_for(config)
    baseline_user = identities[0]
    findings: List[Dict[str, Any]] = []
    try:
        scanned = 0
        for ep in endpoints:
            if scanned >= max_endpoints:
                break
            if is_static_asset(ep.url):
                continue
            scanned += 1
            baseline = client.request(ep.method, ep.url, baseline_user)
            if ep.has_params:
                findings += pack_price_quantity(client, ep, baseline_user, baseline)
                findings += pack_role_param(client, ep, baseline_user, baseline)
                findings += pack_id_mutation(client, ep, baseline_user, baseline)
            findings += differential_matrix(client, ep, identities)
            findings += pack_workflow_skip(client, ep, identities)
            if enable_race:
                findings += race_probe(client, ep, baseline_user, race_n)
        # Modular Pack interface (open-redirect, BAC, …). Detection-only.
        findings += _run_modular_packs(config, endpoints, client, identities)
        # Correlation is offline (no requests): run it last over everything.
        findings += pack_chain_suggestions(findings)
    finally:
        if own:
            client.close()
    return findings


def _run_modular_packs(config: Config, endpoints: List[Endpoint],
                       client: HttpClient,
                       identities: List[UserSession]) -> List[Dict[str, Any]]:
    """Run Pack subclasses that are not already covered by the function packs.

    Skips IDORPack here — Layer-1 idor.run / differential_matrix already cover
    multi-account IDOR. Open-redirect and access-control are additive.
    """
    try:
        from .packs import (
            AccessControlPack,
            BrokenAuthPack,
            BusinessLogicPack,
            MassAssignmentPack,
            OpenRedirectPack,
            PackContext,
            SSRFPack,
            filter_findings,
        )
        from .packs.base import PackFinding, findings_to_dicts
    except ImportError:  # pragma: no cover
        return []
    ctx = PackContext(
        config=config,
        endpoints=list(endpoints),
        client=client,
        sessions=list(identities),
    )
    # IDORPack is skipped here: Layer-1 idor.run / differential_matrix already
    # cover multi-account IDOR. The rest are additive detection-only packs.
    raw: List[PackFinding] = []
    for pack in (OpenRedirectPack(), AccessControlPack(), SSRFPack(),
                 BrokenAuthPack(), MassAssignmentPack(), BusinessLogicPack()):
        raw.extend(pack.run(ctx))
    # Shared false-positive filtering (confidence, de-dup, noise) before report.
    return findings_to_dicts(filter_findings(raw))
