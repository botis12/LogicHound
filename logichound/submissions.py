"""Bug-bounty submission drafts (HackerOne / Bugcrowd paste-ready Markdown).

Turns confirmed/triaged findings into one Markdown report per finding (or a single
combined file) with the sections platforms expect: Title, Summary, Steps to
Reproduce, Impact, Affected asset, Severity suggestion, Supporting evidence and
Suggested remediation.

Safety properties
-----------------
* NO network I/O and no requests to targets - pure text rendering.
* Every string that ends up in a draft is redacted (tokens, cookies,
  Authorization headers, JWTs, passwords, long hex blobs, URL credentials and any
  explicit secret strings passed in), and the fully rendered text is redacted
  again as a final pass.
* Reproduction steps only restate what the finding already RECORDED (method, URL,
  parameter, identities, status codes, similarity). No payloads or request bodies
  are invented; the steps never suggest anything that changes state beyond the
  recorded request.
* Drafts are marked DRAFT: a human must verify and stay inside the program scope.
"""
from __future__ import annotations

import datetime as _dt
import os
import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence
from urllib.parse import parse_qsl, urlsplit

from . import ingest
from .auth import redact as _redact_secrets
from .ingest import Finding
from .triage import (SEVERITY_ORDER, TriagedFinding, TriageResult, _REDACT_PATTERNS,
                     redact_url)

DEFAULT_SUBMISSIONS_DIR = "submissions"
_BIG = 100000          # redact_text truncation limit: effectively "don't truncate"
_EVIDENCE_MAX = 800

# Bugcrowd VRT-style priority for the suggested severity.
PRIORITY = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4", "info": "P5"}


@dataclass
class Draft:
    severity: str
    title: str
    markdown: str
    filename: str          # "<severity>_<slug>_<ts>.md"
    finding_id: str = ""


# ---------------------------------------------------------------- redaction

def _doc_patterns():
    """triage's redaction patterns, adapted for Markdown: a key=value secret value
    must not swallow the closing backtick/parenthesis around it, and an
    already-redacted value is left alone (no double marker)."""
    out = []
    old = r"[^\s&\"',;]{3,}"
    new = r"(?!\[REDACTED)[^\s&\"',;`)]{3,}"
    for pat, rep in _REDACT_PATTERNS:
        if old in pat.pattern:
            pat = re.compile(pat.pattern.replace(old, new), pat.flags)
        out.append((pat, rep))
    return out


_DOC_PATTERNS = _doc_patterns()


def _clean(text: str, secrets: Iterable[str] = ()) -> str:
    """Pattern redaction + exact-secret redaction (never truncates)."""
    text = "" if text is None else str(text)
    text = _redact_secrets(text, secrets)
    for pat, rep in _DOC_PATTERNS:
        text = pat.sub(rep, text)
    return text


def _clean_url(url: str, secrets: Iterable[str] = ()) -> str:
    return _clean(redact_url(url or ""), secrets)


def _fence(text: str) -> str:
    """Code block that untrusted target/tool text cannot break out of."""
    text = (text or "").replace("```", "'''").strip()
    return "```\n" + text + "\n```"


def _truncate(s: str, n: int) -> str:
    return s if len(s) <= n else s[: n - 3] + "..."


# ----------------------------------------------------------- per-type prose

_NAMES = {
    ingest.T_IDOR: "Insecure Direct Object Reference / Broken Access Control",
    ingest.T_SQLI: "SQL Injection",
    ingest.T_XSS: "Cross-Site Scripting (XSS)",
    ingest.T_SSRF: "Server-Side Request Forgery (SSRF)",
    ingest.T_REDIRECT: "Open Redirect",
    ingest.T_LFI: "Local File Inclusion / Path Traversal",
    ingest.T_RCE: "Remote Code Execution",
    ingest.T_XXE: "XML External Entity (XXE) Processing",
    ingest.T_TAKEOVER: "Subdomain / Resource Takeover",
    ingest.T_EXPOSURE: "Sensitive Information Exposure",
    ingest.T_MISCONFIG: "Security Misconfiguration",
    ingest.T_CVE: "Known Vulnerability (CVE)",
    ingest.T_INFO: "Informational Finding",
    ingest.T_OTHER: "Potential Security Issue",
}

_IMPACT = {
    ingest.T_IDOR: (
        "A user who should not have access to this resource appears to receive the "
        "same content as the authorized user. Depending on what the endpoint "
        "returns, this may allow reading (and possibly modifying) other users' "
        "data. The actual sensitivity of the exposed data must be confirmed by the "
        "reporter before submission."),
    ingest.T_SQLI: (
        "If confirmed, an attacker may be able to read or alter data in the "
        "backend database, depending on the database user's privileges. The "
        "reporter should limit demonstration to non-sensitive proof (for example "
        "database banner) and not extract real user data."),
    ingest.T_XSS: (
        "If confirmed, script could run in a victim's browser in the context of "
        "the affected origin, which may allow actions on the victim's behalf or "
        "access to data visible to that victim. Severity depends on whether it is "
        "reflected or stored, and on CSP and cookie protections."),
    ingest.T_SSRF: (
        "If confirmed, the server may be induced to send requests to "
        "attacker-chosen destinations, which can expose internal services or "
        "cloud metadata depending on the network environment."),
    ingest.T_REDIRECT: (
        "Users may be redirected to an attacker-controlled site, which can "
        "support phishing and, in some flows, token leakage. Impact is usually "
        "low unless chained with another issue."),
    ingest.T_LFI: (
        "If confirmed, files on the server may be readable by an unauthenticated "
        "or low-privileged user, potentially including configuration and "
        "credentials."),
    ingest.T_RCE: (
        "If confirmed, an attacker may be able to execute commands on the server. "
        "Demonstration should use harmless commands only."),
    ingest.T_XXE: (
        "If confirmed, the XML parser may resolve external entities, which can "
        "allow file disclosure or server-side requests."),
    ingest.T_TAKEOVER: (
        "If confirmed, an unclaimed resource referenced by the target could be "
        "claimed by a third party and used to serve content under the affected "
        "name."),
    ingest.T_EXPOSURE: (
        "Sensitive information appears to be reachable without the access that "
        "would normally be required. The exact sensitivity must be confirmed and "
        "any secrets redacted in the report."),
    ingest.T_MISCONFIG: (
        "A configuration weakness was observed. On its own the impact is usually "
        "limited; it may matter more if it can be chained with another issue."),
    ingest.T_CVE: (
        "The component may be affected by a publicly known vulnerability. Impact "
        "depends on the specific CVE and on whether the affected version and "
        "configuration are actually present."),
    ingest.T_INFO: "Informational only; little or no direct security impact.",
    ingest.T_OTHER: (
        "A possible security issue was detected by automated tooling. Impact "
        "depends on manual verification."),
}

_REMEDIATION = {
    ingest.T_IDOR: [
        "Enforce server-side authorization on every request: check that the "
        "authenticated principal is allowed to access the specific object.",
        "Avoid relying on unguessable identifiers alone for access control.",
        "Add automated tests that request each object as a different, "
        "unauthorized user.",
    ],
    ingest.T_SQLI: [
        "Use parameterized queries / prepared statements for all database access.",
        "Apply allow-list validation to inputs that cannot be parameterized "
        "(e.g. sort columns).",
        "Run the application's database account with least privilege.",
    ],
    ingest.T_XSS: [
        "Contextually encode output for the HTML/JS/attribute context in which "
        "user input is rendered.",
        "Consider a restrictive Content-Security-Policy as defense in depth.",
        "Mark session cookies HttpOnly and Secure.",
    ],
    ingest.T_SSRF: [
        "Validate and allow-list outbound destinations for user-influenced URLs.",
        "Block requests to internal address ranges and cloud metadata endpoints "
        "at the network layer.",
    ],
    ingest.T_REDIRECT: [
        "Only redirect to relative paths or to an allow-list of trusted hosts.",
    ],
    ingest.T_LFI: [
        "Do not build file paths from user input; use an allow-list of "
        "identifiers mapped to files.",
        "Canonicalize paths and confirm they stay inside the intended directory.",
    ],
    ingest.T_RCE: [
        "Avoid passing user input to shell/eval-style interfaces; use safe APIs "
        "and strict input validation.",
        "Run the service with least privilege.",
    ],
    ingest.T_XXE: [
        "Disable external entity and DTD processing in the XML parser.",
    ],
    ingest.T_TAKEOVER: [
        "Remove dangling DNS records, or reclaim the referenced resource.",
        "Review DNS records periodically for decommissioned services.",
    ],
    ingest.T_EXPOSURE: [
        "Restrict access to the resource or remove it from the web root.",
        "Rotate any credentials that may have been exposed.",
    ],
    ingest.T_MISCONFIG: [
        "Review and harden the affected configuration according to vendor and "
        "OWASP guidance.",
    ],
    ingest.T_CVE: [
        "Upgrade to a fixed version or apply the vendor's mitigation.",
    ],
    ingest.T_INFO: ["No remediation required beyond routine hardening."],
    ingest.T_OTHER: ["Review the affected component after manual verification."],
}


# ------------------------------------------------------------------ helpers

_REQ_RE = re.compile(r"^\s*([A-Za-z]+)\s+(\S+)(?:\s+\(as\s+(.+?)\))?\s*$")
_BASELINE_RE = re.compile(r"baseline user '([^']*)'")


def _slug(s: str, limit: int = 40) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (s or "").lower()).strip("-")
    return (s[:limit].strip("-")) or "finding"


def _location(f: Finding) -> str:
    try:
        parts = urlsplit(f.url)
    except ValueError:
        return f.url or ""
    return (parts.path or "/")


def _host(f: Finding) -> str:
    try:
        return urlsplit(f.url).netloc.rsplit("@", 1)[-1]
    except ValueError:
        return ""


def _idor_parts(f: Finding):
    """(method, replay_user, baseline_user) recovered from the recorded fields."""
    method, user, baseline = "GET", "", ""
    m = _REQ_RE.match(f.request or "")
    if m:
        method = m.group(1).upper()
        user = m.group(3) or ""
    if not user and f.template.startswith("replay:"):
        user = f.template.split(":", 1)[1]
    b = _BASELINE_RE.search(f.evidence or "")
    if b:
        baseline = b.group(1)
    return method, user, baseline


def _title(f: Finding, secrets) -> str:
    base = _NAMES.get(f.type, _NAMES[ingest.T_OTHER])
    where = f"{_host(f)}{_location(f)}"
    t = f"{base} on {where}" if where else base
    if f.param and f.type != ingest.T_IDOR:
        t += f" (parameter: {f.param})"
    return _clean(t, secrets)


def _steps(f: Finding, secrets) -> List[str]:
    url = _clean_url(f.url, secrets)
    if f.source == "logichound" and f.type == ingest.T_IDOR:
        method, user, baseline = _idor_parts(f)
        baseline = baseline or "the authorized user"
        user_s = f"'{user}'" if user and user != "unauth" else "an unauthenticated client"
        if user.lower() in ("unauth", "unauthenticated", "anonymous"):
            user_s = "an unauthenticated client (no session)"
        return [
            f"Sign in as {('`' + baseline + '`') if baseline != 'the authorized user' else baseline}, "
            f"who is authorized to access this resource, and send `{method} {url}`. "
            "Note the response status and body.",
            f"Send the same `{method}` request to the same URL as {user_s} "
            "(using that identity's own session, or none).",
            "Compare the two responses. The recorded result was that the second "
            "response matched the first (see _Supporting evidence_ for the exact "
            "status codes, lengths and similarity score).",
            "No request body or parameter values other than those in the URL above "
            "were changed.",
        ]
    # Other sources: restate only what the tool recorded.
    steps: List[str] = []
    meth_url = None
    m = _REQ_RE.match(f.request or "")
    if m and f.source == "sqlmap":
        meth_url = f"{m.group(1).upper()} {url}"
    steps.append(
        f"The finding was detected by **{f.source}**"
        + (f" (template/technique: `{_clean(f.template, secrets)}`)" if f.template else "")
        + f" against `{url}`"
        + (f", parameter `{_clean(f.param, secrets)}`" if f.param else "") + ".")
    steps.append(
        "Re-run the same tool/template against this exact in-scope URL, or replay "
        "the recorded request shown under _Supporting evidence_, and confirm the "
        "same behaviour by hand.")
    steps.append(
        "Only the recorded request should be replayed; do not alter data or "
        "access other users' information while reproducing.")
    return steps


def _evidence(f: Finding, secrets) -> List[str]:
    L: List[str] = []
    L.append(f"- **Detected by:** {f.source}"
             + (f" (`{_clean(f.template, secrets)}`)" if f.template else ""))
    L.append(f"- **Affected URL:** `{_clean_url(f.url, secrets)}`")
    if f.param:
        L.append(f"- **Parameter(s):** `{_clean(f.param, secrets)}`")
    if f.severity_raw:
        L.append(f"- **Severity reported by tool:** {f.severity_raw}")
    if f.type == ingest.T_IDOR:
        method, user, baseline = _idor_parts(f)
        L.append(f"- **Method:** {method}")
        if baseline:
            L.append(f"- **Authorized (baseline) identity:** `{_clean(baseline, secrets)}`")
        if user:
            L.append(f"- **Replayed identity:** `{_clean(user, secrets)}`")
    L.append("")
    L.append("**Recorded observation:**")
    L.append("")
    L.append(_fence(_truncate(_clean(f.evidence, secrets), _EVIDENCE_MAX)))
    if f.request:
        L += ["", "**Recorded request:**", "",
              _fence(_truncate(_clean(f.request, secrets), _EVIDENCE_MAX))]
    if f.response_snippet:
        L += ["", "**Recorded response excerpt (truncated):**", "",
              _fence(_truncate(_clean(f.response_snippet, secrets), _EVIDENCE_MAX))]
    return L


def _summary(f: Finding, severity: str, secrets) -> str:
    name = _NAMES.get(f.type, _NAMES[ingest.T_OTHER])
    where = _clean_url(f.url, secrets)
    if f.type == ingest.T_IDOR:
        _m, user, baseline = _idor_parts(f)
        who = ("an unauthenticated client" if user.lower() in
               ("unauth", "unauthenticated", "anonymous", "")
               else f"user `{_clean(user, secrets)}`")
        return (f"{name} indicator: `{where}` returned the same content to {who} "
                f"as to the authorized user"
                + (f" `{_clean(baseline, secrets)}`" if baseline else "")
                + ". Automated replay flagged this as a confirmed access-control "
                  "difference; it should be verified manually before submission.")
    return (f"{name} indicator detected at `{where}`"
            + (f" (parameter `{_clean(f.param, secrets)}`)" if f.param else "")
            + f" by {f.source}. It should be verified manually before submission.")


# ------------------------------------------------------------------ render

def render_markdown(item: TriagedFinding, secrets: Sequence[str] = (),
                    generated: Optional[str] = None) -> str:
    """Render ONE submission draft (already redacted)."""
    f = item.finding
    sev = item.severity if item.severity in PRIORITY else "info"
    generated = generated or _dt.datetime.now().isoformat(timespec="seconds")
    title = _title(f, secrets)
    L: List[str] = [
        f"# {title}", "",
        "> **DRAFT generated by logichound - verify manually before submitting.** "
        "Confirm the asset is in the program's scope, that the issue reproduces, "
        "and remove any third-party personal data. Secrets/tokens/cookies were "
        "redacted automatically; double-check before pasting.",
        "",
        "## Summary", "", _summary(f, sev, secrets), "",
        "## Affected asset", "",
        f"- **URL:** `{_clean_url(f.url, secrets)}`",
        f"- **Host:** `{_clean(_host(f), secrets)}`",
        f"- **Weakness:** {_NAMES.get(f.type, _NAMES[ingest.T_OTHER])}",
    ]
    if f.param:
        L.append(f"- **Parameter(s):** `{_clean(f.param, secrets)}`")
    L += ["", "## Severity suggestion", "",
          f"- **Suggested severity:** {sev.capitalize()} "
          f"(Bugcrowd-style priority {PRIORITY[sev]})"]
    if f.severity_raw:
        L.append(f"- **Scanner-reported severity:** {f.severity_raw}")
    if item.confidence is not None:
        L.append(f"- **Triage confidence:** {item.confidence:.2f}")
    L.append(f"- **Basis:** {_clean(item.reason or '', secrets)} "
             f"(scored by: {item.mode})")
    if item.justification:
        L.append(f"- **Justification:** {_clean(item.justification, secrets)}")
    L.append("- _This is a suggestion only; the program's own rating guidelines "
             "(CVSS/VRT) and the demonstrated impact decide the final severity._")
    L += ["", "## Steps to reproduce", ""]
    for i, s in enumerate(_steps(f, secrets), 1):
        L.append(f"{i}. {s}")
    L += ["", "## Impact", "", _IMPACT.get(f.type, _IMPACT[ingest.T_OTHER]), "",
          "## Supporting evidence", ""]
    L += _evidence(f, secrets)
    L += ["", "## Suggested remediation", ""]
    for r in _REMEDIATION.get(f.type, _REMEDIATION[ingest.T_OTHER]):
        L.append(f"- {r}")
    L += ["", "---", f"_Finding id `{_clean(f.id, secrets)}` - generated {generated}_", ""]
    # Final belt-and-braces pass over the whole document.
    return _clean("\n".join(L), secrets)


# ---------------------------------------------------------------- selection

def select_items(findings: Optional[Sequence[Finding]] = None,
                 triage: Optional[TriageResult] = None) -> List[TriagedFinding]:
    """Likely true positives, most severe first.

    ``triage`` given: use its scored true positives (heuristic or LLM).
    Otherwise heuristic triage is run on ``findings`` (offline, no LLM)."""
    if triage is None:
        from . import triage as triage_mod
        triage = triage_mod.triage(list(findings or []), use_llm=False)
    rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    items = [i for i in triage.true_positives if i.severity != "info"]
    items.sort(key=lambda i: (rank.get(i.severity, 99), i.finding.url))
    return items


def build_drafts(items: Sequence[TriagedFinding], secrets: Sequence[str] = (),
                 ts: Optional[str] = None) -> List[Draft]:
    ts = ts or _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    generated = _dt.datetime.now().isoformat(timespec="seconds")
    drafts: List[Draft] = []
    used: Dict[str, int] = {}
    for it in items:
        f = it.finding
        sev = it.severity if it.severity in PRIORITY else "info"
        short = _slug(f"{f.type}-{_host(f)}{_location(f)}")
        stem = f"{sev}_{short}_{ts}"
        n = used.get(stem, 0)
        used[stem] = n + 1
        if n:
            stem = f"{sev}_{short}-{n + 1}_{ts}"
        drafts.append(Draft(
            severity=sev, title=_title(f, secrets),
            markdown=render_markdown(it, secrets, generated),
            filename=stem + ".md", finding_id=f.id))
    return drafts


def combined_markdown(drafts: Sequence[Draft]) -> str:
    L = [f"# logichound submission drafts ({len(drafts)})", "",
         "| # | Severity | Title |", "|---|----------|-------|"]
    for i, d in enumerate(drafts, 1):
        L.append(f"| {i} | {d.severity} | {d.title.replace('|', '/')} |")
    L.append("")
    for i, d in enumerate(drafts, 1):
        L += ["", "=" * 72, f"<!-- DRAFT {i} of {len(drafts)} -->", "", d.markdown]
    return "\n".join(L)


def write_submissions(
    findings: Optional[Sequence[Finding]] = None,
    triage: Optional[TriageResult] = None,
    out_dir: str = DEFAULT_SUBMISSIONS_DIR,
    combined: bool = False,
    secrets: Sequence[str] = (),
) -> List[str]:
    """Write drafts; returns the paths written ([] when there is nothing to write).

    Nothing is created on disk (not even ``out_dir``) when there are no
    reportable findings."""
    items = select_items(findings, triage)
    if not items:
        return []
    ts = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    drafts = build_drafts(items, secrets, ts)
    os.makedirs(out_dir, exist_ok=True)
    paths: List[str] = []
    if combined:
        path = os.path.join(out_dir, f"submissions_combined_{ts}.md")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(_clean(combined_markdown(drafts), secrets))
        paths.append(path)
    else:
        for d in drafts:
            path = os.path.join(out_dir, d.filename)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(d.markdown)
            paths.append(path)
    return paths


def print_summary(paths: Sequence[str], out_dir: str) -> None:
    if not paths:
        print("Submissions     : no confirmed/likely true-positive findings - "
              "nothing written.")
        return
    print(f"Submissions     : wrote {len(paths)} draft file(s) to {out_dir}")
    for p in paths:
        print(f"  {p}")
    print("  (DRAFTS - verify each finding by hand and check program scope "
          "before submitting.)")
