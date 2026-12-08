"""Command-line entrypoint for logichound."""
from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from . import __version__
from .config import ConfigError, load_config
from .discover import load_urls
from .guard import OutOfScopeError, host_in_scope
from .store import DEFAULT_DB_PATH


AUTH_REFUSAL = (
    "REFUSING TO RUN: logichound sends live HTTP requests to the target.\n"
    "You must pass --i-am-authorized to confirm you have explicit, written\n"
    "authorization to test every host in the config scope.\n"
    "Only test targets you own or that are in an authorized bug-bounty scope."
)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="logichound",
        description=(
            "Thin IDOR / broken-access-control orchestrator. Replays authorized "
            "requests as other users and diffs the responses. Authorized targets "
            "ONLY."
        ),
    )
    p.add_argument("--config",
                   help="Path to YAML config (scope, users, rate_limit). "
                        "Required for a scan run; not needed with --triage.")
    p.add_argument("--urls",
                   help="Path to a katana/httpx urls.txt file. "
                        "Required for a scan run; not needed with --triage.")
    p.add_argument("--i-am-authorized", action="store_true",
                   help="Required. Confirms you are authorized to test the scope.")
    p.add_argument("--out", default=None,
                   help="Output directory for the Markdown report "
                        "(default: logichound/reports/).")
    p.add_argument("--triage", metavar="FINDINGS_DIR", default=None,
                   help="AI-triage mode: ingest existing findings (nuclei -jsonl, "
                        "sqlmap output dir, logichound_findings_*.json) from "
                        "FINDINGS_DIR, dedupe/filter/score them and write a "
                        "Markdown triage report. Sends NO requests to targets.")
    p.add_argument("--auto-triage", action="store_true",
                   help="After a normal scan run, also triage the findings.")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--llm", action="store_true",
                   help="Force-attempt LLM triage (needs LOGICHOUND_LLM_API_KEY; "
                        "falls back to heuristics on any error).")
    g.add_argument("--no-llm", action="store_true",
                   help="Heuristic triage only, even if an API key is set.")
    p.add_argument("--discover", action="store_true",
                   help="Before the scan, run optional parameter/content discovery "
                        "to enrich the URL list: arjun (hidden params) and ffuf "
                        "(paths). Needs arjun/ffuf on PATH (each skipped if "
                        "missing). Unauthenticated, rate-limited, in-scope only.")
    p.add_argument("--wordlist", default=None,
                   help="Custom ffuf wordlist for --discover (default: small "
                        "built-in list or config recon.wordlist).")
    p.add_argument("--state", metavar="FILE", default=None,
                   help="SQLite state DB used to tell NEW findings from ones "
                        "already seen on earlier runs (scan runs). Default: "
                        f"./{DEFAULT_DB_PATH}. Updated after every real scan.")
    p.add_argument("--no-state", action="store_true",
                   help="Do not read or write the state DB.")
    p.add_argument("--new-only", action="store_true",
                   help="Report only findings NEW since the last run (per the "
                        "state DB). Without it all findings are reported, but "
                        "the DB is still updated.")
    p.add_argument("--logic-probe", action="store_true",
                   help="Also write a logic_probes_<ts>.md CHECKLIST of business-"
                        "logic / access-control probes for a HUMAN to try next "
                        "(LLM if LOGICHOUND_LLM_API_KEY is set, else heuristic). "
                        "SUGGESTIONS ONLY: nothing is executed and no extra "
                        "requests are sent. Runs after a scan, with --dry-run "
                        "(no target requests), with --triage, or standalone "
                        "with just --urls.")
    p.add_argument("--submissions", action="store_true",
                   help="Write bug-bounty submission DRAFTS (HackerOne/Bugcrowd "
                        "paste-ready Markdown, one file per confirmed finding, "
                        "secrets redacted) after a scan or with --triage. "
                        "Offline; sends no requests. Heuristic scoring unless "
                        "--llm is given. Writes nothing if there are no "
                        "findings.")
    p.add_argument("--submissions-dir", metavar="DIR", default=None,
                   help="Folder for --submissions drafts (default: ./submissions).")
    p.add_argument("--submissions-combined", action="store_true",
                   help="With --submissions: write ONE combined Markdown file "
                        "instead of one file per finding.")
    p.add_argument("--full", action="store_true",
                   help="One-shot full pipeline for scheduled runs: [--discover] -> "
                        "IDOR/auth scan -> triage (heuristic unless --llm) -> "
                        "state DB (new vs seen) -> [--submissions] -> "
                        "[--logic-probe], and ALWAYS writes summary_<ts>.txt/.md "
                        "listing NEW high/critical findings (says so clearly if "
                        "none). Implies --auto-triage and state on (not with "
                        "--no-state). The full report still lists all findings "
                        "unless you also pass --new-only.")
    p.add_argument("--summary-dir", metavar="DIR", default=None,
                   help="Folder for --full summary files (default: --out or "
                        "logichound/reports/).")
    p.add_argument("--ecosystem", metavar="TARGET", default=None,
                   help="Ecosystem run: katana crawl -> nuclei templates -> "
                        "logichound access checks (--full pipeline) -> AI "
                        "summary (LOGICHOUND_LLM_* endpoint, e.g. local Ollama; "
                        "heuristic fallback) -> one combined .md + .json. "
                        "TARGET must be in the config scope. Needs --config (or "
                        "./config.yaml, or a known lab host like ginandjuice.shop "
                        "which is allowed without one) and "
                        "--i-am-authorized. katana/nuclei are optional (skipped "
                        "if missing). Sends live requests: authorized targets "
                        "ONLY. Ignores --urls.")
    p.add_argument("--time-budget", metavar="SECONDS", type=float, default=None,
                   help="Ecosystem: overall wall-clock cap for the external tools "
                        "(katana + nuclei). Each is clipped to the time left; when "
                        "spent, remaining tool stages are skipped and the run still "
                        "writes its report. Env: LOGICHOUND_TIME_BUDGET. Recommended "
                        "for unattended runs: 900.")
    p.add_argument("--preflight", action="store_true",
                   help="Print a ONE-LINE readiness check (python deps, katana, "
                        "nuclei, config) and exit 0 if the run can start, else 2. "
                        "No requests are sent.")
    p.add_argument("--ecosystem-dir", metavar="DIR", default=None,
                   help="Output folder for --ecosystem (default: --out or "
                        "logichound/reports/ecosystem).")
    # --- Layer 1: auth sessions for --ecosystem (secret values stay in files,
    #     never on argv so they do not leak into shell history / ps / logs) ---
    p.add_argument("--session-a", metavar="FILE", default=None,
                   help="Ecosystem: file with the BASELINE identity (user A) "
                        "cookies/headers/token. JSON or line-based. Values are "
                        "never logged. Refused under any 'secrets/' folder.")
    p.add_argument("--session-b", metavar="FILE", default=None,
                   help="Ecosystem: optional second identity (user B) for A-vs-B "
                        "differential access/IDOR checks. Needs --session-a.")
    p.add_argument("--session-a-name", metavar="NAME", default="userA",
                   help="Display name for --session-a (default: userA).")
    p.add_argument("--session-b-name", metavar="NAME", default="userB",
                   help="Display name for --session-b (default: userB).")
    # --- Layer 2: memory + playbooks for the AI summary ---
    p.add_argument("--program", metavar="NAME", default=None,
                   help="Ecosystem: playbook to load (file stem in playbooks/, "
                        "e.g. generic-web). Default: match by "
                        "scope host, else generic-web.")
    p.add_argument("--memory-dir", metavar="DIR", default=None,
                   help="Ecosystem: past-findings memory folder (default: "
                        "<project>/memory). Never under a secrets/ folder.")
    p.add_argument("--playbooks-dir", metavar="DIR", default=None,
                   help="Ecosystem: playbooks folder (default: <project>/playbooks).")
    p.add_argument("--no-memory", action="store_true",
                   help="Ecosystem: do not read/write memory or load a playbook.")
    # --- Layer 4: English report draft (offline text formatting) ---
    p.add_argument("--report-draft", dest="report_draft", action="store_true",
                   default=True,
                   help="Ecosystem: write report_draft_<ts>.md next to the combined "
                        "report (same folder, default reports/ecosystem). English write-up "
                        "of the findings for you to verify and edit "
                        "before submitting (default: on).")
    p.add_argument("--no-report-draft", dest="report_draft", action="store_false",
                   help="Ecosystem: do not write the report draft.")
    p.add_argument("--report-draft-llm", action="store_true",
                   help="Ecosystem: polish the report draft with the LOGICHOUND_LLM_* "
                        "model (falls back to the offline template if unreachable).")
    p.add_argument("--progress", action="store_true", help=argparse.SUPPRESS)
    # --- Layer 3: active business-logic probe packs + differential ---
    p.add_argument("--logic-packs", action="store_true",
                   help="Ecosystem: run ACTIVE business-logic packs (price/qty & "
                        "role param tampering, sequential-IDOR, A-vs-B role "
                        "matrix). Sends extra GET requests (guarded + rate "
                        "limited). Authorized labs only.")
    p.add_argument("--race", action="store_true",
                   help="With --logic-packs: also fire a small concurrent GET "
                        "burst per endpoint to spot race windows (opt-in).")
    p.add_argument("--race-n", metavar="N", type=int, default=5,
                   help="Race burst size for --race (default 5, max 20).")
    # --- Layer 3: memory status management (offline; no requests) ---
    p.add_argument("--list-memory", action="store_true",
                   help="List stored past-findings (fingerprint, status, url) "
                        "from --memory-dir and exit. Sends no requests.")
    p.add_argument("--mark-finding", metavar="FINGERPRINT", default=None,
                   help="Set a stored finding's status (needs --mark-status). "
                        "Accepts a unique fingerprint prefix. Offline; sends no requests.")
    p.add_argument("--mark-status", metavar="STATUS", default=None,
                   help="Status for --mark-finding: new|confirmed|"
                        "false-positive|reported|fixed.")
    # --- Layer 1: nuclei profile overrides for --ecosystem ---
    p.add_argument("--nuclei-profile", metavar="NAME", default=None,
                   help="Ecosystem nuclei profile: fast | balanced | thorough "
                        "(default: fast = narrow + quicker than balanced).")
    p.add_argument("--nuclei-severity", metavar="LIST", default=None,
                   help="Ecosystem: explicit nuclei severity list (overrides the "
                        "profile), e.g. 'critical,high'.")
    p.add_argument("--nuclei-tags", metavar="LIST", default=None,
                   help="Ecosystem: explicit nuclei -tags list (overrides the "
                        "profile), e.g. 'cve,exposure'.")
    p.add_argument("--nuclei-rps", metavar="N", type=float, default=None,
                   help="Ecosystem: nuclei-only request rate (req/s). Overrides "
                        "the profile rate and the global rate_limit for nuclei.")
    p.add_argument("--dry-run", action="store_true",
                   help="Parse config + urls, show the plan, send NO requests.")
    p.add_argument("--version", action="version",
                   version=f"logichound {__version__}")
    return p


def _llm_choice(args) -> Optional[bool]:
    """True = force LLM, False = never, None = auto (use if key is set)."""
    if args.llm:
        return True
    if args.no_llm:
        return False
    return None


def _memory_entries(args):
    """Past-findings memory for FP/duplicate-aware triage ([] if off/unavailable)."""
    if getattr(args, "no_memory", False):
        return []
    from . import memory
    try:
        return memory.MemoryStore(getattr(args, "memory_dir", None)).load()
    except Exception:
        return []


def _run_triage(findings, args, out_dir: Optional[str], result_box=None) -> int:
    from . import triage as triage_mod, triage_report

    result = triage_mod.triage(findings, use_llm=_llm_choice(args),
                               memory_entries=_memory_entries(args))
    if result_box is not None:
        result_box.append(result)
    path = triage_report.write_markdown(result, out_dir or triage_report.REPORTS_DIR)
    triage_report.print_summary(result, path)
    return 0


def _config_secrets(config) -> List[str]:
    """Every credential string in the config, so it can be scrubbed from the
    logic-probe LLM prompt (belt and braces on top of pattern redaction)."""
    out = set()
    if config is None:
        return []
    if getattr(config, "auth", None) is not None:
        try:
            out |= set(config.auth.secrets())
        except Exception:
            pass
    for u in getattr(config, "users", []) or []:
        out |= {v for v in (u.cookies or {}).values()}
        out |= {v for v in (u.headers or {}).values()}
        if u.token:
            out.add(u.token)
    return sorted(s for s in out if s)


def _config_roles(config) -> List[str]:
    if config is None:
        return []
    if getattr(config, "auth", None) is not None:
        return list(config.auth.role_names())
    return [u.name for u in config.users]


def _run_logic_probe(endpoints, findings, config, args, out_dir) -> None:
    """Suggestions only. Never executes probes; sends nothing to targets."""
    from . import logic_probe, report
    result = logic_probe.suggest(endpoints, findings=findings,
                                 roles=_config_roles(config),
                                 secrets=_config_secrets(config),
                                 use_llm=_llm_choice(args))
    path = logic_probe.write_markdown(result, out_dir or report.REPORTS_DIR)
    logic_probe.print_summary(result, path)


def _run_submissions(findings, args, config=None, triage_result=None) -> None:
    """Offline: render submission drafts from confirmed findings. Never sends
    anything. Heuristic scoring unless --llm (so no surprise LLM calls)."""
    from . import submissions

    if triage_result is None and findings:
        from . import triage as triage_mod
        triage_result = triage_mod.triage(findings, use_llm=True if args.llm else False,
                                          memory_entries=_memory_entries(args))
    out_dir = args.submissions_dir or submissions.DEFAULT_SUBMISSIONS_DIR
    try:
        paths = submissions.write_submissions(
            findings, triage=triage_result, out_dir=out_dir,
            combined=args.submissions_combined, secrets=_config_secrets(config))
    except OSError as exc:
        print(f"Submissions error: could not write to {out_dir!r}: {exc}",
              file=sys.stderr)
        return
    submissions.print_summary(paths, out_dir)


def apply_state(findings, args, state_box=None):
    """Record this run's CONFIRMED findings in the state DB; return the list of
    scan findings to report (only the new ones with --new-only).

    State problems never abort a scan: on any DB error we warn and report
    everything."""
    from . import ingest, store

    if args.no_state:
        return findings
    db_path = args.state or DEFAULT_DB_PATH
    try:
        per_endpoint = [(f, ingest.from_idor_findings([f])) for f in findings]
        flat = [x for _f, xs in per_endpoint for x in xs]
        with store.open(db_path) as st:
            result = st.record_run(flat)
        if state_box is not None:
            state_box.append(result)
    except Exception as exc:  # sqlite3.Error, OSError, ...
        print(f"State warning: could not use state DB {db_path!r}: {exc}; "
              "reporting all findings.", file=sys.stderr)
        return findings
    print(f"State DB        : {db_path}  (new: {len(result.new)}, "
          f"already seen: {len(result.seen)})")
    if not args.new_only:
        return findings
    new = result.new_set
    kept = [f for f, xs in per_endpoint if any(store.fingerprint(x) in new for x in xs)]
    print(f"--new-only      : reporting {len(kept)} endpoint(s) with new findings "
          f"(of {len(findings)})")
    return kept


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.no_state and (args.new_only or args.state):
        parser.error("--no-state cannot be combined with --state or --new-only")
    if args.new_only and args.triage:
        parser.error("--new-only applies to scan runs, not --triage")
    if args.full and args.no_state:
        parser.error("--full needs the state DB (it reports NEW findings); "
                     "drop --no-state")
    if args.full and args.triage:
        parser.error("--full is a scan run; it cannot be combined with --triage")
    if args.full:
        args.auto_triage = True

    # --- Layer 3: memory status management (offline) ---
    if args.list_memory or args.mark_finding:
        return _run_memory_admin(args)

    # --- triage-only mode: reads local files, sends no requests to targets ---
    if args.triage:
        if not args.i_am_authorized:
            print(AUTH_REFUSAL, file=sys.stderr)
            return 3
        import os
        from . import ingest
        if not os.path.exists(args.triage):
            print(f"Findings path not found: {args.triage}", file=sys.stderr)
            return 2
        findings = ingest.ingest_dir(args.triage)
        print(f"logichound {__version__} - triage mode (no target requests)")
        print(f"Findings ingested from {args.triage}: {len(findings)}")
        if args.dry_run:
            print("[dry-run] ingest only; no triage report written.")
            return 0
        box: list = []
        rc = _run_triage(findings, args, args.out, result_box=box)
        if args.submissions:
            _run_submissions(findings, args, None, box[0] if box else None)
        if args.logic_probe:
            from .discover import parse_url
            urls = sorted({f.url for f in findings if f.url})
            _run_logic_probe([parse_url(u) for u in urls], findings, None, args, args.out)
        return rc

    # --- standalone logic-probe: urls only, no config -> suggestions only ---
    if args.logic_probe and args.urls and not args.config:
        if not args.i_am_authorized:
            print(AUTH_REFUSAL, file=sys.stderr)
            return 3
        try:
            endpoints = load_urls(args.urls)
        except FileNotFoundError as exc:
            print(f"URLs error: {exc}", file=sys.stderr)
            return 2
        print(f"logichound {__version__} - logic-probe suggestions only "
              "(no target requests)")
        print("WARNING: no --config, so no scope filter was applied. Only list "
              "URLs you are authorized to test.")
        print(f"URLs ingested   : {len(endpoints)}")
        _run_logic_probe(endpoints, [], None, args, args.out)
        return 0

    if getattr(args, "preflight", False):
        return _preflight(args)
    if args.ecosystem:
        return _run_ecosystem(args)

    if not args.config or not args.urls:
        parser.error("--config and --urls are required for a scan run "
                     "(or use --triage FINDINGS_DIR)")

    # Load config / urls first so --help and bad input fail cleanly.
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"Config error: {exc}", file=sys.stderr)
        return 2

    try:
        endpoints = load_urls(args.urls)
    except FileNotFoundError as exc:
        print(f"URLs error: {exc}", file=sys.stderr)
        return 2

    # Hard authorization gate.
    if not args.i_am_authorized:
        print(AUTH_REFUSAL, file=sys.stderr)
        return 3

    # Pre-filter endpoints to in-scope hosts only (defense in depth; the client
    # also guards every request).
    in_scope = [e for e in endpoints if host_in_scope(e.host, config.scope)]
    skipped = len(endpoints) - len(in_scope)

    print(f"logichound {__version__}")
    print(f"Scope allowlist : {config.scope}")
    if config.auth is not None:
        roles = config.auth.role_names()
        print(f"Auth roles      : {roles} (+ unauth)  [auth: block]")
    else:
        print(f"Users           : {[u.name for u in config.users]} (+ unauth)")
    print(f"Rate limit      : {config.rate_limit} req/s")
    print(f"URLs ingested   : {len(endpoints)}  in-scope: {len(in_scope)}  "
          f"skipped(out-of-scope): {skipped}")

    if args.discover and args.dry_run:
        print("[dry-run] --discover would run arjun/ffuf here (skipped in dry-run).")

    if args.discover and not args.dry_run:
        from . import recon
        rr = recon.run_recon(config, in_scope, wordlist=args.wordlist)
        recon.print_summary(rr)
        in_scope = rr.endpoints

    if args.dry_run:
        if args.full:
            print("[dry-run] --full: would scan -> triage -> state -> summary "
                  "(no summary written in dry-run).")
        print("\n[dry-run] No requests sent. Endpoints that WOULD be tested:")
        for e in in_scope:
            print(f"  {e.method} {e.url}")
        if args.submissions:
            print("[dry-run] --submissions skipped: no findings without a scan.")
        if args.logic_probe:
            _run_logic_probe(in_scope, [], config, args, args.out)
        return 0

    if not in_scope:
        print("No in-scope endpoints to test. Nothing to do.")
        if args.full:
            _write_full_summary([], None, config, 0, None, args,
                                notes=["No in-scope endpoints - nothing was scanned."])
        return 0

    # Import here so --help / --dry-run work without httpx installed.
    from . import idor, report

    try:
        findings = idor.run(config, in_scope)
    except OutOfScopeError as exc:
        print(f"Scope guard tripped: {exc}", file=sys.stderr)
        if args.full:
            _write_full_summary([], None, config, 0, None, args,
                                notes=[f"Run ABORTED - scope guard tripped: {exc}"])
        return 4

    all_findings = findings
    state_box: list = []
    findings = apply_state(findings, args, state_box=state_box)

    out_dir = args.out or report.REPORTS_DIR
    path = report.write_markdown(findings, out_dir)
    json_path = report.write_findings_json(findings, out_dir)
    report.print_summary(findings, path)
    print(f"Raw findings saved (for --triage): {json_path}")

    rc = 0
    box: list = []
    if args.auto_triage:
        from . import ingest
        rc = _run_triage(ingest.from_idor_findings(findings), args, out_dir,
                         result_box=box)
    if args.submissions:
        from . import ingest
        _run_submissions(ingest.from_idor_findings(findings), args, config,
                         box[0] if box else None)
    if args.logic_probe:
        from . import ingest
        _run_logic_probe(in_scope, ingest.from_idor_findings(findings), config,
                         args, out_dir)
    if args.full:
        from . import ingest
        notes = []
        if not state_box:
            notes.append("State DB unavailable - every finding counted as new.")
        _write_full_summary(ingest.from_idor_findings(all_findings),
                            state_box[0].new if state_box else None,
                            config, len(in_scope), box[0] if box else None,
                            args, notes=notes)
    return rc


def _run_memory_admin(args) -> int:
    """--list-memory / --mark-finding: offline edits to the memory store."""
    from . import memory
    try:
        store = memory.MemoryStore(args.memory_dir)
    except memory.MemoryError_ as exc:
        print(f"Memory error: {exc}", file=sys.stderr)
        return 2
    if args.mark_finding:
        if not args.mark_status:
            print("--mark-finding needs --mark-status "
                  f"({'|'.join(memory.STATUSES)})", file=sys.stderr)
            return 2
        try:
            ok = store.mark(args.mark_finding, args.mark_status)
        except memory.MemoryError_ as exc:
            print(f"Memory error: {exc}", file=sys.stderr)
            return 2
        if not ok:
            print(f"No finding with fingerprint {args.mark_finding!r}.",
                  file=sys.stderr)
            return 1
        print(f"Marked {args.mark_finding} -> {args.mark_status}")
        return 0
    entries = store.load()
    if not entries:
        print(f"No stored findings in {store.path}")
        return 0
    print(f"{len(entries)} stored finding(s) in {store.path}:")
    for e in entries:
        print(f"  {e['fingerprint']}  [{e.get('status'):<14}] "
              f"{str(e.get('severity')).upper():<8} {e.get('type')}  {e.get('url')}")
    return 0


def _apply_ecosystem_nuclei_overrides(config, args) -> None:
    """Fold --nuclei-* flags into config.ecosystem (CLI wins over the file)."""
    eco = dict(getattr(config, "ecosystem", None) or {})
    if args.nuclei_profile is not None:
        eco["nuclei_profile"] = args.nuclei_profile
    if args.nuclei_severity is not None:
        eco["nuclei_severity"] = args.nuclei_severity
    if args.nuclei_tags is not None:
        eco["nuclei_tags"] = args.nuclei_tags
    if args.nuclei_rps is not None:
        eco["nuclei_rate_limit"] = args.nuclei_rps
    config.ecosystem = eco


def _apply_ecosystem_sessions(config, args) -> Optional[int]:
    """Inject --session-a/--session-b into config.users (A is the baseline).

    Returns an error exit code on failure, or None on success. Secret values are
    never printed: only role names are shown.
    """
    if not args.session_a and not args.session_b:
        return None
    from . import sessions
    try:
        loaded = sessions.load_sessions(
            args.session_a, args.session_b,
            name_a=args.session_a_name, name_b=args.session_b_name)
    except sessions.SessionError as exc:
        print(f"Session error: {exc}", file=sys.stderr)
        return 2
    # CLI sessions take precedence over any users:/auth: block in the config.
    config.users = list(loaded)
    config.auth = None
    return None


def _time_budget(args):
    import os
    if getattr(args, "time_budget", None):
        return args.time_budget
    try:
        v = float((os.environ.get("LOGICHOUND_TIME_BUDGET") or "").strip() or 0)
    except ValueError:
        return None
    return v if v > 0 else None


def _ecosystem_config(args):
    """(config, None) or (None, exit_code). Order: --config, ./config.yaml,
    implicit lab scope for a known lab host. Never an implicit scope for
    anything else (Meta/Microsoft/real programs always need an explicit config)."""
    import os
    from .config import lab_config
    path = args.config
    if not path and os.path.isfile("config.yaml"):
        path = "config.yaml"
        print("Config          : ./config.yaml (auto)")
    if path:
        try:
            return load_config(path), None
        except ConfigError as exc:
            print(f"Config error: {exc}", file=sys.stderr)
            return None, 2
    cfg = lab_config(args.ecosystem or "")
    if cfg is not None:
        print(f"Config          : none - implicit lab scope {cfg.scope}")
        return cfg, None
    print("--ecosystem needs --config (scope allowlist); only known lab hosts "
          "run without one.", file=sys.stderr)
    return None, 2


def _preflight(args) -> int:
    """One-line readiness check. Never sends a request."""
    import os
    import shutil
    problems, notes = [], []
    for mod in ("httpx", "yaml", "rich"):
        try:
            __import__(mod)
        except ImportError:
            problems.append(f"missing python module {mod} (pip install -r requirements.txt)")
    for tool in ("katana", "nuclei"):
        if shutil.which(tool) is None:
            notes.append(f"{tool} missing (stage will be skipped)")
    if args.config and not os.path.isfile(args.config):
        problems.append(f"config not found: {args.config}")
    elif not args.config and args.ecosystem:
        from .config import lab_config
        if not os.path.isfile("config.yaml") and lab_config(args.ecosystem) is None:
            problems.append("no config and target is not a known lab host")
    if problems:
        print("PREFLIGHT FAIL: " + "; ".join(problems))
        return 2
    print("PREFLIGHT OK" + (" (" + "; ".join(notes) + ")" if notes else ""))
    return 0


def _run_ecosystem(args) -> int:
    """--ecosystem TARGET: katana -> nuclei -> access checks -> AI summary."""
    import os
    from . import ecosystem, report

    config, rc = _ecosystem_config(args)
    if rc is not None:
        return rc
    if not args.i_am_authorized:
        print(AUTH_REFUSAL, file=sys.stderr)
        return 3
    _apply_ecosystem_nuclei_overrides(config, args)
    rc = _apply_ecosystem_sessions(config, args)
    if rc is not None:
        return rc
    out_dir = (args.ecosystem_dir or args.out
               or os.path.join(report.REPORTS_DIR, "ecosystem"))
    print(f"logichound {__version__} - ecosystem run")
    print(f"Scope allowlist : {config.scope}")
    if args.session_a or args.session_b:
        names = [u.name for u in config.users]
        print(f"Sessions        : {names} (+ unauth)  [from --session-* files]"
              + ("  A-vs-B differential ON" if len(names) >= 2 else ""))
    eff = ecosystem.resolve_nuclei_profile(config)
    print(f"Nuclei profile  : {eff['profile']}  severity={eff['severity']}  "
          f"tags={eff['tags'] or '-'}  rps={eff['rate_limit']}")
    if args.dry_run:
        try:
            url = ecosystem.check_preflight(args.ecosystem, config,
                                            args.i_am_authorized)
        except ecosystem.EcosystemRefused as exc:
            print(f"Refused: {exc}", file=sys.stderr)
            return 4
        o = ecosystem._opts(config)
        print(f"[dry-run] would run on {url}; no requests sent:")
        print("  crawl   : " + " ".join(ecosystem.katana_command(
            str(o["katana_bin"]), url, config)))
        print("  nuclei  : " + " ".join(ecosystem.nuclei_command(
            str(o["nuclei_bin"]), "<urls>", "<out>", config)))
        return 0
    if getattr(args, "progress", False):
        # machine-readable stage lines for the desktop app (see logichound/gui.py)
        ecosystem.PROGRESS_HOOK = lambda ev, name, status: print(
            f"@@LOGICHOUND_STAGE {ev} {name} {status}".rstrip(), flush=True)
    try:
        res = ecosystem.run_ecosystem(
            args.ecosystem, config, args.i_am_authorized, out_dir,
            memory_dir=args.memory_dir, playbooks_dir=args.playbooks_dir,
            program=args.program, use_memory=not args.no_memory,
            logic_packs=args.logic_packs, enable_race=args.race,
            race_n=args.race_n, report_draft=args.report_draft,
            report_draft_llm=args.report_draft_llm,
            time_budget=_time_budget(args))
    except ecosystem.EcosystemRefused as exc:
        print(f"Refused: {exc}", file=sys.stderr)
        return 4
    ecosystem.print_summary(res)
    return 0


def _write_full_summary(norm_findings, new_fps, config, endpoints_scanned,
                        triage_result, args, notes=None) -> None:
    """--full: always write summary_<ts>.txt/.md (offline; never fatal)."""
    from . import fullrun, report
    if triage_result is None and norm_findings:
        from . import triage as triage_mod
        triage_result = triage_mod.triage(norm_findings, use_llm=_llm_choice(args),
                                          memory_entries=_memory_entries(args))
    summ = fullrun.build_summary(norm_findings, new_fps, scope=config.scope,
                                 endpoints_scanned=endpoints_scanned,
                                 triage_result=triage_result, notes=notes)
    out_dir = args.summary_dir or args.out or report.REPORTS_DIR
    try:
        paths = fullrun.write_summary(summ, out_dir)
    except OSError as exc:
        print(f"Summary error: could not write to {out_dir!r}: {exc}",
              file=sys.stderr)
        return
    fullrun.print_summary(summ, paths)
