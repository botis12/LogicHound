"""Offline tests for the ecosystem orchestrator (no processes, no sockets)."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logichound import cli, ecosystem, idor
from logichound.config import Config
from logichound.ecosystem import EcosystemRefused, StageResult

SCOPE = ["ginandjuice.shop"]
TARGET = "https://ginandjuice.shop"


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network/process access attempted in test")
    monkeypatch.setattr(socket.socket, "connect", boom)
    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)


def _cfg(**kw):
    return Config(scope=list(SCOPE), rate_limit=2.0, **kw)


def _which_all(name):
    return f"/usr/bin/{name}"


KATANA_OUT = "\n".join([
    "https://ginandjuice.shop/catalog",
    "https://ginandjuice.shop/catalog?id=1",
    "https://shop.ginandjuice.shop/blog",
    "https://evil.com/steal",
    "https://ginandjuice.shop.evil.com/x",
    "ftp://ginandjuice.shop/file",
    "",
])

NUCLEI_LINES = "\n".join([
    json.dumps({"template-id": "xss-reflected", "matched-at": "https://ginandjuice.shop/catalog?id=1",
                "info": {"name": "Reflected XSS", "severity": "High"}, "matcher-name": "m1"}),
    "not json at all",
    json.dumps({"template-id": "tech-detect", "host": "https://ginandjuice.shop",
                "info": {"name": "Tech", "severity": "info"}}),
    json.dumps({"template-id": "offscope", "matched-at": "https://evil.com/a",
                "info": {"name": "Off", "severity": "high"}}),
    json.dumps({"info": {}}),
])


def _runner(katana_out=KATANA_OUT, nuclei_out=NUCLEI_LINES, calls=None):
    def run(cmd, timeout):
        if calls is not None:
            calls.append(cmd)
        if cmd[0].endswith("katana"):
            return 0, katana_out, ""
        if cmd[0].endswith("nuclei"):
            with open(cmd[cmd.index("-o") + 1], "w") as fh:
                fh.write(nuclei_out)
            return 0, "", ""
        raise AssertionError(cmd)
    return run


# ------------------------------------------------------------ guard

def test_refuses_when_not_authorized(tmp_path):
    with pytest.raises(EcosystemRefused, match="i-am-authorized"):
        ecosystem.run_ecosystem(TARGET, _cfg(), False, str(tmp_path),
                                runner=lambda c, t: pytest.fail("ran tool"))
    assert os.listdir(tmp_path) == []


def test_refuses_out_of_scope_target(tmp_path):
    with pytest.raises(EcosystemRefused, match="OUT OF SCOPE"):
        ecosystem.run_ecosystem("https://evil.com", _cfg(), True, str(tmp_path),
                                runner=lambda c, t: pytest.fail("ran tool"))
    with pytest.raises(EcosystemRefused):
        ecosystem.run_ecosystem("ginandjuice.shop.evil.com", _cfg(), True, str(tmp_path))


def test_bare_host_target_is_accepted():
    assert ecosystem.check_preflight("ginandjuice.shop", _cfg(), True) == TARGET


# --------------------------------------------------- command builders

def test_katana_command_args():
    cmd = ecosystem.katana_command("/bin/katana", TARGET, _cfg())
    assert cmd[:3] == ["/bin/katana", "-u", TARGET]
    assert "-silent" in cmd and cmd[cmd.index("-fs") + 1] == "fqdn"
    assert cmd[cmd.index("-d") + 1] == "3"
    assert cmd[cmd.index("-rl") + 1] == "2"


def test_nuclei_command_args_and_config_override():
    cfg = _cfg(ecosystem={"nuclei_severity": "high", "nuclei_tags": "xss"})
    cmd = ecosystem.nuclei_command("/bin/nuclei", "u.txt", "o.jsonl", cfg)
    assert cmd[:3] == ["/bin/nuclei", "-l", "u.txt"]
    assert "-jsonl" in cmd and cmd[cmd.index("-o") + 1] == "o.jsonl"
    assert cmd[cmd.index("-severity") + 1] == "high"
    assert cmd[cmd.index("-tags") + 1] == "xss"


# ------------------------------------------------------------- stages

def test_each_stage_skips_when_binary_missing(monkeypatch, tmp_path):
    monkeypatch.setattr(ecosystem.shutil, "which", lambda n: None)
    never = lambda c, t: pytest.fail("tool executed")
    urls, st = ecosystem.run_crawl(TARGET, _cfg(), str(tmp_path), runner=never)
    assert st.status == "skipped" and "katana" in st.notes[0]
    assert urls == [TARGET]               # seeded with the in-scope target
    findings, st2 = ecosystem.run_templates(os.path.join(tmp_path, "ecosystem_urls.txt"),
                                            _cfg(), str(tmp_path), runner=never)
    assert findings == [] and st2.status == "skipped" and "nuclei" in st2.notes[0]


def test_full_pipeline_with_no_binaries_does_not_crash(monkeypatch, tmp_path):
    monkeypatch.setattr(ecosystem.shutil, "which", lambda n: None)
    monkeypatch.setattr(idor, "run", lambda c, e: [])
    res = ecosystem.run_ecosystem(TARGET, _cfg(), True, str(tmp_path), env={})
    assert res.stages["crawl"].status == "skipped"
    assert res.stages["templates"].status == "skipped"
    assert res.summary_mode == "heuristic"
    assert len(res.report_paths) == 2


def test_katana_output_filtered_to_in_scope(monkeypatch, tmp_path):
    monkeypatch.setattr(ecosystem.shutil, "which", _which_all)
    calls = []
    urls, st = ecosystem.run_crawl(TARGET, _cfg(), str(tmp_path),
                                   runner=_runner(calls=calls))
    assert urls == [TARGET, "https://ginandjuice.shop/catalog",
                    "https://ginandjuice.shop/catalog?id=1",
                    "https://shop.ginandjuice.shop/blog"]
    assert st.status == "ok" and st.count == 4
    assert "dropped 3 out-of-scope" in " ".join(st.notes)
    assert open(tmp_path / "ecosystem_urls.txt").read().split() == urls
    assert calls[0][0] == "/usr/bin/katana"


def test_katana_failure_marks_stage_failed(monkeypatch, tmp_path):
    monkeypatch.setattr(ecosystem.shutil, "which", _which_all)
    urls, st = ecosystem.run_crawl(TARGET, _cfg(), str(tmp_path),
                                   runner=lambda c, t: (1, "", "boom"))
    assert st.status == "failed" and "boom" in st.notes[0]


def test_nuclei_jsonl_parses_to_finding_dicts(monkeypatch, tmp_path):
    monkeypatch.setattr(ecosystem.shutil, "which", _which_all)
    ufile = tmp_path / "ecosystem_urls.txt"
    ufile.write_text(TARGET + "\n")
    findings, st = ecosystem.run_templates(str(ufile), _cfg(), str(tmp_path),
                                           runner=_runner())
    assert st.status == "ok" and st.count == 2
    by_t = {f["template"]: f for f in findings}
    assert by_t["xss-reflected"]["severity"] == "high"
    assert by_t["xss-reflected"]["url"] == "https://ginandjuice.shop/catalog?id=1"
    assert by_t["xss-reflected"]["matcher"] == "m1"
    assert by_t["tech-detect"]["url"] == TARGET
    assert "offscope" not in by_t                      # guard dropped it
    assert (tmp_path / "ecosystem_nuclei.jsonl").exists()


def test_parse_nuclei_lines_skips_garbage():
    assert ecosystem.parse_nuclei_lines("garbage\n[1]\n{bad") == []
    assert ecosystem.parse_nuclei_lines("") == []


def test_access_checks_calls_existing_pipeline(monkeypatch, tmp_path):
    seen = {}

    def fake_run(config, endpoints):
        seen["urls"] = [e.url for e in endpoints]
        return []
    monkeypatch.setattr(idor, "run", fake_run)
    ufile = tmp_path / "u.txt"
    ufile.write_text(TARGET + "/a?id=1\nhttps://evil.com/x\n")
    findings, st = ecosystem.run_access_checks(str(ufile), _cfg(), str(tmp_path))
    assert seen["urls"] == [TARGET + "/a?id=1"]        # out-of-scope never scanned
    assert st.status == "ok" and findings == []
    assert any(n.startswith("run summary:") for n in st.notes)


def test_access_checks_skips_with_no_endpoints(tmp_path):
    ufile = tmp_path / "u.txt"
    ufile.write_text("https://evil.com/x\n")
    findings, st = ecosystem.run_access_checks(str(ufile), _cfg(), str(tmp_path))
    assert st.status == "skipped" and findings == []


# --------------------------------------------------------- AI summary

FINDINGS = [
    {"source": "nuclei", "severity": "high", "name": "Reflected XSS",
     "url": "https://ginandjuice.shop/c?token=SECRETVALUE1", "template": "x"},
    {"source": "logichound", "severity": "critical", "type": "idor",
     "url": "https://ginandjuice.shop/o?id=2", "param": "id"},
]


def test_ai_summary_falls_back_when_client_raises():
    def post(*a, **k):
        raise ConnectionError("down")
    env = {"LOGICHOUND_LLM_BASE_URL": "http://localhost:11434/v1"}
    text, mode, note = ecosystem.run_ai_summary(FINDINGS, {}, env=env, post=post)
    assert mode == "heuristic"
    assert "unreachable" in note and "ConnectionError" in note
    assert "2 finding(s)" in text and "CRITICAL" in text


def test_ai_summary_fallback_on_http_error():
    class R:
        status_code = 500
    env = {"LOGICHOUND_LLM_BASE_URL": "http://localhost:11434/v1"}
    _t, mode, note = ecosystem.run_ai_summary(FINDINGS, {}, env=env,
                                              post=lambda *a, **k: R())
    assert mode == "heuristic" and "RuntimeError" in note


def test_ai_summary_without_endpoint_is_heuristic():
    text, mode, note = ecosystem.run_ai_summary(FINDINGS, {}, env={})
    assert mode == "heuristic" and "No LLM endpoint configured" in note


def test_ai_summary_rejects_cleartext_remote_endpoint():
    env = {"LOGICHOUND_LLM_BASE_URL": "http://example.com/v1",
           "LOGICHOUND_LLM_API_KEY": "k"}
    _t, mode, note = ecosystem.run_ai_summary(
        FINDINGS, {}, env=env, post=lambda *a, **k: pytest.fail("posted"))
    assert mode == "heuristic" and "refused" in note


def test_ai_summary_uses_llm_and_redacts_payload():
    sent = {}

    class R:
        status_code = 200

        def json(self):
            return {"choices": [{"message": {"content": "Look at the IDOR first."}}]}

    def post(url, headers, body, timeout):
        sent.update(url=url, body=body, timeout=timeout)
        return R()
    env = {"LOGICHOUND_LLM_BASE_URL": "http://localhost:11434/v1",
           "LOGICHOUND_LLM_MODEL": "qwen2.5:14b"}
    text, mode, note = ecosystem.run_ai_summary(FINDINGS, {}, env=env, post=post)
    assert mode == "llm" and text == "Look at the IDOR first."
    assert sent["url"] == "http://localhost:11434/v1/chat/completions"
    assert sent["body"]["model"] == "qwen2.5:14b"
    assert sent["timeout"] == 300.0
    assert "SECRETVALUE1" not in json.dumps(sent["body"])

    sent.clear()
    env = dict(env, LOGICHOUND_LLM_TIMEOUT="480")
    ecosystem.run_ai_summary(FINDINGS, {}, env=env, post=post)
    assert sent["timeout"] == 480.0


# ------------------------------------------------------------- report

def test_combined_report_writes_both_files_with_counts(tmp_path):
    res = ecosystem.EcosystemResult(target=TARGET, scope=SCOPE, started="t",
                                    urls=["a", "b", "c"])
    res.nuclei_findings = [{"source": "nuclei", "template": "t1", "name": "n",
                            "severity": "high", "url": TARGET, "matcher": ""}]
    res.access_findings = [{"source": "logichound", "type": "idor",
                                             "severity": "critical", "url": TARGET + "/o",
                                             "param": "id", "note": ""}]
    res.stages = {"crawl": StageResult("crawl", "ok", 3),
                  "templates": StageResult("templates", "ok", 1),
                  "access_checks": StageResult("access_checks", "ok", 1),
                  "ai_summary": StageResult("ai_summary", "skipped", 2)}
    res.summary_text, res.summary_mode = "sum", "heuristic"
    md, js = ecosystem.write_combined_report(res, str(tmp_path))
    assert md.endswith(".md") and js.endswith(".json")
    data = json.load(open(js))
    assert data["counts"] == {"urls": 3, "nuclei_findings": 1,
                              "access_findings": 1, "logic_findings": 0}
    assert data["stages"]["crawl"]["count"] == 3
    text = open(md).read()
    for name in ("crawl", "templates", "access_checks", "ai_summary"):
        assert name in text
    assert "| crawl | ok | 3 |" in text and "| templates | ok | 1 |" in text
    assert "not written (--no-report-draft)" in text
    assert data["report_draft"] == {"path": "", "mode": "none"}

    res.report_draft_path = str(tmp_path / "report_draft_t.md")
    res.report_draft_mode = "template"
    md2, js2 = ecosystem.write_combined_report(res, str(tmp_path), stamp="t")
    text2 = open(md2).read()
    assert res.report_draft_path in text2
    assert json.load(open(js2))["report_draft"]["path"] == res.report_draft_path


# ------------------------------------------------------ pipeline + CLI

def test_one_failing_stage_does_not_abort_others(monkeypatch, tmp_path):
    monkeypatch.setattr(ecosystem.shutil, "which", _which_all)

    def bad_idor(c, e):
        raise RuntimeError("scan exploded")
    monkeypatch.setattr(idor, "run", bad_idor)
    res = ecosystem.run_ecosystem(TARGET, _cfg(), True, str(tmp_path),
                                  runner=_runner(), env={})
    assert res.stages["crawl"].status == "ok"
    assert res.stages["templates"].status == "ok"
    assert res.stages["access_checks"].status == "failed"
    assert res.stages["report"].status == "ok"
    data = json.load(open(res.report_paths[1]))
    assert data["counts"]["nuclei_findings"] == 2
    assert "report" in data["stages"]


def _write_cfg(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("scope:\n  - ginandjuice.shop\nusers:\n  - name: a\n    cookies: {s: x}\n")
    return str(p)


def test_cli_refuses_without_authorized_flag(tmp_path, capsys):
    rc = cli.main(["--config", _write_cfg(tmp_path), "--ecosystem", TARGET,
                   "--ecosystem-dir", str(tmp_path / "o")])
    assert rc == 3
    assert not (tmp_path / "o").exists()


def test_cli_refuses_out_of_scope(tmp_path):
    rc = cli.main(["--config", _write_cfg(tmp_path), "--ecosystem", "https://evil.com",
                   "--i-am-authorized", "--ecosystem-dir", str(tmp_path / "o")])
    assert rc == 4


def test_cli_dry_run_shows_commands_without_running(tmp_path, capsys):
    rc = cli.main(["--config", _write_cfg(tmp_path), "--ecosystem", TARGET,
                   "--i-am-authorized", "--dry-run"])
    out = capsys.readouterr().out
    assert rc == 0 and "katana" in out and "nuclei" in out


def test_cli_invokes_run_ecosystem(monkeypatch, tmp_path):
    seen = {}

    def fake(target, config, authorized, out_dir, **kw):
        seen.update(target=target, authorized=authorized, out_dir=out_dir,
                    scope=config.scope)
        return ecosystem.EcosystemResult(target=target, scope=config.scope, started="t")
    monkeypatch.setattr(ecosystem, "run_ecosystem", fake)
    rc = cli.main(["--config", _write_cfg(tmp_path), "--ecosystem", TARGET,
                   "--i-am-authorized", "--ecosystem-dir", str(tmp_path / "o")])
    assert rc == 0
    assert seen == {"target": TARGET, "authorized": True,
                    "out_dir": str(tmp_path / "o"), "scope": SCOPE}


def test_config_loads_ecosystem_block(tmp_path):
    from logichound.config import load_config
    p = tmp_path / "c.yaml"
    p.write_text("scope: [ginandjuice.shop]\nusers:\n  - name: a\n"
                 "ecosystem:\n  katana_bin: /opt/katana\n")
    assert load_config(str(p)).ecosystem == {"katana_bin": "/opt/katana"}


# ------------------------------------------- Layer 1: nuclei profiles

def test_nuclei_default_profile_is_fast_and_narrow():
    # No ecosystem config -> default "fast" profile: critical,high @ 10 rps.
    cmd = ecosystem.nuclei_command("/bin/nuclei", "u.txt", "o.jsonl", _cfg())
    assert cmd[cmd.index("-severity") + 1] == "critical,high"
    assert cmd[cmd.index("-rl") + 1] == "10"
    assert "-tags" not in cmd


def test_nuclei_balanced_profile_matches_old_default():
    cfg = _cfg(ecosystem={"nuclei_profile": "balanced"})
    cmd = ecosystem.nuclei_command("/bin/nuclei", "u.txt", "o.jsonl", cfg)
    assert cmd[cmd.index("-severity") + 1] == "critical,high,medium"
    assert cmd[cmd.index("-rl") + 1] == "2"


def test_nuclei_thorough_profile():
    cfg = _cfg(ecosystem={"nuclei_profile": "thorough"})
    cmd = ecosystem.nuclei_command("/bin/nuclei", "u.txt", "o.jsonl", cfg)
    assert cmd[cmd.index("-severity") + 1] == "critical,high,medium,low"


def test_nuclei_unknown_profile_falls_back_to_fast():
    cfg = _cfg(ecosystem={"nuclei_profile": "bogus"})
    eff = ecosystem.resolve_nuclei_profile(cfg)
    assert eff["profile"] == "fast" and eff["severity"] == "critical,high"


def test_nuclei_explicit_overrides_win_over_profile():
    cfg = _cfg(ecosystem={"nuclei_profile": "fast", "nuclei_severity": "low",
                          "nuclei_tags": "cve", "nuclei_rate_limit": 3})
    cmd = ecosystem.nuclei_command("/bin/nuclei", "u.txt", "o.jsonl", cfg)
    assert cmd[cmd.index("-severity") + 1] == "low"
    assert cmd[cmd.index("-tags") + 1] == "cve"
    assert cmd[cmd.index("-rl") + 1] == "3"


def test_nuclei_rate_limit_none_uses_profile_rate_not_global():
    # global rate_limit is 2.0, but the fast profile raises nuclei to 10.
    eff = ecosystem.resolve_nuclei_profile(_cfg())
    assert eff["rate_limit"] == 10


# ----------------------------------- Layer 1: differential identity in report

def test_access_findings_surface_replay_identity(tmp_path, monkeypatch):
    # Build a real diff.Finding with a CONFIRMED user-B replay and let the whole
    # access-check pipeline (ingest -> triage -> finding dicts) run on it.
    from logichound.diff import Finding as DiffFinding, ReplayResult, Verdict

    df = DiffFinding(url="https://ginandjuice.shop/orders?id=2", method="GET",
                     baseline_user="admin", baseline_status=200, baseline_length=100)
    df.replays.append(ReplayResult(user="userB", status=200, length=100,
                                   similarity=0.99, verdict=Verdict.CONFIRMED))
    monkeypatch.setattr(idor, "run", lambda c, e: [df])
    ufile = tmp_path / "u.txt"
    ufile.write_text(TARGET + "/orders?id=2\n")
    findings, st = ecosystem.run_access_checks(str(ufile), _cfg(), str(tmp_path))
    assert findings and findings[0]["identity"] == "userB"
    # and it appears in the combined markdown report
    res = ecosystem.EcosystemResult(target=TARGET, scope=SCOPE, started="t")
    res.access_findings = findings
    md, _js = ecosystem.write_combined_report(res, str(tmp_path))
    assert "as `userB`" in open(md).read()


# ------------------------------------ Layer 1: CLI session injection

def _write_session_file(tmp_path, name, body):
    p = tmp_path / name
    p.write_text(body)
    return str(p)


def test_cli_injects_sessions_into_config(monkeypatch, tmp_path, capsys):
    seen = {}

    def fake(target, config, authorized, out_dir, **kw):
        seen["users"] = [u.name for u in config.users]
        seen["auth"] = config.auth
        return ecosystem.EcosystemResult(target=target, scope=config.scope, started="t")
    monkeypatch.setattr(ecosystem, "run_ecosystem", fake)
    a = _write_session_file(tmp_path, "a.txt", "Cookie: session=SECRET_A\n")
    b = _write_session_file(tmp_path, "b.json",
                            '{"cookies": {"session": "SECRET_B"}}')
    rc = cli.main(["--config", _write_cfg(tmp_path), "--ecosystem", TARGET,
                   "--i-am-authorized", "--ecosystem-dir", str(tmp_path / "o"),
                   "--session-a", a, "--session-b", b,
                   "--session-a-name", "admin", "--session-b-name", "wiener"])
    assert rc == 0
    assert seen["users"] == ["admin", "wiener"]   # A baseline, B second
    assert seen["auth"] is None                    # CLI sessions override auth:
    out = capsys.readouterr().out
    assert "admin" in out and "wiener" in out
    assert "A-vs-B differential ON" in out
    # secret cookie VALUES never printed
    assert "SECRET_A" not in out and "SECRET_B" not in out


def test_cli_session_b_without_a_is_error(monkeypatch, tmp_path, capsys):
    b = _write_session_file(tmp_path, "b.txt", "s=1\n")
    rc = cli.main(["--config", _write_cfg(tmp_path), "--ecosystem", TARGET,
                   "--i-am-authorized", "--session-b", b])
    assert rc == 2
    assert "without --session-a" in capsys.readouterr().err


def test_cli_refuses_session_under_secrets_folder(monkeypatch, tmp_path, capsys):
    sd = tmp_path / "secrets"
    sd.mkdir()
    a = _write_session_file(sd, "a.txt", "s=1\n")
    rc = cli.main(["--config", _write_cfg(tmp_path), "--ecosystem", TARGET,
                   "--i-am-authorized", "--session-a", a])
    assert rc == 2
    assert "secrets" in capsys.readouterr().err


def test_cli_nuclei_flags_override_profile(monkeypatch, tmp_path):
    captured = {}

    def fake(target, config, authorized, out_dir, **kw):
        captured["eff"] = ecosystem.resolve_nuclei_profile(config)
        return ecosystem.EcosystemResult(target=target, scope=config.scope, started="t")
    monkeypatch.setattr(ecosystem, "run_ecosystem", fake)
    rc = cli.main(["--config", _write_cfg(tmp_path), "--ecosystem", TARGET,
                   "--i-am-authorized", "--ecosystem-dir", str(tmp_path / "o"),
                   "--nuclei-profile", "balanced", "--nuclei-severity", "critical",
                   "--nuclei-rps", "7"])
    assert rc == 0
    assert captured["eff"]["severity"] == "critical"   # explicit wins
    assert captured["eff"]["rate_limit"] == 7


# ---- routine-hardening: implicit lab config, fast timeouts, time budget ----


def test_lab_config_only_for_known_labs():
    from logichound.config import lab_config
    assert lab_config("https://ginandjuice.shop").scope == ["ginandjuice.shop"]
    assert lab_config("ginandjuice.shop").users  # baseline identity present
    assert lab_config("https://www.facebook.com") is None
    assert lab_config("https://login.microsoftonline.com") is None
    assert lab_config("") is None


def test_stage_timeout_fast_default_and_explicit_override():
    from logichound.config import Config
    assert ecosystem.stage_timeout(Config(scope=["a.com"]), "nuclei") == 360
    assert ecosystem.stage_timeout(Config(scope=["a.com"]), "katana") == 120
    c = Config(scope=["a.com"], ecosystem={"nuclei_timeout": 42})
    assert ecosystem.stage_timeout(c, "nuclei") == 42
    c = Config(scope=["a.com"], ecosystem={"nuclei_profile": "balanced"})
    assert ecosystem.stage_timeout(c, "nuclei") == 900


def test_budget_runner_clips_and_skips():
    seen = []

    def inner(cmd, timeout):
        seen.append(timeout)
        return 0, "", ""
    run = ecosystem._budget_runner(inner, 100)
    run(["x"], 360)
    assert seen[0] <= 100
    exhausted = ecosystem._budget_runner(inner, 1)
    rc, _o, err = exhausted(["x"], 60)
    assert rc == -9 and "budget" in err and len(seen) == 1
    assert ecosystem._budget_runner(inner, None) is inner


def test_cli_ecosystem_without_config_lab_ok_and_non_lab_refused(tmp_path, monkeypatch, capsys):
    from logichound import cli
    monkeypatch.chdir(tmp_path)           # no ./config.yaml here
    rc = cli.main(["--ecosystem", "https://ginandjuice.shop", "--i-am-authorized",
                   "--nuclei-profile", "fast", "--dry-run"])
    assert rc == 0
    rc = cli.main(["--ecosystem", "https://www.facebook.com", "--i-am-authorized", "--dry-run"])
    assert rc == 2
    assert cli.main(["--preflight", "--ecosystem", "https://ginandjuice.shop"]) == 0
    assert "PREFLIGHT" in capsys.readouterr().out
