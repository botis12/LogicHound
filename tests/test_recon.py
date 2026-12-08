"""Tests for recon.py - fabricated tool output, NO network, NO real subprocesses."""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logichound import recon
from logichound.config import Config
from logichound.discover import parse_url

SCOPE = ["example.com"]


def _cfg(**kw):
    return Config(scope=list(SCOPE), rate_limit=2.0, **kw)


def _eps():
    return [parse_url("https://example.com/api/users?id=1"),
            parse_url("https://example.com/profile")]


def _arg(cmd, flag):
    return cmd[cmd.index(flag) + 1]


def fake_runner_factory(arjun_data, ffuf_data, calls=None):
    def runner(cmd, timeout):
        if calls is not None:
            calls.append((cmd, timeout))
        if "-oJ" in cmd:
            with open(_arg(cmd, "-oJ"), "w") as fh:
                json.dump(arjun_data, fh)
        elif "-of" in cmd:
            with open(_arg(cmd, "-o"), "w") as fh:
                json.dump(ffuf_data, fh)
        return 0, ""
    return runner


def _which_all(name):
    return f"/usr/bin/{name}"


def test_tools_absent_skips_gracefully(monkeypatch):
    monkeypatch.setattr(recon.shutil, "which", lambda n: None)
    called = []
    res = recon.run_recon(_cfg(), _eps(), runner=lambda c, t: called.append(c) or (0, ""))
    assert called == []
    assert res.added == []
    assert len(res.endpoints) == 2
    assert any("arjun: not found on PATH" in n for n in res.notes)
    assert any("ffuf: not found on PATH" in n for n in res.notes)


def test_parse_and_merge_with_fabricated_output(monkeypatch):
    monkeypatch.setattr(recon.shutil, "which", _which_all)
    arjun = {"https://example.com/api/users": {
        "method": "GET", "params": ["id", "debug", "admin"]}}
    ffuf = {"results": [
        {"url": "https://example.com/admin", "status": 200},
        {"url": "https://example.com/.env", "status": 200},
    ]}
    calls = []
    res = recon.run_recon(_cfg(), _eps(), runner=fake_runner_factory(arjun, ffuf, calls))
    urls = {e.url for e in res.added}
    assert "https://example.com/api/users?id=1&debug=1&admin=1" in urls
    assert "https://example.com/admin" in urls
    assert "https://example.com/.env" in urls
    assert len(res.endpoints) == 2 + len(res.added)
    # merged endpoints carry parsed params
    hidden = [e for e in res.added if "debug" in e.params][0]
    assert set(hidden.params) == {"id", "debug", "admin"}
    # rate limit / timeouts respected
    ffuf_cmd = [c for c, _ in calls if "-of" in c][0]
    assert _arg(ffuf_cmd, "-rate") == "2" and "-maxtime" in ffuf_cmd
    assert all(t > 0 for _, t in calls)


def test_out_of_scope_results_dropped(monkeypatch):
    monkeypatch.setattr(recon.shutil, "which", _which_all)
    arjun = {"https://evil.com/api": {"method": "GET", "params": ["x"]}}
    ffuf = {"results": [
        {"url": "https://evil.com/admin"},
        {"url": "https://example.com.evil.com/admin"},
        {"url": "ftp://example.com/x"},
        {"url": "https://api.example.com/v1"},
    ]}
    res = recon.run_recon(_cfg(), _eps(), runner=fake_runner_factory(arjun, ffuf))
    urls = {e.url for e in res.added}
    assert urls == {"https://api.example.com/v1"}
    assert len(res.dropped_out_of_scope) == 4


def test_duplicates_not_added_and_post_params_not_replayed(monkeypatch):
    monkeypatch.setattr(recon.shutil, "which", _which_all)
    arjun = {"https://example.com/profile": {"method": "POST", "params": ["role"]}}
    ffuf = {"results": [{"url": "https://example.com/profile"},
                        {"url": "https://example.com/api/users?id=1"}]}
    res = recon.run_recon(_cfg(), _eps(), runner=fake_runner_factory(arjun, ffuf))
    assert res.added == []
    assert res.skipped_post_params == {"https://example.com/profile": ["role"]}


def test_only_in_scope_endpoints_fed_to_tools(monkeypatch):
    monkeypatch.setattr(recon.shutil, "which", _which_all)
    calls = []
    eps = _eps() + [parse_url("https://other.org/x")]
    recon.run_recon(_cfg(), eps, runner=fake_runner_factory({}, {"results": []}, calls))
    for cmd, _ in calls:
        assert not any("other.org" in a for a in cmd)


def test_tool_failure_and_garbage_output_never_crash(monkeypatch):
    monkeypatch.setattr(recon.shutil, "which", _which_all)
    res = recon.run_recon(_cfg(), _eps(), runner=lambda c, t: (-9, "timed out after 1s"))
    assert res.added == []
    assert any("no output" in n for n in res.notes)

    def garbage(cmd, t):
        path = _arg(cmd, "-oJ") if "-oJ" in cmd else _arg(cmd, "-o")
        open(path, "w").write("{not json")
        return 0, ""
    res = recon.run_recon(_cfg(), _eps(), runner=garbage)
    assert res.added == []

    def boom(cmd, t):
        raise RuntimeError("boom")
    res = recon.run_recon(_cfg(), _eps(), runner=boom)
    assert any("failed" in n for n in res.notes)


def test_caps_and_max_new_urls(monkeypatch):
    monkeypatch.setattr(recon.shutil, "which", _which_all)
    cfg = _cfg(recon={"max_new_urls": 2, "max_arjun_endpoints": 1})
    ffuf = {"results": [{"url": f"https://example.com/p{i}"} for i in range(10)]}
    calls = []
    res = recon.run_recon(cfg, _eps(), use_arjun=True,
                          runner=fake_runner_factory({}, ffuf, calls))
    assert len(res.added) == 2
    assert sum(1 for c, _ in calls if "-oJ" in c) == 1
    assert any("max_new_urls" in n for n in res.notes)


def test_parse_arjun_alternate_formats(tmp_path):
    p = tmp_path / "a.json"
    p.write_text(json.dumps({"https://example.com/a": {"GET": ["q"], "POST": ["r"]}}))
    assert sorted(recon.parse_arjun_json(str(p))) == [
        ("https://example.com/a", "GET", ["q"]),
        ("https://example.com/a", "POST", ["r"])]
    assert recon.parse_arjun_json(str(tmp_path / "missing.json")) == []


def test_cli_help_and_flag():
    from logichound.cli import build_parser
    args = build_parser().parse_args(["--discover"])
    assert args.discover is True
    assert build_parser().parse_args([]).discover is False
