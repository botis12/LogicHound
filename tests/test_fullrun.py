"""Tests for the --full pipeline + run summary (no network)."""
from __future__ import annotations

import os
import socket
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logichound import cli, fullrun, idor, store, triage
from logichound.diff import Finding as IdorFinding, ReplayResult, Verdict
from logichound.ingest import Finding

SCOPE = ["ginandjuice.shop"]


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network access attempted in test")
    monkeypatch.setattr(socket.socket, "connect", boom)


def _f(url, typ="idor", sev="", param="id", template="replay:bob", fid=None):
    return Finding(id=fid or url, source="logichound", url=url, type=typ,
                   severity_raw=sev, evidence=f"evidence for {url}",
                   param=param, template=template)


IDOR = _f("https://ginandjuice.shop/api/orders?id=1")                 # high
SQLI = _f("https://ginandjuice.shop/item?q=1", typ="sqli", param="q",
          template="nuclei-sqli", sev="critical")                      # critical
XSS = _f("https://ginandjuice.shop/s?x=1", typ="xss", param="x",
         template="nuclei-xss", sev="medium")                          # medium
TOKEN_URL = _f("https://ginandjuice.shop/api/me?id=2&token=SUPERSECRET123")


def test_summary_lists_new_high_critical(tmp_path):
    fps = [store.fingerprint(x) for x in (IDOR, SQLI, XSS)]
    s = fullrun.build_summary([IDOR, SQLI, XSS], fps, scope=SCOPE,
                              endpoints_scanned=7, ts="2026-12-02T07:00:00")
    assert s.findings_total == 3 and s.new_findings == 3
    assert s.new_high_critical == 2                       # medium XSS excluded
    assert [i.severity for i in s.items] == ["critical", "high"]
    paths = fullrun.write_summary(s, str(tmp_path))
    assert os.path.basename(paths[0]).startswith("summary_")
    assert paths[0].endswith(".txt") and paths[1].endswith(".md")
    txt = open(paths[0], encoding="utf-8").read()
    for needle in ("2026-12-02T07:00:00", "ginandjuice.shop", "Endpoints scanned   : 7",
                   "Findings total      : 3", "New findings        : 3",
                   "New high/critical   : 2", "[CRITICAL] sqli", "[HIGH] idor",
                   "param: q", "param: id"):
        assert needle in txt
    assert "xss" not in txt.split("New high/critical   :")[1]
    assert "No new high/critical" not in txt


def test_summary_none_new(tmp_path):
    # all findings already seen -> none new -> clear "none" message
    s = fullrun.build_summary([IDOR, SQLI], [], scope=SCOPE, endpoints_scanned=3)
    assert s.new_findings == 0 and s.new_high_critical == 0
    paths = fullrun.write_summary(s, str(tmp_path))
    txt = open(paths[0], encoding="utf-8").read()
    assert "No new high/critical findings this run." in txt
    assert "Findings total      : 2" in txt
    md = open(paths[1], encoding="utf-8").read()
    assert "No new high/critical findings this run." in md


def test_summary_only_new_ones_listed():
    s = fullrun.build_summary([IDOR, SQLI], [store.fingerprint(IDOR)],
                              scope=SCOPE, endpoints_scanned=2)
    assert [i.type for i in s.items] == ["idor"]


def test_summary_uses_triage_and_drops_fps():
    tr = triage.triage([IDOR, SQLI], use_llm=False)
    for it in tr.items:
        if it.finding.type == "sqli":
            it.is_true_positive = False
    s = fullrun.build_summary([IDOR, SQLI], None, scope=SCOPE,
                              endpoints_scanned=2, triage_result=tr)
    assert [i.type for i in s.items] == ["idor"]
    assert s.triage_mode == "heuristic"


def test_summary_redacts_secret_query_values():
    s = fullrun.build_summary([TOKEN_URL], None, scope=SCOPE, endpoints_scanned=1)
    out = fullrun.render_text(s)
    assert "SUPERSECRET123" not in out and "[REDACTED]" in out


def test_summary_no_overwrite(tmp_path):
    s = fullrun.build_summary([], [], scope=SCOPE, endpoints_scanned=0)
    a = fullrun.write_summary(s, str(tmp_path), markdown=False)
    b = fullrun.write_summary(s, str(tmp_path), markdown=False)
    assert a != b and all(os.path.exists(p) for p in a + b)


# ------------------------------------------------------------------ CLI

CFG = ("scope: [ginandjuice.shop]\nrate_limit: 5\nusers:\n"
       "  - {name: alice, cookies: {s: a}}\n  - {name: bob, cookies: {s: b}}\n")


def _fake_run(urls):
    def run(config, eps, **k):
        return [IdorFinding(url=u, method="GET", baseline_user="alice",
                            baseline_status=200, baseline_length=9,
                            replays=[ReplayResult("bob", 200, 9, 0.99, Verdict.CONFIRMED)])
                for u in urls]
    return run


def _setup(tmp_path):
    (tmp_path / "config.yaml").write_text(CFG, encoding="utf-8")
    (tmp_path / "urls.txt").write_text(
        "https://ginandjuice.shop/a?id=1\nhttps://ginandjuice.shop/b?id=2\n"
        "https://evil.example/c?id=3\n", encoding="utf-8")
    return ["--config", str(tmp_path / "config.yaml"),
            "--urls", str(tmp_path / "urls.txt"), "--i-am-authorized",
            "--state", str(tmp_path / "state.db"), "--out", str(tmp_path / "out"),
            "--full", "--no-llm"]


def _summaries(d):
    return sorted(n for n in os.listdir(d) if n.startswith("summary_") and n.endswith(".txt"))


def test_cli_full_chain_offline(tmp_path, monkeypatch, capsys):
    args = _setup(tmp_path)
    out = tmp_path / "out"
    calls = []

    def run1(config, eps, **k):
        calls.append([e.url for e in eps])
        return _fake_run(["https://ginandjuice.shop/a?id=1"])(config, eps)
    monkeypatch.setattr(idor, "run", run1)
    assert cli.main(args + ["--submissions", "--submissions-dir",
                            str(tmp_path / "subs"), "--logic-probe"]) == 0
    assert calls and all("evil.example" not in u for u in calls[0])   # scope guard
    names = os.listdir(out)
    assert any(n.startswith("logichound_triage_") for n in names)       # triage on
    assert any(n.startswith("logic_probes_") for n in names)            # logic probe
    assert os.listdir(tmp_path / "subs")                                # submissions
    assert os.path.exists(tmp_path / "state.db")                        # state on
    s1 = _summaries(out)
    assert len(s1) == 1
    txt = (out / s1[0]).read_text(encoding="utf-8")
    assert "New high/critical   : 1" in txt and "[HIGH] idor" in txt
    assert "Endpoints scanned   : 2" in txt

    # second run: same finding (seen) + one new one
    monkeypatch.setattr(idor, "run", _fake_run(["https://ginandjuice.shop/a?id=1",
                                                "https://ginandjuice.shop/b?id=2"]))
    assert cli.main(args) == 0
    s2 = [n for n in _summaries(out) if n not in s1]
    txt = (out / s2[0]).read_text(encoding="utf-8")
    assert "Findings total      : 2" in txt and "New findings        : 1" in txt
    assert "/b?id=2" in txt and "/a?id=1" not in txt

    # third run: nothing new -> summary still written and says so
    assert cli.main(args) == 0
    s3 = [n for n in _summaries(out) if n not in s1 + s2]
    assert len(s3) == 1
    assert "No new high/critical findings this run." in (out / s3[0]).read_text(encoding="utf-8")


def test_cli_full_requires_authorization(tmp_path, monkeypatch):
    args = [a for a in _setup(tmp_path) if a != "--i-am-authorized"]
    monkeypatch.setattr(idor, "run", lambda *a, **k: pytest.fail("scan ran"))
    assert cli.main(args) == 3
    assert not (tmp_path / "out").exists()


def test_cli_full_dry_run_writes_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(idor, "run", lambda *a, **k: pytest.fail("scan ran"))
    assert cli.main(_setup(tmp_path) + ["--dry-run"]) == 0
    assert not (tmp_path / "out").exists()
    assert "--full" in capsys.readouterr().out


def test_cli_full_flag_conflicts():
    with pytest.raises(SystemExit):
        cli.main(["--full", "--no-state", "--config", "c", "--urls", "u"])
    with pytest.raises(SystemExit):
        cli.main(["--full", "--triage", "x", "--i-am-authorized"])


def test_individual_flags_still_independent(tmp_path, monkeypatch):
    args = [a for a in _setup(tmp_path) if a != "--full"]
    monkeypatch.setattr(idor, "run", _fake_run(["https://ginandjuice.shop/a?id=1"]))
    assert cli.main(args) == 0
    names = os.listdir(tmp_path / "out")
    assert not any(n.startswith("summary_") for n in names)
    assert not any(n.startswith("logichound_triage_") for n in names)


def test_help_lists_full(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    out = capsys.readouterr().out
    assert "--full" in out and "--summary-dir" in out
