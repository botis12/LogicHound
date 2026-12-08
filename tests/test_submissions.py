"""Tests for bug-bounty submission drafts (offline, no network)."""
from __future__ import annotations

import os
import socket
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logichound import cli, submissions, triage as triage_mod
from logichound.ingest import Finding

SECRET = "SuperSecretSessionValue12345"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk"

SECTIONS = ["## Summary", "## Affected asset", "## Severity suggestion",
            "## Steps to reproduce", "## Impact", "## Supporting evidence",
            "## Suggested remediation"]


def _idor(url="https://ginandjuice.shop/api/orders?id=1&token=" + SECRET,
          user="userB"):
    return Finding(
        id="idor-abc123", source="logichound", url=url, type="idor",
        severity_raw="",
        evidence=(f"Replay as '{user}' returned HTTP 200 (len 512) with body "
                  "similarity 0.998 to the baseline user 'userA' "
                  "(baseline HTTP 200, len 510)"),
        request=f"GET {url} (as {user})",
        response_snippet="status=200 length=512",
        param="id,token", template=f"replay:{user}")


def _sqli():
    return Finding(
        id="sqlmap-1", source="sqlmap", url="https://ginandjuice.shop/catalog?id=3",
        type="sqli", severity_raw="",
        evidence="sqlmap confirmed injection in GET parameter 'id' (boolean-based blind)",
        request="GET https://ginandjuice.shop/catalog?id=3 param=id",
        param="id", template="boolean-based blind")


def _info():
    return Finding(id="n-1", source="nuclei", url="https://ginandjuice.shop/",
                   type="info", severity_raw="info", evidence="tech detect")


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket.socket, "connect", boom)


def test_all_sections_present(tmp_path):
    paths = submissions.write_submissions([_idor(), _sqli()], out_dir=str(tmp_path))
    assert len(paths) == 2
    for p in paths:
        text = open(p, encoding="utf-8").read()
        assert text.startswith("# ")
        for sec in SECTIONS:
            assert sec in text, (p, sec)
        assert "DRAFT" in text
        assert "ginandjuice.shop" in text


def test_filename_pattern_and_order(tmp_path):
    q = _sqli()
    q.template = "UNION query"          # heuristic: union-based -> critical
    paths = submissions.write_submissions([_idor(), q], out_dir=str(tmp_path))
    names = [os.path.basename(p) for p in paths]
    # SQLi (critical) sorts before IDOR (high)
    assert names[0].startswith("critical_sqli-")
    assert names[1].startswith("high_idor-")
    for n in names:
        assert n.endswith(".md")
        sev, rest = n.split("_", 1)
        assert sev in ("critical", "high")
        # ..._<YYYYmmdd>_<HHMMSS>.md
        assert rest.rsplit(".", 1)[0].split("_")[-2].isdigit()


def test_idor_steps_use_recorded_request_only(tmp_path):
    (p,) = submissions.write_submissions([_idor()], out_dir=str(tmp_path))
    text = open(p, encoding="utf-8").read()
    assert "`GET https://ginandjuice.shop/api/orders?id=1" in text
    assert "userA" in text and "userB" in text
    assert "0.998" in text and "HTTP 200" in text
    # nothing invented: no payload / body suggestions
    for bad in ("POST", "DELETE", "PUT", "-d '", "--data", "curl "):
        assert bad not in text


def test_secrets_redacted_everywhere(tmp_path):
    f = _idor()
    f.evidence += f" Authorization: Bearer {JWT} cookie: session={SECRET}"
    f.response_snippet = f"Set-Cookie: sid={SECRET}\npassword=hunter2hunter2 {JWT}"
    paths = submissions.write_submissions(
        [f], out_dir=str(tmp_path), secrets=[SECRET, "hunter2hunter2"])
    text = open(paths[0], encoding="utf-8").read()
    assert SECRET not in text
    assert JWT not in text
    assert "hunter2hunter2" not in text
    assert "REDACTED" in text


def test_explicit_secret_in_free_text_redacted(tmp_path):
    f = _sqli()
    f.evidence = f"found value {SECRET}-plain in page"
    paths = submissions.write_submissions([f], out_dir=str(tmp_path), secrets=[SECRET])
    assert SECRET not in open(paths[0], encoding="utf-8").read()


def test_empty_findings_write_nothing(tmp_path):
    out = tmp_path / "subs"
    assert submissions.write_submissions([], out_dir=str(out)) == []
    assert not out.exists()
    # only info-level / false positives -> nothing either
    assert submissions.write_submissions([_info()], out_dir=str(out)) == []
    assert not out.exists()


def test_combined_single_file(tmp_path):
    paths = submissions.write_submissions([_idor(), _sqli()], out_dir=str(tmp_path),
                                          combined=True, secrets=[SECRET])
    assert len(paths) == 1
    text = open(paths[0], encoding="utf-8").read()
    assert os.path.basename(paths[0]).startswith("submissions_combined_")
    assert text.count("## Steps to reproduce") == 2
    assert "DRAFT 1 of 2" in text and "DRAFT 2 of 2" in text
    assert SECRET not in text


def test_uses_given_triage_scores(tmp_path):
    res = triage_mod.triage([_idor()], use_llm=False)
    res.items[0].severity = "critical"
    res.items[0].confidence = 0.91
    res.items[0].justification = "exposes order data"
    (p,) = submissions.write_submissions(triage=res, out_dir=str(tmp_path))
    assert os.path.basename(p).startswith("critical_")
    text = open(p, encoding="utf-8").read()
    assert "Critical" in text and "P1" in text and "0.91" in text
    assert "exposes order data" in text


def test_duplicate_names_do_not_overwrite(tmp_path):
    a, b = _idor(), _idor(user="unauth")
    b.id = "idor-other"
    # same URL path + same severity -> same stem; must get distinct files
    paths = submissions.write_submissions([a, b], out_dir=str(tmp_path))
    assert len(set(paths)) == len(paths)
    assert len(os.listdir(tmp_path)) == len(paths)


def test_help_lists_flags(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    out = capsys.readouterr().out
    assert "--submissions" in out
    assert "--submissions-dir" in out
    assert "--submissions-combined" in out


def test_cli_triage_mode_writes_drafts(tmp_path, capsys):
    import json
    fdir = tmp_path / "findings"
    fdir.mkdir()
    rec = [{"url": "https://ginandjuice.shop/api/orders?id=1", "method": "GET",
            "baseline_user": "userA", "baseline_status": 200, "baseline_length": 510,
            "replays": [{"user": "userB", "status": 200, "length": 512,
                         "similarity": 0.99, "verdict": "CONFIRMED"}]}]
    (fdir / "logichound_findings_1.json").write_text(json.dumps(rec))
    subs = tmp_path / "subs"
    rc = cli.main(["--triage", str(fdir), "--i-am-authorized", "--no-llm",
                   "--out", str(tmp_path / "rep"), "--submissions",
                   "--submissions-dir", str(subs)])
    assert rc == 0
    files = os.listdir(subs)
    assert len(files) == 1 and files[0].startswith("high_idor-")


def test_cli_requires_authorization(tmp_path, capsys):
    rc = cli.main(["--triage", str(tmp_path), "--submissions"])
    assert rc == 3
    assert not (tmp_path / "submissions").exists()


def test_cli_triage_empty_dir_clear_note(tmp_path, capsys):
    subs = tmp_path / "subs"
    rc = cli.main(["--triage", str(tmp_path), "--i-am-authorized", "--no-llm",
                   "--out", str(tmp_path / "rep"), "--submissions",
                   "--submissions-dir", str(subs)])
    assert rc == 0
    assert "nothing written" in capsys.readouterr().out
    assert not subs.exists()


def test_redaction_keeps_markdown_intact(tmp_path):
    (p,) = submissions.write_submissions([_idor()], out_dir=str(tmp_path))
    text = open(p, encoding="utf-8").read()
    assert SECRET not in text
    assert "`https://ginandjuice.shop/api/orders?id=1&token=[REDACTED]`" in text
    assert "[REDACTED]]" not in text and "[REDACTED][REDACTED]" not in text
    assert text.count("`") % 2 == 0          # no code span was swallowed
