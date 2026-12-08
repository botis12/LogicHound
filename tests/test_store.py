"""Tests for the SQLite state store (no network)."""
from __future__ import annotations

import os
import sqlite3
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logichound import cli, store
from logichound.diff import Finding as IdorFinding, ReplayResult, Verdict
from logichound.ingest import Finding


def _f(url, typ="idor", param="", template="replay:userB", sev="high", fid="x"):
    return Finding(id=fid, source="logichound", url=url, type=typ,
                   severity_raw=sev, evidence="e", param=param, template=template)


A = _f("https://ginandjuice.shop/api/orders?id=1")
B = _f("https://ginandjuice.shop/api/users?id=7", template="replay:unauth")


def test_schema_autocreates(tmp_path):
    db = tmp_path / "sub" / "state.db"
    with store.open(str(db)) as st:
        assert st.list_findings() == []
        assert st.run_count() == 0
    con = sqlite3.connect(str(db))
    tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    con.close()
    assert {"meta", "findings", "runs"} <= tables


def test_fresh_db_all_new_then_none_new(tmp_path):
    db = str(tmp_path / "s.db")
    with store.open(db) as st:
        r1 = st.record_run([A, B])
        assert len(r1.new) == 2 and r1.seen == []
    with store.open(db) as st:  # reopen: persisted
        r2 = st.record_run([A, B])
        assert r2.new == [] and len(r2.seen) == 2
        known = st.list_findings()
        assert len(known) == 2
        assert all(k.run_count == 2 for k in known)
        assert st.run_count() == 2


def test_added_finding_detected(tmp_path):
    db = str(tmp_path / "s.db")
    with store.open(db) as st:
        st.record_run([A])
        r = st.record_run([A, B])
        assert r.new == [store.fingerprint(B)]
        assert store.filter_new([A, B], r) == [B]


def test_fingerprint_stability():
    # query values, severity, evidence, id do not matter
    a2 = _f("https://GINANDJUICE.shop/api/orders?id=999", sev="low", fid="other")
    assert store.fingerprint(A) == store.fingerprint(a2)
    # different identity / type / path do matter
    assert store.fingerprint(A) != store.fingerprint(_f(A.url, template="replay:unauth"))
    assert store.fingerprint(A) != store.fingerprint(_f(A.url, typ="sqli"))
    assert store.fingerprint(A) != store.fingerprint(_f("https://ginandjuice.shop/api/x?id=1"))


def test_duplicates_within_run_collapse(tmp_path):
    with store.open(str(tmp_path / "s.db")) as st:
        r = st.record_run([A, A, A])
        assert len(r.new) == 1


def _idor(url, user="userB"):
    return IdorFinding(url=url, method="GET", baseline_user="userA",
                       baseline_status=200, baseline_length=100,
                       replays=[ReplayResult(user=user, status=200, length=100,
                                             similarity=0.99, verdict=Verdict.CONFIRMED)])


def _args(db, new_only=False, no_state=False):
    return SimpleNamespace(state=db, no_state=no_state, new_only=new_only)


def test_apply_state_new_only_filters(tmp_path, capsys):
    db = str(tmp_path / "s.db")
    e1 = _idor("https://ginandjuice.shop/a?id=1")
    e2 = _idor("https://ginandjuice.shop/b?id=2")
    # first run without --new-only: everything reported, DB updated
    assert cli.apply_state([e1], _args(db)) == [e1]
    # second run with --new-only: only the newly appearing endpoint
    assert cli.apply_state([e1, e2], _args(db, new_only=True)) == [e2]
    # third identical run: nothing new
    assert cli.apply_state([e1, e2], _args(db, new_only=True)) == []
    # without --new-only all are still reported
    assert cli.apply_state([e1, e2], _args(db)) == [e1, e2]


def test_no_state_leaves_no_db(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    e1 = _idor("https://ginandjuice.shop/a?id=1")
    assert cli.apply_state([e1], _args(None, no_state=True)) == [e1]
    assert not os.path.exists(tmp_path / store.DEFAULT_DB_PATH)


def test_cli_flag_conflicts():
    with pytest.raises(SystemExit):
        cli.main(["--no-state", "--new-only", "--config", "c", "--urls", "u"])
    with pytest.raises(SystemExit):
        cli.main(["--triage", "x", "--new-only", "--i-am-authorized"])


def test_help_lists_flags(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    out = capsys.readouterr().out
    for flag in ("--state", "--no-state", "--new-only", "--i-am-authorized"):
        assert flag in out
