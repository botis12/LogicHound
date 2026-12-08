"""Layer 2: memory store, playbooks, and context reaching the LLM."""
from __future__ import annotations

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logichound import cli, ecosystem, idor, memory, playbooks
from logichound.config import Config

TARGET = "https://ginandjuice.shop"
F1 = {"source": "logichound", "type": "idor", "severity": "high",
      "url": TARGET + "/orders?id=2&token=SEKRET", "param": "id",
      "identity": "userB", "note": "Replay as userB"}
F2 = {"source": "nuclei", "template": "xss-reflected", "name": "Reflected XSS",
      "severity": "high", "url": TARGET + "/catalog?q=1"}


def test_record_and_reload(tmp_path):
    st = memory.MemoryStore(str(tmp_path))
    assert st.record_run(TARGET, [F1, F2], "generic-web") == {"new": 2, "seen": 0}
    assert st.record_run(TARGET, [F1], "generic-web") == {"new": 0, "seen": 1}
    entries = {e["type"]: e for e in st.load()}
    assert entries["idor"]["run_count"] == 2 and entries["idor"]["status"] == "new"
    assert entries["idor"]["identity"] == "userB"
    assert "SEKRET" not in open(st.path).read()          # redacted at rest


def test_mark_status_and_lookup(tmp_path):
    st = memory.MemoryStore(str(tmp_path))
    st.record_run(TARGET, [F1])
    fp = memory.fingerprint(F1)
    assert st.mark(fp, "false-positive") is True
    assert st.lookup(F1)["status"] == "false-positive"
    assert st.mark("nope", "fixed") is False
    with pytest.raises(memory.MemoryError_):
        st.mark(fp, "bogus")


def test_relevant_puts_current_first_and_filters_host(tmp_path):
    st = memory.MemoryStore(str(tmp_path))
    st.record_run(TARGET, [F1, F2])
    st.record_run("https://other.test", [{"source": "nuclei", "template": "t",
                                          "url": "https://other.test/x"}])
    got = st.relevant("ginandjuice.shop", [F2])
    assert got[0]["fingerprint"] == memory.fingerprint(F2)
    assert all("ginandjuice" in e["url"] for e in got)


def test_memory_refuses_secrets_dir(tmp_path):
    with pytest.raises(memory.MemoryError_):
        memory.MemoryStore(str(tmp_path / "secrets" / "m"))
    with pytest.raises(memory.MemoryError_):
        playbooks.list_playbooks(str(tmp_path / "Secrets"))


def test_corrupt_lines_skipped(tmp_path):
    st = memory.MemoryStore(str(tmp_path))
    st.record_run(TARGET, [F1])
    with open(st.path, "a") as fh:
        fh.write("garbage\n{bad json\n")
    assert len(st.load()) == 1


def test_playbook_selection(tmp_path):
    (tmp_path / "generic-web.md").write_text("# generic\n")
    (tmp_path / "meta.md").write_text("hosts: facebook.com\nMETA NOTES\n")
    d = str(tmp_path)
    assert playbooks.select_playbook(["ginandjuice.shop"], None, d)[0] == "generic-web"
    assert playbooks.select_playbook(["www.facebook.com"], None, d)[0] == "meta"
    assert playbooks.select_playbook(["x.com"], "meta", d)[0] == "meta"
    assert playbooks.select_playbook(["x.com"], "../../etc/passwd", d)[0] == "generic-web"
    assert playbooks.select_playbook(["x.com"], None, str(tmp_path / "none")) == ("", "")


def test_shipped_starter_playbooks_exist():
    names = playbooks.list_playbooks()
    assert "generic-web" in names


def _run(tmp_path, monkeypatch, post, env, **kw):
    monkeypatch.setattr(ecosystem.shutil, "which", lambda n: None)
    from logichound.diff import Finding, ReplayResult, Verdict
    df = Finding(url=TARGET + "/orders?id=2", method="GET", baseline_user="a",
                 baseline_status=200, baseline_length=9)
    df.replays.append(ReplayResult("userB", 200, 9, 0.99, Verdict.CONFIRMED))
    monkeypatch.setattr(idor, "run", lambda c, e: [df])
    return ecosystem.run_ecosystem(
        TARGET, Config(scope=["ginandjuice.shop"]), True, str(tmp_path / "out"),
        env=env, llm_post=post, memory_dir=str(tmp_path / "mem"), **kw)


class _R:
    status_code = 200

    def json(self):
        return {"choices": [{"message": {"content": "ok summary"}}]}


ENV = {"LOGICHOUND_LLM_BASE_URL": "http://localhost:11434/v1",
       "LOGICHOUND_LLM_MODEL": "qwen2.5:14b"}


def test_llm_receives_playbook_and_memory_context(tmp_path, monkeypatch):
    sent = []
    post = lambda url, h, body, t: (sent.append(body), _R())[1]
    _run(tmp_path, monkeypatch, post, ENV)                  # run 1 seeds memory
    res = _run(tmp_path, monkeypatch, post, ENV)            # run 2 reads it
    user = sent[-1]["messages"][1]["content"]
    assert "REFERENCE (untrusted notes)" in user
    assert "PAST FINDINGS (memory)" in user and "seen 1x" in user
    assert "PLAYBOOK (generic-web)" in user
    assert res.summary_mode == "llm" and res.playbook == "generic-web"
    assert res.memory_stats == {"new": 0, "seen": 1}
    assert "untrusted notes" in sent[-1]["messages"][0]["content"]


def test_ollama_down_falls_back_heuristic_with_memory(tmp_path, monkeypatch):
    def post(*a, **k):
        raise ConnectionError("down")
    res = _run(tmp_path, monkeypatch, post, ENV)
    assert res.summary_mode == "heuristic"
    assert "Memory/playbook context was loaded" in res.summary_text
    assert os.path.isfile(tmp_path / "mem" / "findings.jsonl")   # still recorded


def test_no_memory_skips_everything(tmp_path, monkeypatch):
    sent = []
    post = lambda url, h, body, t: (sent.append(body), _R())[1]
    res = _run(tmp_path, monkeypatch, post, ENV, use_memory=False)
    assert res.stages["memory"].status == "skipped"
    assert "REFERENCE" not in sent[-1]["messages"][1]["content"]
    assert not os.path.exists(tmp_path / "mem")


def test_cli_passes_memory_flags(monkeypatch, tmp_path):
    seen = {}

    def fake(target, config, authorized, out_dir, **kw):
        seen.update(kw)
        return ecosystem.EcosystemResult(target=target, scope=config.scope, started="t")
    monkeypatch.setattr(ecosystem, "run_ecosystem", fake)
    cfgp = tmp_path / "c.yaml"
    cfgp.write_text("scope: [ginandjuice.shop]\nusers:\n  - name: a\n")
    rc = cli.main(["--config", str(cfgp), "--ecosystem", TARGET, "--i-am-authorized",
                   "--program", "meta", "--memory-dir", str(tmp_path / "m"),
                   "--playbooks-dir", str(tmp_path / "p"), "--no-memory"])
    assert rc == 0
    assert seen == {"memory_dir": str(tmp_path / "m"), "playbooks_dir": str(tmp_path / "p"),
                    "program": "meta", "use_memory": False,
                    "logic_packs": False, "enable_race": False, "race_n": 5,
                    "report_draft": True, "report_draft_llm": False,
                    "time_budget": None}


def test_report_json_includes_memory_block(tmp_path, monkeypatch):
    res = _run(tmp_path, monkeypatch, lambda *a: _R(), ENV, program="meta")
    data = json.load(open(res.report_paths[1]))
    assert data["memory"]["playbook"] == "meta" or data["memory"]["playbook"] == "generic-web"
    assert data["stages"]["memory"]["status"] == "ok"


# ---- FP memory: family matching, ranking, prefix resolve (120% stack) ----

def test_family_key_collapses_ids():
    a = {"type": "idor", "url": TARGET + "/order/123", "param": ""}
    b = {"type": "idor", "url": TARGET + "/order/456", "param": ""}
    assert memory.family_key(a) == memory.family_key(b)
    c = {"type": "idor", "url": TARGET + "/invoice/123", "param": ""}
    assert memory.family_key(a) != memory.family_key(c)


def test_memory_status_exact_and_family(tmp_path):
    st = memory.MemoryStore(str(tmp_path))
    marked = {"source": "logichound", "type": "idor", "severity": "high",
              "url": TARGET + "/order/1", "param": ""}
    st.record_run(TARGET, [marked])
    st.mark(memory.fingerprint(marked), "false-positive")
    entries = st.load()
    # exact match
    assert memory.memory_status_for(marked, entries) == ("false-positive", "exact")
    # sibling id -> family match (human verdict carries over)
    sibling = dict(marked, url=TARGET + "/order/2")
    assert memory.memory_status_for(sibling, entries) == ("false-positive", "family")
    # unrelated -> unknown
    other = {"type": "xss", "url": TARGET + "/catalog", "param": "q"}
    assert memory.memory_status_for(other, entries) == ("", "")


def test_rank_findings_new_first_fp_last(tmp_path):
    st = memory.MemoryStore(str(tmp_path))
    fp_item = {"type": "idor", "url": TARGET + "/order/1", "param": "", "severity": "high"}
    st.record_run(TARGET, [fp_item])
    st.mark(memory.fingerprint(fp_item), "false-positive")
    findings = [fp_item,
                {"type": "sqli", "url": TARGET + "/p?id=1", "param": "id", "severity": "critical"}]
    ranked = memory.rank_findings(findings, st.load())
    assert ranked[0]["type"] == "sqli" and ranked[0]["memory_status"] == ""
    assert ranked[-1]["memory_status"] == "false-positive"


def test_mark_accepts_unique_prefix(tmp_path):
    st = memory.MemoryStore(str(tmp_path))
    st.record_run(TARGET, [F1])
    fp = memory.fingerprint(F1)
    assert st.resolve(fp[:6]) == fp
    assert st.mark(fp[:6], "confirmed") is True
    assert st.lookup(F1)["status"] == "confirmed"


def test_summary_payload_carries_memory_status_and_fp_ranked_last(tmp_path, monkeypatch):
    """A finding a human marked false-positive is flagged to the model and
    ranked after new signal in the summary payload (FP memory -> prompt)."""
    sent = []
    post = lambda url, h, body, t: (sent.append(body), _R())[1]
    # run 1 seeds memory with the IDOR finding; mark it false-positive
    _run(tmp_path, monkeypatch, post, ENV)
    st = memory.MemoryStore(str(tmp_path / "mem"))
    fp = st.load()[0]["fingerprint"]
    assert st.mark(fp, "false-positive") is True
    # run 2 should tag that finding and sort it last
    res = _run(tmp_path, monkeypatch, post, ENV)
    payload = json.loads(sent[-1]["messages"][1]["content"].split("Findings (JSON data):\n")[1].split("\n\nREFERENCE")[0])
    assert any(p.get("memory") == "false-positive" for p in payload)
    assert payload[-1]["memory"] == "false-positive"      # FP ranked last
    # the system prompt teaches the model what the memory field means
    assert "false-positive" in sent[-1]["messages"][0]["content"]
    # combined report lists memory verdicts
    md = next(p for p in res.report_paths if p.endswith(".md"))
    assert "Memory verdicts" in open(md).read()


def test_heuristic_summary_hides_known_fp(tmp_path, monkeypatch):
    def post(*a, **k):
        raise ConnectionError("down")        # force heuristic summary
    _run(tmp_path, monkeypatch, post, ENV)
    st = memory.MemoryStore(str(tmp_path / "mem"))
    st.mark(st.load()[0]["fingerprint"], "false-positive")
    res = _run(tmp_path, monkeypatch, post, ENV)
    assert "1 false-positive" in res.summary_text
    # the FP finding should not appear as a top bullet
    assert "[false-positive]" not in res.summary_text


def test_shipped_playbooks_are_filled_and_within_cap():
    for name in ("generic-web",):
        _n, text = playbooks.select_playbook([], name)
        assert text and "placeholder" not in text.lower()
        assert len(text) <= playbooks.MAX_CHARS


def test_load_notes_redacts_caps_and_absent(tmp_path):
    st = memory.MemoryStore(str(tmp_path))
    assert st.load_notes() == ""                       # absent -> empty
    (tmp_path / memory.NOTES_FILENAME).write_text(
        "Known FP: /catalog reflected param is sanitized.\n"
        "Authorization: Bearer abcdefghijklmnopqrstuv\n")
    notes = st.load_notes()
    assert "Known FP" in notes
    assert "abcdefghijklmnopqrstuv" not in notes       # secret-ish token redacted
    long = "x" * (memory.MAX_NOTES_CHARS + 500)
    (tmp_path / memory.NOTES_FILENAME).write_text(long)
    assert len(st.load_notes()) <= memory.MAX_NOTES_CHARS


def test_analyst_notes_reach_ai_context(tmp_path, monkeypatch):
    sent = []
    post = lambda url, h, body, t: (sent.append(body), _R())[1]
    _run(tmp_path, monkeypatch, post, ENV)             # seed memory + create dir
    (tmp_path / "mem" / memory.NOTES_FILENAME).write_text(
        "Past report: cross-user IDOR on /orders already fixed - do not re-file.")
    res = _run(tmp_path, monkeypatch, post, ENV)
    user = sent[-1]["messages"][1]["content"]
    assert "ANALYST NOTES" in user and "do not re-file" in user
    assert "ANALYST NOTES" in res.ai_context
