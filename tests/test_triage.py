"""Tests for ingest + triage + triage_report. NO network: sockets are blocked.

Runs under pytest OR directly: `python tests/test_triage.py`.
"""
import json
import os
import socket
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logichound import ingest, triage, triage_report, cli
from logichound.diff import Finding as IdorFinding, ReplayResult, Verdict


# Hard guarantee: any attempted network connection fails the test.
def _block_network():
    def _no(*a, **k):
        raise AssertionError("network access attempted in a test")
    socket.socket.connect = _no          # type: ignore[assignment]
    socket.create_connection = _no       # type: ignore[assignment]
    socket.getaddrinfo = _no             # type: ignore[assignment]


_block_network()


# ------------------------------------------------------------- fixtures

def _nuclei_line(tid, name, sev, url, tags="", response="", matcher=""):
    return json.dumps({
        "template-id": tid,
        "info": {"name": name, "severity": sev, "tags": tags.split(",") if tags else []},
        "matched-at": url, "matcher-name": matcher,
        "request": f"GET {url}", "response": response,
    })


NUCLEI_LINES = [
    _nuclei_line("generic-sqli", "Generic SQL Injection", "high",
                 "https://t.example/item?id=1", "sqli"),
    # same type+path+param, different value -> duplicate
    _nuclei_line("generic-sqli", "Generic SQL Injection", "high",
                 "https://t.example/item?id=2", "sqli"),
    _nuclei_line("reflected-xss", "Reflected XSS", "medium",
                 "https://t.example/search?q=x", "xss"),
    _nuclei_line("redir", "Open Redirect", "low",
                 "https://t.example/go?next=/", "redirect"),
    _nuclei_line("tech-detect", "Wappalyzer Technology Detection", "info",
                 "https://t.example/", "tech", matcher="nginx"),
    "this is not json",
    "",
    '{"broken": ',
]


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def _idor_records():
    return [{
        "url": "https://t.example/api/user?uid=7", "method": "GET",
        "baseline_user": "alice", "baseline_status": 200, "baseline_length": 120,
        "replays": [
            {"user": "bob", "status": 200, "length": 120, "similarity": 0.99,
             "verdict": "CONFIRMED", "error": None},
            {"user": "unauth", "status": 403, "length": 10, "similarity": 0.1,
             "verdict": "LIKELY_OK", "error": None},
        ],
    }]


SQLMAP_LOG = """sqlmap identified the following injection point(s) with a total of 46 HTTP(s) requests:
---
Parameter: cat (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: cat=1 AND 1=1

    Type: UNION query
    Title: Generic UNION query (NULL) - 3 columns
    Payload: cat=-1 UNION ALL SELECT NULL,NULL,NULL-- -
---
"""


def _fabricate_dir(tmp):
    _write(os.path.join(tmp, "nuclei.jsonl"), "\n".join(NUCLEI_LINES))
    _write(os.path.join(tmp, "logichound_findings_20260101_000000.json"),
           json.dumps(_idor_records()))
    sm = os.path.join(tmp, "sqlmap_out", "t.example")
    _write(os.path.join(sm, "log"), SQLMAP_LOG)
    _write(os.path.join(sm, "target.txt"),
           "https://t.example/shop?cat=1 (GET)\n")
    return tmp


# ---------------------------------------------------------- ingest tests

def test_nuclei_parser_tolerant_and_normalized():
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "n.jsonl")
        _write(p, "\n".join(NUCLEI_LINES))
        fs = ingest.parse_nuclei(p)
    assert len(fs) == 5                       # 3 junk lines skipped
    by_tid = {f.template: f for f in fs if f.url.endswith("id=1")
              or f.template != "generic-sqli"}
    assert by_tid["generic-sqli"].type == ingest.T_SQLI
    assert by_tid["reflected-xss"].type == ingest.T_XSS
    assert by_tid["redir"].type == ingest.T_REDIRECT
    assert by_tid["tech-detect"].type == ingest.T_INFO
    f = fs[0]
    assert f.source == "nuclei" and f.severity_raw == "high"
    assert f.id and f.url and f.evidence and f.request


def test_nuclei_parser_missing_file_and_fields():
    assert ingest.parse_nuclei("/no/such/file.jsonl") == []
    assert ingest.parse_nuclei_obj({}) is None
    f = ingest.parse_nuclei_obj({"template-id": "x", "host": "https://h.example"})
    assert f is not None and f.url == "https://h.example" and f.severity_raw == ""


def test_sqlmap_parser_dir_and_missing():
    with tempfile.TemporaryDirectory() as d:
        _fabricate_dir(d)
        fs = ingest.parse_sqlmap(os.path.join(d, "sqlmap_out"))
    assert len(fs) == 1
    f = fs[0]
    assert f.source == "sqlmap" and f.type == ingest.T_SQLI
    assert f.param == "cat" and f.url == "https://t.example/shop?cat=1"
    assert "UNION" in f.evidence
    assert ingest.parse_sqlmap("/no/such/dir") == []


def test_idor_parser_only_confirmed():
    fs = ingest.parse_idor_records(_idor_records())
    assert len(fs) == 1                       # LIKELY_OK replay ignored
    f = fs[0]
    assert f.source == "logichound" and f.type == ingest.T_IDOR
    assert "bob" in f.evidence and f.param == "uid"
    assert ingest.parse_idor_records(None) == []
    assert ingest.parse_idor_records([{"junk": 1}, "x"]) == []


def test_idor_from_real_diff_objects():
    f = IdorFinding(url="https://t.example/a?id=1", method="GET",
                    baseline_user="alice", baseline_status=200, baseline_length=50,
                    replays=[ReplayResult("bob", 200, 50, 0.97, Verdict.CONFIRMED)])
    out = ingest.from_idor_findings([f])
    assert len(out) == 1 and out[0].type == ingest.T_IDOR


def test_ingest_dir_all_sources():
    with tempfile.TemporaryDirectory() as d:
        _fabricate_dir(d)
        fs = ingest.ingest_dir(d)
    sources = sorted({f.source for f in fs})
    assert sources == ["logichound", "nuclei", "sqlmap"]
    assert len(fs) == 5 + 1 + 1
    assert ingest.ingest_dir("/definitely/missing") == []


# ------------------------------------------------------- heuristic tests

def _F(type_, url, sev="", source="nuclei", param="", template="t", resp="",
       ev="e"):
    return ingest.Finding(id=f"{type_}-{url}", source=source, url=url, type=type_,
                          severity_raw=sev, evidence=ev, response_snippet=resp,
                          param=param, template=template)


def test_dedupe_by_type_url_param():
    fs = [_F("sqli", "https://a.example/p?id=1"),
          _F("sqli", "https://a.example/p?id=2"),     # same key -> merged
          _F("xss", "https://a.example/p?id=1"),      # other type -> kept
          _F("sqli", "https://a.example/p?other=1")]  # other param -> kept
    out = triage.dedupe(fs)
    assert len(out) == 3
    assert out[0][1] == 1                              # one duplicate merged


def test_severity_mapping_table():
    cases = [
        (_F("idor", "https://a/x", source="logichound"), "high"),
        (_F("ssrf", "https://a/x"), "high"),
        (_F("xss", "https://a/x"), "medium"),
        (_F("xss", "https://a/x", sev="high"), "high"),
        (_F("open-redirect", "https://a/x"), "low"),
        (_F("open-redirect", "https://a/x", sev="medium"), "medium"),
        (_F("info", "https://a/x", sev="info"), "info"),
        (_F("sqli", "https://a/x", source="sqlmap", template="UNION query"), "critical"),
        (_F("sqli", "https://a/x", source="sqlmap", template="boolean-based blind"), "high"),
        (_F("rce", "https://a/x"), "critical"),
    ]
    for f, want in cases:
        assert triage.heuristic_severity(f) == want, (f.type, want)


def test_false_positive_rules():
    res = triage.triage([
        _F("exposure", "https://a/x", sev="info"),                       # info nuclei
        _F("xss", ""),                                                   # no url
        _F("idor", "https://a/static/app.js", source="logichound"),      # static asset
        _F("sqli", "https://a/real?id=1", sev="high"),                   # real
    ], use_llm=False, env={})
    tp = {i.finding.type for i in res.true_positives}
    assert tp == {"sqli"}
    assert len(res.filtered) == 3
    assert all(i.reason for i in res.filtered)


def test_false_positive_static_and_latency_only_race():
    race_note = ("5 concurrent GETs returned differing status=[200] / "
                 "length-variants=1; latency min/mean/max=78/265/328ms")
    res = triage.triage([
        _F("differential-access", "https://a/resources/js/app.js",
           sev="high", source="logic", ev="B saw A content"),
        _F("race-variance", "https://a/", sev="low", source="logic", ev=race_note,
           template="logic:race"),
        _F("differential-access", "https://a/order?id=2", sev="high",
           source="logic", ev="B saw A order"),
        _F("xss", "https://a/static/widget.js", sev="medium"),  # not auto-FP
    ], use_llm=False, env={})
    tp_types = {(i.finding.type, i.finding.url) for i in res.true_positives}
    assert ("differential-access", "https://a/order?id=2") in tp_types
    assert ("xss", "https://a/static/widget.js") in tp_types
    filtered = {i.finding.type for i in res.filtered}
    assert "race-variance" in filtered
    assert any("static" in i.reason for i in res.filtered
               if i.finding.type == "differential-access")
    assert any("latency-only" in i.reason for i in res.filtered
               if i.finding.type == "race-variance")


def test_wildcard_duplicate_signature_filtered():
    fs = [_F("exposure", f"https://a/p{i}", sev="medium", template="cfg",
             resp="<html>same catch-all page</html>")
          for i in range(triage.WILDCARD_THRESHOLD)]
    res = triage.triage(fs, use_llm=False, env={})
    assert res.true_positives == []
    assert "duplicate signature" in res.filtered[0].reason


def test_heuristic_mode_needs_no_env():
    saved = {k: os.environ.pop(k) for k in list(os.environ)
             if k.startswith("LOGICHOUND_LLM")}
    try:
        with tempfile.TemporaryDirectory() as d:
            _fabricate_dir(d)
            res = triage.triage(ingest.ingest_dir(d))     # default args, real env
        assert res.mode_requested == "heuristic" and res.mode_used == "heuristic"
        assert res.notes == []
        sevs = [i.severity for i in res.true_positives]
        order = triage.SEVERITY_ORDER
        assert sevs == sorted(sevs, key=order.index)       # grouped crit -> info
        assert "critical" in sevs and "high" in sevs
    finally:
        os.environ.update(saved)


# ------------------------------------------------------------ LLM tests

def test_llm_forced_without_key_falls_back_cleanly():
    res = triage.triage([_F("sqli", "https://a/p?id=1", sev="high")],
                        use_llm=True, env={})
    assert res.mode_requested == "llm" and res.mode_used == "heuristic"
    assert any("not set" in n and "heuristic" in n for n in res.notes)
    assert res.true_positives and res.true_positives[0].mode == "heuristic"


class _Resp:
    def __init__(self, status, payload):
        self.status_code, self._p = status, payload

    def json(self):
        return self._p


def _chat(content):
    return {"choices": [{"message": {"content": content}}]}


ENV = {"LOGICHOUND_LLM_API_KEY": "sk-test-1234567890abcdefghij"}


def test_llm_mode_with_mocked_endpoint():
    calls = []

    def post(url, headers, body, timeout):
        calls.append((url, headers, body))
        return _Resp(200, _chat('```json\n{"likely_true_positive": "yes", '
                                '"confidence": 0.9, "severity_justification": '
                                '"SQLi allows DB read", "poc_outline": ["a", "b"]}\n```'))

    f = _F("sqli", "https://a/p?id=1&token=SECRETVALUE123", sev="high",
           ev="Authorization: Bearer abcdefghijklmnop leaked; Cookie: sid=zzz")
    res = triage.triage([f], use_llm=None, env=ENV, post=post)
    assert res.mode_used == "llm"
    it = res.true_positives[0]
    assert it.mode == "llm" and it.confidence == 0.9
    assert it.poc == "1. a 2. b" and "SQLi" in it.justification
    url, headers, body = calls[0]
    assert url == "https://api.openai.com/v1/chat/completions"
    assert body["model"] == "gpt-4o-mini"
    sent = json.dumps(body)
    assert "SECRETVALUE123" not in sent and "abcdefghijklmnop" not in sent
    assert "sid=zzz" not in sent
    assert "Authorization" in headers      # key only in header, never in prompt
    assert ENV["LOGICHOUND_LLM_API_KEY"] not in sent


def test_llm_can_mark_false_positive():
    def post(*a):
        return _Resp(200, _chat('{"likely_true_positive": false, "confidence": 0.95,'
                                ' "severity_justification": "x", "poc_outline": "y"}'))
    res = triage.triage([_F("xss", "https://a/p?q=1")], env=ENV, post=post)
    assert res.true_positives == [] and len(res.filtered) == 1
    assert "LLM judged likely false positive" in res.filtered[0].reason


def test_llm_bad_json_and_http_error_fall_back():
    f = [_F("sqli", "https://a/p?id=1", sev="high")]
    res = triage.triage(f, env=ENV, post=lambda *a: _Resp(200, _chat("not json at all")))
    assert res.mode_used == "heuristic" and res.true_positives
    assert any("unusable" in n for n in res.notes)

    res = triage.triage(f, env=ENV, post=lambda *a: _Resp(500, {}))
    assert res.mode_used == "heuristic" and any("fell back" in n for n in res.notes)

    def boom(*a):
        raise OSError("network down")
    res = triage.triage(f, env=ENV, post=boom)
    assert res.mode_used == "heuristic" and res.true_positives
    assert any("fell back" in n for n in res.notes)


def test_llm_rejects_cleartext_base_url():
    env = dict(ENV, LOGICHOUND_LLM_BASE_URL="http://llm.example.com/v1")
    res = triage.triage([_F("sqli", "https://a/p?id=1")], env=env,
                        post=lambda *a: _Resp(200, _chat("{}")))
    assert res.mode_used == "heuristic" and any("https" in n for n in res.notes)


def test_llm_env_config():
    cfg = triage.LLMConfig.from_env({"LOGICHOUND_LLM_API_KEY": "k",
                                     "LOGICHOUND_LLM_BASE_URL": "https://x/v1/",
                                     "LOGICHOUND_LLM_MODEL": "m"})
    assert (cfg.base_url, cfg.model) == ("https://x/v1", "m")
    assert cfg.timeout == triage.DEFAULT_REMOTE_LLM_TIMEOUT
    assert triage.LLMConfig.from_env({}) is None


def test_llm_from_env_respects_timeout_env():
    """LOGICHOUND_LLM_TIMEOUT wins; else 300s local / 60s remote."""
    remote = triage.LLMConfig.from_env({
        "LOGICHOUND_LLM_API_KEY": "k",
        "LOGICHOUND_LLM_BASE_URL": "https://api.openai.com/v1",
        "LOGICHOUND_LLM_TIMEOUT": "90",
    })
    assert remote.timeout == 90.0

    local = triage.LLMConfig.from_env({
        "LOGICHOUND_LLM_API_KEY": "k",
        "LOGICHOUND_LLM_BASE_URL": "http://localhost:11434/v1",
        "LOGICHOUND_LLM_TIMEOUT": "420",
    })
    assert local.timeout == 420.0

    ollama = triage.LLMConfig.from_env({
        "LOGICHOUND_LLM_API_KEY": "k",
        "LOGICHOUND_LLM_BASE_URL": "http://127.0.0.1:11434/v1",
    })
    assert ollama.timeout == triage.DEFAULT_LOCAL_LLM_TIMEOUT == 300.0

    cloud = triage.LLMConfig.from_env({"LOGICHOUND_LLM_API_KEY": "k"})
    assert cloud.timeout == triage.DEFAULT_REMOTE_LLM_TIMEOUT == 60.0

    # invalid / non-positive values fall back to the host default
    for bad in ("nope", "0", "-5", "  "):
        cfg = triage.LLMConfig.from_env({
            "LOGICHOUND_LLM_API_KEY": "k",
            "LOGICHOUND_LLM_BASE_URL": "http://localhost:11434/v1",
            "LOGICHOUND_LLM_TIMEOUT": bad,
        })
        assert cfg.timeout == 300.0, bad


# ------------------------------------------------------- report + CLI

def test_report_grouping_and_cli_triage_offline():
    with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as out:
        _fabricate_dir(d)
        rc = cli.main(["--triage", d, "--i-am-authorized", "--out", out])
        assert rc == 0
        md = [f for f in os.listdir(out) if f.startswith("logichound_triage_")]
        assert len(md) == 1
        text = open(os.path.join(out, md[0]), encoding="utf-8").read()
    heads = [text.index(f"## {s.capitalize()} (") for s in triage.SEVERITY_ORDER]
    assert heads == sorted(heads)                      # critical -> info order
    assert "## Critical (1)" in text                   # sqlmap UNION
    assert "## High (2)" in text                       # idor + nuclei sqli (merged)
    assert "Filtered / likely false positives (1)" in text   # tech-detect
    assert "PoC / repro outline" in text and "TRUE POSITIVE" in text


def test_cli_triage_requires_authorization_flag():
    with tempfile.TemporaryDirectory() as d:
        assert cli.main(["--triage", d]) == 3


def test_cli_scan_requires_config_and_urls():
    try:
        cli.main(["--i-am-authorized"])
    except SystemExit as e:
        assert e.code == 2
    else:
        raise AssertionError("expected argparse error")


def test_cli_scan_auto_triage_wiring_offline():
    """Normal run + --auto-triage, with idor.run stubbed (no requests sent)."""
    from logichound import idor
    cfg = ("scope: [t.example]\nrate_limit: 5\nusers:\n"
           "  - {name: alice, cookies: {s: a}}\n  - {name: bob, cookies: {s: b}}\n")
    real = idor.run
    idor.run = lambda config, eps, **k: [IdorFinding(
        url="https://t.example/a?id=1", method="GET", baseline_user="alice",
        baseline_status=200, baseline_length=9,
        replays=[ReplayResult("bob", 200, 9, 0.99, Verdict.CONFIRMED)])]
    try:
        with tempfile.TemporaryDirectory() as d:
            _write(os.path.join(d, "config.yaml"), cfg)
            _write(os.path.join(d, "urls.txt"), "https://t.example/a?id=1\n")
            out = os.path.join(d, "out")
            rc = cli.main(["--config", os.path.join(d, "config.yaml"),
                           "--urls", os.path.join(d, "urls.txt"),
                           "--i-am-authorized", "--out", out, "--auto-triage",
                           "--state", os.path.join(d, "state.db")])
            names = os.listdir(out)
    finally:
        idor.run = real
    assert rc == 0
    assert any(n.startswith("logichound_triage_") for n in names)
    assert any(n.startswith("logichound_findings_") for n in names)


if __name__ == "__main__":
    failures = 0
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"PASS {name}")
            except Exception as exc:  # noqa: BLE001
                failures += 1
                print(f"FAIL {name}: {exc!r}")
    sys.exit(1 if failures else 0)


# ---- FP memory wired into triage (120% stack) ----

def _mem_entry(type_, url, param, status):
    return {"fingerprint": "x", "type": type_, "url": url, "param": param,
            "source": "logichound", "template": "", "identity": "", "status": status}


def test_triage_filters_known_false_positive_from_memory():
    f = _F("xss", "https://a.example/p?id=1", sev="medium", param="q")
    mem = [_mem_entry("xss", "https://a.example/p?id=1", "q", "false-positive")]
    res = triage.triage([f], use_llm=False, memory_entries=mem)
    it = res.items[0]
    assert it.is_true_positive is False
    assert it.memory_status == "false-positive"
    assert "false-positive" in it.reason
    assert any("known false-positive" in n for n in res.notes)


def test_triage_family_match_filters_sibling_id():
    # memory marked /order/1; a new /order/2 of the same type is the same issue
    f = _F("idor", "https://a.example/order/2", sev="high", param="")
    mem = [_mem_entry("idor", "https://a.example/order/1", "", "false-positive")]
    res = triage.triage([f], use_llm=False, memory_entries=mem)
    assert res.items[0].is_true_positive is False
    assert res.items[0].memory_match == "family"


def test_triage_marks_reported_as_duplicate_but_keeps():
    f = _F("sqli", "https://a.example/p?id=1", sev="high", param="id", source="sqlmap")
    mem = [_mem_entry("sqli", "https://a.example/p?id=1", "id", "reported")]
    res = triage.triage([f], use_llm=False, memory_entries=mem)
    it = res.items[0]
    assert it.is_true_positive is True              # still a real finding
    assert it.memory_status == "reported"
    assert "duplicate" in it.reason


def test_triage_build_prompt_includes_memory_status():
    f = _F("sqli", "https://a.example/p?id=1", param="id")
    msgs = triage.build_prompt(f, memory_status="reported")
    assert "reported" in msgs[1]["content"]
    msgs2 = triage.build_prompt(f)
    assert "memory" not in msgs2[1]["content"]
