"""Tests for logic_probe (suggestions-only). NO network: sockets are blocked,
the LLM HTTP client is always mocked."""
import json
import os
import socket
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logichound import cli, logic_probe
from logichound.discover import parse_url
from logichound.ingest import Finding


def _no(*a, **k):
    raise AssertionError("network access attempted in a test")


socket.socket.connect = _no          # type: ignore[assignment]
socket.create_connection = _no       # type: ignore[assignment]
socket.getaddrinfo = _no             # type: ignore[assignment]

URLS = [
    "https://shop.example/api/v1/orders/1234",
    "https://shop.example/account/profile?user_id=7",
    "https://shop.example/checkout?price=10&qty=1",
    "https://shop.example/admin/users",
    "https://shop.example/cart/apply-coupon?code=X",
]
ENV_KEY = {"LOGICHOUND_LLM_API_KEY": "sk-testkeyABCDEFGHIJKLMNOP"}


class FakeResp:
    def __init__(self, content, status=200):
        self.status_code = status
        self._c = content

    def json(self):
        return {"choices": [{"message": {"content": self._c}}]}


def test_heuristic_fallback_no_key():
    eps = [parse_url(u) for u in URLS]
    called = []
    res = logic_probe.suggest(eps, roles=["admin", "user"], env={},
                              post=lambda *a: called.append(a))
    assert called == []                       # no key -> LLM never contacted
    assert res.mode_used == "heuristic" and res.executed is False
    titles = " | ".join(i.title for i in res.items)
    assert "price" in titles.lower()
    assert "/admin/users" in titles
    assert any("{id}" in i.title for i in res.items)
    assert any(i.param == "user_id" for i in res.items)
    assert all(i.priority in ("high", "med", "low") for i in res.items)
    pr = [logic_probe._PRANK[i.priority] for i in res.items]
    assert pr == sorted(pr)


def test_forced_llm_without_key_falls_back():
    res = logic_probe.suggest(URLS, use_llm=True, env={})
    assert res.mode_used == "heuristic" and res.items
    assert any("not set" in n for n in res.notes)


def test_llm_error_falls_back():
    res = logic_probe.suggest(URLS, env=ENV_KEY,
                              post=lambda *a: FakeResp("", status=500))
    assert res.mode_used == "heuristic" and res.items
    assert any("HTTP 500" in n for n in res.notes)

    def boom(*a):
        raise ConnectionError("down")
    res = logic_probe.suggest(URLS, env=ENV_KEY, post=boom)
    assert res.mode_used == "heuristic"


def test_fabricated_llm_json_parsed():
    reply = "```json\n" + json.dumps({"probes": [
        {"title": "Try accessing /orders/{other_user_id} as role user",
         "rationale": "Order ids are sequential.", "url": URLS[0],
         "param": "", "priority": "high"},
        {"title": "Check price manipulation on /checkout",
         "rationale": "Client sends price.", "url": URLS[2],
         "param": "price", "priority": "medium"},
        {"title": "Off-scope idea", "rationale": "x",
         "url": "https://evil.example/x", "priority": "weird"},
        {"no_title": True},
    ]}) + "\n```"
    seen = {}

    def post(url, headers, body, timeout):
        seen["url"] = url
        return FakeResp(reply)
    res = logic_probe.suggest(URLS, env=ENV_KEY, post=post)
    assert seen["url"] == "https://api.openai.com/v1/chat/completions"
    assert res.mode_used == "llm" and len(res.items) == 3
    by = {i.title: i for i in res.items}
    assert by["Check price manipulation on /checkout"].priority == "med"
    assert by["Check price manipulation on /checkout"].param == "price"
    assert by["Off-scope idea"].url == ""          # off-scope URL dropped
    assert by["Off-scope idea"].priority == "med"
    assert all(i.source == "llm" for i in res.items)


def test_secrets_redacted_from_prompt():
    secret_cookie = "s3cr3tCookieValue123"
    urls = ["https://shop.example/api/orders/5?access_token=abcdefgh123&id=5",
            "https://bob:hunter2pw@shop.example/admin"]
    f = Finding(id="x", source="logichound", url=urls[0], type="idor",
                severity_raw="high",
                evidence=("Authorization: Bearer abcdefghijklmnop123\n"
                          f"Cookie: session={secret_cookie}\n"
                          "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdef"))
    captured = {}

    def post(url, headers, body, timeout):
        captured["body"] = body
        return FakeResp(json.dumps({"probes": [{"title": "t", "rationale": "r",
                                                "priority": "low"}]}))
    logic_probe.suggest(urls, findings=[f], roles=["admin", "user"],
                        secrets=[secret_cookie], env=ENV_KEY, post=post)
    sent = json.dumps(captured["body"]["messages"])
    for leak in ("abcdefgh123", "hunter2pw", "abcdefghijklmnop123",
                 secret_cookie, "eyJhbGciOiJIUzI1NiJ9"):
        assert leak not in sent, leak
    assert "sk-testkey" not in sent              # API key only in header
    assert "REDACTED" in sent


def test_non_https_llm_endpoint_refused():
    env = dict(ENV_KEY, LOGICHOUND_LLM_BASE_URL="http://llm.example/v1")
    called = []
    res = logic_probe.suggest(URLS, env=env, post=lambda *a: called.append(a))
    assert called == [] and res.mode_used == "heuristic"


def test_module_never_imports_target_http_client():
    src = open(logic_probe.__file__, encoding="utf-8").read()
    assert "from .http_client" not in src and "from . import idor" not in src
    assert "from .idor" not in src


def test_markdown_written():
    res = logic_probe.suggest(URLS, env={})
    with tempfile.TemporaryDirectory() as d:
        path = logic_probe.write_markdown(res, d)
        assert os.path.basename(path).startswith("logic_probes_")
        txt = open(path, encoding="utf-8").read()
        assert "SUGGESTIONS ONLY" in txt and "- [ ] **" in txt
        assert "Executed by logichound: **no**" in txt


def test_cli_standalone_offline_smoke(monkeypatch, capsys):
    monkeypatch.delenv("LOGICHOUND_LLM_API_KEY", raising=False)
    with tempfile.TemporaryDirectory() as d:
        up = os.path.join(d, "urls.txt")
        with open(up, "w") as fh:
            fh.write("\n".join(URLS) + "\n")
        out = os.path.join(d, "out")
        assert cli.main(["--urls", up, "--logic-probe", "--out", out]) == 3
        rc = cli.main(["--urls", up, "--logic-probe", "--i-am-authorized",
                       "--out", out])
        assert rc == 0
        files = [x for x in os.listdir(out) if x.startswith("logic_probes_")]
        assert len(files) == 1
        assert "SUGGESTIONS ONLY" in open(os.path.join(out, files[0])).read()
    assert "NOT executed" in capsys.readouterr().out


def test_help_lists_flag():
    assert "--logic-probe" in cli.build_parser().format_help()
