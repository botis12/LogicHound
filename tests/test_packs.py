"""Tests for the modular Pack interface, open-redirect + BAC packs, bounty report."""
from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logichound.config import Config, UserSession, load_config
from logichound.discover import parse_url
from logichound.http_client import Response
from logichound.packs import (
    AccessControlPack,
    IDORPack,
    OpenRedirectPack,
    PackContext,
    builtin_packs,
    findings_to_dicts,
    run_packs,
)
from logichound.packs.base import Pack, PackFinding
from logichound.packs import open_redirect as or_mod
from logichound import report_draft as rd
from logichound import guard
from logichound import idor
from logichound.diff import Finding, ReplayResult, Verdict

SCOPE = ["ginandjuice.shop"]
BASE = "https://ginandjuice.shop"


class FakeClient:
    def __init__(self, table=None, default=(200, "baseline body", {})):
        self.table = table or {}
        self.default = default
        self.calls = []

    def request(self, method, url, user):
        # Mirror real client: refuse out-of-scope
        guard.check_url(url, SCOPE)
        self.calls.append((method, url, user.name))
        key = (url, user.name)
        if key in self.table:
            row = self.table[key]
        elif url in self.table:
            row = self.table[url]
        else:
            row = self.default
        if len(row) == 2:
            st, body = row
            headers = {}
        else:
            st, body, headers = row
        if st is None:
            return Response(url=url, user=user.name, status=0, length=0, body="",
                            error="boom", headers={})
        return Response(url=url, user=user.name, status=st, length=len(body or ""),
                        body=body or "", headers=headers or {})

    def close(self):
        pass


def _cfg(users=None):
    return Config(scope=SCOPE, users=users or [UserSession(name="A", cookies={"s": "1"}),
                                               UserSession(name="B", cookies={"s": "2"})])


def _ctx(endpoints, client, users=None):
    cfg = _cfg(users)
    sessions = list(cfg.users) + [UserSession(name="unauth")]
    return PackContext(config=cfg, endpoints=endpoints, client=client, sessions=sessions)


# -------------------- interface --------------------

def test_builtin_packs_include_expected():
    names = {p.name for p in builtin_packs()}
    assert names == {"idor", "open_redirect", "access_control", "ssrf",
                     "broken_auth", "mass_assignment", "business_logic"}
    for p in builtin_packs():
        assert isinstance(p, Pack)
        assert p.description


def test_pack_finding_to_dict_shape():
    f = PackFinding(
        pack="open_redirect", type="open-redirect", url=BASE + "/r?next=x",
        severity="medium", title="t", summary="s", evidence="e", param="next",
        identity="A", request_excerpt="GET /r", response_excerpt="302 Location: ...",
    )
    d = f.to_dict()
    assert d["type"] == "open-redirect" and d["source"] == "logic"
    assert d["request_excerpt"].startswith("GET")
    assert d["template"] == "logic:open_redirect"


def test_pack_context_request_is_guard_gated():
    c = FakeClient()
    ctx = _ctx([parse_url(BASE + "/")], c)
    ctx.request("GET", BASE + "/", UserSession(name="A"))
    with pytest.raises(guard.OutOfScopeError):
        ctx.request("GET", "https://meta.com/", UserSession(name="A"))


# -------------------- open redirect --------------------

def test_open_redirect_flags_location_to_marker():
    ep = parse_url(BASE + "/logout?next=/home")
    probe = or_mod._set_param(ep.url, "next", or_mod.MARKER_URL)
    c = FakeClient(table={
        probe: (302, "", {"Location": or_mod.MARKER_URL}),
    })
    out = OpenRedirectPack().run(_ctx([ep], c))
    assert len(out) == 1
    assert out[0].type == "open-redirect"
    assert out[0].param == "next"
    assert "example.com" in out[0].evidence


def test_open_redirect_quiet_when_internal_redirect():
    ep = parse_url(BASE + "/logout?next=/home")
    probe = or_mod._set_param(ep.url, "next", or_mod.MARKER_URL)
    c = FakeClient(table={
        probe: (302, "", {"Location": "/home"}),
    })
    assert OpenRedirectPack().run(_ctx([ep], c)) == []


def test_open_redirect_detects_meta_refresh():
    ep = parse_url(BASE + "/go?url=/x")
    probe = or_mod._set_param(ep.url, "url", or_mod.MARKER_URL)
    body = f'<meta http-equiv="refresh" content="0;url={or_mod.MARKER_URL}">'
    c = FakeClient(table={probe: (200, body, {})})
    out = OpenRedirectPack().run(_ctx([ep], c))
    assert out and "meta-refresh" in out[0].evidence


def test_open_redirect_skips_endpoints_without_redirect_params():
    ep = parse_url(BASE + "/catalog?productId=1")
    c = FakeClient()
    assert OpenRedirectPack().run(_ctx([ep], c)) == []
    assert c.calls == []


# -------------------- access control / BAC --------------------

def test_access_control_flags_unauth_admin():
    ep = parse_url(BASE + "/admin/users")
    body = "<html><body>Admin users panel with lots of privileged content here for operators</body></html>"
    c = FakeClient(table={(ep.url, "unauth"): (200, body, {})})
    out = AccessControlPack().run(_ctx([ep], c))
    assert len(out) == 1
    assert out[0].type == "broken-access-control"
    assert out[0].identity == "unauth"
    assert out[0].severity == "high"


def test_access_control_quiet_on_login_page():
    ep = parse_url(BASE + "/admin/login")
    body = "<html><body>Please log in to continue to the admin area</body></html>"
    c = FakeClient(table={(ep.url, "unauth"): (200, body, {})})
    assert AccessControlPack().run(_ctx([ep], c)) == []


def test_access_control_quiet_on_403():
    ep = parse_url(BASE + "/dashboard/settings")
    c = FakeClient(table={(ep.url, "unauth"): (403, "Forbidden", {})})
    assert AccessControlPack().run(_ctx([ep], c)) == []


def test_access_control_ignores_non_privileged_paths():
    ep = parse_url(BASE + "/catalog")
    c = FakeClient(default=(200, "public catalog page with enough content here yes", {}))
    assert AccessControlPack().run(_ctx([ep], c)) == []


# -------------------- IDOR pack wraps idor.run --------------------

def test_idor_pack_emits_flagged_only(monkeypatch):
    flagged = Finding(
        url=BASE + "/order?id=1", method="GET",
        baseline_user="A", baseline_status=200, baseline_length=100,
        replays=[
            ReplayResult("B", 200, 100, 0.99, Verdict.CONFIRMED),
            ReplayResult("unauth", 302, 20, 0.1, Verdict.LIKELY_OK),
        ],
    )
    clean = Finding(
        url=BASE + "/catalog", method="GET",
        baseline_user="A", baseline_status=200, baseline_length=50,
        replays=[ReplayResult("B", 200, 50, 0.99, Verdict.PUBLIC)],
    )
    monkeypatch.setattr(idor, "run", lambda *a, **k: [flagged, clean])
    c = FakeClient()
    out = IDORPack().run(_ctx([parse_url(BASE + "/order?id=1")], c))
    assert len(out) == 1
    assert out[0].type == "idor" and out[0].identity == "B"
    # backward-compat: idor.run still importable and callable signature unchanged
    assert callable(idor.run)


def test_run_packs_concatenates():
    ep_redir = parse_url(BASE + "/out?redirect=/x")
    ep_admin = parse_url(BASE + "/admin/panel")
    probe = or_mod._set_param(ep_redir.url, "redirect", or_mod.MARKER_URL)
    admin_body = "<html><body>Secret admin console content for operators only — full user table and controls.</body></html>"
    c = FakeClient(table={
        probe: (302, "", {"Location": "https://example.com/logichound-redirect-check"}),
        (ep_admin.url, "unauth"): (200, admin_body, {}),
    })
    # Skip IDORPack (would need real idor responses); run the two new ones
    out = run_packs(_ctx([ep_redir, ep_admin], c),
                    packs=[OpenRedirectPack(), AccessControlPack()])
    types = {f.type for f in out}
    assert "open-redirect" in types
    assert "broken-access-control" in types


# -------------------- wired into logic_packs --------------------

def test_logic_packs_runs_modular_packs(monkeypatch):
    from logichound import logic_packs as lp
    ep = parse_url(BASE + "/go?next=/home")
    probe = or_mod._set_param(ep.url, "next", or_mod.MARKER_URL)
    c = FakeClient(table={
        ep.url: (200, "ok", {}),
        probe: (302, "", {"Location": or_mod.MARKER_URL}),
    })
    cfg = _cfg([UserSession(name="A", cookies={"s": "1"})])
    out = lp.run_logic_packs(cfg, [ep], client=c)
    assert any(f.get("type") == "open-redirect" for f in out)


# -------------------- bounty report --------------------

def test_bounty_report_has_hackerone_sections_and_excerpts():
    finding = {
        "type": "open-redirect",
        "url": BASE + "/logout?next=https://evil.example",
        "param": "next",
        "severity": "medium",
        "evidence": "Location pointed at external marker",
        "request_excerpt": "GET /logout?next=https://example.com/logichound-redirect-check",
        "response_excerpt": "HTTP 302 Location: https://example.com/logichound-redirect-check",
        "identity": "A",
    }
    md = rd.render_bounty_report([finding], target=BASE, generated="t")
    assert "### Summary" in md
    assert "### Steps to reproduce" in md
    assert "### Impact" in md
    assert "### Suggested remediation" in md
    assert "Open redirect" in md
    assert "**Request excerpt:**" in md
    assert "**Response excerpt:**" in md
    assert "DRAFT" in md

    single = rd.render_bounty_finding(finding)
    assert "### Summary" in single and "Open redirect" in single


def test_bounty_report_broken_access_control_category():
    finding = {
        "type": "broken-access-control",
        "url": BASE + "/admin/users",
        "severity": "high",
        "evidence": "unauth 200 on /admin/users",
    }
    md = rd.render_bounty_finding(finding)
    assert "Broken access control" in md
    assert "**Severity:** High" in md


# -------------------- accounts: config alias --------------------

def test_accounts_alias_loads_as_users(tmp_path):
    p = tmp_path / "cfg.yaml"
    p.write_text(
        "scope:\n  - ginandjuice.shop\n"
        "accounts:\n"
        "  - name: userA\n    cookies: {session: AAA}\n"
        "  - name: userB\n    cookies: {session: BBB}\n"
    )
    cfg = load_config(str(p))
    assert [u.name for u in cfg.users] == ["userA", "userB"]
    assert cfg.users[0].cookies["session"] == "AAA"


def test_guard_allows_lab_refuses_meta():
    assert guard.check_url("https://ginandjuice.shop/", SCOPE) == "ginandjuice.shop"
    with pytest.raises(guard.OutOfScopeError):
        guard.check_url("https://meta.com/", SCOPE)
    with pytest.raises(guard.OutOfScopeError):
        guard.check_url("https://www.microsoft.com/", SCOPE)
