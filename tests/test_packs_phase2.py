"""Tests for Phase-2 detection packs (SSRF, broken-auth, mass-assignment,
business-logic) and the shared false-positive filtering layer."""
from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logichound.config import Config, UserSession
from logichound.discover import parse_url
from logichound.http_client import Response
from logichound import guard
from logichound.packs import (
    BrokenAuthPack,
    BusinessLogicPack,
    MassAssignmentPack,
    PackContext,
    SSRFPack,
    builtin_packs,
    filter_findings,
    run_packs,
)
from logichound.packs.base import PackFinding
from logichound.packs import ssrf as ssrf_mod
from logichound.packs import mass_assignment as ma_mod
from logichound.packs import business_logic as bl_mod
from logichound import report_draft as rd

SCOPE = ["ginandjuice.shop"]
BASE = "https://ginandjuice.shop"


class FakeClient:
    def __init__(self, table=None, default=(200, "baseline body", {})):
        self.table = table or {}
        self.default = default
        self.calls = []

    def request(self, method, url, user):
        guard.check_url(url, SCOPE)  # mirror real client: refuse out-of-scope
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


def _ctx(endpoints, client, users=None):
    cfg = Config(scope=SCOPE, users=users or [UserSession(name="A", cookies={"s": "1"})])
    sessions = list(cfg.users) + [UserSession(name="unauth")]
    return PackContext(config=cfg, endpoints=endpoints, client=client, sessions=sessions)


# -------------------- SSRF --------------------

def test_ssrf_flags_server_fetch_signal():
    ep = parse_url(BASE + "/stock?url=/x")
    probe = ssrf_mod._set_param(ep.url, "url", ssrf_mod.MARKER_URL)
    control = ssrf_mod._set_param(ep.url, "url", ssrf_mod.CONTROL_VALUE)
    c = FakeClient(table={
        probe: (200, "<h1>Example Domain</h1> fetched ok", {}),
        control: (200, "nothing here", {}),
    })
    out = SSRFPack().run(_ctx([ep], c))
    assert len(out) == 1
    assert out[0].type == "ssrf"
    assert out[0].param == "url"


def test_ssrf_quiet_when_control_also_shows_signal():
    ep = parse_url(BASE + "/stock?url=/x")
    probe = ssrf_mod._set_param(ep.url, "url", ssrf_mod.MARKER_URL)
    control = ssrf_mod._set_param(ep.url, "url", ssrf_mod.CONTROL_VALUE)
    # Same error for both -> not URL-specific -> no flag
    err = "invalid url supplied"
    c = FakeClient(table={probe: (200, err, {}), control: (200, err, {})})
    assert SSRFPack().run(_ctx([ep], c)) == []


def test_ssrf_skips_endpoints_without_url_params():
    ep = parse_url(BASE + "/catalog?productId=1")
    c = FakeClient()
    assert SSRFPack().run(_ctx([ep], c)) == []
    assert c.calls == []


# -------------------- broken auth / session --------------------

def test_broken_auth_flags_insecure_session_cookie():
    ep = parse_url(BASE + "/account")
    c = FakeClient(table={
        (ep.url, "A"): (200, "ok", {"Set-Cookie": "session=abc123defXYZ; Path=/"}),
    })
    out = BrokenAuthPack().run(_ctx([ep], c))
    assert len(out) == 1
    assert out[0].type == "broken-auth"
    ev = out[0].evidence.lower()
    assert "no secure flag" in ev and "no httponly" in ev and "no samesite" in ev


def test_broken_auth_flags_predictable_token():
    ep = parse_url(BASE + "/login")
    c = FakeClient(table={
        (ep.url, "A"): (200, "ok", {"Set-Cookie": "sid=12345; Secure; HttpOnly; SameSite=Lax"}),
    })
    out = BrokenAuthPack().run(_ctx([ep], c))
    assert out and "numeric" in out[0].evidence.lower()


def test_broken_auth_quiet_on_hardened_cookie():
    ep = parse_url(BASE + "/account")
    c = FakeClient(table={
        (ep.url, "A"): (200, "ok", {
            "Set-Cookie": "session=9aF3kLmQp7ZxV2bN8tR4wC; Secure; HttpOnly; SameSite=Strict"}),
    })
    assert BrokenAuthPack().run(_ctx([ep], c)) == []


def test_broken_auth_ignores_non_session_cookie():
    ep = parse_url(BASE + "/home")
    c = FakeClient(table={
        (ep.url, "A"): (200, "ok", {"Set-Cookie": "theme=dark; Path=/"}),
    })
    assert BrokenAuthPack().run(_ctx([ep], c)) == []


# -------------------- mass assignment --------------------

def test_mass_assignment_flags_reflected_extra_field():
    ep = parse_url(BASE + "/api/profile?id=1")
    probe = ma_mod._add_param(ep.url, ma_mod.EXTRA_FIELD, ma_mod.MARKER_VALUE)
    c = FakeClient(table={
        ep.url: (200, '{"id":1,"name":"a"}', {}),
        probe: (200, '{"id":1,"name":"a","logichound_probe":"lh-mass-assign-9f3a"}', {}),
    })
    out = MassAssignmentPack().run(_ctx([ep], c))
    assert len(out) == 1
    assert out[0].type == "mass-assignment"
    assert out[0].param == ma_mod.EXTRA_FIELD


def test_mass_assignment_quiet_when_not_reflected():
    ep = parse_url(BASE + "/api/profile?id=1")
    probe = ma_mod._add_param(ep.url, ma_mod.EXTRA_FIELD, ma_mod.MARKER_VALUE)
    c = FakeClient(table={ep.url: (200, '{"id":1}', {}), probe: (200, '{"id":1}', {})})
    assert MassAssignmentPack().run(_ctx([ep], c)) == []


def test_mass_assignment_skips_param_less_endpoints():
    ep = parse_url(BASE + "/about")
    c = FakeClient()
    assert MassAssignmentPack().run(_ctx([ep], c)) == []
    assert c.calls == []


# -------------------- business logic --------------------

def test_business_logic_flags_accepted_tampered_value():
    ep = parse_url(BASE + "/cart?price=100")
    probe = bl_mod._set_param(ep.url, "price", "1.00")
    c = FakeClient(table={probe: (200, "Order total: 1.00 accepted", {})})
    out = BusinessLogicPack().run(_ctx([ep], c))
    assert len(out) == 1
    assert out[0].type == "business-logic"
    assert out[0].param == "price"


def test_business_logic_quiet_on_validation_error():
    ep = parse_url(BASE + "/cart?qty=5")
    probe = bl_mod._set_param(ep.url, "qty", "1")
    c = FakeClient(table={probe: (200, "invalid quantity, must be >= 5", {})})
    assert BusinessLogicPack().run(_ctx([ep], c)) == []


def test_business_logic_ignores_non_numeric_param():
    ep = parse_url(BASE + "/cart?coupon=SAVE")
    c = FakeClient()
    assert BusinessLogicPack().run(_ctx([ep], c)) == []
    assert c.calls == []


# -------------------- FP filter layer --------------------

def _mk(type_, url, evidence="", param="", pack="", note="", resp=""):
    return PackFinding(pack=pack or type_, type=type_, url=url, evidence=evidence,
                       param=param, note=note, response_excerpt=resp)


def test_fp_filter_sets_confidence_and_label():
    f = _mk("open-redirect", BASE + "/r?next=x",
            evidence="observed HTTP 302 Location: https://example.com/...",
            resp="HTTP 302 Location: ...")
    out = filter_findings([f])
    assert len(out) == 1
    assert 0.0 < out[0].confidence <= 1.0
    assert out[0].confidence_label
    assert out[0].to_dict()["confidence"] == round(out[0].confidence, 3)


def test_fp_filter_strong_signal_beats_weak():
    strong = _mk("ssrf", BASE + "/a?url=x", evidence="server appears to have fetched & reflected marker")
    weak = _mk("ssrf", BASE + "/b?url=x", evidence="this may indicate a possible candidate issue")
    out = filter_findings([strong, weak])
    cmap = {f.url: f.confidence for f in out}
    assert cmap[BASE + "/a?url=x"] > cmap[BASE + "/b?url=x"]


def test_fp_filter_dedupes_same_issue_keeps_highest():
    a = _mk("ssrf", BASE + "/x?url=1", param="url", evidence="server-side fetch error observed")
    b = _mk("ssrf", BASE + "/x?url=2", param="url",
            evidence="server appears to have fetched & reflected marker content")
    out = filter_findings([a, b])
    # same host+path+param -> one finding, the stronger one
    assert len(out) == 1
    assert "fetched" in out[0].evidence


def test_fp_filter_drops_static_asset_noise():
    f = _mk("open-redirect", BASE + "/resources/app.js?next=x", evidence="x")
    assert filter_findings([f]) == []


def test_fp_filter_drops_below_floor():
    # no evidence at all -> base - 0.2 penalty pushes a weak type under the floor
    f = _mk("mass-assignment", BASE + "/x?id=1")
    out = filter_findings([f], min_confidence=0.9)
    assert out == []


# -------------------- integration: builtin + report --------------------

def test_builtin_packs_has_seven():
    assert len(builtin_packs()) == 7


def test_run_packs_applies_fp_filter_by_default():
    ep = parse_url(BASE + "/stock?url=/x")
    probe = ssrf_mod._set_param(ep.url, "url", ssrf_mod.MARKER_URL)
    control = ssrf_mod._set_param(ep.url, "url", ssrf_mod.CONTROL_VALUE)
    c = FakeClient(table={
        probe: (200, "<h1>Example Domain</h1>", {}),
        control: (200, "nope", {}),
    })
    out = run_packs(_ctx([ep], c), packs=[SSRFPack()])
    assert len(out) == 1
    assert out[0].confidence_label  # filter annotated it


def test_report_includes_new_categories_and_confidence():
    findings = [
        {"type": "ssrf", "url": BASE + "/s?url=x", "param": "url", "severity": "high",
         "evidence": "server-side fetch signal", "confidence_label": "high (90%)"},
        {"type": "broken-auth", "url": BASE + "/account", "param": "session",
         "severity": "medium", "evidence": "no Secure flag; no HttpOnly flag"},
        {"type": "mass-assignment", "url": BASE + "/api?id=1", "param": "logichound_probe",
         "severity": "medium", "evidence": "reflected extra field"},
        {"type": "business-logic", "url": BASE + "/cart?price=1", "param": "price",
         "severity": "high", "evidence": "accepted altered price"},
    ]
    md = rd.render_bounty_report(findings, target=BASE, generated="t")
    assert "Server-side request forgery" in md
    assert "Broken authentication" in md
    assert "Mass assignment" in md
    assert "client-controlled price" in md or "price/quantity" in md.lower()
    assert "**Confidence:**" in md
