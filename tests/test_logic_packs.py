"""Layer 3: active logic packs + A-vs-B differential (fake HTTP client)."""
from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logichound import cli, ecosystem, logic_packs
from logichound.config import Config, UserSession
from logichound.discover import parse_url
from logichound.http_client import Response

SCOPE = ["ginandjuice.shop"]
BASE = "https://ginandjuice.shop"


class FakeClient:
    """Records requests and replays canned responses keyed by (url, user)."""

    def __init__(self, table=None, default=(200, "baseline body")):
        self.table = table or {}
        self.default = default
        self.calls = []

    def request(self, method, url, user):
        self.calls.append((method, url, user.name))
        key = (url, user.name)
        if key in self.table:
            st, body = self.table[key]
        elif url in self.table:
            st, body = self.table[url]
        else:
            st, body = self.default
        if st is None:
            return Response(url=url, user=user.name, status=0, length=0, body="",
                            error="boom")
        return Response(url=url, user=user.name, status=st, length=len(body), body=body)

    def close(self):
        pass


def _ua(name):
    return UserSession(name=name)


def test_set_param_only_touches_target_key():
    u = logic_packs._set_param(BASE + "/x?id=5&q=a", "id", "6")
    assert "id=6" in u and "q=a" in u


def test_price_tampering_flags_negative_accepted():
    ep = parse_url(BASE + "/cart?price=10")
    c = FakeClient(table={logic_packs._set_param(ep.url, "price", "-1"): (200, "ok")})
    out = logic_packs.pack_price_quantity(c, ep, _ua("A"), Response(ep.url, "A", 200, 4, "base"))
    assert len(out) == 1 and out[0]["type"] == "price-tampering"
    assert out[0]["param"] == "price" and out[0]["source"] == "logic"


def test_price_tampering_ignores_non_numeric():
    ep = parse_url(BASE + "/cart?price=abc")
    c = FakeClient()
    assert logic_packs.pack_price_quantity(c, ep, _ua("A"),
                                           Response(ep.url, "A", 200, 4, "b")) == []


def test_role_param_flags_changed_response():
    ep = parse_url(BASE + "/panel?role=user")
    mutated = logic_packs._set_param(ep.url, "role", "admin")
    base = Response(ep.url, "A", 200, 4, "normal user view")
    c = FakeClient(table={mutated: (200, "ADMIN DASHBOARD totally different")})
    out = logic_packs.pack_role_param(c, ep, _ua("A"), base)
    assert out and out[0]["type"] == "privilege-param" and out[0]["severity"] == "high"


def test_role_param_quiet_when_same_response():
    ep = parse_url(BASE + "/panel?role=user")
    mutated = logic_packs._set_param(ep.url, "role", "admin")
    base = Response(ep.url, "A", 200, 4, "same body")
    c = FakeClient(table={mutated: (200, "same body")})
    assert logic_packs.pack_role_param(c, ep, _ua("A"), base) == []


def test_id_mutation_flags_neighbouring_reads():
    ep = parse_url(BASE + "/order?id=100")
    base = Response(ep.url, "A", 200, 10, "order record body")
    c = FakeClient(table={
        logic_packs._set_param(ep.url, "id", "99"): (200, "order record body!"),
        logic_packs._set_param(ep.url, "id", "101"): (200, "order record body?"),
    })
    out = logic_packs.pack_id_mutation(c, ep, _ua("A"), base)
    assert out and out[0]["type"] == "sequential-idor"
    assert "2 neighbouring" in out[0]["note"]


def test_differential_matrix_flags_cross_user_and_unauth():
    ep = parse_url(BASE + "/me")
    c = FakeClient(table={
        (ep.url, "A"): (200, "SECRET PROFILE DATA for A"),
        (ep.url, "B"): (200, "SECRET PROFILE DATA for A"),      # B sees A's data
        (ep.url, "unauth"): (200, "SECRET PROFILE DATA for A"),  # so does anon
    })
    ids = [UserSession("A", cookies={"s": "x"}), _ua("B"), logic_packs.UNAUTH]
    out = logic_packs.differential_matrix(c, ep, ids)
    types = {f["type"] for f in out}
    assert "differential-access" in types and "unauth-access" in types


def test_differential_matrix_needs_two_identities():
    ep = parse_url(BASE + "/me")
    assert logic_packs.differential_matrix(FakeClient(), ep, [_ua("A")]) == []


def test_race_probe_reports_variance():
    ep = parse_url(BASE + "/buy")
    calls = {"n": 0}

    class Varying(FakeClient):
        def request(self, method, url, user):
            calls["n"] += 1
            st = 200 if calls["n"] % 2 else 409
            return Response(url=url, user=user.name, status=st, length=st, body="x")
    out = logic_packs.race_probe(Varying(), ep, _ua("A"), n=4)
    assert out and out[0]["type"] == "race-variance"


def test_race_probe_quiet_when_stable():
    ep = parse_url(BASE + "/buy")
    out = logic_packs.race_probe(FakeClient(default=(200, "same")), ep, _ua("A"), n=4)
    assert out == []


def test_timing_stats_helper():
    assert logic_packs._timing_stats([10.0]) is None
    t = logic_packs._timing_stats([10.0, 20.0, 30.0])
    assert t["min_ms"] == 10.0 and t["max_ms"] == 30.0
    assert t["mean_ms"] == 20.0 and t["spread_ms"] == 20.0 and t["n"] == 3.0


def test_race_probe_skips_latency_only_variance():
    """Same status + one body length + wide latency spread must not emit."""
    ep = parse_url(BASE + "/buy")

    class Timed(FakeClient):
        lat = iter([5.0, 15.0, 400.0, 25.0])

        def request(self, method, url, user):
            return Response(url=url, user=user.name, status=200, length=4,
                            body="same", elapsed_ms=next(self.lat))
    # homepage-style jitter (all HTTP 200, length-variants=1) is noise
    assert logic_packs.race_probe(Timed(), ep, _ua("A"), n=4) == []


def test_race_probe_quiet_when_timing_tight():
    ep = parse_url(BASE + "/buy")

    class Tight(FakeClient):
        lat = iter([10.0, 12.0, 11.0, 13.0])

        def request(self, method, url, user):
            return Response(url=url, user=user.name, status=200, length=4,
                            body="same", elapsed_ms=next(self.lat))
    assert logic_packs.race_probe(Tight(), ep, _ua("A"), n=4) == []


def test_run_logic_packs_uses_sessions_and_caps(monkeypatch):
    cfg = Config(scope=list(SCOPE),
                 users=[UserSession("A", cookies={"s": "x"}), UserSession("B")])
    ep = parse_url(BASE + "/order?id=5&price=9")
    c = FakeClient()
    out = logic_packs.run_logic_packs(cfg, [ep], client=c)
    # baseline fetched as A (users[0]); differential also hits B and unauth
    names = {name for _m, _u, name in c.calls}
    assert "A" in names and "B" in names and "unauth" in names
    assert isinstance(out, list)


def test_sessions_for_defaults_to_unauth():
    assert [u.name for u in logic_packs.sessions_for(Config(scope=SCOPE))] == ["unauth"]
    got = logic_packs.sessions_for(Config(scope=SCOPE, users=[UserSession("A")]))
    assert [u.name for u in got] == ["A", "unauth"]


# -------------------------------------------------- ecosystem integration

def test_ecosystem_logic_stage_off_by_default(tmp_path, monkeypatch):
    monkeypatch.setattr(ecosystem.shutil, "which", lambda n: None)
    from logichound import idor
    monkeypatch.setattr(idor, "run", lambda c, e: [])
    res = ecosystem.run_ecosystem(BASE, Config(scope=list(SCOPE)), True,
                                  str(tmp_path / "o"), env={},
                                  memory_dir=str(tmp_path / "m"))
    assert res.stages["logic_packs"].status == "skipped"
    assert res.logic_findings == []


def test_ecosystem_runs_logic_packs_when_enabled(tmp_path, monkeypatch):
    monkeypatch.setattr(ecosystem.shutil, "which", lambda n: None)
    from logichound import idor, logic_packs as lp
    monkeypatch.setattr(idor, "run", lambda c, e: [])
    fake = [lp._finding("sequential-idor", BASE + "/o?id=2", "id", "high", "n",
                        identity="A", pack="id_mutation")]
    monkeypatch.setattr(lp, "run_logic_packs", lambda *a, **k: fake)
    res = ecosystem.run_ecosystem(BASE, Config(scope=list(SCOPE)), True,
                                  str(tmp_path / "o"), env={},
                                  memory_dir=str(tmp_path / "m"), logic_packs=True)
    assert res.stages["logic_packs"].status == "ok"
    assert res.logic_findings == fake
    # logic findings flow into all_findings (memory + report see them)
    assert any(f["type"] == "sequential-idor" for f in res.all_findings)
    import json
    data = json.load(open(res.report_paths[1]))
    assert data["counts"]["logic_findings"] == 1
    assert "Business-logic" in open(res.report_paths[0]).read()


# ---------------------------------------------------- CLI memory admin

def _cfg_file(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("scope: [ginandjuice.shop]\nusers:\n  - name: a\n")
    return str(p)


def test_cli_list_and_mark_memory(tmp_path, capsys):
    from logichound import memory
    md = str(tmp_path / "mem")
    st = memory.MemoryStore(md)
    f = {"source": "logic", "type": "sequential-idor", "severity": "high",
         "url": BASE + "/o?id=2", "param": "id", "identity": "A"}
    st.record_run(BASE, [f])
    fp = memory.fingerprint(f)
    rc = cli.main(["--list-memory", "--memory-dir", md])
    assert rc == 0 and fp in capsys.readouterr().out
    rc = cli.main(["--mark-finding", fp, "--mark-status", "reported", "--memory-dir", md])
    assert rc == 0
    assert memory.MemoryStore(md).lookup(f)["status"] == "reported"


def test_cli_mark_requires_status(tmp_path, capsys):
    md = str(tmp_path / "mem")
    memory.__name__  # noqa
    rc = cli.main(["--mark-finding", "abc", "--memory-dir", md])
    assert rc == 2 and "mark-status" in capsys.readouterr().err


def test_cli_mark_unknown_fingerprint(tmp_path, capsys):
    from logichound import memory
    md = str(tmp_path / "mem")
    memory.MemoryStore(md).record_run(BASE, [{"source": "x", "type": "t",
                                             "url": BASE + "/a"}])
    rc = cli.main(["--mark-finding", "deadbeef", "--mark-status", "fixed",
                   "--memory-dir", md])
    assert rc == 1


def test_cli_logic_pack_flags_reach_runner(tmp_path, monkeypatch):
    seen = {}

    def fake(target, config, authorized, out_dir, **kw):
        seen.update(kw)
        return ecosystem.EcosystemResult(target=target, scope=config.scope, started="t")
    monkeypatch.setattr(ecosystem, "run_ecosystem", fake)
    rc = cli.main(["--config", _cfg_file(tmp_path), "--ecosystem", BASE,
                   "--i-am-authorized", "--logic-packs", "--race", "--race-n", "8"])
    assert rc == 0
    assert seen["logic_packs"] is True and seen["enable_race"] is True
    assert seen["race_n"] == 8


from logichound import memory  # noqa: E402  (used by admin tests above)


def test_differential_skipped_without_authed_baseline():
    ep = parse_url(BASE + "/me")
    c = FakeClient(default=(200, "same body for everyone"))
    # baseline userA has no cookies/headers/token -> cannot differentiate
    out = logic_packs.differential_matrix(c, ep, [_ua("A"), _ua("B"), logic_packs.UNAUTH])
    assert out == []


def test_differential_runs_with_authed_baseline():
    ep = parse_url(BASE + "/me")
    a = UserSession(name="A", cookies={"session": "x"})
    c = FakeClient(table={(ep.url, "A"): (200, "A private data"),
                          (ep.url, "B"): (200, "A private data")})
    out = logic_packs.differential_matrix(c, ep, [a, UserSession("B", cookies={"session": "y"})])
    assert out and out[0]["type"] == "differential-access"


# ---- deeper packs: workflow-skip + chain suggestions (120% stack) ----

def test_workflow_skip_flags_reachable_later_stage():
    ep = parse_url(BASE + "/order/confirm")
    c = FakeClient(table={ep.url: (200, "Order #123 confirmed. Receipt below." * 5)})
    out = logic_packs.pack_workflow_skip(c, ep, [_ua("unauth")])
    assert len(out) == 1
    f = out[0]
    assert f["type"] == "workflow-skip" and f["source"] == "logic"
    assert f["identity"] == "unauth"
    # /order/ is a sensitive path -> high
    assert f["severity"] == "high"
    # only GETs were sent
    assert all(m == "GET" for m, _u, _n in c.calls)


def test_workflow_skip_ignores_non_workflow_and_denied_pages():
    plain = parse_url(BASE + "/catalog?q=1")
    assert logic_packs.pack_workflow_skip(FakeClient(), plain, [_ua("unauth")]) == []
    # workflow path but the 200 is really a login/deny page -> not flagged
    ep = parse_url(BASE + "/download")
    c = FakeClient(table={ep.url: (200, "Please log in to continue")})
    assert logic_packs.pack_workflow_skip(c, ep, [_ua("unauth")]) == []


def test_workflow_skip_triggered_by_step_param():
    ep = parse_url(BASE + "/checkout?step=4")
    c = FakeClient(table={ep.url: (200, "Final step: shipping details and summary " * 3)})
    out = logic_packs.pack_workflow_skip(c, ep, [_ua("unauth")])
    assert len(out) == 1 and out[0]["type"] == "workflow-skip"


def test_chain_suggestions_are_offline_hypotheses():
    findings = [
        {"type": "sequential-idor", "url": BASE + "/order?id=5", "source": "logic"},
        {"type": "privilege-param", "url": BASE + "/order?role=admin", "source": "logic"},
        {"type": "price-tampering", "url": "https://other.test/cart?price=1"},
    ]
    out = logic_packs.pack_chain_suggestions(findings)
    assert len(out) == 1          # only ginandjuice.shop has a matching pair
    f = out[0]
    assert f["type"] == "chain-suggestion" and f["severity"] == "info"
    assert "HYPOTHESIS" in f["note"]


def test_is_sensitive_path():
    assert logic_packs.is_sensitive_path(BASE + "/admin/users")
    assert logic_packs.is_sensitive_path(BASE + "/account/settings")
    assert not logic_packs.is_sensitive_path(BASE + "/catalog")


def test_run_logic_packs_appends_chain_suggestions():
    # two endpoints that produce a sequential-idor + privilege-param on same host
    eps = [parse_url(BASE + "/order?id=5"), parse_url(BASE + "/order?role=guest")]
    table = {
        BASE + "/order?id=5": (200, "user order body here, lots of text " * 3),
        logic_packs._set_param(eps[0].url, "id", "4"): (200, "user order body here, lots of text " * 3),
        logic_packs._set_param(eps[0].url, "id", "6"): (200, "user order body here, lots of text " * 3),
        BASE + "/order?role=guest": (200, "guest view " * 3),
        logic_packs._set_param(eps[1].url, "role", "admin"): (200, "ADMIN PANEL totally different content " * 5),
    }
    c = FakeClient(table=table, default=(200, "guest view " * 3))
    cfg = Config(scope=SCOPE, users=[UserSession(name="owner")])
    out = logic_packs.run_logic_packs(cfg, eps, client=c)
    types = {f["type"] for f in out}
    assert "chain-suggestion" in types


def test_chain_suggestions_three_step_pattern():
    findings = [
        {"type": "sequential-idor", "url": BASE + "/order?id=5"},
        {"type": "privilege-param", "url": BASE + "/order?role=admin"},
        {"type": "workflow-skip", "url": BASE + "/order/confirm"},
    ]
    out = logic_packs.pack_chain_suggestions(findings)
    # the triple is reported, and its sub-pair (idor+priv) is suppressed
    assert len(out) == 1
    assert "3-step" in out[0]["note"]
    assert out[0]["type"] == "chain-suggestion" and out[0]["severity"] == "info"


def test_chain_three_step_keeps_uncovered_pairs():
    findings = [
        {"type": "unauth-access", "url": BASE + "/a"},
        {"type": "sequential-idor", "url": BASE + "/b?id=1"},
        {"type": "differential-access", "url": BASE + "/c"},
        {"type": "price-tampering", "url": BASE + "/cart?price=1"},
    ]
    out = logic_packs.pack_chain_suggestions(findings)
    notes = " || ".join(f["note"] for f in out)
    assert "3-step" in notes                       # unauth+idor+differential triple
    # differential+price pair is NOT part of that triple -> still suggested
    assert "price-tampering" in notes

def test_is_static_asset_paths():
    assert logic_packs.is_static_asset(BASE + "/resources/js/react-dom.development.js")
    assert logic_packs.is_static_asset(BASE + "/resources/css/theme.css")
    assert logic_packs.is_static_asset(BASE + "/static/app.js")
    assert logic_packs.is_static_asset(BASE + "/logo.png")
    assert logic_packs.is_static_asset(BASE + "/fonts/foo.woff2")
    # first-segment only: an app path that merely contains "resources" is kept
    assert not logic_packs.is_static_asset(BASE + "/order/resources/invoice")
    assert not logic_packs.is_static_asset(BASE + "/order?id=2")
    assert not logic_packs.is_static_asset(BASE + "/catalog?q=1")
    assert not logic_packs.is_static_asset(BASE + "/")
    assert not logic_packs.is_static_asset(BASE)
    assert not logic_packs.is_static_asset(BASE + "/account/settings")


def test_differential_skips_static_resources():
    """Same-body 200 for A/B/unauth on /resources/*.js must not emit."""
    ep = parse_url(BASE + "/resources/js/angular_1-7-7.js")
    body = "/* public javascript bundle */"
    c = FakeClient(table={
        (ep.url, "A"): (200, body),
        (ep.url, "B"): (200, body),
        (ep.url, "unauth"): (200, body),
    })
    ids = [UserSession("A", cookies={"s": "x"}), _ua("B"), logic_packs.UNAUTH]
    assert logic_packs.differential_matrix(c, ep, ids) == []
    # no requests should be made once the path is recognized as static
    assert c.calls == []


def test_differential_still_emits_on_app_path():
    """Non-static app path with cross-user / unauth access is still reported."""
    ep = parse_url(BASE + "/order?id=2")
    secret = "ORDER RECORD for wiener #2 — address and total"
    c = FakeClient(table={
        (ep.url, "A"): (200, secret),
        (ep.url, "B"): (200, secret),
        (ep.url, "unauth"): (200, secret),
    })
    ids = [UserSession("A", cookies={"s": "x"}), _ua("B"), logic_packs.UNAUTH]
    out = logic_packs.differential_matrix(c, ep, ids)
    types = {f["type"] for f in out}
    assert "differential-access" in types and "unauth-access" in types


def test_race_probe_skips_static_even_with_status_variance():
    ep = parse_url(BASE + "/resources/js/react-dom.development.js")
    calls = {"n": 0}

    class Varying(FakeClient):
        def request(self, method, url, user):
            calls["n"] += 1
            st = 200 if calls["n"] % 2 else 409
            return Response(url=url, user=user.name, status=st, length=st, body="x")
    assert logic_packs.race_probe(Varying(), ep, _ua("A"), n=4) == []
    assert calls["n"] == 0


def test_race_probe_includes_timing_when_length_varies():
    """Real body-length divergence still emits, and timing stays in the note."""
    ep = parse_url(BASE + "/checkout")
    bodies = iter(["ok", "ok!", "conflict body", "ok"])
    lats = iter([5.0, 15.0, 400.0, 25.0])

    class Divergent(FakeClient):
        def request(self, method, url, user):
            body = next(bodies)
            return Response(url=url, user=user.name, status=200, length=len(body),
                            body=body, elapsed_ms=next(lats))
    out = logic_packs.race_probe(Divergent(), ep, _ua("A"), n=4)
    assert out and out[0]["type"] == "race-variance"
    t = out[0]["timing"]
    assert t["min_ms"] == 5.0 and t["max_ms"] == 400.0 and t["spread_ms"] == 395.0
    assert "spread=395ms" in out[0]["note"]
    assert "length-variants=" in out[0]["note"]
    assert out[0]["note"].split("length-variants=")[1][0] != "1"


def test_run_logic_packs_skips_static_and_keeps_app_path():
    cfg = Config(scope=list(SCOPE),
                 users=[UserSession("A", cookies={"s": "x"}), UserSession("B")])
    static_ep = parse_url(BASE + "/resources/css/theme.css")
    app_ep = parse_url(BASE + "/me")
    secret = "SECRET PROFILE DATA for A"
    c = FakeClient(table={
        (app_ep.url, "A"): (200, secret),
        (app_ep.url, "B"): (200, secret),
        (app_ep.url, "unauth"): (200, secret),
        (static_ep.url, "A"): (200, "body{color:red}"),
        (static_ep.url, "B"): (200, "body{color:red}"),
        (static_ep.url, "unauth"): (200, "body{color:red}"),
    })
    out = logic_packs.run_logic_packs(cfg, [static_ep, app_ep], client=c)
    types = {f["type"] for f in out}
    assert "differential-access" in types and "unauth-access" in types
    assert all("/resources/" not in (f.get("url") or "") for f in out)
    urls_hit = {u for _m, u, _n in c.calls}
    assert app_ep.url in urls_hit
    assert static_ep.url not in urls_hit


def test_latency_only_race_note_helper():
    yes = ("5 concurrent GETs returned differing status=[200] / "
           "length-variants=1; latency min/mean/max=78/265/328ms spread=250ms")
    no = ("5 concurrent GETs returned differing status=[200, 409] / "
          "length-variants=2; latency min/mean/max=5/20/40ms spread=35ms")
    assert logic_packs.is_latency_only_race_note(yes)
    assert not logic_packs.is_latency_only_race_note(no)
    assert not logic_packs.is_latency_only_race_note("unrelated note")

