"""Unit tests for logichound's scope guard and diff logic.

No network is used. Runs under pytest OR directly: `python tests/test_logic.py`.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logichound import guard, diff
from logichound.diff import Verdict, Finding, ReplayResult


# ---------------- guard / scope tests ----------------

def test_host_in_scope_exact_and_subdomain():
    allow = ["example.com", "ginandjuice.shop"]
    assert guard.host_in_scope("example.com", allow)
    assert guard.host_in_scope("api.example.com", allow)
    assert guard.host_in_scope("GINANDJUICE.SHOP", allow)  # case-insensitive


def test_host_in_scope_rejects_lookalikes():
    allow = ["example.com"]
    assert not guard.host_in_scope("notexample.com", allow)
    assert not guard.host_in_scope("example.com.evil.com", allow)  # suffix trick
    assert not guard.host_in_scope("evil.com", allow)
    assert not guard.host_in_scope("", allow)


def test_check_url_allows_in_scope_and_strips_port():
    host = guard.check_url("https://api.example.com:8443/users/1", ["example.com"])
    assert host == "api.example.com"


def test_check_url_raises_out_of_scope():
    try:
        guard.check_url("https://evil.com/steal", ["example.com"])
    except guard.OutOfScopeError:
        pass
    else:
        raise AssertionError("expected OutOfScopeError for out-of-scope host")


def test_check_url_rejects_non_http_scheme():
    try:
        guard.check_url("file:///etc/passwd", ["example.com"])
    except guard.OutOfScopeError:
        pass
    else:
        raise AssertionError("expected OutOfScopeError for file:// scheme")


# ---------------- diff / classification tests ----------------

BODY_A = "<html><body>Account #42 balance: 1000 EUR, owner Alice Smith</body></html>"
BODY_A_NEAR = "<html><body>Account #42 balance: 1000 EUR, owner Alice Smith!</body></html>"
BODY_DENY = "<html><body>403 Forbidden - you are not allowed to view this</body></html>"


def test_similarity_identical_is_one():
    assert diff.body_similarity(BODY_A, BODY_A) == 1.0


def test_similarity_different_is_low():
    assert diff.body_similarity(BODY_A, BODY_DENY) < 0.9


def test_classify_flags_idor():
    # replayer (bob) got 200 AND near-identical body -> CONFIRMED
    verdict, sim = diff.classify(200, BODY_A, 200, BODY_A_NEAR)
    assert verdict == Verdict.CONFIRMED
    assert sim > 0.9


def test_classify_ok_when_denied():
    # replayer got 403 -> LIKELY_OK even if body somehow similar
    verdict, _ = diff.classify(200, BODY_A, 403, BODY_DENY)
    assert verdict == Verdict.LIKELY_OK


def test_classify_ok_when_200_but_different_body():
    # replayer got 200 but totally different content (e.g. their own empty page)
    verdict, sim = diff.classify(200, BODY_A, 200, BODY_DENY)
    assert verdict == Verdict.LIKELY_OK
    assert sim < 0.9


def test_classify_ok_on_error():
    verdict, sim = diff.classify(200, BODY_A, 0, "", replay_error="Timeout")
    assert verdict == Verdict.LIKELY_OK
    assert sim == 0.0


# ---------- public-page false-positive reduction (apply_public_downgrade) ----------

BODY_PUBLIC = "<html><body>Welcome to our shop! Browse the public catalog.</body></html>"
BODY_PUBLIC_NEAR = "<html><body>Welcome to our shop! Browse the public catalog.!</body></html>"
BODY_PRIVATE = "<html><body>Order #1001 for carlos, total 50 EUR, card ****4242</body></html>"
BODY_PRIVATE_NEAR = "<html><body>Order #1001 for carlos, total 50 EUR, card ****4243</body></html>"


def _build_finding(baseline_body, replays):
    """replays: list of (user, status, body, error). Mimics idor.run classification."""
    f = Finding(
        url="https://ginandjuice.shop/x",
        method="GET",
        baseline_user="carlos",
        baseline_status=200,
        baseline_length=len(baseline_body),
    )
    for user, status, body, error in replays:
        verdict, sim = diff.classify(200, baseline_body, status, body, error)
        f.replays.append(
            ReplayResult(user=user, status=status, length=len(body or ""),
                         similarity=round(sim, 4), verdict=verdict, error=error)
        )
    diff.apply_public_downgrade(f)
    return f


def test_public_page_not_confirmed():
    # Everyone (wiener AND unauth) gets the same public 200 -> NOT an IDOR.
    f = _build_finding(BODY_PUBLIC, [
        ("wiener", 200, BODY_PUBLIC_NEAR, None),
        ("unauth", 200, BODY_PUBLIC_NEAR, None),
    ])
    verdicts = {r.user: r.verdict for r in f.replays}
    assert verdicts["wiener"] == Verdict.PUBLIC
    assert verdicts["unauth"] == Verdict.PUBLIC
    assert not f.is_flagged


def test_classic_idor_still_confirmed():
    # carlos' private page: wiener sees it (200/high-sim) but unauth is denied (302).
    f = _build_finding(BODY_PRIVATE, [
        ("wiener", 200, BODY_PRIVATE_NEAR, None),
        ("unauth", 302, "", None),
    ])
    verdicts = {r.user: r.verdict for r in f.replays}
    assert verdicts["wiener"] == Verdict.CONFIRMED
    assert verdicts["unauth"] == Verdict.LIKELY_OK
    assert f.is_flagged


def test_classic_idor_unauth_403_confirmed():
    f = _build_finding(BODY_PRIVATE, [
        ("wiener", 200, BODY_PRIVATE_NEAR, None),
        ("unauth", 403, BODY_DENY, None),
    ])
    assert any(r.user == "wiener" and r.verdict == Verdict.CONFIRMED for r in f.replays)
    assert f.is_flagged


def test_unauth_200_different_body_keeps_confirmed():
    # unauth gets 200 but DIFFERENT (its own) content -> not a public page, keep IDOR.
    f = _build_finding(BODY_PRIVATE, [
        ("wiener", 200, BODY_PRIVATE_NEAR, None),
        ("unauth", 200, BODY_PUBLIC, None),
    ])
    verdicts = {r.user: r.verdict for r in f.replays}
    assert verdicts["wiener"] == Verdict.CONFIRMED
    assert f.is_flagged


def test_public_downgrade_noop_without_unauth_replay():
    # No unauth replay present -> nothing to downgrade, CONFIRMED stays.
    f = _build_finding(BODY_PRIVATE, [
        ("wiener", 200, BODY_PRIVATE_NEAR, None),
    ])
    assert f.replays[0].verdict == Verdict.CONFIRMED
    assert f.is_flagged



def _run_all():
    fns = [v for k, v in sorted(globals().items())
           if k.startswith("test_") and callable(v)]
    passed = 0
    for fn in fns:
        fn()
        print(f"PASS {fn.__name__}")
        passed += 1
    print(f"\n{passed}/{len(fns)} tests passed  "
          f"(similarity backend: {diff.SIMILARITY_BACKEND})")
    return passed == len(fns)


if __name__ == "__main__":
    sys.exit(0 if _run_all() else 1)
