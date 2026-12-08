"""Core IDOR / broken-access-control replay engine.

Also exposed as ``logichound.packs.IDORPack`` (Pack interface). This
module remains the stable import path for CLI/GUI/ecosystem callers.

Strategy (classic 2+ user access-control diff):
  1. Pick a baseline user (the first user / auth role, assumed authorized for the URLs).
  2. For each endpoint, fetch it as the baseline user -> baseline response.
  3. Replay the SAME request as every OTHER configured user/role, and as unauthenticated.
  4. Diff each replay against the baseline and classify.

When an `auth:` block is present, AuthSessionStore materializes role A (owner),
role B, and an unauthenticated session (static headers/cookies or form-login).
With no `auth:` block, behavior is unchanged: use config.users + unauth.

Only endpoints where the baseline user got a 200 are worth testing (otherwise the
baseline itself is not authorized data). Every request is scope-guarded.
"""
from __future__ import annotations

from typing import List, Optional, Tuple

from . import diff
from .config import Config, UserSession
from .discover import Endpoint
from .http_client import HttpClient
from .diff import Finding, ReplayResult


UNAUTH = UserSession(name="unauth")


def _sessions_from_users(config: Config) -> Tuple[UserSession, List[UserSession]]:
    """Legacy path: first config.users entry is baseline; rest + unauth are replays."""
    baseline = config.users[0]
    others = list(config.users[1:])
    others.append(UNAUTH)
    return baseline, others


def _sessions_from_auth(config: Config, client: HttpClient):
    """Auth path: establish roles (form-login if needed) then return baseline + others."""
    from .auth import AuthSessionStore

    store = AuthSessionStore.from_config(config)
    assert store is not None
    store.establish(client)
    baseline = store.owner_session()
    others = store.other_sessions()
    others.append(store.unauthenticated())
    return baseline, others, store


def run(
    config: Config,
    endpoints: List[Endpoint],
    client: Optional[HttpClient] = None,
    progress=None,
) -> List[Finding]:
    """Run the replay/diff engine. Returns a list of Finding objects."""
    own_client = client is None
    if client is None:
        client = HttpClient(config)

    auth_store = None
    try:
        if config.auth is not None:
            baseline_user, others, auth_store = _sessions_from_auth(config, client)
        else:
            baseline_user, others = _sessions_from_users(config)

        findings: List[Finding] = []

        for ep in endpoints:
            base = client.request(ep.method, ep.url, baseline_user)

            finding = Finding(
                url=ep.url,
                method=ep.method,
                baseline_user=baseline_user.name,
                baseline_status=base.status,
                baseline_length=base.length,
            )

            # Only meaningful to test access control when the authorized user
            # actually got content (HTTP 200).
            if base.status == 200 and base.ok:
                for u in others:
                    r = client.request(ep.method, ep.url, u)
                    verdict, sim = diff.classify(
                        base.status, base.body, r.status, r.body, r.error
                    )
                    finding.replays.append(
                        ReplayResult(
                            user=u.name,
                            status=r.status,
                            length=r.length,
                            similarity=round(sim, 4),
                            verdict=verdict,
                            error=r.error,
                        )
                    )

            # Finding-level pass: drop public-page false positives (if the
            # unauthenticated replay also saw the same 200 content, it is a
            # public page, not an access-control issue). True IDORs (unauth
            # denied) are preserved.
            diff.apply_public_downgrade(finding)

            findings.append(finding)
            if progress is not None:
                progress(finding)
    finally:
        if own_client:
            client.close()

    return findings
