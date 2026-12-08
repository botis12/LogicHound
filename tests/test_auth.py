"""Tests for auth.py — parsing, session selection, redaction. NO network."""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from logichound.auth import (
    AuthConfig,
    AuthError,
    AuthRoleSpec,
    AuthSessionStore,
    FormLoginSpec,
    REDACT_PLACEHOLDER,
    StaticAuthSpec,
    parse_auth_block,
    redact,
)
from logichound.config import Config, ConfigError, UserSession, load_config


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

STATIC_AUTH_YAML = {
    "roles": [
        {
            "name": "admin",
            "cookies": {"session": "ADMIN_SECRET_COOKIE_VALUE"},
            "headers": {"X-Role": "admin"},
            "token": "BearerTok_ADMIN_abc123",
        },
        {
            "name": "user",
            "cookies": {"session": "USER_SECRET_COOKIE_VALUE"},
        },
    ]
}

FORM_AUTH_YAML = {
    "roles": [
        {
            "name": "admin",
            "cookies": {"session": "ADMIN_STATIC_OK"},
        },
        {
            "name": "user",
            "login": {
                "url": "https://ginandjuice.shop/login",
                "method": "POST",
                "fields": {
                    "username": "bob",
                    "password": "SuperSecretPass99",
                },
                "session_cookie": "session",
            },
        },
    ]
}


class FakeLoginClient:
    """Duck-typed stand-in for HttpClient used only in form-login tests."""

    def __init__(self, cookie_value: str = "FORM_SESSION_COOKIE_XYZ") -> None:
        self.cookie_value = cookie_value
        self.calls = []

    def form_login(self, method, url, fields, session_cookie, role_name):
        self.calls.append(
            {
                "method": method,
                "url": url,
                "fields": dict(fields),
                "session_cookie": session_cookie,
                "role_name": role_name,
            }
        )
        return self.cookie_value


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def test_parse_static_header_role():
    auth = parse_auth_block(STATIC_AUTH_YAML)
    assert auth is not None
    assert len(auth.roles) == 2
    admin = auth.roles[0]
    assert admin.name == "admin"
    assert admin.kind == "static"
    assert admin.static is not None
    assert admin.static.cookies["session"] == "ADMIN_SECRET_COOKIE_VALUE"
    assert admin.static.headers["X-Role"] == "admin"
    assert admin.static.token == "BearerTok_ADMIN_abc123"
    user = auth.roles[1]
    assert user.name == "user"
    assert user.kind == "static"
    assert user.static.cookies["session"] == "USER_SECRET_COOKIE_VALUE"


def test_parse_form_login_role():
    auth = parse_auth_block(FORM_AUTH_YAML)
    assert auth is not None
    assert auth.roles[0].kind == "static"
    bob = auth.roles[1]
    assert bob.name == "user"
    assert bob.kind == "form"
    assert bob.form is not None
    assert bob.form.url == "https://ginandjuice.shop/login"
    assert bob.form.method == "POST"
    assert bob.form.fields["username"] == "bob"
    assert bob.form.fields["password"] == "SuperSecretPass99"
    assert bob.form.session_cookie == "session"


def test_parse_auth_shorthand_named_keys():
    raw = {
        "admin": {"cookies": {"session": "AAA_SESSION_VALUE"}},
        "user": {"token": "tok_USER_VALUE_99"},
    }
    auth = parse_auth_block(raw)
    assert auth is not None
    names = auth.role_names()
    assert names == ["admin", "user"]
    assert auth.roles[0].static.cookies["session"] == "AAA_SESSION_VALUE"
    assert auth.roles[1].static.token == "tok_USER_VALUE_99"


def test_parse_auth_rejects_more_than_two_roles():
    raw = {
        "roles": [
            {"name": "a", "cookies": {"s": "aaaa"}},
            {"name": "b", "cookies": {"s": "bbbb"}},
            {"name": "c", "cookies": {"s": "cccc"}},
        ]
    }
    with pytest.raises(ConfigError, match="at most 2"):
        parse_auth_block(raw)


def test_parse_auth_none_when_absent():
    assert parse_auth_block(None) is None


def test_parse_form_login_requires_url_and_fields():
    with pytest.raises(ConfigError, match="login.url"):
        parse_auth_block({"roles": [{"name": "x", "login": {"fields": {"u": "a"}}}]})
    with pytest.raises(ConfigError, match="login.fields"):
        parse_auth_block(
            {"roles": [{"name": "x", "login": {"url": "https://ex.com/login"}}]}
        )


# ---------------------------------------------------------------------------
# Session selection
# ---------------------------------------------------------------------------

def test_per_role_session_selection_static():
    auth = parse_auth_block(STATIC_AUTH_YAML)
    cfg = Config(scope=["ginandjuice.shop"], users=[], auth=auth)
    store = AuthSessionStore(auth, cfg)
    store.establish()  # static only — no client needed

    admin = store.session_for("admin")
    assert isinstance(admin, UserSession)
    assert admin.name == "admin"
    assert admin.cookies["session"] == "ADMIN_SECRET_COOKIE_VALUE"
    assert admin.token == "BearerTok_ADMIN_abc123"
    assert admin.effective_headers()["Authorization"] == "Bearer BearerTok_ADMIN_abc123"
    assert admin.effective_headers()["X-Role"] == "admin"

    user = store.session_for("user")
    assert user.cookies["session"] == "USER_SECRET_COOKIE_VALUE"

    unauth = store.unauthenticated()
    assert unauth.name == "unauth"
    assert unauth.cookies == {}
    assert unauth.token is None

    assert store.owner_session().name == "admin"
    assert [s.name for s in store.other_sessions()] == ["user"]


def test_form_login_role_mocked_no_network():
    auth = parse_auth_block(FORM_AUTH_YAML)
    cfg = Config(scope=["ginandjuice.shop"], users=[], auth=auth)
    store = AuthSessionStore(auth, cfg)
    fake = FakeLoginClient(cookie_value="FORM_SESSION_COOKIE_XYZ")
    store.establish(fake)

    # Static admin unchanged
    assert store.session_for("admin").cookies["session"] == "ADMIN_STATIC_OK"

    # Form-login user got the mocked cookie
    user = store.session_for("user")
    assert user.cookies == {"session": "FORM_SESSION_COOKIE_XYZ"}

    assert len(fake.calls) == 1
    call = fake.calls[0]
    assert call["method"] == "POST"
    assert call["url"] == "https://ginandjuice.shop/login"
    assert call["fields"]["password"] == "SuperSecretPass99"
    assert call["role_name"] == "user"
    assert call["session_cookie"] == "session"


def test_form_login_missing_cookie_raises():
    auth = parse_auth_block(FORM_AUTH_YAML)
    cfg = Config(scope=["ginandjuice.shop"], users=[], auth=auth)
    store = AuthSessionStore(auth, cfg)
    fake = FakeLoginClient(cookie_value="")  # empty = missing
    with pytest.raises(AuthError, match="no 'session' cookie"):
        store.establish(fake)


def test_session_for_before_establish_raises():
    auth = parse_auth_block(STATIC_AUTH_YAML)
    cfg = Config(scope=["ginandjuice.shop"], auth=auth)
    store = AuthSessionStore(auth, cfg)
    with pytest.raises(AuthError, match="establish"):
        store.session_for("admin")


# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------

def test_redaction_hides_secret_values():
    auth = parse_auth_block(STATIC_AUTH_YAML)
    secrets = auth.secrets()
    assert "ADMIN_SECRET_COOKIE_VALUE" in secrets
    assert "BearerTok_ADMIN_abc123" in secrets
    assert "USER_SECRET_COOKIE_VALUE" in secrets

    dirty = (
        "cookie=ADMIN_SECRET_COOKIE_VALUE; "
        "Authorization: Bearer BearerTok_ADMIN_abc123; "
        "other=USER_SECRET_COOKIE_VALUE"
    )
    clean = redact(dirty, secrets)
    assert "ADMIN_SECRET_COOKIE_VALUE" not in clean
    assert "BearerTok_ADMIN_abc123" not in clean
    assert "USER_SECRET_COOKIE_VALUE" not in clean
    assert clean.count(REDACT_PLACEHOLDER) >= 3


def test_store_redact_includes_form_cookie():
    auth = parse_auth_block(FORM_AUTH_YAML)
    cfg = Config(scope=["ginandjuice.shop"], auth=auth)
    store = AuthSessionStore(auth, cfg)
    fake = FakeLoginClient(cookie_value="FORM_SESSION_COOKIE_XYZ")
    store.establish(fake)

    # Password from form fields + captured session cookie both redacted
    msg = "pass=SuperSecretPass99 cookie=FORM_SESSION_COOKIE_XYZ"
    clean = store.redact(msg)
    assert "SuperSecretPass99" not in clean
    assert "FORM_SESSION_COOKIE_XYZ" not in clean
    assert REDACT_PLACEHOLDER in clean


# ---------------------------------------------------------------------------
# load_config integration (temp YAML, no network)
# ---------------------------------------------------------------------------

def test_load_config_with_auth_block(tmp_path):
    path = tmp_path / "cfg.yaml"
    path.write_text(
        """
scope:
  - ginandjuice.shop
rate_limit: 1.0
auth:
  roles:
    - name: alice
      cookies:
        session: ALICE_COOKIE_VALUE_XX
      token: alice_token_value_99
    - name: bob
      login:
        url: https://ginandjuice.shop/login
        method: POST
        fields:
          username: bob
          password: bob_password_value
        session_cookie: session
""",
        encoding="utf-8",
    )
    cfg = load_config(str(path))
    assert cfg.auth is not None
    assert cfg.auth.role_names() == ["alice", "bob"]
    assert cfg.users[0].name == "alice"  # placeholder seeded from roles
    assert cfg.auth.roles[1].kind == "form"


def test_load_config_without_auth_unchanged(tmp_path):
    path = tmp_path / "cfg.yaml"
    path.write_text(
        """
scope:
  - ginandjuice.shop
users:
  - name: alice
    cookies:
      session: AAA
  - name: bob
    cookies:
      session: BBB
""",
        encoding="utf-8",
    )
    cfg = load_config(str(path))
    assert cfg.auth is None
    assert [u.name for u in cfg.users] == ["alice", "bob"]


def test_from_config_returns_none_without_auth():
    cfg = Config(scope=["example.com"], users=[UserSession(name="a")])
    assert AuthSessionStore.from_config(cfg) is None


# ---------------------------------------------------------------------------
# OAuth2 password grant + full cookie-jar preservation
# ---------------------------------------------------------------------------

OAUTH2_AUTH_YAML = {
    "roles": [
        {
            "name": "carlos",
            "login": {
                "type": "oauth2_password",
                "url": "https://ginandjuice.shop/login",
                "fields": {
                    "username": "carlos",
                    "password": "CarlosSecretPass99",
                },
                "session_cookie": "session",
                "token_url": "https://ginandjuice.shop/oauth2/token",
                "session_url": "https://ginandjuice.shop/auth/session",
                "client_id": "ginandjuice-web",
                "scope": "account orders",
            },
        },
        {
            "name": "wiener",
            "login": {
                "type": "oauth2_password",
                "url": "https://ginandjuice.shop/login",
                "fields": {
                    "username": "wiener",
                    "password": "WienerSecretPass99",
                },
                "session_cookie": "session",
            },
        },
    ]
}


class FakeOAuth2Client:
    """Duck-typed stand-in that returns a FULL cookie jar (session + ALB)."""

    def __init__(
        self,
        cookies: dict | None = None,
        fail: bool = False,
    ) -> None:
        self.cookies = cookies or {
            "session": "OAUTH_SESSION_COOKIE_XYZ",
            "AWSALB": "ALB_STICKY_VALUE_AAAA",
            "AWSALBCORS": "ALB_STICKY_VALUE_AAAA",
        }
        self.fail = fail
        self.calls = []

    def oauth2_password_login(
        self,
        *,
        login_url,
        fields,
        session_cookie,
        token_url,
        session_url,
        client_id,
        scope,
        role_name,
    ):
        self.calls.append(
            {
                "login_url": login_url,
                "fields": dict(fields),
                "session_cookie": session_cookie,
                "token_url": token_url,
                "session_url": session_url,
                "client_id": client_id,
                "scope": scope,
                "role_name": role_name,
            }
        )
        if self.fail:
            return {}
        # Return a per-role variant so two roles don't share identical cookies
        out = dict(self.cookies)
        out["session"] = f"{self.cookies['session']}_{role_name}"
        return out


class FakeLoginClientWithAllCookies(FakeLoginClient):
    """form_login that returns a dict of ALL cookies (session + ALB)."""

    def __init__(self) -> None:
        super().__init__(cookie_value="IGNORED")
        self.full_cookies = {
            "session": "FORM_SESSION_COOKIE_XYZ",
            "AWSALB": "FORM_ALB_VALUE_1111",
            "AWSALBCORS": "FORM_ALB_VALUE_1111",
            "other": "EXTRA_COOKIE_VALUE_ZZ",
        }

    def form_login(self, method, url, fields, session_cookie, role_name):
        super().form_login(method, url, fields, session_cookie, role_name)
        return dict(self.full_cookies)


def test_parse_oauth2_password_role():
    auth = parse_auth_block(OAUTH2_AUTH_YAML)
    assert auth is not None
    assert len(auth.roles) == 2
    carlos = auth.roles[0]
    assert carlos.name == "carlos"
    assert carlos.kind == "oauth2"
    assert carlos.form is not None
    assert carlos.form.login_type == "oauth2_password"
    assert carlos.form.url == "https://ginandjuice.shop/login"
    assert carlos.form.fields["username"] == "carlos"
    assert carlos.form.fields["password"] == "CarlosSecretPass99"
    assert carlos.form.token_url == "https://ginandjuice.shop/oauth2/token"
    assert carlos.form.session_url == "https://ginandjuice.shop/auth/session"
    assert carlos.form.client_id == "ginandjuice-web"
    assert carlos.form.scope == "account orders"
    wiener = auth.roles[1]
    assert wiener.kind == "oauth2"
    # auto-detect path: overrides omitted
    assert wiener.form.token_url is None
    assert wiener.form.client_id is None


def test_parse_oauth2_rejects_bad_type():
    with pytest.raises(ConfigError, match="login.type"):
        parse_auth_block(
            {
                "roles": [
                    {
                        "name": "x",
                        "login": {
                            "type": "kerberos",
                            "url": "https://ginandjuice.shop/login",
                            "fields": {"username": "a", "password": "bbbb"},
                        },
                    }
                ]
            }
        )


def test_oauth2_login_mocked_preserves_all_cookies():
    auth = parse_auth_block(OAUTH2_AUTH_YAML)
    cfg = Config(scope=["ginandjuice.shop"], users=[], auth=auth)
    store = AuthSessionStore(auth, cfg)
    fake = FakeOAuth2Client()
    store.establish(fake)

    carlos = store.session_for("carlos")
    assert carlos.cookies["session"] == "OAUTH_SESSION_COOKIE_XYZ_carlos"
    assert carlos.cookies["AWSALB"] == "ALB_STICKY_VALUE_AAAA"
    assert carlos.cookies["AWSALBCORS"] == "ALB_STICKY_VALUE_AAAA"
    # Must keep every jar cookie, not just session
    assert set(carlos.cookies) >= {"session", "AWSALB", "AWSALBCORS"}

    wiener = store.session_for("wiener")
    assert wiener.cookies["session"] == "OAUTH_SESSION_COOKIE_XYZ_wiener"
    assert wiener.cookies["AWSALB"] == "ALB_STICKY_VALUE_AAAA"

    assert len(fake.calls) == 2
    assert fake.calls[0]["role_name"] == "carlos"
    assert fake.calls[0]["client_id"] == "ginandjuice-web"
    assert fake.calls[0]["scope"] == "account orders"
    assert fake.calls[0]["fields"]["password"] == "CarlosSecretPass99"
    # wiener had no explicit overrides → None passed through
    assert fake.calls[1]["token_url"] is None
    assert fake.calls[1]["client_id"] is None


def test_oauth2_login_missing_session_cookie_raises():
    auth = parse_auth_block(
        {
            "roles": [
                {
                    "name": "carlos",
                    "login": {
                        "type": "oauth2_password",
                        "url": "https://ginandjuice.shop/login",
                        "fields": {
                            "username": "carlos",
                            "password": "CarlosSecretPass99",
                        },
                    },
                }
            ]
        }
    )
    cfg = Config(scope=["ginandjuice.shop"], auth=auth)
    store = AuthSessionStore(auth, cfg)
    fake = FakeOAuth2Client(fail=True)
    with pytest.raises(AuthError, match="no 'session' cookie"):
        store.establish(fake)


def test_form_login_preserves_all_cookies_when_dict_returned():
    auth = parse_auth_block(FORM_AUTH_YAML)
    cfg = Config(scope=["ginandjuice.shop"], users=[], auth=auth)
    store = AuthSessionStore(auth, cfg)
    fake = FakeLoginClientWithAllCookies()
    store.establish(fake)

    user = store.session_for("user")
    assert user.cookies["session"] == "FORM_SESSION_COOKIE_XYZ"
    assert user.cookies["AWSALB"] == "FORM_ALB_VALUE_1111"
    assert user.cookies["AWSALBCORS"] == "FORM_ALB_VALUE_1111"
    assert user.cookies["other"] == "EXTRA_COOKIE_VALUE_ZZ"


def test_oauth2_secrets_redact_password_and_cookies():
    auth = parse_auth_block(OAUTH2_AUTH_YAML)
    cfg = Config(scope=["ginandjuice.shop"], auth=auth)
    store = AuthSessionStore(auth, cfg)
    fake = FakeOAuth2Client()
    store.establish(fake)

    msg = (
        "pass=CarlosSecretPass99 "
        "cookie=OAUTH_SESSION_COOKIE_XYZ_carlos "
        "alb=ALB_STICKY_VALUE_AAAA"
    )
    clean = store.redact(msg)
    assert "CarlosSecretPass99" not in clean
    assert "OAUTH_SESSION_COOKIE_XYZ_carlos" not in clean
    assert "ALB_STICKY_VALUE_AAAA" not in clean
    assert REDACT_PLACEHOLDER in clean


def test_extract_csrf_and_oauth2_data_attrs():
    from logichound.auth import extract_csrf, extract_oauth2_data_attrs

    html = '''
    <form class=login-form method=POST action="/login"
          data-token-endpoint="/oauth2/token"
          data-session-endpoint="/auth/session"
          data-client-id="ginandjuice-web"
          data-scope="account orders">
      <input required type="hidden" name="csrf" value="CSRFTOKENVALUE123">
      <input type=password>
    </form>
    '''
    assert extract_csrf(html) == "CSRFTOKENVALUE123"
    attrs = extract_oauth2_data_attrs(html)
    assert attrs["token-endpoint"] == "/oauth2/token"
    assert attrs["session-endpoint"] == "/auth/session"
    assert attrs["client-id"] == "ginandjuice-web"
    assert attrs["scope"] == "account orders"


def test_load_config_with_oauth2_auth_block(tmp_path):
    path = tmp_path / "cfg.yaml"
    path.write_text(
        """
scope:
  - ginandjuice.shop
rate_limit: 1.0
auth:
  roles:
    - name: carlos
      login:
        type: oauth2_password
        url: https://ginandjuice.shop/login
        fields:
          username: carlos
          password: REPLACE_WITH_CARLOS_PASSWORD
        session_cookie: session
        client_id: ginandjuice-web
        scope: "account orders"
    - name: wiener
      login:
        type: oauth2_password
        url: https://ginandjuice.shop/login
        fields:
          username: wiener
          password: REPLACE_WITH_WIENER_PASSWORD
""",
        encoding="utf-8",
    )
    cfg = load_config(str(path))
    assert cfg.auth is not None
    assert cfg.auth.role_names() == ["carlos", "wiener"]
    assert cfg.auth.roles[0].kind == "oauth2"
    assert cfg.auth.roles[0].form.client_id == "ginandjuice-web"
    assert cfg.auth.roles[1].form.login_type == "oauth2_password"
